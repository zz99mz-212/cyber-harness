#include "cyber/session_bus.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::bus {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same dynamic-loader discipline as universal_memory.cpp)
 * ------------------------------------------------------------------------- */

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char* msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    static const char kEmpty = '\0';
    const char* data = value.empty() ? &kEmpty : value.data();
    Api::get().bind_text(stmt, index, data, static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto& api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto& api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

/* ---------------------------------------------------------------------------
 * Canonical encodings
 * ------------------------------------------------------------------------- */

std::string field(std::string_view tag, std::string_view value) {
    std::string out(tag);
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '\n';
    return out;
}

std::string encode_tags(const std::vector<std::string>& tags) {
    std::string out;
    for (const auto& t : tags) {
        out += std::to_string(t.size());
        out += ':';
        out += t;
    }
    return out;
}

bool decode_tags(std::string_view in, std::vector<std::string>& out) {
    std::size_t i = 0;
    while (i < in.size()) {
        const std::size_t colon = in.find(':', i);
        if (colon == std::string_view::npos) return false;
        std::size_t len = 0;
        for (std::size_t k = i; k < colon; ++k) {
            const char c = in[k];
            if (c < '0' || c > '9') return false;
            len = len * 10 + static_cast<std::size_t>(c - '0');
        }
        const std::size_t start = colon + 1;
        if (start + len > in.size()) return false;
        out.emplace_back(in.substr(start, len));
        i = start + len;
    }
    return true;
}

/* Content identity.  `session` and `created_ns` are excluded on purpose:
 * the same finding from two sessions is one row (first publisher kept). */
std::string content_id(FindingKind kind, const std::string& project, const std::string& topic,
                       const std::string& text, const std::string& evidence,
                       const std::vector<std::string>& tags, const std::string& supersedes) {
    std::string pre = "bus-finding-v1\n";
    pre += field("kind", std::to_string(static_cast<int>(kind)));
    pre += field("project", project);
    pre += field("topic", topic);
    pre += field("text", text);
    pre += field("evidence", evidence);
    pre += field("tags", encode_tags(tags));
    pre += field("supersedes", supersedes);
    return cyber::core::sha256_hex(pre);
}

FindingKind sanitize_kind(int raw) noexcept {
    if (raw >= 0 && raw < static_cast<int>(FindingKind::Count)) {
        return static_cast<FindingKind>(raw);
    }
    /* An unknown kind is surfaced for a human, never silently dropped. */
    return FindingKind::Question;
}

const char* const kColumns =
    "id, session, project, topic, text, evidence, kind, created_ns, tags, supersedes";

const char* const kSchema =
    "CREATE TABLE IF NOT EXISTS bus_findings ("
    " id TEXT PRIMARY KEY,"
    " session TEXT NOT NULL,"
    " project TEXT NOT NULL,"
    " topic TEXT NOT NULL,"
    " text TEXT NOT NULL,"
    " evidence TEXT NOT NULL,"
    " kind INTEGER NOT NULL,"
    " created_ns INTEGER NOT NULL,"
    " tags TEXT NOT NULL,"
    " supersedes TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE INDEX IF NOT EXISTS bus_findings_topic ON bus_findings(topic, created_ns);"
    "CREATE INDEX IF NOT EXISTS bus_findings_project ON bus_findings(project, created_ns);"
    "CREATE INDEX IF NOT EXISTS bus_findings_session ON bus_findings(session, created_ns);"
    "CREATE TABLE IF NOT EXISTS bus_cursors ("
    " session TEXT PRIMARY KEY,"
    " cursor_ns INTEGER NOT NULL,"
    " updated_ns INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS bus_absorbed ("
    " finding_id TEXT PRIMARY KEY,"
    " project TEXT NOT NULL,"
    " absorbed_ns INTEGER NOT NULL"
    ");";

Finding read_finding(sqlite3_stmt* st) {
    Finding f;
    f.id = column_text(st, 0);
    f.session = column_text(st, 1);
    f.project = column_text(st, 2);
    f.topic = column_text(st, 3);
    f.text = column_text(st, 4);
    f.evidence = column_text(st, 5);
    f.kind = sanitize_kind(Api::get().column_int(st, 6));
    const int64_t created = Api::get().column_int64(st, 7);
    f.created_ns = created > 0 ? static_cast<uint64_t>(created) : 0;
    decode_tags(column_text(st, 8), f.tags);
    f.supersedes = column_text(st, 9);
    return f;
}

std::vector<Finding> collect(sqlite3* db, const std::string& sql,
                             const std::vector<std::pair<int, int64_t>>& int_args,
                             const std::vector<std::pair<int, std::string>>& text_args,
                             std::string* err) {
    std::vector<Finding> out;
    if (!db) {
        if (err) *err = "bus: ledger is not open";
        return out;
    }
    std::string local_err;
    Stmt st;
    if (!prepare(db, sql.c_str(), st, local_err)) {
        if (err) *err = local_err;
        return out;
    }
    const auto& api = Api::get();
    for (const auto& [idx, value] : int_args) api.bind_int64(st.get(), idx, value);
    for (const auto& [idx, value] : text_args) bind_text(st.get(), idx, value);
    while (api.step(st.get()) == SQLITE_ROW) out.push_back(read_finding(st.get()));
    return out;
}

/* ---------------------------------------------------------------------------
 * Contradiction heuristic (deterministic, documented in the header)
 * ------------------------------------------------------------------------- */

std::set<std::string> tokens(std::string_view in) {
    std::set<std::string> out;
    std::string cur;
    for (const unsigned char c : in) {
        if (std::isalnum(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.insert(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.insert(cur);
    return out;
}

bool is_negation(const std::string& token) {
    static const std::set<std::string> kNegations = {
        "not", "no", "never", "cannot", "cant", "false", "wrong", "unsafe", "broken",
        "impossible", "fails", "failed", "failure", "reject", "rejected", "denied",
        "invalid", "deadlock", "deadlocks", "contradiction", "contradicts"};
    return kNegations.count(token) != 0;
}

bool negative_polarity(const Finding& f) {
    if (f.kind == FindingKind::Failure) return true;
    for (const auto& t : tokens(f.text)) {
        if (is_negation(t)) return true;
    }
    return false;
}

/* Jaccard overlap is verified inline in conflicts() from precomputed token
 * sets; there is deliberately no second tokenizing implementation. */

constexpr double kConflictOverlap = 0.5;

} // namespace

/* ---------------------------------------------------------------------------
 * Public surface
 * ------------------------------------------------------------------------- */

const char* to_string(FindingKind kind) noexcept {
    switch (kind) {
        case FindingKind::Discovery: return "discovery";
        case FindingKind::Decision: return "decision";
        case FindingKind::Failure: return "failure";
        case FindingKind::Correction: return "correction";
        case FindingKind::Question: return "question";
        case FindingKind::Count: break;
    }
    return "unknown";
}

struct SessionBus::Impl {
    sqlite3* db = nullptr;
    std::string path;
};

SessionBus::SessionBus() = default;
SessionBus::~SessionBus() { close(); }
SessionBus::SessionBus(SessionBus&&) noexcept = default;
SessionBus& SessionBus::operator=(SessionBus&&) noexcept = default;

void SessionBus::close() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
    impl_.reset();
}

bool SessionBus::is_open() const { return impl_ && impl_->db != nullptr; }

bool SessionBus::open(const std::string& path, std::string& err) {
    close();
    err.clear();

    const auto& api = Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(path.c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        err = std::string("bus: cannot open ") + path + ": " +
              (db ? std::string(api.errmsg(db)) : std::string("open failed"));
        if (db) api.close_v2(db);
        return false;
    }
    api.busy_timeout(db, 5000);

    auto impl = std::make_unique<Impl>();
    impl->db = db;
    impl->path = path;
    impl_ = std::move(impl);

    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, kSchema, err)) {
        close();
        return false;
    }
    return true;
}

std::string SessionBus::publish(const Finding& in, std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "bus: ledger is not open";
        return {};
    }
    if (in.session.empty()) {
        err = "bus: publish requires a session";
        return {};
    }
    if (in.topic.empty()) {
        err = "bus: publish requires a topic";
        return {};
    }
    if (in.text.empty()) {
        err = "bus: publish requires text";
        return {};
    }
    if (in.kind < FindingKind::Discovery || in.kind >= FindingKind::Count) {
        err = "bus: invalid finding kind";
        return {};
    }
    sqlite3* db = impl_->db;

    if (!in.supersedes.empty()) {
        Stmt probe;
        if (!prepare(db, "SELECT 1 FROM bus_findings WHERE id = ?", probe, err)) return {};
        bind_text(probe.get(), 1, in.supersedes);
        if (Api::get().step(probe.get()) != SQLITE_ROW) {
            err = "bus: supersedes target does not exist: " + in.supersedes;
            return {};
        }
    }

    const std::string id = content_id(in.kind, in.project, in.topic, in.text, in.evidence,
                                     in.tags, in.supersedes);
    const uint64_t created = in.created_ns != 0 ? in.created_ns : cyber::core::now_ns();

    Stmt st;
    if (!prepare(db,
                 "INSERT OR IGNORE INTO bus_findings"
                 " (id, session, project, topic, text, evidence, kind, created_ns, tags, supersedes)"
                 " VALUES (?,?,?,?,?,?,?,?,?,?)",
                 st, err)) {
        return {};
    }
    bind_text(st.get(), 1, id);
    bind_text(st.get(), 2, in.session);
    bind_text(st.get(), 3, in.project);
    bind_text(st.get(), 4, in.topic);
    bind_text(st.get(), 5, in.text);
    bind_text(st.get(), 6, in.evidence);
    Api::get().bind_int(st.get(), 7, static_cast<int>(in.kind));
    Api::get().bind_int64(st.get(), 8, static_cast<int64_t>(created));
    bind_text(st.get(), 9, encode_tags(in.tags));
    bind_text(st.get(), 10, in.supersedes);
    if (Api::get().step(st.get()) != SQLITE_DONE) {
        err = std::string("bus: publish failed: ") + Api::get().errmsg(db);
        return {};
    }
    return id;
}

std::vector<Finding> SessionBus::subscribe(const std::string& topic_or_project,
                                           uint64_t since_ns, std::size_t k) const {
    if (!is_open() || k == 0) return {};
    /* SQLite treats a negative LIMIT as "no limit"; SIZE_MAX maps to -1. */
    const int64_t limit = k > static_cast<std::size_t>(std::numeric_limits<int64_t>::max())
                              ? -1
                              : static_cast<int64_t>(k);
    std::vector<Finding> out = collect(
        impl_->db,
        "SELECT " + std::string(kColumns) +
            " FROM bus_findings WHERE (topic = ?1 OR project = ?1) AND created_ns > ?2"
            " ORDER BY created_ns DESC, id ASC LIMIT ?3",
        {{2, static_cast<int64_t>(since_ns)}, {3, limit}},
        {{1, topic_or_project}}, nullptr);
    return out;
}

std::vector<Finding> SessionBus::inbox(const std::string& session, std::string& err) const {
    err.clear();
    if (!is_open()) {
        err = "bus: ledger is not open";
        return {};
    }
    const uint64_t since = cursor(session);
    return collect(
        impl_->db,
        "SELECT " + std::string(kColumns) +
            " FROM bus_findings WHERE session <> ?1 AND created_ns > ?2"
            " ORDER BY created_ns DESC, id ASC",
        {{2, static_cast<int64_t>(since)}}, {{1, session}}, &err);
}

bool SessionBus::advance_cursor(const std::string& session, uint64_t ns) {
    if (!is_open() || session.empty()) return false;
    sqlite3* db = impl_->db;
    std::string err;
    Stmt st;
    if (!prepare(db,
                 "INSERT INTO bus_cursors(session, cursor_ns, updated_ns) VALUES(?1, ?2, ?3)"
                 " ON CONFLICT(session) DO UPDATE SET"
                 " cursor_ns = max(cursor_ns, excluded.cursor_ns),"
                 " updated_ns = excluded.updated_ns",
                 st, err)) {
        return false;
    }
    bind_text(st.get(), 1, session);
    Api::get().bind_int64(st.get(), 2, static_cast<int64_t>(ns));
    Api::get().bind_int64(st.get(), 3, static_cast<int64_t>(cyber::core::now_ns()));
    return Api::get().step(st.get()) == SQLITE_DONE;
}

uint64_t SessionBus::cursor(const std::string& session) const {
    if (!is_open()) return 0;
    Stmt st;
    std::string err;
    if (!prepare(impl_->db, "SELECT cursor_ns FROM bus_cursors WHERE session = ?", st, err)) {
        return 0;
    }
    bind_text(st.get(), 1, session);
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    const int64_t v = Api::get().column_int64(st.get(), 0);
    return v > 0 ? static_cast<uint64_t>(v) : 0;
}

std::vector<std::pair<Finding, Finding>> SessionBus::conflicts() const {
    std::vector<std::pair<Finding, Finding>> out;
    if (!is_open()) return out;

    std::vector<Finding> all = collect(
        impl_->db, "SELECT " + std::string(kColumns) + " FROM bus_findings ORDER BY id ASC",
        {}, {}, nullptr);

    std::map<std::string, std::string> superseded_by_of; /* id -> supersedes (parent) */
    for (const auto& f : all) superseded_by_of[f.id] = f.supersedes;

    /* True when either finding is an ancestor of the other through the
     * supersede pointers: the disagreement is already resolved. */
    auto resolved = [&superseded_by_of](const std::string& a, const std::string& b) {
        auto reaches = [&superseded_by_of](const std::string& from, const std::string& target) {
            std::set<std::string> seen;
            std::string cur = from;
            while (!cur.empty() && seen.insert(cur).second) {
                auto it = superseded_by_of.find(cur);
                if (it == superseded_by_of.end()) return false;
                cur = it->second;
                if (cur == target) return true;
            }
            return false;
        };
        return reaches(a, b) || reaches(b, a);
    };

    /* Pair generation is hash-bucketed, not all-pairs.  Only same-topic
     * findings can conflict, so each topic is one bucket; inside it the
     * classic Jaccard prefix filter (PPJoin) is used: if
     * J(a, b) >= t then the prefixes of length
     * |x| - ceil(t*|x|) + 1 must share at least one token (tokens ordered by
     * increasing document frequency).  Every surviving pair is still verified
     * with the exact overlap and polarity predicate, so the filter can only
     * remove pairs that could never have been reported.  Expected linear in
     * the number of findings. */

    std::vector<std::set<std::string>> toks(all.size());
    std::vector<bool> negative(all.size(), false);
    for (std::size_t i = 0; i < all.size(); ++i) {
        toks[i] = tokens(all[i].text);
        negative[i] = negative_polarity(all[i]);
    }

    std::unordered_map<std::string, std::vector<std::size_t>> by_topic;
    by_topic.reserve(all.size());
    for (std::size_t i = 0; i < all.size(); ++i) by_topic[all[i].topic].push_back(i);

    std::set<std::pair<std::string, std::string>> emitted; /* canonical pair ids */
    for (const auto& [topic, bucket] : by_topic) {
        (void)topic;
        if (bucket.size() < 2) continue;

        std::unordered_map<std::string, std::size_t> df;
        for (const std::size_t i : bucket) {
            for (const auto& t : toks[i]) ++df[t];
        }

        /* prefix token -> entries already indexed under it (hash buckets) */
        std::unordered_map<std::string, std::vector<std::size_t>> index;
        for (const std::size_t i : bucket) {
            std::vector<std::string> ordered(toks[i].begin(), toks[i].end());
            std::sort(ordered.begin(), ordered.end(),
                      [&df](const std::string& a, const std::string& b) {
                          const std::size_t da = df[a];
                          const std::size_t db = df[b];
                          return da != db ? da < db : a < b;
                      });
            const std::size_t plen =
                ordered.size() -
                static_cast<std::size_t>(
                    std::ceil(kConflictOverlap * static_cast<double>(ordered.size()))) +
                1;
            for (std::size_t p = 0; p < plen && p < ordered.size(); ++p) {
                const std::string& token = ordered[p];
                for (const std::size_t cand : index[token]) {
                    const Finding& a = all[cand];
                    const Finding& b = all[i];
                    if (a.topic != b.topic) continue;
                    if (negative[cand] == negative[i]) continue;
                    if (resolved(a.id, b.id)) continue;
                    std::size_t inter = 0;
                    for (const auto& t : toks[cand]) inter += toks[i].count(t) ? 1 : 0;
                    const std::size_t uni = toks[cand].size() + toks[i].size() - inter;
                    const double ov =
                        uni == 0 ? 0.0
                                 : static_cast<double>(inter) / static_cast<double>(uni);
                    if (ov < kConflictOverlap) continue;
                    const std::pair<std::string, std::string> key =
                        a.id < b.id ? std::make_pair(a.id, b.id)
                                    : std::make_pair(b.id, a.id);
                    if (!emitted.insert(key).second) continue;
                    /* Emit the chronologically earlier finding first; ties by id. */
                    const bool a_first =
                        a.created_ns != b.created_ns ? a.created_ns < b.created_ns : a.id < b.id;
                    if (a_first) {
                        out.emplace_back(a, b);
                    } else {
                        out.emplace_back(b, a);
                    }
                }
                index[token].push_back(i);
            }
        }
    }
    std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) {
        if (x.first.topic != y.first.topic) return x.first.topic < y.first.topic;
        if (x.first.id != y.first.id) return x.first.id < y.first.id;
        return x.second.id < y.second.id;
    });
    return out;
}

bool SessionBus::is_absorbed(const std::string& id) const {
    if (!is_open()) return false;
    Stmt st;
    std::string err;
    if (!prepare(impl_->db, "SELECT 1 FROM bus_absorbed WHERE finding_id = ?", st, err)) {
        return false;
    }
    bind_text(st.get(), 1, id);
    return Api::get().step(st.get()) == SQLITE_ROW;
}

bool SessionBus::absorb_into(umem::UniversalMemory& memory, const std::string& project,
                             std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "bus: ledger is not open";
        return false;
    }
    if (!memory.is_open()) {
        err = "bus: universal memory is not open";
        return false;
    }
    sqlite3* db = impl_->db;

    /* Take the ledger write lock before choosing the pending set.  The
     * absorbed marks are the exactly-once ledger, so the selection that
     * decides what to absorb must be serialized with the marks it writes:
     * a second absorber (connection or process) that waited on the lock
     * then sees the first one's committed marks and selects nothing.
     * Only one writer exists, so this is the single authority (law 7). */
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;

    /* The units are written to a different database, so the bus transaction
     * alone cannot undo them.  Stage them in one umem savepoint: any failure
     * below rolls the savepoint back, leaving no partial units behind. */
    if (!memory.stage_begin(err)) {
        std::string rollback_err;
        exec_sql(db, "ROLLBACK;", rollback_err);
        return false;
    }
    const auto abandon = [db, &memory]() {
        memory.stage_rollback();
        std::string rollback_err;
        exec_sql(db, "ROLLBACK;", rollback_err);
    };

    std::vector<Finding> pending = collect(
        db,
        "SELECT " + std::string(kColumns) +
            " FROM bus_findings f WHERE NOT EXISTS"
            " (SELECT 1 FROM bus_absorbed a WHERE a.finding_id = f.id)"
            " ORDER BY created_ns ASC, id ASC",
        {}, {}, &err);
    if (!err.empty()) {
        abandon();
        return false;
    }

    if (pending.empty()) {
        if (!memory.stage_commit(err)) {
            abandon();
            return false;
        }
        if (!exec_sql(db, "COMMIT;", err)) {
            std::string rollback_err;
            exec_sql(db, "ROLLBACK;", rollback_err);
            return false;
        }
        return true;
    }

    for (const auto& f : pending) {
        umem::SolvedUnit unit;
        unit.project = f.project.empty() ? project : f.project;
        unit.problem = f.topic + ": " + f.text;
        unit.approach = f.text;
        unit.result = f.evidence;
        unit.evidence = "bus:" + f.id + " session:" + f.session +
                        (f.evidence.empty() ? "" : " " + f.evidence);
        unit.tags = f.tags;
        unit.tags.push_back("bus");
        unit.tags.push_back("session:" + f.session);
        unit.tags.push_back(std::string("kind:") + to_string(f.kind));
        unit.state = umem::UnitState::Candidate;
        unit.created_ns = f.created_ns;

        std::string umem_err;
        const std::string uid = memory.remember(unit, umem_err);
        if (uid.empty()) {
            err = "bus: absorb failed for " + f.id + ": " + umem_err;
            abandon();
            return false;
        }

        Stmt st;
        std::string mark_err;
        if (!prepare(db,
                     "INSERT OR IGNORE INTO bus_absorbed(finding_id, project, absorbed_ns)"
                     " VALUES(?,?,?)",
                     st, mark_err)) {
            err = mark_err;
            abandon();
            return false;
        }
        bind_text(st.get(), 1, f.id);
        bind_text(st.get(), 2, unit.project);
        Api::get().bind_int64(st.get(), 3, static_cast<int64_t>(cyber::core::now_ns()));
        if (Api::get().step(st.get()) != SQLITE_DONE) {
            err = std::string("bus: cannot mark absorbed: ") + Api::get().errmsg(db);
            abandon();
            return false;
        }
    }
    /* Commit the units first: if the ledger commit then fails, the units stay
     * unmarked and a re-run dedupes them by content id (at-least-once with an
     * idempotent consumer) instead of losing a marked-but-missing finding. */
    if (!memory.stage_commit(err)) {
        abandon();
        return false;
    }
    if (!exec_sql(db, "COMMIT;", err)) {
        std::string rollback_err;
        exec_sql(db, "ROLLBACK;", rollback_err);
        return false;
    }
    return true;
}

std::size_t SessionBus::count() const {
    if (!is_open()) return 0;
    Stmt st;
    std::string err;
    if (!prepare(impl_->db, "SELECT count(*) FROM bus_findings", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    const int64_t n = Api::get().column_int64(st.get(), 0);
    return n > 0 ? static_cast<std::size_t>(n) : 0;
}

/* ---------------------------------------------------------------------------
 * BusSink: the production caller of publish()
 * ------------------------------------------------------------------------- */

BusSink::BusSink(SessionBus& bus) noexcept : bus_(&bus) {}

bool BusSink::is_ready() const noexcept { return bus_ != nullptr && bus_->is_open(); }

std::string BusSink::record_cycle(const umem::CycleRecord& cycle, std::string& err) {
    err.clear();
    if (!is_ready()) {
        err = "bus: sink is not open";
        return {};
    }
    const std::string target = cycle.target.empty() ? std::string("unspecified") : cycle.target;
    const std::string project = cycle.project.empty() ? std::string("unknown") : cycle.project;

    Finding finding;
    finding.session = cycle.session;
    finding.project = project;
    finding.topic = "cycle:" + target;
    finding.created_ns = cycle.created_ns;
    finding.tags = {"cycle", "project:" + project};
    if (cycle.sealed) {
        finding.kind = FindingKind::Discovery;
        finding.text = "cycle sealed: " + target;
        finding.evidence = cycle.receipt_sha.empty() ? "NODATA:no-receipt-sha"
                                                     : "receipt_sha=" + cycle.receipt_sha;
        finding.tags.push_back("outcome:sealed");
    } else {
        const std::string reason = cycle.reason.empty() ? std::string("unspecified") : cycle.reason;
        finding.kind = FindingKind::Failure;
        finding.text = "cycle refused: " + target + ": " + reason;
        finding.evidence = "reason=" + reason;
        finding.tags.push_back("outcome:refused");
    }
    return bus_->publish(finding, err);
}

std::string BusSink::record_artifact(const umem::ResearchRecord& artifact, std::string& err) {
    err.clear();
    if (!is_ready()) {
        err = "bus: sink is not open";
        return {};
    }
    Finding finding;
    finding.session = artifact.session;
    finding.project = artifact.project;
    finding.topic = artifact.question_id.empty() ? std::string("research")
                                                 : "research:" + artifact.question_id;
    finding.text = artifact.hypothesis_id + ": " +
                   (artifact.result.empty() ? std::string("NODATA:no-result")
                                            : artifact.result);
    finding.evidence = "verdict=" + artifact.verdict + ";method=" + artifact.method +
                       ";sha256=" + artifact.sha256;
    finding.tags = {"research", "project:" + artifact.project,
                    "hypothesis:" + artifact.hypothesis_id, "verdict:" + artifact.verdict};
    if (artifact.shared) finding.tags.push_back("shared");
    if (artifact.verdict == "SUPPORTED") {
        finding.kind = FindingKind::Discovery;
    } else if (artifact.verdict == "REFUTED") {
        finding.kind = FindingKind::Failure;
    } else {
        finding.kind = FindingKind::Question;
    }
    return bus_->publish(finding, err);
}

std::string BusSink::record_correction(const umem::ResearchRecord& artifact,
                                       const std::string& supersedes, std::string& err) {
    err.clear();
    if (!is_ready()) {
        err = "bus: sink is not open";
        return {};
    }
    if (supersedes.empty()) {
        err = "bus: a correction requires the id it supersedes";
        return {};
    }
    Finding finding;
    finding.session = artifact.session;
    finding.project = artifact.project;
    finding.topic = artifact.question_id.empty() ? std::string("research")
                                                 : "research:" + artifact.question_id;
    finding.kind = FindingKind::Correction;
    finding.text = artifact.result.empty() ? std::string("NODATA:no-result") : artifact.result;
    finding.evidence = "corrects=" + supersedes + ";verdict=" + artifact.verdict +
                       ";method=" + artifact.method + ";sha256=" + artifact.sha256;
    finding.tags = {"research", "project:" + artifact.project, "correction",
                    "hypothesis:" + artifact.hypothesis_id, "verdict:" + artifact.verdict};
    finding.supersedes = supersedes;
    return bus_->publish(finding, err);
}

std::vector<Finding> BusSink::survey(const std::string& topic_or_project, uint64_t since_ns,
                                    std::size_t k) const {
    if (!is_ready()) return {};
    return bus_->subscribe(topic_or_project, since_ns, k);
}

} // namespace cyber::bus
