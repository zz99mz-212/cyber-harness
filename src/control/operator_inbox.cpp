#include "cyber/operator_inbox.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::inbox {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same shape as context_epoch / session_dag)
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
    const char* data = value.empty() ? "" : value.data();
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
 * Text helpers
 * ------------------------------------------------------------------------- */

std::string_view trim_view(std::string_view s) noexcept {
    std::size_t begin = 0;
    std::size_t end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

std::string make_question_id(std::string_view normalized, std::string_view project,
                             uint64_t asked_ns, uint64_t seq) {
    std::string seed = "operator-question-v1\n";
    seed += normalized;
    seed += '\n';
    seed += project;
    seed += '\n';
    seed += std::to_string(asked_ns);
    seed += ':';
    seed += std::to_string(seq);
    return "q_" + cyber::core::sha256_hex(seed).substr(0, 24);
}

std::string field(std::string_view tag, std::string_view value) {
    std::string out(tag);
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '\n';
    return out;
}

const char* const kSchema =
    "CREATE TABLE IF NOT EXISTS questions ("
    " id TEXT PRIMARY KEY,"
    " text TEXT NOT NULL,"
    " normalized TEXT NOT NULL,"
    " context TEXT NOT NULL,"
    " project TEXT NOT NULL,"
    " asked_ns INTEGER NOT NULL,"
    " answer TEXT NOT NULL DEFAULT '',"
    " answered_ns INTEGER NOT NULL DEFAULT 0,"
    " priority INTEGER NOT NULL DEFAULT 0,"
    " state TEXT NOT NULL DEFAULT 'open'"
    "   CHECK(state IN ('open','answered','expired')),"
    " expire_reason TEXT NOT NULL DEFAULT '',"
    " expire_detail TEXT NOT NULL DEFAULT '',"
    " expired_ns INTEGER NOT NULL DEFAULT 0,"
    " seq INTEGER NOT NULL UNIQUE"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_questions_pending"
    " ON questions(state, priority DESC, asked_ns ASC, seq ASC);"
    "CREATE INDEX IF NOT EXISTS idx_questions_normalized"
    " ON questions(normalized, state);";

const char* const kQuestionColumns =
    "SELECT id, text, context, project, asked_ns, answer, answered_ns, priority"
    " FROM questions";

Question read_question(sqlite3_stmt* stmt) {
    const auto& api = Api::get();
    Question q;
    q.id = column_text(stmt, 0);
    q.text = column_text(stmt, 1);
    q.context = column_text(stmt, 2);
    q.project = column_text(stmt, 3);
    q.asked_ns = static_cast<uint64_t>(api.column_int64(stmt, 4));
    q.answer = column_text(stmt, 5);
    q.answered_ns = static_cast<uint64_t>(api.column_int64(stmt, 6));
    q.priority = api.column_int(stmt, 7);
    return q;
}

/* Detects a leading list marker. Returns the offset of the item text, or
 * npos when the line is not a list item. */
std::size_t list_marker_end(std::string_view line) {
    std::size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    if (i >= line.size()) return std::string_view::npos;

    const char c = line[i];
    if (c == '-' || c == '*' || c == '+' || c == '\xE2') {
        std::size_t marker_len = 1;
        if (c == '\xE2') {
            /* UTF-8 bullet: E2 80 A2 */
            if (i + 2 >= line.size() || line[i + 1] != '\x80' || line[i + 2] != '\xA2') {
                return std::string_view::npos;
            }
            marker_len = 3;
        }
        const std::size_t after = i + marker_len;
        if (after >= line.size() || line[after] == ' ' || line[after] == '\t') {
            return after;
        }
        return std::string_view::npos;
    }

    if (c >= '0' && c <= '9') {
        std::size_t j = i;
        while (j < line.size() && line[j] >= '0' && line[j] <= '9') ++j;
        if (j < line.size() && (line[j] == '.' || line[j] == ')')) {
            const std::size_t after = j + 1;
            if (after >= line.size() || line[after] == ' ' || line[after] == '\t') {
                return after;
            }
        }
    }
    return std::string_view::npos;
}

/* ---------------------------------------------------------------------------
 * U18: VoI autonomy-first admission (Operator Cognitive-Load Throttling)
 *
 * The inbox is the operator's interrupt lane, not a question dump.  Three
 * rules are enforced here, in one transaction, before a row is created:
 *
 *  1. Autonomy-first.  The question is first resolved against the durable
 *     knowledge the harness already owns: sibling stores next to this inbox
 *     (project_memory.db, universal_memory.db, session_bus.db - opened
 *     READ-ONLY, never created).  A question whose significant tokens are all
 *     present in an existing answer is answered autonomously and creates NO
 *     row: the operator never sees what the harness already knows.
 *  2. Interrupt budget.  Priorities below kBlockingPriority are ordinary
 *     questions and keep the legacy behaviour exactly.  At or above it the
 *     ask is an interrupt request and is admitted only when the decision card
 *     is complete (fork, >= 2 ranked options, default, timeout), at least two
 *     autonomous paths were exhausted, and fewer than kMaxBlockingPerHour
 *     interrupts were admitted in the last hour.  Safety/Constitution
 *     emergencies are exempt from the budget but still need a complete card.
 *  3. Digest batching.  An interrupt request that fails (1)/(2) is never
 *     dropped and never becomes its own row: it is folded into ONE open digest
 *     card per (project, hour), so a 10-question burst is 1 card.
 *
 * Every constant is a documented policy dial, not a hidden cap.
 * ------------------------------------------------------------------------- */

constexpr int kBlockingPriority = 50;          /* >= this is an interrupt request */
constexpr int kSafetyPriority = 1000;          /* always exempt from the rate budget */
constexpr std::size_t kMaxBlockingPerHour = 2; /* U18 blocking rate budget */
constexpr uint64_t kNanosecondsPerHour = 3600ull * 1000ull * 1000ull * 1000ull;
constexpr std::size_t kMaxAnswerChars = 2000;
constexpr std::size_t kMaxProbeRows = 20000;

std::vector<std::string> alnum_tokens(std::string_view in) {
    std::vector<std::string> out;
    std::string cur;
    for (const unsigned char c : in) {
        if (std::isalnum(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::set<std::string> token_set_of(std::string_view in) {
    const auto toks = alnum_tokens(in);
    return std::set<std::string>(toks.begin(), toks.end());
}

/* Words that carry no discriminating power for "is this already answered?".
 * Kept small and documented; a token shorter than 3 chars is also ignored. */
bool is_significant(const std::string& token) {
    static const std::set<std::string> kStop = {
        "the", "and", "are", "for", "was", "were", "what", "why",  "how",  "when",
        "where", "which", "who", "should", "would", "could", "can", "does", "did",
        "is", "it", "this", "that", "with", "from", "into", "about", "please",
        "need", "needs", "want", "use", "using", "not", "you", "your", "our",
        "we", "i", "a", "an", "of", "to", "in", "on", "or", "do", "be", "has"};
    return token.size() >= 3 && kStop.count(token) == 0;
}

std::vector<std::string> significant_tokens(std::string_view text) {
    std::set<std::string> uniq;
    for (const auto& t : alnum_tokens(text)) {
        if (is_significant(t)) uniq.insert(t);
    }
    return std::vector<std::string>(uniq.begin(), uniq.end());
}

bool contains_all(std::string_view haystack, const std::vector<std::string>& needles) {
    if (needles.empty()) return false;
    const std::set<std::string> hay = token_set_of(haystack);
    for (const auto& n : needles) {
        if (hay.count(n) == 0) return false;
    }
    return true;
}

/* One read-only handle on a sibling store. It never creates the file. */
struct RoStore {
    sqlite3* db = nullptr;

    ~RoStore() {
        if (db != nullptr) Api::get().close_v2(db);
    }
    bool open(const std::string& path) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) return false;
        const int rc = Api::get().open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr);
        if (rc != SQLITE_OK || db == nullptr) {
            if (db != nullptr) Api::get().close_v2(db);
            db = nullptr;
            return false;
        }
        return true;
    }
    bool has_table(const char* name) const {
        Stmt stmt;
        std::string err;
        if (!prepare(db, "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?1",
                     stmt, err)) {
            return false;
        }
        bind_text(stmt.get(), 1, name);
        return Api::get().step(stmt.get()) == SQLITE_ROW;
    }
};

struct AutoResolution {
    bool resolved = false;
    std::string answer;
    std::string store;
    std::size_t consulted = 0; /* stores actually readable in this probe */
};

std::string clip_answer(std::string s) {
    if (s.size() <= kMaxAnswerChars) return s;
    s.resize(kMaxAnswerChars);
    s += "...[NODATA:truncated:autonomy-answer]";
    return s;
}

/* project_memory.db: records(text, role, ...) plus the optional records_fts
 * index. A user message that is itself a question is not an answer. */
bool probe_project_memory(const std::string& path, const std::vector<std::string>& sig,
                          AutoResolution& out) {
    RoStore store;
    if (!store.open(path)) return false;
    ++out.consulted;
    if (!store.has_table("records")) return true;

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    bool fts = store.has_table("records_fts");
    if (fts) {
        std::string match;
        for (const auto& t : sig) {
            if (!match.empty()) match += " AND ";
            match += '"';
            match += t;
            match += '"';
        }
        if (!prepare(store.db,
                     "SELECT r.text, r.role FROM records r JOIN records_fts f"
                     " ON f.rowid = r.rowid WHERE records_fts MATCH ?1"
                     " ORDER BY r.ts_ms DESC LIMIT 64",
                     stmt, err)) {
            fts = false;
        } else {
            bind_text(stmt.get(), 1, match);
        }
    }
    if (!fts) {
        if (!prepare(store.db,
                     "SELECT text, role FROM records ORDER BY ts_ms DESC LIMIT ?1", stmt,
                     err)) {
            return true;
        }
        api.bind_int64(stmt.get(), 1, static_cast<int64_t>(kMaxProbeRows));
    }
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        const std::string text = column_text(stmt.get(), 0);
        const std::string role = column_text(stmt.get(), 1);
        std::string_view trimmed = trim_view(text);
        if (role == "user" && !trimmed.empty() && trimmed.back() == '?') continue;
        if (!contains_all(text, sig)) continue;
        out.resolved = true;
        out.answer = clip_answer(text);
        out.store = "project_memory";
        return true;
    }
    return true;
}

/* universal_memory.db: solved_units(...) with the FTS5 candidate index this
 * lane added when it exists. Only current units (Candidate/Verified) answer. */
bool probe_universal_memory(const std::string& path, const std::vector<std::string>& sig,
                            AutoResolution& out) {
    RoStore store;
    if (!store.open(path)) return false;
    ++out.consulted;
    if (!store.has_table("solved_units")) return true;

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    bool fts = store.has_table("solved_units_fts");
    if (fts) {
        std::string match;
        for (const auto& t : sig) {
            if (!match.empty()) match += " OR ";
            match += '"';
            match += t;
            match += '"';
        }
        if (!prepare(store.db,
                     "SELECT problem, approach, result FROM solved_units"
                     " WHERE state IN (0,1) AND rowid IN"
                     " (SELECT rowid FROM solved_units_fts WHERE solved_units_fts MATCH ?1)"
                     " ORDER BY created_ns DESC LIMIT 64",
                     stmt, err)) {
            fts = false;
        } else {
            bind_text(stmt.get(), 1, match);
        }
    }
    if (!fts) {
        if (!prepare(store.db,
                     "SELECT problem, approach, result FROM solved_units WHERE state IN (0,1)"
                     " ORDER BY created_ns DESC LIMIT ?1",
                     stmt, err)) {
            return true;
        }
        api.bind_int64(stmt.get(), 1, static_cast<int64_t>(kMaxProbeRows));
    }
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        const std::string problem = column_text(stmt.get(), 0);
        const std::string approach = column_text(stmt.get(), 1);
        const std::string result = column_text(stmt.get(), 2);
        if (!contains_all(problem + " " + approach, sig)) continue;
        out.resolved = true;
        out.answer = clip_answer(approach + (result.empty() ? "" : " -> " + result));
        out.store = "universal_memory";
        return true;
    }
    return true;
}

/* session_bus.db: append-only bus_findings(topic, text, evidence, ...). */
bool probe_session_bus(const std::string& path, const std::vector<std::string>& sig,
                       AutoResolution& out) {
    RoStore store;
    if (!store.open(path)) return false;
    ++out.consulted;
    if (!store.has_table("bus_findings")) return true;

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(store.db,
                 "SELECT topic, text, evidence FROM bus_findings"
                 " ORDER BY created_ns DESC LIMIT ?1",
                 stmt, err)) {
        return true;
    }
    api.bind_int64(stmt.get(), 1, static_cast<int64_t>(kMaxProbeRows));
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        const std::string topic = column_text(stmt.get(), 0);
        const std::string text = column_text(stmt.get(), 1);
        const std::string evidence = column_text(stmt.get(), 2);
        if (!contains_all(topic + " " + text, sig)) continue;
        out.resolved = true;
        out.answer = clip_answer(text + (evidence.empty() ? "" : " (" + evidence + ")"));
        out.store = "session_bus";
        return true;
    }
    return true;
}

/* Probes every sibling store next to the inbox, in a fixed order. */
AutoResolution resolve_autonomously(const std::string& inbox_path,
                                    const std::string& question) {
    AutoResolution out;
    const std::vector<std::string> sig = significant_tokens(question);
    if (sig.empty()) return out;
    std::error_code ec;
    const std::filesystem::path dir = std::filesystem::path(inbox_path).parent_path();
    if (dir.empty()) return out;
    (void)probe_project_memory((dir / "project_memory.db").string(), sig, out);
    if (out.resolved) return out;
    (void)probe_universal_memory((dir / "universal_memory.db").string(), sig, out);
    if (out.resolved) return out;
    (void)probe_session_bus((dir / "session_bus.db").string(), sig, out);
    return out;
}

struct VoiContext {
    std::size_t declared_exhausted = 0;
    bool safety = false;
    bool has_fork = false;
    bool has_default = false;
    bool has_timeout = false;
    std::size_t options = 0;
    std::size_t options_with_blast_radius = 0;
};

/* The VoI envelope rides in the free-form `context` field as line-prefixed
 * fields, so the durable schema stays backwards compatible:
 *
 *   exhausted:<project_memory|universal_memory|session_bus|mag|probe>
 *   safety:|constitution:              emergency marker
 *   fork:<one sentence>               the irreversible fork
 *   option:<ranked option; blast-radius; cost>
 *   default:<recommended default>
 *   timeout:<action on timeout>
 */
VoiContext parse_voi_context(std::string_view context) {
    VoiContext out;
    std::size_t pos = 0;
    while (pos <= context.size()) {
        const std::size_t nl = context.find('\n', pos);
        const std::size_t end = nl == std::string_view::npos ? context.size() : nl;
        const std::string_view line = trim_view(context.substr(pos, end - pos));
        const auto has = [&line](std::string_view prefix) {
            if (line.size() < prefix.size()) return false;
            for (std::size_t i = 0; i < prefix.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(line[i])) != prefix[i]) return false;
            }
            return true;
        };
        if (has("exhausted:")) {
            if (line.size() > 10) ++out.declared_exhausted;
        } else if (has("safety:") || has("constitution:")) {
            out.safety = true;
        } else if (has("fork:")) {
            out.has_fork = line.size() > 5;
        } else if (has("option:")) {
            if (line.size() > 7) {
                ++out.options;
                /* Ranked option shape: "<option>; <blast radius>; <cost>".
                 * An option without both estimates is not decision-ready. */
                std::size_t fields = 1;
                for (const char c : line.substr(7)) {
                    if (c == ';') ++fields;
                }
                if (fields >= 3) ++out.options_with_blast_radius;
            }
        } else if (has("default:")) {
            out.has_default = line.size() > 8;
        } else if (has("timeout:")) {
            out.has_timeout = line.size() > 8;
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return out;
}

} // namespace

/* ---------------------------------------------------------------------------
 * Free functions
 * ------------------------------------------------------------------------- */

const char* expire_reason_name(ExpireReason reason) noexcept {
    switch (reason) {
        case ExpireReason::Superseded: return "superseded";
        case ExpireReason::Stale: return "stale";
        case ExpireReason::Cancelled: return "cancelled";
    }
    return "cancelled";
}

std::optional<ExpireReason> parse_expire_reason(std::string_view name) noexcept {
    if (name == "superseded") return ExpireReason::Superseded;
    if (name == "stale") return ExpireReason::Stale;
    if (name == "cancelled") return ExpireReason::Cancelled;
    return std::nullopt;
}

std::string normalize_question_text(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    bool pending_space = false;
    for (char ch : text) {
        if (std::isspace(static_cast<unsigned char>(ch))) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

std::vector<std::string> split_answer_items(std::string_view answer) {
    std::vector<std::string> items;
    std::string current;
    bool have_current = false;

    auto flush = [&]() {
        std::string_view t = trim_view(current);
        if (!t.empty()) items.emplace_back(t);
        current.clear();
        have_current = false;
    };

    std::size_t pos = 0;
    while (pos <= answer.size()) {
        const std::size_t nl = answer.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? answer.size() : nl;
        const std::string_view line = answer.substr(pos, end - pos);

        const std::size_t marker = list_marker_end(line);
        const std::string_view body =
            (marker == std::string_view::npos) ? trim_view(line) : trim_view(line.substr(marker));

        if (marker != std::string_view::npos) {
            flush();
            current.assign(body);
            have_current = true;
        } else if (!body.empty()) {
            if (have_current) {
                if (!current.empty()) current.push_back(' ');
                current.append(body);
            } else {
                current.assign(body);
                have_current = true;
            }
        }

        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    flush();
    return items;
}

bool WaitCursor::has_seen(std::string_view id) const {
    return std::find(seen.begin(), seen.end(), id) != seen.end();
}

/* ---------------------------------------------------------------------------
 * Impl
 * ------------------------------------------------------------------------- */

struct OperatorInbox::Impl {
    sqlite3* db = nullptr;
    std::string path;
};

OperatorInbox::OperatorInbox(const std::string& db_path) {
    const auto& api = Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(db_path.c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        const std::string msg = db ? std::string(api.errmsg(db)) : std::string("open failed");
        if (db) api.close_v2(db);
        throw std::runtime_error("OperatorInbox open failed: " + msg);
    }
    api.busy_timeout(db, 5000);

    auto impl = std::make_unique<Impl>();
    impl->db = db;
    impl->path = db_path;
    impl_ = std::move(impl);

    std::string err;
    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, kSchema, err)) {
        impl_->db = nullptr;
        api.close_v2(db);
        impl_.reset();
        throw std::runtime_error("OperatorInbox schema failed: " + err);
    }
}

OperatorInbox::~OperatorInbox() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

OperatorInbox::OperatorInbox(OperatorInbox&&) noexcept = default;
OperatorInbox& OperatorInbox::operator=(OperatorInbox&&) noexcept = default;

bool OperatorInbox::is_open() const { return impl_ && impl_->db != nullptr; }

const std::string& OperatorInbox::path() const noexcept {
    static const std::string empty;
    return impl_ ? impl_->path : empty;
}

const char* OperatorInbox::schema_sql() noexcept { return kSchema; }

AskResult OperatorInbox::ask(std::string_view text, std::string_view context,
                             std::string_view project, int priority) {
    if (!is_open()) throw std::runtime_error("OperatorInbox: store is not open");
    if (trim_view(text).empty()) throw std::invalid_argument("OperatorInbox::ask: empty text");

    const auto& api = Api::get();
    sqlite3* db = impl_->db;
    const std::string normalized = normalize_question_text(text);

    std::string err;
    if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) {
        throw std::runtime_error("OperatorInbox::ask begin failed: " + err);
    }

    auto rollback = [&]() { std::string ignored; exec_sql(db, "ROLLBACK;", ignored); };

    /* Dedupe: the oldest open question with the same normalized text wins. */
    {
        Stmt stmt;
        if (!prepare(db,
                     "SELECT id, text, context, project, asked_ns, answer, answered_ns, priority"
                     " FROM questions WHERE state='open' AND normalized=?1"
                     " ORDER BY priority DESC, asked_ns ASC, seq ASC LIMIT 1",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("OperatorInbox::ask prepare failed: " + err);
        }
        bind_text(stmt.get(), 1, normalized);
        const int rc = api.step(stmt.get());
        if (rc == SQLITE_ROW) {
            AskResult result;
            result.question = read_question(stmt.get());
            result.created = false;
            if (!exec_sql(db, "COMMIT;", err)) {
                throw std::runtime_error("OperatorInbox::ask commit failed: " + err);
            }
            return result;
        }
        if (rc != SQLITE_DONE) {
            rollback();
            throw std::runtime_error("OperatorInbox::ask dedupe read failed");
        }
    }

    uint64_t seq = 1;
    {
        Stmt stmt;
        if (!prepare(db, "SELECT COALESCE(MAX(seq),0)+1 FROM questions", stmt, err)) {
            rollback();
            throw std::runtime_error("OperatorInbox::ask seq prepare failed: " + err);
        }
        if (api.step(stmt.get()) == SQLITE_ROW) {
            seq = static_cast<uint64_t>(api.column_int64(stmt.get(), 0));
        }
    }

    /* ---- U18: autonomy-first, interrupt budget, digest batching. ---- */
    const uint64_t now = cyber::core::now_ns();
    const VoiContext voi = parse_voi_context(context);
    const bool safety = voi.safety || priority >= kSafetyPriority;
    {
        /* 1. Autonomy-first: an already-known answer creates no row at all. */
        AutoResolution auto_res = resolve_autonomously(impl_->path, normalized);
        if (auto_res.resolved) {
            Question q;
            q.text = std::string(text);
            q.context = std::string(context) + "\nautonomy:resolved:" + auto_res.store;
            q.project = std::string(project);
            q.priority = priority;
            q.asked_ns = now;
            q.answered_ns = now;
            q.answer = auto_res.answer;
            q.id = "auto:" +
                   cyber::core::sha256_hex(normalized + "\n" + auto_res.store + "\n" +
                                           auto_res.answer)
                       .substr(0, 24);
            if (!exec_sql(db, "COMMIT;", err)) {
                throw std::runtime_error("OperatorInbox::ask commit failed: " + err);
            }
            return AskResult{std::move(q), false};
        }

        /* 2. Interrupt admission, then 3. digest batching on refusal. */
        if (priority >= kBlockingPriority && !safety) {
            const std::size_t proof = voi.declared_exhausted + auto_res.consulted;
            /* Decision-only card schema: one fork sentence, 2-3 ranked options
             * each carrying a blast radius and a cost, a recommended default and
             * a timeout action. Anything less is batched, never admitted. */
            const bool card = voi.has_fork && voi.options >= 2 && voi.options <= 3 &&
                              voi.options_with_blast_radius == voi.options &&
                              voi.has_default && voi.has_timeout;
            std::size_t recent = 0;
            {
                Stmt stmt;
                if (!prepare(db,
                             "SELECT COUNT(*) FROM questions WHERE state='open'"
                             " AND priority >= ?1 AND asked_ns > ?2",
                             stmt, err)) {
                    rollback();
                    throw std::runtime_error("OperatorInbox::ask budget read failed: " + err);
                }
                api.bind_int(stmt.get(), 1, kBlockingPriority);
                api.bind_int64(stmt.get(), 2,
                               static_cast<int64_t>(now > kNanosecondsPerHour
                                                        ? now - kNanosecondsPerHour
                                                        : 0));
                if (api.step(stmt.get()) == SQLITE_ROW) {
                    recent = static_cast<std::size_t>(api.column_int64(stmt.get(), 0));
                }
            }
            std::string why;
            if (!card) {
                why = "NODATA:decision-card-incomplete";
            } else if (proof < 2) {
                why = "NODATA:autonomy-paths<2";
            } else if (recent >= kMaxBlockingPerHour) {
                why = "NODATA:interrupt-budget";
            }
            if (!why.empty()) {
                /* Fold into one digest card per (project, hour). */
                const uint64_t hour = now / kNanosecondsPerHour;
                const std::string key =
                    "digest:" + std::string(project) + ":" + std::to_string(hour);
                Stmt sel;
                if (!prepare(db,
                             "SELECT id, text, context, project, asked_ns, answer,"
                             " answered_ns, priority FROM questions"
                             " WHERE state='open' AND normalized=?1"
                             " ORDER BY seq ASC LIMIT 1",
                             sel, err)) {
                    rollback();
                    throw std::runtime_error("OperatorInbox::ask digest prepare failed: " + err);
                }
                bind_text(sel.get(), 1, key);
                const int src = api.step(sel.get());
                if (src == SQLITE_ROW) {
                    const std::string digest_id = column_text(sel.get(), 0);
                    std::string item = std::string(text);
                    if (item.size() > 500) item = item.substr(0, 500) + "...[truncated]";
                    Stmt upd;
                    if (!prepare(db,
                                 "UPDATE questions SET"
                                 " text = text || char(10) || ?1,"
                                 " context = context || char(10) || ?2"
                                 " WHERE id = ?3",
                                 upd, err)) {
                        rollback();
                        throw std::runtime_error("OperatorInbox::ask digest update failed: " +
                                                 err);
                    }
                    bind_text(upd.get(), 1, "- " + item);
                    bind_text(upd.get(), 2, why + " " + std::string(context));
                    bind_text(upd.get(), 3, digest_id);
                    if (api.step(upd.get()) != SQLITE_DONE) {
                        rollback();
                        throw std::runtime_error("OperatorInbox::ask digest update failed");
                    }
                    AskResult result;
                    const std::optional<Question> row = get(digest_id);
                    if (!row.has_value()) {
                        rollback();
                        throw std::runtime_error("OperatorInbox::ask digest vanished");
                    }
                    result.question = *row;
                    result.created = false;
                    if (!exec_sql(db, "COMMIT;", err)) {
                        throw std::runtime_error("OperatorInbox::ask commit failed: " + err);
                    }
                    return result;
                }
                if (src != SQLITE_DONE) {
                    rollback();
                    throw std::runtime_error("OperatorInbox::ask digest read failed");
                }

                Question q;
                q.text = "digest (" + why + "):" + "\n- " + std::string(text);
                q.context = "digest:" + why + "\n" + std::string(context);
                q.project = std::string(project);
                q.priority = std::min(priority, kBlockingPriority - 1);
                q.asked_ns = now;
                q.id = make_question_id(key, q.project, q.asked_ns, seq);
                Stmt ins;
                if (!prepare(db,
                             "INSERT INTO questions"
                             "(id, text, normalized, context, project, asked_ns, answer,"
                             " answered_ns, priority, state, seq)"
                             " VALUES(?1,?2,?3,?4,?5,?6,'',0,?7,'open',?8)",
                             ins, err)) {
                    rollback();
                    throw std::runtime_error("OperatorInbox::ask digest insert failed: " + err);
                }
                bind_text(ins.get(), 1, q.id);
                bind_text(ins.get(), 2, q.text);
                bind_text(ins.get(), 3, key);
                bind_text(ins.get(), 4, q.context);
                bind_text(ins.get(), 5, q.project);
                api.bind_int64(ins.get(), 6, static_cast<int64_t>(q.asked_ns));
                api.bind_int(ins.get(), 7, q.priority);
                api.bind_int64(ins.get(), 8, static_cast<int64_t>(seq));
                if (api.step(ins.get()) != SQLITE_DONE) {
                    rollback();
                    throw std::runtime_error("OperatorInbox::ask digest insert failed");
                }
                if (!exec_sql(db, "COMMIT;", err)) {
                    throw std::runtime_error("OperatorInbox::ask commit failed: " + err);
                }
                return AskResult{std::move(q), true};
            }
        }
    }

    Question q;
    q.text = std::string(text);
    q.context = std::string(context);
    q.project = std::string(project);
    q.priority = priority;
    q.asked_ns = now;
    q.id = make_question_id(normalized, q.project, q.asked_ns, seq);

    {
        Stmt stmt;
        if (!prepare(db,
                     "INSERT INTO questions"
                     "(id, text, normalized, context, project, asked_ns, answer, answered_ns,"
                     " priority, state, seq)"
                     " VALUES(?1,?2,?3,?4,?5,?6,'',0,?7,'open',?8)",
                     stmt, err)) {
            rollback();
            throw std::runtime_error("OperatorInbox::ask insert prepare failed: " + err);
        }
        bind_text(stmt.get(), 1, q.id);
        bind_text(stmt.get(), 2, q.text);
        bind_text(stmt.get(), 3, normalized);
        bind_text(stmt.get(), 4, q.context);
        bind_text(stmt.get(), 5, q.project);
        api.bind_int64(stmt.get(), 6, static_cast<int64_t>(q.asked_ns));
        api.bind_int(stmt.get(), 7, q.priority);
        api.bind_int64(stmt.get(), 8, static_cast<int64_t>(seq));
        if (api.step(stmt.get()) != SQLITE_DONE) {
            const std::string msg = api.errmsg(db);
            rollback();
            throw std::runtime_error("OperatorInbox::ask insert failed: " + msg);
        }
    }

    if (!exec_sql(db, "COMMIT;", err)) {
        throw std::runtime_error("OperatorInbox::ask commit failed: " + err);
    }
    return AskResult{std::move(q), true};
}

bool OperatorInbox::answer(std::string_view id, std::string_view answer_text) {
    if (!is_open()) return false;
    if (trim_view(answer_text).empty()) return false;

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "UPDATE questions SET answer=?1, answered_ns=?2, state='answered'"
                 " WHERE id=?3 AND state='open'",
                 stmt, err)) {
        return false;
    }
    bind_text(stmt.get(), 1, answer_text);
    api.bind_int64(stmt.get(), 2, static_cast<int64_t>(cyber::core::now_ns()));
    bind_text(stmt.get(), 3, id);
    if (api.step(stmt.get()) != SQLITE_DONE) return false;
    return api.changes(impl_->db) == 1;
}

std::vector<Question> OperatorInbox::decompose_answer(std::string_view id,
                                                      std::string_view answer_text) {
    std::vector<Question> children;
    if (!is_open()) return children;

    const std::optional<Question> parent = get(id);
    if (!parent) return children;

    const std::vector<std::string> items = split_answer_items(answer_text);
    if (items.empty()) return children;
    if (!answer(id, answer_text)) return children;

    const std::string child_context = parent->context.empty()
                                          ? ("parent:" + parent->id)
                                          : ("parent:" + parent->id + " " + parent->context);
    children.reserve(items.size());
    for (const std::string& item : items) {
        AskResult asked = ask(item, child_context, parent->project, parent->priority);
        children.push_back(std::move(asked.question));
    }
    return children;
}

std::vector<Question> OperatorInbox::pending(std::size_t limit) const {
    std::vector<Question> out;
    if (!is_open()) return out;

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    const std::string sql = std::string(kQuestionColumns) +
                           " WHERE state='open'"
                           " ORDER BY priority DESC, asked_ns ASC, seq ASC LIMIT ?1";
    if (!prepare(impl_->db, sql.c_str(), stmt, err)) return out;
    const int64_t bound = limit == 0 ? -1 : static_cast<int64_t>(limit);
    api.bind_int64(stmt.get(), 1, bound);

    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        out.push_back(read_question(stmt.get()));
    }
    return out;
}

std::optional<Question> OperatorInbox::poll(WaitCursor& cursor) const {
    for (const Question& q : pending()) {
        if (cursor.has_seen(q.id)) continue;
        cursor.seen.push_back(q.id);
        return q;
    }
    return std::nullopt;
}

std::optional<Question> OperatorInbox::get(std::string_view id) const {
    if (!is_open()) return std::nullopt;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    const std::string sql = std::string(kQuestionColumns) + " WHERE id=?1";
    if (!prepare(impl_->db, sql.c_str(), stmt, err)) return std::nullopt;
    bind_text(stmt.get(), 1, id);
    if (api.step(stmt.get()) != SQLITE_ROW) return std::nullopt;
    return read_question(stmt.get());
}

bool OperatorInbox::expire(std::string_view id, ExpireReason reason, std::string_view detail) {
    if (!is_open()) return false;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "UPDATE questions SET state='expired', expire_reason=?1,"
                 " expire_detail=?2, expired_ns=?3 WHERE id=?4 AND state='open'",
                 stmt, err)) {
        return false;
    }
    bind_text(stmt.get(), 1, expire_reason_name(reason));
    bind_text(stmt.get(), 2, detail);
    api.bind_int64(stmt.get(), 3, static_cast<int64_t>(cyber::core::now_ns()));
    bind_text(stmt.get(), 4, id);
    if (api.step(stmt.get()) != SQLITE_DONE) return false;
    return api.changes(impl_->db) == 1;
}

std::string OperatorInbox::expiry_reason(std::string_view id) const {
    if (!is_open()) return {};
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT expire_reason FROM questions WHERE id=?1 AND state='expired'",
                 stmt, err)) {
        return {};
    }
    bind_text(stmt.get(), 1, id);
    if (api.step(stmt.get()) != SQLITE_ROW) return {};
    return column_text(stmt.get(), 0);
}

std::string OperatorInbox::state_of(std::string_view id) const {
    if (!is_open()) return "missing";
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db, "SELECT state FROM questions WHERE id=?1", stmt, err)) {
        return "missing";
    }
    bind_text(stmt.get(), 1, id);
    if (api.step(stmt.get()) != SQLITE_ROW) return "missing";
    return column_text(stmt.get(), 0);
}

std::size_t OperatorInbox::count() const { return count_in_state(""); }

std::size_t OperatorInbox::count_in_state(std::string_view state) const {
    if (!is_open()) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    const bool filtered = !state.empty();
    const char* sql = filtered ? "SELECT COUNT(*) FROM questions WHERE state=?1"
                              : "SELECT COUNT(*) FROM questions";
    if (!prepare(impl_->db, sql, stmt, err)) return 0;
    if (filtered) bind_text(stmt.get(), 1, state);
    if (api.step(stmt.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(api.column_int64(stmt.get(), 0));
}

std::string OperatorInbox::canonical_receipt() const {
    if (!is_open()) return {};

    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT id, text, normalized, context, project, asked_ns, answer,"
                 " answered_ns, priority, state, expire_reason, expire_detail, expired_ns, seq"
                 " FROM questions ORDER BY seq ASC",
                 stmt, err)) {
        return {};
    }

    std::string canonical = "operator-inbox-receipt-v1\n";
    int rc = 0;
    while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
        canonical += field("id", column_text(stmt.get(), 0));
        canonical += field("text", column_text(stmt.get(), 1));
        canonical += field("normalized", column_text(stmt.get(), 2));
        canonical += field("context", column_text(stmt.get(), 3));
        canonical += field("project", column_text(stmt.get(), 4));
        canonical += field("asked_ns",
                           std::to_string(api.column_int64(stmt.get(), 5)));
        canonical += field("answer", column_text(stmt.get(), 6));
        canonical += field("answered_ns",
                           std::to_string(api.column_int64(stmt.get(), 7)));
        canonical += field("priority", std::to_string(api.column_int(stmt.get(), 8)));
        canonical += field("state", column_text(stmt.get(), 9));
        canonical += field("expire_reason", column_text(stmt.get(), 10));
        canonical += field("expire_detail", column_text(stmt.get(), 11));
        canonical += field("expired_ns",
                           std::to_string(api.column_int64(stmt.get(), 12)));
        canonical += field("seq", std::to_string(api.column_int64(stmt.get(), 13)));
    }
    if (rc != SQLITE_DONE) return {};
    return cyber::core::sha256_hex(canonical);
}

} // namespace cyber::inbox
