#include "cyber/universal_memory.hpp"

#include "cyber/core.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/tiered_memory.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::umem {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * SQLite helpers (same dynamic-loader discipline as the rest of the harness)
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

/* Lowercase and collapse whitespace runs.  The only normalization applied to
 * the semantic identity, so two projects that phrase a unit with different
 * spacing/case still dedupe. */
std::string normalize(std::string_view in) {
    std::string out;
    bool pending_space = false;
    for (const unsigned char c : in) {
        if (std::isspace(c)) {
            if (!out.empty()) pending_space = true;
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::vector<std::string> tokenize(std::string_view in) {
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

std::set<std::string> token_set(std::string_view in) {
    const auto toks = tokenize(in);
    return std::set<std::string>(toks.begin(), toks.end());
}

/* ---------------------------------------------------------------------------
 * Candidate generation for recall (HNSW + FTS5)
 *
 * Recall used to walk every eligible row on every query.  The score itself is
 * still the documented exact integer formula, but the candidate set is now
 * produced by two indexes and the exact scorer disposes of them:
 *
 *   FTS5  solved_units_fts(body) over the same alnum tokens this file uses
 *         (problem + approach + tags, tokenized in C++).  A row with any
 *         overlap necessarily contains one query token, so an OR query is a
 *         superset of every true match: the fast path is exact.
 *   HNSW  a deterministic 64-d lexical feature-hash embedding of the same
 *         text, persisted beside the store.  It is an ANN prefilter for large
 *         stores; it can only propose rows, never admit one - the exact
 *         scorer filters every candidate.  For a small store the FTS path is
 *         already exact and the ANN is not consulted for selection.
 *
 * The two legs are fused by exact-score fusion: their union is de-duplicated
 * by unit id and re-ranked by the documented integer formula, so the ordering
 * contract is preserved exactly (a rank-fusion heuristic such as RRF would
 * change it).  The FTS leg is a superset of every true match; the ANN leg is
 * supplementary.  An ANN miss is never treated as proof of absence: if the
 * lexical leg is unavailable or errors, recall runs the exact scan instead of
 * returning a partial answer.
 *
 * A libsqlite3 built without FTS5 is a typed NODATA, not a failed open: the
 * code falls back to the original full-table scan.  CYBER_UMEM_RECALL_MODE=
 * linear forces that scan at open time; it exists for the differential test
 * that proves the indexed answer equals the brute-force one.
 * ------------------------------------------------------------------------- */

constexpr std::size_t kAnnDim = 64;
/* Above this many stored units the ANN prefilter participates in recall.
 * Below it the FTS candidate set is already cheap and exact. */
constexpr std::size_t kAnnSelectionThreshold = 512;

uint64_t fnv1a64(std::string_view s, uint64_t h = 14695981039346656037ull) {
    for (const unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

void embed_token(std::vector<float>& v, std::string_view tok, float weight) {
    if (tok.empty() || v.empty()) return;
    const uint64_t h = fnv1a64(tok);
    const std::size_t idx = static_cast<std::size_t>(h % v.size());
    const float sign = ((h >> 63) & 1u) != 0 ? -1.0f : 1.0f;
    v[idx] += sign * weight;
}

/* MODEL: deterministic lexical feature hashing (no learned weights), the same
 * discipline as the workspace semantic index.  Unit text + tags -> L2 unit
 * vector. */
std::vector<float> embed_unit(const SolvedUnit& u) {
    std::vector<float> v(kAnnDim, 0.0f);
    std::string text = u.problem + " " + u.approach;
    for (const auto& tag : u.tags) {
        text += " ";
        text += tag;
    }
    for (const auto& t : tokenize(text)) {
        embed_token(v, t, 1.0f + std::log(1.0f + static_cast<float>(t.size())));
    }
    double norm = 0.0;
    for (const float x : v) norm += static_cast<double>(x) * x;
    if (norm > 0.0) {
        const float inv = static_cast<float>(1.0 / std::sqrt(norm));
        for (float& x : v) x *= inv;
    }
    return v;
}

std::vector<float> embed_query(const std::set<std::string>& tokens) {
    std::vector<float> v(kAnnDim, 0.0f);
    for (const auto& t : tokens) {
        embed_token(v, t, 1.0f + std::log(1.0f + static_cast<float>(t.size())));
    }
    double norm = 0.0;
    for (const float x : v) norm += static_cast<double>(x) * x;
    if (norm > 0.0) {
        const float inv = static_cast<float>(1.0 / std::sqrt(norm));
        for (float& x : v) x *= inv;
    }
    return v;
}

/* The FTS body is the unit text tokenized by THIS file's tokenizer, so the
 * index and the exact scorer agree on what a token is (unicode61 alone would
 * keep '_' and disagree). */
std::string fts_body(const SolvedUnit& u) {
    std::string out;
    const auto add = [&out](const std::vector<std::string>& toks) {
        for (const auto& t : toks) {
            if (!out.empty()) out.push_back(' ');
            out += t;
        }
    };
    add(tokenize(u.problem));
    add(tokenize(u.approach));
    for (const auto& tag : u.tags) add(tokenize(tag));
    return out;
}

struct Scored {
    int score = 0;
    SolvedUnit unit;
};

/* Exact documented scoring.  `out` is keyed by unit id so a row proposed by
 * both indexes is scored once. */
void score_unit(const SolvedUnit& u, const std::set<std::string>& q,
                std::map<std::string, Scored>& out) {
    std::set<std::string> hay = token_set(u.problem);
    for (const auto& t : token_set(u.approach)) hay.insert(t);
    std::set<std::string> tags;
    for (const auto& tag : u.tags) {
        for (const auto& t : token_set(tag)) tags.insert(t);
    }
    int overlap = 0;
    int tag_match = 0;
    for (const auto& t : q) {
        if (hay.count(t) != 0) ++overlap;
        if (tags.count(t) != 0) ++tag_match;
    }
    if (!q.empty() && overlap + tag_match == 0) return;
    const int state_w = u.state == UnitState::Verified
                            ? 2
                            : (u.state == UnitState::Candidate ? 0 : -2);
    Scored s;
    s.score = 3 * overlap + 2 * tag_match + state_w;
    s.unit = u;
    auto it = out.find(u.id);
    if (it == out.end() || s.score > it->second.score) out[u.id] = std::move(s);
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

std::string semantic_id(const std::string& problem, const std::string& approach) {
    std::string pre = "umem-v1\n";
    pre += field("problem", normalize(problem));
    pre += field("approach", normalize(approach));
    return cyber::core::sha256_hex(pre);
}

/* Row content hash.  created_ns and reuse_count are excluded by design. */
std::string content_sha(const SolvedUnit& u) {
    std::string pre = "umem-row-v1\n";
    pre += field("id", u.id);
    pre += field("project", u.project);
    pre += field("problem", u.problem);
    pre += field("approach", u.approach);
    pre += field("evidence", u.evidence);
    pre += field("result", u.result);
    pre += field("tags", encode_tags(u.tags));
    pre += field("state", std::to_string(static_cast<int>(u.state)));
    pre += field("superseded_by", u.superseded_by);
    return cyber::core::sha256_hex(pre);
}

UnitState sanitize_state(int raw) noexcept {
    switch (raw) {
        case 0: return UnitState::Candidate;
        case 1: return UnitState::Verified;
        case 2: return UnitState::Superseded;
        case 3: return UnitState::Quarantined;
        default: return UnitState::Quarantined; /* unknown state = default-deny */
    }
}

const char* const kColumns =
    "id, project, problem, approach, evidence, result, tags, state, superseded_by,"
    " created_ns, reuse_count, sha256";

const char* const kSchema =
    "CREATE TABLE IF NOT EXISTS solved_units ("
    " id TEXT PRIMARY KEY,"
    " project TEXT NOT NULL,"
    " problem TEXT NOT NULL,"
    " approach TEXT NOT NULL,"
    " evidence TEXT NOT NULL,"
    " result TEXT NOT NULL,"
    " tags TEXT NOT NULL,"
    " state INTEGER NOT NULL,"
    " superseded_by TEXT NOT NULL DEFAULT '',"
    " created_ns INTEGER NOT NULL,"
    " reuse_count INTEGER NOT NULL DEFAULT 0,"
    " sha256 TEXT NOT NULL,"
    " note TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE INDEX IF NOT EXISTS solved_units_project ON solved_units(project);"
    "CREATE INDEX IF NOT EXISTS solved_units_state ON solved_units(state);";

SolvedUnit read_unit_at(sqlite3_stmt* s, int base) {
    const auto& api = Api::get();
    SolvedUnit u;
    u.id = column_text(s, base + 0);
    u.project = column_text(s, base + 1);
    u.problem = column_text(s, base + 2);
    u.approach = column_text(s, base + 3);
    u.evidence = column_text(s, base + 4);
    u.result = column_text(s, base + 5);
    if (!decode_tags(column_text(s, base + 6), u.tags)) u.tags.clear();
    u.state = sanitize_state(api.column_int(s, base + 7));
    u.superseded_by = column_text(s, base + 8);
    u.created_ns = static_cast<uint64_t>(api.column_int64(s, base + 9));
    u.reuse_count = static_cast<uint64_t>(api.column_int64(s, base + 10));
    u.sha256 = column_text(s, base + 11);
    return u;
}

SolvedUnit read_unit(sqlite3_stmt* s) { return read_unit_at(s, 0); }

/* Cold-tier helpers (defined with the U07 section below); declared here
 * because load_unit()/update_unit() resolve and externalize fields. */
constexpr std::size_t kDefaultColdThreshold = 64ull * 1024ull;
void resolve_unit(SolvedUnit& unit, const cyber::memory::SlabPayloadStore* cold);
void externalize_unit(SolvedUnit& unit, cyber::memory::SlabPayloadStore* cold,
                      std::size_t threshold);

bool load_unit(sqlite3* db, const std::string& id, SolvedUnit& out, std::string& note,
               std::string& err, const cyber::memory::SlabPayloadStore* cold = nullptr) {
    const auto& api = Api::get();
    const std::string sql = std::string("SELECT ") + kColumns + ", note FROM solved_units WHERE id = ?1";
    Stmt stmt;
    if (!prepare(db, sql.c_str(), stmt, err)) return false;
    bind_text(stmt.get(), 1, id);
    const int rc = api.step(stmt.get());
    if (rc == SQLITE_DONE) {
        err = "umem: unit " + id + " does not exist";
        return false;
    }
    if (rc != SQLITE_ROW) {
        err = std::string("umem: read failed: ") + api.errmsg(db);
        return false;
    }
    out = read_unit(stmt.get());
    resolve_unit(out, cold);
    note = column_text(stmt.get(), 12);
    return true;
}

bool update_unit(sqlite3* db, const SolvedUnit& u, const std::string& note, std::string& err,
                 cyber::memory::SlabPayloadStore* cold = nullptr,
                 std::size_t cold_threshold = kDefaultColdThreshold) {
    const auto& api = Api::get();
    SolvedUnit stored = u;
    externalize_unit(stored, cold, cold_threshold);
    Stmt stmt;
    if (!prepare(db,
                 "UPDATE solved_units SET project=?2, problem=?3, approach=?4, evidence=?5,"
                 " result=?6, tags=?7, state=?8, superseded_by=?9, reuse_count=?10,"
                 " sha256=?11, note=?12 WHERE id=?1",
                 stmt, err)) {
        return false;
    }
    bind_text(stmt.get(), 1, stored.id);
    bind_text(stmt.get(), 2, stored.project);
    bind_text(stmt.get(), 3, stored.problem);
    bind_text(stmt.get(), 4, stored.approach);
    bind_text(stmt.get(), 5, stored.evidence);
    bind_text(stmt.get(), 6, stored.result);
    bind_text(stmt.get(), 7, encode_tags(u.tags));
    api.bind_int(stmt.get(), 8, static_cast<int>(u.state));
    bind_text(stmt.get(), 9, u.superseded_by);
    api.bind_int64(stmt.get(), 10, static_cast<int64_t>(u.reuse_count));
    bind_text(stmt.get(), 11, u.sha256);
    bind_text(stmt.get(), 12, note);
    if (api.step(stmt.get()) != SQLITE_DONE) {
        err = std::string("umem: update failed: ") + api.errmsg(db);
        return false;
    }
    if (api.changes(db) == 0) {
        err = "umem: unit " + u.id + " was not updated";
        return false;
    }
    return true;
}

std::string one_line(std::string s) {
    for (char& c : s) {
        if (c == '\n' || c == '\r') c = ' ';
    }
    return s;
}

/* ---------------------------------------------------------------------------
 * U07 MmapPageSlab in the cold path
 *
 * The ANN rowid map is the store's largest pure-index blob: eight bytes per
 * stored unit, mirrored in <db>.semantic.map, read once when the index is
 * (re)built and then only touched for the occasional neighbour lookup. It used
 * to live in a heap vector whose capacity is retained for the whole handle
 * lifetime. It now lives in an mmap-backed page slab:
 *
 *   map      MmapPageSlab(size)        one MADV_RANDOM mapping, pages faulted
 *                                     only as the map is filled;
 *   evict    release_all()            MADV_DONTNEED before a rebuild/close, so
 *                                     the resident pages go back to the OS
 *                                     instead of staying in a heap arena;
 *   sample   stats()                  mincore() resident bytes and the
 *                                     getrusage() minor-fault delta.
 *
 * CYBER_UMEM_COLD_MMAP=off is the cut-wire: it keeps the historical heap
 * vector, so a run can prove which path it took (the cold receipt records the
 * backend). An unavailable slab is a typed NODATA and falls back to the heap
 * vector - never a silent zero.
 * ------------------------------------------------------------------------- */

bool cold_mmap_enabled() {
    const char* mode = std::getenv("CYBER_UMEM_COLD_MMAP");
    if (mode == nullptr) return true;
    const std::string_view v(mode);
    return !(v == "off" || v == "0");
}

class ColdRowidMap {
  public:
    ColdRowidMap() : use_slab_(cold_mmap_enabled()) {}

    ColdRowidMap(const ColdRowidMap&) = delete;
    ColdRowidMap& operator=(const ColdRowidMap&) = delete;
    ColdRowidMap(ColdRowidMap&&) noexcept = default;
    ColdRowidMap& operator=(ColdRowidMap&&) noexcept = default;

    bool        use_slab() const noexcept { return use_slab_; }
    std::size_t size() const noexcept { return use_slab_ ? slab_size_ : heap_.size(); }
    bool        empty() const noexcept { return size() == 0; }
    int64_t     back() const noexcept { return empty() ? 0 : at(size() - 1); }
    int64_t     operator[](std::size_t i) const noexcept { return at(i); }

    int64_t at(std::size_t i) const noexcept {
        return use_slab_ ? slab_data()[i] : heap_[i];
    }

    const int64_t* begin() const noexcept { return empty() ? nullptr : data_ptr(); }
    const int64_t* end() const noexcept { return empty() ? nullptr : data_ptr() + size(); }

    void push_back(int64_t value) {
        if (!use_slab_) {
            heap_.push_back(value);
            return;
        }
        if (slab_size_ == capacity()) {
            if (!grow()) {
                /* Typed absence: degrade to the heap vector, never lose data.
                 * The reason is recorded in the cold receipt, not swallowed. */
                fallback_reason_ = "NODATA:cold-mmap-grow-failed";
                heap_.assign(slab_data(), slab_data() + slab_size_);
                (void)slab_.release_all();
                use_slab_ = false;
                heap_.push_back(value);
                return;
            }
        }
        slab_data()[slab_size_++] = value;
    }

    void clear() noexcept {
        if (use_slab_) {
            if (slab_.valid()) released_bytes_ += slab_.release_all();
            slab_size_ = 0;
        } else {
            heap_.clear();
            heap_.shrink_to_fit();
        }
    }

    uint64_t mapped_bytes() const noexcept { return use_slab_ ? slab_.size_bytes() : 0; }
    uint64_t used_bytes() const noexcept {
        return static_cast<uint64_t>(size()) * sizeof(int64_t);
    }
    uint64_t           released_bytes() const noexcept { return released_bytes_; }
    const std::string& fallback_reason() const noexcept { return fallback_reason_; }

    /* Keep the eviction total across a rebuild: the replacement map inherits
     * what the previous one returned to the OS. */
    void carry_released_from(const ColdRowidMap& previous) noexcept {
        released_bytes_ += previous.released_bytes();
    }
    cyber::memory::MmapPageSlab::Stats stats() const {
        return use_slab_ ? slab_.stats() : cyber::memory::MmapPageSlab::Stats{};
    }

  private:
    std::size_t    capacity() const noexcept { return slab_.size_bytes() / sizeof(int64_t); }
    int64_t*       slab_data() noexcept { return static_cast<int64_t*>(slab_.data()); }
    const int64_t* slab_data() const noexcept {
        return static_cast<const int64_t*>(slab_.data());
    }
    const int64_t* data_ptr() const noexcept { return use_slab_ ? slab_data() : heap_.data(); }

    bool grow() {
        constexpr std::size_t kGrowEntries = 8192; /* bounded slack, amortized copy */
        const std::size_t want = slab_size_ + kGrowEntries;
        const uint64_t page = slab_.valid() ? slab_.page_bytes()
                                           : cyber::memory::kSlabNominalPageBytes;
        uint64_t bytes = static_cast<uint64_t>(want) * sizeof(int64_t);
        bytes = ((bytes + page - 1) / page) * page;
        cyber::memory::MmapPageSlab next(bytes);
        if (!next.valid()) return false;
        if (slab_size_ > 0 && slab_.valid()) {
            std::memcpy(next.data(), slab_.data(), slab_size_ * sizeof(int64_t));
        }
        slab_ = std::move(next);
        return true;
    }

    bool                             use_slab_ = true;
    cyber::memory::MmapPageSlab      slab_;
    std::vector<int64_t>             heap_; /* only after the cut-wire/fallback */
    std::size_t                      slab_size_ = 0;
    uint64_t                         released_bytes_ = 0;
    std::string                      fallback_reason_;
};

/* ---------------------------------------------------------------------------
 * U07 SlabPayloadStore in UniversalMemory
 *
 * Large unit text is cold: it is appended to <db_dir>/universal_memory_slabs/
 * and the SQLite row keeps only a short descriptor (file, offset, length,
 * SHA-256), so the hot index - ids, row hashes, lengths, offsets - stays in
 * RAM while the payload pages are mapped on recall with MADV_RANDOM and
 * released with MADV_DONTNEED under CYBER_UMEM_COLD_BUDGET bytes.
 *
 * Every read-back is digest-checked.  A vanished slab resolves to the typed
 * marker NODATA:slab-missing and a tampered one to RED:slab-sha-mismatch;
 * neither is ever a silent empty field.
 *
 * Cut-wires (differential testing):
 *   CYBER_UMEM_COLD_TIER=off       keep every payload inline (historical path)
 *   CYBER_UMEM_COLD_EVICT=off      map the slabs but never MADV_DONTNEED
 *   CYBER_UMEM_COLD_THRESHOLD=N   externalize only fields of N bytes or more
 *   CYBER_UMEM_COLD_BUDGET=N     evict after N touched bytes (default 16 MiB)
 * ------------------------------------------------------------------------- */

constexpr std::size_t kDefaultColdBudget = 16ull * 1024ull * 1024ull;

bool env_flag(const char* name, bool fallback) {
    const char* const value = std::getenv(name);
    if (value == nullptr) return fallback;
    const std::string_view v(value);
    return !(v == "off" || v == "0" || v == "false");
}

std::size_t env_size(const char* name, std::size_t fallback) {
    const char* const value = std::getenv(name);
    if (value == nullptr || *value == '\0') return fallback;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value, &end, 10);
    if (end == value || (end != nullptr && *end != '\0')) return fallback;
    return static_cast<std::size_t>(parsed);
}

bool cold_tier_enabled() { return env_flag("CYBER_UMEM_COLD_TIER", true); }

std::size_t cold_threshold() {
    return env_size("CYBER_UMEM_COLD_THRESHOLD", kDefaultColdThreshold);
}

/* Replace a large field with its slab descriptor.  A failed write leaves the
 * payload inline: correctness is preserved, only the RSS benefit is lost. */
void externalize_field(std::string& value, cyber::memory::SlabPayloadStore* cold,
                       std::size_t threshold) {
    if (cold == nullptr || value.size() < threshold) return;
    if (cyber::memory::SlabPayloadStore::is_descriptor(value)) return;
    std::string descriptor;
    std::string err;
    if (cold->put(value, descriptor, err)) value = std::move(descriptor);
}

void externalize_unit(SolvedUnit& unit, cyber::memory::SlabPayloadStore* cold,
                      std::size_t threshold) {
    if (cold == nullptr) return;
    externalize_field(unit.problem, cold, threshold);
    externalize_field(unit.approach, cold, threshold);
    externalize_field(unit.evidence, cold, threshold);
    externalize_field(unit.result, cold, threshold);
}

/* Resolve a stored value: a descriptor is read back (and verified), ordinary
 * text is returned unchanged.  Failures come back as typed markers. */
std::string resolve_field(std::string_view value, const cyber::memory::SlabPayloadStore* cold) {
    if (cold == nullptr || !cyber::memory::SlabPayloadStore::is_descriptor(value)) {
        return std::string(value);
    }
    std::string out;
    std::string detail;
    (void)cold->get(value, out, detail);
    return out;
}

void resolve_unit(SolvedUnit& unit, const cyber::memory::SlabPayloadStore* cold) {
    if (cold == nullptr) return;
    unit.problem = resolve_field(unit.problem, cold);
    unit.approach = resolve_field(unit.approach, cold);
    unit.evidence = resolve_field(unit.evidence, cold);
    unit.result = resolve_field(unit.result, cold);
}

} // namespace

/* ---------------------------------------------------------------------------
 * Public helpers
 * ------------------------------------------------------------------------- */

const char* to_string(UnitState state) noexcept {
    switch (state) {
        case UnitState::Candidate: return "candidate";
        case UnitState::Verified: return "verified";
        case UnitState::Superseded: return "superseded";
        case UnitState::Quarantined: return "quarantined";
        case UnitState::Count: return "count";
    }
    return "unknown";
}

/* ---------------------------------------------------------------------------
 * Impl
 * ------------------------------------------------------------------------- */

struct UniversalMemory::Impl {
    sqlite3* db = nullptr;
    std::string path;
    /* True while a SessionBus absorption savepoint is open on this handle. */
    bool staged = false;
    /* FTS5 candidate index over solved_units_fts(body); maintained in C++ so
     * the index tokenizes exactly like the scorer (see fts_body). */
    bool fts_ready = false;
    /* Test-only differential switch: CYBER_UMEM_RECALL_MODE=linear at open
     * keeps the original full-table scan so a test can compare the indexed
     * answer against the brute-force one on the same store. */
    bool force_linear = false;
    /* Diagnostics only: which path the last recall took (atomic so a const
     * recall on a shared handle cannot race). */
    mutable std::atomic<RecallPath> last_path{RecallPath::Unknown};
    /* Plan 13 episodic-retrieval backend.  Default is the IVF/HNSW-like
     * matched control; a retired frontier mechanism is never selected. */
    cyber::modellab::Plan13MemorySelection episodic =
        cyber::modellab::plan13_select_memory_backend(
            cyber::modellab::Plan13MemoryUse::EpisodicRetrieval,
            cyber::modellab::Plan13MemoryBackend::IvfHnsw);
    /* HNSW ANN prefilter (MODEL: lexical feature hash), persisted beside the
     * store. It proposes candidates only; score_unit() disposes of them. */
    mutable std::unique_ptr<ann::HnswIndex> ann;
    /* U07: the persisted rowid map lives in an mmap-backed page slab (cold
     * storage), not a heap vector; see ColdRowidMap above. */
    mutable ColdRowidMap ann_rowids;
    mutable bool ann_attempted = false;
    mutable bool ann_dirty = true;
    /* U07 cold payload tier.  Null when CYBER_UMEM_COLD_TIER=off (the
     * historical inline path). */
    std::unique_ptr<cyber::memory::SlabPayloadStore> cold;
    std::size_t cold_threshold_bytes = kDefaultColdThreshold;

    /* Read one row and resolve every externalized field (digest-checked). */
    SolvedUnit read_unit_cold(sqlite3_stmt* s, int base = 0) const {
        SolvedUnit u = read_unit_at(s, base);
        resolve_unit(u, cold.get());
        return u;
    }

    void externalize(SolvedUnit& u) const {
        externalize_unit(u, cold.get(), cold_threshold_bytes);
    }

    std::string ann_path() const { return path + ".semantic.hnsw"; }
    std::string ann_map_path() const { return path + ".semantic.map"; }

    /* Rebuilds solved_units_fts from solved_units in one transaction.  Any
     * failure leaves fts_ready false, so recall uses the exact scan. */
    bool rebuild_fts(std::string& err) {
        if (!exec_sql(db, "DROP TABLE IF EXISTS solved_units_fts;", err) ||
            !exec_sql(db, "CREATE VIRTUAL TABLE solved_units_fts"
                          " USING fts5(body, tokenize='unicode61');",
                      err)) {
            return false;
        }
        Stmt read;
        std::string e;
        if (!prepare(db, (std::string("SELECT rowid, ") + kColumns +
                          " FROM solved_units ORDER BY rowid ASC").c_str(),
                     read, e)) {
            err = e;
            return false;
        }
        Stmt ins;
        if (!prepare(db, "INSERT INTO solved_units_fts(rowid, body) VALUES(?1, ?2)", ins, e)) {
            err = e;
            return false;
        }
        if (!exec_sql(db, "BEGIN IMMEDIATE;", err)) return false;
        const auto& api = Api::get();
        int rc = 0;
        while ((rc = api.step(read.get())) == SQLITE_ROW) {
            const int64_t rowid = api.column_int64(read.get(), 0);
            const SolvedUnit u = read_unit_cold(read.get(), 1);
            api.reset(ins.get());
            api.clear_bindings(ins.get());
            api.bind_int64(ins.get(), 1, rowid);
            bind_text(ins.get(), 2, fts_body(u));
            if (api.step(ins.get()) != SQLITE_DONE) {
                (void)exec_sql(db, "ROLLBACK;", e);
                err = "umem: fts rebuild insert failed";
                return false;
            }
        }
        if (rc != SQLITE_DONE) {
            (void)exec_sql(db, "ROLLBACK;", e);
            err = "umem: fts rebuild read failed";
            return false;
        }
        if (!exec_sql(db, "COMMIT;", err)) {
            (void)exec_sql(db, "ROLLBACK;", e);
            return false;
        }
        return true;
    }

    /* True when solved_units_fts is absent or already the current schema: a
     * content-storing table tokenized by unicode61 alone.  Older stores used
     * content='' (contentless), whose postings cannot be integrity-checked,
     * and stores from before the exactness fix used porter stemming, whose
     * empty stem for a token like "s" can hide a true match.  Both are
     * migrated by one rebuild. */
    bool fts_schema_current() {
        Stmt st;
        std::string e;
        if (!prepare(db,
                     "SELECT sql FROM sqlite_master WHERE type='table' AND name='solved_units_fts'",
                     st, e)) {
            return false;
        }
        const int rc = Api::get().step(st.get());
        if (rc == SQLITE_DONE) return true;
        if (rc != SQLITE_ROW) return false;
        const std::string sql = column_text(st.get(), 0);
        return sql.find("content=") == std::string::npos &&
               sql.find("porter") == std::string::npos;
    }

    /* FTS5's own consistency check: the inverted index must agree with the
     * stored document text.  Only available on a content-storing table. */
    bool fts_integrity_ok() {
        std::string e;
        return exec_sql(db, "INSERT INTO solved_units_fts(solved_units_fts)"
                            " VALUES('integrity-check');", e);
    }

    /* Every indexed body must equal fts_body() of the row it points at, so a
     * tampered document is caught as well as a damaged posting list. */
    bool fts_bodies_match(std::string& err) {
        Stmt indexed;
        Stmt stored;
        if (!prepare(db, "SELECT rowid, body FROM solved_units_fts ORDER BY rowid ASC", indexed,
                     err)) {
            return false;
        }
        if (!prepare(db,
                     (std::string("SELECT rowid, ") + kColumns +
                      " FROM solved_units ORDER BY rowid ASC").c_str(),
                     stored, err)) {
            return false;
        }
        const auto& api = Api::get();
        for (;;) {
            const int ri = api.step(indexed.get());
            const int rs = api.step(stored.get());
            if (ri == SQLITE_DONE && rs == SQLITE_DONE) return true;
            if (ri != SQLITE_ROW || rs != SQLITE_ROW) return false;
            if (api.column_int64(indexed.get(), 0) != api.column_int64(stored.get(), 0)) {
                return false;
            }
            if (column_text(indexed.get(), 1) != fts_body(read_unit_cold(stored.get(), 1))) {
                return false;
            }
        }
    }

    bool init_fts(std::string& err) {
        fts_ready = false;
        if (!fts_schema_current() &&
            !exec_sql(db, "DROP TABLE IF EXISTS solved_units_fts;", err)) {
            return false;
        }
        const char* const create =
            "CREATE VIRTUAL TABLE IF NOT EXISTS solved_units_fts"
            " USING fts5(body, tokenize='unicode61');";
        if (!exec_sql(db, create, err)) return false;
        const auto count_of = [this](const char* sql) -> int64_t {
            Stmt st;
            std::string e;
            if (!prepare(db, sql, st, e)) return -1;
            if (Api::get().step(st.get()) != SQLITE_ROW) return -1;
            return Api::get().column_int64(st.get(), 0);
        };
        const int64_t rows = count_of("SELECT COUNT(*) FROM solved_units");
        const int64_t indexed = count_of("SELECT COUNT(*) FROM solved_units_fts");
        /* Census: the indexed rowid multiset must equal the table's. */
        const int64_t phantoms =
            count_of("SELECT COUNT(*) FROM (SELECT rowid FROM solved_units_fts"
                     " EXCEPT SELECT rowid FROM solved_units)");
        const int64_t absent =
            count_of("SELECT COUNT(*) FROM (SELECT rowid FROM solved_units"
                     " EXCEPT SELECT rowid FROM solved_units_fts)");
        if (rows < 0 || indexed < 0 || phantoms < 0 || absent < 0) {
            /* The index is unreadable, not merely stale: try a hard rebuild.
             * If that also fails, fts_ready stays false and recall scans. */
            err = "umem: fts census failed";
            if (!rebuild_fts(err)) return false;
        } else if (rows != indexed || phantoms != 0 || absent != 0) {
            /* External writers (or a store written before the index existed)
             * made the index stale: rebuild once from the table. */
            if (!rebuild_fts(err)) return false;
        } else if (rows > 0 && (!fts_integrity_ok() || !fts_bodies_match(err))) {
            /* All rowids are present but the postings or the stored bodies are
             * damaged: rebuild rather than answer from a wrong index. */
            if (!rebuild_fts(err)) return false;
        }
        fts_ready = true;
        return true;
    }

    /* Adds one just-remembered row. A failure disables the fast path for this
     * handle (recall then falls back to the exact scan) rather than returning
     * a silently incomplete candidate set. */
    void fts_add(const SolvedUnit& u) {
        if (!fts_ready) return;
        Stmt st;
        std::string err;
        if (!prepare(db,
                     "INSERT INTO solved_units_fts(rowid, body)"
                     " SELECT rowid, ?2 FROM solved_units WHERE id = ?1",
                     st, err)) {
            fts_ready = false;
            return;
        }
        bind_text(st.get(), 1, u.id);
        bind_text(st.get(), 2, fts_body(u));
        if (Api::get().step(st.get()) != SQLITE_DONE) fts_ready = false;
    }

    /* Persisted evidence that the cold path ran: the slab's mapped bytes, the
     * mincore() resident bytes and the getrusage() fault delta, plus how many
     * bytes an eviction returned. Written when the map changed or was evicted,
     * so a read-only recall does not churn the file. */
    void write_cold_receipt(const ColdRowidMap& map, bool changed,
                            uint64_t resident_before_evict) const {
        if (!changed && map.released_bytes() == 0 && map.fallback_reason().empty()) return;
        const cyber::memory::MmapPageSlab::Stats stats = map.stats();
        std::ofstream out(path + ".cold-mmap.json", std::ios::binary | std::ios::trunc);
        if (!out) return;
        out << "{\"schema\":\"cyber.umem.cold-mmap.v1\""
            << ",\"backend\":\"" << (map.use_slab() ? "mmap-slab" : "heap-vector") << "\""
            << ",\"rowids\":" << map.size()
            << ",\"mapped_bytes\":" << map.mapped_bytes()
            << ",\"used_bytes\":" << map.used_bytes()
            << ",\"resident_bytes\":" << stats.resident_bytes
            << ",\"resident_pages\":" << stats.resident_pages
            << ",\"resident_measured\":" << (stats.resident_measured ? "true" : "false")
            << ",\"minor_faults_since_map\":" << stats.minor_faults_since_map
            << ",\"faults_measured\":" << (stats.faults_measured ? "true" : "false")
            << ",\"resident_before_evict\":" << resident_before_evict
            << ",\"released_bytes\":" << map.released_bytes()
            << ",\"fallback\":\"" << map.fallback_reason() << "\""
            << "}\n";
    }

    void ensure_ann() const {
        if (ann_attempted && !ann_dirty) return;
        ann_attempted = true;
        ann_dirty = false;
        /* Evict the previous cold map before rebuilding: MADV_DONTNEED returns
         * its resident pages to the OS instead of retaining heap capacity. */
        const uint64_t resident_before_evict =
            ann_rowids.empty() ? 0 : ann_rowids.stats().resident_bytes;
        ann_rowids.clear();
        auto idx = std::make_unique<ann::HnswIndex>(ann::HnswConfig{}, ann::Metric::Cosine);
        ColdRowidMap rowids;
        bool loaded = idx->load(ann_path());
        if (loaded) {
            std::ifstream in(ann_map_path());
            std::string line;
            bool map_ok = true;
            /* EOF ends getline() with failbit set, so the stream state after
             * the loop is not a validity test: track a parse failure instead. */
            while (std::getline(in, line)) {
                if (line.empty()) continue;
                try {
                    rowids.push_back(std::stoll(line));
                } catch (...) {
                    map_ok = false;
                    break;
                }
            }
            if (!map_ok || idx->dim() != kAnnDim || rowids.size() != idx->size()) loaded = false;
        }
        if (!loaded) {
            idx->clear();
            rowids.clear();
        }
        const int64_t last = rowids.empty() ? 0 : rowids.back();
        Stmt read;
        std::string err;
        if (!prepare(db, (std::string("SELECT rowid, ") + kColumns +
                          " FROM solved_units WHERE rowid > ?1 ORDER BY rowid ASC").c_str(),
                     read, err)) {
            ann.reset();
            ann_rowids.clear();
            return;
        }
        const auto& api = Api::get();
        api.bind_int64(read.get(), 1, last);
        bool changed = false;
        int rc = 0;
        while ((rc = api.step(read.get())) == SQLITE_ROW) {
            if (rowids.size() > 0xFFFFFFFFull) break; /* HNSW ids are uint32 */
            const int64_t rowid = api.column_int64(read.get(), 0);
            const SolvedUnit u = read_unit_cold(read.get(), 1);
            const std::vector<float> v = embed_unit(u);
            const uint32_t node_id = static_cast<uint32_t>(rowids.size());
            try {
                idx->insert(node_id, v.data(), v.size());
            } catch (...) {
                continue;
            }
            rowids.push_back(rowid);
            changed = true;
        }
        if (changed && idx->save(ann_path())) {
            std::ofstream out(ann_map_path(), std::ios::binary | std::ios::trunc);
            if (out) {
                for (const int64_t r : rowids) out << r << '\n';
            }
        }
        if (idx->size() > 0) {
            ann = std::move(idx);
            rowids.carry_released_from(ann_rowids);
            ann_rowids = std::move(rowids);
        } else {
            ann.reset();
            ann_rowids.clear();
        }
        write_cold_receipt(ann_rowids, changed, resident_before_evict);
    }
};

UniversalMemory::UniversalMemory() = default;
UniversalMemory::~UniversalMemory() { close(); }
UniversalMemory::UniversalMemory(UniversalMemory&&) noexcept = default;
UniversalMemory& UniversalMemory::operator=(UniversalMemory&&) noexcept = default;

void UniversalMemory::close() {
    if (impl_ && impl_->db) {
        if (impl_->staged) stage_rollback(); /* never commit a half absorption */
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
    impl_.reset();
}

/* Absorption staging (SessionBus::absorb_into): one savepoint per handle.  All
 * writes go through this connection, so rolling back to the savepoint also
 * drops the FTS postings remembered in the batch - the store is left exactly
 * as it was. */
bool UniversalMemory::stage_begin(std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return false;
    }
    if (impl_->staged) return true;
    if (!exec_sql(impl_->db, "SAVEPOINT umem_absorb;", err)) return false;
    impl_->staged = true;
    return true;
}

bool UniversalMemory::stage_commit(std::string& err) {
    err.clear();
    if (!is_open() || !impl_->staged) return true;
    if (!exec_sql(impl_->db, "RELEASE umem_absorb;", err)) return false;
    impl_->staged = false;
    return true;
}

void UniversalMemory::stage_rollback() noexcept {
    if (!is_open() || !impl_->staged) return;
    std::string ignored;
    (void)exec_sql(impl_->db, "ROLLBACK TO umem_absorb;", ignored);
    (void)exec_sql(impl_->db, "RELEASE umem_absorb;", ignored);
    impl_->staged = false;
}

bool UniversalMemory::is_open() const { return impl_ && impl_->db != nullptr; }

bool UniversalMemory::open(const std::string& path, std::string& err) {
    close();
    err.clear();

    const auto& api = Api::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(path.c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        err = std::string("umem: cannot open ") + path + ": " +
              (db ? std::string(api.errmsg(db)) : std::string("open failed"));
        if (db) api.close_v2(db);
        return false;
    }
    api.busy_timeout(db, 5000);

    auto impl = std::make_unique<Impl>();
    impl->db = db;
    impl->path = path;
    {
        /* Test-only differential switch: keeps the pre-index full scan so a
         * test can compare it with the indexed answer on the same store. */
        const char* mode = std::getenv("CYBER_UMEM_RECALL_MODE");
        impl->force_linear = mode != nullptr && std::string_view(mode) == "linear";
    }
    /* Cold payload tier: externalize large unit text beside the store.  The
     * slab directory is derived from the store path, so reopening the same
     * database finds the same descriptors. */
    if (cold_tier_enabled()) {
        cyber::memory::SlabPayloadStore::Config cold_config;
        const std::filesystem::path db_path(path);
        cold_config.root = (db_path.has_parent_path() ? db_path.parent_path() : std::filesystem::path(".")) /
                           "universal_memory_slabs";
        cold_config.evict = env_flag("CYBER_UMEM_COLD_EVICT", true);
        cold_config.evict_budget_bytes = env_size("CYBER_UMEM_COLD_BUDGET", kDefaultColdBudget);
        impl->cold_threshold_bytes = cold_threshold();
        impl->cold = std::make_unique<cyber::memory::SlabPayloadStore>(cold_config);
    }
    impl_ = std::move(impl);

    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, kSchema, err)) {
        close();
        return false;
    }
    /* FTS5 is optional at runtime: a libsqlite3 built without it leaves the
     * fast path unavailable (NODATA at the index, never a failed open); the
     * exact scan still answers every query. */
    std::string fts_err;
    (void)impl_->init_fts(fts_err);
    return true;
}

std::string UniversalMemory::remember(const SolvedUnit& in, std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return {};
    }
    if (normalize(in.problem).empty() || normalize(in.approach).empty()) {
        err = "umem: remember requires a non-empty problem and approach";
        return {};
    }

    const std::string id = semantic_id(in.problem, in.approach);

    /* Dedupe on the semantic id: one row per solved unit, globally. */
    {
        const auto& api = Api::get();
        Stmt sel;
        if (!prepare(impl_->db, "SELECT id FROM solved_units WHERE id = ?1", sel, err)) return {};
        bind_text(sel.get(), 1, id);
        const int rc = api.step(sel.get());
        if (rc == SQLITE_ROW) return column_text(sel.get(), 0);
        if (rc != SQLITE_DONE) {
            err = std::string("umem: dedupe lookup failed: ") + api.errmsg(impl_->db);
            return {};
        }
    }

    SolvedUnit u = in;
    u.id = id;
    if (u.project.empty()) u.project = "unknown";
    if (u.state != UnitState::Candidate && u.state != UnitState::Verified) {
        u.state = UnitState::Candidate;
    }
    if (u.state == UnitState::Verified && u.evidence.empty()) {
        u.state = UnitState::Candidate;
    }
    u.superseded_by.clear();
    u.reuse_count = 0;
    if (u.created_ns == 0) u.created_ns = cyber::core::now_ns();
    u.sha256 = content_sha(u);

    const auto& api = Api::get();
    Stmt ins;
    if (!prepare(impl_->db,
                 "INSERT INTO solved_units (id, project, problem, approach, evidence, result,"
                 " tags, state, superseded_by, created_ns, reuse_count, sha256, note)"
                 " VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'')",
                 ins, err)) {
        return {};
    }
    /* The row keeps the hot index (id, lengths, descriptors); the cold bytes
     * go to the slab.  u itself stays intact for the FTS posting below. */
    SolvedUnit stored = u;
    impl_->externalize(stored);
    bind_text(ins.get(), 1, stored.id);
    bind_text(ins.get(), 2, stored.project);
    bind_text(ins.get(), 3, stored.problem);
    bind_text(ins.get(), 4, stored.approach);
    bind_text(ins.get(), 5, stored.evidence);
    bind_text(ins.get(), 6, stored.result);
    bind_text(ins.get(), 7, encode_tags(stored.tags));
    api.bind_int(ins.get(), 8, static_cast<int>(stored.state));
    bind_text(ins.get(), 9, stored.superseded_by);
    api.bind_int64(ins.get(), 10, static_cast<int64_t>(stored.created_ns));
    api.bind_int64(ins.get(), 11, static_cast<int64_t>(stored.reuse_count));
    bind_text(ins.get(), 12, stored.sha256);
    if (api.step(ins.get()) != SQLITE_DONE) {
        err = std::string("umem: insert failed: ") + api.errmsg(impl_->db);
        return {};
    }
    impl_->fts_add(u);
    impl_->ann_dirty = true;
    return id;
}

bool UniversalMemory::promote(const std::string& id, const std::string& evidence,
                              std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return false;
    }
    if (evidence.empty()) {
        err = "umem: promotion requires non-empty evidence";
        return false;
    }
    SolvedUnit u;
    std::string note;
    if (!load_unit(impl_->db, id, u, note, err, impl_->cold.get())) return false;
    if (u.state == UnitState::Verified) {
        if (u.evidence == evidence) return true;
        err = "umem: unit " + id + " is already verified with different evidence";
        return false;
    }
    if (u.state != UnitState::Candidate) {
        err = std::string("umem: only Candidate units can be promoted; ") + id + " is " +
              to_string(u.state);
        return false;
    }
    u.evidence = evidence;
    u.state = UnitState::Verified;
    u.sha256 = content_sha(u);
    return update_unit(impl_->db, u, note, err, impl_->cold.get(),
                       impl_->cold_threshold_bytes);
}

bool UniversalMemory::supersede(const std::string& id, const std::string& by_id,
                                std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return false;
    }
    if (id == by_id) {
        err = "umem: a unit cannot supersede itself";
        return false;
    }
    SolvedUnit target;
    SolvedUnit by;
    std::string target_note;
    std::string by_note;
    if (!load_unit(impl_->db, id, target, target_note, err, impl_->cold.get())) return false;
    if (!load_unit(impl_->db, by_id, by, by_note, err, impl_->cold.get())) return false;
    if (by.state == UnitState::Quarantined) {
        err = "umem: a quarantined unit cannot supersede another";
        return false;
    }
    if (target.state == UnitState::Quarantined) {
        err = "umem: a quarantined unit cannot be superseded";
        return false;
    }
    if (target.state == UnitState::Superseded) {
        if (target.superseded_by == by_id) return true;
        err = "umem: unit " + id + " is already superseded by " + target.superseded_by;
        return false;
    }
    target.state = UnitState::Superseded;
    target.superseded_by = by_id;
    target.sha256 = content_sha(target);
    return update_unit(impl_->db, target, target_note, err, impl_->cold.get(),
                       impl_->cold_threshold_bytes);
}

bool UniversalMemory::quarantine(const std::string& id, const std::string& reason,
                                 std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return false;
    }
    SolvedUnit u;
    std::string note;
    if (!load_unit(impl_->db, id, u, note, err, impl_->cold.get())) return false;
    u.state = UnitState::Quarantined;
    u.superseded_by.clear();
    u.sha256 = content_sha(u);
    return update_unit(impl_->db, u, reason, err, impl_->cold.get(),
                       impl_->cold_threshold_bytes);
}

std::vector<SolvedUnit> UniversalMemory::recall(const std::string& problem_query, std::size_t k,
                                                bool include_superseded) const {
    std::vector<SolvedUnit> out;
    if (!is_open()) return out;
    if (k == 0) {
        impl_->last_path.store(RecallPath::Unknown, std::memory_order_relaxed);
        return out;
    }

    const auto& api = Api::get();
    std::string err;
    const std::set<std::string> q = token_set(problem_query);
    const std::string state_filter = include_superseded ? std::string(" state != 3")
                                                       : std::string(" state != 3 AND state != 2");

    /* Empty query: no lexical work, so SQL ordering (documented state weight
     * then id) and the k bound are already the exact answer.  The legacy
     * differential path skips this shortcut and ranks the scan instead. */
    if (q.empty() && !impl_->force_linear) {
        Stmt stmt;
        const std::string sql = std::string("SELECT ") + kColumns + " FROM solved_units WHERE" +
                                state_filter +
                                " ORDER BY CASE state WHEN 1 THEN 2 WHEN 0 THEN 0 ELSE -2 END"
                                " DESC, id ASC LIMIT ?1";
        if (!prepare(impl_->db, sql.c_str(), stmt, err)) return out;
        api.bind_int64(stmt.get(), 1, static_cast<int64_t>(k));
        while (api.step(stmt.get()) == SQLITE_ROW) out.push_back(impl_->read_unit_cold(stmt.get()));
        impl_->last_path.store(RecallPath::Indexed, std::memory_order_relaxed);
        return out;
    }

    std::map<std::string, Scored> scored;
    const bool legacy = impl_->force_linear;
    /* True only when the lexical leg ran to completion, i.e. its candidate set
     * is a proven superset of every true match.  The ANN leg never sets it. */
    bool lexical_leg_exact = false;

    /* Fast path 1: FTS5.  An OR over the query tokens is a superset of every
     * row with overlap + tag_match > 0, so the exact scorer below still sees
     * every true match.  Tokens are quoted so FTS operators (AND/OR/NOT/NEAR)
     * are searched as words, never parsed as syntax. */
    if (!legacy && impl_->fts_ready) {
        std::string match;
        for (const auto& t : q) {
            if (!match.empty()) match += " OR ";
            match += '"';
            match += t;
            match += '"';
        }
        Stmt stmt;
        const std::string sql =
            std::string("SELECT ") + kColumns + " FROM solved_units WHERE" + state_filter +
            " AND rowid IN (SELECT rowid FROM solved_units_fts"
            " WHERE solved_units_fts MATCH ?1)";
        if (prepare(impl_->db, sql.c_str(), stmt, err)) {
            bind_text(stmt.get(), 1, match);
            int rc = 0;
            while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
                score_unit(impl_->read_unit_cold(stmt.get()), q, scored);
            }
            lexical_leg_exact = rc == SQLITE_DONE;
        }
    }

    /* Fast path 2: HNSW ANN prefilter for large stores.  It only proposes
     * rows; score_unit() is the judge, so an approximate neighbour can never
     * admit a row the documented formula rejects.  It runs only beside a
     * complete lexical leg: on its own an ANN miss is indistinguishable from
     * absence, so it must never be treated as a complete candidate set. */
    /* The Plan 13 record is the authority on the episodic-retrieval backend:
     * the ANN prefilter is the IVF/HNSW-like matched control and runs only
     * while that control is the selected backend.  A forced retired mechanism
     * is RED and selects nothing, so the prefilter is skipped and the exact
     * lexical leg still answers.  This can never change the returned set: the
     * ANN leg only proposes candidates that score_unit() judges. */
    const bool ann_backend_admitted =
        impl_->episodic.selected == cyber::modellab::Plan13MemoryBackend::IvfHnsw &&
        !impl_->episodic.cutwire_red;
    if (lexical_leg_exact && ann_backend_admitted) {
        impl_->ensure_ann();
        if (impl_->ann && impl_->ann->size() >= kAnnSelectionThreshold &&
            impl_->ann->dim() == kAnnDim) {
            const std::vector<float> qv = embed_query(q);
            const std::size_t want = std::max<std::size_t>(k * 8, 64);
            std::vector<std::pair<uint32_t, float>> raw;
            try {
                raw = impl_->ann->search(qv.data(), qv.size(), want);
            } catch (...) {
                raw.clear();
            }
            for (const auto& neighbour : raw) {
                const uint32_t ann_id = neighbour.first;
                if (ann_id >= impl_->ann_rowids.size()) continue;
                Stmt stmt;
                const std::string sql =
                    std::string("SELECT ") + kColumns + " FROM solved_units WHERE rowid = ?1 AND" +
                    state_filter;
                if (!prepare(impl_->db, sql.c_str(), stmt, err)) break;
                api.bind_int64(stmt.get(), 1, impl_->ann_rowids[ann_id]);
                if (api.step(stmt.get()) == SQLITE_ROW) {
                    score_unit(impl_->read_unit_cold(stmt.get()), q, scored);
                }
            }
        }
    }

    {
        RecallPath path = RecallPath::Indexed;
        if (legacy) {
            path = RecallPath::LinearForced;
        } else if (!lexical_leg_exact) {
            path = impl_->fts_ready ? RecallPath::LinearFtsError
                                   : RecallPath::LinearFtsUnavailable;
        }
        impl_->last_path.store(path, std::memory_order_relaxed);
    }

    /* Exact path: the legacy full-table scan.  It runs for the differential
     * flag, when FTS5 is unavailable, and whenever the lexical leg errors or
     * is incomplete - a partial index is never trusted as the answer. */
    if (!lexical_leg_exact) {
        Stmt stmt;
        const std::string sql =
            std::string("SELECT ") + kColumns + " FROM solved_units WHERE" + state_filter +
            " ORDER BY id ASC";
        if (!prepare(impl_->db, sql.c_str(), stmt, err)) return out;
        int rc = 0;
        while ((rc = api.step(stmt.get())) == SQLITE_ROW) {
            score_unit(impl_->read_unit_cold(stmt.get()), q, scored);
        }
        if (rc != SQLITE_DONE) return out;
    }

    std::vector<Scored> ranked;
    ranked.reserve(scored.size());
    for (auto& entry : scored) ranked.push_back(std::move(entry.second));
    std::sort(ranked.begin(), ranked.end(), [](const Scored& a, const Scored& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.unit.id < b.unit.id;
    });
    const std::size_t n = std::min(k, ranked.size());
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) out.push_back(std::move(ranked[i].unit));
    return out;
}

RecallPath UniversalMemory::last_recall_path() const noexcept {
    if (!impl_) return RecallPath::Unknown;
    return impl_->last_path.load(std::memory_order_relaxed);
}

cyber::modellab::Plan13MemorySelection UniversalMemory::set_episodic_backend(
    cyber::modellab::Plan13MemoryBackend requested, bool force_frontier) {
    namespace ml = cyber::modellab;
    const ml::Plan13MemorySelection selection = ml::plan13_select_memory_backend(
        ml::Plan13MemoryUse::EpisodicRetrieval, requested, force_frontier);
    if (impl_) impl_->episodic = selection;
    return selection;
}

cyber::modellab::Plan13MemorySelection UniversalMemory::episodic_backend() const {
    if (impl_) return impl_->episodic;
    return cyber::modellab::plan13_select_memory_backend(
        cyber::modellab::Plan13MemoryUse::EpisodicRetrieval,
        cyber::modellab::Plan13MemoryBackend::IvfHnsw);
}

bool UniversalMemory::touch(const std::string& id) {
    if (!is_open()) return false;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "UPDATE solved_units SET reuse_count = reuse_count + 1 WHERE id = ?1", stmt,
                 err)) {
        return false;
    }
    bind_text(stmt.get(), 1, id);
    if (api.step(stmt.get()) != SQLITE_DONE) return false;
    return api.changes(impl_->db) > 0;
}

std::size_t UniversalMemory::count(UnitState state) const {
    if (!is_open()) return 0;
    if (static_cast<int>(state) > static_cast<int>(UnitState::Count)) return 0;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    const bool total = state == UnitState::Count;
    const char* sql = total ? "SELECT COUNT(*) FROM solved_units"
                            : "SELECT COUNT(*) FROM solved_units WHERE state = ?1";
    if (!prepare(impl_->db, sql, stmt, err)) return 0;
    if (!total) api.bind_int(stmt.get(), 1, static_cast<int>(state));
    if (api.step(stmt.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(api.column_int64(stmt.get(), 0));
}

std::map<std::string, std::size_t> UniversalMemory::per_project() const {
    std::map<std::string, std::size_t> out;
    if (!is_open()) return out;
    const auto& api = Api::get();
    std::string err;
    Stmt stmt;
    if (!prepare(impl_->db,
                 "SELECT project, COUNT(*) FROM solved_units GROUP BY project ORDER BY project ASC",
                 stmt, err)) {
        return out;
    }
    int rc = api.step(stmt.get());
    while (rc == SQLITE_ROW) {
        out[column_text(stmt.get(), 0)] =
            static_cast<std::size_t>(api.column_int64(stmt.get(), 1));
        rc = api.step(stmt.get());
    }
    return out;
}

bool UniversalMemory::export_markdown(const std::string& project_or_all,
                                      const std::string& path, std::string& err) const {
    err.clear();
    if (!is_open()) {
        err = "umem: store is not open";
        return false;
    }
    const bool all = project_or_all.empty() || project_or_all == "all" ||
                     project_or_all == "*";
    const auto& api = Api::get();
    Stmt stmt;
    const std::string sql = std::string("SELECT ") + kColumns +
                            " FROM solved_units WHERE state IN (0,1)" +
                            (all ? "" : " AND project = ?1") +
                            " ORDER BY project ASC, state DESC, id ASC";
    if (!prepare(impl_->db, sql.c_str(), stmt, err)) return false;
    if (!all) bind_text(stmt.get(), 1, project_or_all);

    std::vector<SolvedUnit> rows;
    int rc = api.step(stmt.get());
    while (rc == SQLITE_ROW) {
        rows.push_back(impl_->read_unit_cold(stmt.get()));
        rc = api.step(stmt.get());
    }
    if (rc != SQLITE_DONE) {
        err = std::string("umem: export query failed: ") + api.errmsg(impl_->db);
        return false;
    }

    std::ofstream out(path, std::ios::out | std::ios::trunc);
    if (!out) {
        err = "umem: cannot write " + path;
        return false;
    }
    out << "# Universal Memory\n\n";
    out << "Project filter: " << (all ? "all" : project_or_all) << "\n\n";
    out << "Current units: " << rows.size()
        << " (superseded and quarantined rows are redacted)\n";
    std::string current_project;
    for (const auto& u : rows) {
        if (u.project != current_project) {
            current_project = u.project;
            out << "\n## " << current_project << "\n";
        }
        out << "\n### [" << to_string(u.state) << "] " << one_line(u.problem) << "\n";
        out << "- id: `" << u.id << "`\n";
        if (!u.tags.empty()) {
            out << "- tags:";
            for (std::size_t i = 0; i < u.tags.size(); ++i) {
                out << (i ? ", " : " ") << u.tags[i];
            }
            out << "\n";
        }
        out << "- approach: " << one_line(u.approach) << "\n";
        out << "- result: " << one_line(u.result) << "\n";
        if (u.state == UnitState::Verified) {
            out << "- evidence: " << one_line(u.evidence) << "\n";
        } else {
            out << "- evidence: (unverified; redacted)\n";
        }
        out << "- reuse: " << u.reuse_count << "\n";
    }
    out.flush();
    if (!out) {
        err = "umem: write failed for " + path;
        return false;
    }
    return true;
}

/* ---------------------------------------------------------------------------
 * MemorySink: the production caller of remember()
 * ------------------------------------------------------------------------- */

MemorySink::MemorySink(UniversalMemory& memory) noexcept : memory_(&memory) {}

bool MemorySink::is_ready() const noexcept {
    return memory_ != nullptr && memory_->is_open();
}

MemoryWrite MemorySink::record_cycle(const CycleRecord& cycle, std::string& err) {
    err.clear();
    MemoryWrite write;
    if (!is_ready()) {
        err = "umem: memory sink is not open";
        return write;
    }
    const std::string target = cycle.target.empty() ? std::string("unspecified") : cycle.target;
    const std::string project = cycle.project.empty() ? std::string("unknown") : cycle.project;

    SolvedUnit unit;
    unit.project = project;
    unit.problem = "cycle " + target;
    unit.tags = {"cycle", "project:" + project, "shared"};
    unit.created_ns = cycle.created_ns;

    std::string evidence;
    if (cycle.sealed) {
        unit.tags.push_back("outcome:sealed");
        unit.approach = "sealed;receipt=" + cycle.receipt_sha;
        unit.result = "sealed";
        if (cycle.receipt_sha.empty()) {
            /* No claim without a receipt. */
            unit.evidence = "sealed;NODATA:no-receipt-sha";
            unit.state = UnitState::Candidate;
        } else {
            evidence = "sealed;receipt_sha=" + cycle.receipt_sha;
            unit.evidence = evidence;
            unit.state = UnitState::Verified;
        }
    } else {
        const std::string reason = cycle.reason.empty() ? std::string("unspecified") : cycle.reason;
        unit.tags.push_back("outcome:refused");
        unit.approach = "refused;reason=" + reason;
        unit.result = reason;
        unit.evidence = "verdict=REFUSED;reason=" + reason;
        unit.state = UnitState::Candidate;
    }

    write.id = memory_->remember(unit, err);
    if (write.id.empty()) return write;
    if (!evidence.empty()) {
        /* Idempotent when already Verified; false if the row was superseded
         * or quarantined in the meantime. */
        write.verified = memory_->promote(write.id, evidence, err);
    }
    return write;
}

MemoryWrite MemorySink::record_artifact(const ResearchRecord& artifact, std::string& err) {
    err.clear();
    MemoryWrite write;
    if (!is_ready()) {
        err = "umem: memory sink is not open";
        return write;
    }
    if (artifact.question_id.empty() || artifact.hypothesis_id.empty()) {
        err = "umem: artifact requires a question and hypothesis id";
        return write;
    }

    const std::string project = artifact.project.empty() ? std::string("unknown") : artifact.project;
    const std::string question =
        artifact.question_text.empty() ? artifact.question_id : artifact.question_text;
    const std::string hypothesis =
        artifact.hypothesis_title.empty() ? artifact.hypothesis_id : artifact.hypothesis_title;
    SolvedUnit unit;
    unit.project = project;
    unit.problem = question + " :: " + hypothesis;
    unit.approach = artifact.method.empty() ? std::string("NODATA:no-method") : artifact.method;
    unit.result = artifact.result;
    unit.tags = {"research", "project:" + project, "question:" + artifact.question_id,
                 "hypothesis:" + artifact.hypothesis_id, "verdict:" + artifact.verdict};
    if (artifact.shared) unit.tags.push_back("shared");

    std::string evidence;
    if (artifact.verdict == "SUPPORTED") {
        evidence = "verdict=SUPPORTED";
        if (!artifact.sha256.empty()) evidence += ";receipt_sha=" + artifact.sha256;
        if (!artifact.evidence.empty()) evidence += ";" + artifact.evidence;
    } else {
        evidence = "verdict=" + artifact.verdict + ";reason=" + artifact.result;
        if (!artifact.evidence.empty()) evidence += ";" + artifact.evidence;
        if (artifact.verdict == "REFUTED") unit.tags.push_back("do-not-repeat");
    }
    unit.evidence = evidence;
    unit.state = UnitState::Candidate;

    write.id = memory_->remember(unit, err);
    if (write.id.empty()) return write;
    if (artifact.verdict == "SUPPORTED" && !artifact.sha256.empty()) {
        write.verified = memory_->promote(write.id, evidence, err);
    }
    return write;
}

std::vector<SolvedUnit> MemorySink::recall(const std::string& query, std::size_t k) const {
    if (!is_ready()) return {};
    return memory_->recall(query, k);
}

} // namespace cyber::umem
