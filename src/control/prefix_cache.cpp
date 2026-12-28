#include "cyber/prefix_cache.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

using cyber::sqlite::Api;

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&)            = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s       = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

bool exec_sql(sqlite3* db, const char* sql, std::string& err) {
    const auto& api = Api::get();
    char*       msg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &msg) != SQLITE_OK) {
        err = msg ? std::string(msg)
                  : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (msg) api.free(msg);
        return false;
    }
    if (msg) api.free(msg);
    return true;
}

bool prepare(sqlite3* db, const char* sql, Stmt& out, std::string& err) {
    const auto&   api = Api::get();
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK || raw == nullptr) {
        err = db ? std::string(api.errmsg(db)) : std::string("sqlite prepare failed");
        if (raw) api.finalize(raw);
        return false;
    }
    out = Stmt(raw);
    return true;
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto&          api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

/* ---------------------------------------------------------------------------
 * Volatile-free prefix identity (CW_PREFIX_CACHE_INVARIANCE)
 *
 * Folded from the BrainFog compiler's volatile-field stripping: any field
 * value changes every tick is stripped from the T0 system/MAG prefix before
 * it is hashed, so the local KV prefix cache stays hot across ticks instead
 * of being invalidated by telemetry that is not part of the prompt's meaning.
 * ------------------------------------------------------------------------- */

constexpr std::array<std::string_view, 8> kPrefixVolatileKeys = {
    "age_ms", "disk_free_gib", "local_hour_24", "active_slots",
    "daemon_pid", "rss_mib", "gpu_temp_c", "wall_ts_iso"};

bool ident_char(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

bool is_json_space(char c) noexcept { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

/* End index (exclusive) of one JSON value starting at pos. Best effort: an
 * unterminated value runs to the end of the text (the text is only hashed,
 * never parsed, so over-stripping an already-invalid prefix is harmless). */
std::size_t json_value_end(std::string_view text, std::size_t pos) noexcept {
    if (pos >= text.size()) return pos;
    const char first = text[pos];
    if (first == '"') {
        for (std::size_t i = pos + 1; i < text.size(); ++i) {
            if (text[i] == '\\') { ++i; continue; }
            if (text[i] == '"') return i + 1;
        }
        return text.size();
    }
    if (first == '{' || first == '[') {
        int  depth  = 0;
        bool in_str = false;
        for (std::size_t i = pos; i < text.size(); ++i) {
            const char c = text[i];
            if (in_str) {
                if (c == '\\') { ++i; continue; }
                if (c == '"') in_str = false;
                continue;
            }
            if (c == '"') { in_str = true; continue; }
            if (c == '{' || c == '[') ++depth;
            else if ((c == '}' || c == ']') && --depth == 0) return i + 1;
        }
        return text.size();
    }
    std::size_t i = pos;
    while (i < text.size() && text[i] != ',' && text[i] != '}' && text[i] != ']' &&
           !is_json_space(text[i])) {
        ++i;
    }
    return i;
}

/* Replaces the VALUE of every volatile key with a fixed mask, in the three
 * shapes the harness emits: JSON member `"key": value`, `key=value`, and
 * `key: value`. Keys are matched on word boundaries; the mask contains no
 * volatile key, so stripping is idempotent. `out` must not alias `text`; it
 * keeps its capacity across calls. */
void strip_volatile_into(std::string_view text, std::string& out) {
    out.assign(text.data(), text.size());
    constexpr std::string_view kJsonMask  = "\"<volatile>\"";
    constexpr std::string_view kPlainMask = "<volatile>";
    for (const std::string_view key : kPrefixVolatileKeys) {
        const std::string k(key);
        const std::string quoted = "\"" + k + "\"";
        for (std::size_t from = 0;
             (from = out.find(quoted, from)) != std::string::npos;) {
            std::size_t p = from + quoted.size();
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t')) ++p;
            if (p >= out.size() || out[p] != ':') { from = p; continue; }
            ++p;
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t')) ++p;
            const std::size_t end = json_value_end(out, p);
            out.replace(p, end - p, kJsonMask);
            from = p + kJsonMask.size();
        }
        for (std::size_t from = 0; from < out.size();) {
            const std::size_t at = out.find(k, from);
            if (at == std::string::npos) break;
            from = at + k.size();
            if (at > 0 && ident_char(out[at - 1])) continue;
            std::size_t p = at + k.size();
            if (p < out.size() && ident_char(out[p])) continue;
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t')) ++p;
            if (p >= out.size() || (out[p] != '=' && out[p] != ':')) continue;
            ++p;
            while (p < out.size() && (out[p] == ' ' || out[p] == '\t')) ++p;
            std::size_t end = p;
            while (end < out.size() && out[end] != ',' && out[end] != ';' &&
                   out[end] != '\n' && out[end] != '\r' && out[end] != ' ' &&
                   out[end] != '\t' && out[end] != '}' && out[end] != ']') {
                ++end;
            }
            out.replace(p, end - p, kPlainMask);
            from = p + kPlainMask.size();
        }
    }
}

std::string strip_volatile(std::string_view text) {
    std::string out;
    strip_volatile_into(text, out);
    return out;
}

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS prefix_entries("
    " provider TEXT NOT NULL,"
    " model TEXT NOT NULL,"
    " system_sha TEXT NOT NULL,"
    " tools_sha TEXT NOT NULL,"
    " prompt_sha TEXT NOT NULL,"
    " system_tokens INTEGER NOT NULL,"
    " tools_tokens INTEGER NOT NULL,"
    " last_used INTEGER NOT NULL,"
    " PRIMARY KEY(provider, model, system_sha, tools_sha));"
    "CREATE INDEX IF NOT EXISTS prefix_entries_lru ON prefix_entries(last_used);"
    "CREATE INDEX IF NOT EXISTS prefix_entries_prompt"
    " ON prefix_entries(provider, model, prompt_sha);";

constexpr const char* kEntryColumns =
    "provider, model, system_sha, tools_sha, prompt_sha, system_tokens,"
    " tools_tokens, last_used";

PrefixEntry read_entry(sqlite3_stmt* st) {
    const auto& api = Api::get();
    PrefixEntry e;
    e.key.provider    = column_text(st, 0);
    e.key.model       = column_text(st, 1);
    e.key.system_sha  = column_text(st, 2);
    e.key.tools_sha   = column_text(st, 3);
    e.prompt_sha      = column_text(st, 4);
    e.system_tokens   = static_cast<uint64_t>(api.column_int64(st, 5));
    e.tools_tokens    = static_cast<uint64_t>(api.column_int64(st, 6));
    e.last_used       = static_cast<uint64_t>(api.column_int64(st, 7));
    return e;
}

} // namespace

/* ------------------------------------------------------------------------- */

namespace {

/* Identity components are separated by '|', so a literal '|' or '\' inside a
 * component must be escaped or two different keys could serialize to one
 * identity string. */
void append_identity_part(std::string& out, std::string_view part) {
    out.reserve(out.size() + part.size());
    for (const char c : part) {
        if (c == '\\' || c == '|') out.push_back('\\');
        out.push_back(c);
    }
}

} // namespace

std::string PrefixKey::identity() const {
    std::string out;
    out.reserve(provider.size() + model.size() + system_sha.size() + tools_sha.size() + 8);
    append_identity_part(out, provider);
    out += '|';
    append_identity_part(out, model);
    out += '|';
    append_identity_part(out, system_sha);
    out += '|';
    append_identity_part(out, tools_sha);
    return out;
}

double PrefixPlan::reuse_ratio() const {
    const uint64_t total = reuse_tokens + new_tokens;
    if (total == 0) return 0.0;
    return static_cast<double>(reuse_tokens) / static_cast<double>(total);
}

/* Volatile-free prefix text: every kPrefixVolatileKeys value is masked, so
 * two ticks that differ only in telemetry produce identical bytes. */
std::string strip_prefix_volatile(std::string_view text) { return strip_volatile(text); }

void strip_prefix_volatile(std::string_view text, std::string& out) {
    strip_volatile_into(text, out);
}

/* The PrefixCache identity of a T0 prefix: SHA-256 over the volatile-free
 * text. Stable across ticks by construction. */
std::string stable_prefix_sha256(std::string_view text) {
    return cyber::core::sha256_hex(strip_volatile(text));
}

void stable_prefix_sha256_of_stripped(std::string_view stripped, std::string& out) {
    const cyber::core::Sha256Digest digest =
        cyber::core::sha256_scalar(stripped.data(), stripped.size());
    constexpr char kHex[] = "0123456789abcdef";
    out.resize(digest.size() * 2);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        out[2 * i]     = kHex[digest[i] >> 4];
        out[2 * i + 1] = kHex[digest[i] & 0x0F];
    }
}

/* ------------------------------------------------------------------------- */

struct PrefixCache::Impl {
    sqlite3*    db       = nullptr;
    std::string path;
    std::size_t capacity = 8;
    uint64_t    clock    = 0;
    std::size_t evictions = 0;

    /* Plan 13 KV-eviction backend.  The default is the classical LRU matched
     * control; no frontier mechanism is ever selected by this build. */
    cyber::modellab::Plan13MemorySelection eviction =
        cyber::modellab::plan13_select_memory_backend(
            cyber::modellab::Plan13MemoryUse::KvEviction,
            cyber::modellab::Plan13MemoryBackend::Lru);

    /* The single LRU eviction step shared by set_capacity() and warm().  The
     * Plan 13 record is the authority on which backend may evict: a retired
     * frontier mechanism is never selected, and a corrupted record naming
     * Hopfield fails closed instead of quietly running it. */
    bool evict_one_lru(std::string& err) {
        if (eviction.selected == cyber::modellab::Plan13MemoryBackend::Hopfield) {
            err = "RED:CW_A13_HOPFIELD_FREE_LUNCH";
            return false;
        }
        Stmt del;
        if (!prepare(db,
                     "DELETE FROM prefix_entries WHERE rowid = ("
                     " SELECT rowid FROM prefix_entries ORDER BY last_used ASC, provider ASC,"
                     " model ASC, system_sha ASC, tools_sha ASC LIMIT 1)",
                     del, err)) {
            return false;
        }
        if (Api::get().step(del.get()) != SQLITE_DONE) {
            err = std::string("prefix_cache: eviction failed: ") + Api::get().errmsg(db);
            return false;
        }
        ++evictions;
        return true;
    }
};

PrefixCache::PrefixCache() = default;
PrefixCache::~PrefixCache() { close(); }
PrefixCache::PrefixCache(PrefixCache&&) noexcept = default;
PrefixCache& PrefixCache::operator=(PrefixCache&&) noexcept = default;

void PrefixCache::close() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
    impl_.reset();
}

bool PrefixCache::is_open() const { return impl_ && impl_->db != nullptr; }

bool PrefixCache::open(const std::string& path, std::string& err) {
    close();
    err.clear();

    const auto& api = Api::get();
    sqlite3*    db  = nullptr;
    const int   rc  = api.open_v2(
        path.c_str(), &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        err = std::string("prefix_cache: cannot open ") + path + ": " +
              (db ? std::string(api.errmsg(db)) : std::string("open failed"));
        if (db) api.close_v2(db);
        return false;
    }
    api.busy_timeout(db, 5000);

    auto impl   = std::make_unique<Impl>();
    impl->db    = db;
    impl->path  = path;
    impl_       = std::move(impl);

    if (!exec_sql(db, "PRAGMA journal_mode=WAL;", err) ||
        !exec_sql(db, "PRAGMA synchronous=FULL;", err) ||
        !exec_sql(db, kSchema, err)) {
        close();
        return false;
    }

    /* Resume the LRU clock above anything persisted so a reopen never
     * reuses an old tick. */
    Stmt st;
    if (prepare(db, "SELECT COALESCE(MAX(last_used),0) FROM prefix_entries", st, err)) {
        if (api.step(st.get()) == SQLITE_ROW) {
            impl_->clock = static_cast<uint64_t>(api.column_int64(st.get(), 0));
        }
    }
    return true;
}

void PrefixCache::set_capacity(std::size_t capacity) {
    if (!impl_) return;
    impl_->capacity = capacity;
    if (impl_->db == nullptr) return;
    std::string err;
    while (size() > impl_->capacity) {
        if (!impl_->evict_one_lru(err)) return;
    }
}

std::size_t PrefixCache::capacity() const { return impl_ ? impl_->capacity : 0; }

std::size_t PrefixCache::size() const {
    if (!is_open()) return 0;
    std::string err;
    Stmt        st;
    if (!prepare(impl_->db, "SELECT COUNT(*) FROM prefix_entries", st, err)) return 0;
    if (Api::get().step(st.get()) != SQLITE_ROW) return 0;
    return static_cast<std::size_t>(Api::get().column_int64(st.get(), 0));
}

bool PrefixCache::warm(const PrefixKey& key,
                       uint64_t         system_tokens,
                       uint64_t         tools_tokens,
                       const std::string& prompt_sha,
                       std::string& err) {
    err.clear();
    if (!is_open()) {
        err = "prefix_cache: store is not open";
        return false;
    }
    const auto& api = Api::get();
    const uint64_t tick = ++impl_->clock;

    if (!exec_sql(impl_->db, "BEGIN IMMEDIATE;", err)) return false;

    Stmt st;
    if (!prepare(impl_->db,
                 "INSERT INTO prefix_entries("
                 " provider, model, system_sha, tools_sha, prompt_sha, system_tokens,"
                 " tools_tokens, last_used) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)"
                 " ON CONFLICT(provider, model, system_sha, tools_sha) DO UPDATE SET"
                 " prompt_sha = excluded.prompt_sha,"
                 " system_tokens = excluded.system_tokens,"
                 " tools_tokens = excluded.tools_tokens,"
                 " last_used = excluded.last_used;",
                 st, err)) {
        exec_sql(impl_->db, "ROLLBACK;", err);
        return false;
    }
    bind_text(st.get(), 1, key.provider);
    bind_text(st.get(), 2, key.model);
    bind_text(st.get(), 3, key.system_sha);
    bind_text(st.get(), 4, key.tools_sha);
    bind_text(st.get(), 5, prompt_sha);
    api.bind_int64(st.get(), 6, static_cast<int64_t>(system_tokens));
    api.bind_int64(st.get(), 7, static_cast<int64_t>(tools_tokens));
    api.bind_int64(st.get(), 8, static_cast<int64_t>(tick));
    if (api.step(st.get()) != SQLITE_DONE) {
        err = std::string("prefix_cache: warm failed: ") + api.errmsg(impl_->db);
        exec_sql(impl_->db, "ROLLBACK;", err);
        return false;
    }

    if (!exec_sql(impl_->db, "COMMIT;", err)) return false;

    /* Enforce the bound after the write. */
    while (size() > impl_->capacity) {
        if (!impl_->evict_one_lru(err)) return false;
    }
    return true;
}

PrefixPlan PrefixCache::plan(const PrefixKey& key, uint64_t prompt_tokens) const {
    PrefixPlan out;
    out.provider   = key.provider;
    out.model      = key.model;
    out.new_tokens = prompt_tokens;

    if (!is_open()) {
        out.reason = "NODATA:prefix-cache-closed";
        return out;
    }
    std::string err;
    Stmt        st;
    if (!prepare(impl_->db,
                 "SELECT provider, model, system_sha, tools_sha, prompt_sha, system_tokens,"
                 " tools_tokens, last_used FROM prefix_entries"
                 " WHERE provider = ?1 AND model = ?2"
                 " ORDER BY last_used DESC, system_sha ASC, tools_sha ASC",
                 st, err)) {
        out.reason = "NODATA:prefix-read-failed";
        return out;
    }
    bind_text(st.get(), 1, key.provider);
    bind_text(st.get(), 2, key.model);

    const auto& api = Api::get();
    uint64_t    best_reuse = 0;
    while (api.step(st.get()) == SQLITE_ROW) {
        const PrefixEntry e = read_entry(st.get());
        uint64_t reuse = 0;
        if (e.key.system_sha == key.system_sha) {
            reuse += e.system_tokens;
            if (e.key.tools_sha == key.tools_sha) reuse += e.tools_tokens;
        }
        if (reuse > best_reuse) best_reuse = reuse;
    }

    out.reuse_tokens = best_reuse;
    out.hit          = best_reuse > 0;
    out.new_tokens   = prompt_tokens > best_reuse ? prompt_tokens - best_reuse : 0;
    if (!out.hit) {
        out.reason = "NODATA:prefix-cold";
    } else if (prompt_tokens == 0) {
        out.reason = "NODATA:prompt-tokens-unknown";
    } else {
        out.reason = "hit";
    }
    return out;
}

PrefixPlan PrefixCache::lookup(const PrefixKey& key, uint64_t prompt_tokens) {
    PrefixPlan out = plan(key, prompt_tokens);
    if (!impl_ || impl_->db == nullptr || !out.hit) return out;

    /* Promote the most recently used entry that produced the plan's reuse.
     * The ORDER BY makes the choice deterministic when two entries tie. */
    std::string err;
    Stmt        st;
    if (!prepare(impl_->db,
                 "SELECT system_sha, tools_sha, system_tokens, tools_tokens"
                 " FROM prefix_entries WHERE provider = ?1 AND model = ?2"
                 " ORDER BY last_used DESC, system_sha ASC, tools_sha ASC",
                 st, err)) {
        return out;
    }
    bind_text(st.get(), 1, key.provider);
    bind_text(st.get(), 2, key.model);

    const auto& api = Api::get();
    std::string system_sha;
    std::string tools_sha;
    bool        found = false;
    while (api.step(st.get()) == SQLITE_ROW) {
        std::string system = column_text(st.get(), 0);
        std::string tools  = column_text(st.get(), 1);
        uint64_t    reuse  = 0;
        if (system == key.system_sha) {
            reuse += static_cast<uint64_t>(api.column_int64(st.get(), 2));
            if (tools == key.tools_sha) {
                reuse += static_cast<uint64_t>(api.column_int64(st.get(), 3));
            }
        }
        if (reuse == out.reuse_tokens) {
            system_sha = std::move(system);
            tools_sha  = std::move(tools);
            found      = true;
            break;
        }
    }
    if (!found) return out;

    Stmt upd;
    if (!prepare(impl_->db,
                 "UPDATE prefix_entries SET last_used = ?1"
                 " WHERE provider = ?2 AND model = ?3 AND system_sha = ?4 AND tools_sha = ?5",
                 upd, err)) {
        return out;
    }
    api.bind_int64(upd.get(), 1, static_cast<int64_t>(++impl_->clock));
    bind_text(upd.get(), 2, key.provider);
    bind_text(upd.get(), 3, key.model);
    bind_text(upd.get(), 4, system_sha);
    bind_text(upd.get(), 5, tools_sha);
    (void)api.step(upd.get());
    return out;
}

PrefixProbe PrefixCache::probe(const PrefixKey& key, uint64_t prompt_tokens) const {
    PrefixProbe out;
    out.new_tokens = prompt_tokens;
    if (!is_open()) return out;

    std::string err;
    Stmt        st;
    if (!prepare(impl_->db,
                 "SELECT system_sha, tools_sha, system_tokens, tools_tokens"
                 " FROM prefix_entries WHERE provider = ?1 AND model = ?2"
                 " ORDER BY last_used DESC, system_sha ASC, tools_sha ASC",
                 st, err)) {
        return out;
    }
    bind_text(st.get(), 1, key.provider);
    bind_text(st.get(), 2, key.model);

    const auto& api = Api::get();
    uint64_t    best_reuse = 0;
    while (api.step(st.get()) == SQLITE_ROW) {
        const unsigned char* system = api.column_text(st.get(), 0);
        const int            system_n = api.column_bytes(st.get(), 0);
        uint64_t             reuse    = 0;
        if (system != nullptr && key.system_sha.size() == static_cast<std::size_t>(system_n) &&
            std::memcmp(system, key.system_sha.data(), key.system_sha.size()) == 0) {
            reuse += static_cast<uint64_t>(api.column_int64(st.get(), 2));
            const unsigned char* tools = api.column_text(st.get(), 1);
            const int            tools_n = api.column_bytes(st.get(), 1);
            if (tools != nullptr && key.tools_sha.size() == static_cast<std::size_t>(tools_n) &&
                std::memcmp(tools, key.tools_sha.data(), key.tools_sha.size()) == 0) {
                reuse += static_cast<uint64_t>(api.column_int64(st.get(), 3));
            }
        }
        if (reuse > best_reuse) best_reuse = reuse;
    }

    out.reuse_tokens = best_reuse;
    out.hit          = best_reuse > 0;
    out.new_tokens   = prompt_tokens > best_reuse ? prompt_tokens - best_reuse : 0;
    return out;
}

PrefixPlan PrefixCache::plan(const std::string& prompt_sha,
                             const std::string& provider,
                             const std::string& model,
                             uint64_t           prompt_tokens) const {
    if (!is_open()) {
        PrefixPlan out;
        out.provider = provider;
        out.model    = model;
        out.prompt_sha = prompt_sha;
        out.reason   = "NODATA:prefix-cache-closed";
        return out;
    }
    std::string err;
    Stmt        st;
    PrefixKey   key;
    key.provider = provider;
    key.model    = model;
    bool found   = false;
    if (prepare(impl_->db,
                "SELECT provider, model, system_sha, tools_sha, prompt_sha, system_tokens,"
                " tools_tokens, last_used FROM prefix_entries"
                " WHERE provider = ?1 AND model = ?2 AND prompt_sha = ?3"
                " ORDER BY last_used DESC LIMIT 1",
                st, err)) {
        bind_text(st.get(), 1, provider);
        bind_text(st.get(), 2, model);
        bind_text(st.get(), 3, prompt_sha);
        if (Api::get().step(st.get()) == SQLITE_ROW) {
            const PrefixEntry e = read_entry(st.get());
            key   = e.key;
            found = true;
        }
    }

    if (!found) {
        PrefixPlan out;
        out.provider   = provider;
        out.model      = model;
        out.prompt_sha = prompt_sha;
        out.new_tokens = prompt_tokens;
        out.reason     = "NODATA:prefix-cold";
        return out;
    }
    PrefixPlan out = plan(key, prompt_tokens);
    out.prompt_sha = prompt_sha;
    return out;
}

std::vector<PrefixEntry> PrefixCache::entries() const {
    std::vector<PrefixEntry> out;
    if (!is_open()) return out;
    std::string err;
    Stmt        st;
    const std::string sql = std::string("SELECT ") + kEntryColumns +
                            " FROM prefix_entries"
                            " ORDER BY last_used DESC, provider ASC, model ASC,"
                            " system_sha ASC, tools_sha ASC";
    if (!prepare(impl_->db, sql.c_str(), st, err)) return out;
    while (Api::get().step(st.get()) == SQLITE_ROW) out.push_back(read_entry(st.get()));
    return out;
}

std::size_t PrefixCache::evictions() const { return impl_ ? impl_->evictions : 0; }

cyber::modellab::Plan13MemorySelection PrefixCache::set_eviction_backend(
    cyber::modellab::Plan13MemoryBackend requested, bool force_frontier) {
    namespace ml = cyber::modellab;
    ml::Plan13MemorySelection selection =
        ml::plan13_select_memory_backend(ml::Plan13MemoryUse::KvEviction, requested,
                                         force_frontier);
    if (requested == ml::Plan13MemoryBackend::H2o && !selection.cutwire_red) {
        /* H2O is an admissible control in the Plan 13 selector, but this store
         * evicts by LRU only.  Reporting H2O here would label LRU as H2O. */
        selection.selected = ml::Plan13MemoryBackend::None;
        selection.verdict  = "NODATA:eviction-backend-not-implemented";
        selection.reason   = "prefix-cache-evicts-lru-only";
    }
    if (impl_) impl_->eviction = selection;
    return selection;
}

cyber::modellab::Plan13MemorySelection PrefixCache::eviction_backend() const {
    if (impl_) return impl_->eviction;
    return cyber::modellab::plan13_select_memory_backend(
        cyber::modellab::Plan13MemoryUse::KvEviction,
        cyber::modellab::Plan13MemoryBackend::Lru);
}

} // namespace cyber::control
