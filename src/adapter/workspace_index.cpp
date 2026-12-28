#include "cyber/workspace_index.hpp"

#include "cyber/core.hpp"
#include "cyber/export_rights_guard.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/frontier_dm_vne.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/hardware.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/kg.hpp"
#include "cyber/resources.hpp"
#include "cyber/secret_scan.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"
#include "cyber/symbol_resolver.hpp"
#include "cyber/lsp_client.hpp"
#include "cyber/tunables.hpp"

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <mutex>
#include <sched.h>
#include <set>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

/* Defined in src/storage/chunk_store.cpp (MEM-05 reconciliation).  There is no
 * public header for it yet: the workspace index is its only caller. */
namespace cyber::storage {
uint64_t reconcile_chunk_store(ChunkStore& store, const std::string& root_dir,
                               const std::set<std::string>& live_blobs,
                               uint64_t grace_seconds);
}

namespace cyber::workspace {

/* ====================================================== completeness model
 *
 * A repository is COMPLETE only when
 *   - every file row is either parsed (PARSED) or explicitly typed as a
 *     non-code / safely-skipped input (NODATA:no-parser, binary, sparse,
 *     oversize-metadata-only) - never silently dropped,
 *   - the repository walk was not truncated (repos.state = complete and
 *     indexed_ns > 0),
 *   - the semantic (LSP) pass was not cut by a budget.  A semantic pass that
 *     could not run at all (no compile database, no server for the language)
 *     is a typed NODATA, not a cut: the repository stays COMPLETE for parsing
 *     and the missing semantic edges are named in `nodata`.
 *
 * PARTIAL means something remains: a truncated walk, an unparseable file, or
 * a semantic pass stopped at a cap/cursor.  NODATA means nothing was indexed
 * for the repository (skipped by rights, or no files at all).  A truncated
 * repository is never COMPLETE.
 */
struct RepoCompleteness {
    std::string              repo_uid;
    uint64_t                 files_total = 0;
    uint64_t                 files_parsed = 0;
    uint64_t                 files_skipped = 0;
    uint64_t                 symbols = 0;
    uint64_t                 edges = 0;
    uint64_t                 calls = 0;
    std::string              state; /* complete|partial|nodata */
    std::vector<std::string> nodata;
    double                   percent = 0.0;
};

struct WorkspaceCompleteness {
    uint64_t repos_total = 0;
    uint64_t repos_complete = 0;
    uint64_t repos_partial = 0;
    uint64_t repos_nodata = 0;
    double   percent_by_files = 0.0;
    double   percent_by_symbols = 0.0;
    std::vector<RepoCompleteness> repos;
};

/*
 * The single rights decision point for local indexing.
 *
 * Local reading/indexing/analysis of a copy already in the operator's
 * workspace is not redistribution, so a licence class never blocks it: the
 * class is recorded as metadata and the purpose decision is logged.  A
 * repository is skipped only when `decide_repo_use` returns Deny for the
 * purpose, and the skip always carries this typed reason - never a silent
 * drop.  Local purposes do not resolve to Deny for a present repository, so
 * this branch is defensive; boundary purposes (Export, Transfer, ...) do, and
 * the test exercises that path directly.
 */
std::string rights_refusal_reason(const RepoEntry& entry, UsePurpose purpose) {
    if (decide_repo_use(entry, purpose) != RightsDecision::Deny) return {};
    std::string reason = "rights-denied:";
    reason += rights_class_name(entry.rights);
    reason += ":";
    reason += use_purpose_name(purpose);
    return reason;
}

namespace {

using SqliteApi = cyber::sqlite::Api;
using kg::SourceLanguage;

/* Defined later in this translation unit; declared here for index_repo and
 * the pre-descent traversal helpers. */
void meta_put(sqlite3* db, const std::string& key, const std::string& value);
std::string meta_get(sqlite3* db, const std::string& key);
uint64_t env_u64(const char* name, uint64_t fallback);
size_t parse_worker_count(uint64_t override);

constexpr uint64_t kMiB = 1024ull * 1024ull;

/* Per-repository file ceiling (Plan 31 §4.4).  Default 0 = no ceiling: the
 * operator asked to index the workspace, and a silent per-repo cut would leave
 * a repository partial while the run reports truncated=false.  Operators (and
 * the negative-control test) set CYBER_WS_MAX_FILES_PER_REPO to bound one
 * tree; a cut is recorded as NODATA:truncated:repo-max-files and the repo
 * stays `partial`, never `complete`. */
constexpr uint64_t kDefaultRepoFileBudget = 0;

/* The size probe behind cheap-first ordering stops counting here.  It must not
 * bind on a real workspace: when 17 repositories tied at the cap their order
 * fell back to path name, a 57k-file tree was scheduled ahead of 6k-file ones,
 * and the per-repository deadline cut it.  The cap stays as a guard against a
 * pathological tree; 1M files is far above the 487k of the measured workspace
 * and the probe is readdir+d_type only (no stat). */
constexpr uint64_t kRepoProbeCap = 1024ull * 1024ull;

/* Per-repository slice of the remaining run budget.
 *
 * A strict equal share (remaining / repos_left) is starvation-safe but blind
 * to repository size: measured on the 64-repository workspace, a 100k-file
 * tree and a 9-file one both got the same one-second slice, and 12
 * repositories were cut by their slice while the rest of the budget went to
 * their peers.  Cheap-first order already puts small repositories first, so
 * the current repository may use every second the ones after it do not need
 * for their minimum slice.  Each remaining repository keeps
 * kRepoMinSliceSeconds, so one huge tree still cannot starve the rest, and a
 * repository that fits in the surplus completes instead of being cut.
 *
 * CYBER_WS_REPO_EQUAL_SLICE=1 restores the strict equal share (the matched
 * control used to measure the difference). */
constexpr uint64_t kRepoMinSliceSeconds = 1;

uint64_t repo_slice_seconds(uint64_t remaining, uint64_t repos_left) {
    if (repos_left <= 1) return std::max<uint64_t>(kRepoMinSliceSeconds, remaining);
    if (env_u64("CYBER_WS_REPO_EQUAL_SLICE", 0) != 0) {
        return std::max<uint64_t>(kRepoMinSliceSeconds, remaining / repos_left);
    }
    const uint64_t reserve = kRepoMinSliceSeconds * (repos_left - 1);
    return std::max<uint64_t>(kRepoMinSliceSeconds,
                              remaining > reserve ? remaining - reserve : 0);
}

/* ------------------------------------------- semantic embedding (MODEL) ---
 *
 * Deterministic feature hashing: lexical overlap only, no learned weights.
 * See the contract on `semantic_embed` in the header. */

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
    const size_t   idx = static_cast<size_t>(h % v.size());
    const float    sign = ((h >> 63) & 1u) != 0 ? -1.0f : 1.0f;
    v[idx] += sign * weight;
}

/* Splits a token on camelCase and letter/digit boundaries and lowercases it. */
void push_subtokens(std::string_view tok, std::vector<std::string>& out) {
    std::string cur;
    for (size_t i = 0; i < tok.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(tok[i]);
        if (i > 0 && !cur.empty()) {
            const unsigned char p = static_cast<unsigned char>(tok[i - 1]);
            const bool boundary =
                (std::islower(p) != 0 && std::isupper(c) != 0) ||
                (std::isalpha(p) != 0 && std::isdigit(c) != 0) ||
                (std::isdigit(p) != 0 && std::isalpha(c) != 0);
            if (boundary) {
                out.push_back(cur);
                cur.clear();
            }
        }
        cur.push_back(static_cast<char>(std::tolower(c)));
    }
    if (!cur.empty()) out.push_back(cur);
}

std::vector<std::string> tokenize(std::string_view text) {
    std::vector<std::string> out;
    std::string              cur;
    for (const char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (std::isalnum(c) != 0) {
            cur.push_back(ch);
        } else if (!cur.empty()) {
            push_subtokens(cur, out);
            cur.clear();
        }
    }
    if (!cur.empty()) push_subtokens(cur, out);
    return out;
}

float cosine_distance(const std::vector<float>& a, const std::vector<float>& b) {
    if (a.size() != b.size() || a.empty()) return 1.0f;
    double dot = 0.0;
    double na = 0.0;
    double nb = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        dot += static_cast<double>(a[i]) * b[i];
        na += static_cast<double>(a[i]) * a[i];
        nb += static_cast<double>(b[i]) * b[i];
    }
    if (na <= 0.0 || nb <= 0.0) return 1.0f;
    return static_cast<float>(1.0 - dot / (std::sqrt(na) * std::sqrt(nb)));
}

/* The document text a symbol is embedded from.  Kept in one place so the
 * index and any measurement agree. */
std::string symbol_document(std::string_view qname, std::string_view kind,
                            std::string_view file, std::string_view language) {
    std::string s;
    s.reserve(qname.size() + kind.size() + file.size() + language.size() + 3);
    s.append(kind);
    s.push_back(' ');
    s.append(qname);
    s.push_back(' ');
    s.append(file);
    s.push_back(' ');
    s.append(language);
    return s;
}

/* ------------------------------------------------------------------ sqlite */

struct SqlError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::string col_text(sqlite3_stmt* s, int c) {
    const SqliteApi& api = SqliteApi::get();
    const unsigned char* t = api.column_text(s, c);
    if (t == nullptr) return {};
    const int n = api.column_bytes(s, c);
    return std::string(reinterpret_cast<const char*>(t), static_cast<size_t>(n));
}

/* Borrowed view of a text column.  Valid until the statement is stepped or
 * reset; used where a scan touches every row and an owning string per column
 * would be the dominant cost. */
std::string_view col_view(sqlite3_stmt* s, int c) {
    const SqliteApi& api = SqliteApi::get();
    const unsigned char* t = api.column_text(s, c);
    if (t == nullptr) return {};
    return std::string_view(reinterpret_cast<const char*>(t),
                            static_cast<size_t>(api.column_bytes(s, c)));
}

void bind_text(sqlite3_stmt* s, int i, std::string_view v) {
    SqliteApi::get().bind_text(s, i, v.data(), static_cast<int>(v.size()),
                               CYBER_SQLITE_TRANSIENT);
}

void bind_i64(sqlite3_stmt* s, int i, uint64_t v) {
    SqliteApi::get().bind_int64(s, i, static_cast<int64_t>(v));
}

/* Nullable text: an empty value is SQL NULL, the typed absence, not "". */
void bind_opt_text(sqlite3_stmt* s, int i, std::string_view v) {
    if (v.empty()) {
        SqliteApi::get().bind_null(s, i);
    } else {
        bind_text(s, i, v);
    }
}

struct Stmt {
    sqlite3_stmt* s = nullptr;
    Stmt() = default;
    explicit Stmt(sqlite3_stmt* st) : s(st) {}
    ~Stmt() {
        if (s != nullptr) SqliteApi::get().finalize(s);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& o) noexcept : s(o.s) { o.s = nullptr; }
    Stmt& operator=(Stmt&& o) noexcept {
        if (this != &o) {
            if (s != nullptr) SqliteApi::get().finalize(s);
            s = o.s;
            o.s = nullptr;
        }
        return *this;
    }
    sqlite3_stmt* get() const noexcept { return s; }
};

Stmt prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* st = nullptr;
    if (SqliteApi::get().prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        const std::string msg = SqliteApi::get().errmsg(db);
        if (st != nullptr) SqliteApi::get().finalize(st);
        throw SqlError(std::string("prepare failed: ") + msg + " :: " + sql);
    }
    return Stmt(st);
}

/* One prepared statement per SQL text for a single-threaded pass on the one
 * ledger connection.  Scope it to the pass: every statement is finalized when
 * the cache dies, before the connection closes.  `take()` resets cursor and
 * bindings, so each reuse has the same lifetime as the per-call statement it
 * replaces. */
struct StmtCache {
    explicit StmtCache(sqlite3* conn) : db(conn) {}
    sqlite3* db = nullptr;
    std::map<std::string, Stmt> by_sql;
    sqlite3_stmt* take(const char* sql) {
        Stmt& s = by_sql[sql];
        if (s.get() == nullptr) s = prepare(db, sql);
        SqliteApi::get().reset(s.get());
        SqliteApi::get().clear_bindings(s.get());
        return s.get();
    }
};

void exec_sql(sqlite3* db, const char* sql) {
    char* errmsg = nullptr;
    const SqliteApi& api = SqliteApi::get();
    if (api.exec(db, sql, nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string msg = errmsg != nullptr ? std::string(errmsg) : std::string(api.errmsg(db));
        if (errmsg != nullptr) api.free(errmsg);
        throw SqlError("exec failed: " + msg + " :: " + sql);
    }
    if (errmsg != nullptr) api.free(errmsg);
}

void step_done(sqlite3_stmt* s, const char* what) {
    if (SqliteApi::get().step(s) != SQLITE_DONE) {
        throw SqlError(std::string("step failed: ") + what);
    }
}

/* Scoped write batch for a pass that writes many derived rows.  Without it
 * every insert is its own implicit transaction (and WAL commit); the path loop
 * already batches this way, the name and promotion passes did not.  A
 * SAVEPOINT nests safely inside the repository transaction and rolls back on
 * an exception instead of leaving the connection mid-transaction. */
class WriteBatch {
public:
    WriteBatch(sqlite3* db, const char* name) : db_(db), name_(name) {
        exec_sql(db_, ("SAVEPOINT " + name_).c_str());
    }
    ~WriteBatch() {
        if (done_) return;
        try {
            exec_sql(db_, ("ROLLBACK TO " + name_).c_str());
            exec_sql(db_, ("RELEASE " + name_).c_str());
        } catch (...) {
            /* The caller is already unwinding; the connection close rolls
             * back anything left. */
        }
    }
    WriteBatch(const WriteBatch&) = delete;
    WriteBatch& operator=(const WriteBatch&) = delete;
    void commit() {
        exec_sql(db_, ("RELEASE " + name_).c_str());
        done_ = true;
    }

private:
    sqlite3*    db_ = nullptr;
    std::string name_;
    bool        done_ = false;
};

/* Forward-compatible column migration for ledgers written by an older build:
 * CREATE TABLE IF NOT EXISTS cannot add a column to an existing table. */
bool ensure_column(sqlite3* db, const char* table, const char* column, const char* decl) {
    const std::string pragma = std::string("PRAGMA table_info(") + table + ")";
    Stmt s = prepare(db, pragma.c_str());
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        if (col_text(s.get(), 1) == column) return false;
    }
    const std::string alter =
        std::string("ALTER TABLE ") + table + " ADD COLUMN " + column + " " + decl;
    exec_sql(db, alter.c_str());
    return true;
}

const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS repos(
  repo_uid TEXT PRIMARY KEY,
  root_path TEXT NOT NULL,
  rights TEXT NOT NULL,
  privacy TEXT NOT NULL,
  git_root_commit TEXT NOT NULL DEFAULT '',
  indexed_ns INTEGER NOT NULL DEFAULT 0,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'pending',
  duplicate_of_repo_uid TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS files(
  repo_uid TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime_ns INTEGER NOT NULL,
  alloc_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  language TEXT NOT NULL,
  parse_state TEXT NOT NULL,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(repo_uid, rel_path)
);
CREATE TABLE IF NOT EXISTS symbols(
  symbol_uid TEXT PRIMARY KEY,
  repo_uid TEXT NOT NULL,
  unit_id TEXT NOT NULL,
  language TEXT NOT NULL,
  usr TEXT NOT NULL,
  qname TEXT NOT NULL,
  kind TEXT NOT NULL,
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  signature_sha TEXT NOT NULL,
  signature_json TEXT,
  signature_digest_v2 TEXT,
  signature_version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_symbols_repo_file ON symbols(repo_uid, file);
CREATE INDEX IF NOT EXISTS idx_symbols_qname ON symbols(qname);
CREATE TABLE IF NOT EXISTS edges(
  from_uid TEXT NOT NULL,
  to_uid TEXT NOT NULL,
  relation TEXT NOT NULL,
  confidence TEXT NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY(from_uid, to_uid, relation)
);
CREATE INDEX IF NOT EXISTS idx_edges_to ON edges(to_uid);
CREATE TABLE IF NOT EXISTS proposals(
  ref_uid TEXT NOT NULL,
  name TEXT NOT NULL,
  candidate_uids TEXT NOT NULL,
  confidence TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  candidate_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(ref_uid, name, candidate_uids)
);
CREATE TABLE IF NOT EXISTS promotions(
  ref_uid TEXT NOT NULL,
  name TEXT NOT NULL,
  chosen_uid TEXT NOT NULL,
  producer TEXT NOT NULL,
  confidence TEXT NOT NULL,
  evidence TEXT NOT NULL,
  evidence_sha TEXT NOT NULL,
  source_generation TEXT NOT NULL,
  candidate_count INTEGER NOT NULL,
  candidates TEXT NOT NULL,
  PRIMARY KEY(ref_uid, name, chosen_uid)
);
CREATE TABLE IF NOT EXISTS nodata(
  scope TEXT NOT NULL,
  key TEXT NOT NULL,
  reason TEXT NOT NULL,
  PRIMARY KEY(scope, key, reason)
);
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS promotion_audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  pass_seq INTEGER NOT NULL,
  from_uid TEXT NOT NULL,
  to_uid TEXT NOT NULL,
  basis TEXT NOT NULL,
  correct INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_promotion_audit_recency
  ON promotion_audit(pass_seq, seq);
CREATE TABLE IF NOT EXISTS promotion_retractions(
  from_uid TEXT NOT NULL,
  to_uid TEXT NOT NULL,
  basis TEXT NOT NULL,
  audit_sha TEXT NOT NULL,
  reason TEXT NOT NULL,
  pass_seq INTEGER NOT NULL,
  PRIMARY KEY(from_uid, to_uid, basis, audit_sha)
);
CREATE TABLE IF NOT EXISTS secret_findings(
  repo_uid TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  kind TEXT NOT NULL,
  span_offset INTEGER NOT NULL,
  span_length INTEGER NOT NULL,
  line INTEGER NOT NULL,
  value_sha256 TEXT NOT NULL,
  PRIMARY KEY(repo_uid, rel_path, kind, span_offset, span_length)
);
CREATE INDEX IF NOT EXISTS idx_secret_findings_repo
  ON secret_findings(repo_uid, rel_path);
)SQL";

/* -------------------------------------------------------------- filesystem */

bool is_ignored_dir(std::string_view name) {
    return name == ".git" || name == "node_modules" || name == "target" ||
           name == "build" || name == "dist" || name == ".venv" || name == "venv" ||
           name == "__pycache__" || name == ".cache" || name == ".gradle" ||
           name == ".idea" || name == ".vs" || name == "obj" || name == "out" ||
           name == "bower_components" || name == ".mypy_cache" || name == ".pytest_cache";
}

/* ------------------------------------------------------- pre-descent pruner
 *
 * Plan 31 §4.4 (CW_31_20): the live workspace walk burned its whole budget in
 * `.preserve-*` (203,541 files), `.dist-snap` (142,412) and the CWM region
 * blobs under `.opencode/state/cwm` across 39 repositories and
 * indexed 0 repositories.  Every decision below is a constant number of
 * string comparisons - no stat, no readdir, no dependence on how many files
 * the skipped tree holds - so pruning is O(1) per directory entry.
 *
 * `CYBER_WS_NO_PRUNE=1` disables the pruner (the test's negative control).
 */

/* Generated build trees: `build`, `build_*`, `build-*`. */
bool is_build_dir_name(std::string_view name) {
    if (name == "build") return true;
    /* "build_asan" / "build-fast": compare the five-character stem, then the
     * separator.  (The former substr(0, 6) == "build" test could never match:
     * six characters never equal the five-character stem.) */
    return name.size() > 5 && name.substr(0, 5) == "build" &&
           (name[5] == '_' || name[5] == '-');
}

/* Directories never descended into inside a repository, at any depth.  A
 * superset of the historic is_ignored_dir() set with the trees measured in the
 * live workspace. */
bool is_repo_pruned_dir(std::string_view name) {
    if (is_ignored_dir(name)) return true;
    /* Generated build trees at any depth, not just the exact "build" name:
     * the live workspace carries build_asan/build_fast/build_verify/
     * build_pch_exp siblings (measured: 75,592 files, 25.5 GB in the
     * syntergic_gateway tree alone) that are rebuilt by other processes and
     * therefore churn the incremental fingerprint on every pass. */
    if (is_build_dir_name(name)) return true;
    /* Agent state (Codex sessions/snapshots) inside a repository is not
     * source: measured 168,048 files, 10.1 GB across two repositories. */
    if (name == ".codex") return true;
    return name == "env" || name == "bin" || name == "htmlcov";
}

/* Dependency roots are only pruned at the repository root.  A nested
 * `include/vendor/...` is ordinary source layout (and is kept), while the
 * top-level `vendor/` / `third_party/` trees are the ones that explode. */
bool is_repo_root_pruned_dir(std::string_view name) {
    return name == "vendor" || name == "third_party";
}

/* Top-level entries under --root.  Every dot-prefixed directory is pruned:
 * .git, .opencode, .codex, .preserve-*, .dist-snap, .venv, ...  The dependency
 * roots (vendor/, third_party/) are pruned here too: at a workspace root they
 * are vendored trees, and one carrying a manifest would otherwise be
 * discovered as a repository. */
bool is_top_pruned_dir(std::string_view name) {
    if (name.empty()) return false;
    if (name.front() == '.') return true;
    if (is_repo_pruned_dir(name)) return true;
    if (is_repo_root_pruned_dir(name)) return true;
    return is_build_dir_name(name);
}

/* Workspace hygiene (Plan 31 §4.4): a --root scan is meant to hold
 * repositories, so a stray top-level `build/`, `data/`, `plans/` or
 * `receipts/` is an artifact tree or a misplaced repository, never source.
 * It is warned about and counted - never silently walked or silently
 * dropped. */
bool is_hygiene_stray_dir(std::string_view name) {
    return name == "build" || name == "data" || name == "plans" || name == "receipts";
}

/* Discovery walk below the root: same non-source trees, plus agent state. */
bool is_discovery_pruned_dir(std::string_view name) {
    if (is_repo_pruned_dir(name)) return true;
    if (is_build_dir_name(name)) return true;
    return name == ".opencode" || name == ".codex";
}

/* `.opencode/state/cwm` (and everything below it) is agent state - the CWM
 * region blobs - never repository source.  `rel` is '/'-separated and
 * relative to the repository root. */
bool is_cwm_state_path(std::string_view rel) {
    constexpr std::string_view kCwm = ".opencode/state/cwm";
    if (rel == kCwm) return true;
    return rel.size() > kCwm.size() && rel.substr(0, kCwm.size()) == kCwm &&
           rel[kCwm.size()] == '/';
}

bool is_manifest_name(std::string_view name) {
    if (name == "CMakeLists.txt" || name == "Cargo.toml" || name == "package.json" ||
        name == "pyproject.toml" || name == "go.mod" || name == "Makefile" ||
        name == "meson.build" || name == "BUILD" || name == "BUILD.bazel" ||
        name == "pom.xml" || name == "build.gradle" || name == "settings.gradle" ||
        name == "tsconfig.json" || name == "setup.py" || name == "setup.cfg") {
        return true;
    }
    auto ends = [name](std::string_view suf) {
        return name.size() >= suf.size() && name.substr(name.size() - suf.size()) == suf;
    };
    return ends(".csproj") || ends(".sln") || ends(".fsproj") || ends(".vcxproj") ||
           ends(".cmake");
}

uint64_t mtime_ns_of(const struct stat& st) {
    if (st.st_mtim.tv_sec < 0) return 0;
    return static_cast<uint64_t>(st.st_mtim.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(st.st_mtim.tv_nsec);
}

std::string rel_generic(const fs::path& base, const fs::path& p) {
    std::string s = p.lexically_relative(base).generic_string();
    if (s == ".") s.clear();
    return s;
}

/* The one pre-descent decision shared by the index walk and the size probe
 * (cheap-first ordering): true means "do not descend into `dir/name`".
 * `cwm_pruned` may be null when the caller only wants the answer. */
bool prune_dir(const fs::path& repo_root, const fs::path& dir, const std::string& name,
               bool prune, uint64_t* cwm_pruned) {
    if (!prune) return is_ignored_dir(name);
    if (is_repo_pruned_dir(name)) return true;
    if (dir == repo_root && is_repo_root_pruned_dir(name)) return true;
    if (is_cwm_state_path(rel_generic(repo_root, dir / name))) {
        if (cwm_pruned != nullptr) ++*cwm_pruned;
        return true;
    }
    return false;
}

/* Cheap size probe for scheduling: counts regular files under a repository
 * with the same pruner as the index walk, capped at `cap` so one huge tree
 * cannot make the probe itself expensive.  Raw readdir + d_type, no stat:
 * std::filesystem's directory_entry stats every entry (measured: one
 * newfstatat per entry even on ext4, where d_type already carries the type),
 * and this probe is the workspace walk's dominant syscall source.  A
 * filesystem that reports DT_UNKNOWN still gets a correct count through the
 * per-entry lstat fallback below. */
uint64_t count_repo_files(const fs::path& root, uint64_t cap) {
    uint64_t count = 0;
    std::vector<fs::path> stack{root};
    while (!stack.empty() && count < cap) {
        const fs::path dir = stack.back();
        stack.pop_back();
        DIR* dp = ::opendir(dir.c_str());
        if (dp == nullptr) continue;
        while (count < cap) {
            const dirent* de = ::readdir(dp);
            if (de == nullptr) break;
            const char* name = de->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                continue;
            }
            unsigned char type = de->d_type;
            if (type == DT_UNKNOWN) {
                struct stat sb {};
                if (::lstat((dir / name).c_str(), &sb) != 0) continue;
                type = S_ISDIR(sb.st_mode)   ? DT_DIR
                       : S_ISREG(sb.st_mode) ? DT_REG
                       : S_ISLNK(sb.st_mode) ? DT_LNK
                                            : DT_UNKNOWN;
            }
            if (type == DT_LNK) continue;
            if (type == DT_DIR) {
                if (!prune_dir(root, dir, name, true, nullptr)) stack.push_back(dir / name);
                continue;
            }
            if (type == DT_REG) ++count;
        }
        ::closedir(dp);
    }
    return count;
}

/* The size probe over every discovered repository, in parallel.  Each probe is
 * an independent readdir walk with no shared state, and on the live workspace
 * the serial probe was measured at 7.9 s of a 30 s run budget - pure wall time
 * with the parse pool idle.  Workers are the same bounded physical-core budget
 * the parse pool uses; counts land in submission order, so the cheap-first
 * ordering is bit-identical to the serial probe's. */
std::vector<uint64_t> probe_repo_sizes(const std::vector<fs::path>& roots, size_t workers) {
    std::vector<uint64_t> counts(roots.size(), 0);
    if (roots.empty()) return counts;
    const size_t n = std::min<size_t>(std::max<size_t>(workers, 1), roots.size());
    if (n == 1) {
        for (size_t i = 0; i < roots.size(); ++i) counts[i] = count_repo_files(roots[i], kRepoProbeCap);
        return counts;
    }
    std::atomic<size_t> next{0};
    auto body = [&]() {
        for (;;) {
            const size_t i = next.fetch_add(1);
            if (i >= roots.size()) return;
            counts[i] = count_repo_files(roots[i], kRepoProbeCap);
        }
    };
    std::vector<std::thread> threads;
    threads.reserve(n - 1);
    for (size_t t = 0; t + 1 < n; ++t) {
        try {
            threads.emplace_back(body);
        } catch (const std::system_error&) {
            break; /* fewer workers is slower, never wrong */
        }
    }
    body(); /* the calling thread is a worker too */
    for (auto& th : threads) {
        if (th.joinable()) th.join();
    }
    return counts;
}

bool read_file(const fs::path& p, uint64_t size, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.resize(static_cast<size_t>(size));
    if (size != 0) in.read(out.data(), static_cast<std::streamsize>(size));
    return static_cast<uint64_t>(in.gcount()) == size;
}

/* -------------------------------------------------------------- languages */

struct LangClass {
    std::string       name = "unknown";
    SourceLanguage    parser = SourceLanguage::Unknown;
    bool              source = false;   /* worth reading */
    bool              manifest = false;
};

std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

/* ========================================= Plan 19 §8 indexer dispatch ====
 *
 * Two indexer kernels are advertised as AVX2: batch identity hashing and the
 * per-file binary sniff.  Each records the rung that actually ran.  The
 * selection is resolved once per process from the attested hardware (same
 * CYBER_ISA_RUNG=scalar test override as the core kernels); a scalar host or
 * a forced-scalar test run is recorded as scalar_calls, never as avx2_calls.
 */
struct IndexerRungInfo {
    bool        hw_avx2 = false;
    bool        avx2 = false;
    bool        forced_scalar = false;
    std::string rung = "SCALAR";
};

const IndexerRungInfo& indexer_rung_info() {
    static const IndexerRungInfo info = [] {
        IndexerRungInfo out;
        const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
        const cyber::hardware::IsaRung hw = cyber::hardware::select_dispatch_rung(caps);
        out.hw_avx2 = hw >= cyber::hardware::IsaRung::Avx2;
        const char* forced = std::getenv("CYBER_ISA_RUNG");
        if (forced != nullptr && std::strcmp(forced, "scalar") == 0) {
            out.forced_scalar = true;
            out.avx2 = false;
            out.rung = "SCALAR";
            return out;
        }
        out.avx2 = out.hw_avx2;
        out.rung = std::string(cyber::hardware::isa_rung_name(hw));
        return out;
    }();
    return info;
}

std::atomic<uint64_t> g_ws_hash_avx2{0};
std::atomic<uint64_t> g_ws_hash_scalar{0};
std::atomic<uint64_t> g_ws_hash_fallback{0};
std::atomic<uint64_t> g_ws_sniff_avx2{0};
std::atomic<uint64_t> g_ws_sniff_scalar{0};
std::atomic<uint64_t> g_ws_sniff_fallback{0};

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2"))) static bool indexer_contains_nul_avx2(const char* data,
                                                                      size_t n) noexcept {
    const __m256i zero = _mm256_setzero_si256();
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        const __m256i v =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(data + i));
        if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) != 0) return true;
    }
    for (; i < n; ++i) {
        if (data[i] == '\0') return true;
    }
    return false;
}
#endif

bool indexer_contains_nul_scalar(const char* data, size_t n) noexcept {
    return n != 0 && std::memchr(data, '\0', n) != nullptr;
}

/* Dispatcher for the binary-sniff kernel.  The AVX2 twin is only entered
 * after runtime attestation; the scalar twin is the fallback. */
bool indexer_contains_nul(const char* data, size_t n) {
    if (n == 0) return false;
    const IndexerRungInfo& rung = indexer_rung_info();
    if (rung.avx2) {
        g_ws_sniff_avx2.fetch_add(1, std::memory_order_relaxed);
#if defined(__x86_64__) || defined(__i386__)
        return indexer_contains_nul_avx2(data, n);
#else
        return indexer_contains_nul_scalar(data, n);
#endif
    }
    g_ws_sniff_scalar.fetch_add(1, std::memory_order_relaxed);
    if (rung.hw_avx2 && rung.forced_scalar) {
        g_ws_sniff_fallback.fetch_add(1, std::memory_order_relaxed);
    }
    return indexer_contains_nul_scalar(data, n);
}

/* ========================================= Plan 19 §6.5 secret scan ========
 *
 * Ingestion scans every read file with the fortress scanner.  On a hit the
 * parser receives the redacted text (values can never enter symbols,
 * signatures or the payload store) and the ledger stores only the span,
 * kind, line and a hash of the matched bytes.
 */
bool secret_scan_enabled() { return env_u64("CYBER_WS_SECRET_SCAN", 1) != 0; }

const char* secret_kind_name(cyber::fortress::SecretKind kind) noexcept {
    using K = cyber::fortress::SecretKind;
    switch (kind) {
    case K::ApiKey: return "api_key";
    case K::SubqKey: return "subq_key";
    case K::BearerToken: return "bearer_token";
    case K::GithubToken: return "github_token";
    case K::GoogleKey: return "google_key";
    case K::AwsKey: return "aws_key";
    case K::SlackToken: return "slack_token";
    case K::GitlabToken: return "gitlab_token";
    case K::PemPrivateKey: return "private_key";
    case K::InlineCredential: return "inline_credential";
    }
    return "unknown";
}

void scan_content_secrets(std::string_view repo_uid, std::string_view rel,
                          std::string_view content, std::vector<SecretFinding>& out) {
    if (content.empty()) return;
    const cyber::fortress::SecretScanReport rep = cyber::fortress::scan_secrets(content);
    if (rep.hits == 0) return;
    out.reserve(out.size() + rep.spans.size());
    size_t pos = 0;
    uint32_t line = 1;
    for (const cyber::fortress::SecretSpan& span : rep.spans) {
        if (span.offset > content.size()) continue;
        const size_t end = std::min(content.size(), span.offset + span.length);
        while (pos < span.offset) {
            if (content[pos] == '\n') ++line;
            ++pos;
        }
        SecretFinding f;
        f.repo_uid = std::string(repo_uid);
        f.file = std::string(rel);
        f.kind = secret_kind_name(span.kind);
        f.offset = span.offset;
        f.length = end > span.offset ? end - span.offset : 0;
        f.line = line;
        std::string material = "secret-span-v1|";
        material += f.kind;
        material.push_back('|');
        material.append(content.data() + span.offset, end - span.offset);
        f.value_sha256 = cyber::core::sha256_hex(std::string_view(material));
        out.push_back(std::move(f));
        for (size_t k = span.offset; k < end; ++k) {
            if (content[k] == '\n') ++line;
        }
        pos = end;
    }
}

/* Data/config files that are not parsed still get a bounded secret scan:
 * credential sidecars, environment files and small config manifests are the
 * highest-risk places for a leaked key.  Source files are already read and
 * are scanned on the normal parse path. */
bool is_secret_data_candidate(std::string_view rel, uint64_t size) {
    constexpr uint64_t kMaxDataSecretBytes = 256ull * 1024ull;
    if (size == 0 || size > kMaxDataSecretBytes) return false;
    const size_t slash = rel.find_last_of("/\\");
    const std::string_view base =
        slash == std::string_view::npos ? rel : rel.substr(slash + 1);
    const std::string lower = lower_ascii(base);
    if (lower.rfind(".env", 0) == 0 || lower.rfind("env.", 0) == 0 ||
        lower.rfind("id_rsa", 0) == 0 || lower.rfind("id_ed25519", 0) == 0 ||
        lower == ".netrc" || lower == ".npmrc" || lower == ".pypirc" ||
        lower == ".git-credentials" || lower == "credentials" ||
        lower.rfind("credentials.", 0) == 0 || lower.rfind("secrets.", 0) == 0 ||
        lower == "dockerfile") {
        return true;
    }
    const size_t dot = lower.find_last_of('.');
    if (dot == std::string::npos) return false;
    const std::string_view ext(lower.data() + dot, lower.size() - dot);
    return ext == ".cfg" || ext == ".conf" || ext == ".ini" || ext == ".json" ||
           ext == ".yaml" || ext == ".yml" || ext == ".toml" || ext == ".properties" ||
           ext == ".pem" || ext == ".key" || ext == ".txt" || ext == ".md" ||
           ext == ".xml" || ext == ".tfvars" || ext == ".env";
}

/* Scan a data/config file without parsing it.  Returns true when the content
 * was actually read and scanned (clean included). */
bool scan_data_file_secrets(const fs::path& abs, const std::string& rel,
                            const std::string& repo_uid, uint64_t size,
                            std::vector<SecretFinding>& out) {
    if (!secret_scan_enabled() || !is_secret_data_candidate(rel, size)) return false;
    std::string content;
    if (!read_file(abs, size, content)) return false;
    const size_t sniff = std::min<size_t>(content.size(), 8192);
    if (indexer_contains_nul(content.data(), sniff)) return false;
    scan_content_secrets(repo_uid, rel, content, out);
    return true;
}

LangClass classify_file(std::string_view rel) {
    const size_t slash = rel.find_last_of('/');
    const std::string name = std::string(slash == std::string_view::npos ? rel : rel.substr(slash + 1));

    LangClass lc;
    if (is_manifest_name(name)) {
        lc.name = "build";
        lc.parser = SourceLanguage::BuildFile;
        lc.source = true;
        lc.manifest = true;
        return lc;
    }

    const size_t dot = name.find_last_of('.');
    const std::string ext = dot == std::string::npos ? std::string{} : lower_ascii(name.substr(dot));

    auto set = [&lc](const char* name_, SourceLanguage parser, bool source) {
        lc.name = name_;
        lc.parser = parser;
        lc.source = source;
    };

    if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c" ||
        ext == ".hpp" || ext == ".hh" || ext == ".hxx" || ext == ".h" ||
        ext == ".inl" || ext == ".ipp") {
        set("cpp", SourceLanguage::Cpp, true);
    } else if (ext == ".py" || ext == ".pyi") {
        set("python", SourceLanguage::Python, true);
    } else if (ext == ".rs") {
        set("rust", SourceLanguage::Rust, true);
    } else if (ext == ".cs") {
        set("csharp", SourceLanguage::CSharp, true);
    } else if (ext == ".sql") {
        set("sql", SourceLanguage::Sql, true);
    } else if (ext == ".xaml" || ext == ".axaml") {
        set("xaml", SourceLanguage::Xaml, true);
    } else if (ext == ".go") {
        set("go", SourceLanguage::Go, true);
    } else if (ext == ".java") {
        set("java", SourceLanguage::Java, true);
    } else if (ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts") {
        set("typescript", SourceLanguage::TypeScript, true);
    } else if (ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs") {
        set("javascript", SourceLanguage::JavaScript, true);
    } else if (ext == ".f" || ext == ".f90" || ext == ".f95" || ext == ".f03" || ext == ".f08") {
        set("fortran", SourceLanguage::Unknown, true);
    } else if (ext == ".sh" || ext == ".bash" || ext == ".zsh") {
        set("shell", SourceLanguage::Unknown, true);
    } else if (ext == ".kt" || ext == ".kts") {
        set("kotlin", SourceLanguage::Kotlin, true);
    } else if (ext == ".rb" || ext == ".rake") {
        set("ruby", SourceLanguage::Ruby, true);
    } else if (ext == ".swift") {
        set("swift", SourceLanguage::Swift, true);
    } else if (ext == ".php") {
        set("php", SourceLanguage::Php, true);
    } else if (ext == ".lua") {
        set("lua", SourceLanguage::Lua, true);
    } else if (ext == ".scala" || ext == ".sc") {
        set("scala", SourceLanguage::Scala, true);
    } else if (ext == ".zig") {
        set("zig", SourceLanguage::Zig, true);
    } else if (ext == ".hs" || ext == ".lhs") {
        set("haskell", SourceLanguage::Haskell, true);
    } else if (ext == ".md" || ext == ".json" || ext == ".xml" || ext == ".yaml" ||
               ext == ".yml" || ext == ".toml" || ext == ".ini" || ext == ".txt" ||
               ext == ".csv" || ext == ".tsv" || ext == ".html" || ext == ".css" ||
               ext == ".rst" || ext == ".tex" || ext == ".lock") {
        set("data", SourceLanguage::Unknown, false);
    }
    return lc;
}

/* ----------------------------------------------------------- symbol model */

struct SymbolOut {
    std::string kind;
    std::string name;
    std::string qname;
    std::string usr;
    uint32_t    line = 0;
    /* Persisted identity and signature, precomputed off the writer thread
     * (empty on paths that have no worker to compute them). */
    std::string uid = {};
    std::string sig = {};
    /* Structured interface facts from the declaration scan (empty = NODATA). */
    std::string sig_json = {};
    std::string sig_v2 = {};
    uint32_t    sig_version = 0;
};

struct RefOut {
    std::string kind;   /* "include" or "import" */
    std::string target;
    uint32_t    line = 0;
    std::string uid = {};
    std::string sig = {};
};

std::string_view simple_name_view(std::string_view s) {
    size_t pos = std::string_view::npos;
    for (const char sep : {':', '.', '/', '#'}) {
        const size_t p = s.rfind(sep);
        if (p != std::string_view::npos && (pos == std::string_view::npos || p > pos)) pos = p;
    }
    return pos == std::string_view::npos ? s : s.substr(pos + 1);
}

std::string simple_name(std::string_view s) { return std::string(simple_name_view(s)); }

std::string_view stem_view(std::string_view s) {
    std::string_view base = simple_name_view(s);
    const size_t dot = base.find_last_of('.');
    if (dot != std::string_view::npos && dot > 0) base = base.substr(0, dot);
    return base;
}

std::string stem_of(std::string_view target) { return std::string(stem_view(target)); }

/* Path-component views for the warm closure.
 *
 * simple_name_view() treats '.' as a separator because declaration qnames use
 * it ("ns::Class.member"); applied to a file path it collapses "util.hpp" to
 * "hpp", so a changed util.hpp used to dirty every reference to every .hpp
 * file.  A file identity is a path, so it is split on '/' only:
 *   basename_view("dir/util.hpp")  = "util.hpp"
 *   file_stem_view("util.hpp")    = "util"
 * The stem is kept as a second key because a reference may name a module
 * without its extension ("#include <util>").
 */
std::string_view basename_view(std::string_view s) {
    const size_t p = s.find_last_of("/\\");
    return p == std::string_view::npos ? s : s.substr(p + 1);
}

std::string_view file_stem_view(std::string_view base) {
    const size_t dot = base.find_last_of('.');
    return (dot != std::string_view::npos && dot > 0) ? base.substr(0, dot) : base;
}

/* Declaration kinds are the only symbols whose names enter the name-matching
 * space.  include/import rows are references, module rows anchor file paths;
 * neither can be a target of the name pass. */
bool is_declaration_kind(std::string_view kind) {
    return kind != "include" && kind != "import" && kind != "module";
}

/* Build manifests: a change to one can move every include root of a
 * repository, so it is both a cache key input and a warm-closure trigger. */
bool is_build_manifest(std::string_view rel) {
    const std::string_view base = basename_view(rel);
    return base == "CMakeLists.txt" || base == "meson.build" || base == "Cargo.toml" ||
           base == "package.json" || base == "go.mod" || base == "Makefile" ||
           base == "pyproject.toml" || base == "compile_commands.json" || base == "BUILD" ||
           base == "BUILD.bazel" || base == "compile_flags.txt" ||
           (rel.size() > 6 && rel.compare(rel.size() - 6, 6, ".cmake") == 0);
}

/* Strip C-style comments (and, outside import lines, quoted string bodies)
 * so a keyword buried in a comment or string never becomes a definition.
 * `in_block` carries an unterminated block comment across lines. */
std::string sanitize_source_line(std::string_view raw, bool& in_block, bool blank_strings) {
    std::string out;
    out.reserve(raw.size());
    char quote = 0;
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (in_block) {
            if (c == '*' && i + 1 < raw.size() && raw[i + 1] == '/') {
                in_block = false;
                ++i;
            }
            continue;
        }
        if (quote != 0) {
            if (c == '\\' && i + 1 < raw.size()) {
                out.push_back(c);
                out.push_back(raw[i + 1]);
                ++i;
                continue;
            }
            if (c == quote) {
                quote = 0;
                out.push_back(c);
            } else {
                out.push_back(blank_strings ? ' ' : c);
            }
            continue;
        }
        if (c == '"' || c == '\'' || c == '`') {
            quote = c;
            out.push_back(c);
            continue;
        }
        if (c == '/' && i + 1 < raw.size() && raw[i + 1] == '/') break;
        if (c == '/' && i + 1 < raw.size() && raw[i + 1] == '*') {
            in_block = true;
            ++i;
            continue;
        }
        out.push_back(c);
    }
    return out;
}

/* Cheap zero-regex lexer for languages without a native AST ingestor. */
void lex_fallback(std::string_view content, std::vector<SymbolOut>& out,
                  std::vector<RefOut>& refs) {
    static const std::set<std::string> kDefKeywords = {
        "func", "fn", "def", "function", "class", "struct", "interface", "enum",
        "module", "package", "type", "trait", "impl", "object", "record", "union"};
    uint32_t line = 1;
    size_t pos = 0;
    bool in_block = false;
    while (pos <= content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string_view::npos) eol = content.size();
        std::string_view raw = content.substr(pos, eol - pos);
        size_t b = 0;
        while (b < raw.size() && (raw[b] == ' ' || raw[b] == '\t')) ++b;
        const std::string_view lead = raw.substr(b);
        const bool ref_line = lead.rfind("#include", 0) == 0 ||
                              lead.rfind("import", 0) == 0 ||
                              lead.rfind("from ", 0) == 0 ||
                              lead.rfind("use ", 0) == 0 ||
                              lead.rfind("using ", 0) == 0 ||
                              lead.rfind("require(", 0) == 0;
        const std::string cleaned = sanitize_source_line(raw, in_block, !ref_line);
        b = 0;
        while (b < cleaned.size() && (cleaned[b] == ' ' || cleaned[b] == '\t')) ++b;
        std::string_view s = std::string_view(cleaned).substr(b);

        auto take_ident = [](std::string_view v, size_t start) {
            size_t i = start;
            while (i < v.size() && (std::isalnum(static_cast<unsigned char>(v[i])) != 0 ||
                                    v[i] == '_' || v[i] == '.' || v[i] == ':' || v[i] == '/' ||
                                    v[i] == '-' || v[i] == '"' || v[i] == '<' || v[i] == '>')) {
                ++i;
            }
            return std::string(v.substr(start, i - start));
        };

        if (s.rfind("#include", 0) == 0) {
            std::string t = take_ident(s, 8);
            if (!t.empty()) refs.push_back({"include", t, line});
        } else if (s.rfind("import ", 0) == 0 || s.rfind("from ", 0) == 0 ||
                   s.rfind("use ", 0) == 0 || s.rfind("require(", 0) == 0 ||
                   s.rfind("using ", 0) == 0) {
            const size_t sp = s.find(' ');
            if (sp != std::string_view::npos) {
                std::string t = take_ident(s, sp + 1);
                if (!t.empty()) refs.push_back({"import", t, line});
            }
        } else {
            size_t i = 0;
            while (i < s.size() && (std::isalpha(static_cast<unsigned char>(s[i])) != 0 || s[i] == '_')) ++i;
            const std::string word(s.substr(0, i));
            if (kDefKeywords.count(word) != 0) {
                size_t j = i;
                while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '*')) ++j;
                size_t k = j;
                while (k < s.size() && (std::isalnum(static_cast<unsigned char>(s[k])) != 0 || s[k] == '_')) ++k;
                if (k > j) {
                    SymbolOut sym;
                    sym.name = std::string(s.substr(j, k - j));
                    sym.kind = (word == "class" || word == "struct" || word == "interface" ||
                                word == "enum" || word == "type" || word == "trait" ||
                                word == "record" || word == "union" || word == "object")
                                   ? "type"
                                   : (word == "module" || word == "package") ? "module" : "function";
                    sym.qname = sym.name;
                    sym.usr = "lex:" + sym.kind + ":" + sym.name;
                    sym.line = line;
                    out.push_back(std::move(sym));
                }
            } else if (!word.empty() && i < s.size() && s[i] == '(' && b == 0) {
                SymbolOut sym;
                sym.name = word;
                sym.kind = "function";
                sym.qname = word;
                sym.usr = "lex:function:" + word;
                sym.line = line;
                out.push_back(std::move(sym));
            }
        }
        if (eol == content.size()) break;
        pos = eol + 1;
        ++line;
    }
}

/* ---------------------------------------------------------------- discovery */

/* Directories the discovery walk refused to descend into, by name.  The
 * pruner is O(1) per entry precisely because it never looks inside, so this
 * counter is the only evidence that a tree was skipped rather than empty. */
struct DiscoveryPruneStats {
    std::map<std::string, uint64_t> pruned; /* directory name -> count */
};

std::vector<fs::path> discover_repos(const fs::path& root, bool prune = true,
                                    DiscoveryPruneStats* stats = nullptr) {
    std::vector<fs::path> out;
    std::vector<std::pair<fs::path, uint32_t>> stack{{root, 0}};
    std::unordered_set<std::string> seen;

    while (!stack.empty()) {
        const auto [dir, depth] = stack.back();
        stack.pop_back();
        /* Identity, not a canonicalised string: one stat instead of a
         * per-component realpath walk, and it also catches a bind mount or a
         * hardlinked directory that weakly_canonical() cannot. */
        struct stat dsb {};
        if (::stat(dir.c_str(), &dsb) != 0 || !S_ISDIR(dsb.st_mode)) continue;
        const std::string ident =
            std::to_string(dsb.st_dev) + ":" + std::to_string(dsb.st_ino);
        if (!seen.insert(ident).second) continue;

        bool is_repo = false;
        std::vector<fs::path> subdirs;
        /* Raw readdir + d_type: std::filesystem's directory_entry stats every
         * entry even where d_type already carries the type (measured: one
         * newfstatat per entry), and on the live workspace this walk is the
         * largest remaining syscall source.  DT_UNKNOWN filesystems keep exact
         * behaviour through the per-entry lstat fallback. */
        DIR* dp = ::opendir(dir.c_str());
        if (dp == nullptr) continue;
        while (const dirent* de = ::readdir(dp)) {
            const char* name = de->d_name;
            if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                continue;
            }
            unsigned char type = de->d_type;
            if (type == DT_UNKNOWN) {
                struct stat sb {};
                if (::lstat((dir / name).c_str(), &sb) != 0) continue;
                type = S_ISDIR(sb.st_mode)   ? DT_DIR
                       : S_ISREG(sb.st_mode) ? DT_REG
                       : S_ISLNK(sb.st_mode) ? DT_LNK
                                            : DT_UNKNOWN;
            }
            /* Repository markers, with the same semantics as the exists()
             * probe they replace: any existing entry named .git/.cyber
             * (a worktree .git is a file), a dangling symlink is not one. */
            if (std::strcmp(name, ".git") == 0 || std::strcmp(name, ".cyber") == 0) {
                if (type != DT_LNK || fs::exists(dir / name)) is_repo = true;
                continue;
            }
            if (type == DT_LNK) continue;
            if (type == DT_DIR) {
                if (prune) {
                    /* depth==0: `dir` is the scan root itself. */
                    const bool skip =
                        depth == 0 ? is_top_pruned_dir(name) : is_discovery_pruned_dir(name);
                    if (skip) {
                        if (stats != nullptr) ++stats->pruned[name];
                        continue;
                    }
                } else if (is_ignored_dir(name)) {
                    if (stats != nullptr) ++stats->pruned[name];
                    continue;
                }
                subdirs.push_back(dir / name);
            } else if (type == DT_REG && is_manifest_name(name)) {
                is_repo = true;
            }
        }
        ::closedir(dp);
        if (is_repo) {
            out.push_back(dir);
            continue; /* prune: nested trees belong to the parent repo */
        }
        if (depth >= 16) continue;
        for (auto& s : subdirs) stack.emplace_back(std::move(s), depth + 1);
    }

    std::sort(out.begin(), out.end(), [](const fs::path& a, const fs::path& b) {
        return a.generic_string() < b.generic_string();
    });
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

/* --------------------------------------------------------- time / memory */

bool over_time(const std::chrono::steady_clock::time_point& start, uint64_t max_seconds) {
    if (max_seconds == 0) return false;
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return std::chrono::duration_cast<std::chrono::seconds>(elapsed).count() >=
           static_cast<int64_t>(max_seconds);
}

bool memory_envelope_ok() {
    using namespace cyber::resources;
    MemorySnapshot snap = read_memory_snapshot();
    /* An unlimited cgroup reports "max": its current usage is the whole
     * machine scope, not this process's charge.  Only an enforced limit makes
     * cgroup current a meaningful admission input. */
    if (snap.field_nodata(HwField::CgroupMax)) {
        snap.cgroup_present = false;
        snap.mark_nodata(HwField::CgroupCurrent);
    }
    MemoryBudget budget;
    ReclaimStep step = ReclaimStep::None;
    const AdmissionVerdict verdict = admit_work(budget, snap, 32ull * kMiB, &step);
    return verdict == AdmissionVerdict::Admit || verdict == AdmissionVerdict::Reclaim;
}

/* --------------------------------------------------------------- indexing */

/* One queued row of the batched writer.  Rows are appended in exactly the
 * order the serial path would have executed them and are flushed as a single
 * multi-row statement, so the final ledger is row-for-row identical. */
struct PendingFileRow {
    std::string repo_uid;
    std::string rel_path;
    std::string sha256;
    std::string language;
    std::string parse_state;
    uint64_t    size = 0;
    uint64_t    mtime_ns = 0;
    uint64_t    alloc_bytes = 0;
    uint64_t    dev = 0;
    uint64_t    ino = 0;
};

struct PendingSymRow {
    std::string symbol_uid;
    std::string repo_uid;
    std::string unit_id;
    std::string language;
    std::string usr;
    std::string qname;
    std::string kind;
    std::string file;
    std::string signature_sha;
    std::string signature_json;
    std::string signature_digest_v2;
    uint32_t    signature_version = 0;
    uint64_t    line = 0;
};

struct RunState {
    sqlite3*                          db = nullptr;
    const IndexLimits*                lim = nullptr;
    IndexResult*                      res = nullptr;
    std::chrono::steady_clock::time_point start;
    uint64_t                          bytes_read = 0;
    bool                              stop = false;
    /* Optional SYN-CHUNK-V2 payload store (MEM-05).  Opened by index() when
     * CYBER_WS_PAYLOAD_STORE=1 or <db>.chunks already exists. */
    storage::ChunkStore*              payload_store = nullptr;
    bool                              payload_rights_ok = true;
    uint64_t                          payload_new = 0;
    uint64_t                          payload_dedup = 0;
    uint64_t                          payload_bytes = 0;
    /* content fingerprint -> repo_uid of the first repository that produced
     * it in this run (exact-duplicate repos are linked, never double-indexed). */
    std::unordered_map<std::string, std::string> fingerprint_owner;
    /* Hot per-file statements, prepared once per run instead of once per
     * file.  `hot()` resets cursor and bindings before every reuse, so each
     * statement's lifetime is the same as the per-call version it replaces. */
    Stmt h_file_sel;
    Stmt h_file_up;
    Stmt h_file_ins;
    Stmt h_sym_del;
    Stmt h_sym_ins;
    /* Report-only phase accounting.  Published to meta at the end of a run
     * (meta is outside the content digest), never used for a decision. */
    uint64_t t_enum_ns = 0;
    uint64_t t_read_ns = 0;
    uint64_t t_parse_ns = 0;
    uint64_t t_db_ns = 0;
    uint64_t t_discover_ns = 0;
    uint64_t t_resolve_ns = 0;
    uint64_t parse_us_sum = 0;   /* kg::ParseResult::parse_us, summed */
    uint64_t files_parsed = 0;
    uint64_t t_commit_ns = 0;    /* BEGIN + COMMIT (checkpoint) of the repo loop */
    uint64_t t_repo_ns = 0;      /* whole index_repo() including its commit */
    uint64_t t_probe_ns = 0;     /* cheap-first size probe (first run only) */
    uint64_t t_persist_ns = 0;   /* writer: file row + symbol rows per outcome */
    uint64_t t_repo_end_ns = 0;  /* writer: repo_end() completeness/duplicate */
    /* Pipeline wait account (report-only): how long workers waited for
     * backlog space and how long the writer waited for the next chunk. */
    uint64_t t_pub_wait_ns = 0;
    uint64_t t_take_wait_ns = 0;
    uint64_t t_worker_parse_ns = 0;
    /* Report-only: wall time from the budget cut to the end of the walk's
     * finalization (open repository committed, workers joined).  This is the
     * overshoot the deadline granularity controls; it excludes the fixed
     * post-run fold/index/completeness work. */
    std::chrono::steady_clock::time_point cut_at{};
    bool                                 cut_marked = false;
    uint64_t                             t_cut_drain_ns = 0;
    /* Bulk-load mode: the ledger held no symbols when the run started, so the
     * secondary symbol indexes can be deferred to one sorted build at the end
     * instead of being maintained row by row.  Final schema and rows are
     * identical. */
    bool bulk_load = false;
    /* First-pass symbol staging: with the ledger empty, symbol rows are
     * appended to a heap table (no primary-key B-tree to probe and split per
     * row) and copied into `symbols` once before resolution.  `symbols` itself
     * is never created differently, so the final schema, uids and rows are
     * identical to the per-row path.  CYBER_WS_SYMBOL_STAGE=0 is the matched
     * control. */
    bool symbol_stage = false;
    /* Bytes reserved by submitted parse jobs that are not persisted yet. */
    uint64_t bytes_inflight = 0;
    /* Any row that can change the resolution input (file/symbol persisted or
     * purged) was written this run.  When it stays false and the previous
     * resolution completed, resolve_workspace() is a no-op replay. */
    bool resolution_dirty = false;
    /* Warm-pass closure.  Files whose symbol set actually changed this run,
     * and the simple names/stems of the symbols they gained or lost.  When a
     * previous resolution completed, resolve_workspace() re-resolves only the
     * references these can affect (changed files, reverse dependents and refs
     * whose name or path key is one of the changed ones) instead of the whole
     * workspace. */
    std::vector<std::pair<std::string, std::string>> changed_files;
    /* Simple names (the name-pass key) of declarations a changed file gained
     * or lost, and path-identity keys (basename, stem, package dir) of the
     * changed files themselves.  Kept apart so a file path can never widen the
     * declaration name space (the old collapsed "hpp" behaviour). */
    std::vector<std::string>                         changed_decl_names;
    std::vector<std::string>                         changed_path_keys;
    /* A whole repository or the identity of every row was replaced: the warm
     * closure cannot describe the delta, so the next resolution is a full
     * pass. */
    bool force_full_resolution = false;
    /* Batched writer.  Rows are queued in serial order and flushed as
     * multi-row INSERT statements by this same single writer.  Measured on the
     * 64-repository workspace, multi-row writes raise peak RSS by ~100-240 MiB
     * without a throughput gain (SQLite accumulates per-statement memory inside
     * a repository transaction), so the per-row path is the default and batching
     * stays available for measurement via CYBER_WS_BATCH_ROWS. */
    size_t batch_rows = 0;
    bool   batch_files_fresh = true;
    std::vector<PendingFileRow> file_batch;
    std::vector<PendingSymRow>  sym_batch;
    Stmt   b_file;
    size_t b_file_rows = 0;
    bool   b_file_upsert = false;
    Stmt   b_sym;
    size_t b_sym_rows = 0;
    std::string b_sym_table;
};

/* Resident set / high-water mark of this process, in KiB, from
 * /proc/self/status (VmRSS / VmHWM).  0 on NODATA. */
uint64_t rss_kib(const char* field) {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind(field, 0) != 0) continue;
        uint64_t kib = 0;
        if (std::sscanf(line.c_str(), "%*s %lu kB", &kib) == 1) return kib;
        return 0;
    }
    return 0;
}

uint64_t rss_high_water_kib() { return rss_kib("VmHWM:"); }

/* Give freed per-repository/per-phase buffers back to the OS.  glibc keeps
 * freed chunks in its arenas, so RSS would otherwise ratchet to the sum of
 * every phase's peak even though each phase's live set is much smaller.
 * malloc_trim is a no-op on non-glibc platforms. */
void release_free_memory() {
#if defined(__GLIBC__)
    (void)malloc_trim(0);
#endif
}

/* Returns `slot` ready for use: prepared on first use, reset (cursor and
 * bindings) on every later use. */
sqlite3_stmt* hot(RunState& st, Stmt& slot, const char* sql) {
    if (slot.get() == nullptr) {
        slot = prepare(st.db, sql);
    } else {
        SqliteApi::get().reset(slot.get());
        SqliteApi::get().clear_bindings(slot.get());
    }
    return slot.get();
}

uint64_t ns_since(const std::chrono::steady_clock::time_point& t) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::steady_clock::now() - t)
                                     .count());
}

void set_truncated(RunState& st, const std::string& reason) {
    if (!st.stop) {
        st.stop = true;
        st.res->truncated = true;
        st.res->reason = reason;
        st.cut_at = std::chrono::steady_clock::now();
        st.cut_marked = true;
    }
}

/* "(?,?,...)" for `rows` rows of `cols` bound columns. */
std::string value_placeholders(size_t rows, size_t cols) {
    std::string out;
    out.reserve(rows * (cols * 2 + 3));
    for (size_t r = 0; r < rows; ++r) {
        if (r != 0) out += ',';
        out += '(';
        for (size_t c = 0; c < cols; ++c) {
            if (c != 0) out += ',';
            out += '?';
        }
        out += ')';
    }
    return out;
}

/* Executes the queued file rows as one statement.  The fresh/upsert variant is
 * part of the prepared-statement key: a cached statement from another
 * repository must never be reused with the other conflict policy.  A
 * multi-row upsert applies row by row in VALUES order, exactly like the
 * per-row path it replaces. */
void flush_file_batch(RunState& st) {
    if (st.file_batch.empty()) return;
    const auto t_db = std::chrono::steady_clock::now();
    const size_t rows = st.file_batch.size();
    const bool upsert = !st.batch_files_fresh;
    sqlite3_stmt* s = nullptr;
    if (st.b_file.get() != nullptr && st.b_file_rows == rows && st.b_file_upsert == upsert) {
        SqliteApi::get().reset(st.b_file.get());
        SqliteApi::get().clear_bindings(st.b_file.get());
        s = st.b_file.get();
    } else {
        std::string sql =
            "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
            "language,parse_state,dev,ino) VALUES " +
            value_placeholders(rows, 10);
        if (upsert) {
            sql +=
                " ON CONFLICT(repo_uid,rel_path) DO UPDATE SET size=excluded.size,"
                "mtime_ns=excluded.mtime_ns,alloc_bytes=excluded.alloc_bytes,"
                "sha256=excluded.sha256,language=excluded.language,"
                "parse_state=excluded.parse_state,dev=excluded.dev,ino=excluded.ino";
        }
        st.b_file = prepare(st.db, sql.c_str());
        st.b_file_rows = rows;
        st.b_file_upsert = upsert;
        s = st.b_file.get();
    }
    int p = 1;
    for (const auto& r : st.file_batch) {
        bind_text(s, p++, r.repo_uid);
        bind_text(s, p++, r.rel_path);
        bind_i64(s, p++, r.size);
        bind_i64(s, p++, r.mtime_ns);
        bind_i64(s, p++, r.alloc_bytes);
        bind_text(s, p++, r.sha256);
        bind_text(s, p++, r.language);
        bind_text(s, p++, r.parse_state);
        bind_i64(s, p++, r.dev);
        bind_i64(s, p++, r.ino);
    }
    step_done(s, "file batch insert");
    st.file_batch.clear();
    st.t_db_ns += ns_since(t_db);
}

/* Executes the queued symbol rows as one INSERT OR REPLACE.  SQLite applies
 * the rows in VALUES order, so a duplicate symbol_uid inside one statement
 * ends with the same last-writer row the serial path produced. */
void flush_sym_batch(RunState& st) {
    if (st.sym_batch.empty()) return;
    const auto t_db = std::chrono::steady_clock::now();
    /* Staging keeps the same statement shape; only the destination heap table
     * differs (it has no primary-key index to maintain). */
    const char* table = st.symbol_stage ? "symbols_load" : "symbols";
    const size_t rows = st.sym_batch.size();
    sqlite3_stmt* s = nullptr;
    if (st.b_sym.get() != nullptr && st.b_sym_rows == rows && st.b_sym_table == table) {
        SqliteApi::get().reset(st.b_sym.get());
        SqliteApi::get().clear_bindings(st.b_sym.get());
        s = st.b_sym.get();
    } else {
        const std::string sql =
            std::string("INSERT OR REPLACE INTO ") + table +
            "(symbol_uid,repo_uid,unit_id,language,usr,"
            "qname,kind,file,line,signature_sha,signature_json,"
            "signature_digest_v2,signature_version) VALUES " +
            value_placeholders(rows, 13);
        st.b_sym = prepare(st.db, sql.c_str());
        st.b_sym_rows = rows;
        st.b_sym_table = table;
        s = st.b_sym.get();
    }
    int p = 1;
    for (const auto& r : st.sym_batch) {
        bind_text(s, p++, r.symbol_uid);
        bind_text(s, p++, r.repo_uid);
        bind_text(s, p++, r.unit_id);
        bind_text(s, p++, r.language);
        bind_text(s, p++, r.usr);
        bind_text(s, p++, r.qname);
        bind_text(s, p++, r.kind);
        bind_text(s, p++, r.file);
        bind_i64(s, p++, r.line);
        bind_text(s, p++, r.signature_sha);
        bind_opt_text(s, p++, r.signature_json);
        bind_opt_text(s, p++, r.signature_digest_v2);
        bind_i64(s, p++, r.signature_version);
    }
    step_done(s, "symbol batch insert");
    st.sym_batch.clear();
    st.t_db_ns += ns_since(t_db);
}

/* File rows first, then symbol rows: each table keeps its serial order. */
void flush_batch(RunState& st) {
    flush_file_batch(st);
    flush_sym_batch(st);
}

/* ------------------------------------------------------- first-pass staging
 *
 * With an empty symbol ledger the primary-key B-tree is pure overhead for the
 * duration of the walk: every row is a fresh key, so there is no conflict to
 * probe and no page to re-find, yet SQLite still descends a random 69-byte
 * text key and splits leaves.  Staging appends to a heap table instead and
 * copies once, in primary-key order, before resolution.  The copy leaves
 * `symbols` byte-identical in rows and schema to the per-row path (the table
 * itself is created exactly as before; only the insert route changes).
 *
 * A run killed before the copy leaves committed stage rows behind.  They are
 * folded on the next open, exactly as the final copy would have, which is
 * idempotent (OR REPLACE of identical rows) and keeps an existing ledger's
 * identity.
 */
constexpr char kSymbolColumnList[] =
    "symbol_uid,repo_uid,unit_id,language,usr,qname,kind,file,line,signature_sha,"
    "signature_json,signature_digest_v2,signature_version";

constexpr char kSymbolStageCreate[] =
    "CREATE TABLE IF NOT EXISTS symbols_load("
    "  symbol_uid TEXT NOT NULL,"
    "  repo_uid TEXT NOT NULL,"
    "  unit_id TEXT NOT NULL,"
    "  language TEXT NOT NULL,"
    "  usr TEXT NOT NULL,"
    "  qname TEXT NOT NULL,"
    "  kind TEXT NOT NULL,"
    "  file TEXT NOT NULL,"
    "  line INTEGER NOT NULL,"
    "  signature_sha TEXT NOT NULL,"
    "  signature_json TEXT,"
    "  signature_digest_v2 TEXT,"
    "  signature_version INTEGER NOT NULL DEFAULT 0);";

constexpr char kSymbolStageFoldHead[] = "INSERT OR REPLACE INTO symbols(";
std::string symbol_stage_fold_sql() {
    /* Emission order (stage rowid) is the serial path's insert order, so
     * INSERT OR REPLACE collapses duplicates last-writer-wins exactly as the
     * per-row path did.  Ordering by the primary key instead was measured
     * slower: the external sort of the full payload cost more than the
     * random B-tree insert it avoided once the ledger fits the page cache
     * (18.1 s sorted vs 11.1 s in emission order for 2.36M rows). */
    return std::string(kSymbolStageFoldHead) + kSymbolColumnList + ") SELECT " +
           kSymbolColumnList + " FROM symbols_load ORDER BY rowid;";
}

void fold_symbol_stage(sqlite3* db) {
    {
        Stmt s = prepare(db, "SELECT 1 FROM sqlite_master WHERE type='table' "
                             "AND name='symbols_load' LIMIT 1");
        if (SqliteApi::get().step(s.get()) != SQLITE_ROW) return;
    }
    ensure_column(db, "symbols", "signature_json", "TEXT");
    ensure_column(db, "symbols", "signature_digest_v2", "TEXT");
    ensure_column(db, "symbols", "signature_version", "INTEGER NOT NULL DEFAULT 0");
    const bool added_sig_json = ensure_column(db, "symbols_load", "signature_json", "TEXT");
    const bool added_sig_v2 = ensure_column(db, "symbols_load", "signature_digest_v2", "TEXT");
    const bool added_sig_ver = ensure_column(db, "symbols_load", "signature_version",
                                             "INTEGER NOT NULL DEFAULT 0");
    const bool legacy_stage = added_sig_json || added_sig_v2 || added_sig_ver;
    const std::string fold = symbol_stage_fold_sql();
    exec_sql(db, "BEGIN");
    try {
        if (legacy_stage) {
            exec_sql(db, "UPDATE files SET mtime_ns=-1 WHERE EXISTS ("
                         "SELECT 1 FROM symbols_load l WHERE l.repo_uid=files.repo_uid "
                         "AND l.file=files.rel_path)");
        }
        exec_sql(db, fold.c_str());
        exec_sql(db, "DROP TABLE symbols_load");
        exec_sql(db, "COMMIT");
    } catch (...) {
        exec_sql(db, "ROLLBACK");
        throw;
    }
}

/* Rows per multi-row statement.  CYBER_WS_BATCH_ROWS=0|1 is the negative
 * control (per-row path).  The cap respects SQLITE_MAX_VARIABLE_NUMBER: 999
 * before SQLite 3.32.0, 32766 since, with 10 bound columns per row. */
size_t batch_row_limit() {
    const uint64_t want = env_u64("CYBER_WS_BATCH_ROWS", 0);
    if (want <= 1) return static_cast<size_t>(want);
    const int version = SqliteApi::get().libversion_number();
    const uint64_t max_vars = version >= 3032000 ? 25000ull : 900ull;
    const uint64_t cap = std::max<uint64_t>(1, max_vars / 10ull);
    return static_cast<size_t>(std::min(want, cap));
}

void record_nodata(sqlite3* db, std::string_view scope, std::string_view key,
                   std::string_view reason) {
    Stmt s = prepare(db, "INSERT OR IGNORE INTO nodata(scope,key,reason) VALUES(?,?,?)");
    bind_text(s.get(), 1, scope);
    bind_text(s.get(), 2, key);
    bind_text(s.get(), 3, reason);
    step_done(s.get(), "nodata");
}

/* Cached-statement variant for loops that record many typed rows. */
void record_nodata(StmtCache& cache, std::string_view scope, std::string_view key,
                   std::string_view reason) {
    sqlite3_stmt* s =
        cache.take("INSERT OR IGNORE INTO nodata(scope,key,reason) VALUES(?,?,?)");
    bind_text(s, 1, scope);
    bind_text(s, 2, key);
    bind_text(s, 3, reason);
    step_done(s, "nodata");
}

/* Version of the persisted symbol identity (see symbol_identity_v2).  A ledger
 * minted by another version cannot be extended: files skipped as unchanged
 * would keep their old rows while re-indexed files got new ones, so one file
 * would have two identities.  The workspace ledger is regenerable from source,
 * so the derived tables are dropped and rebuilt; repos keeps its root/uid
 * mapping and a typed NODATA row records that a reindex happened.  The
 * fingerprint and resolution meta are derived state of the wiped rows and are
 * cleared with them. */
constexpr char kIdentityVersion[] = "2";

void ensure_identity_version(sqlite3* db) {
    if (meta_get(db, "index:identity-version") == kIdentityVersion) return;
    bool had_rows = false;
    {
        Stmt s = prepare(db,
                         "SELECT (SELECT COUNT(*) FROM symbols) + "
                         "(SELECT COUNT(*) FROM files)");
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            had_rows = SqliteApi::get().column_int64(s.get(), 0) > 0;
        }
    }
    if (had_rows) {
        exec_sql(db, "BEGIN");
        exec_sql(db,
                 "DELETE FROM edges;"
                 "DELETE FROM proposals;"
                 "DELETE FROM promotions;"
                 "DELETE FROM symbols;"
                 "DELETE FROM files;"
                 "DELETE FROM nodata;"
                 "DELETE FROM meta WHERE key LIKE 'repo:fingerprint:%' "
                 "  OR key = 'resolved' OR key LIKE 'build_evidence:%';"
                 "UPDATE repos SET indexed_ns=0, state='pending', "
                 "  duplicate_of_repo_uid='';");
        exec_sql(db, "COMMIT");
        record_nodata(db, "run", "identity", "reindex:identity-v2");
    }
    meta_put(db, "index:identity-version", kIdentityVersion);
}

/* Emit one warning per stray top-level artifact tree under the scan root.
 * The warning is both an operator line on stderr and a typed `hygiene` NODATA
 * row, so the evidence survives the terminal.  A scan root that is itself a
 * repository is exempt: `build/` there is an ordinary in-repo output. */
uint64_t report_hygiene(sqlite3* db, const fs::path& root) {
    std::error_code ec;
    const bool root_is_repo = fs::exists(root / ".git", ec) || fs::exists(root / ".cyber", ec);
    ec.clear();
    if (root_is_repo) return 0;

    std::vector<std::string> strays;
    fs::directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    if (ec) return 0;
    for (; it != fs::directory_iterator(); it.increment(ec)) {
        if (ec) break;
        const std::string name = it->path().filename().string();
        std::error_code sec;
        if (!it->is_directory(sec) || sec) continue;
        if (is_hygiene_stray_dir(name)) strays.push_back(name);
    }
    std::sort(strays.begin(), strays.end());
    for (const auto& name : strays) {
        record_nodata(db, "hygiene", name, "stray-top-level-dir");
        std::cerr << "workspace hygiene: warning: stray top-level directory '" << name
                  << "' under " << root.string()
                  << " (artifact tree, not a repository)\n";
    }
    return strays.size();
}

std::string repo_uid_for(sqlite3* db, const fs::path& root, uint64_t dev, uint64_t ino) {
    {
        Stmt s = prepare(db, "SELECT repo_uid FROM repos WHERE dev=? AND ino=? LIMIT 1");
        bind_i64(s.get(), 1, dev);
        bind_i64(s.get(), 2, ino);
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) return col_text(s.get(), 0);
    }
    {
        Stmt s = prepare(db, "SELECT repo_uid FROM repos WHERE root_path=? LIMIT 1");
        bind_text(s.get(), 1, root.string());
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) return col_text(s.get(), 0);
    }
    const std::string key = std::to_string(dev) + ":" + std::to_string(ino) + ":" + root.string();
    return "repo_" + cyber::core::sha256_hex(key).substr(0, 26);
}

/* A repository record handled inline in index(). */
struct RepoState {
    std::string uid;
    fs::path    root;
    uint64_t    dev = 0;
    uint64_t    ino = 0;
    std::string git_root_commit;
    bool        complete = false;
    uint64_t    sparse = 0;
    uint64_t    oversize = 0;
    uint64_t    binary = 0;
    uint64_t    no_parser = 0;
    uint64_t    data_only = 0;
    /* Per-repo bounded budget (Plan 31 §4.4).  A cut here leaves this repo
     * partial but never stops the run: the next repository still gets its
     * slice.  0 means unlimited. */
    uint64_t    files_visited = 0;
    uint64_t    file_budget = 0;
    bool        has_deadline = false;
    std::chrono::steady_clock::time_point deadline{};
    std::string budget_reason;
    /* Sorted (rel_path, sha256, size) parts folded into the content
     * fingerprint at the end of a complete walk. */
    std::vector<std::string> fingerprint_parts;
    /* Agent-state directories (.opencode/state/cwm/...) pruned pre-descent. */
    uint64_t    cwm_pruned = 0;
    /* Non-empty when this repository is an exact copy of an indexed one. */
    std::string duplicate_of;
    /* No persisted file row for this repository at the start of its walk: the
     * incremental probe can never hit and no per-file symbol can pre-exist. */
    bool        fresh = false;
};

/* ------------------------------------------------------------ parse pool
 *
 * The walk itself is cheap (readdir, one stat, one PK probe) but reading,
 * hashing and parsing a file is not: measured on the real workspace they were
 * 44% of the index loop while the single-threaded writer sat idle waiting for
 * them.  This pool moves read+sha256+parse onto one worker per PHYSICAL core
 * (SMT siblings are never used) and hands the results back in submission
 * order, so the writer persists exactly the sequence the serial path would
 * have produced - same rows, same counters, same digest.
 *
 * The pool never touches sqlite: only the main thread writes.
 */
struct ParseJob {
    std::string repo_uid;
    fs::path    abs;
    std::string rel;
    uint64_t    size = 0;
    uint64_t    mtime = 0;
    uint64_t    alloc = 0;
    uint64_t    ino = 0;
    uint64_t    dev = 0;
    LangClass   lc;
    uint64_t    seq = 0;
};

struct ParseDone {
    ParseJob               job;
    std::string            sha;
    std::string            parse_state;
    std::vector<SymbolOut> symbols;
    std::vector<RefOut>    refs;
    uint64_t               bytes = 0;     /* content bytes actually read */
    uint64_t               read_ns = 0;
    uint64_t               parse_ns = 0;
    uint64_t               parse_us = 0;
    bool                   parsed = false;
    /* Plan 19 §6.5: span-only findings from ingestion scan.  The parsed
     * content is redacted when findings exist; raw secret bytes are never
     * retained in this struct beyond the worker's local buffer. */
    std::vector<SecretFinding> secrets;
    bool                   secret_scanned = false;
    std::string            content;      /* only when the caller asks to keep it */
    std::exception_ptr     error;
};

/* Defined with the symbol model below; declared here because the parse
 * workers mint persisted identities before the writer sees the row. */
std::string symbol_identity_input(std::string_view repo_uid, std::string_view unit_id,
                                  std::string_view language, std::string_view usr,
                                  std::string_view file, std::string_view qname,
                                  std::string_view kind);

/* Hash independent strings 8 at a time through the runtime-dispatched AVX2
 * batch kernel (the scalar twin on a non-AVX2 host).  Output is the same
 * lowercase hex sha256_hex() would return, in input order. */
void hash_strings_hex(const std::vector<std::string>& inputs, std::vector<std::string>& out) {
    out.resize(inputs.size());
    const char* empty = "";
    const IndexerRungInfo& rung = indexer_rung_info();
    for (size_t i = 0; i < inputs.size(); i += 8) {
        const uint8_t* ptrs[8];
        size_t lens[8];
        cyber::core::Sha256Digest dig[8];
        const size_t n = std::min<size_t>(8, inputs.size() - i);
        for (size_t j = 0; j < n; ++j) {
            ptrs[j] = reinterpret_cast<const uint8_t*>(inputs[i + j].data());
            lens[j] = inputs[i + j].size();
        }
        for (size_t j = n; j < 8; ++j) {
            ptrs[j] = reinterpret_cast<const uint8_t*>(empty);
            lens[j] = 0;
        }
        if (rung.avx2) {
            g_ws_hash_avx2.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_ws_hash_scalar.fetch_add(1, std::memory_order_relaxed);
            if (rung.hw_avx2 && rung.forced_scalar) {
                g_ws_hash_fallback.fetch_add(1, std::memory_order_relaxed);
            }
        }
        cyber::core::sha256_batch8_avx2(ptrs, lens, dig);
        for (size_t j = 0; j < n; ++j) out[i + j] = cyber::core::sha256_hex(dig[j]);
    }
}

/* read + sha256 + binary sniff + parse for one file.  Pure: no shared state,
 * so any number of these can run at once. */
ParseDone run_parse_job(ParseJob job, bool keep_content = false) {
    ParseDone done;
    done.job = std::move(job);
    std::string content;
    const auto t_read = std::chrono::steady_clock::now();
    if (!read_file(done.job.abs, done.job.size, content)) {
        done.parse_state = "NODATA:read-failed";
        done.read_ns = ns_since(t_read);
        return done;
    }
    done.bytes = done.job.size;
    done.sha = cyber::core::sha256_hex(std::string_view(content));
    done.read_ns = ns_since(t_read);
    /* Secret scan runs before any parser sees the bytes.  On a hit the parser
     * receives the fortress-redacted text and only spans/kind/hash are kept. */
    if (secret_scan_enabled()) {
        done.secret_scanned = true;
        scan_content_secrets(done.job.repo_uid, done.job.rel, content, done.secrets);
        if (!done.secrets.empty()) content = cyber::fortress::redact_secrets(content);
    }
    const size_t sniff = std::min<size_t>(content.size(), 8192);
    if (indexer_contains_nul(content.data(), sniff)) {
        done.parse_state = "NODATA:binary";
        if (keep_content) done.content = std::move(content);
        return done;
    }
    const auto t_parse = std::chrono::steady_clock::now();
    kg::AstIngestor ingestor;
    const kg::ParseResult parsed =
        ingestor.parse_file(done.job.repo_uid, done.job.rel, content, done.job.lc.parser);
    for (const auto& s : parsed.symbols) {
        SymbolOut so;
        so.kind = s.kind;
        so.name = s.name;
        so.qname = s.qname;
        so.usr = s.usr.empty() ? (s.kind + ":" + s.qname) : s.usr;
        so.line = s.span.start_line;
        done.symbols.push_back(std::move(so));
    }
    for (const auto& e : parsed.edges) {
        if (e.relation_name == "includes" || e.relation_name == "imports") {
            done.refs.push_back({e.relation_name == "includes" ? "include" : "import",
                                 e.dst_qname, e.span.start_line});
        }
    }
    if (done.job.lc.parser == SourceLanguage::Unknown) {
        lex_fallback(content, done.symbols, done.refs);
    }
    /* Structured interface facts for the persisted symbols.  The declaration
     * scanner is lexical and deterministic; a symbol with no matching
     * declaration keeps an empty signature (typed absence), never a guess. */
    if (env_u64("CYBER_WS_STRUCTURED_SIGNATURES", 1) != 0 &&
        (done.job.lc.parser == kg::SourceLanguage::Cpp ||
         (done.job.lc.parser == kg::SourceLanguage::Unknown && !done.symbols.empty()))) {
        const std::vector<kg::InterfaceSymbol> ifaces =
            kg::parse_interface_symbols(content, done.job.rel);
        if (!ifaces.empty()) {
            std::map<std::string, std::vector<size_t>, std::less<>> by_q;
            std::map<std::string, std::vector<size_t>, std::less<>> by_simple;
            std::vector<bool> matched(ifaces.size(), false);
            for (size_t idx = 0; idx < ifaces.size(); ++idx) {
                const auto& it = ifaces[idx];
                by_q[it.qname].push_back(idx);
                const std::size_t sep = it.qname.rfind("::");
                const std::string simple =
                    sep == std::string::npos ? it.qname : it.qname.substr(sep + 2);
                by_simple[simple].push_back(idx);
            }
            auto pick = [&ifaces](const std::vector<size_t>& cands, uint32_t line) -> size_t {
                size_t nearest = ifaces.size();
                uint32_t best = 3;  // a match more than two lines away is not the same decl
                for (const size_t ci : cands) {
                    const auto& c = ifaces[ci];
                    if (c.line == line) return ci;
                    const uint32_t d = c.line > line ? c.line - line : line - c.line;
                    if (d < best) {
                        best = d;
                        nearest = ci;
                    }
                }
                return nearest;
            };
            auto fill_sig = [](SymbolOut& s, const kg::InterfaceSymbol& iface) {
                SymbolSignature sig;
                sig.return_type = iface.return_type;
                sig.param_types = iface.param_types;
                sig.is_const = iface.is_const;
                sig.is_noexcept = iface.is_noexcept;
                sig.qualifiers = iface.qualifiers;
                sig.contract_id = iface.contract_id;
                sig.abi_fingerprint = iface.abi_fingerprint;
                sig.type_size = iface.type_size;
                s.sig_json = sig.to_json();
                if (!s.sig_json.empty()) {
                    s.sig_v2 = sig.digest_v2();
                    s.sig_version = sig.version;
                }
            };
            for (auto& s : done.symbols) {
                size_t match_idx = ifaces.size();
                const auto q = by_q.find(s.qname);
                if (q != by_q.end()) match_idx = pick(q->second, s.line);
                if (match_idx == ifaces.size()) {
                    const auto n = by_simple.find(simple_name(s.name.empty() ? s.qname : s.name));
                    if (n != by_simple.end()) match_idx = pick(n->second, s.line);
                }
                if (match_idx == ifaces.size()) continue;
                matched[match_idx] = true;
                fill_sig(s, ifaces[match_idx]);
            }
            if (done.job.lc.parser == kg::SourceLanguage::Cpp) {
                for (size_t idx = 0; idx < ifaces.size(); ++idx) {
                    if (matched[idx]) continue;
                    const auto& iface = ifaces[idx];
                    SymbolOut so;
                    so.kind = iface.kind;
                    const std::size_t sep = iface.qname.rfind("::");
                    so.name = sep == std::string::npos ? iface.qname : iface.qname.substr(sep + 2);
                    so.qname = iface.qname;
                    so.usr = "decl:" + iface.qname;
                    so.line = iface.line;
                    fill_sig(so, iface);
                    done.symbols.push_back(std::move(so));
                }
            }
        }
    }
    /* Persisted identity and signature for every emitted symbol and reference
     * are pure per-file functions, so they are computed here, 8 hashes at a
     * time, instead of serially on the single ledger writer.  The writer only
     * binds and inserts the finished values.  CYBER_WS_PRECOMPUTE_HASHES=0 is
     * the matched control (the writer hashes each row as before). */
    if (env_u64("CYBER_WS_PRECOMPUTE_HASHES", 1) != 0) {
        const size_t n = done.symbols.size() + done.refs.size();
        if (n != 0) {
            std::vector<std::string> inputs;
            inputs.reserve(2 * n);
            for (const auto& s : done.symbols) {
                inputs.push_back(symbol_identity_input(done.job.repo_uid, done.job.repo_uid,
                                                       done.job.lc.name, s.usr, done.job.rel,
                                                       s.qname, s.kind));
                inputs.push_back(s.kind + "|" + s.qname + "|" + s.usr + "|" +
                                 (s.name.empty() ? s.qname : s.name));
            }
            for (const auto& r : done.refs) {
                const std::string usr = r.kind + ":" + r.target;
                inputs.push_back(symbol_identity_input(done.job.repo_uid, done.job.repo_uid,
                                                       done.job.lc.name, usr, done.job.rel,
                                                       r.target, r.kind));
                inputs.push_back(r.kind + "|" + r.target + "|" + usr + "|" + r.target);
            }
            std::vector<std::string> hex;
            hash_strings_hex(inputs, hex);
            size_t k = 0;
            for (auto& s : done.symbols) {
                s.uid = "sym2_" + hex[k];
                s.sig = hex[k + 1];
                k += 2;
            }
            for (auto& r : done.refs) {
                r.uid = "sym2_" + hex[k];
                r.sig = hex[k + 1];
                k += 2;
            }
        }
    }
    done.parse_ns = ns_since(t_parse);
    done.parse_us = static_cast<uint64_t>(parsed.parse_us);
    done.parsed = true;
    done.parse_state = "PARSED";
    if (keep_content) done.content = std::move(content);
    return done;
}

/* Best-effort pin to one logical CPU (a physical core's primary thread). */
void pin_this_thread(uint32_t cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)::sched_setaffinity(0, sizeof(set), &set);
}

class ParsePool {
public:
    ParsePool(size_t workers, size_t capacity, size_t byte_cap,
              const std::vector<uint32_t>& pin)
        : capacity_(capacity), byte_cap_(byte_cap) {
        workers_.reserve(workers);
        for (size_t i = 0; i < workers; ++i) {
            const uint32_t cpu = pin.empty() ? UINT32_MAX : pin[i % pin.size()];
            auto body = [this, cpu]() {
                if (cpu != UINT32_MAX) pin_this_thread(cpu);
                worker();
            };
            try {
                workers_.emplace_back(body);
            } catch (const std::system_error&) {
                break; /* fewer workers is slower, never wrong */
            }
        }
    }

    ~ParsePool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_job_.notify_all();
        cv_done_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) t.join();
        }
    }

    ParsePool(const ParsePool&) = delete;
    ParsePool& operator=(const ParsePool&) = delete;

    size_t workers() const { return workers_.size(); }
    /* Queue bound: the writer drains once this many jobs are outstanding, so
     * finished-but-unpersisted results can never grow past it. */
    size_t capacity() const { return capacity_; }

    void submit(ParseJob job) {
        std::unique_lock<std::mutex> lk(mu_);
        /* Space is counted on the job queue and on the source bytes still in
         * flight (a parsed file's symbol set scales with its source), so a few
         * huge files can never hold the queue's worth of memory.  A result
         * waiting out of order must never block the producer, or submit()
         * would wait for a take() that only the blocked producer could
         * perform: done_ stays bounded by capacity_ + workers. */
        const size_t sz = job.size;
        cv_space_.wait(lk, [this, sz] {
            return stop_ || (jobs_.size() < capacity_ &&
                             (inflight_bytes_ + sz <= byte_cap_ || jobs_.empty()));
        });
        if (stop_) return;
        inflight_bytes_ += sz;
        job.seq = next_submit_++;
        jobs_.push_back(std::move(job));
        lk.unlock();
        cv_job_.notify_one();
    }

    /* Blocks until the next in-order result is ready. */
    ParseDone take() {
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this] { return done_.count(next_take_) != 0; });
        return take_locked(lk);
    }

    /* Non-blocking take: false when the next in-order result is not ready
     * yet.  Lets the writer persist without ever stalling on a slow head. */
    bool try_take(ParseDone& out) {
        std::unique_lock<std::mutex> lk(mu_);
        if (done_.count(next_take_) == 0) return false;
        out = take_locked(lk);
        return true;
    }

    /* Submitted but not yet persisted: jobs queued, jobs in a worker's hands
     * and finished results waiting for their turn.  (Counting only the queue is
     * wrong - a worker between pop and insert holds a job invisibly.) */
    size_t pending() {
        std::lock_guard<std::mutex> lk(mu_);
        return static_cast<size_t>(next_submit_ - next_take_);
    }

private:
    /* Caller holds mu_ and has already checked that next_take_ is ready. */
    ParseDone take_locked(std::unique_lock<std::mutex>& lk) {
        ParseDone out = std::move(done_[next_take_]);
        done_.erase(next_take_);
        ++next_take_;
        inflight_bytes_ -= std::min(inflight_bytes_, out.job.size);
        lk.unlock();
        cv_space_.notify_one();
        return out;
    }

    void worker() {
        for (;;) {
            ParseJob job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_job_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            cv_space_.notify_one();
            const uint64_t seq = job.seq;
            ParseDone done;
            try {
                done = run_parse_job(std::move(job));
            } catch (...) {
                done = ParseDone{};
                done.error = std::current_exception();
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                done_[seq] = std::move(done);
            }
            cv_done_.notify_one();
        }
    }

    std::mutex                          mu_;
    std::condition_variable             cv_job_;
    std::condition_variable             cv_done_;
    std::condition_variable             cv_space_;
    std::deque<ParseJob>                jobs_;
    std::map<uint64_t, ParseDone>       done_;
    uint64_t                            next_submit_ = 0;
    uint64_t                            next_take_ = 0;
    size_t                              capacity_ = 32;
    size_t                              byte_cap_ = 16ull << 20;
    size_t                              inflight_bytes_ = 0;
    bool                                stop_ = false;
    std::vector<std::thread>            workers_;
};

/* Worker count: physical cores only.  One is left for the writer thread, the
 * pool is capped at 8, and CYBER_WS_PARSE_WORKERS overrides (0 = auto,
 * 1 = serial). */
size_t parse_worker_count(uint64_t override) {
    if (override != 0) return override == 1 ? 0 : static_cast<size_t>(override);
    uint32_t physical = 0;
    const auto map = cyber::hardware::read_physical_core_map();
    if (map.measured && map.physical_count > 0) physical = map.physical_count;
    if (physical == 0) {
        const uint32_t logical = std::thread::hardware_concurrency();
        physical = logical > 1 ? (logical + 1) / 2 : 1;
    }
    if (physical <= 1) return 0;
    return std::min<size_t>(4, physical - 1);
}


void write_repo(sqlite3* db, const RepoState& r, RightsClass rights, PrivacyClass privacy,
                const std::string& state, uint64_t indexed_ns) {
    Stmt s = prepare(db,
                     "INSERT INTO repos(repo_uid,root_path,rights,privacy,git_root_commit,"
                     "indexed_ns,dev,ino,state,duplicate_of_repo_uid) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?) "
                     "ON CONFLICT(repo_uid) DO UPDATE SET root_path=excluded.root_path,"
                     "rights=excluded.rights,privacy=excluded.privacy,"
                     "git_root_commit=excluded.git_root_commit,indexed_ns=excluded.indexed_ns,"
                     "dev=excluded.dev,ino=excluded.ino,state=excluded.state,"
                     "duplicate_of_repo_uid=excluded.duplicate_of_repo_uid");
    const char* rights_name = rights == RightsClass::OwnerAuthorized ? "OwnerAuthorized"
                              : rights == RightsClass::Permissive    ? "Permissive"
                                                                    : "UnknownQuarantine";
    const char* privacy_name = privacy == PrivacyClass::Public   ? "Public"
                               : privacy == PrivacyClass::Internal ? "Internal"
                                                                   : "LocalOnly";
    bind_text(s.get(), 1, r.uid);
    bind_text(s.get(), 2, r.root.string());
    bind_text(s.get(), 3, rights_name);
    bind_text(s.get(), 4, privacy_name);
    bind_text(s.get(), 5, r.git_root_commit);
    bind_i64(s.get(), 6, indexed_ns);
    bind_i64(s.get(), 7, r.dev);
    bind_i64(s.get(), 8, r.ino);
    bind_text(s.get(), 9, state);
    bind_text(s.get(), 10, r.duplicate_of);
    step_done(s.get(), "repo upsert");
}

/* Persisted symbol identity, version 2.
 *
 * v1 (`kg::make_symbol_uid`) is H(repo | unit | language | usr): a path-free
 * *semantic* identity.  As the primary key of the `symbols` ledger it is
 * insufficient: two declarations with the same USR in different files become
 * one row and INSERT OR REPLACE keeps the last writer, so a definition is
 * silently lost.  v2 adds the locator and the qualified name (and the kind, so
 * a per-file module row can never collide with a declaration):
 *
 *   symbol_uid = "sym2_" + SHA256("symbol-identity-v2" | repo | unit |
 *                                 language | usr | file | qname | kind)
 *
 * The prefix and the version tag are part of the identity, so a row minted by
 * another version is recognisably different and is never mixed into this
 * ledger (see ensure_identity_version).  The locator `line` stays last-writer
 * data, not identity: within one file the same (usr, qname, kind) is one row.
 * The workspace ledger is regenerable from source; there is no row migration. */
std::string symbol_identity_input(std::string_view repo_uid, std::string_view unit_id,
                                  std::string_view language, std::string_view usr,
                                  std::string_view file, std::string_view qname,
                                  std::string_view kind) {
    std::string identity = "symbol-identity-v2";
    const auto add = [&identity](std::string_view part) {
        identity.push_back('\x1f');
        identity += std::to_string(part.size());
        identity.push_back(':');
        if (!part.empty()) identity.append(part.data(), part.size());
    };
    add(repo_uid);
    add(unit_id);
    add(language);
    add(usr);
    add(file);
    add(qname);
    add(kind);
    return identity;
}

std::string symbol_identity_v2(std::string_view repo_uid, std::string_view unit_id,
                               std::string_view language, std::string_view usr,
                               std::string_view file, std::string_view qname,
                               std::string_view kind) {
    return "sym2_" + cyber::core::sha256_hex(
                         symbol_identity_input(repo_uid, unit_id, language, usr, file, qname,
                                               kind));
}

/* Defined after index_one_file(); declared here because the serial path
 * persists through the same function the pipeline drain uses. */
void persist_file(RunState& st, RepoState& repo, const std::string& rel, const LangClass& lc,
                  uint64_t size, uint64_t mtime, uint64_t alloc, uint64_t dev, uint64_t ino,
                  const std::string& sha, const std::string& parse_state,
                  const std::vector<SymbolOut>& symbols, const std::vector<RefOut>& refs,
                  const std::vector<SecretFinding>& secret_findings, bool secret_scanned);
void apply_parse_done(RunState& st, RepoState& repo, ParseDone& done, bool from_pool);

void index_one_file(RunState& st, RepoState& repo, ParsePool* pool, const fs::path& abs,
                    const std::string& rel, const struct stat& sb, const LangClass& lc) {
    const uint64_t size = sb.st_size > 0 ? static_cast<uint64_t>(sb.st_size) : 0;
    const uint64_t blocks = sb.st_blocks > 0 ? static_cast<uint64_t>(sb.st_blocks) : 0;
    const uint64_t alloc = blocks * 512ull;
    const uint64_t mtime = mtime_ns_of(sb);
    const uint64_t ino = static_cast<uint64_t>(sb.st_ino);
    const uint64_t dev = static_cast<uint64_t>(sb.st_dev);

    ++st.res->files_seen;
    ++repo.files_visited;

    /* Incremental skip: (size, mtime_ns, inode) unchanged.  A repository with
     * no persisted file row cannot have one to compare against, so the probe is
     * skipped there (it would always miss) - the row is new by construction. */
    if (!repo.fresh) {
        const auto t_db = std::chrono::steady_clock::now();
        sqlite3_stmt* q = hot(st, st.h_file_sel,
                              "SELECT size,mtime_ns,ino,sha256 FROM files "
                              "WHERE repo_uid=? AND rel_path=?");
        bind_text(q, 1, repo.uid);
        bind_text(q, 2, rel);
        bool hit = false;
        uint64_t old_size = 0;
        uint64_t old_mtime = 0;
        uint64_t old_ino = 0;
        std::string old_sha;
        if (SqliteApi::get().step(q) == SQLITE_ROW) {
            hit = true;
            old_size = static_cast<uint64_t>(SqliteApi::get().column_int64(q, 0));
            old_mtime = static_cast<uint64_t>(SqliteApi::get().column_int64(q, 1));
            old_ino = static_cast<uint64_t>(SqliteApi::get().column_int64(q, 2));
            old_sha = col_text(q, 3);
        }
        /* Close the read cursor before any write below: the cached statement
         * must not outlive its use the way a per-call finalize would have. */
        SqliteApi::get().reset(q);
        st.t_db_ns += ns_since(t_db);
        if (hit && old_size == size && old_mtime == mtime && old_ino == ino) {
            /* The fingerprint must be identical on a resumed run, so the
             * persisted hash stands in for the content we did not re-read. */
            repo.fingerprint_parts.push_back(rel + '\x1f' + old_sha + '\x1f' +
                                             std::to_string(size));
            ++st.res->files_skipped;
            return;
        }
    }

    const uint64_t max_file = static_cast<uint64_t>(st.lim->max_file_mib) * kMiB;
    const bool manifest = lc.manifest;
    const bool sparse = size >= kMiB && alloc < size && (alloc * 8ull) < size;

    std::vector<SymbolOut> symbols;
    std::vector<RefOut> refs;

    /* Files with no registered parser are counted and skipped without parsing
     * their content (the extension decided it) - they still get a file row and
     * their module symbol, because both are resolution endpoints.  Sensitive
     * data/config files get a bounded secret scan before that row is written. */
    if (!lc.source) {
        ++repo.no_parser;
        std::vector<SecretFinding> secret_findings;
        const bool secret_scanned =
            scan_data_file_secrets(abs, rel, repo.uid, size, secret_findings);
        persist_file(st, repo, rel, lc, size, mtime, alloc, dev, ino, "", "NODATA:no-parser",
                     symbols, refs, secret_findings, secret_scanned);
        return;
    }
    if (sparse && !manifest) {
        ++repo.sparse;
        persist_file(st, repo, rel, lc, size, mtime, alloc, dev, ino, "",
                     "NODATA:sparse-full-hash", symbols, refs, {}, false);
        return;
    }
    if (size > max_file && !manifest) {
        ++repo.oversize;
        persist_file(st, repo, rel, lc, size, mtime, alloc, dev, ino, "",
                     "NODATA:oversize-metadata-only", symbols, refs, {}, false);
        return;
    }
    if (st.lim->max_bytes != 0 &&
        st.bytes_read + st.bytes_inflight + size > st.lim->max_bytes) {
        set_truncated(st, "max-bytes");
        return;
    }

    ParseJob job;
    job.repo_uid = repo.uid;
    job.abs = abs;
    job.rel = rel;
    job.size = size;
    job.mtime = mtime;
    job.alloc = alloc;
    job.ino = ino;
    job.dev = dev;
    job.lc = lc;

    if (pool != nullptr) {
        /* Read+hash+parse on a worker; the row is written by the in-order
         * drain in index_repo(). */
        st.bytes_inflight += size;
        pool->submit(std::move(job));
        return;
    }

    /* The payload store is shared mutable state, so it keeps the serial
     * path (and needs the content back from the parse job). */
    const bool keep_content = st.payload_store != nullptr && st.payload_rights_ok;
    ParseDone done = run_parse_job(std::move(job), keep_content);
    /* Default-deny: a file with a secret finding is never persisted into the
     * payload store, so the raw value cannot leak into `.chunks`. */
    if (st.payload_store != nullptr && st.payload_rights_ok && !done.sha.empty() &&
        done.secrets.empty()) {
        /* MEM-05: one physical blob per distinct payload.  put() only on
         * a miss keeps exactly one refcount per live blob, which is what
         * reconcile_chunk_store() then maintains. */
        if (st.payload_store->contains(done.sha)) {
            ++st.payload_dedup;
        } else {
            std::string cerr;
            if (!st.payload_store->put(done.content.data(), done.content.size(), &cerr).empty()) {
                ++st.payload_new;
                st.payload_bytes += done.content.size();
            }
        }
    }
    apply_parse_done(st, repo, done, false);
}

/* Persists one file row and its symbols.  Shared by the serial path and the
 * pipeline's in-order drain, so both write byte-identical rows. */
void persist_file(RunState& st, RepoState& repo, const std::string& rel, const LangClass& lc,
                  uint64_t size, uint64_t mtime, uint64_t alloc, uint64_t dev, uint64_t ino,
                  const std::string& sha, const std::string& parse_state,
                  const std::vector<SymbolOut>& symbols, const std::vector<RefOut>& refs,
                  const std::vector<SecretFinding>& secret_findings, bool secret_scanned) {
    /* Resolution-relevant change detection.  A replaced file whose symbol-uid
     * set is unchanged leaves the resolver's input identical: it reads file
     * paths, languages and symbol rows, never size/mtime/content hash.  So a
     * log that only grows cannot force a full replay, while any new, removed
     * or changed symbol (or a new path, whose old set is empty) does. */
    std::vector<std::string> old_uids;
    std::vector<std::string> old_names;
    if (!repo.fresh) {
        const auto t_old = std::chrono::steady_clock::now();
        Stmt q = prepare(st.db,
                         "SELECT symbol_uid,line,qname,kind FROM symbols "
                         "WHERE repo_uid=? AND file=?");
        bind_text(q.get(), 1, repo.uid);
        bind_text(q.get(), 2, rel);
        while (SqliteApi::get().step(q.get()) == SQLITE_ROW) {
            const std::string uid = col_text(q.get(), 0);
            old_uids.push_back(uid + '\x1f' +
                               std::to_string(SqliteApi::get().column_int64(q.get(), 1)));
            /* Only declarations can be a name-pass target.  Pairing the name
             * with its uid lets a kept name whose uid changed still enter the
             * delta, while a pure line move (same uid) stays out. */
            if (is_declaration_kind(col_view(q.get(), 3))) {
                old_names.push_back(col_text(q.get(), 2) + '\x1f' + uid);
            }
        }
        st.t_db_ns += ns_since(t_old);
    }
    const bool batched = st.batch_rows > 1;
    /* Persist the file row.  In a fresh repository no rel_path can repeat, so
     * the row is a plain INSERT - the upsert's conflict probe and update path
     * are pure overhead there.  The batched path queues the same row and lets
     * one statement cover up to batch_rows of them. */
    if (batched) {
        st.batch_files_fresh = repo.fresh;
        st.file_batch.push_back(PendingFileRow{repo.uid, rel, sha, lc.name, parse_state,
                                               size, mtime, alloc, dev, ino});
        if (st.file_batch.size() >= st.batch_rows) flush_file_batch(st);
    } else {
        const auto t_db = std::chrono::steady_clock::now();
        sqlite3_stmt* s = nullptr;
        if (repo.fresh) {
            s = hot(st, st.h_file_ins,
                    "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                    "language,parse_state,dev,ino) VALUES(?,?,?,?,?,?,?,?,?,?)");
        } else {
            s = hot(st, st.h_file_up,
                    "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                    "language,parse_state,dev,ino) VALUES(?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(repo_uid,rel_path) DO UPDATE SET size=excluded.size,"
                    "mtime_ns=excluded.mtime_ns,alloc_bytes=excluded.alloc_bytes,"
                    "sha256=excluded.sha256,language=excluded.language,"
                    "parse_state=excluded.parse_state,dev=excluded.dev,ino=excluded.ino");
        }
        bind_text(s, 1, repo.uid);
        bind_text(s, 2, rel);
        bind_i64(s, 3, size);
        bind_i64(s, 4, mtime);
        bind_i64(s, 5, alloc);
        bind_text(s, 6, sha);
        bind_text(s, 7, lc.name);
        bind_text(s, 8, parse_state);
        bind_i64(s, 9, dev);
        bind_i64(s, 10, ino);
        step_done(s, "file upsert");
        st.t_db_ns += ns_since(t_db);
    }
    repo.fingerprint_parts.push_back(rel + '\x1f' + sha + '\x1f' + std::to_string(size));
    ++st.res->files_indexed;

    /* Plan 19 §6.5: persist span-only secret findings for this file.  A
     * changed file's old spans are replaced; a clean file leaves zero rows. */
    if (secret_scanned) {
        ++st.res->secret_scanned;
        if (!secret_findings.empty()) {
            ++st.res->secret_files_with_secrets;
            st.res->secret_findings += secret_findings.size();
        }
    }
    if (!repo.fresh) {
        Stmt del = prepare(st.db,
                           "DELETE FROM secret_findings WHERE repo_uid=? AND rel_path=?");
        bind_text(del.get(), 1, repo.uid);
        bind_text(del.get(), 2, rel);
        step_done(del.get(), "secret finding delete");
    }
    for (const SecretFinding& f : secret_findings) {
        Stmt ins_f = prepare(st.db,
                             "INSERT OR REPLACE INTO secret_findings("
                             "repo_uid,rel_path,kind,span_offset,span_length,line,value_sha256) "
                             "VALUES(?,?,?,?,?,?,?)");
        bind_text(ins_f.get(), 1, repo.uid);
        bind_text(ins_f.get(), 2, rel);
        bind_text(ins_f.get(), 3, f.kind);
        bind_i64(ins_f.get(), 4, f.offset);
        bind_i64(ins_f.get(), 5, f.length);
        bind_i64(ins_f.get(), 6, f.line);
        bind_text(ins_f.get(), 7, f.value_sha256);
        step_done(ins_f.get(), "secret finding insert");
    }

    const auto t_sym = std::chrono::steady_clock::now();
    /* Replace this file's symbols.  A fresh repository already had its whole
     * symbol set dropped once, so there is nothing per file to delete.  Every
     * queued insert precedes this delete in serial order, so the queue is
     * flushed first: a delete never overtakes an insert it would not have
     * overtaken on the per-row path. */
    if (!repo.fresh) {
        if (batched) flush_sym_batch(st);
        sqlite3_stmt* del =
            hot(st, st.h_sym_del, "DELETE FROM symbols WHERE repo_uid=? AND file=?");
        bind_text(del, 1, repo.uid);
        bind_text(del, 2, rel);
        step_done(del, "symbol delete");
    }

    sqlite3_stmt* ins = nullptr;
    if (!batched) {
        ins = hot(st, st.h_sym_ins,
                  st.symbol_stage
                      ? "INSERT OR REPLACE INTO symbols_load(symbol_uid,repo_uid,unit_id,"
                        "language,usr,qname,kind,file,line,signature_sha,signature_json,"
                        "signature_digest_v2,signature_version) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
                      : "INSERT OR REPLACE INTO symbols(symbol_uid,repo_uid,unit_id,language,"
                        "usr,qname,kind,file,line,signature_sha,signature_json,"
                        "signature_digest_v2,signature_version) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)");
    }
    std::vector<std::string> new_uids;
    std::vector<std::string> new_names;
    auto emit = [&](const std::string& kind, const std::string& name, const std::string& qname,
                   const std::string& usr, uint32_t line,
                   const std::string& pre_uid = {}, const std::string& pre_sig = {},
                   const std::string& pre_json = {}, const std::string& pre_sig_v2 = {},
                   uint32_t pre_version = 0) {
        const std::string uid =
            pre_uid.empty() ? symbol_identity_v2(repo.uid, repo.uid, lc.name, usr, rel, qname, kind)
                            : pre_uid;
        const std::string sig =
            pre_sig.empty() ? cyber::core::sha256_hex(kind + "|" + qname + "|" + usr + "|" + name)
                            : pre_sig;
        if (!repo.fresh) {
            new_uids.push_back(uid + '\x1f' + std::to_string(line));
            if (is_declaration_kind(kind)) new_names.push_back(qname + '\x1f' + uid);
        }
        if (batched) {
            st.sym_batch.push_back(PendingSymRow{uid, repo.uid, repo.uid, lc.name, usr, qname,
                                                 kind, rel, sig, pre_json, pre_sig_v2,
                                                 pre_version, line});
            if (st.sym_batch.size() >= st.batch_rows) flush_sym_batch(st);
        } else {
            SqliteApi::get().reset(ins);
            SqliteApi::get().clear_bindings(ins);
            bind_text(ins, 1, uid);
            bind_text(ins, 2, repo.uid);
            bind_text(ins, 3, repo.uid);
            bind_text(ins, 4, lc.name);
            bind_text(ins, 5, usr);
            bind_text(ins, 6, qname);
            bind_text(ins, 7, kind);
            bind_text(ins, 8, rel);
            bind_i64(ins, 9, line);
            bind_text(ins, 10, sig);
            bind_opt_text(ins, 11, pre_json);
            bind_opt_text(ins, 12, pre_sig_v2);
            bind_i64(ins, 13, pre_version);
            step_done(ins, "symbol insert");
        }
        ++st.res->symbols;
    };

    /* One module symbol per indexed file anchors include/import edges. */
    emit("module", rel, rel, "file:" + rel, 0);

    std::set<std::pair<std::string, std::string>> seen;
    for (const auto& s : symbols) {
        if (s.qname.empty() || s.kind.empty()) continue;
        if (!seen.insert({s.kind, s.qname}).second) continue;
        emit(s.kind, s.name.empty() ? s.qname : s.name, s.qname, s.usr, s.line, s.uid, s.sig,
             s.sig_json, s.sig_v2, s.sig_version);
    }
    for (const auto& r : refs) {
        if (r.target.empty()) continue;
        if (!seen.insert({r.kind, r.target}).second) continue;
        emit(r.kind, r.target, r.target, r.kind + ":" + r.target, r.line, r.uid, r.sig);
    }
    if (repo.fresh) {
        st.resolution_dirty = true;
    } else {
        std::sort(old_uids.begin(), old_uids.end());
        std::sort(new_uids.begin(), new_uids.end());
        if (old_uids != new_uids) {
            st.resolution_dirty = true;
            st.changed_files.emplace_back(repo.uid, rel);
            /* Both sides, as a set difference: a name that disappeared must
             * still pull its refs back in (they may now resolve elsewhere) and
             * a name that appeared must pull refs that could not resolve
             * before.  A symbol that only moved lines keeps its name and would
             * otherwise drag every reference sharing a common stem into the
             * closure for no decision change. */
            std::sort(old_names.begin(), old_names.end());
            std::sort(new_names.begin(), new_names.end());
            std::vector<std::string> name_delta;
            std::set_symmetric_difference(old_names.begin(), old_names.end(),
                                          new_names.begin(), new_names.end(),
                                          std::back_inserter(name_delta));
            for (const auto& q : name_delta) {
                const size_t sep = q.find('\x1f');
                st.changed_decl_names.push_back(
                    simple_name(sep == std::string::npos ? q : q.substr(0, sep)));
            }
            /* The file's own path identity, kept in a path namespace: a
             * reference targeting this file resolves through its path even
             * when no declaration changed (a brand-new file has no reverse
             * dependents yet).  The basename is the precise key; the extension
             * stem covers references that omit it, and an index file
             * (mod.rs, __init__.py, index.ts) is also addressed by its
             * package directory. */
            const std::string base = fs::path(rel).filename().string();
            if (!base.empty()) {
                st.changed_path_keys.push_back(base);
                const std::string_view fstem = file_stem_view(base);
                if (!fstem.empty() && fstem != base) {
                    st.changed_path_keys.emplace_back(fstem);
                }
                if (base == "mod.rs" || base == "__init__.py" || base == "index.ts" ||
                    base == "index.tsx" || base == "index.js" || base == "index.jsx") {
                    const std::string pkg = fs::path(rel).parent_path().filename().string();
                    if (!pkg.empty()) st.changed_path_keys.push_back(pkg);
                }
            }
        }
    }
    /* A re-indexed manifest whose symbol set happens to be unchanged (its
     * module row keeps the same uid) still moves build evidence.  Enter it in
     * the warm closure so the repository's references are re-resolved and the
     * build-evidence cache is consulted, instead of the outer no-op gate
     * skipping resolution entirely. */
    if (!repo.fresh && is_build_manifest(rel)) {
        st.resolution_dirty = true;
        st.changed_files.emplace_back(repo.uid, rel);
    }
    st.t_db_ns += ns_since(t_sym);
}

/* Folds one completed parse job into the run counters and writes its rows.
 * `from_pool` releases the byte reservation taken at submit time. */
void apply_parse_done(RunState& st, RepoState& repo, ParseDone& done, bool from_pool) {
    if (done.error) std::rethrow_exception(done.error);
    if (from_pool) st.bytes_inflight -= done.job.size;
    st.t_read_ns += done.read_ns;
    st.t_parse_ns += done.parse_ns;
    st.parse_us_sum += done.parse_us;
    if (done.parsed) ++st.files_parsed;
    if (done.bytes != 0) st.bytes_read += done.bytes;
    if (done.parse_state == "NODATA:binary") ++repo.binary;
    persist_file(st, repo, done.job.rel, done.job.lc, done.job.size, done.job.mtime,
                 done.job.alloc, done.job.dev, done.job.ino, done.sha, done.parse_state,
                 done.symbols, done.refs, done.secrets, done.secret_scanned);
}

/* Persists every job still in flight for this repository, in submission order.
 * Called at the end of a repository (and after a cut), so a savepoint is never
 * released with rows still owed to it. */
void drain_pool(RunState& st, RepoState& repo, ParsePool& pool) {
    while (pool.pending() != 0) {
        ParseDone done = pool.take();
        apply_parse_done(st, repo, done, true);
    }
}

/* Drops a repository's derived rows (used when it turns out to be an exact
 * duplicate of one already indexed).  Edges/proposals/promotions that lose an
 * endpoint are swept by resolve_workspace(). */
void purge_repo_rows(sqlite3* db, const std::string& uid) {
    for (const char* sql : {"DELETE FROM symbols WHERE repo_uid=?",
                            "DELETE FROM files WHERE repo_uid=?",
                            "DELETE FROM secret_findings WHERE repo_uid=?"}) {
        Stmt s = prepare(db, sql);
        bind_text(s.get(), 1, uid);
        step_done(s.get(), "duplicate repo purge");
    }
}

/* Counters snapshotted before a repository body: an exact-duplicate rolls the
 * body back and restores them, so the run never reports rolled-back work. */
struct RepoBodySnapshot {
    size_t       files_indexed = 0;
    size_t       symbols = 0;
    uint64_t     bytes_read = 0;
    uint64_t     payload_new = 0;
    uint64_t     payload_dedup = 0;
    uint64_t     payload_bytes = 0;
    size_t       secret_scanned = 0;
    size_t       secret_files_with_secrets = 0;
    size_t       secret_findings = 0;
    RightsClass  rights = RightsClass::UnknownQuarantine;
    PrivacyClass privacy = PrivacyClass::LocalOnly;
};

/* Opens one repository's body inside the caller's transaction: rights account,
 * refusal, savepoint, the partial repo row and the fresh-repository purge.
 * Returns the pre-body counter snapshot; `body_open` is false when the
 * repository was refused (its skipped row is already written) or rolled back.
 * Shared by the serial walk and the repo pipeline's writer, so both execute
 * exactly the same row sequence. */
RepoBodySnapshot repo_begin(RunState& st, RepoState& repo, const RepoEntry& entry,
                            sqlite3* db, bool& body_open) {
    body_open = false;
    RepoBodySnapshot before;
    constexpr UsePurpose kLocalPurpose = UsePurpose::LocalIndex;
    const RightsDecision decision = decide_repo_use(entry, kLocalPurpose);
    meta_put(db, "rights:class:" + repo.uid, rights_class_name(entry.rights));
    meta_put(db, "rights:decision:" + repo.uid,
             std::string(use_purpose_name(kLocalPurpose)) + "=" +
                 rights_decision_name(decision));

    const std::string refusal = rights_refusal_reason(entry, kLocalPurpose);
    if (!refusal.empty()) {
        record_nodata(db, "repo", repo.uid, refusal);
        write_repo(db, repo, entry.rights, entry.privacy, "skipped", 0);
        return before;
    }

    before.rights = entry.rights;
    before.privacy = entry.privacy;
    /* Rights default-deny: quarantined material is never packed into the
     * payload store (it would be a local copy outside its repo). */
    st.payload_rights_ok = entry.rights != RightsClass::UnknownQuarantine;

    /* One savepoint per repository: a duplicate can roll its whole body back
     * while the run keeps streaming forward.  Counters are snapshotted so a
     * rolled-back body never inflates the run's reported work. */
    before.files_indexed = st.res->files_indexed;
    before.symbols = st.res->symbols;
    before.bytes_read = st.bytes_read;
    before.payload_new = st.payload_new;
    before.payload_dedup = st.payload_dedup;
    before.payload_bytes = st.payload_bytes;
    before.secret_scanned = st.res->secret_scanned;
    before.secret_files_with_secrets = st.res->secret_files_with_secrets;
    before.secret_findings = st.res->secret_findings;
    exec_sql(db, "SAVEPOINT repo_body");
    write_repo(db, repo, entry.rights, entry.privacy, "partial", 0);

    /* Fresh repository: no persisted file row exists, so the per-file
     * incremental probe can never hit and no per-file symbol can pre-exist.
     * The whole symbol set is dropped once here instead of once per file. */
    {
        Stmt s = prepare(db, "SELECT 1 FROM files WHERE repo_uid=? LIMIT 1");
        bind_text(s.get(), 1, repo.uid);
        repo.fresh = SqliteApi::get().step(s.get()) != SQLITE_ROW;
    }
    if (repo.fresh && !st.bulk_load) {
        Stmt d = prepare(db, "DELETE FROM symbols WHERE repo_uid=?");
        bind_text(d.get(), 1, repo.uid);
        step_done(d.get(), "fresh repo symbol purge");
    }
    if (repo.fresh) {
        Stmt d = prepare(db, "DELETE FROM secret_findings WHERE repo_uid=?");
        bind_text(d.get(), 1, repo.uid);
        step_done(d.get(), "fresh repo secret purge");
    }
    /* A repository with no prior file rows contributes a whole new symbol set:
     * the warm closure cannot enumerate that delta cheaply, so the next
     * resolution is a full pass.  Set at the end of the repository body, after
     * the exact-duplicate rollback, so a copy that is rolled back never forces
     * one. */
    body_open = true;
    return before;
}

/* Closes a repository body: completeness, the exact-duplicate check (with its
 * rollback and counter restore), the final repo row and the typed NODATA
 * account.  The caller's transaction stays open; the caller commits. */
void repo_end(RunState& st, RepoState& repo, sqlite3* db, const RepoBodySnapshot& before,
              bool repo_cut) {
    flush_batch(st);
    repo.complete = !st.stop && !repo_cut;
    if (repo.cwm_pruned != 0) {
        meta_put(db, "repo:cwm-pruned:" + repo.uid, std::to_string(repo.cwm_pruned));
    }
    if (repo.complete) {
        /* Exact-duplicate fingerprint over the files actually visited.  The
         * parts are sorted first, so traversal order cannot change it. */
        std::string fingerprint;
        if (!repo.fingerprint_parts.empty()) {
            std::sort(repo.fingerprint_parts.begin(), repo.fingerprint_parts.end());
            std::string buf = "repo-fingerprint-v1";
            for (const auto& part : repo.fingerprint_parts) {
                buf.push_back('\n');
                buf += part;
            }
            fingerprint = cyber::core::sha256_hex(buf);
        }

        std::string owner;
        if (!fingerprint.empty()) {
            const auto it = st.fingerprint_owner.find(fingerprint);
            if (it != st.fingerprint_owner.end()) owner = it->second;
            if (owner.empty()) owner = meta_get(db, "repo:fingerprint:" + fingerprint);
            if (owner == repo.uid) owner.clear();
        }
        if (!owner.empty()) {
            exec_sql(db, "ROLLBACK TO repo_body");
            exec_sql(db, "RELEASE repo_body");
            st.res->files_indexed = before.files_indexed;
            st.res->symbols = before.symbols;
            st.bytes_read = before.bytes_read;
            st.payload_new = before.payload_new;
            st.payload_dedup = before.payload_dedup;
            st.payload_bytes = before.payload_bytes;
            st.res->secret_scanned = before.secret_scanned;
            st.res->secret_files_with_secrets = before.secret_files_with_secrets;
            st.res->secret_findings = before.secret_findings;
            /* A previous run may have indexed this path before it became a
             * duplicate; those derived rows are stale now.  When the
             * repository had no rows to begin with, nothing entered the
             * resolution input, so it must not force a full pass every run. */
            purge_repo_rows(db, repo.uid);
            if (!repo.fresh) {
                st.resolution_dirty = true;
                st.force_full_resolution = true;
            }
            repo.duplicate_of = owner;
            write_repo(db, repo, before.rights, before.privacy, "duplicate", 0);
            record_nodata(db, "repo", repo.uid, "duplicate-of:" + owner);
            return;
        }
        if (!fingerprint.empty()) {
            st.fingerprint_owner[fingerprint] = repo.uid;
            meta_put(db, "repo:fingerprint:" + fingerprint, repo.uid);
        }

        /* A previous run may have left a truncation NODATA behind; once the
         * repository is actually complete that history is no longer current. */
        Stmt d = prepare(db, "DELETE FROM nodata WHERE scope='repo' AND key=? "
                             "AND reason LIKE 'truncated:%'");
        bind_text(d.get(), 1, repo.uid);
        step_done(d.get(), "stale truncation cleanup");
        write_repo(db, repo, before.rights, before.privacy, "complete", cyber::core::now_ns());
        ++st.res->repos_indexed;
    } else {
        write_repo(db, repo, before.rights, before.privacy, "partial", 0);
    }
    exec_sql(db, "RELEASE repo_body");

    if (repo.fresh && st.res->files_indexed != before.files_indexed) {
        st.force_full_resolution = true;
    }
    if (repo_cut) {
        record_nodata(db, "repo", repo.uid, "truncated:" + repo.budget_reason);
    }
    if (repo.sparse != 0) record_nodata(db, "repo", repo.uid, "sparse-full-hash:" + std::to_string(repo.sparse));
    if (repo.oversize != 0) record_nodata(db, "repo", repo.uid, "oversize-metadata-only:" + std::to_string(repo.oversize));
    if (repo.binary != 0) record_nodata(db, "repo", repo.uid, "binary:" + std::to_string(repo.binary));
    if (repo.no_parser != 0) record_nodata(db, "repo", repo.uid, "no-parser:" + std::to_string(repo.no_parser));
    if (!repo.complete && !repo_cut) record_nodata(db, "repo", repo.uid, "truncated:" + st.res->reason);
}

/* A directory entry as readdir reports it: the name and the d_type the
 * filesystem already carries.  DT_UNKNOWN keeps exact behaviour through an
 * lstat fallback in the caller. */
struct WalkEntry {
    std::string   name;
    unsigned char type = DT_UNKNOWN;
};

/* One pass of raw readdir over `dir`, sorted by name.  std::filesystem's
 * directory_iterator stats every entry even where d_type already carries the
 * type (measured on the live workspace: one newfstatat per entry, half of the
 * walk's stats), and materialises a directory_entry - path string included -
 * for each one.  Returns false when the directory cannot be opened
 * (permission denied is skipped, exactly like skip_permission_denied). */
bool read_dir_entries(const fs::path& dir, std::vector<WalkEntry>& out) {
    out.clear();
    DIR* dp = ::opendir(dir.c_str());
    if (dp == nullptr) return false;
    while (const dirent* de = ::readdir(dp)) {
        const char* name = de->d_name;
        /* Only the two self/parent entries are structural.  Hidden entries are
         * real files and the walk has always visited them. */
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        out.push_back(WalkEntry{name, de->d_type});
    }
    ::closedir(dp);
    std::sort(out.begin(), out.end(),
              [](const WalkEntry& a, const WalkEntry& b) { return a.name < b.name; });
    return true;
}

void index_repo(RunState& st, RepoState& repo, sqlite3* db, bool prune, ParsePool* pool) {
    std::error_code ec;

    /* A repository discovered under the local root is present locally, which
     * is ownership for local use (see basis_for).  The licence class is
     * recorded, never used as a blanket block; only a Deny decision skips. */
    RepoEntry entry;
    entry.root_path = repo.root.string();
    entry.rights = classify_rights(repo.root);
    entry.privacy = PrivacyClass::LocalOnly;
    entry.present = true;

    bool body_open = false;
    const RepoBodySnapshot before = repo_begin(st, repo, entry, db, body_open);
    if (!body_open) return;

    bool repo_cut = false;
    std::vector<fs::path> stack{repo.root};
    while (!stack.empty() && !st.stop && !repo_cut) {
        const fs::path dir = stack.back();
        stack.pop_back();

        std::vector<WalkEntry> entries;
        const auto t_enum = std::chrono::steady_clock::now();
        if (!read_dir_entries(dir, entries)) continue;
        st.t_enum_ns += ns_since(t_enum);

        for (auto eit = entries.rbegin(); eit != entries.rend(); ++eit) {
            if (st.stop) break;
            /* Per-repo budget: this repository is done, the run is not. */
            if (repo.file_budget != 0 && repo.files_visited >= repo.file_budget) {
                repo.budget_reason = "repo-max-files";
                repo_cut = true;
                break;
            }
            if (repo.has_deadline && std::chrono::steady_clock::now() >= repo.deadline) {
                repo.budget_reason = "repo-max-seconds";
                repo_cut = true;
                break;
            }
            if (st.lim->max_files != 0 && st.res->files_indexed >= st.lim->max_files) {
                set_truncated(st, "max-files");
                break;
            }
            if (over_time(st.start, st.lim->max_seconds)) {
                set_truncated(st, "max-seconds");
                break;
            }

            const fs::path p = dir / eit->name;
            const std::string& name = eit->name;
            unsigned char type = eit->type;
            if (type == DT_UNKNOWN) {
                struct stat lsb {};
                if (::lstat(p.c_str(), &lsb) != 0) continue;
                type = S_ISDIR(lsb.st_mode)   ? DT_DIR
                       : S_ISREG(lsb.st_mode) ? DT_REG
                       : S_ISLNK(lsb.st_mode) ? DT_LNK
                                             : DT_UNKNOWN;
            }
            if (type == DT_LNK) continue;
            if (type == DT_DIR) {
                if (prune_dir(repo.root, dir, name, prune, &repo.cwm_pruned)) continue;
                stack.push_back(p);
                continue;
            }
            if (type != DT_REG) continue;

            const auto t_stat = std::chrono::steady_clock::now();
            struct stat sb {};
            if (::stat(p.c_str(), &sb) != 0) continue;

            const std::string rel = rel_generic(repo.root, p);
            const LangClass lc = classify_file(rel);
            st.t_enum_ns += ns_since(t_stat);
            index_one_file(st, repo, pool, p, rel, sb, lc);
            /* Bounded pipeline: persist finished results while the workers
             * parse ahead.  Draining only at the end of a repository held
             * every ParseDone (symbols + refs) of the whole tree in memory and
             * left the writer idle during the walk.  The take is opportunistic
             * (never blocks on a slow head) and only blocks once the backlog
             * reaches the high water, so a huge file cannot starve the pool. */
            if (pool != nullptr && pool->pending() >= pool->capacity()) {
                ParseDone done;
                if (pool->try_take(done)) {
                    apply_parse_done(st, repo, done, true);
                } else if (pool->pending() >= pool->capacity() * 4) {
                    done = pool->take();
                    apply_parse_done(st, repo, done, true);
                }
            }
        }
    }
    if (pool != nullptr) drain_pool(st, repo, *pool);
    /* Every queued row belongs to this repository's transaction (or
     * savepoint): repo_end() flushes before completeness/duplicate handling
     * can roll the body back or release it. */
    repo_end(st, repo, db, before, repo_cut);
}

/* -------------------------------------------------------- repo index pipeline
 *
 * The walk, the incremental probe and read+sha256+parse are per-repository
 * work that never needs the ledger; only the row writes do.  This pool runs
 * them on workers and hands ordered chunks to the single SQLite writer, which
 * applies exactly the serial sequence (same repository order, same file order,
 * same rows).  It is the path pass's discipline one level up: bounded in-order
 * results, one writer, deterministic order.  A job is a repository and results
 * stream in chunks, so one huge tree is never materialised in memory.
 *
 * Workers never write the ledger.  They open their own read-only connection
 * for the unchanged-file probe (WAL: readers never block the writer), exactly
 * like the parse pool's rule that only the main thread writes.
 */

struct FileOutcome {
    bool        skip = false;
    LangClass   lc;
    std::string rel;
    uint64_t    size = 0;
    uint64_t    mtime = 0;
    uint64_t    alloc = 0;
    uint64_t    dev = 0;
    uint64_t    ino = 0;
    std::string sha;
    std::string parse_state;
    std::vector<SymbolOut> symbols;
    std::vector<RefOut>    refs;
    uint64_t    bytes = 0;
    uint64_t    read_ns = 0;
    uint64_t    parse_ns = 0;
    uint64_t    parse_us = 0;
    bool        parsed = false;
    bool        sparse = false;
    bool        oversize = false;
    bool        no_parser = false;
    bool        binary = false;
    std::vector<SecretFinding> secrets;
    bool        secret_scanned = false;
    std::exception_ptr error;
};

struct RepoJob {
    size_t    seq = 0;
    size_t    total = 0;
    RepoState repo;
    bool      refused = false;
    bool      prune = true;
};

struct RepoChunk {
    size_t    seq = 0;
    bool      begin = false;
    bool      end = false;
    bool      aborted = false;
    size_t    est_bytes = 0;
    uint64_t  enum_ns = 0;
    std::vector<FileOutcome> files;
    /* End-of-repository account (only meaningful when end && !aborted). */
    uint64_t  cwm_pruned = 0;
    bool      repo_cut = false;
    std::string budget_reason;
    std::exception_ptr error;
};

/* Worker-side read-only handle: one per worker, probe statement only. */
struct RepoWorkerCtx {
    sqlite3* db = nullptr;
    Stmt     probe;
    /* Per-repository snapshot of the rows the unchanged-file probe reads.
     * One ordered scan of the repository's PK range replaces one random
     * B-tree probe per walked file (measured: ~1.7M pread64 calls in a warm
     * run).  Guarded by a row cap: a repository above it keeps the per-file
     * probe, so the cache can never grow without bound. */
    struct CachedFileRow {
        uint64_t    size = 0;
        uint64_t    mtime = 0;
        uint64_t    ino = 0;
        std::string sha;
    };
    std::unordered_map<std::string, CachedFileRow> file_cache;
    std::string file_cache_repo;
    bool        file_cache_scanned = false; /* file_cache_repo was counted */
    bool        file_cache_active = false;  /* file_cache holds its rows */
    ~RepoWorkerCtx() {
        probe = Stmt{};
        if (db != nullptr) {
            SqliteApi::get().close_v2(db);
            db = nullptr;
        }
    }
};

/* Largest repository the probe cache will hold.  The live workspace's
 * biggest repository is ~34k files; 64k rows is ~12 MiB of strings, so seven
 * workers stay inside the memory envelope.  Above it the per-file probe is
 * used unchanged - a memory bound, never a file-count cap. */
constexpr int64_t kFileProbeCacheMaxRows = 65536;

void load_file_probe_cache(RepoWorkerCtx& ctx, const std::string& repo_uid) {
    /* Release the previous repository's nodes and buckets: clear() would keep
     * the largest repository's capacity alive for the rest of the run. */
    std::unordered_map<std::string, RepoWorkerCtx::CachedFileRow>().swap(ctx.file_cache);
    ctx.file_cache_repo = repo_uid;
    ctx.file_cache_scanned = true;
    ctx.file_cache_active = false;
    int64_t rows = 0;
    {
        Stmt c = prepare(ctx.db, "SELECT COUNT(*) FROM files WHERE repo_uid=?");
        bind_text(c.get(), 1, repo_uid);
        if (SqliteApi::get().step(c.get()) == SQLITE_ROW) {
            rows = SqliteApi::get().column_int64(c.get(), 0);
        }
    }
    if (rows <= 0 || rows > kFileProbeCacheMaxRows) return;
    ctx.file_cache.reserve(static_cast<size_t>(rows));
    Stmt s = prepare(ctx.db,
                     "SELECT rel_path,size,mtime_ns,ino,sha256 FROM files WHERE repo_uid=?");
    bind_text(s.get(), 1, repo_uid);
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        RepoWorkerCtx::CachedFileRow row;
        row.size = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1));
        row.mtime = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 2));
        row.ino = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 3));
        row.sha = col_text(s.get(), 4);
        ctx.file_cache.emplace(col_text(s.get(), 0), std::move(row));
    }
    ctx.file_cache_active = true;
}

class RepoPool {
public:
    RepoPool(size_t workers, size_t chunk_files, size_t max_files, size_t byte_cap,
             const std::string& db_path, bool prune,
             const std::chrono::steady_clock::time_point& start, const IndexLimits* lim)
        : chunk_files_(chunk_files), max_files_(max_files), byte_cap_(byte_cap),
          job_capacity_(workers), prune_(prune), start_(start), lim_(lim) {
        ctxs_.reserve(workers);
        ok_ = true;
        for (size_t i = 0; i < workers; ++i) {
            auto ctx = std::make_unique<RepoWorkerCtx>();
            if (!open_reader(*ctx, db_path)) {
                ok_ = false;
                return;
            }
            ctxs_.push_back(std::move(ctx));
        }
        threads_.reserve(workers);
        for (size_t i = 0; i < workers; ++i) {
            try {
                threads_.emplace_back([this, i]() { worker(i); });
            } catch (const std::system_error&) {
                break; /* fewer workers is slower, never wrong */
            }
        }
        ok_ = !threads_.empty();
    }

    ~RepoPool() {
        request_stop();
        for (auto& t : threads_) {
            if (t.joinable()) t.join();
        }
    }

    RepoPool(const RepoPool&) = delete;
    RepoPool& operator=(const RepoPool&) = delete;

    bool   ok() const { return ok_; }
    size_t workers() const { return threads_.size(); }
    uint64_t pub_wait_ns() const { return pub_wait_ns_.load(std::memory_order_relaxed); }
    uint64_t take_wait_ns() const { return take_wait_ns_; }
    uint64_t parse_busy_ns() const { return parse_busy_ns_.load(std::memory_order_relaxed); }

    /* Never blocks the writer: a full job queue is a reason to consume
     * finished chunks, not to wait (a worker may be waiting for backlog
     * space that only the writer can release). */
    bool try_submit(RepoJob job) {
        std::lock_guard<std::mutex> lk(mu_);
        if (stop_ || jobs_.size() >= job_capacity_) return false;
        ++submitted_;
        jobs_.push_back(std::move(job));
        cv_job_.notify_one();
        return true;
    }

    size_t pending_repos() {
        std::lock_guard<std::mutex> lk(mu_);
        return submitted_ - next_repo_;
    }

    RepoChunk take() {
        const auto t0 = std::chrono::steady_clock::now();
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this] { return ready_locked(); });
        RepoChunk out = take_locked(lk);
        take_wait_ns_ += ns_since(t0);
        return out;
    }

    /* Bounded wait for the next in-order chunk: false when nothing became
     * ready within `limit`.  A chunk carries up to chunk_files_ parsed files,
     * so blocking on one is what let a run overshoot its --max-seconds cap;
     * the caller re-checks its deadline between short waits instead. */
    bool take_for(RepoChunk& out, std::chrono::milliseconds limit) {
        const auto t0 = std::chrono::steady_clock::now();
        std::unique_lock<std::mutex> lk(mu_);
        if (!cv_done_.wait_for(lk, limit, [this] { return ready_locked(); })) return false;
        out = take_locked(lk);
        take_wait_ns_ += ns_since(t0);
        return true;
    }

    bool try_take(RepoChunk& out) {
        std::unique_lock<std::mutex> lk(mu_);
        if (!ready_locked()) return false;
        out = take_locked(lk);
        return true;
    }

    void request_stop() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_job_.notify_all();
        cv_space_.notify_all();
    }

private:
    bool open_reader(RepoWorkerCtx& ctx, const std::string& db_path) {
        const SqliteApi& api = SqliteApi::get();
        if (api.open_v2(db_path.c_str(), &ctx.db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
            ctx.db == nullptr) {
            if (ctx.db != nullptr) {
                api.close_v2(ctx.db);
                ctx.db = nullptr;
            }
            return false;
        }
        exec_sql(ctx.db, "PRAGMA busy_timeout=5000;");
        return true;
    }

    bool stopped() {
        std::lock_guard<std::mutex> lk(mu_);
        return stop_;
    }

    bool ready_locked() const {
        const auto it = done_.find(next_repo_);
        return it != done_.end() && !it->second.empty();
    }

    RepoChunk take_locked(std::unique_lock<std::mutex>& lk) {
        auto it = done_.find(next_repo_);
        RepoChunk out = std::move(it->second.front());
        it->second.pop_front();
        queued_files_ -= out.files.size();
        queued_bytes_ -= std::min(queued_bytes_, out.est_bytes);
        if (out.end) {
            done_.erase(it);
            ++next_repo_;
        }
        lk.unlock();
        cv_space_.notify_all();
        return out;
    }

    /* Returns the time spent waiting for backlog space: the per-repository
     * budget must bound this repository's own walk, not the writer's queue. */
    uint64_t publish(RepoChunk&& c, size_t est) {
        const auto t0 = std::chrono::steady_clock::now();
        std::unique_lock<std::mutex> lk(mu_);
        /* The backlog cap must never block the repository the writer is
         * waiting for, or the two would wait on each other forever: a blocked
         * publish of the next chunk while the writer needs exactly that chunk.
         * The next repository is therefore exempt up to a small queue depth -
         * the writer keeps taking it, so the exemption stays bounded - and
         * every later repository waits for space. */
        cv_space_.wait(lk, [this, &c, est] {
            if (stop_) return true;
            if (queued_files_ + c.files.size() <= max_files_ &&
                queued_bytes_ + est <= byte_cap_) {
                return true;
            }
            const auto it = done_.find(next_repo_);
            const size_t queued_next = it == done_.end() ? 0 : it->second.size();
            return c.seq == next_repo_ && queued_next < 2;
        });
        const uint64_t waited = ns_since(t0);
        pub_wait_ns_.fetch_add(waited, std::memory_order_relaxed);
        queued_files_ += c.files.size();
        queued_bytes_ += est;
        c.est_bytes = est;
        done_[c.seq].push_back(std::move(c));
        cv_done_.notify_one();
        return waited;
    }

    void worker(size_t slot) {
        for (;;) {
            RepoJob job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_job_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (jobs_.empty()) return; /* stop_ and nothing left */
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            try {
                run_repo(job, *ctxs_[slot]);
            } catch (...) {
                RepoChunk c;
                c.seq = job.seq;
                c.begin = true;
                c.end = true;
                c.error = std::current_exception();
                publish(std::move(c), 0);
            }
        }
    }

    /* Walks one repository and streams its files as ordered chunks.  It is
     * the serial walk body with the ledger writes removed: the probe is a
     * read, everything else is a pure function of the file bytes. */
    void run_repo(RepoJob& job, RepoWorkerCtx& ctx) {
        RepoState& repo = job.repo;
        RepoChunk chunk;
        chunk.seq = job.seq;
        chunk.begin = true;
        uint64_t files_visited = 0;
        uint64_t cwm_pruned = 0;
        uint64_t enum_ns = 0;
        bool repo_cut = false;
        std::string budget_reason;

        auto publish_chunk = [&](bool end, bool aborted) {
            chunk.end = end;
            chunk.aborted = aborted;
            chunk.enum_ns = enum_ns;
            if (end) {
                chunk.cwm_pruned = cwm_pruned;
                chunk.repo_cut = repo_cut;
                chunk.budget_reason = budget_reason;
            }
            size_t est = 0;
            for (const auto& f : chunk.files) {
                est += static_cast<size_t>(std::min<uint64_t>(f.size, 1ull << 20)) + 256;
                est += f.symbols.size() * 96;
                est += f.refs.size() * 48;
            }
            const uint64_t waited = publish(std::move(chunk), est);
            if (repo.has_deadline) repo.deadline += std::chrono::nanoseconds(waited);
            chunk = RepoChunk{};
            chunk.seq = job.seq;
            enum_ns = 0;
        };

        /* The per-repo slice starts when the repository actually starts (the
         * worker), not when it was queued: a job submitted early must not
         * arrive with its deadline already half spent. */
        if (lim_->max_seconds != 0) {
            const auto now = std::chrono::steady_clock::now();
            const uint64_t elapsed = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::seconds>(now - start_).count());
            const uint64_t remaining =
                lim_->max_seconds > elapsed ? lim_->max_seconds - elapsed : 0;
            const uint64_t repos_left =
                static_cast<uint64_t>(job.total > job.seq ? job.total - job.seq : 1);
            const uint64_t slice = repo_slice_seconds(remaining, repos_left);
            repo.deadline = now + std::chrono::seconds(slice);
            repo.has_deadline = true;
        }

        bool aborted = false;
        bool time_cut = false;
        if (!job.refused) {
            std::vector<fs::path> stack{repo.root};
            while (!stack.empty() && !repo_cut && !stopped()) {
                const fs::path dir = stack.back();
                stack.pop_back();

                std::vector<WalkEntry> entries;
                const auto t_enum = std::chrono::steady_clock::now();
                if (!read_dir_entries(dir, entries)) continue;
                enum_ns += ns_since(t_enum);

                for (auto eit = entries.rbegin(); eit != entries.rend(); ++eit) {
                    if (stopped()) break;
                    if (repo.file_budget != 0 && files_visited >= repo.file_budget) {
                        budget_reason = "repo-max-files";
                        repo_cut = true;
                        break;
                    }
                    if (repo.has_deadline &&
                        std::chrono::steady_clock::now() >= repo.deadline) {
                        budget_reason = "repo-max-seconds";
                        repo_cut = true;
                        break;
                    }
                    if (over_time(start_, lim_->max_seconds)) {
                        time_cut = true;
                        break;
                    }

                    const fs::path p = dir / eit->name;
                    const std::string& name = eit->name;
                    unsigned char type = eit->type;
                    if (type == DT_UNKNOWN) {
                        struct stat lsb {};
                        if (::lstat(p.c_str(), &lsb) != 0) continue;
                        type = S_ISDIR(lsb.st_mode)   ? DT_DIR
                               : S_ISREG(lsb.st_mode) ? DT_REG
                               : S_ISLNK(lsb.st_mode) ? DT_LNK
                                                     : DT_UNKNOWN;
                    }
                    if (type == DT_LNK) continue;
                    if (type == DT_DIR) {
                        if (prune_dir(repo.root, dir, name, job.prune, &cwm_pruned)) continue;
                        stack.push_back(p);
                        continue;
                    }
                    if (type != DT_REG) continue;

                    const auto t_stat = std::chrono::steady_clock::now();
                    struct stat sb {};
                    if (::stat(p.c_str(), &sb) != 0) continue;
                    const std::string rel = rel_generic(repo.root, p);
                    const LangClass lc = classify_file(rel);
                    enum_ns += ns_since(t_stat);
                    ++files_visited;
                    const auto t_parse_one = std::chrono::steady_clock::now();
                    chunk.files.push_back(parse_one(ctx, repo, p, rel, sb, lc));
                    /* Workers run concurrently: the busy-time account is a
                     * shared counter, so it is accumulated atomically (the
                     * writer reads it only after the pool is joined). */
                    parse_busy_ns_.fetch_add(ns_since(t_parse_one),
                                             std::memory_order_relaxed);
                    if (chunk.files.size() >= chunk_files_) publish_chunk(false, false);
                }
            }
            /* Interrupted by the run cut, not finished and not a repo budget
             * cut: the end account must not be applied as if it were whole. */
            aborted = !repo_cut && !stack.empty() && (stopped() || time_cut);
        }
        publish_chunk(true, aborted);
    }

    /* Read + sha256 + parse for one file, or the metadata-only/skip verdict.
     * Mirrors index_one_file() exactly; the ledger counters are applied by
     * the writer from the returned outcome. */
    FileOutcome parse_one(RepoWorkerCtx& ctx, const RepoState& repo, const fs::path& abs,
                          const std::string& rel, const struct stat& sb, const LangClass& lc) {
        FileOutcome o;
        o.rel = rel;
        o.lc = lc;
        o.size = sb.st_size > 0 ? static_cast<uint64_t>(sb.st_size) : 0;
        const uint64_t blocks = sb.st_blocks > 0 ? static_cast<uint64_t>(sb.st_blocks) : 0;
        o.alloc = blocks * 512ull;
        o.mtime = mtime_ns_of(sb);
        o.ino = static_cast<uint64_t>(sb.st_ino);
        o.dev = static_cast<uint64_t>(sb.st_dev);

        if (!repo.fresh) {
            if (!ctx.file_cache_scanned || ctx.file_cache_repo != repo.uid) {
                load_file_probe_cache(ctx, repo.uid);
            }
            bool hit = false;
            uint64_t old_size = 0, old_mtime = 0, old_ino = 0;
            std::string old_sha;
            if (ctx.file_cache_active) {
                const auto it = ctx.file_cache.find(rel);
                if (it != ctx.file_cache.end()) {
                    hit = true;
                    old_size = it->second.size;
                    old_mtime = it->second.mtime;
                    old_ino = it->second.ino;
                    old_sha = it->second.sha;
                }
            } else {
                if (ctx.probe.get() == nullptr) {
                    ctx.probe = prepare(ctx.db, "SELECT size,mtime_ns,ino,sha256 FROM files "
                                                "WHERE repo_uid=? AND rel_path=?");
                } else {
                    SqliteApi::get().reset(ctx.probe.get());
                    SqliteApi::get().clear_bindings(ctx.probe.get());
                }
                bind_text(ctx.probe.get(), 1, repo.uid);
                bind_text(ctx.probe.get(), 2, rel);
                if (SqliteApi::get().step(ctx.probe.get()) == SQLITE_ROW) {
                    hit = true;
                    old_size = static_cast<uint64_t>(SqliteApi::get().column_int64(ctx.probe.get(), 0));
                    old_mtime = static_cast<uint64_t>(SqliteApi::get().column_int64(ctx.probe.get(), 1));
                    old_ino = static_cast<uint64_t>(SqliteApi::get().column_int64(ctx.probe.get(), 2));
                    old_sha = col_text(ctx.probe.get(), 3);
                }
                SqliteApi::get().reset(ctx.probe.get());
            }
            if (hit && old_size == o.size && old_mtime == o.mtime && old_ino == o.ino) {
                o.skip = true;
                o.sha = std::move(old_sha);
                return o;
            }
        }

        const uint64_t max_file = static_cast<uint64_t>(lim_->max_file_mib) * kMiB;
        const bool manifest = lc.manifest;
        const bool sparse = o.size >= kMiB && o.alloc < o.size && (o.alloc * 8ull) < o.size;

        if (!lc.source) {
            o.no_parser = true;
            o.parse_state = "NODATA:no-parser";
            o.secret_scanned = scan_data_file_secrets(abs, rel, repo.uid, o.size, o.secrets);
            return o;
        }
        if (sparse && !manifest) {
            o.sparse = true;
            o.parse_state = "NODATA:sparse-full-hash";
            return o;
        }
        if (o.size > max_file && !manifest) {
            o.oversize = true;
            o.parse_state = "NODATA:oversize-metadata-only";
            return o;
        }

        ParseJob pj;
        pj.repo_uid = repo.uid;
        pj.abs = abs;
        pj.rel = rel;
        pj.size = o.size;
        pj.mtime = o.mtime;
        pj.alloc = o.alloc;
        pj.ino = o.ino;
        pj.dev = o.dev;
        pj.lc = lc;
        ParseDone done = run_parse_job(std::move(pj));
        if (done.error) o.error = done.error;
        o.sha = std::move(done.sha);
        o.parse_state = std::move(done.parse_state);
        o.symbols = std::move(done.symbols);
        o.refs = std::move(done.refs);
        o.bytes = done.bytes;
        o.read_ns = done.read_ns;
        o.parse_ns = done.parse_ns;
        o.parse_us = done.parse_us;
        o.parsed = done.parsed;
        o.binary = o.parse_state == "NODATA:binary";
        o.secrets = std::move(done.secrets);
        o.secret_scanned = done.secret_scanned;
        return o;
    }

    std::mutex                                          mu_;
    std::condition_variable                             cv_job_;
    std::condition_variable                             cv_done_;
    std::condition_variable                             cv_space_;
    std::deque<RepoJob>                                 jobs_;
    std::map<size_t, std::deque<RepoChunk>>              done_;
    uint64_t                                            submitted_ = 0;
    uint64_t                                            next_repo_ = 0;
    size_t                                              queued_files_ = 0;
    size_t                                              queued_bytes_ = 0;
    size_t                                              chunk_files_ = 32;
    size_t                                              max_files_ = 2048;
    size_t                                              byte_cap_ = 64ull << 20;
    size_t                                              job_capacity_ = 1;
    std::atomic<uint64_t>                               pub_wait_ns_{0};
    uint64_t                                            take_wait_ns_ = 0;
    std::atomic<uint64_t>                               parse_busy_ns_{0};
    bool                                                stop_ = false;
    bool                                                ok_ = false;
    bool                                                prune_ = true;
    std::chrono::steady_clock::time_point                start_;
    const IndexLimits*                                  lim_ = nullptr;
    std::vector<std::thread>                            threads_;
    std::vector<std::unique_ptr<RepoWorkerCtx>>         ctxs_;
};

/* Worker count for the repo pass: physical cores only, capped at 8, with
 * CYBER_WS_REPO_WORKERS as the override (0 = auto, 1 = serial walk). */
size_t repo_worker_count(uint64_t override) {
    if (override != 0) return override == 1 ? 0 : static_cast<size_t>(override);
    uint32_t physical = 0;
    const auto map = cyber::hardware::read_physical_core_map();
    if (map.measured && map.physical_count > 0) physical = map.physical_count;
    if (physical == 0) {
        const uint32_t logical = std::thread::hardware_concurrency();
        physical = logical > 1 ? (logical + 1) / 2 : 1;
    }
    if (physical <= 1) return 0;
    return std::min<size_t>(8, physical - 1);
}

/* The per-repository state the writer needs before a job can start.  The
 * worker gets a copy of `repo`; the writer keeps `entry` for repo_begin(). */
struct RepoMeta {
    RepoState   repo;
    RepoEntry   entry;
    bool        refused = false;
};

RepoMeta prepare_repo(RunState& st, const fs::path& rr, uint64_t repo_file_budget) {
    RepoMeta m;
    m.repo.root = rr;
    m.repo.file_budget = repo_file_budget;
    struct stat sb {};
    if (::stat(rr.c_str(), &sb) == 0) {
        m.repo.dev = static_cast<uint64_t>(sb.st_dev);
        m.repo.ino = static_cast<uint64_t>(sb.st_ino);
    }
    m.repo.uid = repo_uid_for(st.db, rr, m.repo.dev, m.repo.ino);
    {
        Stmt s = prepare(st.db, "SELECT git_root_commit FROM repos WHERE repo_uid=?");
        bind_text(s.get(), 1, m.repo.uid);
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) m.repo.git_root_commit = col_text(s.get(), 0);
    }
    {
        Stmt s = prepare(st.db, "SELECT 1 FROM files WHERE repo_uid=? LIMIT 1");
        bind_text(s.get(), 1, m.repo.uid);
        m.repo.fresh = SqliteApi::get().step(s.get()) != SQLITE_ROW;
    }
    m.entry.root_path = rr.string();
    m.entry.rights = classify_rights(rr);
    m.entry.privacy = PrivacyClass::LocalOnly;
    m.entry.present = true;
    m.refused = !rights_refusal_reason(m.entry, UsePurpose::LocalIndex).empty();
    return m;
}

/* Writer-side application of one worker outcome.  It is the serial per-file
 * sequence: counters, skip fingerprint, the byte budget and persist_file. */
void apply_file_outcome(RunState& st, RepoState& repo, FileOutcome& o) {
    ++st.res->files_seen;
    ++repo.files_visited;
    if (o.skip) {
        repo.fingerprint_parts.push_back(o.rel + '\x1f' + o.sha + '\x1f' +
                                         std::to_string(o.size));
        ++st.res->files_skipped;
        return;
    }
    if (o.sparse) ++repo.sparse;
    if (o.oversize) ++repo.oversize;
    if (o.no_parser) ++repo.no_parser;
    if (o.binary) ++repo.binary;
    /* Metadata-only rows never read content, so they never charge the byte
     * budget (the serial path returns before its own check for them). */
    if (!o.sparse && !o.oversize && !o.no_parser &&
        st.lim->max_bytes != 0 && st.bytes_read + o.size > st.lim->max_bytes) {
        set_truncated(st, "max-bytes");
        return;
    }
    if (o.error) std::rethrow_exception(o.error);
    st.t_read_ns += o.read_ns;
    st.t_parse_ns += o.parse_ns;
    st.parse_us_sum += o.parse_us;
    if (o.parsed) ++st.files_parsed;
    if (o.bytes != 0) st.bytes_read += o.bytes;
    persist_file(st, repo, o.rel, o.lc, o.size, o.mtime, o.alloc, o.dev, o.ino,
                 o.sha, o.parse_state, o.symbols, o.refs, o.secrets, o.secret_scanned);
}

/* -------------------------------------------------------------- resolution */

struct FileRec {
    std::string repo_uid;
    std::string rel_path;
    std::string language;
};

/* Compact in-memory view of the persisted `files` table for the resolution
 * pass.  The straightforward version (two maps of full FileRec) costs a few
 * hundred MiB on the full workspace (477k files) because every path string is
 * stored twice and every row carries a 69-byte repo uid.  Here each field is
 * stored once: repo and language are interned (64 repos, ~20 languages), the
 * path map keys are 128-bit hashes and the basename map holds 32-bit row ids.
 *
 * The hash is never trusted as identity: find() verifies the stored repo and
 * path against the probe, so a collision can only miss (a proposal/NODATA),
 * never return the wrong file. */
struct FileIndex {
    std::vector<std::string> repo_names;
    std::vector<std::string> lang_names;
    std::vector<std::string> rel_paths;
    std::vector<uint32_t>    repo_of;
    std::vector<uint16_t>    lang_of;
    std::unordered_map<std::string, uint16_t> repo_ids;
    std::unordered_map<std::string, uint16_t> lang_ids;
    std::unordered_map<std::string, std::vector<uint32_t>> by_basename;
    struct Key {
        uint64_t a = 0;
        uint64_t b = 0;
        bool operator==(const Key& o) const { return a == o.a && b == o.b; }
    };
    struct KeyHash {
        size_t operator()(const Key& k) const {
            return static_cast<size_t>(k.a ^ (k.b * 0x9e3779b97f4a7c15ull));
        }
    };
    std::unordered_map<Key, uint32_t, KeyHash> by_path;

    uint16_t intern(std::string_view s, std::vector<std::string>& names,
                    std::unordered_map<std::string, uint16_t>& ids) {
        const auto it = ids.find(std::string(s));
        if (it != ids.end()) return it->second;
        const auto id = static_cast<uint16_t>(names.size());
        names.emplace_back(s);
        ids.emplace(names.back(), id);
        return id;
    }

    void add(std::string_view repo, std::string rel, std::string_view lang) {
        const uint32_t id = static_cast<uint32_t>(rel_paths.size());
        const uint16_t ri = intern(repo, repo_names, repo_ids);
        const uint16_t li = intern(lang, lang_names, lang_ids);
        by_basename[fs::path(rel).filename().string()].push_back(id);
        by_path.emplace(Key{fnv1a64(repo), fnv1a64(rel)}, id);
        rel_paths.push_back(std::move(rel));
        repo_of.push_back(ri);
        lang_of.push_back(li);
    }

    const std::string& repo(uint32_t id) const { return repo_names[repo_of[id]]; }
    const std::string& rel(uint32_t id) const { return rel_paths[id]; }
    const std::string& language(uint32_t id) const { return lang_names[lang_of[id]]; }

    bool find(std::string_view repo_uid, std::string_view rel_path, FileRec& out) const {
        const auto it = by_path.find(Key{fnv1a64(repo_uid), fnv1a64(rel_path)});
        if (it == by_path.end()) return false;
        const uint32_t id = it->second;
        if (repo(id) != repo_uid || rel(id) != rel_path) return false;
        out.repo_uid = repo(id);
        out.rel_path = rel(id);
        out.language = language(id);
        return true;
    }

    const std::vector<uint32_t>& basename_matches(std::string_view base) const {
        static const std::vector<uint32_t> kEmpty;
        const auto it = by_basename.find(std::string(base));
        return it == by_basename.end() ? kEmpty : it->second;
    }
};

struct RefRec {
    std::string uid;
    std::string repo_uid;
    std::string target;
    std::string file;
    uint32_t    line = 0;
    std::string kind;
    std::string language;
};

bool path_suffix_match(const std::string& rel, const std::string& target) {
    if (rel == target) return true;
    if (rel.size() <= target.size()) return false;
    if (rel.compare(rel.size() - target.size(), target.size(), target) != 0) return false;
    return rel[rel.size() - target.size() - 1] == '/';
}

std::string normalize_target(std::string t) {
    while (!t.empty() && (t.front() == '"' || t.front() == '\'' || t.front() == '<')) t.erase(t.begin());
    while (!t.empty() && (t.back() == '"' || t.back() == '\'' || t.back() == '>')) t.pop_back();
    while (t.rfind("./", 0) == 0) t.erase(0, 2);
    while (!t.empty() && t.front() == '/') t.erase(t.begin());
    std::replace(t.begin(), t.end(), '\\', '/');
    return t;
}

/* ================================================= build-evidence resolver
 *
 * Discover build metadata (never executing a build system), then use it to
 * resolve include/import/use references by path.  Every resolution carries the
 * evidence that produced it; a name alone never becomes an edge. */

struct PathEvidence {
    std::string path;
    std::string evidence;
};

struct RepoBuild {
    std::vector<PathEvidence> include_roots;
    std::vector<PathEvidence> fallback_roots;
    std::vector<std::string>  dep_roots;
    std::vector<std::string>  dep_uids;
    std::vector<std::string>  dep_names;
    std::string              module_path;
    std::string              package_name;
    std::map<std::string, uint64_t> sources;
    std::vector<std::string> nodata;
};

struct RepoRootEntry {
    std::string root; /* absolute, no trailing slash */
    std::string uid;
};

void bump(RepoBuild& b, std::string_view source) {
    ++b.sources[std::string(source)];
}

void add_root(std::vector<PathEvidence>& roots, std::string path, std::string evidence) {
    if (path.empty()) return;
    for (const auto& r : roots) {
        if (r.path == path) return;
    }
    roots.push_back({std::move(path), std::move(evidence)});
}

std::string norm_abs(const fs::path& p) {
    std::string s = p.lexically_normal().generic_string();
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

/* String-only lexical normalisation for the resolution hot path: identical to
 * norm_abs(fs::path) on POSIX paths (checked against std::filesystem over a
 * random corpus) without constructing and splitting a path object per probe. */
std::string norm_abs_str(std::string_view p) {
    if (p.empty()) return {};
    std::vector<std::string_view> parts;
    parts.reserve(16);
    const bool abs = p.front() == '/';
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') ++i;
        size_t j = i;
        while (j < p.size() && p[j] != '/') ++j;
        if (j > i) {
            const std::string_view part = p.substr(i, j - i);
            if (part == ".") {
                /* skip */
            } else if (part == "..") {
                if (!parts.empty() && parts.back() != "..") parts.pop_back();
                else if (!abs) parts.push_back(part);
            } else {
                parts.push_back(part);
            }
        }
        i = j;
    }
    std::string out;
    if (abs) out.push_back('/');
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k != 0) out.push_back('/');
        out.append(parts[k]);
    }
    if (out.empty()) out = abs ? "/" : ".";
    return out;
}

std::string join_abs(std::string_view base, std::string_view rel) {
    if (rel.empty()) return norm_abs_str(base);
    std::string joined;
    joined.reserve(base.size() + rel.size() + 1);
    joined.append(base);
    if (joined.empty() || joined.back() != '/') joined.push_back('/');
    joined.append(rel);
    return norm_abs_str(joined);
}

bool path_is_within(std::string_view path, std::string_view root) {
    if (path == root) return true;
    if (path.size() <= root.size()) return false;
    if (path.compare(0, root.size(), root) != 0) return false;
    return path[root.size()] == '/' || (!root.empty() && root.back() == '/');
}

/* Longest-prefix repository ownership.  roots are sorted by length desc. */
std::string owner_of(const std::string& abs, const std::vector<RepoRootEntry>& roots,
                     std::string* rel_out) {
    for (const auto& e : roots) {
        if (!path_is_within(abs, e.root)) continue;
        if (rel_out != nullptr) {
            *rel_out = abs.size() == e.root.size() ? std::string{}
                                                   : abs.substr(e.root.size() + 1);
        }
        return e.uid;
    }
    return {};
}

/* --------------------------------------------------------------- minimal JSON
 * Objects/arrays/strings only as far as build metadata needs them.  Accepts
 * line and block comments plus trailing commas so tsconfig.json parses too. */

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type        type = Type::Null;
    std::string str;
    std::vector<JsonValue> array;
    std::vector<std::pair<std::string, JsonValue>> object;

    const JsonValue* find(std::string_view key) const {
        for (const auto& kv : object) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class BuildJsonParser {
public:
    explicit BuildJsonParser(std::string_view text) : text_(text) {}

    bool parse(JsonValue& out) {
        skip();
        if (!value(out, 0)) return false;
        skip();
        return pos_ >= text_.size();
    }

private:
    void skip() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { ++pos_; continue; }
            if (c == '/' && pos_ + 1 < text_.size() && text_[pos_ + 1] == '/') {
                pos_ += 2;
                while (pos_ < text_.size() && text_[pos_] != '\n') ++pos_;
                continue;
            }
            if (c == '/' && pos_ + 1 < text_.size() && text_[pos_ + 1] == '*') {
                pos_ += 2;
                while (pos_ + 1 < text_.size() &&
                       !(text_[pos_] == '*' && text_[pos_ + 1] == '/')) {
                    ++pos_;
                }
                if (pos_ + 1 < text_.size()) pos_ += 2;
                continue;
            }
            break;
        }
    }

    bool string(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= text_.size()) return false;
            const char e = text_[pos_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > text_.size()) return false;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = text_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp < 0x80) out.push_back(static_cast<char>(cp));
                    else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool value(JsonValue& out, int depth) {
        if (depth > 64) return false;
        skip();
        if (pos_ >= text_.size()) return false;
        const char c = text_[pos_];
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return string(out.str);
        }
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::Type::Object;
            out.object.clear();
            skip();
            if (pos_ < text_.size() && text_[pos_] == '}') { ++pos_; return true; }
            while (pos_ < text_.size()) {
                skip();
                std::string key;
                if (!string(key)) return false;
                skip();
                if (pos_ >= text_.size() || text_[pos_] != ':') return false;
                ++pos_;
                JsonValue v;
                if (!value(v, depth + 1)) return false;
                out.object.emplace_back(std::move(key), std::move(v));
                skip();
                if (pos_ >= text_.size()) return false;
                if (text_[pos_] == ',') {
                    ++pos_;
                    skip();
                    if (pos_ < text_.size() && text_[pos_] == '}') { ++pos_; return true; }
                    continue;
                }
                if (text_[pos_] == '}') { ++pos_; return true; }
                return false;
            }
            return false;
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::Type::Array;
            out.array.clear();
            skip();
            if (pos_ < text_.size() && text_[pos_] == ']') { ++pos_; return true; }
            while (pos_ < text_.size()) {
                JsonValue v;
                if (!value(v, depth + 1)) return false;
                out.array.push_back(std::move(v));
                skip();
                if (pos_ >= text_.size()) return false;
                if (text_[pos_] == ',') {
                    ++pos_;
                    skip();
                    if (pos_ < text_.size() && text_[pos_] == ']') { ++pos_; return true; }
                    continue;
                }
                if (text_[pos_] == ']') { ++pos_; return true; }
                return false;
            }
            return false;
        }
        const auto lit = [this](std::string_view w) {
            return text_.substr(pos_, w.size()) == w;
        };
        if (lit("true")) { pos_ += 4; out.type = JsonValue::Type::Bool; out.str = "true"; return true; }
        if (lit("false")) { pos_ += 5; out.type = JsonValue::Type::Bool; out.str = "false"; return true; }
        if (lit("null")) { pos_ += 4; out.type = JsonValue::Type::Null; return true; }
        const size_t start = pos_;
        while (pos_ < text_.size()) {
            const char d = text_[pos_];
            if ((d >= '0' && d <= '9') || d == '-' || d == '+' || d == '.' || d == 'e' ||
                d == 'E') {
                ++pos_;
            } else {
                break;
            }
        }
        if (pos_ == start) return false;
        out.type = JsonValue::Type::Number;
        out.str = std::string(text_.substr(start, pos_ - start));
        return true;
    }

    std::string_view text_;
    size_t           pos_ = 0;
};

std::vector<std::string> shell_split(std::string_view s) {
    std::vector<std::string> out;
    std::string cur;
    bool have = false;
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
            else if (c == '\\' && quote == '"' && i + 1 < s.size()) cur.push_back(s[++i]);
            else cur.push_back(c);
            have = true;
            continue;
        }
        if (c == '\'' || c == '"') { quote = c; have = true; continue; }
        if (c == '\\' && i + 1 < s.size()) { cur.push_back(s[++i]); have = true; continue; }
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            if (have) { out.push_back(cur); cur.clear(); have = false; }
            continue;
        }
        cur.push_back(c);
        have = true;
    }
    if (have) out.push_back(cur);
    return out;
}

size_t matching_paren(std::string_view s, size_t open) {
    int depth = 0;
    char quote = 0;
    for (size_t i = open; i < s.size(); ++i) {
        const char c = s[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '(') ++depth;
        else if (c == ')') {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::string_view::npos;
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string expand_cmake(std::string v, const fs::path& dir, const fs::path& repo_root) {
    v = replace_all(std::move(v), "${CMAKE_CURRENT_SOURCE_DIR}", dir.generic_string());
    v = replace_all(std::move(v), "${CMAKE_CURRENT_LIST_DIR}", dir.generic_string());
    v = replace_all(std::move(v), "${CMAKE_SOURCE_DIR}", repo_root.generic_string());
    v = replace_all(std::move(v), "${PROJECT_SOURCE_DIR}", repo_root.generic_string());
    v = replace_all(std::move(v), "${CMAKE_BINARY_DIR}", (repo_root / "build").generic_string());
    return v;
}

void scan_cmake(RepoBuild& b, const fs::path& file, const std::string& text,
                const fs::path& repo_root) {
    const fs::path dir = file.parent_path();
    for (const char* key : {"include_directories", "target_include_directories"}) {
        size_t pos = 0;
        const size_t klen = std::strlen(key);
        while ((pos = text.find(key, pos)) != std::string::npos) {
            const bool left_ok = pos == 0 ||
                (std::isalnum(static_cast<unsigned char>(text[pos - 1])) == 0 &&
                 text[pos - 1] != '_');
            if (!left_ok) { pos += klen; continue; }
            const size_t open = text.find('(', pos + klen);
            if (open == std::string::npos) break;
            const size_t close = matching_paren(text, open);
            if (close == std::string::npos) break;
            std::string args = text.substr(open + 1, close - open - 1);
            const size_t hash = args.find('#');
            if (hash != std::string::npos) args.resize(hash);
            for (std::string tok : shell_split(args)) {
                if (tok.empty()) continue;
                if (tok == "PUBLIC" || tok == "PRIVATE" || tok == "INTERFACE" ||
                    tok == "SYSTEM" || tok == "BEFORE" || tok == "AFTER") {
                    continue;
                }
                if (tok.find('$') != std::string::npos) {
                    tok = expand_cmake(tok, dir, repo_root);
                    if (tok.find('$') != std::string::npos) continue;
                }
                if (tok.rfind("-I", 0) == 0) tok.erase(0, 2);
                if (tok.empty() || tok.front() == '-') continue;
                const std::string abs = norm_abs(dir / tok);
                add_root(b.fallback_roots, abs, "cmake:include_directories:" + abs);
            }
            pos = close + 1;
        }
    }
}

void scan_make(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    size_t start = 0;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(start, eol - start);
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        const auto toks = shell_split(line);
        for (size_t i = 0; i < toks.size(); ++i) {
            std::string tok = toks[i];
            if (tok == "-I" && i + 1 < toks.size()) tok = "-I" + toks[++i];
            if (tok.rfind("-I", 0) != 0) continue;
            std::string p = tok.substr(2);
            if (p.empty()) continue;
            p = replace_all(std::move(p), "$(CURDIR)", dir.generic_string());
            if (p.find('$') != std::string::npos) continue;
            const std::string abs = norm_abs(dir / p);
            add_root(b.fallback_roots, abs, "make:-I" + abs);
        }
        if (eol == text.size()) break;
        start = eol + 1;
    }
}

std::string toml_string(std::string_view v) {
    const size_t q = v.find('"');
    if (q == std::string_view::npos) return {};
    std::string out;
    for (size_t i = q + 1; i < v.size(); ++i) {
        if (v[i] == '\\' && i + 1 < v.size()) { out.push_back(v[++i]); continue; }
        if (v[i] == '"') break;
        out.push_back(v[i]);
    }
    return out;
}

std::vector<std::string> toml_strings(std::string_view v) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < v.size()) {
        if (v[i] != '"') { ++i; continue; }
        std::string s;
        size_t j = i + 1;
        for (; j < v.size(); ++j) {
            if (v[j] == '\\' && j + 1 < v.size()) { s.push_back(v[++j]); continue; }
            if (v[j] == '"') break;
            s.push_back(v[j]);
        }
        out.push_back(std::move(s));
        i = j + 1;
    }
    return out;
}

std::string trim_copy(std::string_view s) {
    size_t a = 0;
    size_t z = s.size();
    while (a < z && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) ++a;
    while (z > a && (s[z - 1] == ' ' || s[z - 1] == '\t' || s[z - 1] == '\r')) --z;
    return std::string(s.substr(a, z - a));
}

void scan_cargo(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    std::string section;
    bool saw_package = false;
    size_t start = 0;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        if (eol == std::string::npos) eol = text.size();
        const std::string raw = text.substr(start, eol - start);
        start = eol == text.size() ? text.size() + 1 : eol + 1;
        std::string line = trim_copy(raw);
        if (line.empty() || line.front() == '#') continue;
        if (line.front() == '[') {
            const size_t close = line.find(']');
            section = close == std::string::npos ? std::string{} : line.substr(1, close - 1);
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = trim_copy(line.substr(0, eq));
        const std::string val = line.substr(eq + 1);
        if (section == "package" && key == "name" && !saw_package) {
            b.package_name = toml_string(val);
            saw_package = !b.package_name.empty();
        }
        if ((section == "lib" || section == "bin") && key == "path") {
            const std::string p = toml_string(val);
            if (!p.empty()) {
                const std::string abs = norm_abs((dir / p).parent_path());
                add_root(b.include_roots, abs, "cargo:crate_root:" + abs);
                bump(b, "cargo:targets");
            }
        }
        const bool dep_section =
            section == "dependencies" || section == "dev-dependencies" ||
            section == "build-dependencies" || section == "workspace.dependencies" ||
            section.ends_with(".dependencies") || section.ends_with(".dev-dependencies") ||
            section.ends_with(".build-dependencies");
        if (dep_section) {
            const size_t pp = val.find("path");
            if (pp != std::string::npos) {
                const std::string p = toml_string(val.substr(pp + 4));
                if (!p.empty()) b.dep_roots.push_back(norm_abs(dir / p));
            }
        }
        if (section.find("dependencies.") != std::string::npos && key == "path") {
            const std::string p = toml_string(val);
            if (!p.empty()) b.dep_roots.push_back(norm_abs(dir / p));
        }
    }
    if (b.include_roots.empty()) {
        const std::string abs = norm_abs(dir / "src");
        add_root(b.include_roots, abs, "cargo:src-default:" + abs);
    }
}

void collect_json_strings(const JsonValue& v, std::vector<std::string>& out) {
    if (v.type == JsonValue::Type::String) {
        if (!v.str.empty()) out.push_back(v.str);
    } else if (v.type == JsonValue::Type::Array) {
        for (const auto& e : v.array) collect_json_strings(e, out);
    } else if (v.type == JsonValue::Type::Object) {
        for (const auto& kv : v.object) collect_json_strings(kv.second, out);
    }
}

void scan_tsconfig(RepoBuild& b, const fs::path& file, const std::string& text) {
    JsonValue v;
    BuildJsonParser p(text);
    if (!p.parse(v) || v.type != JsonValue::Type::Object) {
        b.nodata.push_back("tsconfig-parse-failed");
        return;
    }
    const fs::path dir = file.parent_path();
    const JsonValue* co = v.find("compilerOptions");
    if (co != nullptr && co->type == JsonValue::Type::Object) {
        const JsonValue* bu = co->find("baseUrl");
        if (bu != nullptr && bu->type == JsonValue::Type::String) {
            const std::string abs = norm_abs(dir / bu->str);
            add_root(b.include_roots, abs, "tsconfig:baseUrl:" + abs);
        }
        const JsonValue* paths = co->find("paths");
        if (paths != nullptr && paths->type == JsonValue::Type::Object) {
            for (const auto& kv : paths->object) {
                if (kv.second.type != JsonValue::Type::Array) continue;
                for (const auto& t : kv.second.array) {
                    if (t.type != JsonValue::Type::String) continue;
                    std::string s = t.str;
                    const size_t star = s.find('*');
                    if (star != std::string::npos) s.resize(star);
                    const std::string abs = norm_abs(s.empty() ? dir : (dir / s));
                    add_root(b.include_roots, abs, "tsconfig:paths:" + kv.first + ":" + abs);
                }
            }
        }
    }
    const JsonValue* refs = v.find("references");
    if (refs != nullptr && refs->type == JsonValue::Type::Array) {
        for (const auto& r : refs->array) {
            if (r.type != JsonValue::Type::Object) continue;
            const JsonValue* pth = r.find("path");
            if (pth != nullptr && pth->type == JsonValue::Type::String) {
                b.dep_roots.push_back(norm_abs(dir / pth->str));
            }
        }
    }
    if (b.include_roots.empty()) b.nodata.push_back("tsconfig:no-baseurl");
    bump(b, "tsconfig:files");
}

void scan_package(RepoBuild& b, const fs::path& file, const std::string& text) {
    JsonValue v;
    BuildJsonParser p(text);
    if (!p.parse(v) || v.type != JsonValue::Type::Object) {
        b.nodata.push_back("package-json-parse-failed");
        return;
    }
    const fs::path dir = file.parent_path();
    const JsonValue* name = v.find("name");
    if (name != nullptr && name->type == JsonValue::Type::String && b.package_name.empty()) {
        b.package_name = name->str;
    }
    std::vector<std::string> paths;
    for (const char* key : {"main", "module", "types", "typings", "browser"}) {
        const JsonValue* x = v.find(key);
        if (x != nullptr) collect_json_strings(*x, paths);
    }
    const JsonValue* exports = v.find("exports");
    if (exports != nullptr) collect_json_strings(*exports, paths);
    for (const auto& s : paths) {
        if (s.empty() || s.rfind("http", 0) == 0) continue;
        const std::string abs = norm_abs((dir / s).parent_path());
        add_root(b.include_roots, abs, "package:main:" + abs);
    }
    for (const char* key : {"dependencies", "devDependencies", "peerDependencies",
                            "optionalDependencies"}) {
        const JsonValue* d = v.find(key);
        if (d == nullptr || d->type != JsonValue::Type::Object) continue;
        for (const auto& kv : d->object) b.dep_names.push_back(kv.first);
    }
    bump(b, "package:files");
}

std::vector<std::string> xml_attr(const std::string& text, std::string_view tag,
                                 std::string_view attr) {
    std::vector<std::string> out;
    const std::string open = "<" + std::string(tag);
    size_t pos = 0;
    while ((pos = text.find(open, pos)) != std::string::npos) {
        const size_t end = text.find('>', pos);
        if (end == std::string::npos) break;
        const std::string tagtext = text.substr(pos, end - pos);
        const std::string key = std::string(attr) + "=";
        size_t ap = tagtext.find(key);
        if (ap != std::string::npos) {
            ap += key.size();
            const char q = ap < tagtext.size() ? tagtext[ap] : 0;
            if (q == '"' || q == '\'') {
                const size_t close = tagtext.find(q, ap + 1);
                if (close != std::string::npos) {
                    out.push_back(tagtext.substr(ap + 1, close - ap - 1));
                }
            }
        }
        pos = end + 1;
    }
    return out;
}

void scan_csproj(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    for (const auto& inc : xml_attr(text, "Compile", "Include")) {
        const std::string abs = norm_abs((dir / inc).parent_path());
        add_root(b.include_roots, abs, "csproj:compile:" + abs);
    }
    for (const auto& inc : xml_attr(text, "ProjectReference", "Include")) {
        b.dep_roots.push_back(norm_abs(dir / inc));
    }
    bump(b, "csproj:files");
}

void scan_sln(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    size_t pos = 0;
    while ((pos = text.find("Project(", pos)) != std::string::npos) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        std::vector<std::string> qs;
        size_t i = 0;
        while ((i = line.find('"', i)) != std::string::npos) {
            const size_t j = line.find('"', i + 1);
            if (j == std::string::npos) break;
            qs.push_back(line.substr(i + 1, j - i - 1));
            i = j + 1;
        }
        if (qs.size() >= 2 && qs[1].size() >= 7 &&
            qs[1].compare(qs[1].size() - 7, 7, ".csproj") == 0) {
            const std::string abs = norm_abs((dir / qs[1]).parent_path());
            b.dep_roots.push_back(abs);
            add_root(b.include_roots, abs, "sln:project:" + abs);
        }
        pos = eol == text.size() ? text.size() : eol + 1;
    }
    bump(b, "sln:files");
}

void scan_pyproject(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    std::string section;
    size_t start = 0;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        if (eol == std::string::npos) eol = text.size();
        const std::string raw = text.substr(start, eol - start);
        start = eol == text.size() ? text.size() + 1 : eol + 1;
        const std::string line = trim_copy(raw);
        if (line.empty() || line.front() == '#') continue;
        if (line.front() == '[') {
            const size_t close = line.find(']');
            section = close == std::string::npos ? std::string{} : line.substr(1, close - 1);
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = trim_copy(line.substr(0, eq));
        const std::string val = line.substr(eq + 1);
        if (section == "project" && key == "name" && b.package_name.empty()) {
            b.package_name = toml_string(val);
        }
        const bool where_section = section == "tool.setuptools.packages.find" ||
                                   section == "tool.poetry.packages" ||
                                   section == "options.packages.find";
        if (where_section && (key == "where" || key == "from")) {
            for (const auto& s : toml_strings(val)) {
                const std::string abs = norm_abs(dir / s);
                add_root(b.include_roots, abs, "pyproject:packages:" + abs);
            }
        }
        if (section == "tool.setuptools" && key == "package-dir") {
            for (const auto& s : toml_strings(val)) {
                const std::string abs = norm_abs(dir / s);
                add_root(b.include_roots, abs, "pyproject:package-dir:" + abs);
            }
        }
        if (section == "tool.setuptools" && key == "packages") {
            add_root(b.include_roots, norm_abs(dir), "pyproject:packages:" + norm_abs(dir));
        }
    }
    bump(b, "pyproject:files");
}

void scan_setupcfg(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    size_t start = 0;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        if (eol == std::string::npos) eol = text.size();
        const std::string line = trim_copy(text.substr(start, eol - start));
        start = eol == text.size() ? text.size() + 1 : eol + 1;
        if (line.empty() || line.front() == '#' || line.front() == '[') continue;
        std::string val;
        if (line.rfind("where", 0) == 0 || line.rfind("package_dir", 0) == 0) {
            const size_t eq = line.find('=');
            if (eq != std::string::npos) val = trim_copy(line.substr(eq + 1));
        } else if (line.front() == '=') {
            val = trim_copy(line.substr(1));
        }
        if (val.empty() || val == "=") continue;
        const std::string abs = norm_abs(dir / val);
        add_root(b.include_roots, abs, "setupcfg:where:" + abs);
    }
    bump(b, "setupcfg:files");
}

void scan_gomod(RepoBuild& b, const fs::path& file, const std::string& text) {
    const fs::path dir = file.parent_path();
    size_t start = 0;
    bool in_require = false;
    while (start <= text.size()) {
        size_t eol = text.find('\n', start);
        if (eol == std::string::npos) eol = text.size();
        std::string line = trim_copy(text.substr(start, eol - start));
        start = eol == text.size() ? text.size() + 1 : eol + 1;
        const size_t hash = line.find("//");
        if (hash != std::string::npos) line.resize(hash);
        line = trim_copy(line);
        if (line.empty()) continue;
        if (line == "require (") { in_require = true; continue; }
        if (in_require && line == ")") { in_require = false; continue; }
        if (line.rfind("module ", 0) == 0) {
            b.module_path = trim_copy(line.substr(7));
            continue;
        }
        if (line.rfind("require ", 0) == 0) {
            const auto toks = shell_split(line.substr(8));
            if (!toks.empty()) b.dep_names.push_back(toks.front());
            continue;
        }
        if (in_require) {
            const auto toks = shell_split(line);
            if (!toks.empty()) b.dep_names.push_back(toks.front());
        }
        if (line.rfind("replace ", 0) == 0) {
            const size_t arrow = line.find("=>");
            if (arrow != std::string::npos) {
                const auto toks = shell_split(line.substr(arrow + 2));
                if (!toks.empty()) {
                    std::string p = toks.front();
                    if (p.rfind("./", 0) == 0 || p.rfind("../", 0) == 0 ||
                        (!p.empty() && p.front() == '/')) {
                        b.dep_roots.push_back(norm_abs(dir / p));
                    }
                }
            }
        }
    }
    if (!b.module_path.empty()) {
        add_root(b.include_roots, norm_abs(dir), "gomod:module:" + b.module_path);
    } else {
        b.nodata.push_back("gomod:no-module");
    }
    bump(b, "gomod:files");
}

/* ---------------------------------------------------------- process capture */

struct ProcResult {
    int  status = -1;
    bool timed_out = false;
    std::string out;
};

ProcResult run_capture(const std::vector<std::string>& argv, const fs::path& cwd,
                       uint64_t timeout_ms, size_t max_out) {
    ProcResult res;
    if (argv.empty()) return res;
    int fds[2];
    if (::pipe(fds) != 0) return res;

    posix_spawn_file_actions_t fa;
    if (::posix_spawn_file_actions_init(&fa) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return res;
    }
    (void)::posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
    (void)::posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    (void)::posix_spawn_file_actions_addclose(&fa, fds[0]);
    (void)::posix_spawn_file_actions_addclose(&fa, fds[1]);
#if defined(__linux__)
    (void)::posix_spawn_file_actions_addchdir_np(&fa, cwd.c_str());
#else
    (void)cwd;
#endif

    std::vector<std::string> env_storage;
    if (environ != nullptr) {
        for (char** ep = environ; *ep != nullptr; ++ep) {
            std::string_view entry(*ep);
            if (entry.rfind("CARGO_NET_OFFLINE=", 0) == 0 ||
                entry.rfind("CARGO_TARGET_DIR=", 0) == 0) {
                continue;
            }
            env_storage.emplace_back(entry);
        }
    }
    env_storage.emplace_back("CARGO_NET_OFFLINE=true");
    env_storage.emplace_back("CARGO_TARGET_DIR=/tmp/opencode/cargo-target");
    std::vector<char*> envp;
    envp.reserve(env_storage.size() + 1);
    for (std::string& e : env_storage) envp.push_back(e.data());
    envp.push_back(nullptr);

    std::vector<char*> args;
    args.reserve(argv.size() + 1);
    for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
    args.push_back(nullptr);

    pid_t pid = -1;
    const int spawn_rc = ::posix_spawnp(&pid, args[0], &fa, nullptr, args.data(), envp.data());
    ::posix_spawn_file_actions_destroy(&fa);
    if (spawn_rc != 0 || pid <= 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return res;
    }
    ::close(fds[1]);
    const int flags = ::fcntl(fds[0], F_GETFL, 0);
    if (flags >= 0) ::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);
    const auto start = std::chrono::steady_clock::now();
    const auto deadline = timeout_ms;
    for (;;) {
        char buf[8192];
        const ssize_t n = ::read(fds[0], buf, sizeof buf);
        if (n > 0) {
            const size_t take = std::min<size_t>(static_cast<size_t>(n), max_out - res.out.size());
            res.out.append(buf, take);
        }
        int wstatus = 0;
        const pid_t w = ::waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(wstatus)) res.status = WEXITSTATUS(wstatus);
            break;
        }
        const auto elapsed = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count());
        if (elapsed > deadline) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &wstatus, 0);
            res.timed_out = true;
            break;
        }
        struct timespec ts { 0, 10L * 1000L * 1000L };
        ::nanosleep(&ts, nullptr);
    }
    char drain[8192];
    while (::read(fds[0], drain, sizeof drain) > 0) {}
    ::close(fds[0]);
    return res;
}

void scan_cargo_metadata(RepoBuild& b, const fs::path& dir, const fs::path& repo_root) {
    const ProcResult pr = run_capture(
        {"cargo", "metadata", "--no-deps", "--format-version", "1", "--offline", "--locked"},
        dir, 3000, 16ull * 1024ull * 1024ull);
    if (pr.timed_out) { b.nodata.push_back("cargo-metadata-timeout"); return; }
    if (pr.status != 0 || pr.out.empty()) {
        b.nodata.push_back("cargo-metadata-unavailable");
        return;
    }
    JsonValue v;
    BuildJsonParser p(pr.out);
    if (!p.parse(v) || v.type != JsonValue::Type::Object) {
        b.nodata.push_back("cargo-metadata-parse-failed");
        return;
    }
    const JsonValue* pkgs = v.find("packages");
    if (pkgs == nullptr || pkgs->type != JsonValue::Type::Array) return;
    const std::string repo_norm = norm_abs(repo_root);
    for (const auto& pkg : pkgs->array) {
        const JsonValue* name = pkg.find("name");
        if (name != nullptr && name->type == JsonValue::Type::String &&
            b.package_name.empty()) {
            b.package_name = name->str;
        }
        const JsonValue* targets = pkg.find("targets");
        if (targets != nullptr && targets->type == JsonValue::Type::Array) {
            for (const auto& t : targets->array) {
                const JsonValue* sp = t.find("src_path");
                if (sp == nullptr || sp->type != JsonValue::Type::String) continue;
                const std::string src = norm_abs(sp->str);
                if (!path_is_within(src, repo_norm)) continue;
                const std::string d = norm_abs(fs::path(src).parent_path());
                add_root(b.include_roots, d, "cargo:crate_root:" + d);
                bump(b, "cargo:metadata-targets");
            }
        }
        const JsonValue* deps = pkg.find("dependencies");
        if (deps == nullptr || deps->type != JsonValue::Type::Array) continue;
        for (const auto& d : deps->array) {
            const JsonValue* n = d.find("name");
            if (n != nullptr && n->type == JsonValue::Type::String) b.dep_names.push_back(n->str);
            const JsonValue* dp = d.find("path");
            if (dp != nullptr && dp->type == JsonValue::Type::String) {
                b.dep_roots.push_back(norm_abs(dp->str));
            }
        }
    }
    bump(b, "cargo:metadata");
}

/* ------------------------------------------------------------- compdb scan */

void scan_compdb(RepoBuild& b, const fs::path& file, const std::string& text) {
    JsonValue v;
    BuildJsonParser p(text);
    if (!p.parse(v) || v.type != JsonValue::Type::Array) {
        b.nodata.push_back("compdb-parse-failed");
        return;
    }
    bump(b, "compdb:files");
    const fs::path repo_root = file.parent_path();
    (void)repo_root;
    for (const auto& entry : v.array) {
        if (entry.type != JsonValue::Type::Object) continue;
        const JsonValue* dirv = entry.find("directory");
        const JsonValue* filev = entry.find("file");
        const fs::path dir = (dirv != nullptr && dirv->type == JsonValue::Type::String)
                                 ? fs::path(dirv->str)
                                 : file.parent_path();
        std::string lang;
        if (filev != nullptr && filev->type == JsonValue::Type::String) {
            const std::string ext = fs::path(filev->str).extension().string();
            if (ext == ".c") lang = "c";
            else if (ext == ".cc" || ext == ".cpp" || ext == ".cxx" || ext == ".hpp" ||
                     ext == ".h") lang = "cpp";
        }
        std::vector<std::string> tokens;
        const JsonValue* args = entry.find("arguments");
        if (args != nullptr && args->type == JsonValue::Type::Array) {
            for (const auto& a : args->array) {
                if (a.type == JsonValue::Type::String) tokens.push_back(a.str);
            }
        } else {
            const JsonValue* cmd = entry.find("command");
            if (cmd != nullptr && cmd->type == JsonValue::Type::String) {
                tokens = shell_split(cmd->str);
            }
        }
        for (size_t i = 0; i < tokens.size(); ++i) {
            const std::string& tok = tokens[i];
            auto take_path = [&](std::string p, const char* flag) {
                if (p.empty() || p.find('$') != std::string::npos) return;
                const std::string abs = norm_abs(dir / p);
                add_root(b.include_roots, abs, std::string("compdb:") + flag + abs);
                bump(b, std::string("compdb:") + flag);
            };
            if (tok == "-I" && i + 1 < tokens.size()) { take_path(tokens[++i], "-I"); continue; }
            if (tok.rfind("-I", 0) == 0 && tok.size() > 2) { take_path(tok.substr(2), "-I"); continue; }
            if (tok == "-isystem" && i + 1 < tokens.size()) {
                take_path(tokens[++i], "-isystem");
                continue;
            }
            if (tok.rfind("-isystem", 0) == 0 && tok.size() > 8) {
                take_path(tok.substr(8), "-isystem");
                continue;
            }
            if (tok == "-iquote" && i + 1 < tokens.size()) {
                take_path(tokens[++i], "-iquote");
                continue;
            }
            if (tok == "-include" && i + 1 < tokens.size()) {
                ++i;
                bump(b, "compdb:forced-includes");
                continue;
            }
            if (tok.rfind("-D", 0) == 0) { bump(b, "compdb:defines"); continue; }
            if (tok == "-x" && i + 1 < tokens.size()) {
                lang = tokens[++i];
                continue;
            }
        }
        if (!lang.empty()) bump(b, "compdb:language:" + lang);
        bump(b, "compdb:entries");
    }
}

bool is_relevant_manifest(std::string_view name) {
    if (name == "compile_commands.json" || name == "compile_flags.txt" ||
        name == "CMakeLists.txt" || name == "Makefile" || name == "Cargo.toml" ||
        name == "tsconfig.json" || name == "package.json" || name == "pyproject.toml" ||
        name == "setup.cfg" || name == "go.mod") {
        return true;
    }
    auto ends = [name](std::string_view suf) {
        return name.size() >= suf.size() && name.substr(name.size() - suf.size()) == suf;
    };
    return ends(".csproj") || ends(".sln");
}

void collect_compdbs(const fs::path& root, uint32_t max_depth, size_t per_repo_budget,
                     size_t& global_budget, std::set<std::string>& out) {
    std::deque<std::pair<fs::path, uint32_t>> queue{{root, 0}};
    size_t used = 0;
    while (!queue.empty() && used < per_repo_budget && global_budget > 0) {
        const auto [dir, depth] = queue.front();
        queue.pop_front();
        --global_budget;
        ++used;
        /* Raw readdir + d_type: one pass per directory, no stat per entry.
         * The compile-database probe is answered from the same listing
         * instead of an extra exists() syscall per directory. */
        std::vector<std::string> subs;
        DIR* dp = ::opendir(dir.c_str());
        if (dp != nullptr) {
            bool compdb = false;
            bool compdb_needs_stat = false;
            while (const dirent* de = ::readdir(dp)) {
                const char* name = de->d_name;
                if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
                    continue;
                }
                unsigned char type = de->d_type;
                if (std::strcmp(name, "compile_commands.json") == 0) {
                    compdb = true;
                    if (type == DT_UNKNOWN || type == DT_LNK) compdb_needs_stat = true;
                    continue;
                }
                if (type == DT_UNKNOWN) {
                    struct stat sb {};
                    if (::lstat((dir / name).c_str(), &sb) != 0) continue;
                    type = S_ISDIR(sb.st_mode)   ? DT_DIR
                           : S_ISREG(sb.st_mode) ? DT_REG
                           : S_ISLNK(sb.st_mode) ? DT_LNK
                                                : DT_UNKNOWN;
                }
                if (type != DT_DIR) continue;
                if (std::strcmp(name, ".git") == 0 || std::strcmp(name, "node_modules") == 0 ||
                    std::strcmp(name, "target") == 0 || std::strcmp(name, ".venv") == 0 ||
                    std::strcmp(name, "venv") == 0 || std::strcmp(name, "__pycache__") == 0 ||
                    std::strcmp(name, ".cache") == 0 || std::strcmp(name, ".gradle") == 0 ||
                    std::strcmp(name, ".idea") == 0 || std::strcmp(name, ".vs") == 0 ||
                    std::strcmp(name, "bower_components") == 0 ||
                    std::strcmp(name, ".mypy_cache") == 0 ||
                    std::strcmp(name, ".pytest_cache") == 0) {
                    continue;
                }
                subs.emplace_back(name);
            }
            ::closedir(dp);
            if (compdb && compdb_needs_stat) {
                std::error_code ec;
                compdb = fs::exists(dir / "compile_commands.json", ec);
            }
            if (compdb) out.insert(norm_abs(dir / "compile_commands.json"));
        }
        if (depth >= max_depth) continue;
        std::sort(subs.begin(), subs.end());
        for (const auto& s : subs) queue.emplace_back(dir / s, depth + 1);
    }
}

/* ----------------------------------------------------- build-evidence cache */
/*
 * Build discovery is a pure function of manifests, compile databases and the
 * source tree layout, but it was recomputed in full on every warm pass (the
 * cargo metadata subprocess alone measured 4.3 s).  The cache is keyed by a
 * digest of exactly the inputs a discovery step reads:
 *
 *   cargo   every Cargo.toml/Cargo.lock row of the repository in the files
 *           table (path, size, mtime) plus the repository root's mtime;
 *   compdb  one compile database's path, size and mtime.
 *
 * Any change to an input changes the key, so a stale entry can never be
 * mistaken for a hit; a hit with a different key is simply overwritten.  The
 * payload is the exact contribution the step made to RepoBuild, replayed
 * through the same merge path as a fresh scan.
 */
std::string cache_key_hex(const std::string& material) {
    return cyber::core::sha256_hex(material);
}

bool cache_lookup(sqlite3* db, const std::string& name, const std::string& key,
                  std::string& payload) {
    const std::string stored = meta_get(db, "bi_cache:" + name);
    if (stored.empty()) return false;
    const size_t nl = stored.find('\n');
    if (nl == std::string::npos || stored.compare(0, nl, key) != 0) return false;
    payload = stored.substr(nl + 1);
    return true;
}

void cache_store(sqlite3* db, const std::string& name, const std::string& key,
                 const std::string& payload) {
    meta_put(db, "bi_cache:" + name, key + "\n" + payload);
}

/* RepoBuild contribution <-> text.  Fields are separated by 0x1f and records
 * by 0x1e; none of the carried values is a path or identifier containing
 * either control byte. */
std::string encode_build_delta(const RepoBuild& b) {
    std::string out;
    auto rec = [&out](char tag, const std::string& a, const std::string& c = {}) {
        out.push_back(tag);
        out.push_back('\x1f');
        out += a;
        if (!c.empty() || tag == 'R') {
            out.push_back('\x1f');
            out += c;
        }
        out.push_back('\x1e');
    };
    rec('P', b.package_name);
    rec('M', b.module_path);
    for (const auto& r : b.include_roots) rec('R', r.path, r.evidence);
    for (const auto& d : b.dep_roots) rec('D', d);
    for (const auto& n : b.dep_names) rec('N', n);
    for (const auto& n : b.nodata) rec('X', n);
    for (const auto& [src, n] : b.sources) {
        rec('S', src, std::to_string(n));
    }
    return out;
}

void decode_build_delta(const std::string& payload, RepoBuild& out) {
    size_t pos = 0;
    while (pos < payload.size()) {
        const size_t end = payload.find('\x1e', pos);
        const std::string_view record =
            std::string_view(payload).substr(pos, end == std::string::npos ? std::string::npos
                                                                         : end - pos);
        pos = end == std::string::npos ? payload.size() : end + 1;
        if (record.size() < 3 || record[1] != '\x1f') continue;
        const char tag = record[0];
        std::string_view a = record.substr(2);
        std::string_view c;
        const size_t sep = a.find('\x1f');
        if (sep != std::string_view::npos) {
            c = a.substr(sep + 1);
            a = a.substr(0, sep);
        }
        switch (tag) {
            case 'P': out.package_name = std::string(a); break;
            case 'M': out.module_path = std::string(a); break;
            case 'R': add_root(out.include_roots, std::string(a), std::string(c)); break;
            case 'D': out.dep_roots.emplace_back(a); break;
            case 'N': out.dep_names.emplace_back(a); break;
            case 'X': out.nodata.emplace_back(a); break;
            case 'S':
                if (!a.empty()) out.sources[std::string(a)] = std::strtoull(std::string(c).c_str(),
                                                                           nullptr, 10);
                break;
            default: break;
        }
    }
}

/* Merge a cached or freshly scanned contribution into the repository's
 * evidence.  Include roots deduplicate exactly like add_root(), so a replay is
 * indistinguishable from the scan it replaces. */
void merge_build_delta(RepoBuild& dst, const RepoBuild& src) {
    for (const auto& r : src.include_roots) add_root(dst.include_roots, r.path, r.evidence);
    for (const auto& r : src.fallback_roots) add_root(dst.fallback_roots, r.path, r.evidence);
    for (const auto& d : src.dep_roots) dst.dep_roots.push_back(d);
    for (const auto& n : src.dep_names) dst.dep_names.push_back(n);
    for (const auto& n : src.nodata) dst.nodata.push_back(n);
    if (!src.package_name.empty() && dst.package_name.empty()) dst.package_name = src.package_name;
    if (!src.module_path.empty() && dst.module_path.empty()) dst.module_path = src.module_path;
    for (const auto& [k, v] : src.sources) dst.sources[k] += v;
}

uint64_t path_mtime_ns(const fs::path& p) {
    std::error_code ec;
    const auto t = fs::last_write_time(p, ec);
    if (ec) return 0;
    return static_cast<uint64_t>(t.time_since_epoch().count());
}

void discover_build_evidence(RunState& st, sqlite3* db,
                             const std::vector<RepoRootEntry>& roots,
                             std::map<std::string, RepoBuild>& builds,
                             std::map<std::string, std::string>& name_to_repo) {
    const bool prof = env_u64("CYBER_WS_PROFILE", 0) != 0;
    size_t cache_hits = 0;
    size_t cache_misses = 0;
    auto ev_tp = std::chrono::steady_clock::now();
    const auto ev_lap = [prof, &ev_tp](const char* what) {
        if (!prof) return;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - ev_tp)
                            .count();
        ev_tp = std::chrono::steady_clock::now();
        std::fprintf(stderr, "[ws-profile] build-evidence-%s=%lldms\n", what,
                     static_cast<long long>(ms));
    };
    std::map<std::string, fs::path> root_by_uid;
    for (const auto& r : roots) root_by_uid[r.uid] = r.root;
    for (const auto& kv : root_by_uid) builds[kv.first];

    std::set<std::string> cpp_repos;
    std::set<std::string> rust_repos;
    {
        Stmt s = prepare(db, "SELECT repo_uid FROM files WHERE language='cpp' GROUP BY repo_uid");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) cpp_repos.insert(col_text(s.get(), 0));
    }
    {
        Stmt s = prepare(db, "SELECT repo_uid FROM files WHERE language='rust' GROUP BY repo_uid");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) rust_repos.insert(col_text(s.get(), 0));
    }
    ev_lap("languages");

    /* compile_commands.json in ignored build trees: bounded directory walk.
     * Only a repository that shows a native build system at its root (or an
     * already-indexed compile database) can own one, so a pure JS/Python/Go
     * tree is not walked four levels deep for a file it cannot have. */
    std::map<std::string, std::set<std::string>> compdb_paths;
    size_t dir_budget = 150000;
    for (const auto& [uid, root] : root_by_uid) {
        if (cpp_repos.count(uid) == 0) continue;
        std::error_code nec;
        const bool native_build =
            fs::exists(root / "CMakeLists.txt", nec) || fs::exists(root / "Makefile", nec) ||
            fs::exists(root / "meson.build", nec) || fs::exists(root / "configure", nec) ||
            fs::exists(root / "configure.ac", nec) ||
            fs::exists(root / "compile_commands.json", nec) ||
            fs::exists(root / "compile_flags.txt", nec) || fs::is_directory(root / "build", nec) ||
            fs::is_directory(root / "cmake-build-debug", nec);
        if (!native_build) continue;
        collect_compdbs(root, 4, 3000, dir_budget, compdb_paths[uid]);
    }
    ev_lap("compdb-walk");

    struct ManifestRec {
        std::string uid;
        std::string rel;
        uint64_t    size = 0;
    };
    std::vector<ManifestRec> manifests;
    {
        Stmt s = prepare(db,
                         "SELECT repo_uid,rel_path,size FROM files WHERE language='build' "
                         "OR rel_path LIKE '%compile_commands.json' "
                         "OR rel_path LIKE '%compile_flags.txt' ORDER BY repo_uid,rel_path");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string rel = col_text(s.get(), 1);
            if (!is_relevant_manifest(fs::path(rel).filename().string())) continue;
            manifests.push_back({col_text(s.get(), 0), rel,
                                 static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 2))});
        }
    }

    std::set<std::string> compdb_seen;
    std::vector<std::pair<std::string, std::string>> flags_files; /* uid, abs */
    ev_lap("manifest-rows");
    for (const auto& m : manifests) {
        if (over_time(st.start, st.lim->max_seconds)) {
            record_nodata(db, "run", "build-evidence", "max-seconds");
            break;
        }
        const auto bit = builds.find(m.uid);
        if (bit == builds.end()) continue;
        RepoBuild& b = bit->second;
        const fs::path root = root_by_uid[m.uid];
        const fs::path abs = root / m.rel;
        const std::string base = abs.filename().string();
        if (base == "compile_commands.json") {
            compdb_paths[m.uid].insert(norm_abs(abs));
            continue;
        }
        if (base == "compile_flags.txt") {
            flags_files.emplace_back(m.uid, norm_abs(abs));
            continue;
        }
        const uint64_t cap = 8ull * kMiB;
        if (m.size > cap) { b.nodata.push_back("manifest-oversize:" + base); continue; }
        std::string content;
        if (!read_file(abs, m.size, content)) {
            b.nodata.push_back("manifest-read-failed:" + base);
            continue;
        }
        if (base == "CMakeLists.txt") scan_cmake(b, abs, content, root);
        else if (base == "Makefile") scan_make(b, abs, content);
        else if (base == "Cargo.toml") scan_cargo(b, abs, content);
        else if (base == "tsconfig.json") scan_tsconfig(b, abs, content);
        else if (base == "package.json") scan_package(b, abs, content);
        else if (base == "pyproject.toml") scan_pyproject(b, abs, content);
        else if (base == "setup.cfg") scan_setupcfg(b, abs, content);
        else if (base == "go.mod") scan_gomod(b, abs, content);
        else {
            auto ends = [&base](std::string_view suf) {
                return base.size() >= suf.size() &&
                       base.substr(base.size() - suf.size()) == suf;
            };
            if (ends(".csproj")) scan_csproj(b, abs, content);
            else if (ends(".sln")) scan_sln(b, abs, content);
        }
    }
    ev_lap("manifest-scan");

    /* compile_flags.txt: one flag per line, relative to the file's directory. */
    for (const auto& [uid, abs] : flags_files) {
        std::error_code ec;
        const uint64_t size = static_cast<uint64_t>(fs::file_size(abs, ec));
        if (ec || size > (1ull * kMiB)) continue;
        std::string content;
        if (!read_file(abs, size, content)) continue;
        RepoBuild& b = builds[uid];
        const fs::path dir = fs::path(abs).parent_path();
        for (const auto& tok : shell_split(content)) {
            if (tok.rfind("-I", 0) != 0) continue;
            std::string p = tok.substr(2);
            if (p.empty() || p.find('$') != std::string::npos) continue;
            const std::string root = norm_abs(dir / p);
            add_root(b.include_roots, root, "compile_flags:-I" + root);
            bump(b, "compile_flags:-I");
        }
        bump(b, "compile_flags:files");
    }
    ev_lap("flags");

    /* Scan every discovered compile database.  Each database's contribution
     * is cached under (path, size, mtime): regenerating a compile database
     * changes at least one of them, so a stale parse is never replayed. */
    for (auto& [uid, paths] : compdb_paths) {
        RepoBuild& b = builds[uid];
        for (const auto& p : paths) {
            if (!compdb_seen.insert(p).second) continue;
            if (over_time(st.start, st.lim->max_seconds)) {
                record_nodata(db, "run", "build-evidence", "max-seconds");
                break;
            }
            struct stat sb {};
            if (::stat(p.c_str(), &sb) != 0 || sb.st_size < 0) continue;
            const uint64_t size = static_cast<uint64_t>(sb.st_size);
            if (size > (128ull * kMiB)) {
                b.nodata.push_back("compdb-oversize");
                continue;
            }
            const std::string key =
                cache_key_hex("compdb-v1\n" + p + "\n" + std::to_string(size) + "\n" +
                              std::to_string(static_cast<uint64_t>(sb.st_mtim.tv_sec) * 1000000000ull +
                                             static_cast<uint64_t>(sb.st_mtim.tv_nsec)));
            const std::string name = "compdb:" + cyber::core::sha256_hex(p);
            std::string payload;
            RepoBuild tmp;
            if (cache_lookup(db, name, key, payload)) {
                decode_build_delta(payload, tmp);
                ++cache_hits;
            } else {
                std::string content;
                if (!read_file(p, size, content)) {
                    b.nodata.push_back("compdb-read-failed");
                    continue;
                }
                scan_compdb(tmp, p, content);
                cache_store(db, name, key, encode_build_delta(tmp));
                ++cache_misses;
            }
            merge_build_delta(b, tmp);
        }
    }
    ev_lap("compdb-parse");

    /* Rust: cargo metadata is bounded, offline and lock-respecting; the
     * Cargo.toml scan above is the fallback when it cannot run.  A Cargo.toml
     * in a tree with no Rust source cannot contribute a single include root,
     * so the subprocess is only spawned where Rust files were indexed.  Its
     * answer is cached under a digest of every Cargo manifest/lock row of the
     * repository: an edited manifest is a miss, an untouched one is a hit. */
    size_t cargo_budget = 24;
    for (auto& [uid, b] : builds) {
        if (cargo_budget == 0) break;
        if (rust_repos.count(uid) == 0) continue;
        std::error_code ec;
        const fs::path root = root_by_uid[uid];
        if (!fs::exists(root / "Cargo.toml", ec)) continue;
        if (over_time(st.start, st.lim->max_seconds)) break;
        std::string material = "cargo-meta-v1\n" + uid + "\n" + root.string() + "\n" +
                               std::to_string(path_mtime_ns(root)) + "\n";
        {
            Stmt ms = prepare(db,
                              "SELECT rel_path,size,mtime_ns FROM files WHERE repo_uid=? AND "
                              "(rel_path LIKE '%Cargo.toml' OR rel_path LIKE '%Cargo.lock') "
                              "ORDER BY rel_path");
            bind_text(ms.get(), 1, uid);
            while (SqliteApi::get().step(ms.get()) == SQLITE_ROW) {
                material += col_text(ms.get(), 0);
                material.push_back('\x1f');
                material += col_text(ms.get(), 1);
                material.push_back('\x1f');
                material += col_text(ms.get(), 2);
                material.push_back('\n');
            }
        }
        const std::string key = cache_key_hex(material);
        const std::string name = "cargo:" + uid;
        std::string payload;
        RepoBuild tmp;
        /* The budget bounds how many repositories are examined, not how many
         * subprocesses run: a cache hit must not let a warm pass examine more
         * repositories than the cold pass did, or its evidence could differ. */
        --cargo_budget;
        if (cache_lookup(db, name, key, payload)) {
            decode_build_delta(payload, tmp);
            ++cache_hits;
        } else {
            scan_cargo_metadata(tmp, root, root);
            cache_store(db, name, key, encode_build_delta(tmp));
            ++cache_misses;
        }
        merge_build_delta(b, tmp);
    }
    ev_lap("cargo");

    /* Python module roots: the parent of every package directory. */
    {
        Stmt s = prepare(db,
                         "SELECT repo_uid,rel_path FROM files WHERE rel_path LIKE '%__init__.py' "
                         "ORDER BY repo_uid,rel_path");
        std::map<std::string, uint64_t> per_repo;
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string uid = col_text(s.get(), 0);
            if (per_repo[uid] >= 256) continue;
            const fs::path rel = col_text(s.get(), 1);
            fs::path rootdir = rel.parent_path().parent_path();
            if (rootdir.empty()) rootdir = ".";
            const std::string abs = norm_abs(root_by_uid[uid] / rootdir);
            add_root(builds[uid].include_roots, abs, "python:init-root:" + abs);
            ++per_repo[uid];
            bump(builds[uid], "python:init-roots");
        }
    }
    ev_lap("python");

    /* Fallback (CMake/Make) only when no compile database supplied roots. */
    for (auto& [uid, b] : builds) {
        if (b.sources.count("compdb:files") != 0) {
            if (!b.fallback_roots.empty()) b.nodata.push_back("cmake-make-fallback-skipped:compdb");
            continue;
        }
        for (const auto& r : b.fallback_roots) add_root(b.include_roots, r.path, r.evidence);
    }
    ev_lap("fallback");

    /* Package/module name registry for declared-dependency resolution. */
    for (const auto& [uid, b] : builds) {
        if (!b.package_name.empty()) name_to_repo.emplace(b.package_name, uid);
        if (!b.module_path.empty()) name_to_repo.emplace(b.module_path, uid);
    }
    for (auto& [uid, b] : builds) {
        (void)uid;
        for (const auto& name : b.dep_names) {
            std::string match;
            const auto exact = name_to_repo.find(name);
            if (exact != name_to_repo.end()) {
                match = exact->second;
            } else if (name.find('/') != std::string::npos) {
                size_t best = 0;
                for (const auto& [candidate, target] : name_to_repo) {
                    if (candidate.size() <= best) continue;
                    if (name.rfind(candidate + "/", 0) != 0) continue;
                    best = candidate.size();
                    match = target;
                }
            }
            if (!match.empty() && match != uid) b.dep_uids.push_back(match);
        }
        for (const auto& p : b.dep_roots) {
            std::string rel;
            const std::string owner = owner_of(norm_abs(p), roots, &rel);
            if (!owner.empty() && owner != uid) b.dep_uids.push_back(owner);
        }
        std::sort(b.dep_uids.begin(), b.dep_uids.end());
        b.dep_uids.erase(std::unique(b.dep_uids.begin(), b.dep_uids.end()), b.dep_uids.end());
        bump(b, "dep-uids");
    }
    ev_lap("registry");

    /* Explicit NODATA for absent evidence. */
    for (auto& [uid, b] : builds) {
        if (cpp_repos.count(uid) != 0 && b.sources.count("compdb:files") == 0) {
            b.nodata.push_back("no-compdb");
        }
        if (b.include_roots.empty()) b.nodata.push_back("no-build-evidence");
        std::set<std::string> seen;
        for (const auto& reason : b.nodata) {
            if (seen.insert(reason).second) record_nodata(db, "build", uid, reason);
        }
    }
    ev_lap("nodata");
    /* Observability for the differential test: a warm pass with unchanged
     * manifests must hit the cache, an edited one must miss. */
    meta_put(db, "bi_cache:hit", std::to_string(cache_hits));
    meta_put(db, "bi_cache:miss", std::to_string(cache_misses));

    /* Evidence source counts live in meta (excluded from the content digest). */
    std::map<std::string, uint64_t> totals;
    for (const auto& [uid, b] : builds) {
        (void)uid;
        for (const auto& [src, n] : b.sources) totals[src] += n;
        for (const auto& r : b.include_roots) {
            const size_t colon = r.evidence.find(':');
            const std::string origin = r.evidence.substr(0, colon);
            ++totals["include-root:" + origin];
        }
    }
    exec_sql(db, "DELETE FROM meta WHERE key LIKE 'build_evidence:%'");
    {
        Stmt ins = prepare(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)");
        for (const auto& [src, n] : totals) {
            SqliteApi::get().reset(ins.get());
            SqliteApi::get().clear_bindings(ins.get());
            bind_text(ins.get(), 1, "build_evidence:" + src);
            bind_text(ins.get(), 2, std::to_string(n));
            step_done(ins.get(), "build evidence meta");
        }
    }
}

struct EvidenceHit {
    std::string repo_uid;
    std::string rel_path;
    std::string language;
    std::string evidence;
    std::string confidence;
};

std::vector<std::string> target_variants(const RefRec& r, const RepoBuild* b) {
    std::vector<std::string> out;
    auto add = [&out](std::string v) {
        if (v.empty()) return;
        if (std::find(out.begin(), out.end(), v) == out.end()) out.push_back(std::move(v));
    };
    std::string t = normalize_target(r.target);
    add(t);
    if (r.language == "rust") {
        std::string v = t;
        auto strip = [&v](std::string_view p) {
            if (v.rfind(std::string(p), 0) == 0) v.erase(0, p.size());
        };
        strip("crate::");
        strip("self::");
        if (v.rfind("super::", 0) == 0) {
            v.erase(0, 7);
            v = "../" + v;
        }
        std::string w;
        for (size_t i = 0; i < v.size(); ++i) {
            if (v[i] == ':' && i + 1 < v.size() && v[i + 1] == ':') {
                w.push_back('/');
                ++i;
            } else {
                w.push_back(v[i]);
            }
        }
        add(w);
    } else if (r.language == "python") {
        std::string v = t;
        std::replace(v.begin(), v.end(), '.', '/');
        while (!v.empty() && v.front() == '/') v.erase(v.begin());
        add(v);
    } else if (r.language == "go" && b != nullptr && !b->module_path.empty() &&
               t.rfind(b->module_path, 0) == 0) {
        std::string v = t.substr(b->module_path.size());
        while (!v.empty() && v.front() == '/') v.erase(v.begin());
        add(v);
    }
    return out;
}

std::vector<std::string> probe_names(const std::string& t, std::string_view language) {
    std::vector<std::string> out{t};
    auto add = [&out](std::string v) {
        if (std::find(out.begin(), out.end(), v) == out.end()) out.push_back(std::move(v));
    };
    if (language == "python") {
        add(t + ".py");
        add(t + "/__init__.py");
    } else if (language == "rust") {
        add(t + ".rs");
        add(t + "/mod.rs");
    } else if (language == "typescript" || language == "javascript") {
        add(t + ".ts");
        add(t + ".tsx");
        add(t + ".js");
        add(t + ".jsx");
        add(t + "/index.ts");
        add(t + "/index.js");
    }
    return out;
}

bool file_lookup(const FileIndex& files, const std::vector<RepoRootEntry>& roots,
                 const std::string& abs, FileRec& out) {
    std::string rel;
    const std::string uid = owner_of(abs, roots, &rel);
    if (uid.empty()) return false;
    return files.find(uid, rel, out);
}

/* Memo for absolute-path probes.  Include-root probes repeat verbatim across
 * every reference to the same header in a repository, so the second and later
 * probes are a hash lookup instead of a path walk plus owner scan.  Bounded so
 * a huge workspace cannot grow it without limit. */
struct FileLookupCache {
    struct DirOwn {
        std::string owner;
        std::string rel;
        /* The directory is absolute and lexically clean (no trailing slash,
         * no "."/".."/empty component), so rel + "/" + probe needs no
         * normalisation. */
        bool        usable = false;
    };
    std::unordered_map<std::string, FileRec> hits;
    std::unordered_set<std::string>          misses;
    /* Directory -> owning repo and path relative to that root.  Ownership is
     * a pure function of the directory, so a reference directory or an include
     * root is resolved once instead of once per probe under it. */
    std::unordered_map<std::string, DirOwn>  dir_owner;
    /* 20k entries is ~6 MiB; the include-root probes that repeat verbatim are
     * hot long before that, and every miss is now one indexed PK probe. */
    size_t                                  cap = 20000;
    size_t                                  dir_cap = 8192;
    bool full() const { return hits.size() + misses.size() >= cap; }
};

bool clean_abs_dir(std::string_view p) {
    if (p.empty() || p.front() != '/' || p.back() == '/') return false;
    size_t start = 1;
    for (;;) {
        const size_t end = p.find('/', start);
        const std::string_view comp =
            p.substr(start, end == std::string_view::npos ? p.size() - start : end - start);
        if (comp.empty() || comp == "." || comp == "..") return false;
        if (end == std::string_view::npos) return true;
        start = end + 1;
    }
}

/* Owner of `dir`, memoized in `cache` when it has room. */
const FileLookupCache::DirOwn& owner_cached(FileLookupCache* cache, const std::string& dir,
                                            const std::vector<RepoRootEntry>& roots,
                                            FileLookupCache::DirOwn& scratch) {
    if (cache != nullptr) {
        const auto it = cache->dir_owner.find(dir);
        if (it != cache->dir_owner.end()) return it->second;
    }
    FileLookupCache::DirOwn own;
    own.usable = clean_abs_dir(dir);
    own.owner = owner_of(dir, roots, &own.rel);
    if (cache != nullptr && cache->dir_owner.size() < cache->dir_cap) {
        return cache->dir_owner.emplace(dir, std::move(own)).first->second;
    }
    scratch = std::move(own);
    return scratch;
}

/* True when `p` is a plain relative path: no absolute root, no empty, "." or
 * ".." component.  Such a path needs no lexical normalisation, so it can be
 * appended to a directory's relative prefix and looked up directly. */
bool clean_rel(std::string_view p) {
    if (p.empty() || p.front() == '/') return false;
    size_t start = 0;
    for (;;) {
        const size_t end = p.find('/', start);
        const std::string_view comp =
            p.substr(start, end == std::string_view::npos ? p.size() - start : end - start);
        if (comp.empty() || comp == "." || comp == "..") return false;
        if (end == std::string_view::npos) return true;
        start = end + 1;
    }
}

bool try_evidence_resolve(const RefRec& r, const std::string& base_dir,
                          const std::vector<RepoRootEntry>& roots, const FileIndex& files,
                          const RepoBuild* build, EvidenceHit& hit,
                          FileLookupCache* cache = nullptr, bool roots_disjoint = false) {
    const auto variants = target_variants(r, build);
    /* The probe names depend only on (variant, language), never on the
     * directory being probed.  The include-root loop below can visit hundreds
     * of roots per reference; rebuilding these vectors per root was pure
     * allocation.  Same order, same probes, computed once. */
    std::vector<std::vector<std::string>> variant_probes;
    variant_probes.reserve(variants.size());
    for (const auto& v : variants) variant_probes.push_back(probe_names(v, r.language));
    FileLookupCache::DirOwn base_own;
    FileLookupCache::DirOwn base_scratch;
    if (roots_disjoint) base_own = owner_cached(cache, base_dir, roots, base_scratch);
    const auto accept = [&hit](const FileRec& f, const std::string& evidence) {
        hit.repo_uid = f.repo_uid;
        hit.rel_path = f.rel_path;
        hit.language = f.language;
        hit.evidence = evidence;
        hit.confidence = "HIGH";
        return true;
    };
    auto attempt = [&](const std::string& abs, const std::string& evidence,
                       const char* confidence) {
        (void)confidence;
        FileRec f;
        if (cache != nullptr) {
            const auto h = cache->hits.find(abs);
            if (h != cache->hits.end()) {
                f = h->second;
            } else if (cache->misses.count(abs) != 0) {
                return false;
            } else if (!file_lookup(files, roots, abs, f)) {
                if (!cache->full()) cache->misses.insert(abs);
                return false;
            } else if (!cache->full()) {
                cache->hits.emplace(abs, f);
            }
        } else if (!file_lookup(files, roots, abs, f)) {
            return false;
        }
        return accept(f, evidence);
    };
    /* When repository roots are pairwise disjoint (verified once per run) the
     * owner of a directory is the owner of every clean descendant, so the
     * probe is one hash lookup instead of join+normalise+owner scan.  Anything
     * else (a ".." probe, a non-disjoint tree) takes the original path. */
    auto attempt_at = [&](const std::string& dir, const FileLookupCache::DirOwn& own,
                          const std::string& probe, const std::string& evidence,
                          bool same_dir) {
        if (roots_disjoint && own.usable && !own.owner.empty() && clean_rel(probe)) {
            FileRec f;
            const std::string rel = own.rel.empty() ? probe : own.rel + "/" + probe;
            if (!files.find(own.owner, rel, f)) return false;
            /* Evidence for a same-dir hit names the absolute path; it is only
             * built on success (the old path built it per probe). */
            return accept(f, same_dir ? "same-dir:" + join_abs(dir, probe) : evidence);
        }
        const std::string abs = join_abs(dir, probe);
        return attempt(abs, same_dir ? "same-dir:" + abs : evidence, "HIGH");
    };
    for (size_t vi = 0; vi < variants.size(); ++vi) {
        for (const auto& probe : variant_probes[vi]) {
            if (attempt_at(base_dir, base_own, probe, std::string{}, true)) {
                return true;
            }
        }
    }
    if (build != nullptr) {
        size_t count = 0;
        for (const auto& root : build->include_roots) {
            if (++count > 512) break;
            FileLookupCache::DirOwn root_own;
            FileLookupCache::DirOwn root_scratch;
            if (roots_disjoint) root_own = owner_cached(cache, root.path, roots, root_scratch);;
            for (size_t vi = 0; vi < variants.size(); ++vi) {
                for (const auto& probe : variant_probes[vi]) {
                    if (attempt_at(root.path, root_own, probe, root.evidence, false)) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

bool target_escapes(const std::string& target, const std::string& base_dir,
                    const std::vector<RepoRootEntry>& roots) {
    const fs::path raw(target);
    bool has_parent = false;
    for (const auto& part : raw) {
        if (part == "..") has_parent = true;
    }
    if (!has_parent) return false;
    const std::string abs = join_abs(base_dir, target);
    std::string rel;
    return owner_of(abs, roots, &rel).empty();
}

constexpr const char* kEdgeInsertSql =
    "INSERT OR IGNORE INTO edges(from_uid,to_uid,relation,confidence,evidence) "
    "VALUES(?,?,?,?,?)";

void insert_edge(sqlite3* db, const std::string& from, const std::string& to,
                 const std::string& relation, const std::string& confidence,
                 const std::string& evidence) {
    Stmt s = prepare(db, kEdgeInsertSql);
    bind_text(s.get(), 1, from);
    bind_text(s.get(), 2, to);
    bind_text(s.get(), 3, relation);
    bind_text(s.get(), 4, confidence);
    bind_text(s.get(), 5, evidence);
    step_done(s.get(), "edge insert");
}

void insert_edge(StmtCache& cache, const std::string& from, const std::string& to,
                 const std::string& relation, const std::string& confidence,
                 const std::string& evidence) {
    sqlite3_stmt* s = cache.take(kEdgeInsertSql);
    bind_text(s, 1, from);
    bind_text(s, 2, to);
    bind_text(s, 3, relation);
    bind_text(s, 4, confidence);
    bind_text(s, 5, evidence);
    step_done(s, "edge insert");
}

std::vector<std::string> split_candidates(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s) {
        if (c == ',') {
            if (!cur.empty()) out.push_back(std::move(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

constexpr const char* kProposalInsertSql =
    "INSERT INTO proposals(ref_uid,name,candidate_uids,confidence,reason,"
    "candidate_count) VALUES(?,?,?,?,?,?) "
    "ON CONFLICT(ref_uid,name,candidate_uids) DO UPDATE SET "
    "confidence=excluded.confidence,reason=excluded.reason,"
    "candidate_count=excluded.candidate_count";

/* A candidate list is an ANSWER ("N candidates, unresolved"), not a dump.
 * Unbounded lists made one proposal 280 KB and the promotion pass hold 425 MB
 * of them.  At most this many uids are persisted; the true total stays in
 * candidate_count and a capped row is typed NODATA, so no reader can mistake
 * the short list for the whole set.  The promotion pass refuses a capped row
 * (declared > stored) instead of deciding on a partial list. */
constexpr size_t kStoredCandidateCap = 64;

void insert_proposal(StmtCache& cache, const std::string& ref_uid, const std::string& name,
                     const std::string& candidates, const std::string& confidence,
                     const std::string& reason, size_t declared = 0) {
    const std::vector<std::string> all = split_candidates(candidates);
    const size_t stored_total = all.size();
    /* `declared` is the true candidate total when the caller capped the list
     * before building it; 0 means the list is the whole answer. */
    const size_t count = declared > stored_total ? declared : stored_total;
    std::string stored = candidates;
    if (stored_total > kStoredCandidateCap) {
        stored.clear();
        for (size_t i = 0; i < kStoredCandidateCap; ++i) {
            if (i != 0) stored.push_back(',');
            stored += all[i];
        }
    }
    if (count > kStoredCandidateCap) {
        record_nodata(cache, "proposal", ref_uid + ":" + name,
                      "candidate-list-capped:" + std::to_string(count));
    }
    sqlite3_stmt* s = cache.take(kProposalInsertSql);
    bind_text(s, 1, ref_uid);
    bind_text(s, 2, name);
    bind_text(s, 3, stored);
    bind_text(s, 4, confidence);
    bind_text(s, 5, reason);
    bind_i64(s, 6, count);
    step_done(s, "proposal insert");
}

/* ======================================================= LSP semantic edges
 *
 * A bounded clangd pool turns declaration/reference answers into
 * function-to-function `calls` edges.  Nothing here is name-only: a target
 * edge endpoint is only emitted when the server's definition/reference
 * location maps onto an existing symbol row at the exact same file and line,
 * and a reference is only attributed to a caller when a documentSymbol range
 * contains it and that range's selection line maps onto a callable symbol.
 *
 * The pass is opt-in: it runs only with CYBER_LSP_ENABLE=1 (the `--lsp` CLI
 * switch lives in the unowned CLI file; the env is the wiring in this file)
 * and CYBER_LSP_DISABLE=1 always wins.
 *
 * Compile database: an in-repo compile_commands.json, CYBER_COMPDB_DIR, or a
 * cmake configure exported into /tmp/opencode/cyber-lsp/<repo>/cmake (never
 * into the repository).  A repo with no database is `nodata(lsp,<repo>,
 * "no-compdb")`; no edge is ever invented.
 *
 * Bounds (documented caps, not silent truncation):
 *   - kLspFileCap files opened per repository
 *   - kLspPoolCapacity concurrent language servers
 *   - kLspSymbolsPerFile declaration queries per file
 *   - kLspMaxQueries declaration queries per repository
 *   - kLspGlobalMaxQueries declaration queries for the whole pass
 *   - kLspMaxRefsPerSymbol references consumed per symbol
 *   - kLspSeconds wall clock for the whole semantic phase
 *   - kLspRepoSeconds wall clock for one repository
 * Everything that does not fit is recorded as typed NODATA in the ledger.
 *
 * Resource envelope: clangd builds an index per root and can hold GBs.  The
 * pass therefore checks the memory admission envelope before every repo,
 * keeps at most two servers, and records its measured peak RSS (self and
 * children) in `meta`.  Incremental state (compdb+file fingerprint, cursor,
 * counters) lives in `meta` under `lsp:<repo_uid>:*`, so an unchanged repo is
 * skipped and a truncated one resumes at its cursor.
 */

constexpr size_t   kLspFileCap         = 200;
constexpr size_t   kLspPoolCapacity    = 2;
constexpr size_t   kLspSymbolsPerFile  = 32;
constexpr size_t   kLspMaxQueries      = 1200;      /* per repository */
constexpr size_t   kLspGlobalMaxQueries = 12000;    /* whole pass */
constexpr size_t   kLspMaxRefsPerSymbol = 256;
constexpr uint32_t kLspRequestTimeoutMs = 20000;
constexpr uint64_t kLspSeconds        = 240;        /* whole pass */
constexpr uint64_t kLspRepoSeconds    = 90;         /* one repository */
constexpr uint64_t kCmakeSeconds     = 60;          /* one configure */
constexpr size_t   kLspMaxRepos      = 0;           /* 0 = every repo inside budget */
constexpr uint64_t kLspChildRssCapMiB = 1024;       /* hard per-server RSS cap */


struct LspSym {
    uint32_t    line = 0;
    std::string uid;
    std::string kind;
    std::string qname;
};

using FileSymbols = std::unordered_map<std::string, std::vector<LspSym>>;

bool is_callable_symbol_kind(std::string_view kind) {
    return kind == "function" || kind == "method" || kind == "constructor" ||
           kind == "pinvoke";
}

bool is_callable_lsp_kind(uint32_t kind) {
    /* LSP SymbolKind: Method 6, Constructor 9, Function 12. */
    return kind == 6 || kind == 9 || kind == 12;
}

std::string percent_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const auto hex = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int hi = hex(s[i + 1]);
            const int lo = hex(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string uri_to_path(const std::string& uri) {
    constexpr std::string_view prefix = "file://";
    if (uri.rfind(prefix, 0) != 0) return {};
    return percent_decode(uri.substr(prefix.size()));
}

bool find_identifier_column(const std::string& text, uint32_t line1,
                            const std::string& name, uint32_t& column) {
    if (name.empty()) return false;
    size_t start = 0;
    uint32_t line = 1;
    while (start <= text.size() && line < line1) {
        const size_t nl = text.find('\n', start);
        if (nl == std::string::npos) return false;
        start = nl + 1;
        ++line;
    }
    if (line != line1) return false;
    size_t end = text.find('\n', start);
    if (end == std::string::npos) end = text.size();
    const std::string_view line_text(text.data() + start, end - start);
    const auto ident = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
    };
    size_t pos = 0;
    while ((pos = line_text.find(name, pos)) != std::string_view::npos) {
        const bool left_ok = pos == 0 || !ident(line_text[pos - 1]);
        const size_t after = pos + name.size();
        const bool right_ok = after >= line_text.size() || !ident(line_text[after]);
        if (left_ok && right_ok) {
            column = static_cast<uint32_t>(pos);
            return true;
        }
        pos = after;
    }
    return false;
}

bool range_contains(const kg::LspDocumentSymbol& s, uint32_t line, uint32_t character) {
    const bool after_start = line > s.start_line ||
                             (line == s.start_line && character >= s.start_character);
    const bool before_end = line < s.end_line ||
                            (line == s.end_line && character <= s.end_character);
    return after_start && before_end;
}

const kg::LspDocumentSymbol* enclosing_callable(
    const std::vector<kg::LspDocumentSymbol>& symbols, uint32_t line, uint32_t character) {
    const kg::LspDocumentSymbol* best = nullptr;
    for (const auto& s : symbols) {
        if (!is_callable_lsp_kind(s.kind)) continue;
        if (!range_contains(s, line, character)) continue;
        if (best == nullptr || s.end_line < best->end_line ||
            (s.end_line == best->end_line && s.end_character < best->end_character)) {
            best = &s;
        }
    }
    return best;
}

bool compdb_covers(const fs::path& compdb, const std::string& repo_root) {
    std::error_code ec;
    const uint64_t size = static_cast<uint64_t>(fs::file_size(compdb, ec));
    if (ec || size == 0 || size > (128ull * kMiB)) return false;
    std::string text;
    if (!read_file(compdb, size, text)) return false;
    JsonValue v;
    BuildJsonParser p(text);
    if (!p.parse(v) || v.type != JsonValue::Type::Array) return false;
    for (const auto& entry : v.array) {
        if (entry.type != JsonValue::Type::Object) continue;
        const JsonValue* f = entry.find("file");
        const JsonValue* d = entry.find("directory");
        if (f == nullptr || f->type != JsonValue::Type::String) continue;
        const fs::path dir = (d != nullptr && d->type == JsonValue::Type::String)
                                 ? fs::path(d->str)
                                 : compdb.parent_path();
        if (path_is_within(norm_abs(dir / f->str), repo_root)) return true;
    }
    return false;
}

std::string compdb_dir_for(sqlite3* db, const std::string& repo_uid, const fs::path& root) {
    const std::string repo_norm = norm_abs(root);
    if (const char* env = std::getenv("CYBER_COMPDB_DIR"); env != nullptr && *env != '\0') {
        const fs::path dir(env);
        std::error_code ec;
        const fs::path file = dir / "compile_commands.json";
        if (fs::exists(file, ec) && compdb_covers(file, repo_norm)) return norm_abs(dir);
    }
    Stmt s = prepare(db,
                     "SELECT rel_path FROM files WHERE repo_uid=? AND "
                     "rel_path LIKE '%compile_commands.json' ORDER BY rel_path LIMIT 1");
    bind_text(s.get(), 1, repo_uid);
    if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        const fs::path rel = col_text(s.get(), 0);
        return norm_abs(root / rel.parent_path());
    }
    return {};
}

/* ------------------------------------------------------- LSP incremental state */

std::string meta_get(sqlite3* db, const std::string& key) {
    Stmt s = prepare(db, "SELECT value FROM meta WHERE key=?");
    bind_text(s.get(), 1, key);
    if (SqliteApi::get().step(s.get()) == SQLITE_ROW) return col_text(s.get(), 0);
    return {};
}

void meta_put(sqlite3* db, const std::string& key, const std::string& value) {
    Stmt s = prepare(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)");
    bind_text(s.get(), 1, key);
    bind_text(s.get(), 2, value);
    step_done(s.get(), "meta put");
}

/* ---------------------------------------------------- completeness accounting */

/* A parse state that is an explicit, typed account of a file we chose not to
 * (or could not) extract symbols from - never a silent drop. */
bool completeness_typed_skip(std::string_view parse_state) {
    return parse_state == "NODATA:no-parser" ||
           parse_state == "NODATA:binary" ||
           parse_state == "NODATA:sparse-full-hash" ||
           parse_state == "NODATA:oversize-metadata-only";
}

/* A semantic NODATA that means the pass was cut short by a bound (so the repo
 * is PARTIAL), as opposed to a terminal "cannot run here" (no compdb, no
 * server, disabled) which is an honest NODATA but not a truncation. */
bool reason_is_semantic_cut(std::string_view r) {
    static const char* kPrefixes[] = {
        "lsp-time-budget", "lsp-query-cap", "lsp-memory-cap", "lsp-timeout",
        "lsp-child-rss-cap", "lsp-evicted",
        "lsp-file-cap",    "lsp-budget",    "lsp-disconnected", "memory-envelope",
        "RED:"};
    for (const char* p : kPrefixes) {
        const std::string_view pre(p);
        if (r.size() >= pre.size() && r.substr(0, pre.size()) == pre) return true;
    }
    return false;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

void add_reason(std::vector<std::string>& v, const std::string& r) {
    if (r.empty()) return;
    if (std::find(v.begin(), v.end(), r) == v.end()) v.push_back(r);
}

RepoCompleteness compute_repo_completeness(
    sqlite3* db, const std::string& uid, const std::string& repo_state, uint64_t indexed_ns,
    const std::unordered_map<std::string, std::pair<uint64_t, uint64_t>>& edge_totals) {
    RepoCompleteness rc;
    rc.repo_uid = uid;

    std::vector<std::string> unparsed;
    {
        Stmt s = prepare(db, "SELECT parse_state,COUNT(*) FROM files WHERE repo_uid=? "
                             "GROUP BY parse_state ORDER BY parse_state");
        bind_text(s.get(), 1, uid);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string ps = col_text(s.get(), 0);
            const uint64_t n =
                static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1));
            rc.files_total += n;
            if (ps == "PARSED") {
                rc.files_parsed += n;
            } else if (completeness_typed_skip(ps)) {
                rc.files_skipped += n;
            } else {
                add_reason(unparsed, "unparsed:" + (ps.empty() ? std::string("no-state") : ps));
            }
        }
    }
    {
        Stmt s = prepare(db, "SELECT COUNT(*) FROM symbols WHERE repo_uid=?");
        bind_text(s.get(), 1, uid);
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            rc.symbols = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0));
        }
    }
    {
        /* The edge totals are precomputed once for the whole workspace: the
         * per-repository correlated form re-probed the edges index once per
         * symbol (2.3M probes); one grouped pass visits each edge once. */
        const auto et = edge_totals.find(uid);
        if (et != edge_totals.end()) {
            rc.edges = et->second.first;
            rc.calls = et->second.second;
        }
    }
    /* Every typed NODATA the ledger holds for this repository. */
    {
        Stmt s = prepare(db,
                         "SELECT reason FROM nodata WHERE scope IN "
                         "('repo','lsp','build') AND key=? ORDER BY reason");
        bind_text(s.get(), 1, uid);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) add_reason(rc.nodata, col_text(s.get(), 0));
    }
    for (const auto& r : unparsed) add_reason(rc.nodata, r);

    const std::string lsp_state = meta_get(db, "lsp:" + uid + ":state");
    bool semantic_cut = lsp_state == "partial";
    if (lsp_state.empty()) {
        /* No terminal semantic state: only a budget-cut NODATA makes it a cut.
         * Stale NODATA from an earlier truncated run is ignored once the repo
         * itself completed (the ledger keeps history; the state is current). */
        for (const auto& r : rc.nodata) {
            if (reason_is_semantic_cut(r)) { semantic_cut = true; break; }
        }
    }

    if (repo_state == "skipped") {
        rc.state = "nodata";
        add_reason(rc.nodata, "repo-skipped");
    } else if (repo_state == "duplicate") {
        /* An exact copy is accounted for elsewhere; it has no rows of its own
         * and is not a truncation. */
        rc.state = "nodata";
        add_reason(rc.nodata, "duplicate-repo");
    } else if (repo_state != "complete" || indexed_ns == 0) {
        rc.state = "partial";
        add_reason(rc.nodata, "truncated");
    } else if (!unparsed.empty()) {
        rc.state = "partial";
    } else if (semantic_cut) {
        rc.state = "partial";
    } else if (rc.files_total == 0) {
        rc.state = "nodata";
        add_reason(rc.nodata, "no-files");
    } else {
        rc.state = "complete";
    }

    if (rc.files_total != 0) {
        rc.percent = 100.0 *
                     static_cast<double>(rc.files_parsed + rc.files_skipped) /
                     static_cast<double>(rc.files_total);
    }
    return rc;
}

WorkspaceCompleteness compute_completeness(sqlite3* db) {
    WorkspaceCompleteness out;
    uint64_t total_files = 0;
    uint64_t accounted_files = 0;
    uint64_t total_symbols = 0;
    uint64_t complete_symbols = 0;
    /* Edge/call totals per repository, in one pass.  CROSS JOIN pins the join
     * order: SQLite otherwise scans symbols and probes edges for every symbol
     * (measured 14.9 s) instead of visiting each edge once (1.1 s). */
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> edge_totals;
    {
        Stmt s = prepare(db,
                         "SELECT s.repo_uid,COUNT(*),COALESCE(SUM(e.relation='calls'),0) "
                         "FROM edges e CROSS JOIN symbols s ON s.symbol_uid=e.from_uid "
                         "GROUP BY s.repo_uid");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            edge_totals[col_text(s.get(), 0)] = {
                static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1)),
                static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 2))};
        }
    }
    Stmt s = prepare(db, "SELECT repo_uid,state,indexed_ns FROM repos ORDER BY repo_uid");
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        const std::string uid = col_text(s.get(), 0);
        const std::string state = col_text(s.get(), 1);
        const uint64_t indexed_ns =
            static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 2));
        RepoCompleteness rc = compute_repo_completeness(db, uid, state, indexed_ns, edge_totals);
        total_files += rc.files_total;
        accounted_files += rc.files_parsed + rc.files_skipped;
        total_symbols += rc.symbols;
        if (rc.state == "complete") {
            ++out.repos_complete;
            complete_symbols += rc.symbols;
        } else if (rc.state == "partial") {
            ++out.repos_partial;
        } else {
            ++out.repos_nodata;
        }
        out.repos.push_back(std::move(rc));
    }
    out.repos_total = out.repos.size();
    out.percent_by_files = total_files == 0
                               ? 0.0
                               : 100.0 * static_cast<double>(accounted_files) /
                                     static_cast<double>(total_files);
    /* "by symbols" is the share of extracted symbols that live in a fully
     * complete repository - there is no ground-truth symbol count to divide by. */
    out.percent_by_symbols = total_symbols == 0
                                 ? 0.0
                                 : 100.0 * static_cast<double>(complete_symbols) /
                                       static_cast<double>(total_symbols);
    return out;
}

std::string repo_completeness_json(const RepoCompleteness& rc) {
    char pct[32];
    std::snprintf(pct, sizeof pct, "%.2f", rc.percent);
    std::string j = "{\"repo_uid\":\"" + json_escape(rc.repo_uid) +
                    "\",\"state\":\"" + json_escape(rc.state) +
                    "\",\"percent\":" + pct +
                    ",\"files_total\":" + std::to_string(rc.files_total) +
                    ",\"files_parsed\":" + std::to_string(rc.files_parsed) +
                    ",\"files_skipped\":" + std::to_string(rc.files_skipped) +
                    ",\"symbols\":" + std::to_string(rc.symbols) +
                    ",\"edges\":" + std::to_string(rc.edges) +
                    ",\"calls\":" + std::to_string(rc.calls) + ",\"nodata\":[";
    for (size_t i = 0; i < rc.nodata.size(); ++i) {
        if (i != 0) j += ",";
        j += "\"" + json_escape(rc.nodata[i]) + "\"";
    }
    j += "]}";
    return j;
}

std::string workspace_completeness_json(const WorkspaceCompleteness& c) {
    char pf[32];
    char ps[32];
    std::snprintf(pf, sizeof pf, "%.2f", c.percent_by_files);
    std::snprintf(ps, sizeof ps, "%.2f", c.percent_by_symbols);
    return "{\"repos_total\":" + std::to_string(c.repos_total) +
           ",\"repos_complete\":" + std::to_string(c.repos_complete) +
           ",\"repos_partial\":" + std::to_string(c.repos_partial) +
           ",\"repos_nodata\":" + std::to_string(c.repos_nodata) +
           ",\"percent_by_files\":" + pf +
           ",\"percent_by_symbols\":" + ps + "}";
}

std::string completeness_table(const WorkspaceCompleteness& c) {
    std::string out;
    out += "repos_total=" + std::to_string(c.repos_total) +
           " complete=" + std::to_string(c.repos_complete) +
           " partial=" + std::to_string(c.repos_partial) +
           " nodata=" + std::to_string(c.repos_nodata);
    {
        char buf[96];
        std::snprintf(buf, sizeof buf, " percent_by_files=%.2f percent_by_symbols=%.2f",
                      c.percent_by_files, c.percent_by_symbols);
        out += buf;
    }
    out += "\nrepo\tstate\tpct\tfiles\tparsed\tskipped\tsymbols\tedges\tcalls\tnodata\n";
    for (const auto& rc : c.repos) {
        char pct[32];
        std::snprintf(pct, sizeof pct, "%.2f", rc.percent);
        std::string reasons;
        for (size_t i = 0; i < rc.nodata.size(); ++i) {
            if (i != 0) reasons += ",";
            reasons += rc.nodata[i];
        }
        out += rc.repo_uid + "\t" + rc.state + "\t" + pct + "\t" +
               std::to_string(rc.files_total) + "\t" + std::to_string(rc.files_parsed) +
               "\t" + std::to_string(rc.files_skipped) + "\t" +
               std::to_string(rc.symbols) + "\t" + std::to_string(rc.edges) + "\t" +
               std::to_string(rc.calls) + "\t" + reasons + "\n";
    }
    return out;
}

void persist_completeness(sqlite3* db) {
    const auto pc_t0 = std::chrono::steady_clock::now();
    const WorkspaceCompleteness c = compute_completeness(db);
    const auto pc_scan_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - pc_t0)
                                .count();
    exec_sql(db, "DELETE FROM meta WHERE key LIKE 'completeness:%'");
    for (const auto& rc : c.repos) {
        meta_put(db, "completeness:repo:" + rc.repo_uid, repo_completeness_json(rc));
    }
    meta_put(db, "completeness:aggregate", workspace_completeness_json(c));
    meta_put(db, "completeness:table", completeness_table(c));
    meta_put(db, "completeness:repos-total", std::to_string(c.repos_total));
    meta_put(db, "completeness:repos-complete", std::to_string(c.repos_complete));
    meta_put(db, "completeness:repos-partial", std::to_string(c.repos_partial));
    meta_put(db, "completeness:repos-nodata", std::to_string(c.repos_nodata));
    if (env_u64("CYBER_WS_PROFILE", 0) != 0) {
        const auto pc_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - pc_t0)
                               .count();
        std::fprintf(stderr, "[ws-profile] completeness-scan=%lldms persist=%lldms\n",
                     static_cast<long long>(pc_scan_ms),
                     static_cast<long long>(pc_ms));
    }
}

uint64_t env_u64(const char* name, uint64_t fallback) {
    if (const char* env = std::getenv(name); env != nullptr && *env != '\0') {
        return static_cast<uint64_t>(std::strtoull(env, nullptr, 10));
    }
    return fallback;
}

/* Same contract as run_bounded, but the child is hardened before exec:
 * rlimits, an optional cgroup join, the Landlock jail and the seccomp
 * inet-socket filter (kg::harden_child).  A hardening failure exits 125 and
 * is reported through `child_errno_out` so callers can type the denial. */
enum class BoundedRun { Ok, Failed, TimedOut, SandboxDenied };

BoundedRun run_bounded_sandboxed(const std::vector<std::string>& argv, const fs::path& cwd,
                                 uint64_t seconds, const kg::LspSpawnPolicy& policy,
                                 int* child_errno_out) {
    if (child_errno_out != nullptr) *child_errno_out = 0;
    if (argv.empty()) return BoundedRun::Failed;
    std::vector<char*> av;
    av.reserve(argv.size() + 1);
    for (const auto& a : argv) av.push_back(const_cast<char*>(a.c_str()));
    av.push_back(nullptr);

    /* Jails a short-lived spawner thread with Landlock + seccomp, then uses
     * posix_spawnp (never raw fork) so the child inherits the sandbox while
     * the parent process remains unrestricted. */
    pid_t pid = -1;
    int harden_err = 0;
    int spawn_err = 0;
    {
        std::thread spawner([&] {
            const int hrc = kg::harden_child(policy);
            if (hrc != 0) {
                harden_err = -hrc;
                return;
            }
            posix_spawn_file_actions_t fa;
            if (::posix_spawn_file_actions_init(&fa) != 0) {
                spawn_err = ENOMEM;
                return;
            }
            (void)::posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
            (void)::posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
#if defined(__linux__)
            (void)::posix_spawn_file_actions_addchdir_np(&fa, cwd.c_str());
#else
            (void)cwd;
#endif
            posix_spawnattr_t attr;
            if (::posix_spawnattr_init(&attr) != 0) {
                ::posix_spawn_file_actions_destroy(&fa);
                spawn_err = ENOMEM;
                return;
            }
            (void)::posix_spawnattr_setpgroup(&attr, 0);
            (void)::posix_spawnattr_setflags(&attr, static_cast<short>(POSIX_SPAWN_SETPGROUP));
            const int rc = ::posix_spawnp(&pid, av[0], &fa, &attr, av.data(), environ);
            ::posix_spawnattr_destroy(&attr);
            ::posix_spawn_file_actions_destroy(&fa);
            if (rc != 0) {
                pid = -1;
                spawn_err = rc;
            }
        });
        spawner.join();
    }

    if (harden_err != 0) {
        if (child_errno_out != nullptr) *child_errno_out = harden_err;
        return BoundedRun::SandboxDenied;
    }
    if (spawn_err != 0 || pid <= 0) {
        if (child_errno_out != nullptr) *child_errno_out = spawn_err;
        return BoundedRun::Failed;
    }

    const auto start = std::chrono::steady_clock::now();
    for (;;) {
        int         status = 0;
        const pid_t r      = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return BoundedRun::Ok;
            return BoundedRun::Failed;
        }
        if (r < 0 && errno != EINTR) return BoundedRun::Failed;
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start).count();
        if (seconds != 0 && static_cast<uint64_t>(elapsed) >= seconds) {
            ::kill(-pid, SIGTERM);
            ::usleep(200000);
            ::kill(-pid, SIGKILL);
            ::waitpid(pid, nullptr, 0);
            return BoundedRun::TimedOut;
        }
        ::usleep(20000);
    }
}

/* VmRSS of a child in KiB, or 0 when the process is gone/unreadable. */
uint64_t child_vmrss_kib(pid_t pid) {
    if (pid <= 0) return 0;
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/status", static_cast<int>(pid));
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            return std::strtoull(line.c_str() + 6, nullptr, 10);
        }
    }
    return 0;
}

/* Per-server memory cap.  A cgroup v2 child is preferred (memory.max); when
 * the session cannot create one, RLIMIT_AS is the fallback and RSS polling
 * remains the enforcement/measurement path. */
struct MemoryCap {
    uint64_t    bytes = 0;
    bool        cgroup = false;
    std::string dir;
    std::string procs;
};

std::string own_cgroup_dir() {
    std::ifstream in("/proc/self/cgroup");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("0::", 0) == 0) {
            const std::string rel = line.substr(3);
            if (rel == "/" || rel.empty()) return "/sys/fs/cgroup";
            return "/sys/fs/cgroup" + rel;
        }
    }
    return {};
}

MemoryCap make_memory_cap(const std::string& repo_uid, uint64_t bytes) {
    MemoryCap cap;
    cap.bytes = bytes;
    if (bytes == 0) return cap;
    const std::string base = own_cgroup_dir();
    if (base.empty()) return cap;
    cap.dir = base + "/cyber-lsp-" + std::to_string(::getpid()) + "-" +
              std::to_string(std::hash<std::string>{}(repo_uid) % 100000);
    if (::mkdir(cap.dir.c_str(), 0755) != 0) {
        cap.dir.clear();
        return cap;
    }
    const std::string max_path = cap.dir + "/memory.max";
    {
        std::ofstream out(max_path, std::ios::trunc);
        out << bytes << "\n";
        if (!out.good()) {
            ::rmdir(cap.dir.c_str());
            cap.dir.clear();
            return cap;
        }
    }
    cap.procs = cap.dir + "/cgroup.procs";
    cap.cgroup = true;
    return cap;
}

void release_memory_cap(const MemoryCap& cap) {
    if (!cap.dir.empty()) ::rmdir(cap.dir.c_str());
}

std::string file_sha256(const fs::path& p) {
    std::error_code ec;
    const uint64_t size = static_cast<uint64_t>(fs::file_size(p, ec));
    if (ec) return {};
    std::string text;
    if (!read_file(p, size, text)) return {};
    return cyber::core::sha256_hex(std::string_view(text));
}

void add_existing_path(std::vector<std::string>& out, const std::string& path) {
    if (path.empty()) return;
    std::error_code ec;
    if (fs::exists(path, ec)) out.push_back(path);
}

/* Read-only tree a jailed tool may see: the repository, extra read inputs, the
 * program's own directory and the system runtime.  Writes stay in `rw`. */
std::vector<std::string> sandbox_ro_paths(const fs::path& root,
                                         const std::vector<std::string>& extra) {
    std::vector<std::string> ro;
    add_existing_path(ro, norm_abs(root));
    for (const auto& e : extra) add_existing_path(ro, e);
    for (const char* p : {"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc",
                          "/opt", "/proc", "/sys", "/dev"}) {
        add_existing_path(ro, p);
    }
    return ro;
}

kg::LspSpawnPolicy sandbox_policy(const fs::path& root,
                                  const std::vector<std::string>& extra_ro,
                                  const std::vector<std::string>& rw,
                                  const std::string& cgroup_procs,
                                  uint64_t address_space_bytes) {
    kg::LspSpawnPolicy p;
    p.sandbox             = env_u64("CYBER_LSP_SANDBOX", 1) != 0;
    p.block_network       = true;
    p.deny_inet_sockets   = env_u64("CYBER_LSP_SECCOMP_NET", 1) != 0;
    p.read_only_paths     = sandbox_ro_paths(root, extra_ro);
    p.read_write_paths    = rw;
    p.cgroup_procs        = cgroup_procs;
    p.address_space_bytes = address_space_bytes;
    return p;
}

/* Derive a compile database with cmake into scratch space.  The repository is
 * read-only: all generated files live under
 * /tmp/opencode/cyber-lsp/<repo_uid>/cmake, and the configure runs inside the
 * Landlock jail (never in the repository, no network).  A cached database is
 * reused until CMakeLists.txt is newer than it.  Its SHA-256 is recorded as
 * build evidence. */
std::string derive_compdb(sqlite3* db, const std::string& repo_uid, const fs::path& root) {
    std::error_code ec;
    const fs::path cmakelists = root / "CMakeLists.txt";
    const fs::path cargo_toml = root / "Cargo.toml";
    const bool has_cmake = fs::exists(cmakelists, ec);
    const bool has_cargo = fs::exists(cargo_toml, ec);
    if (!has_cmake && !has_cargo) return {};

    const fs::path base    = fs::path("/tmp/opencode/cyber-lsp") / repo_uid;
    const fs::path build   = base / "cmake";
    const fs::path scratch = base / "scratch";
    fs::create_directories(build, ec);
    fs::create_directories(scratch, ec);
    const fs::path compdb = build / "compile_commands.json";
    const std::string prefix = "lsp:" + repo_uid + ":";

    if (has_cmake) {
        if (env_u64("CYBER_LSP_CMAKE", 1) == 0) return {};
        bool stale = true;
        if (fs::exists(compdb, ec) && !ec) {
            const auto cm_time = fs::last_write_time(cmakelists, ec);
            if (!ec) {
                const auto cc_time = fs::last_write_time(compdb, ec);
                if (!ec) stale = cm_time > cc_time;
            }
        }
        if (stale) {
            const uint64_t budget_seconds = env_u64("CYBER_LSP_CMAKE_SECONDS", kCmakeSeconds);
            const std::vector<std::string> argv = {
                "cmake", "-S", norm_abs(root), "-B", norm_abs(build),
                "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", "-DCMAKE_BUILD_TYPE=Debug"};
            kg::LspSpawnPolicy policy = sandbox_policy(
                root, {norm_abs(build)}, {norm_abs(build), norm_abs(scratch)}, {}, 0);
            policy.env = {{"TMPDIR", norm_abs(scratch)},
                          {"HOME", norm_abs(scratch)}};
            /* No RLIMIT_CPU here: harden_child() runs on a spawner THREAD and
             * rlimits are process-wide, so a CPU limit would leak into this
             * process and its hard limit could never be restored.  The wall
             * clock below (SIGTERM then SIGKILL on the process group) is the
             * budget that actually bounds the child. */
            int child_err = 0;
            const BoundedRun rc =
                run_bounded_sandboxed(argv, build, budget_seconds, policy, &child_err);
            if (rc == BoundedRun::SandboxDenied) {
                record_nodata(db, "lsp", repo_uid,
                              "lsp-sandbox-denied:" + std::string(std::strerror(child_err)));
                return {};
            }
            if (rc == BoundedRun::TimedOut) {
                record_nodata(db, "lsp", repo_uid, "RED:cmake-compdb-budget");
                return {};
            }
            if (rc != BoundedRun::Ok) {
                record_nodata(db, "lsp", repo_uid, "cmake-compdb-failed");
                return {};
            }
        }
        if (fs::exists(compdb, ec) && compdb_covers(compdb, norm_abs(root))) {
            meta_put(db, prefix + "compdb-dir", norm_abs(build));
            meta_put(db, prefix + "compdb-sha", file_sha256(compdb));
            return norm_abs(build);
        }
        record_nodata(db, "lsp", repo_uid, "cmake-compdb-does-not-cover-repo");
    }

    /* Rust: clangd cannot consume a Cargo graph, but offline metadata proves
     * whether the manifest is even resolvable.  A compdb is never invented. */
    if (has_cargo && env_u64("CYBER_LSP_CARGO_METADATA", 1) != 0) {
        const char* home_env = std::getenv("HOME");
        const std::string home = home_env != nullptr ? home_env : "";
        const char* cargo_home_env = std::getenv("CARGO_HOME");
        const std::string cargo_home =
            cargo_home_env != nullptr ? cargo_home_env : home + "/.cargo";
        std::vector<std::string> extra_ro = {cargo_home};
        add_existing_path(extra_ro, home + "/.rustup");
        const std::vector<std::string> argv = {
            "cargo", "metadata", "--offline", "--no-deps", "--format-version=1"};
        kg::LspSpawnPolicy policy = sandbox_policy(
            root, extra_ro, {norm_abs(scratch)}, {}, 0);
        policy.env = {{"TMPDIR", norm_abs(scratch)},
                      {"HOME", norm_abs(scratch)},
                      {"CARGO_HOME", cargo_home}};
        /* See above: no process-wide RLIMIT_CPU from a spawner thread. */
        int child_err = 0;
        const BoundedRun rc =
            run_bounded_sandboxed(argv, scratch, kCmakeSeconds, policy, &child_err);
        if (rc == BoundedRun::Ok) {
            record_nodata(db, "lsp", repo_uid, "cargo-metadata-ok:no-clangd-compdb");
        } else if (rc == BoundedRun::SandboxDenied) {
            record_nodata(db, "lsp", repo_uid,
                          "lsp-sandbox-denied:" + std::string(std::strerror(child_err)));
        } else if (rc == BoundedRun::TimedOut) {
            record_nodata(db, "lsp", repo_uid, "RED:cargo-metadata-budget");
        } else {
            record_nodata(db, "lsp", repo_uid, "cargo-metadata-failed");
        }
    }
    return {};
}

std::string find_compdb(sqlite3* db, const std::string& repo_uid, const fs::path& root) {
    std::string dir = compdb_dir_for(db, repo_uid, root);
    if (!dir.empty()) return dir;
    return derive_compdb(db, repo_uid, root);
}

/* One language the index can drive a server for.  `language` is the ledger key
 * (files.language), `language_id` is what didOpen announces, `server` is the
 * canonical name recorded in edge evidence, and `program` is resolved from the
 * host (empty = typed NODATA, never a silent skip). */
std::string resolve_lsp_program();
std::vector<std::string> lsp_server_args(const std::string& compdb_dir);

struct LspLanguageSpec {
    std::string              language;
    std::string              language_id;
    std::string              server;
    std::string              program;
    std::vector<std::string> args;
    bool                     needs_compdb = false;
};

std::string upper_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string find_program_on_path(const std::string& name) {
    if (name.empty()) return {};
    if (name.find('/') != std::string::npos) {
        return ::access(name.c_str(), X_OK) == 0 ? name : std::string{};
    }
    const char* path = std::getenv("PATH");
    if (path == nullptr) return {};
    for (const auto& dir : shell_split(path)) {
        const fs::path candidate = fs::path(dir) / name;
        if (::access(candidate.c_str(), X_OK) == 0) return candidate.string();
    }
    return {};
}

/* The six server-backed languages.  Unknown languages return false and stay
 * with the AST ingestor (named in the coverage account). */
bool lsp_language_for(const std::string& lang, LspLanguageSpec& out) {
    LspLanguageSpec s;
    s.language = lang;
    if (lang == "cpp") {
        s.language_id = "cpp";
        s.server = "clangd";
        s.needs_compdb = true;
    } else if (lang == "csharp") {
        s.language_id = "csharp";
        s.server = "csharp-ls";
    } else if (lang == "python") {
        s.language_id = "python";
        s.server = "pyright-langserver";
        s.args = {"--stdio"};
    } else if (lang == "rust") {
        s.language_id = "rust";
        s.server = "rust-analyzer";
    } else if (lang == "typescript" || lang == "javascript") {
        s.language_id = lang;
        s.server = "typescript-language-server";
        s.args = {"--stdio"};
    } else if (lang == "go") {
        s.language_id = "go";
        s.server = "gopls";
    } else {
        return false;
    }
    out = std::move(s);
    return true;
}

/* Resolve the executable and arguments for one spec.  Per-language env
 * overrides (CYBER_LSP_SERVER_<LANG> / CYBER_LSP_ARGS_<LANG>) win; C/C++ keeps
 * the legacy CYBER_LSP_PROGRAM / CYBER_LSP_ARGS contract. */
void resolve_lsp_language(LspLanguageSpec& spec, const std::string& compdb_dir) {
    if (spec.language == "cpp") {
        spec.program = resolve_lsp_program();
        spec.args = lsp_server_args(compdb_dir);
    }
    const std::string env = upper_ascii(spec.language);
    if (const char* prog = std::getenv(("CYBER_LSP_SERVER_" + env).c_str());
        prog != nullptr && *prog != '\0') {
        spec.program = prog;
    }
    if (const char* args = std::getenv(("CYBER_LSP_ARGS_" + env).c_str());
        args != nullptr && *args != '\0') {
        spec.args = shell_split(args);
    }
    if (spec.program.empty()) spec.program = find_program_on_path(spec.server);
}

/* Fingerprint of everything the LSP pass consumes for one repository and one
 * language: the compile database (C/C++) plus each file's path, size and mtime. */
std::string lsp_fingerprint(sqlite3* db, const std::string& repo_uid,
                            const std::string& language,
                            const LspLanguageSpec& spec,
                            const std::string& compdb_dir) {
    std::string buf;
    buf += "lsp-v2\n";
    buf += language;
    buf += '\n';
    buf += spec.server;
    buf += '\n';
    buf += spec.program;
    buf += '\n';
    buf += compdb_dir;
    buf += '\n';
    if (!compdb_dir.empty()) {
        const fs::path file = fs::path(compdb_dir) / "compile_commands.json";
        std::error_code ec;
        const uint64_t size = static_cast<uint64_t>(fs::file_size(file, ec));
        if (!ec) {
            std::string text;
            if (read_file(file, size, text)) {
                buf += cyber::core::sha256_hex(std::string_view(text));
                buf += '\n';
            }
        }
    }
    Stmt s = prepare(db,
                     "SELECT rel_path,size,mtime_ns FROM files WHERE repo_uid=? AND "
                     "language=? ORDER BY rel_path");
    bind_text(s.get(), 1, repo_uid);
    bind_text(s.get(), 2, language);
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        buf += col_text(s.get(), 0);
        buf += '\t';
        buf += std::to_string(SqliteApi::get().column_int64(s.get(), 1));
        buf += '\t';
        buf += std::to_string(SqliteApi::get().column_int64(s.get(), 2));
        buf += '\n';
    }
    return cyber::core::sha256_hex(std::string_view(buf));
}

struct ResolvedSym {
    std::string uid;
    std::string kind;
    std::string qname;
};

/* Exact symbol-row lookup: repo + file + line only, never a name match. */
bool lookup_callable(sqlite3* db, const std::string& repo_uid, const std::string& file,
                     uint32_t line1, ResolvedSym& out) {
    Stmt s = prepare(db,
                     "SELECT symbol_uid,kind,qname FROM symbols WHERE repo_uid=? AND "
                     "file=? AND line=? ORDER BY symbol_uid");
    bind_text(s.get(), 1, repo_uid);
    bind_text(s.get(), 2, file);
    bind_i64(s.get(), 3, line1);
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        const std::string kind = col_text(s.get(), 1);
        if (!is_callable_symbol_kind(kind)) continue;
        out.uid   = col_text(s.get(), 0);
        out.kind  = kind;
        out.qname = col_text(s.get(), 2);
        return true;
    }
    return false;
}


/* The documented default clangd location (a system LLVM toolchain).  It is
 * used only when that file is really executable on this host: a missing
 * clangd stays a typed NODATA (no-server:cpp in the index summary), never a
 * silent hard-coded host path. */
constexpr const char* kClangdDefaultPath = "/usr/lib/llvm-23/bin/clangd";

std::string resolve_lsp_program() {
    /* 1. explicit clangd override, 2. the legacy generic LSP program seam:
     * operator intent wins over discovery. */
    if (const char* env = std::getenv("CYBER_CLANGD"); env != nullptr && *env != '\0') {
        return env;
    }
    if (const char* env = std::getenv("CYBER_LSP_PROGRAM"); env != nullptr && *env != '\0') {
        return env;
    }
    /* 3. clangd found on PATH - portable, no host-specific prefix. */
    if (const std::string found = find_program_on_path("clangd"); !found.empty()) {
        return found;
    }
    /* 4. the documented default, only if it exists. */
    if (::access(kClangdDefaultPath, X_OK) == 0) return kClangdDefaultPath;
    return {};
}

std::vector<std::string> lsp_server_args(const std::string& compdb_dir) {
    if (const char* env = std::getenv("CYBER_LSP_ARGS"); env != nullptr && *env != '\0') {
        return shell_split(env);
    }
    return {"--compile-commands-dir=" + compdb_dir, "--log=error",
            "--background-index=0"};
}

struct LspTotals {
    size_t repos_processed = 0;
    size_t repos_skipped   = 0;
    size_t repos_nodata    = 0;
    size_t repos_partial   = 0;
    size_t files_opened    = 0;
    size_t symbols_queried = 0;
    size_t references      = 0;
    size_t edges           = 0;
    size_t queries         = 0;
    uint64_t peak_child_rss_kib = 0;
    size_t repos_memory_capped = 0;
    size_t repos_sandbox_denied = 0;
};

struct LspBudget {
    std::chrono::steady_clock::time_point start;
    uint64_t max_seconds      = kLspSeconds;
    uint64_t repo_max_seconds = kLspRepoSeconds;
    size_t   max_queries      = kLspGlobalMaxQueries;
    size_t   queries          = 0;
};

void run_lsp_repo(RunState& st, sqlite3* db, kg::LspPool& pool,
                  const LspLanguageSpec& spec, const std::string& compdb_dir,
                  const std::string& repo_uid, const fs::path& root,
                  const std::vector<RepoRootEntry>& roots, LspBudget& budget,
                  LspTotals& totals) {
    const std::string prefix      = "lsp:" + repo_uid + ":" + spec.language + ":";
    const std::string fingerprint =
        lsp_fingerprint(db, repo_uid, spec.language, spec, compdb_dir);
    const std::string prev_fp     = meta_get(db, prefix + "fingerprint");
    const std::string prev_state  = meta_get(db, prefix + "state");

    /* Incremental skip: same compile database and same file mtimes as the
     * completed run.  Edges are left untouched. */
    if (prev_fp == fingerprint && prev_state == "complete") {
        ++totals.repos_skipped;
        const uint64_t skips =
            std::strtoull(meta_get(db, prefix + "skipped").c_str(), nullptr, 10);
        meta_put(db, prefix + "skipped", std::to_string(skips + 1));
        return;
    }

    size_t cursor = 0;
    if (prev_fp == fingerprint && prev_state == "partial") {
        /* Resumable: keep edges and continue at the stored file cursor. */
        cursor = static_cast<size_t>(
            std::strtoull(meta_get(db, prefix + "cursor").c_str(), nullptr, 10));
    } else {
        /* New or changed inputs: drop this repo's stale semantic edges and
         * its stale LSP NODATA once. */
        Stmt d = prepare(db,
                         "DELETE FROM edges WHERE evidence LIKE 'lsp:%' AND from_uid IN "
                         "(SELECT symbol_uid FROM symbols WHERE repo_uid=?)");
        bind_text(d.get(), 1, repo_uid);
        step_done(d.get(), "lsp edge cleanup");
        Stmt n = prepare(db, "DELETE FROM nodata WHERE scope='lsp' AND key=?");
        bind_text(n.get(), 1, repo_uid);
        step_done(n.get(), "lsp nodata cleanup");
        meta_put(db, prefix + "edges", "0");
    }
    meta_put(db, prefix + "fingerprint", fingerprint);
    meta_put(db, prefix + "state", "partial");

    /* Query candidates: callable symbols of this repository, in file order. */
    FileSymbols by_file;
    {
        Stmt s = prepare(db,
                         "SELECT symbol_uid,file,line,kind,qname FROM symbols "
                         "WHERE repo_uid=? AND kind IN "
                         "('function','method','constructor','pinvoke') "
                         "ORDER BY file,line,symbol_uid");
        bind_text(s.get(), 1, repo_uid);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            LspSym sym;
            sym.uid   = col_text(s.get(), 0);
            const std::string file = col_text(s.get(), 1);
            sym.line  = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 2));
            sym.kind  = col_text(s.get(), 3);
            sym.qname = col_text(s.get(), 4);
            by_file[file].push_back(std::move(sym));
        }
    }

    std::vector<std::string> files;
    {
        Stmt s = prepare(db,
                         "SELECT rel_path FROM files WHERE repo_uid=? AND language=? "
                         "ORDER BY rel_path");
        bind_text(s.get(), 1, repo_uid);
        bind_text(s.get(), 2, spec.language);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            files.push_back(col_text(s.get(), 0));
        }
    }
    if (files.empty()) {
        record_nodata(db, "lsp", repo_uid, "no-" + spec.language + "-files");
        ++totals.repos_nodata;
        return;
    }
    if (cursor > files.size()) cursor = 0;

    kg::LspPool::ServerSpec server;
    server.program  = spec.program;
    server.args     = spec.args;
    server.root_uri = "file://" + norm_abs(root);

    /* U01/U02: jail the child, cap its memory, and poll its RSS. */
    const fs::path scratch = fs::path("/tmp/opencode/cyber-lsp") / repo_uid /
                             spec.language / "scratch";
    {
        std::error_code ec;
        fs::create_directories(scratch, ec);
    }
    const uint64_t rss_cap_kib = env_u64("CYBER_LSP_CHILD_RSS_CAP_MIB", kLspChildRssCapMiB) * 1024;
    MemoryCap mem_cap = make_memory_cap(repo_uid + ":" + spec.language, rss_cap_kib * 1024);
    /* RLIMIT_AS is the kernel-enforced backstop and never exceeds the RSS cap
     * (default 1 GiB), even when a cgroup RSS poll is also active: a cgroup
     * cap alone leaves a child free to reserve unbounded address space.  An
     * explicit 0 disables it (sanitizer builds, whose shadow reservation does
     * not fit under the cap). */
    const uint64_t rlimit_as_mib =
        env_u64("CYBER_LSP_RLIMIT_AS_MIB", rss_cap_kib / 1024);
    server.spawn = sandbox_policy(root, {compdb_dir, fs::path(spec.program).parent_path().string()},
                                 {norm_abs(scratch)}, mem_cap.procs,
                                 rlimit_as_mib * kMiB);
    server.spawn.env = {{"TMPDIR", norm_abs(scratch)},
                        {"XDG_CACHE_HOME", norm_abs(scratch)}};

    const std::string pool_key = repo_uid + ":" + spec.language;
    std::string    err;
    kg::LspClient* client = pool.acquire(pool_key, server, &err);
    if (client == nullptr) {
        constexpr std::string_view kDenied = "sandbox-denied:";
        if (err.rfind(kDenied, 0) == 0) {
            record_nodata(db, "lsp", repo_uid, "lsp-sandbox-denied:" + err.substr(kDenied.size()));
            meta_put(db, prefix + "sandbox", "denied");
            ++totals.repos_sandbox_denied;
        } else {
            record_nodata(db, "lsp", repo_uid, "lsp-unavailable");
        }
        release_memory_cap(mem_cap);
        ++totals.repos_nodata;
        return;
    }
    client->set_timeout_ms(kLspRequestTimeoutMs);
    meta_put(db, prefix + "sandbox", server.spawn.sandbox ? "landlock" : "none");
    meta_put(db, prefix + "memory-cap-kib", std::to_string(rss_cap_kib));
    meta_put(db, prefix + "memory-mechanism",
             mem_cap.cgroup ? "cgroup-rss-poll"
                            : (rlimit_as_mib != 0 ? "rlimit-as-rss-poll" : "rss-poll"));

    struct Counters {
        size_t files_opened        = 0;
        size_t symbols_queried     = 0;
        size_t references          = 0;
        size_t edges               = 0;
        size_t target_unresolved   = 0;
        size_t caller_unresolved   = 0;
        size_t position_unresolved = 0;
        size_t timeouts            = 0;
        size_t refs_capped         = 0;
        size_t queries_capped      = 0;
        size_t files_capped        = 0;
        size_t memory_capped       = 0;
    } counters;
    uint64_t peak_rss_kib = 0;

    const size_t file_cap =
        static_cast<size_t>(env_u64("CYBER_LSP_FILE_CAP", kLspFileCap));
    std::set<std::string> opened;
    std::map<std::string, std::vector<kg::LspDocumentSymbol>> docs;
    std::map<std::string, std::string> text_cache;
    std::set<std::string>             queried;
    std::set<std::pair<std::string, std::string>> emitted;

    const auto repo_start = std::chrono::steady_clock::now();
    auto elapsed_seconds = [](std::chrono::steady_clock::time_point tp) {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - tp).count());
    };
    auto budget_left = [&]() {
        if (over_time(st.start, st.lim->max_seconds)) return false;
        if (budget.max_seconds != 0 &&
            elapsed_seconds(budget.start) >= budget.max_seconds) {
            return false;
        }
        if (budget.repo_max_seconds != 0 &&
            elapsed_seconds(repo_start) >= budget.repo_max_seconds) {
            return false;
        }
        return true;
    };
    auto root_of = [&](const std::string& uid) -> fs::path {
        for (const auto& r : roots) {
            if (r.uid == uid) return r.root;
        }
        return {};
    };
    auto ensure_open = [&](const std::string& owner, const std::string& rel) -> bool {
        const std::string key = owner + "\n" + rel;
        if (opened.count(key) != 0) return true;
        if (opened.size() >= file_cap) {
            ++counters.files_capped;
            return false;
        }
        const fs::path base = root_of(owner);
        if (base.empty()) return false;
        std::error_code ec;
        const fs::path abs = base / rel;
        const uint64_t size = static_cast<uint64_t>(fs::file_size(abs, ec));
        if (ec) return false;
        std::string content;
        if (!read_file(abs, size, content)) return false;
        const std::string uri = "file://" + norm_abs(abs);
        if (!client->did_open(uri, spec.language_id, content)) return false;
        opened.insert(key);
        text_cache[key] = std::move(content);
        docs[key]       = client->document_symbols(uri);
        ++counters.files_opened;
        ++totals.files_opened;
        return true;
    };

    std::string stop_reason;
    bool        cut = false;

    /* U02: sample the child's RSS at every request boundary.  The sample is
     * both the measured peak and the kill trigger; a crossing is recorded as
     * typed NODATA and the server is killed and evicted, never silently
     * truncated.  Sampling granularity bounds the overshoot above the cap
     * (a cgroup memory.max would be kernel-hard but is unavailable here). */
    auto sample_child_rss = [&]() {
        if (rss_cap_kib == 0) return;
        const uint64_t rss = child_vmrss_kib(client->child_pid());
        if (rss > peak_rss_kib) peak_rss_kib = rss;
        if (rss > rss_cap_kib) {
            ++counters.memory_capped;
            stop_reason = "lsp-memory-cap";
            cut         = true;
        }
    };

    for (size_t i = cursor; i < files.size(); ++i) {
        if (!budget_left()) {
            stop_reason = "lsp-time-budget";
            cut         = true;
            break;
        }
        const std::string& rel = files[i];
        if (!ensure_open(repo_uid, rel)) {
            if (!client->connected()) {
                stop_reason = "lsp-disconnected";
                cut         = true;
                break;
            }
            if (opened.size() >= file_cap) {
                stop_reason = "lsp-file-cap";
                cut         = true;
                break;
            }
            record_nodata(db, "lsp", repo_uid, "lsp-open-failed");
            meta_put(db, prefix + "cursor", std::to_string(i + 1));
            continue;
        }
        /* didOpen + documentSymbols are the largest single allocation burst. */
        sample_child_rss();
        if (cut) {
            meta_put(db, prefix + "cursor", std::to_string(i));
            break;
        }
        const auto sit = by_file.find(rel);
        if (sit != by_file.end()) {
            const std::string key = repo_uid + "\n" + rel;
            const std::string uri = "file://" + norm_abs(root / rel);
            size_t            per_file = 0;
            for (const auto& sym : sit->second) {
                if (per_file >= kLspSymbolsPerFile) {
                    ++counters.queries_capped;
                    break;
                }
                if (budget.queries >= budget.max_queries) {
                    stop_reason = "lsp-query-cap";
                    cut         = true;
                    break;
                }
                if (!budget_left()) {
                    stop_reason = "lsp-time-budget";
                    cut         = true;
                    break;
                }
                ++per_file;
                ++budget.queries;
                ++totals.queries;
                ++counters.symbols_queried;
                ++totals.symbols_queried;

                /* U02: the child is bounded by a hard RSS cap.  Polling is
                 * the measurement and the kill trigger; an over-cap server is
                 * killed, evicted and typed, never silently truncated. */
                sample_child_rss();
                if (cut) break;

                uint32_t   column = 0;
                const auto text_it = text_cache.find(key);
                if (text_it == text_cache.end() ||
                    !find_identifier_column(text_it->second, sym.line,
                                            simple_name(sym.qname), column)) {
                    ++counters.position_unresolved;
                    continue;
                }

                const auto defs = client->definition(uri, sym.line - 1, column);
                if (client->last_error() == kg::LspError::Etimeout) {
                    ++counters.timeouts;
                    stop_reason = "lsp-timeout";
                    cut         = true;
                    break;
                }
                if (!client->connected()) {
                    stop_reason = "lsp-disconnected";
                    cut         = true;
                    break;
                }
                if (defs.empty()) continue;

                const kg::LspLocation* target_loc = nullptr;
                std::string            target_owner;
                std::string            target_rel;
                ResolvedSym            target;
                for (const auto& d : defs) {
                    const std::string path = uri_to_path(d.uri);
                    if (path.empty()) continue;
                    std::string       rel_out;
                    const std::string owner =
                        owner_of(norm_abs(path), roots, &rel_out);
                    if (owner.empty()) continue;
                    ResolvedSym candidate;
                    if (!lookup_callable(db, owner, rel_out, d.line + 1, candidate)) {
                        continue;
                    }
                    target_loc   = &d;
                    target_owner = owner;
                    target_rel   = rel_out;
                    target       = candidate;
                    break;
                }
                if (target_loc == nullptr) {
                    ++counters.target_unresolved;
                    continue;
                }

                const std::string qkey = target_loc->uri + ":" +
                                         std::to_string(target_loc->line) + ":" +
                                         std::to_string(target_loc->character);
                if (!queried.insert(qkey).second) continue;

                const auto refs = client->references(uri, sym.line - 1, column);
                if (client->last_error() == kg::LspError::Etimeout) {
                    ++counters.timeouts;
                    stop_reason = "lsp-timeout";
                    cut         = true;
                    break;
                }
                if (!client->connected()) {
                    stop_reason = "lsp-disconnected";
                    cut         = true;
                    break;
                }
                sample_child_rss();
                if (cut) break;

                size_t seen_refs = 0;
                for (const auto& r : refs) {
                    if (seen_refs >= kLspMaxRefsPerSymbol) {
                        ++counters.refs_capped;
                        break;
                    }
                    ++seen_refs;
                    ++counters.references;
                    ++totals.references;
                    if (r.uri == target_loc->uri && r.line == target_loc->line &&
                        r.character == target_loc->character) {
                        continue;
                    }
                    const std::string path = uri_to_path(r.uri);
                    if (path.empty()) continue;
                    std::string       caller_rel;
                    const std::string caller_owner =
                        owner_of(norm_abs(path), roots, &caller_rel);
                    if (caller_owner.empty()) continue;
                    if (!ensure_open(caller_owner, caller_rel)) {
                        ++counters.caller_unresolved;
                        continue;
                    }
                    const std::string ckey = caller_owner + "\n" + caller_rel;
                    const kg::LspDocumentSymbol* enc =
                        enclosing_callable(docs[ckey], r.line, r.character);
                    if (enc == nullptr) {
                        ++counters.caller_unresolved;
                        continue;
                    }
                    ResolvedSym caller;
                    if (!lookup_callable(db, caller_owner, caller_rel,
                                         enc->selection_start_line + 1, caller)) {
                        ++counters.caller_unresolved;
                        continue;
                    }
                    if (!emitted.insert({caller.uid, target.uid}).second) continue;
                    insert_edge(db, caller.uid, target.uid, "calls", "EXACT",
                                "lsp:" + spec.server + ":" + target_owner + ":" + target_rel + ":" +
                                    std::to_string(target_loc->line + 1) + ":" +
                                    std::to_string(target_loc->character));
                    ++counters.edges;
                    ++totals.edges;
                }
                if (cut) break;
            }
        }
        if (cut) {
            meta_put(db, prefix + "cursor", std::to_string(i));
            break;
        }
        meta_put(db, prefix + "cursor", std::to_string(i + 1));
    }

    if (counters.memory_capped != 0) ::kill(client->child_pid(), SIGKILL);
    pool.release(pool_key);
    if (counters.memory_capped != 0) {
        /* Two typed accounts of the same limit bite: the measured cap
         * crossing and the pool eviction it forces.  `lsp-memory-cap` stays
         * as the stop reason for backward-compatible readers. */
        record_nodata(db, "lsp", repo_uid, "lsp-child-rss-cap");
        pool.evict(pool_key); /* LRU drop of the over-cap server */
        record_nodata(db, "lsp", repo_uid, "lsp-evicted");
        ++totals.repos_memory_capped;
    }
    release_memory_cap(mem_cap);
    if (peak_rss_kib > totals.peak_child_rss_kib) totals.peak_child_rss_kib = peak_rss_kib;
    meta_put(db, prefix + "peak-child-rss-kib", std::to_string(peak_rss_kib));

    if (cut) {
        ++totals.repos_partial;
        record_nodata(db, "lsp", repo_uid,
                      stop_reason.empty() ? "lsp-budget" : stop_reason);
        meta_put(db, prefix + "state", "partial");
    } else {
        ++totals.repos_processed;
        meta_put(db, prefix + "state", "complete");
        meta_put(db, prefix + "cursor", "0");
    }

    auto record = [&](const char* reason, size_t n) {
        if (n != 0) {
            record_nodata(db, "lsp", repo_uid,
                          std::string(reason) + ":" + std::to_string(n));
        }
    };
    record("lsp-target-unresolved", counters.target_unresolved);
    record("lsp-caller-unresolved", counters.caller_unresolved);
    record("lsp-position-unresolved", counters.position_unresolved);
    record("lsp-timeout", counters.timeouts);
    record("lsp-ref-cap", counters.refs_capped);
    record("lsp-file-cap", counters.files_capped);

    meta_put(db, prefix + "files-opened", std::to_string(counters.files_opened));
    meta_put(db, prefix + "symbols-queried", std::to_string(counters.symbols_queried));
    meta_put(db, prefix + "references", std::to_string(counters.references));
    meta_put(db, prefix + "edges", std::to_string(counters.edges));
}

void run_lsp_semantic_edges(RunState& st, sqlite3* db,
                            const std::vector<RepoRootEntry>& roots) {
    std::vector<std::pair<std::string, fs::path>> repos;
    std::map<std::string, std::vector<std::string>> langs_by_repo;
    {
        Stmt s = prepare(db,
                         "SELECT repo_uid,language FROM files "
                         "GROUP BY repo_uid,language ORDER BY repo_uid,language");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            langs_by_repo[col_text(s.get(), 0)].push_back(col_text(s.get(), 1));
        }
        Stmt r = prepare(db,
                         "SELECT repo_uid FROM files "
                         "GROUP BY repo_uid ORDER BY COUNT(*) DESC, repo_uid");
        while (SqliteApi::get().step(r.get()) == SQLITE_ROW) {
            repos.emplace_back(col_text(r.get(), 0), fs::path{});
        }
    }

    /* Semantic coverage account for the languages this pass does not drive.
     * The six server-backed languages are dispatched below; a missing server
     * there is a typed NODATA, so nothing is silently skipped. */
    {
        const auto find_program = [](const std::string& name) -> std::string {
            const char* path = std::getenv("PATH");
            if (path == nullptr) return {};
            for (const auto& dir : shell_split(path)) {
                const fs::path candidate = fs::path(dir) / name;
                if (::access(candidate.c_str(), X_OK) == 0) return candidate.string();
            }
            return {};
        };
        const auto server_for = [](const std::string& lang) -> std::string {
            if (lang == "java") return "jdtls";
            if (lang == "ruby") return "solargraph";
            if (lang == "php") return "intelephense";
            if (lang == "kotlin") return "kotlin-language-server";
            if (lang == "swift") return "sourcekit-lsp";
            if (lang == "scala") return "metals";
            if (lang == "lua") return "lua-language-server";
            if (lang == "zig") return "zls";
            if (lang == "haskell") return "haskell-language-server";
            return {};
        };
        static const std::set<std::string> kAstLanguages = {
            "python", "rust", "typescript", "javascript", "go", "java", "csharp",
            "ruby", "php", "kotlin", "swift", "scala", "lua", "zig", "haskell"};
        std::map<std::string, std::set<std::string>> langs;
        {
            Stmt s = prepare(db,
                             "SELECT repo_uid,language FROM files GROUP BY repo_uid,language");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                langs[col_text(s.get(), 0)].insert(col_text(s.get(), 1));
            }
        }
        for (const auto& [uid, set] : langs) {
            for (const auto& lang : set) {
                if (kAstLanguages.count(lang) == 0) continue;
                LspLanguageSpec driven;
                if (lsp_language_for(lang, driven)) continue; /* 6-lang pool */
                const std::string server = server_for(lang);
                if (!server.empty() && !find_program(server).empty()) {
                    record_nodata(db, "lsp", uid, "server-present-not-driven:" + lang);
                } else {
                    record_nodata(db, "lsp", uid, "no-server:" + lang);
                }
            }
        }
    }

    if (repos.empty()) return;
    for (auto& [uid, path] : repos) {
        for (const auto& r : roots) {
            if (r.uid == uid) {
                path = r.root;
                break;
            }
        }
    }

    const char* disable_env = std::getenv("CYBER_LSP_DISABLE");
    const bool  disabled = disable_env != nullptr && std::string(disable_env) == "1";
    const char* enable_env = std::getenv("CYBER_LSP_ENABLE");
    const bool  enabled = !disabled && enable_env != nullptr &&
                          std::string(enable_env) == "1";

    if (!enabled) {
        for (const auto& [uid, root] : repos) {
            (void)root;
            record_nodata(db, "lsp", uid,
                          disabled ? "lsp-disabled" : "lsp-opt-in-required");
        }
        return;
    }

    LspBudget budget;
    budget.start            = std::chrono::steady_clock::now();
    budget.max_seconds      = env_u64("CYBER_LSP_MAX_SECONDS", kLspSeconds);
    budget.repo_max_seconds = env_u64("CYBER_LSP_REPO_MAX_SECONDS", kLspRepoSeconds);
    budget.max_queries =
        static_cast<size_t>(env_u64("CYBER_LSP_MAX_QUERIES", kLspGlobalMaxQueries));
    const size_t max_repos =
        static_cast<size_t>(env_u64("CYBER_LSP_MAX_REPOS", kLspMaxRepos));

    kg::LspPool pool(kLspPoolCapacity);
    LspTotals   totals;
    size_t      visited = 0;
    for (const auto& [uid, root] : repos) {
        if (max_repos != 0 && visited >= max_repos) break;
        if (root.empty()) continue;
        ++visited;
        const auto lang_it = langs_by_repo.find(uid);
        if (lang_it == langs_by_repo.end()) continue;
        for (const std::string& language : lang_it->second) {
            LspLanguageSpec spec;
            if (!lsp_language_for(language, spec)) continue;

            const bool time_out =
                over_time(st.start, st.lim->max_seconds) ||
                (budget.max_seconds != 0 &&
                 std::chrono::duration_cast<std::chrono::seconds>(
                     std::chrono::steady_clock::now() - budget.start).count() >=
                     static_cast<int64_t>(budget.max_seconds));
            if (time_out) {
                record_nodata(db, "lsp", uid, "lsp-time-budget");
                ++totals.repos_nodata;
                continue;
            }
            if (budget.queries >= budget.max_queries) {
                record_nodata(db, "lsp", uid, "lsp-query-cap");
                ++totals.repos_nodata;
                continue;
            }
            if (!memory_envelope_ok()) {
                record_nodata(db, "lsp", uid, "memory-envelope");
                ++totals.repos_nodata;
                continue;
            }

            std::string compdb;
            if (spec.needs_compdb) {
                compdb = find_compdb(db, uid, root);
                if (compdb.empty()) {
                    record_nodata(db, "lsp", uid, "no-compdb");
                    ++totals.repos_nodata;
                    continue;
                }
            }
            resolve_lsp_language(spec, compdb);
            if (spec.program.empty()) {
                record_nodata(db, "lsp", uid, "no-server:" + language);
                ++totals.repos_nodata;
                continue;
            }
            run_lsp_repo(st, db, pool, spec, compdb, uid, root, roots, budget, totals);
        }
    }
    pool.clear();

    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - budget.start).count();
    meta_put(db, "lsp:global:repos-processed", std::to_string(totals.repos_processed));
    meta_put(db, "lsp:global:repos-skipped", std::to_string(totals.repos_skipped));
    meta_put(db, "lsp:global:repos-nodata", std::to_string(totals.repos_nodata));
    meta_put(db, "lsp:global:repos-partial", std::to_string(totals.repos_partial));
    meta_put(db, "lsp:global:queries", std::to_string(totals.queries));
    meta_put(db, "lsp:global:edges", std::to_string(totals.edges));
    meta_put(db, "lsp:global:seconds", std::to_string(elapsed));
    struct rusage self_usage {};
    struct rusage child_usage {};
    if (::getrusage(RUSAGE_SELF, &self_usage) == 0) {
        meta_put(db, "lsp:global:peak-rss-kib",
                 std::to_string(self_usage.ru_maxrss));
    }
    if (::getrusage(RUSAGE_CHILDREN, &child_usage) == 0) {
        meta_put(db, "lsp:global:peak-child-rss-kib",
                 std::to_string(child_usage.ru_maxrss));
    }
    /* Polled peak is the measured curve under the cap; ru_maxrss above is the
     * kernel high-water mark for every child the process ever reaped. */
    meta_put(db, "lsp:global:peak-child-rss-polled-kib",
             std::to_string(totals.peak_child_rss_kib));
    meta_put(db, "lsp:global:repos-memory-capped",
             std::to_string(totals.repos_memory_capped));
    meta_put(db, "lsp:global:repos-sandbox-denied",
             std::to_string(totals.repos_sandbox_denied));
}


/* ========================================= proposal promotion (W13 / DSC-06)
 *
 * ProposalTriageQueue drain (Plan 30 §5.13 F2, §8.8 L7.4).  A proposal becomes
 * an edge ONLY when one of two evidence classes names exactly one candidate:
 *
 *   exact-usr               the candidate's semantic USR is the reference
 *                           identity (the proposal name is that USR, or the
 *                           reference symbol itself carries it);
 *   build-dep-unique-qname  the candidate sits inside a build dependency the
 *                           referring repository actually declares (a compdb
 *                           include root or a declared dependency) AND its
 *                           qualified name is globally unique in the workspace.
 *
 * Name equality, import-path reachability and a lone LSP edge are never
 * promotion bases.  They rank the queue (compdb + LSP evidence first) and can
 * corroborate a promotion, but `main` defined in 57 repositories stays 57
 * proposals and produces zero false edges.
 *
 * Every promotion writes a receipt (producer, confidence, evidence_sha,
 * source_generation).  The rate is capped per batch, and an unresolvable
 * proposal keeps a typed reason (no-compdb | ambiguous-qname | no-parser) so
 * the next step is a prerequisite, never a relaxed precision.
 */

constexpr size_t kPromotionProposalCap     = 20000;
constexpr size_t kPromotionCandidateCap     = 1024;
constexpr size_t kPromotionCandidateBudget = 200000;
constexpr size_t kPromotionBatchCap        = 500;

struct SymInfo {
    std::string uid;
    std::string repo;
    std::string file;
    std::string qname;
    std::string kind;
    std::string language;
    std::string signature;
    std::string usr;
};

bool sym_info(StmtCache& cache, const std::string& uid, SymInfo& out) {
    sqlite3_stmt* s = cache.take(
        "SELECT symbol_uid,repo_uid,file,qname,kind,language,signature_sha,usr "
        "FROM symbols WHERE symbol_uid=?");
    bind_text(s, 1, uid);
    if (SqliteApi::get().step(s) != SQLITE_ROW) return false;
    out.uid       = col_text(s, 0);
    out.repo      = col_text(s, 1);
    out.file      = col_text(s, 2);
    out.qname     = col_text(s, 3);
    out.kind      = col_text(s, 4);
    out.language  = col_text(s, 5);
    out.signature = col_text(s, 6);
    out.usr       = col_text(s, 7);
    return true;
}

/* include/import rows carry a path-shaped identity ("include:x", "file:x"),
 * never a semantic USR, so it can never be mistaken for an exact match. */
bool is_path_identity(std::string_view usr) {
    return usr.rfind("include:", 0) == 0 || usr.rfind("import:", 0) == 0 ||
           usr.rfind("file:", 0) == 0 || usr.rfind("lex:", 0) == 0;
}

/* How many symbols in the whole workspace declare this qualified name.  A
 * candidate is only admissible through build evidence when this is exactly 1:
 * a second repository declaring `main` means the qname does not identify a
 * target even inside a declared dependency. */
uint64_t qname_global_count(StmtCache& stmts, std::unordered_map<std::string, uint64_t>& cache,
                            const std::string& qname) {
    if (qname.empty()) return 0;
    const auto it = cache.find(qname);
    if (it != cache.end()) return it->second;
    uint64_t count = 0;
    sqlite3_stmt* s = stmts.take("SELECT COUNT(*) FROM symbols WHERE qname=?");
    bind_text(s, 1, qname);
    if (SqliteApi::get().step(s) == SQLITE_ROW) {
        count = static_cast<uint64_t>(SqliteApi::get().column_int64(s, 0));
    }
    /* Bounded memo: a full workspace can ask about hundreds of thousands of
     * names, and an unbounded cache is a leak with a lookup's shape. */
    constexpr size_t kEvidenceCacheCap = 100000;
    if (cache.size() >= kEvidenceCacheCap) cache.clear();
    cache.emplace(qname, count);
    return count;
}

/* Independent ground truth for one promotion (W13 / DSC-06 precheck).
 *
 * The triage queue is a producer: it stamps a basis and a confidence on every
 * edge.  The judge here re-derives the answer from the ledger only:
 *   - exact-USR promotion is correct only when the target's semantic USR is
 *     byte-identical to the reference's semantic USR (a path-shaped identity
 *     such as "include:x" is never a USR);
 *   - build promotion is correct only when the target is reachable through
 *     declared build evidence (a declared dependency or an include root) AND
 *     its qualified name is globally unique.
 * The stored proposal verdict is never consulted, so a poisoned queue row
 * cannot certify itself. */
struct PromotionTruth {
    std::string basis;
    bool        correct = false;
};

PromotionTruth promotion_truth(StmtCache& stmts,
                               std::unordered_map<std::string, uint64_t>& qname_cache,
                               const SymInfo& ref, const SymInfo& target,
                               const RepoBuild* rb,
                               const std::map<std::string, fs::path>& root_by_uid) {
    const bool exact = !ref.usr.empty() && !target.usr.empty() &&
                       !is_path_identity(ref.usr) && !is_path_identity(target.usr) &&
                       ref.usr == target.usr;
    bool build = false;
    if (rb != nullptr) {
        if (target.repo != ref.repo &&
            std::find(rb->dep_uids.begin(), rb->dep_uids.end(), target.repo) !=
                rb->dep_uids.end()) {
            build = true;
        }
        if (!build) {
            const auto rit = root_by_uid.find(target.repo);
            if (rit != root_by_uid.end()) {
                const std::string abs = norm_abs(rit->second / target.file);
                for (const auto& root : rb->include_roots) {
                    if (path_is_within(abs, root.path)) {
                        build = true;
                        break;
                    }
                }
            }
        }
    }
    const bool unique_qname = !target.qname.empty() &&
                              qname_global_count(stmts, qname_cache, target.qname) == 1;
    const bool build_ok = build && unique_qname;
    PromotionTruth t;
    t.basis = exact ? "exact-usr"
              : build_ok ? "build-dep-unique-qname"
                         : "unverified";
    t.correct = exact || build_ok;
    return t;
}

/* ------------------------------------------ W13 rolling promotion audit window */

uint64_t promotion_window_limit() {
    return std::max<uint64_t>(
        1, env_u64("CYBER_WS_PROMOTION_WINDOW", cyber::kg::kPromotionWindowLimit));
}

/* Append this pass's judge rows to the persisted audit store, then prune it to
 * the most recent `limit` rows by (pass_seq, seq).  The pass sequence is a meta
 * counter so recency survives reopening the ledger. */
void promotion_audit_append(sqlite3* db,
                            const std::vector<std::string>& from_uids,
                            const std::vector<std::string>& to_uids,
                            const std::vector<std::string>& bases,
                            const std::vector<bool>& correct,
                            uint64_t limit) {
    if (from_uids.empty()) return;
    const std::string prev = meta_get(db, "promotion:audit-pass");
    const uint64_t pass_seq =
        (prev.empty() ? 0 : std::strtoull(prev.c_str(), nullptr, 10)) + 1;
    meta_put(db, "promotion:audit-pass", std::to_string(pass_seq));
    {
        Stmt del_edge =
            prepare(db, "DELETE FROM promotion_audit WHERE from_uid=? AND to_uid=?");
        Stmt ins = prepare(db,
                           "INSERT INTO promotion_audit(pass_seq,from_uid,to_uid,basis,correct) "
                           "VALUES(?,?,?,?,?)");
        for (std::size_t i = 0; i < from_uids.size(); ++i) {
            /* One row per promoted edge: a later pass that re-judges the same
             * edge replaces the earlier verdict, so a repaired candidate can
             * recover instead of being poisoned forever by its old row. */
            SqliteApi::get().reset(del_edge.get());
            SqliteApi::get().clear_bindings(del_edge.get());
            bind_text(del_edge.get(), 1, from_uids[i]);
            bind_text(del_edge.get(), 2, to_uids[i]);
            step_done(del_edge.get(), "promotion audit supersede");

            SqliteApi::get().reset(ins.get());
            SqliteApi::get().clear_bindings(ins.get());
            bind_i64(ins.get(), 1, pass_seq);
            bind_text(ins.get(), 2, from_uids[i]);
            bind_text(ins.get(), 3, to_uids[i]);
            bind_text(ins.get(), 4, bases[i]);
            bind_i64(ins.get(), 5, correct[i] ? 1 : 0);
            step_done(ins.get(), "promotion audit append");
        }
    }
    /* Deterministic prune: the oldest (pass_seq, seq) rows fall out first. */
    Stmt del = prepare(db,
                       "DELETE FROM promotion_audit WHERE seq NOT IN ("
                       "SELECT seq FROM promotion_audit "
                       "ORDER BY pass_seq DESC, seq DESC LIMIT ?)");
    bind_i64(del.get(), 1, limit);
    step_done(del.get(), "promotion audit prune");
}

std::vector<cyber::kg::PromotionAuditRow> promotion_audit_window(sqlite3* db,
                                                                uint64_t limit) {
    std::vector<cyber::kg::PromotionAuditRow> rows;
    Stmt s = prepare(db,
                     "SELECT from_uid,to_uid,basis,correct,pass_seq FROM ("
                     "SELECT seq,from_uid,to_uid,basis,correct,pass_seq FROM promotion_audit "
                     "ORDER BY pass_seq DESC, seq DESC LIMIT ?) ORDER BY pass_seq, seq");
    bind_i64(s.get(), 1, limit);
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        cyber::kg::PromotionAuditRow r;
        r.from_uid = col_text(s.get(), 0);
        r.to_uid   = col_text(s.get(), 1);
        r.basis    = col_text(s.get(), 2);
        r.correct  = SqliteApi::get().column_int64(s.get(), 3) != 0;
        r.pass_seq = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 4));
        rows.push_back(std::move(r));
    }
    return rows;
}

/* ------------------------------------- W13 contradicted-promotion retraction */

/* SHA-256 of one audit row's canonical content.  The retraction row stores it
 * so the same contradiction is one row no matter how many passes re-read it. */
std::string promotion_audit_row_sha(const cyber::kg::PromotionAuditRow& r) {
    std::string canon = "W13-CONTRADICTION-1\n";
    canon += r.basis;
    canon += '\t';
    canon += r.from_uid;
    canon += '\t';
    canon += r.to_uid;
    canon += '\t';
    canon += std::to_string(r.pass_seq);
    canon += "\t0\n";
    return cyber::core::sha256_hex(canon);
}

/* True when a basis other than the contradicted audit row still justifies the
 * edge: an exact-USR promotion receipt, or a correct audit row on a different
 * basis.  A retraction never overrules either. */
bool promotion_edge_has_other_basis(sqlite3* db,
                                    const cyber::kg::PromotionAuditRow& r) {
    {
        Stmt s = prepare(db,
                         "SELECT COUNT(*) FROM promotions WHERE ref_uid=? AND chosen_uid=? "
                         "AND producer='usr'");
        bind_text(s.get(), 1, r.from_uid);
        bind_text(s.get(), 2, r.to_uid);
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW &&
            SqliteApi::get().column_int64(s.get(), 0) > 0) {
            return true;
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT COUNT(*) FROM promotion_audit WHERE from_uid=? AND to_uid=? "
                         "AND correct=1 AND basis<>?");
        bind_text(s.get(), 1, r.from_uid);
        bind_text(s.get(), 2, r.to_uid);
        bind_text(s.get(), 3, r.basis);
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW &&
            SqliteApi::get().column_int64(s.get(), 0) > 0) {
            return true;
        }
    }
    return false;
}

struct PromotionRetractionStats {
    uint64_t retracted = 0; /* contradicted rows whose committed edge was removed */
    uint64_t kept      = 0; /* contradicted rows still justified by another basis */
};

/* Retract every contradicted window row whose edge was already committed.
 *
 * Deterministic: the window is ordered by (pass_seq, seq) and each row is
 * handled once.  Idempotent: the retraction receipt is keyed by the audit row
 * SHA, and once the edge and promotion receipt are gone a later pass finds
 * nothing to retract.  The audit row itself is deliberately NOT deleted: it
 * keeps counting against the CP bound (and the per-row veto) until recency
 * prunes it, so a retraction cannot silently repair the measured precision.
 *
 * Runs inside the caller's write batch, before any promotion of the pass is
 * committed. */
PromotionRetractionStats promotion_retract_contradictions(
    sqlite3* db, const std::vector<cyber::kg::PromotionAuditRow>& window_rows) {
    PromotionRetractionStats out;
    Stmt count_promo =
        prepare(db, "SELECT COUNT(*) FROM promotions WHERE ref_uid=? AND chosen_uid=?");
    Stmt count_edge = prepare(db,
                              "SELECT COUNT(*) FROM edges WHERE from_uid=? AND to_uid=? "
                              "AND evidence LIKE 'promote:%'");
    Stmt del_edge = prepare(db,
                            "DELETE FROM edges WHERE from_uid=? AND to_uid=? "
                            "AND evidence LIKE 'promote:%'");
    Stmt del_promo =
        prepare(db, "DELETE FROM promotions WHERE ref_uid=? AND chosen_uid=?");
    Stmt ins = prepare(db,
                       "INSERT OR IGNORE INTO promotion_retractions("
                       "from_uid,to_uid,basis,audit_sha,reason,pass_seq) "
                       "VALUES(?,?,?,?,?,?)");

    for (const auto& r : window_rows) {
        if (r.correct) continue;

        const auto count_for = [&r](Stmt& s) -> int64_t {
            SqliteApi::get().reset(s.get());
            SqliteApi::get().clear_bindings(s.get());
            bind_text(s.get(), 1, r.from_uid);
            bind_text(s.get(), 2, r.to_uid);
            int64_t n = 0;
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                n = SqliteApi::get().column_int64(s.get(), 0);
            }
            SqliteApi::get().reset(s.get());
            return n;
        };
        const int64_t receipts = count_for(count_promo);
        const int64_t edges    = count_for(count_edge);
        if (receipts == 0 && edges == 0) continue; /* nothing committed */
        if (promotion_edge_has_other_basis(db, r)) {
            ++out.kept;
            continue;
        }

        const auto del_for = [&r](Stmt& s) {
            SqliteApi::get().reset(s.get());
            SqliteApi::get().clear_bindings(s.get());
            bind_text(s.get(), 1, r.from_uid);
            bind_text(s.get(), 2, r.to_uid);
            step_done(s.get(), "promotion retraction delete");
            SqliteApi::get().reset(s.get());
        };
        del_for(del_edge);
        del_for(del_promo);

        const std::string sha    = promotion_audit_row_sha(r);
        const std::string reason = "RED:promotion-contradicted:" + r.from_uid + ":" +
                                   r.to_uid + ":" + r.basis;
        SqliteApi::get().reset(ins.get());
        SqliteApi::get().clear_bindings(ins.get());
        bind_text(ins.get(), 1, r.from_uid);
        bind_text(ins.get(), 2, r.to_uid);
        bind_text(ins.get(), 3, r.basis);
        bind_text(ins.get(), 4, sha);
        bind_text(ins.get(), 5, reason);
        bind_i64(ins.get(), 6, static_cast<int64_t>(r.pass_seq));
        step_done(ins.get(), "promotion retraction row");
        SqliteApi::get().reset(ins.get());
        ++out.retracted;
    }
    return out;
}

/* The parse state of the file that owns a candidate, so a NODATA:no-parser
 * file is never promoted as if it had a semantic identity. */
std::string parse_state_of(StmtCache& stmts, std::unordered_map<std::string, std::string>& cache,
                           const std::string& repo, const std::string& file) {
    const std::string key = repo + "\n" + file;
    const auto it = cache.find(key);
    if (it != cache.end()) return it->second;
    std::string state;
    sqlite3_stmt* s =
        stmts.take("SELECT parse_state FROM files WHERE repo_uid=? AND rel_path=?");
    bind_text(s, 1, repo);
    bind_text(s, 2, file);
    if (SqliteApi::get().step(s) == SQLITE_ROW) state = col_text(s, 0);
    constexpr size_t kEvidenceCacheCap = 100000;
    if (cache.size() >= kEvidenceCacheCap) cache.clear();
    cache.emplace(key, state);
    return state;
}

std::string file_generation(StmtCache& stmts, const std::string& repo, const std::string& rel) {
    sqlite3_stmt* s =
        stmts.take("SELECT sha256 FROM files WHERE repo_uid=? AND rel_path=?");
    bind_text(s, 1, repo);
    bind_text(s, 2, rel);
    if (SqliteApi::get().step(s) == SQLITE_ROW) return col_text(s, 0);
    return {};
}

/* A semantic (LSP) edge that touches the candidate symbol on one end and any
 * symbol of the referring file on the other.  It ranks and corroborates a
 * promotion; it is never a promotion basis on its own. */
std::string lsp_promotion_evidence(StmtCache& stmts, const std::string& candidate,
                                  const std::string& repo, const std::string& file) {
    sqlite3_stmt* s = stmts.take(
        "SELECT evidence FROM edges WHERE evidence LIKE 'lsp:%' AND ("
                     "(from_uid=? AND to_uid IN (SELECT symbol_uid FROM symbols "
                     "WHERE repo_uid=? AND file=?)) OR "
                     "(to_uid=? AND from_uid IN (SELECT symbol_uid FROM symbols "
                     "WHERE repo_uid=? AND file=?))) ORDER BY evidence LIMIT 1");
    bind_text(s, 1, candidate);
    bind_text(s, 2, repo);
    bind_text(s, 3, file);
    bind_text(s, 4, candidate);
    bind_text(s, 5, repo);
    bind_text(s, 6, file);
    if (SqliteApi::get().step(s) == SQLITE_ROW) return col_text(s, 0);
    return {};
}

/* The LSP pass is opt-in, so a normal run has no lsp: edge at all.  Probing
 * once per pass turns the per-candidate evidence query into a no-op there
 * instead of a full edges scan per candidate. */
bool any_lsp_edges(StmtCache& stmts) {
    sqlite3_stmt* s = stmts.take("SELECT 1 FROM edges WHERE evidence LIKE 'lsp:%' LIMIT 1");
    return SqliteApi::get().step(s) == SQLITE_ROW;
}

struct PromotionSummary {
    size_t proposals = 0;
    size_t examined  = 0;
    size_t eligible  = 0;
    size_t promoted  = 0;
    size_t cap       = 0;
    size_t capped    = 0;
    std::map<std::string, size_t> refused; /* typed reason -> count */
    std::map<std::string, size_t> rank;    /* evidence potential -> count */
};

PromotionSummary promote_proposals(RunState& st, sqlite3* db,
                                   const std::map<std::string, fs::path>& root_by_uid,
                                   const std::map<std::string, RepoBuild>& builds,
                                   size_t max_promotions = 0, bool warm_only = false) {
    PromotionSummary summary;
    StmtCache stmts{db};
    /* Receipts and NODATA rows are derived; batch them instead of committing
     * per row.  The path and name loops already do the same. */
    WriteBatch promo_batch(db, "w13_promotion");

    struct Prop {
        std::string ref;
        std::string name;
        std::string cands;
        std::string ref_repo;
        size_t      declared = 0; /* true candidate total, before any stored cap */
    };
    std::vector<Prop> props;
    const std::string cursor = warm_only ? meta_get(db, "promotion:cursor") : std::string();
    {
        std::string sql =
            "SELECT pr.ref_uid,pr.name,pr.candidate_uids,"
            "COALESCE(s.repo_uid,''),pr.candidate_count FROM proposals pr "
            "LEFT JOIN symbols s ON s.symbol_uid=pr.ref_uid "
            "WHERE NOT EXISTS (SELECT 1 FROM promotions p WHERE "
            "p.ref_uid=pr.ref_uid AND p.name=pr.name) ";
        if (warm_only) {
            /* A reference the closure did not touch has the same symbols,
             * build evidence and parse state as when it was examined, so a
             * stored terminal refusal is still the answer.  Capped and
             * never-examined rows are kept so the batch cap keeps draining
             * the backlog. */
            sql += "AND (pr.ref_uid IN (SELECT ref_uid FROM dirty_refs) OR "
                   "pr.reason NOT IN ('ambiguous-qname','no-compdb','no-parser')) ";
            /* Page the backlog instead of raising the scan cap: each warm pass
             * resumes after the last reference it examined, so a capped pass
             * makes forward progress instead of rescanning the same head
             * forever.  The cursor wraps to empty once a pass is not capped. */
            if (!cursor.empty()) sql += "AND pr.ref_uid > ? ";
        }
        sql += "ORDER BY pr.ref_uid,pr.name,pr.candidate_uids";
        Stmt s = prepare(db, sql.c_str());
        if (!cursor.empty()) bind_text(s.get(), 1, cursor);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            props.push_back({col_text(s.get(), 0), col_text(s.get(), 1), col_text(s.get(), 2),
                             col_text(s.get(), 3),
                             static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 4))});
        }
    }
    summary.proposals = props.size();
    const bool prof = env_u64("CYBER_WS_PROFILE", 0) != 0;
    auto pm_tp = std::chrono::steady_clock::now();
    const auto pm = [prof, &pm_tp](const char* phase) {
        if (!prof) return;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - pm_tp)
                            .count();
        pm_tp = std::chrono::steady_clock::now();
        std::fprintf(stderr, "[ws-profile] promote-%s=%lldms rss=%lluMiB hwm=%lluMiB\n", phase,
                     static_cast<long long>(ms),
                     static_cast<unsigned long long>(rss_kib("VmRSS:") / 1024ull),
                     static_cast<unsigned long long>(rss_high_water_kib() / 1024ull));
    };
    pm("props");

    const auto has_build_metadata = [&builds](const std::string& repo) {
        const auto it = builds.find(repo);
        if (it == builds.end()) return false;
        const RepoBuild& b = it->second;
        return !b.include_roots.empty() || !b.dep_uids.empty() ||
               !b.package_name.empty() || !b.module_path.empty();
    };

    /* Evidence potential first (Plan 30 §5.13 F2): proposals from a repository
     * with discovered build metadata are drained before one without, so a
     * batch cap can never starve the proposals that can actually be proved. */
    std::stable_sort(props.begin(), props.end(), [&](const Prop& a, const Prop& b) {
        const bool ab = has_build_metadata(a.ref_repo);
        const bool bb = has_build_metadata(b.ref_repo);
        if (ab != bb) return ab;
        if (a.ref != b.ref) return a.ref < b.ref;
        if (a.name != b.name) return a.name < b.name;
        return a.cands < b.cands;
    });

    std::unordered_map<std::string, uint64_t>    qname_cache;
    std::unordered_map<std::string, std::string> parse_cache;
    size_t candidate_budget_used = 0;
    /* No LSP edge exists in a normal (opt-in) run: probe once instead of
     * scanning the edges table for every candidate. */
    const bool have_lsp_edges = any_lsp_edges(stmts);

    struct Cand {
        SymInfo     info;
        bool        exact = false;
        bool        build = false;
        bool        lsp = false;
        bool        qname_unique = false;
        bool        parser_ok = false;
        std::string build_detail;
    };
    struct Choice {
        Prop        p;
        std::string chosen;
        std::string producer;
        std::string confidence;
        std::string detail;
        size_t      classes = 0;
        int         rank = 4;
    };
    struct Refusal {
        std::string ref;
        std::string name;
        std::string cands;
        std::string reason;
    };

    std::vector<Choice> eligible;
    std::vector<Refusal> refused_rows;
    std::map<std::string, size_t> cls_eligible;
    constexpr const char* kRankNames[] = {"exact-usr", "compdb-lsp", "compdb", "lsp", "none"};
    for (const char* r : kRankNames) summary.rank[r] = 0;

    const size_t scan_cap = static_cast<size_t>(
        env_u64("CYBER_WS_PROMOTION_SCAN_CAP", kPromotionProposalCap));
    size_t promote_seq = 0;
    bool   interrupted = false;
    std::string max_examined_ref;
    /* Each row is consumed exactly once: a refused or eligible proposal MOVES
     * its strings into the row that keeps it, so the pass holds one copy of
     * the queue instead of two (props + a full copy in the kept rows). */
    for (auto& p : props) {
        /* Per-proposal temporaries (candidate vectors, SymInfo strings) are
         * freed each iteration; return their arenas periodically. */
        if ((++promote_seq & 255u) == 0) release_free_memory();
        if (summary.examined >= scan_cap) {
            record_nodata(stmts, "promotion", "scan", "proposal-cap");
            interrupted = true;
            break;
        }
        if (over_time(st.start, st.lim->max_seconds)) {
            record_nodata(stmts, "promotion", "scan", "max-seconds");
            interrupted = true;
            break;
        }
        ++summary.examined;
        if (p.ref > max_examined_ref) max_examined_ref = p.ref;
        SymInfo ref;
        if (!sym_info(stmts, p.ref, ref)) continue;
        const std::vector<std::string> cands = split_candidates(p.cands);
        if (cands.size() > kPromotionCandidateCap) {
            record_nodata(stmts, "promotion", p.ref + ":" + p.name,
                          "candidate-cap:" + std::to_string(cands.size()));
            continue;
        }
        /* A stored list shorter than the declared total is capped: deciding on
         * it would be deciding on a partial answer. */
        if (p.declared > cands.size()) {
            record_nodata(stmts, "promotion", p.ref + ":" + p.name,
                          "candidate-list-capped:" + std::to_string(p.declared));
            continue;
        }
        if (candidate_budget_used + cands.size() > kPromotionCandidateBudget) {
            record_nodata(stmts, "promotion", "scan", "candidate-budget");
            interrupted = true;
            break;
        }
        candidate_budget_used += cands.size();

        const auto bit = builds.find(ref.repo);
        const RepoBuild* rb = bit == builds.end() ? nullptr : &bit->second;

        std::vector<Cand> evaluated;
        for (const auto& c : cands) {
            SymInfo ci;
            if (!sym_info(stmts, c, ci)) continue;
            Cand ev;
            ev.info = ci;
            /* exact-usr: the candidate's semantic identity IS the reference
             * identity.  A path-shaped reference identity is never a USR. */
            ev.exact = !ci.usr.empty() &&
                       (ci.usr == p.name ||
                        (!is_path_identity(ref.usr) && ci.usr == ref.usr));
            if (rb != nullptr) {
                if (ci.repo != ref.repo &&
                    std::find(rb->dep_uids.begin(), rb->dep_uids.end(), ci.repo) !=
                        rb->dep_uids.end()) {
                    ev.build_detail = "declared-dependency:" + ci.repo;
                }
                const auto rit = root_by_uid.find(ci.repo);
                if (ev.build_detail.empty() && rit != root_by_uid.end()) {
                    const std::string abs = norm_abs(rit->second / ci.file);
                    for (const auto& root : rb->include_roots) {
                        if (!path_is_within(abs, root.path)) continue;
                        ev.build_detail = root.evidence + ":" + ci.file;
                        break;
                    }
                }
            }
            ev.build        = !ev.build_detail.empty();
            ev.lsp          = have_lsp_edges &&
                              !lsp_promotion_evidence(stmts, c, ref.repo, ref.file).empty();
            ev.qname_unique = !ci.qname.empty() &&
                              qname_global_count(stmts, qname_cache, ci.qname) == 1;
            const std::string ps = parse_state_of(stmts, parse_cache, ci.repo, ci.file);
            ev.parser_ok = !ci.qname.empty() && !ci.usr.empty() &&
                           !ps.empty() && ps.rfind("NODATA", 0) != 0;
            evaluated.push_back(std::move(ev));
        }

        std::vector<const Cand*> exacts;
        std::vector<const Cand*> builds_ok;
        bool any_parser = false;
        bool any_lsp    = false;
        for (const auto& c : evaluated) {
            if (c.exact) exacts.push_back(&c);
            if (c.build && c.qname_unique) builds_ok.push_back(&c);
            any_parser = any_parser || c.parser_ok;
            any_lsp    = any_lsp || c.lsp;
        }

        const Cand* chosen = nullptr;
        std::string producer;
        std::string confidence;
        std::string detail;
        if (exacts.size() == 1) {
            chosen     = exacts.front();
            producer   = "usr";
            confidence = "EXACT";
            detail     = "usr:" + chosen->info.usr + "@" + chosen->info.repo;
        } else if (exacts.empty() && builds_ok.size() == 1) {
            chosen     = builds_ok.front();
            producer   = "build";
            confidence = "HIGH";
            detail     = "build:" + ref.repo + "->" + chosen->info.repo + ";" +
                         chosen->build_detail + ";qname:" + chosen->info.qname;
        }

        const int prank = !exacts.empty() ? 0
                          : (has_build_metadata(ref.repo) && any_lsp) ? 1
                          : has_build_metadata(ref.repo) ? 2
                          : any_lsp ? 3 : 4;
        ++summary.rank[kRankNames[prank]];

        if (chosen == nullptr) {
            std::string reason;
            if (exacts.size() > 1 || builds_ok.size() > 1) {
                reason = "ambiguous-qname";
            } else if (!evaluated.empty() && !any_parser) {
                reason = "no-parser";
            } else if (!has_build_metadata(ref.repo)) {
                reason = "no-compdb";
            } else {
                reason = "ambiguous-qname";
            }
            ++summary.refused[reason];
            const std::string nodata_key = p.ref + ":" + p.name;
            refused_rows.push_back(
                {std::move(p.ref), std::move(p.name), std::move(p.cands), reason});
            record_nodata(stmts, "promotion", nodata_key, reason);
            continue;
        }

        Choice ch;
        ch.p          = std::move(p);
        ch.chosen     = chosen->info.uid;
        ch.producer   = producer;
        ch.confidence = confidence;
        ch.detail     = detail;
        ch.classes    = (chosen->exact ? 1u : 0u) + (chosen->build ? 1u : 0u) +
                        (chosen->lsp ? 1u : 0u);
        ch.rank       = chosen->exact ? 0
                        : (chosen->build && chosen->lsp) ? 1
                        : chosen->build ? 2
                        : chosen->lsp ? 3 : 4;
        ++cls_eligible[ch.producer];
        eligible.push_back(std::move(ch));
    }

    summary.eligible = eligible.size();
    std::sort(eligible.begin(), eligible.end(), [](const Choice& a, const Choice& b) {
        if (a.rank != b.rank) return a.rank < b.rank;
        if (a.producer != b.producer) return a.producer < b.producer;
        if (a.p.ref != b.p.ref) return a.p.ref < b.p.ref;
        if (a.p.name != b.p.name) return a.p.name < b.p.name;
        return a.chosen < b.chosen;
    });

    /* A batch cap: the Plan 20 rate (max(1, 1%) of open proposals) and an
     * absolute per-batch ceiling.  An explicit operator budget replaces the
     * adaptive rate; promotion never exceeds the batch ceiling. */
    size_t open_total = props.size();
    if (warm_only) {
        /* The rate is a property of the queue, not of the scoped subset. */
        Stmt s = prepare(db,
                         "SELECT COUNT(*) FROM proposals pr WHERE NOT EXISTS "
                         "(SELECT 1 FROM promotions p WHERE p.ref_uid=pr.ref_uid "
                         "AND p.name=pr.name)");
        if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            open_total = static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
        }
    }
    const size_t rate_cap  = std::max<size_t>(1, open_total / 100);
    const size_t batch_cap = static_cast<size_t>(
        env_u64("CYBER_WS_PROMOTION_BATCH_CAP", kPromotionBatchCap));
    const size_t cap = max_promotions != 0
                           ? std::min(max_promotions, std::max<size_t>(1, batch_cap))
                           : std::min(rate_cap, std::max<size_t>(1, batch_cap));
    summary.cap = cap;

    /* W13 / DSC-06 precision precheck: the rolling audit window.
     *
     * The vectors below are the independent judge's rows for this batch (see
     * promotion_truth), never the triage queue's own verdict.  They are
     * appended to the persisted audit store and the CP95 bound is measured
     * over the most recent window, not this batch alone: a small batch can
     * drain only when evidence accumulated across passes certifies 0.99.  A
     * refusal commits no promotion edge and leaves the backlog intact so a
     * later pass retries it. */
    const size_t batch_n = std::min(cap, eligible.size());
    std::vector<std::string> pc_from;
    std::vector<std::string> pc_to;
    std::vector<std::string> pc_basis;
    std::vector<bool>        pc_correct;
    pc_from.reserve(batch_n);
    pc_to.reserve(batch_n);
    pc_basis.reserve(batch_n);
    pc_correct.reserve(batch_n);
    for (size_t i = 0; i < batch_n; ++i) {
        const Choice& ch = eligible[i];
        SymInfo ref;
        SymInfo target;
        pc_from.push_back(ch.p.ref);
        pc_to.push_back(ch.chosen);
        if (!sym_info(stmts, ch.p.ref, ref) || !sym_info(stmts, ch.chosen, target)) {
            /* An edge whose endpoints cannot be re-read is never correct.  The
             * basis is the judge's own typed absence, not the producer label. */
            pc_basis.push_back("judge-unreadable-endpoint");
            pc_correct.push_back(false);
            continue;
        }
        const auto bit = builds.find(ref.repo);
        const PromotionTruth truth =
            promotion_truth(stmts, qname_cache, ref, target,
                            bit == builds.end() ? nullptr : &bit->second, root_by_uid);
        pc_basis.push_back(truth.basis);
        pc_correct.push_back(truth.correct);
    }
    const uint64_t window_limit = promotion_window_limit();
    promotion_audit_append(db, pc_from, pc_to, pc_basis, pc_correct, window_limit);
    const std::vector<cyber::kg::PromotionAuditRow> window_rows =
        promotion_audit_window(db, window_limit);
    /* Repair pass: a contradicted row whose edge was already committed is
     * retracted before this pass can commit anything.  The audit row stays in
     * the window, so the CP bound below is measured with the contradiction
     * still present - retraction never silently repairs the precision. */
    const PromotionRetractionStats retraction =
        promotion_retract_contradictions(db, window_rows);
    const cyber::kg::PromotionBatchPrecheck precheck =
        cyber::kg::promotion_window_precheck(window_rows, window_limit,
                                             cyber::kg::kPromotionWindowMinRows,
                                             retraction.retracted);
    /* Preserve the historical typed fields for the under-sampled case: the
     * reason stays NODATA:insufficient-sample:<n> (absent evidence, with the
     * measured count) while the audit field keeps the measured RED bound.  A
     * refusal either way - nothing is promoted. */
    std::string precheck_reason  = precheck.verdict;
    std::string audit_verdict    = precheck.verdict;
    if (precheck.verdict == "NODATA:insufficient-sample") {
        precheck_reason = precheck.verdict + ":" + std::to_string(precheck.sampled);
        audit_verdict   = "RED:promotion-precision-below-0.99";
    }
    meta_put(db, "resolve:promotion-precheck", precheck_reason);
    meta_put(db, "resolve:promotion-precheck-audit", audit_verdict);
    meta_put(db, "resolve:promotion-precheck-rows",
             std::to_string(precheck.sampled) + "/" + std::to_string(precheck.promoted));
    meta_put(db, "resolve:promotion-window-limit", std::to_string(window_limit));
    meta_put(db, "resolve:promotion-window-size", std::to_string(precheck.sampled));
    meta_put(db, "resolve:promotion-contradictions",
             std::to_string(precheck.contradictions));
    meta_put(db, "resolve:promotion-retracted", std::to_string(retraction.retracted));
    meta_put(db, "resolve:promotion-retraction-kept", std::to_string(retraction.kept));
    if (!precheck.receipt_row.empty()) {
        meta_put(db, "resolve:promotion-precheck-receipt", precheck.receipt_row);
    }
    const bool drain_allowed = precheck.allowed;
    if (!drain_allowed) {
        record_nodata(stmts, "promotion", "precheck", precheck_reason);
    }

    std::map<std::string, size_t> cls_promoted;
    std::map<std::string, size_t> cls_cross;
    std::string receipt_canonical;
    for (const auto& ch : eligible) {
        if (!drain_allowed) break;
        if (summary.promoted >= cap) {
            record_nodata(stmts, "promotion", ch.p.ref + ":" + ch.p.name, "capped");
            ++summary.capped;
            continue;
        }
        SymInfo target;
        if (!sym_info(stmts, ch.chosen, target)) continue;
        std::string generation = file_generation(stmts, target.repo, target.file);
        if (generation.empty()) generation = target.signature;
        if (generation.empty()) generation = "NODATA:no-generation";

        const std::string canonical =
            "cyber-promotion-v1\nproducer=" + ch.producer +
            "\nconfidence=" + ch.confidence + "\nref=" + ch.p.ref +
            "\nname=" + ch.p.name + "\nchosen=" + ch.chosen +
            "\ncandidates=" + ch.p.cands + "\nevidence=" + ch.detail +
            "\nsource_generation=" + generation;
        const std::string sha = cyber::core::sha256_hex(std::string_view(canonical));

        SymInfo ref;
        sym_info(stmts, ch.p.ref, ref);
        const std::string relation = ref.kind == "include" ? "includes" : "imports";
        insert_edge(stmts, ch.p.ref, ch.chosen, relation, ch.confidence,
                    "promote:" + ch.producer + ":" + sha + ":" + generation + ":" +
                        ch.detail);
        {
            Stmt s = prepare(db,
                             "INSERT OR IGNORE INTO promotions(ref_uid,name,chosen_uid,producer,"
                             "confidence,evidence,evidence_sha,source_generation,"
                             "candidate_count,candidates) VALUES(?,?,?,?,?,?,?,?,?,?)");
            bind_text(s.get(), 1, ch.p.ref);
            bind_text(s.get(), 2, ch.p.name);
            bind_text(s.get(), 3, ch.chosen);
            bind_text(s.get(), 4, ch.producer);
            bind_text(s.get(), 5, ch.confidence);
            bind_text(s.get(), 6, ch.detail);
            bind_text(s.get(), 7, sha);
            bind_text(s.get(), 8, generation);
            bind_i64(s.get(), 9, split_candidates(ch.p.cands).size());
            bind_text(s.get(), 10, ch.p.cands);
            step_done(s.get(), "promotion receipt");
        }
        receipt_canonical += ch.p.ref + '\x1f' + ch.p.name + '\x1f' + ch.chosen +
                             '\x1f' + sha + '\n';
        ++summary.promoted;
        ++cls_promoted[ch.producer];
        if (ch.classes > 1) ++cls_cross[ch.producer];
    }

    pm("scan");
    /* Persist the page boundary: an interrupted pass resumes after the last
     * reference it examined; a pass that drained its queue wraps to the
     * start. */
    if (warm_only) {
        if (!drain_allowed) {
            /* A refused batch stays at the head of the queue: wrap the page
             * cursor so the next pass retries it instead of skipping past. */
            meta_put(db, "promotion:cursor", "");
        } else if (interrupted && !max_examined_ref.empty()) {
            meta_put(db, "promotion:cursor", max_examined_ref);
        } else {
            meta_put(db, "promotion:cursor", "");
        }
    }
    /* Refusals keep a typed reason on the proposal row, so the next action is a
     * prerequisite (a compile database, a parser) and never a relaxed
     * precision.  One savepoint batches the updates and nests safely. */
    if (!refused_rows.empty()) {
        exec_sql(db, "SAVEPOINT w13_refusals");
        Stmt up = prepare(db,
                          "UPDATE proposals SET reason=? WHERE ref_uid=? AND name=? "
                          "AND candidate_uids=? AND reason<>?");
        for (const auto& r : refused_rows) {
            SqliteApi::get().reset(up.get());
            SqliteApi::get().clear_bindings(up.get());
            bind_text(up.get(), 1, r.reason);
            bind_text(up.get(), 2, r.ref);
            bind_text(up.get(), 3, r.name);
            bind_text(up.get(), 4, r.cands);
            bind_text(up.get(), 5, r.reason);
            step_done(up.get(), "proposal reason");
        }
        exec_sql(db, "RELEASE w13_refusals");
    }
    pm("refusals");

    meta_put(db, "promotion:proposals", std::to_string(open_total));
    meta_put(db, "promotion:last-mode", warm_only ? "warm" : "full");
    meta_put(db, "promotion:examined", std::to_string(summary.examined));
    meta_put(db, "promotion:eligible", std::to_string(eligible.size()));
    meta_put(db, "promotion:promoted", std::to_string(summary.promoted));
    meta_put(db, "promotion:cap", std::to_string(cap));
    meta_put(db, "promotion:capped", std::to_string(summary.capped));
    if (!receipt_canonical.empty()) {
        meta_put(db, "promotion:receipt_sha",
                 cyber::core::sha256_hex(receipt_canonical));
    }
    /* A warm pass sees only the closure, so its rank/refusal/class counts are
     * not workspace statistics; the last full pass keeps those receipts. */
    if (!warm_only) {
        for (const char* r : kRankNames) {
            meta_put(db, std::string("promotion:rank:") + r, std::to_string(summary.rank[r]));
        }
        for (const char* reason : {"no-compdb", "ambiguous-qname", "no-parser"}) {
            const auto it = summary.refused.find(reason);
            meta_put(db, std::string("promotion:refused:") + reason,
                     std::to_string(it == summary.refused.end() ? 0 : it->second));
        }
    }
    if (!warm_only) for (const char* cls : {"usr", "build"}) {
        const size_t el = cls_eligible[cls];
        const size_t pr = cls_promoted[cls];
        const size_t cr = cls_cross[cls];
        const std::string key = std::string("promotion:class:") + cls;
        meta_put(db, key + ":eligible", std::to_string(el));
        meta_put(db, key + ":promoted", std::to_string(pr));
        if (pr == 0) {
            meta_put(db, key + ":precision", "NODATA:no-promotions");
        } else if (cr == 0) {
            /* One evidence class is self-referential: precision needs an
             * independent label or a second class agreeing. */
            meta_put(db, key + ":precision", "NODATA:unlabelled");
            record_nodata(stmts, "promotion", "precision:" + std::string(cls),
                          "NODATA:unlabelled");
        } else {
            meta_put(db, key + ":precision", std::to_string(cr) + "/" + std::to_string(pr));
        }
    }
    promo_batch.commit();
    return summary;
}

/* ------------------------------------------- parallel path resolution
 *
 * The path pass is a pure function of one reference row plus read-only tables
 * (file index, repository roots, build evidence).  The only ordered state is
 * the ledger writer: one SQLite connection, one thread.  Workers therefore
 * resolve references and return ordered outcomes through a bounded in-order
 * queue; the writer drains them in the cursor's symbol_uid order, so the rows
 * and their write order are exactly the serial pass's.  The per-worker caches
 * memoise pure functions, so they can change speed but never a decision.
 */
struct PathEdgeRow {
    std::string from;
    std::string to;
    std::string relation;
    std::string confidence;
    std::string evidence;
};

struct PathProposalRow {
    std::string ref_uid;
    std::string name;
    std::string candidates;
    std::string confidence;
    std::string reason;
    size_t      declared = 0;
};

struct PathUnresolvedRow {
    std::string ref_uid;
    std::string repo_uid;
    std::string target;
    std::string file;
    std::string kind;
    std::string language;
    std::string stem;
    uint32_t    line = 0;
};

struct PathNodataRow {
    std::string scope;
    std::string key;
    std::string reason;
};

struct PathBuildRow {
    std::string from;
    std::string to;
    std::string evidence;
};

struct PathOutcome {
    bool resolved = false;
    bool unresolved = false;
    std::vector<PathEdgeRow>       edges;
    std::vector<PathProposalRow>   proposals;
    std::vector<PathUnresolvedRow> unresolved_rows;
    std::vector<PathNodataRow>     nodata;
    std::vector<PathBuildRow>      builds;
    std::exception_ptr            error;
};

struct PathWorkerCtx {
    FileLookupCache lookup;
    std::unordered_map<std::string, std::string> base_dirs;
    size_t base_cap = 8192;
    FileLookupCache::DirOwn scratch;
    /* Resolution memo: one decision per (repo, directory, target, kind,
     * language).  The same header is included from hundreds of files, so the
     * second and later references are a hash lookup plus a copy instead of a
     * full probe/suffix-match.  Bounded; a full cache simply stops growing. */
    std::unordered_map<std::string, PathOutcome> decisions;
    size_t decision_cap = 32768;
    uint64_t dec_hits = 0;
    uint64_t dec_misses = 0;
};

/* The body of one iteration of the serial path loop, minus the ledger writes:
 * it fills `out` instead of touching the connection.  Kept as the single
 * implementation so serial and parallel workers cannot drift apart. */
void resolve_one_ref_uncached(const RefRec& r, const std::map<std::string, fs::path>& root_by_uid,
                     const std::vector<RepoRootEntry>& repo_roots,
                     const FileIndex& files_index,
                     const std::map<std::string, RepoBuild>& build_evidence,
                     bool roots_disjoint, PathWorkerCtx& ctx, PathOutcome& out) {
    const std::string rel_dir = fs::path(r.file).parent_path().generic_string();
    const fs::path repo_root =
        root_by_uid.count(r.repo_uid) != 0 ? root_by_uid.at(r.repo_uid) : fs::path{};
    const std::string dir_key = r.repo_uid + "\n" + rel_dir;
    std::string base_dir;
    {
        const auto cached = ctx.base_dirs.find(dir_key);
        if (cached != ctx.base_dirs.end()) {
            base_dir = cached->second;
        } else {
            base_dir = norm_abs(repo_root / rel_dir);
            if (ctx.base_dirs.size() < ctx.base_cap) ctx.base_dirs.emplace(dir_key, base_dir);
        }
    }
    const std::string target = normalize_target(r.target);
    if (target.empty()) return;

    if (target_escapes(target, base_dir, repo_roots)) {
        out.nodata.push_back({"ref", r.repo_uid + ":" + r.file + ":" + target, "path-escape"});
        out.resolved = true;
        return;
    }

    const auto bit = build_evidence.find(r.repo_uid);
    const RepoBuild* rb = bit == build_evidence.end() ? nullptr : &bit->second;

    EvidenceHit hit;
    if (try_evidence_resolve(r, base_dir, repo_roots, files_index, rb, hit, &ctx.lookup,
                             roots_disjoint)) {
        const std::string to_uid = symbol_identity_v2(
            hit.repo_uid, hit.repo_uid, hit.language, "file:" + hit.rel_path, hit.rel_path,
            hit.rel_path, "module");
        const std::string relation = r.kind == "include" ? "includes" : "imports";
        out.edges.push_back({r.uid, to_uid, relation, hit.confidence, hit.evidence});
        if (hit.repo_uid != r.repo_uid) {
            out.builds.push_back({r.repo_uid, hit.repo_uid, hit.evidence});
        }
        out.resolved = true;
        return;
    }

    /* Preserve path-suffix behaviour; ambiguous matches stay proposals
     * unless exactly one candidate sits in a declared dependency. */
    const std::string base = fs::path(target).filename().string();
    std::vector<uint32_t> matches;
    for (const uint32_t id : files_index.basename_matches(base)) {
        if (path_suffix_match(files_index.rel(id), target)) matches.push_back(id);
    }

    if (matches.size() == 1) {
        const uint32_t f = matches.front();
        const std::string to_uid = symbol_identity_v2(
            files_index.repo(f), files_index.repo(f), files_index.language(f),
            "file:" + files_index.rel(f), files_index.rel(f), files_index.rel(f), "module");
        const std::string relation = r.kind == "include" ? "includes" : "imports";
        out.edges.push_back({r.uid, to_uid, relation, "HIGH",
                             relation + "-path:" + files_index.repo(f) + ":" +
                                 files_index.rel(f)});
        if (files_index.repo(f) != r.repo_uid) {
            out.builds.push_back({r.repo_uid, files_index.repo(f), relation + ":" + target});
        }
        out.resolved = true;
        return;
    }
    if (matches.size() > 1) {
        std::vector<uint32_t> dep_matches;
        if (rb != nullptr) {
            for (const uint32_t m : matches) {
                if (files_index.repo(m) == r.repo_uid) continue;
                if (std::find(rb->dep_uids.begin(), rb->dep_uids.end(), files_index.repo(m)) !=
                    rb->dep_uids.end()) {
                    dep_matches.push_back(m);
                }
            }
        }
        if (dep_matches.size() == 1) {
            const uint32_t f = dep_matches.front();
            const std::string to_uid = symbol_identity_v2(
                files_index.repo(f), files_index.repo(f), files_index.language(f),
                "file:" + files_index.rel(f), files_index.rel(f), files_index.rel(f), "module");
            const std::string relation = r.kind == "include" ? "includes" : "imports";
            out.edges.push_back({r.uid, to_uid, relation, "MEDIUM",
                                 "dep-suffix:" + files_index.repo(f) + ":" +
                                     files_index.rel(f)});
            out.builds.push_back({r.repo_uid, files_index.repo(f), "dep-suffix:" + target});
            out.resolved = true;
            return;
        }
        /* Only the uids that can be persisted are minted (see the serial
         * note below): a common basename has hundreds of matches and every
         * reference paid for all of them before the cap discarded them. */
        std::string candidates;
        const size_t stored = std::min(matches.size(), kStoredCandidateCap);
        for (size_t i = 0; i < stored; ++i) {
            const uint32_t m = matches[i];
            if (i != 0) candidates.push_back(',');
            candidates += symbol_identity_v2(
                files_index.repo(m), files_index.repo(m), files_index.language(m),
                "file:" + files_index.rel(m), files_index.rel(m), files_index.rel(m), "module");
        }
        out.proposals.push_back({r.uid, target, candidates, "NODATA",
                                 dep_matches.empty() ? "ambiguous-across-repos"
                                                     : "ambiguous-within-dependency",
                                 matches.size()});
        out.resolved = true;
        return;
    }
    out.unresolved_rows.push_back({r.uid, r.repo_uid, r.target, r.file, r.kind, r.language,
                                   stem_of(r.target), r.line});
    out.unresolved = true;
}

/* Memoised front end: a reference's decision depends only on the repository,
 * the referring directory, the normalised target, the kind and the language -
 * never on the reference's own uid or line.  Those two fields are patched back
 * into the copied outcome, so the result is exactly what the uncached body
 * produces for this reference. */
void resolve_one_ref(const RefRec& r, const std::map<std::string, fs::path>& root_by_uid,
                     const std::vector<RepoRootEntry>& repo_roots,
                     const FileIndex& files_index,
                     const std::map<std::string, RepoBuild>& build_evidence,
                     bool roots_disjoint, PathWorkerCtx& ctx, PathOutcome& out) {
    const std::string rel_dir = fs::path(r.file).parent_path().generic_string();
    const std::string target  = normalize_target(r.target);
    const std::string key = r.repo_uid + '\n' + rel_dir + '\n' + target + '\n' + r.kind + '\n' +
                            r.language;
    const auto it = ctx.decisions.find(key);
    if (it != ctx.decisions.end()) {
        ++ctx.dec_hits;
        out = it->second;
        for (auto& e : out.edges) e.from = r.uid;
        for (auto& p : out.proposals) p.ref_uid = r.uid;
        for (auto& u : out.unresolved_rows) {
            u.ref_uid = r.uid;
            u.file    = r.file;
            u.line    = r.line;
        }
        for (auto& n : out.nodata) n.key = r.repo_uid + ":" + r.file + ":" + target;
        return;
    }
    resolve_one_ref_uncached(r, root_by_uid, repo_roots, files_index, build_evidence,
                             roots_disjoint, ctx, out);
    ++ctx.dec_misses;
    if (ctx.decisions.size() < ctx.decision_cap) ctx.decisions.emplace(key, out);
}

/* Writes one reference's outcome in exactly the order the serial body did.
 * Runs only on the ledger thread. */
void write_path_outcome(StmtCache& stmts, PathOutcome& o, size_t& refs_resolved,
                        size_t& refs_unresolved, std::vector<PathBuildRow>& builds) {
    if (o.error) std::rethrow_exception(o.error);
    for (const auto& e : o.edges) {
        insert_edge(stmts, e.from, e.to, e.relation, e.confidence, e.evidence);
    }
    for (const auto& p : o.proposals) {
        insert_proposal(stmts, p.ref_uid, p.name, p.candidates, p.confidence, p.reason,
                        p.declared);
    }
    for (const auto& u : o.unresolved_rows) {
        sqlite3_stmt* s = stmts.take(
            "INSERT INTO unresolved_refs(ref_uid,repo_uid,target,file,line,kind,language,stem) "
            "VALUES(?,?,?,?,?,?,?,?)");
        bind_text(s, 1, u.ref_uid);
        bind_text(s, 2, u.repo_uid);
        bind_text(s, 3, u.target);
        bind_text(s, 4, u.file);
        bind_i64(s, 5, u.line);
        bind_text(s, 6, u.kind);
        bind_text(s, 7, u.language);
        bind_text(s, 8, u.stem);
        step_done(s, "unresolved ref");
    }
    for (const auto& n : o.nodata) record_nodata(stmts, n.scope, n.key, n.reason);
    for (auto& b : o.builds) builds.push_back(std::move(b));
    if (o.resolved) ++refs_resolved;
    if (o.unresolved) ++refs_unresolved;
}

/* Worker count for the path pass: physical cores only, capped at 8, with
 * CYBER_WS_REF_WORKERS as the override (0 = auto, 1 = serial). */
size_t path_worker_count(uint64_t override) {
    if (override != 0) return override == 1 ? 0 : static_cast<size_t>(override);
    uint32_t physical = 0;
    const auto map = cyber::hardware::read_physical_core_map();
    if (map.measured && map.physical_count > 0) physical = map.physical_count;
    if (physical == 0) {
        const uint32_t logical = std::thread::hardware_concurrency();
        physical = logical > 1 ? (logical + 1) / 2 : 1;
    }
    if (physical <= 1) return 0;
    return std::min<size_t>(8, physical - 1);
}
/* Coarse-grained in-order hand-off: one chunk of references is one job, so the
 * workers and the ledger thread meet once per chunk instead of once per row.
 * Per-row hand-off was measured slower than serial on a loaded machine (futex
 * ping-pong dominated); chunking keeps the same order with ~batch-size less
 * synchronisation.  The queue is capped so finished-but-unwritten chunks can
 * never grow with the workspace; `done_` is bounded by capacity + workers
 * because the writer takes strictly in submit order. */
class PathPool {
public:
    PathPool(size_t workers, size_t capacity,
             const std::map<std::string, fs::path>& root_by_uid,
             const std::vector<RepoRootEntry>& repo_roots, const FileIndex& files_index,
             const std::map<std::string, RepoBuild>& build_evidence, bool roots_disjoint,
             size_t base_cap, size_t decision_cap, size_t lookup_cap)
        : capacity_(capacity), root_by_uid_(root_by_uid), repo_roots_(repo_roots),
          files_index_(files_index), build_evidence_(build_evidence),
          roots_disjoint_(roots_disjoint) {
        ctxs_.resize(workers);
        for (auto& c : ctxs_) {
            c.base_cap = base_cap;
            c.decision_cap = decision_cap;
            /* The lookup cache is a memory bound, not just a hit-rate knob:
             * its entries are kept strings, so its total size is split across
             * the workers exactly like the decision memo. */
            c.lookup.cap = lookup_cap;
            c.lookup.dir_cap = std::max<size_t>(1024, lookup_cap * 2 / 5);
        }
        threads_.reserve(workers);
        for (size_t i = 0; i < workers; ++i) {
            try {
                threads_.emplace_back([this, i]() { worker(i); });
            } catch (const std::system_error&) {
                break; /* fewer workers is slower, never wrong */
            }
        }
    }

    ~PathPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_job_.notify_all();
        cv_done_.notify_all();
        cv_space_.notify_all();
        for (auto& t : threads_) {
            if (t.joinable()) t.join();
        }
    }

    PathPool(const PathPool&) = delete;
    PathPool& operator=(const PathPool&) = delete;

    size_t workers() const { return threads_.size(); }

    void submit(std::vector<RefRec> refs) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_space_.wait(lk, [this] { return stop_ || jobs_.size() < capacity_; });
        if (stop_) return;
        jobs_.emplace_back(next_submit_++, std::move(refs));
        lk.unlock();
        cv_job_.notify_one();
    }

    std::vector<PathOutcome> take() {
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this] { return done_.count(next_take_) != 0; });
        return take_locked(lk);
    }

    bool try_take(std::vector<PathOutcome>& out) {
        std::unique_lock<std::mutex> lk(mu_);
        if (done_.count(next_take_) == 0) return false;
        out = take_locked(lk);
        return true;
    }

    size_t pending() {
        std::lock_guard<std::mutex> lk(mu_);
        return static_cast<size_t>(next_submit_ - next_take_);
    }

    /* Report-only: how much the per-worker decision memo actually saved. */
    std::pair<uint64_t, uint64_t> decision_stats() const {
        uint64_t hits = 0;
        uint64_t misses = 0;
        for (const auto& c : ctxs_) {
            hits += c.dec_hits;
            misses += c.dec_misses;
        }
        return {hits, misses};
    }

private:
    std::vector<PathOutcome> take_locked(std::unique_lock<std::mutex>& lk) {
        auto it = done_.find(next_take_);
        std::vector<PathOutcome> out = std::move(it->second);
        done_.erase(it);
        ++next_take_;
        lk.unlock();
        cv_space_.notify_one();
        return out;
    }

    void worker(size_t slot) {
        for (;;) {
            std::pair<uint64_t, std::vector<RefRec>> job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_job_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            cv_space_.notify_one();
            std::vector<PathOutcome> outs(job.second.size());
            for (size_t i = 0; i < job.second.size(); ++i) {
                try {
                    resolve_one_ref(job.second[i], root_by_uid_, repo_roots_, files_index_,
                                    build_evidence_, roots_disjoint_, ctxs_[slot], outs[i]);
                } catch (...) {
                    outs[i].error = std::current_exception();
                }
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                done_.emplace(job.first, std::move(outs));
            }
            cv_done_.notify_one();
        }
    }

    std::mutex                                          mu_;
    std::condition_variable                             cv_job_;
    std::condition_variable                             cv_done_;
    std::condition_variable                             cv_space_;
    std::deque<std::pair<uint64_t, std::vector<RefRec>>> jobs_;
    std::map<uint64_t, std::vector<PathOutcome>>         done_;
    uint64_t                                            next_submit_ = 0;
    uint64_t                                            next_take_ = 0;
    size_t                                              capacity_ = 2048;
    bool                                                stop_ = false;
    std::vector<std::thread>                            threads_;
    std::vector<PathWorkerCtx>                          ctxs_;
    const std::map<std::string, fs::path>&               root_by_uid_;
    const std::vector<RepoRootEntry>&                    repo_roots_;
    const FileIndex&                                    files_index_;
    const std::map<std::string, RepoBuild>&              build_evidence_;
    bool                                                roots_disjoint_ = false;
};

/* ------------------------------------------------ name-resolution pool ---
 *
 * The name pass resolves one reference name at a time and was the second
 * serial phase.  A name is an independent unit: the resolver reads only its
 * own declaration bucket and the immutable build graph, and never touches the
 * connection.  So the writer keeps the single connection (it reads each name's
 * references from the TEMP table) and replays finished outcomes strictly in
 * submit order, which makes the ledger byte-identical to the serial loop
 * (differential test: CYBER_WS_NAME_WORKERS=1 vs the pool).
 *
 * A cached bucket keeps its strings alive, so the worker count is bounded and
 * the queues are capped: the pool can never grow with the workspace.
 */
struct DeclLite {
    std::string uid, repo, unit, language, usr, qname, kind, file;
    uint32_t line = 0;
};
constexpr size_t kMaxDecls = 4000;
constexpr size_t kMaxRefs = 400;

struct NameJob {
    uint64_t                    seq = 0;
    std::string                 name;
    const std::vector<DeclLite>* decls = nullptr;
    std::vector<RefRec>         refs;
    size_t                      refs_for_name = 0;
};

struct NameOutcome {
    std::vector<PathNodataRow>   nodata;
    std::vector<PathEdgeRow>     edges;
    std::vector<PathProposalRow> proposals;
    std::exception_ptr          error;
};

/* Worker body, minus every ledger access.  Emits exactly the rows and NODATA
 * entries the serial loop emitted for this name, in the same order. */
void resolve_name_job(const NameJob& job, const std::vector<PathBuildRow>& builds,
                      NameOutcome& out) {
    const std::vector<DeclLite>& decls = *job.decls;
    if (decls.empty()) {
        out.nodata.push_back({"ref", job.name, "no-declaration"});
        return;
    }
    if (job.refs_for_name > kMaxRefs) {
        out.nodata.push_back(
            {"ref", job.name, "too-many-refs:" + std::to_string(job.refs_for_name)});
    }
    kg::CrossRepoResolver resolver;
    for (const auto& d : decls) {
        kg::SymbolDecl sd;
        sd.symbol_uid = d.uid;
        sd.repo_uid = d.repo;
        sd.unit_id = d.unit;
        sd.language = d.language;
        sd.usr = d.usr;
        sd.qname = d.qname;
        sd.signature_sha256 = "";
        sd.file = d.file;
        sd.line = d.line;
        resolver.add_decl(std::move(sd));
    }
    for (const auto& r : job.refs) {
        kg::SymbolRef sr;
        sr.from_uid = r.uid;
        sr.name = job.name;
        sr.file = r.file;
        sr.line = r.line;
        resolver.add_ref(std::move(sr));
    }
    bool ref_has_decl = false;
    {
        std::unordered_set<std::string> decl_uids;
        decl_uids.reserve(decls.size());
        for (const auto& d : decls) decl_uids.insert(d.uid);
        for (const auto& r : job.refs) {
            if (decl_uids.count(r.uid) != 0) {
                ref_has_decl = true;
                break;
            }
        }
    }
    if (ref_has_decl) {
        for (const auto& b : builds) resolver.add_build_edge(b.from, b.to, b.evidence);
    }
    const kg::ResolutionResult rr = resolver.resolve();
    for (const auto& e : rr.edges) {
        out.edges.push_back({e.from_uid, e.to_uid, e.relation,
                             std::string(kg::confidence_name(e.confidence)), e.evidence});
    }
    for (const auto& p : rr.proposals) {
        std::string cands;
        for (size_t i = 0; i < p.candidate_uids.size(); ++i) {
            if (i != 0) cands.push_back(',');
            cands += p.candidate_uids[i];
        }
        std::string reason;
        if (p.max_confidence == kg::Confidence::Low) {
            reason = "unique-name-in-declared-dependency";
        } else if (p.candidate_uids.size() > 1) {
            reason = "ambiguous-candidates";
        } else {
            reason = "no-evidence";
        }
        out.proposals.push_back({p.ref.from_uid, p.ref.name, cands,
                                 std::string(kg::confidence_name(p.max_confidence)),
                                 reason});
    }
}

/* Worker count for the name pass.  OPT-IN only: CYBER_WS_NAME_WORKERS=N (N>=2)
 * enables the pool; 0/1 keep the serial loop.  Measured on the 64-repository
 * workspace (resolution-only replay): serial name-loop 302 MiB HWM,
 * 4 workers 467 MiB HWM, with no wall-clock gain (the single writer reads each
 * name's refs and applies the rows, so the parallel section is already small).
 * The pool stays as a tested, differential-checked option, not a default. */
size_t name_worker_count(uint64_t override) {
    if (override <= 1) return 0;
    return static_cast<size_t>(override);
}

/* Same in-order hand-off as PathPool: one batch of names is one job, finished
 * jobs are kept by sequence number and the writer takes them strictly in
 * submit order. */
class NamePool {
public:
    NamePool(size_t workers, size_t capacity, const std::vector<PathBuildRow>& builds)
        : capacity_(capacity), builds_(builds) {
        threads_.reserve(workers);
        for (size_t i = 0; i < workers; ++i) {
            try {
                threads_.emplace_back([this]() { worker(); });
            } catch (const std::system_error&) {
                break; /* fewer workers is slower, never wrong */
            }
        }
    }

    ~NamePool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_job_.notify_all();
        cv_done_.notify_all();
        cv_space_.notify_all();
        for (auto& t : threads_) {
            if (t.joinable()) t.join();
        }
    }

    NamePool(const NamePool&) = delete;
    NamePool& operator=(const NamePool&) = delete;

    size_t workers() const { return threads_.size(); }

    void submit(NameJob job) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_space_.wait(lk, [this] { return stop_ || jobs_.size() < capacity_; });
        if (stop_) return;
        jobs_.emplace_back(std::move(job));
        ++next_submit_;
        lk.unlock();
        cv_job_.notify_one();
    }

    NameOutcome take() {
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this] { return done_.count(next_take_) != 0; });
        return take_locked(lk);
    }

    bool try_take(NameOutcome& out) {
        std::unique_lock<std::mutex> lk(mu_);
        if (done_.count(next_take_) == 0) return false;
        out = take_locked(lk);
        return true;
    }

    size_t pending() {
        std::lock_guard<std::mutex> lk(mu_);
        return static_cast<size_t>(next_submit_ - next_take_);
    }

private:
    NameOutcome take_locked(std::unique_lock<std::mutex>& lk) {
        auto it = done_.find(next_take_);
        NameOutcome out = std::move(it->second);
        done_.erase(it);
        ++next_take_;
        lk.unlock();
        cv_space_.notify_one();
        return out;
    }

    void worker() {
        for (;;) {
            NameJob job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_job_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            cv_space_.notify_one();
            NameOutcome out;
            try {
                resolve_name_job(job, builds_, out);
            } catch (...) {
                out.error = std::current_exception();
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                done_.emplace(job.seq, std::move(out));
            }
            cv_done_.notify_one();
        }
    }

    std::mutex                                mu_;
    std::condition_variable                   cv_job_;
    std::condition_variable                   cv_done_;
    std::condition_variable                   cv_space_;
    std::deque<NameJob>                       jobs_;
    std::map<uint64_t, NameOutcome>            done_;
    uint64_t                                  next_submit_ = 0;
    uint64_t                                  next_take_ = 0;
    size_t                                    capacity_ = 64;
    bool                                      stop_ = false;
    std::vector<std::thread>                  threads_;
    const std::vector<PathBuildRow>&          builds_;
};

/* Warm-pass closure.  Resolution is a pure function of the symbols, files and
 * build evidence, so after a completed pass only references whose inputs can
 * have moved need to be resolved again:
 *
 *   - every include/import reference owned by a changed file;
 *   - reverse dependents: references that already point at a symbol of a
 *     changed file (their target may have moved or disappeared);
 *   - every include/import reference whose stem is a name a changed file
 *     gained or lost (path "foo/bar.hpp", module qname "bar.hpp" and a C++
 *     declaration "ns::bar" all land in the same stem/name space);
 *   - proposals whose name is one of those names (their candidate list may
 *     have changed).
 *
 * Returns true when the closure was prepared; false means the caller must run
 * the full pass (no previous completed pass, a whole repository replaced, or
 * CYBER_WS_INCREMENTAL=0).  A wrong closure would leave stale derived rows, so
 * every uncertain case falls back to the full pass instead of guessing. */
bool prepare_dirty_closure(RunState& st, sqlite3* db) {
    const bool prof = env_u64("CYBER_WS_PROFILE", 0) != 0;
    const auto full = [prof](const char* why) {
        if (prof) std::fprintf(stderr, "[ws-profile] warm-fallback=%s\n", why);
        return false;
    };
    if (env_u64("CYBER_WS_INCREMENTAL", 1) == 0) return full("disabled");
    if (st.force_full_resolution) return full("whole-repository");
    if (st.changed_files.empty()) return full("no-changed-files");
    if (meta_get(db, "resolved") != "1") return full("previous-pass-incomplete");
    /* Build evidence is rediscovered from manifests each run and can change
     * every include root of a repository.  A closure over source files cannot
     * say whether it did, so a repository whose manifest changed has all of
     * its references re-resolved (below) instead of trusting the delta. */
    std::unordered_set<std::string> manifest_repos;
    for (const auto& [repo, rel] : st.changed_files) {
        if (is_build_manifest(rel)) manifest_repos.insert(repo);
    }

    exec_sql(db,
             "CREATE TEMP TABLE IF NOT EXISTS dirty_refs(ref_uid TEXT PRIMARY KEY);"
             "CREATE TEMP TABLE IF NOT EXISTS dirty_names(name TEXT PRIMARY KEY);"
             "CREATE TEMP TABLE IF NOT EXISTS changed_paths(key TEXT PRIMARY KEY);"
             "CREATE TEMP TABLE IF NOT EXISTS changed_files(repo_uid TEXT, rel_path TEXT,"
             "  PRIMARY KEY(repo_uid,rel_path));"
             "CREATE TEMP TABLE IF NOT EXISTS manifest_repos(repo_uid TEXT PRIMARY KEY);"
             "DELETE FROM dirty_refs;"
             "DELETE FROM dirty_names;"
             "DELETE FROM changed_paths;"
             "DELETE FROM changed_files;"
             "DELETE FROM manifest_repos;");
    /* The closure writes tens to hundreds of thousands of rows; without one
     * batch every insert would be its own WAL commit (measured: 78 s for 340k
     * dirty refs). */
    WriteBatch dirty_batch(db, "w13_dirty");
    {
        Stmt f = prepare(db,
                         "INSERT OR IGNORE INTO changed_files(repo_uid,rel_path) VALUES(?,?)");
        Stmt n = prepare(db, "INSERT OR IGNORE INTO dirty_names(name) VALUES(?)");
        Stmt pth = prepare(db, "INSERT OR IGNORE INTO changed_paths(key) VALUES(?)");
        Stmt m = prepare(db, "INSERT OR IGNORE INTO manifest_repos(repo_uid) VALUES(?)");
        for (const auto& [repo, rel] : st.changed_files) {
            SqliteApi::get().reset(f.get());
            bind_text(f.get(), 1, repo);
            bind_text(f.get(), 2, rel);
            step_done(f.get(), "changed file");
        }
        for (const auto& name : st.changed_decl_names) {
            if (name.empty()) continue;
            SqliteApi::get().reset(n.get());
            bind_text(n.get(), 1, name);
            step_done(n.get(), "dirty name");
        }
        for (const auto& key : st.changed_path_keys) {
            if (key.empty()) continue;
            SqliteApi::get().reset(pth.get());
            bind_text(pth.get(), 1, key);
            step_done(pth.get(), "changed path");
        }
        for (const auto& repo : manifest_repos) {
            SqliteApi::get().reset(m.get());
            bind_text(m.get(), 1, repo);
            step_done(m.get(), "manifest repo");
        }
    }

    const char* kSql[] = {
        /* references owned by a changed file */
        "INSERT OR IGNORE INTO dirty_refs "
        "SELECT s.symbol_uid FROM symbols s JOIN changed_files c "
        "  ON s.repo_uid=c.repo_uid AND s.file=c.rel_path "
        "WHERE s.kind IN ('include','import');",
        /* reverse dependents of symbols in a changed file */
        "INSERT OR IGNORE INTO dirty_refs SELECT e.from_uid FROM edges e "
        "WHERE e.to_uid IN (SELECT s.symbol_uid FROM symbols s JOIN changed_files c "
        "  ON s.repo_uid=c.repo_uid AND s.file=c.rel_path);",
        /* a repository whose build manifest changed: its include roots may
         * have moved, so every reference it owns is re-resolved */
        "INSERT OR IGNORE INTO dirty_refs SELECT symbol_uid FROM symbols "
        "WHERE kind IN ('include','import') "
        "AND repo_uid IN (SELECT repo_uid FROM manifest_repos);",
    };
    auto lap_tp = std::chrono::steady_clock::now();
    const auto lap = [prof, &lap_tp](const char* what) {
        if (!prof) return;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - lap_tp)
                            .count();
        lap_tp = std::chrono::steady_clock::now();
        std::fprintf(stderr, "[ws-profile] closure-%s=%lldms\n", what,
                     static_cast<long long>(ms));
    };
    lap("seed");
    const char* kLapNames[] = {"changed-file-refs", "reverse-dependents", "manifest-repos"};
    for (size_t i = 0; i < std::size(kSql); ++i) {
        exec_sql(db, kSql[i]);
        lap(kLapNames[i]);
    }

    /* A reference whose target could reach a changed declaration or file.
     * This is the only place that has to look at every reference row, and it
     * does a hash lookup per row - no path probe, no candidate pairing.  The
     * comparisons are string_view suffixes of the cursor's text: 619k rows
     * would otherwise allocate two strings each.
     *
     * The name pass pairs a reference with a declaration when
     * stem_view(target) == simple_name_view(qname), so the declaration keys
     * are simple names and the reference side is its stem.  File identity is
     * a path: it is matched on the basename (and extension stem) so that a
     * changed util.hpp no longer drags every .hpp reference in the workspace. */
    std::vector<std::string> name_storage;
    {
        Stmt s = prepare(db, "SELECT name FROM dirty_names");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) name_storage.push_back(col_text(s.get(), 0));
    }
    std::unordered_set<std::string_view> decl_names;
    decl_names.reserve(name_storage.size() * 2);
    for (const auto& n : name_storage) decl_names.insert(n);
    std::vector<std::string> path_storage;
    {
        Stmt s = prepare(db, "SELECT key FROM changed_paths");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) path_storage.push_back(col_text(s.get(), 0));
    }
    std::unordered_set<std::string_view> path_keys;
    path_keys.reserve(path_storage.size() * 2);
    for (const auto& k : path_storage) path_keys.insert(k);
    const auto ref_affected = [&](std::string_view target) {
        if (decl_names.count(stem_view(target)) != 0) return true;
        if (path_keys.count(basename_view(target)) != 0) return true;
        return path_keys.count(stem_view(target)) != 0;
    };
    {
        Stmt s = prepare(db, "SELECT symbol_uid,qname FROM symbols "
                             "WHERE kind IN ('include','import')");
        Stmt ins = prepare(db, "INSERT OR IGNORE INTO dirty_refs(ref_uid) VALUES(?)");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string_view qname = col_view(s.get(), 1);
            if (!ref_affected(qname)) continue;
            const std::string_view uid = col_view(s.get(), 0);
            SqliteApi::get().reset(ins.get());
            bind_text(ins.get(), 1, uid);
            step_done(ins.get(), "dirty ref");
        }
    }
    /* Proposals carry a reference target as their name.  A proposal whose ref
     * is already dirty is dropped with its ref below, but one whose ref row
     * no longer exists still has to be rebuilt when its target could reach a
     * changed name or path, so the same predicate runs over the proposal
     * names. */
    {
        Stmt s = prepare(db, "SELECT ref_uid,name FROM proposals");
        Stmt ins = prepare(db, "INSERT OR IGNORE INTO dirty_refs(ref_uid) VALUES(?)");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            if (!ref_affected(col_view(s.get(), 1))) continue;
            SqliteApi::get().reset(ins.get());
            bind_text(ins.get(), 1, col_view(s.get(), 0));
            step_done(ins.get(), "dirty proposal");
        }
    }
    lap("ref-scan");

    /* Drop the derived rows of every dirty reference so the passes below
     * rewrite them from the current inputs.  Promotions are kept, exactly as
     * the full pass keeps them (they are receipts, not a cache). */
    exec_sql(db,
             "DELETE FROM edges WHERE from_uid IN (SELECT ref_uid FROM dirty_refs);"
             "DELETE FROM proposals WHERE ref_uid IN (SELECT ref_uid FROM dirty_refs);");
    lap("derived-delete");
    dirty_batch.commit();
    return true;
}

void resolve_workspace(RunState& st) {
    sqlite3* db = st.db;
    StmtCache stmts{db};
    /* Set when a budget check cuts a pass: the ledger is then only partially
     * resolved, so `resolved` is not claimed and the next run must replay. */
    bool resolution_cut = false;

    /* The walk may have consumed the whole budget: do not start a resolution
     * phase that cannot finish.  resolved=0 keeps the next run honest. */
    if (over_time(st.start, st.lim->max_seconds)) {
        record_nodata(db, "run", "resolution", "max-seconds");
        meta_put(db, "resolved", "0");
        return;
    }

    /* Report-only sub-phase account, enabled with CYBER_WS_PROFILE=1.  It
     * writes to stderr and never touches the ledger. */
    const bool profile = env_u64("CYBER_WS_PROFILE", 0) != 0;
    auto tp = std::chrono::steady_clock::now();
    const auto mark = [&](const char* phase) {
        if (profile) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - tp).count();
            std::fprintf(stderr,
                         "[ws-profile] %s=%lldms rss=%lluMiB hwm=%lluMiB\n", phase,
                         static_cast<long long>(elapsed),
                         static_cast<unsigned long long>(rss_kib("VmRSS:") / 1024ull),
                         static_cast<unsigned long long>(rss_high_water_kib() / 1024ull));
        }
        tp = std::chrono::steady_clock::now();
        /* The next phase must not inherit this one's freed-but-resident
         * arenas: trim after reporting, before the next phase starts. */
        release_free_memory();
    };

    /* Warm pass: scope path/name resolution to the delta when a previous pass
     * completed and this run replaced whole repositories rather than files.
     * Runs before the endpoint purge so reverse dependents of a symbol that
     * just disappeared are still visible in `edges`. */
    const bool warm = prepare_dirty_closure(st, db);
    meta_put(db, "resolve:mode", warm ? "warm" : "full");
    mark("warm-closure");
    if (warm) {
        auto scalar = [db](const char* sql) {
            Stmt s = prepare(db, sql);
            return SqliteApi::get().step(s.get()) == SQLITE_ROW
                       ? static_cast<long long>(SqliteApi::get().column_int64(s.get(), 0))
                       : 0ll;
        };
        const long long changed_files = scalar("SELECT COUNT(*) FROM changed_files");
        const long long dirty_refs    = scalar("SELECT COUNT(*) FROM dirty_refs");
        const long long dirty_names   = scalar("SELECT COUNT(*) FROM dirty_names");
        const long long dirty_paths   = scalar("SELECT COUNT(*) FROM changed_paths");
        /* Observability: the closure size is what the warm test asserts on. */
        meta_put(db, "resolve:changed-files", std::to_string(changed_files));
        meta_put(db, "resolve:dirty-refs", std::to_string(dirty_refs));
        meta_put(db, "resolve:changed-names", std::to_string(dirty_names));
        meta_put(db, "resolve:changed-paths", std::to_string(dirty_paths));
        if (profile) {
            std::fprintf(stderr,
                         "[ws-profile] warm changed-files=%lld dirty-refs=%lld names=%lld "
                         "paths=%lld\n",
                         changed_files, dirty_refs, dirty_names, dirty_paths);
        }
    }

    /* Drop edges/proposals/promotions whose endpoints vanished with a
     * re-indexed file. */
    exec_sql(db,
             "DELETE FROM edges WHERE from_uid NOT IN (SELECT symbol_uid FROM symbols) "
             "OR to_uid NOT IN (SELECT symbol_uid FROM symbols);"
             "DELETE FROM proposals WHERE ref_uid NOT IN (SELECT symbol_uid FROM symbols);"
             "DELETE FROM promotions WHERE ref_uid NOT IN (SELECT symbol_uid FROM symbols) "
             "OR chosen_uid NOT IN (SELECT symbol_uid FROM symbols);");
    mark("purge");

    /* File path index for direct include/import resolution. */
    FileIndex files_index;
    {
        Stmt s = prepare(db, "SELECT repo_uid,rel_path,language FROM files ORDER BY repo_uid,rel_path");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            files_index.add(col_text(s.get(), 0), col_text(s.get(), 1), col_text(s.get(), 2));
        }
    }

    /* Repository roots, longest first, for path ownership. */
    std::vector<RepoRootEntry> repo_roots;
    {
        Stmt s = prepare(db, "SELECT repo_uid,root_path FROM repos");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            repo_roots.push_back({norm_abs(col_text(s.get(), 1)), col_text(s.get(), 0)});
        }
        std::sort(repo_roots.begin(), repo_roots.end(),
                  [](const RepoRootEntry& a, const RepoRootEntry& b) {
                      if (a.root.size() != b.root.size()) return a.root.size() > b.root.size();
                      return a.root < b.root;
                  });
    mark("repo-roots");
    }
    /* Pairwise disjointness, verified once: in lexicographic order a containing
     * root precedes everything it contains, so checking adjacent pairs is
     * complete.  Discovery prunes nested repositories, so this holds; if a
     * ledger ever holds nested roots the path loop falls back to the exact
     * owner scan per probe. */
    bool roots_disjoint = true;
    {
        std::vector<const std::string*> sorted;
        sorted.reserve(repo_roots.size());
        for (const auto& r : repo_roots) sorted.push_back(&r.root);
        std::sort(sorted.begin(), sorted.end(),
                  [](const std::string* a, const std::string* b) { return *a < *b; });
        for (size_t i = 1; i < sorted.size(); ++i) {
            if (path_is_within(*sorted[i], *sorted[i - 1])) {
                roots_disjoint = false;
                break;
            }
        }
    }
    std::map<std::string, fs::path> root_by_uid;
    for (const auto& r : repo_roots) root_by_uid[r.uid] = r.root;

    /* Include/import references are streamed, never materialised: the full
     * workspace has ~630k of them and a RefRec is a few hundred bytes.  Only
     * the unresolved ones outlive their cursor, in a TEMP table that is
     * disk-backed (temp_store=FILE) and invisible to the content digest.
     * The name pass reads it grouped by stem. */
    exec_sql(db,
             "CREATE TEMP TABLE IF NOT EXISTS unresolved_refs("
             "ref_uid TEXT NOT NULL, repo_uid TEXT NOT NULL, target TEXT NOT NULL,"
             "file TEXT NOT NULL, line INTEGER NOT NULL, kind TEXT NOT NULL,"
             "language TEXT NOT NULL, stem TEXT NOT NULL);"
             "DELETE FROM unresolved_refs;"
             /* The name pass probes one stem at a time; without this index the
              * TEMP table is rescanned per name (measured: 73 minutes). */
             "CREATE INDEX IF NOT EXISTS temp.unresolved_refs_stem "
             "ON unresolved_refs(stem);");

    /* Build evidence is discovered once per run from existing metadata. */
    std::map<std::string, RepoBuild> build_evidence;
    std::map<std::string, std::string> name_to_repo;
    discover_build_evidence(st, db, repo_roots, build_evidence, name_to_repo);
    mark("build-evidence");

    using Build = PathBuildRow;
    std::vector<Build> builds;

    size_t refs_total = 0;
    size_t refs_resolved = 0;
    size_t refs_unresolved = 0;
    constexpr size_t kBaseDirCacheCap = 50000;
    /* Per-worker file-lookup cache total (hits+misses).  Each kept entry holds
     * its key and a FileRec, so the total is the memory bound and it is split
     * across the workers.  CYBER_WS_LOOKUP_CAP_TOTAL is the measurement knob. */
    const size_t kLookupCacheCap =
        static_cast<size_t>(env_u64("CYBER_WS_LOOKUP_CAP_TOTAL", 20000));

    /* Evidence-first path resolution.  References are read in cursor order and
     * resolved by a worker pool (or inline with no workers); the ledger thread
     * writes each chunk's outcomes in that same order.  The unresolved row is
     * copied to the TEMP table above. */
    uint64_t path_write_ns = 0;
    uint64_t dec_hits = 0;
    uint64_t dec_misses = 0;
    /* Per-worker decision memo budget.  A cached PathOutcome keeps its row
     * strings alive, so the cap is a memory bound, not just a hit-rate knob:
     * 32768 entries per worker is tens of MiB per worker and the measured
     * path-loop RSS peak.  The budget is split across workers so the memo's
     * total size does not grow with the core count.
     * CYBER_WS_DECISION_CAP_TOTAL is the measurement knob. */
    const size_t decision_total =
        static_cast<size_t>(env_u64("CYBER_WS_DECISION_CAP_TOTAL", 65536));
    const auto decision_cap_for = [decision_total](size_t workers) {
        const size_t n = workers == 0 ? 1 : workers;
        return std::max<size_t>(512, decision_total / n);
    };
    {
        const size_t ref_workers = path_worker_count(env_u64("CYBER_WS_REF_WORKERS", 0));
        const size_t ref_batch =
            std::max<size_t>(1, static_cast<size_t>(env_u64("CYBER_WS_REF_BATCH", 512)));
        std::unique_ptr<PathPool> pool;
        if (ref_workers > 0) {
            pool = std::make_unique<PathPool>(
                ref_workers, std::max<size_t>(2, ref_workers + 2), root_by_uid, repo_roots,
                files_index, build_evidence, roots_disjoint,
                std::max<size_t>(512, kBaseDirCacheCap / (ref_workers + 1)),
                decision_cap_for(ref_workers),
                std::max<size_t>(2048, kLookupCacheCap / (ref_workers + 1)));
        }
        PathWorkerCtx serial_ctx;
        serial_ctx.base_cap = kBaseDirCacheCap;
        serial_ctx.decision_cap = decision_cap_for(1);
        PathOutcome out;
        std::vector<RefRec> chunk;
        chunk.reserve(ref_batch);
        std::vector<PathOutcome> outs;
        const auto write = [&](PathOutcome& o) {
            const auto t = std::chrono::steady_clock::now();
            write_path_outcome(stmts, o, refs_resolved, refs_unresolved, builds);
            path_write_ns += ns_since(t);
        };
        auto flush_chunk = [&]() {
            if (chunk.empty()) return;
            if (pool) {
                pool->submit(std::move(chunk));
                chunk = std::vector<RefRec>{};
                chunk.reserve(ref_batch);
                /* Opportunistic in-order drain: the writer persists a finished
                 * chunk while the workers resolve the next ones. */
                while (pool->try_take(outs)) {
                    for (auto& o : outs) write(o);
                }
            } else {
                for (auto& r : chunk) {
                    out = PathOutcome{};
                    resolve_one_ref(r, root_by_uid, repo_roots, files_index, build_evidence,
                                    roots_disjoint, serial_ctx, out);
                    write(out);
                }
                chunk.clear();
            }
        };
        /* One transaction for the whole path pass: every row is derived and the
         * `resolved` flag is only written after the pass completes, so a crash
         * replays exactly as it did with per-row commits - without paying a
         * commit per edge/proposal/unresolved row. */
        exec_sql(db, "BEGIN");
        try {
            Stmt refs_cur = prepare(db,
                                    warm ? "SELECT symbol_uid,repo_uid,qname,file,line,kind,language "
                                           "FROM symbols WHERE kind IN ('include','import') "
                                           "AND symbol_uid IN (SELECT ref_uid FROM dirty_refs) "
                                           "ORDER BY symbol_uid"
                                         : "SELECT symbol_uid,repo_uid,qname,file,line,kind,language "
                                           "FROM symbols WHERE kind IN ('include','import') "
                                           "ORDER BY symbol_uid");
            while (SqliteApi::get().step(refs_cur.get()) == SQLITE_ROW) {
                RefRec r{col_text(refs_cur.get(), 0), col_text(refs_cur.get(), 1),
                         col_text(refs_cur.get(), 2), col_text(refs_cur.get(), 3),
                         static_cast<uint32_t>(SqliteApi::get().column_int(refs_cur.get(), 4)),
                         col_text(refs_cur.get(), 5), col_text(refs_cur.get(), 6)};
                ++refs_total;
                if (over_time(st.start, st.lim->max_seconds)) {
                    record_nodata(stmts, "run", "resolution", "max-seconds");
                    resolution_cut = true;
                    break;
                }
                chunk.push_back(std::move(r));
                if (chunk.size() >= ref_batch) flush_chunk();
            }
            flush_chunk();
            if (pool) {
                /* Everything submitted before the cut is still written, in
                 * order: the serial pass had already processed exactly those
                 * rows. */
                while (pool->pending() != 0) {
                    outs = pool->take();
                    for (auto& o : outs) write(o);
                }
            }
            exec_sql(db, "COMMIT");
        } catch (...) {
            exec_sql(db, "ROLLBACK");
            throw;
        }
        if (pool) {
            const auto ds = pool->decision_stats();
            dec_hits = ds.first;
            dec_misses = ds.second;
        } else {
            dec_hits = serial_ctx.dec_hits;
            dec_misses = serial_ctx.dec_misses;
        }
    } /* refs cursor scope */
    mark("path-loop");
    if (profile) {
        std::fprintf(stderr, "[ws-profile] path-write=%llums\n",
                     static_cast<unsigned long long>(path_write_ns / 1000000ull));
        std::fprintf(stderr, "[ws-profile] decision-memo hits=%llu misses=%llu\n",
                     static_cast<unsigned long long>(dec_hits),
                     static_cast<unsigned long long>(dec_misses));
    }
    if (profile) {
        std::fprintf(stderr, "[ws-profile] refs=%zu path-resolved=%zu unresolved=%zu\n",
                     refs_total, refs_resolved, refs_unresolved);
    }
    /* The file index serves only the path loop.  Release it before the
     * declaration pass so the two phases' peaks can never add. */
    files_index = FileIndex{};

    /* A path pass cut by the deadline leaves the derived rows partial.  Do not
     * start the name/LSP/promotion phases on that input: resolved=0 already
     * says the next run replays, and the scan below would spend seconds on a
     * result that is thrown away. */
    if (!resolution_cut && over_time(st.start, st.lim->max_seconds)) {
        record_nodata(db, "run", "resolution", "max-seconds");
        resolution_cut = true;
    }
    if (resolution_cut) {
        mark("cut-after-path");
        meta_put(db, "resolved", "0");
        return;
    }

    /* Name-based resolution through the confidence lattice.  Declarations are
     * streamed and kept only for names that some reference actually asks for. */
    std::vector<std::string> wanted_names;
    std::unordered_set<std::string_view> wanted;
    {
        Stmt s = prepare(db, "SELECT DISTINCT stem FROM unresolved_refs WHERE stem<>''");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            wanted_names.push_back(col_text(s.get(), 0));
        }
        wanted.reserve(wanted_names.size() * 2);
        for (const auto& n : wanted_names) wanted.insert(n);
    }

    std::unordered_map<std::string, std::vector<DeclLite>> decls_by_name;
    {
        /* No ORDER BY: on the real ledger the symbol_uid index turns this
         * into 2.6M random table lookups (measured: 100s).  A plain scan is
         * sequential; the cursor order is restored per kept bucket below. */
        Stmt s = prepare(db,
                         "SELECT symbol_uid,repo_uid,unit_id,language,usr,qname,kind,file,line "
                         "FROM symbols WHERE kind NOT IN ('include','import','module')");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            /* The qname decides membership, so it is read first: a symbol no
             * reference asks for is skipped before eight string copies.  The
             * comparison is a view - the scan touches every symbol and must
             * not allocate a name for each one. */
            const std::string qname = col_text(s.get(), 5);
            const std::string_view sn = simple_name_view(qname);
            if (wanted.count(sn) == 0) continue;
            DeclLite d{col_text(s.get(), 0), col_text(s.get(), 1), col_text(s.get(), 2),
                       col_text(s.get(), 3), col_text(s.get(), 4), qname,
                       col_text(s.get(), 6), col_text(s.get(), 7),
                       static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 8))};
            decls_by_name[std::string(sn)].push_back(std::move(d));
        }
    }
    /* The name loop was written against the cursor's symbol_uid order (it also
     * decides which decls survive the kMaxDecls cut).  Sorting every kept
     * bucket by uid (byte-wise, the same comparison SQLite's BINARY collation
     * uses) restores that order exactly after the unordered scan. */
    for (auto& kv : decls_by_name) {
        std::sort(kv.second.begin(), kv.second.end(),
                  [](const DeclLite& a, const DeclLite& b) { return a.uid < b.uid; });
    }
    mark("decl-scan");
    if (profile) {
        size_t decl_total = 0;
        for (const auto& kv : decls_by_name) decl_total += kv.second.size();
        std::fprintf(stderr, "[ws-profile] wanted-names=%zu decl-names=%zu decls-kept=%zu\n",
                     wanted.size(), decls_by_name.size(), decl_total);
    }

    std::vector<std::string> names;
    {
        /* In warm mode unresolved_refs holds only dirty references, so the
         * plain distinct-stem query is already the closure: every row in it
         * belongs to a reference that was re-resolved. */
        Stmt s = prepare(db,
                         "SELECT DISTINCT stem FROM unresolved_refs WHERE stem<>'' "
                         "ORDER BY stem");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            names.push_back(col_text(s.get(), 0));
        }
    }

    /* One resolver is built per name, so a repeated build edge would be copied
     * once per name for no effect.  The resolver folds them order-
     * independently, so deduplicating here cannot change a decision. */
    std::sort(builds.begin(), builds.end(), [](const Build& a, const Build& b) {
        if (a.from != b.from) return a.from < b.from;
        if (a.to != b.to) return a.to < b.to;
        return a.evidence < b.evidence;
    });
    builds.erase(std::unique(builds.begin(), builds.end(),
                             [](const Build& a, const Build& b) {
                                 return a.from == b.from && a.to == b.to &&
                                        a.evidence == b.evidence;
                             }),
                 builds.end());

    size_t name_seq = 0;
    /* Every edge/proposal/NODATA row below is derived and only becomes
     * authoritative when `resolved` is written at the end of the pass, so one
     * batched write set replaces one WAL commit per row. */
    WriteBatch name_batch(db, "w13_name_loop");
    /* Parallel name pass: the writer owns the connection (it reads each
     * name's references from the TEMP table and replays outcomes in submit
     * order), the workers run only resolve_name_job.  CYBER_WS_NAME_WORKERS=1
     * selects the serial loop as the matched control. */
    std::unique_ptr<NamePool> name_pool;
    {
        const size_t name_workers = name_worker_count(env_u64("CYBER_WS_NAME_WORKERS", 0));
        if (name_workers > 0) {
            name_pool = std::make_unique<NamePool>(
                name_workers, std::max<size_t>(4, name_workers * 4), builds);
        }
    }
    meta_put(db, "index:timing:name-workers",
             name_pool != nullptr ? std::to_string(name_pool->workers()) : std::string("0"));
    uint64_t name_submitted = 0;
    auto write_name_outcome = [&](NameOutcome& o) {
        if (o.error) std::rethrow_exception(o.error);
        for (const auto& n : o.nodata) record_nodata(stmts, n.scope, n.key, n.reason);
        for (const auto& e : o.edges) {
            insert_edge(stmts, e.from, e.to, e.relation, e.confidence, e.evidence);
        }
        for (const auto& p : o.proposals) {
            insert_proposal(stmts, p.ref_uid, p.name, p.candidates, p.confidence, p.reason);
        }
    };
    const std::vector<DeclLite> no_decls;
    for (const auto& name : names) {
        /* One resolver is built and destroyed per name: return the arenas it
         * leaves behind every few names instead of only at the end of the
         * pass.  malloc_trim walks the heap, so trimming every 8 names was
         * thousands of walks per pass; every 256 keeps the high-water mark
         * bounded (measured below) at a fraction of the cost. */
        if ((++name_seq & 255u) == 0) release_free_memory();
        if (over_time(st.start, st.lim->max_seconds)) {
            record_nodata(stmts, "run", "resolution", "max-seconds");
            resolution_cut = true;
            break;
        }
        auto dit = decls_by_name.find(name);
        const std::vector<DeclLite>* decls =
            (dit == decls_by_name.end() || dit->second.empty()) ? &no_decls : &dit->second;
        if (!decls->empty() && decls->size() > kMaxDecls) {
            dit->second.resize(kMaxDecls);
            decls = &dit->second;
        }
        /* Refs for this stem come from the TEMP table, at most kMaxRefs kept:
         * the count is what the NODATA row reports, the rows are the input. */
        std::vector<RefRec> rlist;
        size_t refs_for_name = 0;
        if (!decls->empty()) {
            sqlite3_stmt* q = stmts.take(
                "SELECT ref_uid,file,line FROM unresolved_refs WHERE stem=? "
                "ORDER BY ref_uid");
            bind_text(q, 1, name);
            while (SqliteApi::get().step(q) == SQLITE_ROW) {
                ++refs_for_name;
                if (rlist.size() < kMaxRefs) {
                    rlist.push_back({col_text(q, 0), std::string{}, name, col_text(q, 1),
                                     static_cast<uint32_t>(SqliteApi::get().column_int(q, 2)),
                                     std::string{}, std::string{}});
                }
            }
            SqliteApi::get().reset(q);
        }
        if (name_pool) {
            NameJob job;
            job.seq = name_submitted++;
            job.name = name;
            job.decls = decls;
            job.refs = std::move(rlist);
            job.refs_for_name = refs_for_name;
            name_pool->submit(std::move(job));
            /* Opportunistic in-order drain: finished names are persisted
             * while the workers resolve the next ones. */
            NameOutcome o;
            while (name_pool->try_take(o)) write_name_outcome(o);
            continue;
        }
        if (decls->empty()) {
            record_nodata(stmts, "ref", name, "no-declaration");
            continue;
        }
        const size_t ref_count = rlist.size();
        if (refs_for_name > kMaxRefs) {
            record_nodata(stmts, "ref", name,
                          "too-many-refs:" + std::to_string(refs_for_name));
        }

        kg::CrossRepoResolver resolver;
        for (const auto& d : *decls) {
            kg::SymbolDecl sd;
            sd.symbol_uid = d.uid;
            sd.repo_uid = d.repo;
            sd.unit_id = d.unit;
            sd.language = d.language;
            sd.usr = d.usr;
            sd.qname = d.qname;
            sd.signature_sha256 = "";
            sd.file = d.file;
            sd.line = d.line;
            resolver.add_decl(std::move(sd));
        }
        for (size_t i = 0; i < ref_count; ++i) {
            kg::SymbolRef sr;
            sr.from_uid = rlist[i].uid;
            sr.name = name;
            sr.file = rlist[i].file;
            sr.line = rlist[i].line;
            resolver.add_ref(std::move(sr));
        }
        /* Build edges are consulted only for a reference whose origin symbol
         * is one of the declarations.  When no reference in this group has
         * one (the usual case for include/import rows, which are not
         * declaration kinds), copying the whole build graph into the resolver
         * cannot change a decision. */
        bool ref_has_decl = false;
        {
            std::unordered_set<std::string> decl_uids;
            decl_uids.reserve(decls->size());
            for (const auto& d : *decls) decl_uids.insert(d.uid);
            for (size_t i = 0; i < ref_count; ++i) {
                if (decl_uids.count(rlist[i].uid) != 0) {
                    ref_has_decl = true;
                    break;
                }
            }
        }
        if (ref_has_decl) {
            for (const auto& b : builds) {
                resolver.add_build_edge(b.from, b.to, b.evidence);
            }
        }

        const kg::ResolutionResult rr = resolver.resolve();
        for (const auto& e : rr.edges) {
            insert_edge(stmts, e.from_uid, e.to_uid, e.relation,
                        std::string(kg::confidence_name(e.confidence)), e.evidence);
        }
        for (const auto& p : rr.proposals) {
            std::string cands;
            for (size_t i = 0; i < p.candidate_uids.size(); ++i) {
                if (i != 0) cands.push_back(',');
                cands += p.candidate_uids[i];
            }
            std::string reason;
            if (p.max_confidence == kg::Confidence::Low) {
                reason = "unique-name-in-declared-dependency";
            } else if (p.candidate_uids.size() > 1) {
                reason = "ambiguous-candidates";
            } else {
                reason = "no-evidence";
            }
            insert_proposal(stmts, p.ref.from_uid, p.ref.name, cands,
                            std::string(kg::confidence_name(p.max_confidence)), reason);
        }
    }
    if (name_pool) {
        /* Everything submitted before the cut is still written, in order: the
         * serial loop had already resolved exactly those names. */
        while (name_pool->pending() != 0) {
            NameOutcome o = name_pool->take();
            write_name_outcome(o);
        }
        name_pool.reset();
    }
    name_batch.commit();
    mark("name-loop");
    if (profile) std::fprintf(stderr, "[ws-profile] names=%zu\n", names.size());
    /* The declaration and name tables are dead after the loop.  Release them
     * before the LSP and promotion passes so phase peaks cannot add. */
    decls_by_name.clear();
    decls_by_name.rehash(0);
    wanted.clear();
    wanted.rehash(0);
    wanted_names.clear();
    wanted_names.shrink_to_fit();
    names.clear();
    names.shrink_to_fit();
    builds.clear();
    builds.shrink_to_fit();
    release_free_memory();

    /* Semantic function-to-function edges from a bounded clangd pool.  Runs
     * last so it consumes only the remaining run budget and cannot starve
     * path/name resolution.  A run already past its deadline does not start
     * it: the phase would be cut before it produced a usable pass. */
    if (over_time(st.start, st.lim->max_seconds)) {
        record_nodata(db, "run", "lsp", "max-seconds");
        resolution_cut = true;
    } else {
        run_lsp_semantic_edges(st, db, repo_roots);
    }
    mark("lsp");

    /* R21 U05/U06: evidence-gated promotion of the proposal queue.  Runs
     * after the LSP pass so semantic evidence can participate.  A cut pass
     * does not start it. */
    if (!resolution_cut && !over_time(st.start, st.lim->max_seconds)) {
        promote_proposals(st, db, root_by_uid, build_evidence, 0, warm);
    } else if (!resolution_cut) {
        record_nodata(db, "run", "promotion", "max-seconds");
        resolution_cut = true;
    }
    mark("promote");

    {
        const std::string sql =
            "INSERT OR REPLACE INTO meta(key,value) VALUES('build_evidence:handled-refs','" +
            std::to_string(refs_resolved) + "')";
        exec_sql(db, sql.c_str());
    }
    exec_sql(db, (std::string("INSERT OR REPLACE INTO meta(key,value) VALUES('resolved','") +
                  (resolution_cut ? "0" : "1") + "')").c_str());
}

/* =========================================================== storage economics
 *
 * `workspace gc` / `workspace dedupe` operate on the workspace-index ledger.
 *
 * HONEST BOUND: the index stores metadata and content hashes, plus an
 * optional SYN-CHUNK-V2 payload store at `<db>.chunks` (MEM-05, enabled by
 * CYBER_WS_PAYLOAD_STORE=1 or by the directory already existing).  `dedupe`
 * reports the measured cross-repo duplicate mass (from the st_blocks recorded
 * per file at index time) and, with --apply, pins a SHA-bound receipt.  When a
 * chunk store is attached, `gc` sweeps its orphan chunks and `dedupe`
 * reconciles it with the persisted refcounts.  Neither command ever modifies
 * or deletes a source repository.
 */

/* Streaming SHA-256: the receipt's DB digest is taken over a 2.2 GB ledger,
 * so it is computed in 4 MiB reads instead of one allocation. */
struct Sha256Stream {
    uint32_t h[8];
    uint64_t total = 0;
    uint8_t  pending[64] = {};
    size_t   fill = 0;

    Sha256Stream() {
        h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
        h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
    }

    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void compress(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
            0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
            0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
            0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(p[4 * i]) << 24) |
                   (static_cast<uint32_t>(p[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(p[4 * i + 2]) << 8) |
                    static_cast<uint32_t>(p[4 * i + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const void* data, size_t len) {
        const auto* p = static_cast<const uint8_t*>(data);
        total += len;
        while (len != 0) {
            const size_t take = std::min<size_t>(sizeof(pending) - fill, len);
            std::memcpy(pending + fill, p, take);
            fill += take;
            p += take;
            len -= take;
            if (fill == sizeof(pending)) {
                compress(pending);
                fill = 0;
            }
        }
    }

    std::string hex() {
        const uint64_t bits = total * 8ull;
        const uint8_t pad = 0x80;
        update(&pad, 1);
        const uint8_t zero = 0;
        while (fill != 56) update(&zero, 1);
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) len_be[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
        update(len_be, sizeof len_be);
        static const char* kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (uint32_t v : h) {
            for (int s = 28; s >= 0; s -= 4) out.push_back(kHex[(v >> s) & 0xfu]);
        }
        return out;
    }
};

std::string file_sha256_streaming(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return {};
    Sha256Stream ctx;
    std::vector<char> buf(static_cast<size_t>(4ull * kMiB));
    while (ifs) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize n = ifs.gcount();
        if (n > 0) ctx.update(buf.data(), static_cast<size_t>(n));
    }
    if (ifs.bad()) return {};
    return ctx.hex();
}

uint64_t file_alloc_bytes(const std::string& path) {
    struct stat sb {};
    if (::stat(path.c_str(), &sb) != 0) return 0;
    return static_cast<uint64_t>(sb.st_blocks) * 512ull;
}

/* Allocated bytes of the DB and its SQLite sidecars (st_blocks, never size). */
uint64_t db_family_alloc_bytes(const std::string& path) {
    return file_alloc_bytes(path) + file_alloc_bytes(path + "-wal") +
           file_alloc_bytes(path + "-shm");
}

struct DbHandle {
    sqlite3* db = nullptr;
    ~DbHandle() {
        if (db != nullptr) SqliteApi::get().close_v2(db);
    }
};

/* Opens an existing workspace ledger read-write.  Refuses a path that does not
 * exist (never creates it).  A live writer or reader is caught by the
 * checkpoint / exclusive-transaction attempts in the callers; a leftover
 * `<db>-shm` from a closed read-only connection is not itself a lock. */
sqlite3* open_workspace_db_rw(const std::string& path, std::string& why) {
    const SqliteApi& api = SqliteApi::get();
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        why = "not an existing database file: " + path;
        return nullptr;
    }
    sqlite3* db = nullptr;
    if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX,
                    nullptr) != SQLITE_OK ||
        db == nullptr) {
        why = db != nullptr ? std::string(api.errmsg(db)) : std::string("open failed");
        if (db != nullptr) api.close_v2(db);
        return nullptr;
    }
    api.busy_timeout(db, 0);
    return db;
}

bool table_exists(sqlite3* db, const char* name) {
    Stmt s = prepare(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?");
    bind_text(s.get(), 1, name);
    return SqliteApi::get().step(s.get()) == SQLITE_ROW;
}

uint64_t scalar_u64(sqlite3* db, const char* sql) {
    Stmt s = prepare(db, sql);
    if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        return static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0));
    }
    return 0;
}

std::string meta_value(sqlite3* db, const std::string& key) {
    Stmt s = prepare(db, "SELECT value FROM meta WHERE key=?");
    bind_text(s.get(), 1, key);
    if (SqliteApi::get().step(s.get()) == SQLITE_ROW) return col_text(s.get(), 0);
    return {};
}

void meta_set(sqlite3* db, const std::string& key, const std::string& value) {
    Stmt s = prepare(db, "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)");
    bind_text(s.get(), 1, key);
    bind_text(s.get(), 2, value);
    step_done(s.get(), "meta set");
}

int exec_rc(sqlite3* db, const char* sql) {
    return SqliteApi::get().exec(db, sql, nullptr, nullptr, nullptr);
}

int checkpoint_truncate(sqlite3* db, bool* busy = nullptr) {
    int log_frames = 0;
    int checkpointed = 0;
    const auto ck_t0 = std::chrono::steady_clock::now();
    const int rc = SqliteApi::get().wal_checkpoint_v2(
        db, nullptr, SQLITE_CHECKPOINT_TRUNCATE, &log_frames, &checkpointed);
    if (env_u64("CYBER_WS_PROFILE", 0) != 0) {
        const auto ck_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - ck_t0)
                               .count();
        std::fprintf(stderr,
                     "[ws-profile] checkpoint=%lldms frames=%d checkpointed=%d rc=%d\n",
                     static_cast<long long>(ck_ms), log_frames, checkpointed, rc);
    }
    if (busy != nullptr) {
        /* A blocked checkpoint reports OK with *pnCkpt == -1, a hard failure
         * reports BUSY/LOCKED. */
        *busy = rc == SQLITE_BUSY || rc == SQLITE_LOCKED || checkpointed < 0;
    }
    return rc;
}

/* Takes the write lock without a busy wait.  Exclusive locking mode makes the
 * lock cover readers too (plain WAL writers coexist with readers), so an idle
 * open connection is refused, not just an active writer. */
bool begin_exclusive(sqlite3* db) {
    if (exec_rc(db, "PRAGMA locking_mode=EXCLUSIVE") != SQLITE_OK) return false;
    return exec_rc(db, "BEGIN EXCLUSIVE") == SQLITE_OK;
}

struct GcCounts {
    uint64_t files_no_repo = 0;
    uint64_t symbols_no_file = 0;
    uint64_t edges_missing_endpoint = 0;
    uint64_t proposals_ref_gone = 0;
    uint64_t total() const {
        return files_no_repo + symbols_no_file + edges_missing_endpoint + proposals_ref_gone;
    }
};

GcCounts count_gc_orphans(sqlite3* db) {
    GcCounts c;
    c.files_no_repo = scalar_u64(
        db, "SELECT COUNT(*) FROM files WHERE NOT EXISTS("
            "SELECT 1 FROM repos r WHERE r.repo_uid=files.repo_uid)");
    c.symbols_no_file = scalar_u64(
        db, "SELECT COUNT(*) FROM symbols WHERE NOT EXISTS("
            "SELECT 1 FROM files f WHERE f.repo_uid=symbols.repo_uid AND f.rel_path=symbols.file)");
    c.edges_missing_endpoint = scalar_u64(
        db, "SELECT COUNT(*) FROM edges WHERE NOT EXISTS("
            "SELECT 1 FROM symbols s WHERE s.symbol_uid=edges.from_uid) OR NOT EXISTS("
            "SELECT 1 FROM symbols s WHERE s.symbol_uid=edges.to_uid)");
    c.proposals_ref_gone = scalar_u64(
        db, "SELECT COUNT(*) FROM proposals WHERE NOT EXISTS("
            "SELECT 1 FROM symbols s WHERE s.symbol_uid=proposals.ref_uid)");
    return c;
}

uint64_t exec_delete(sqlite3* db, const char* sql) {
    if (exec_rc(db, sql) != SQLITE_OK) {
        throw SqlError(std::string("delete failed: ") + SqliteApi::get().errmsg(db));
    }
    return static_cast<uint64_t>(SqliteApi::get().changes(db));
}

struct DedupeSummary {
    uint64_t groups = 0;
    uint64_t file_rows = 0;
    uint64_t apparent_bytes = 0;
    uint64_t allocated_bytes = 0;          /* st_blocks recorded at index time */
    uint64_t reclaimable_apparent = 0;     /* one copy kept per group */
    uint64_t reclaimable_allocated = 0;    /* conservative: keep the largest copy */
    uint64_t max_group_rows = 0;
};

/* One streaming pass over files, grouped by SHA-256.  A group counts only when
 * it spans at least two repositories (a same-repo copy is not cross-repo mass). */
DedupeSummary summarize_duplicates(sqlite3* db) {
    DedupeSummary out;
    Stmt s = prepare(db, "SELECT sha256,repo_uid,size,alloc_bytes FROM files "
                         "WHERE sha256<>'' ORDER BY sha256, repo_uid");
    const SqliteApi& api = SqliteApi::get();
    std::string cur_sha;
    uint64_t rows = 0;
    uint64_t repos = 0;
    uint64_t group_size = 0;
    uint64_t group_alloc = 0;
    uint64_t group_max_alloc = 0;
    std::string last_repo;
    auto flush = [&]() {
        if (rows >= 2 && repos >= 2) {
            ++out.groups;
            out.file_rows += rows;
            out.apparent_bytes += group_size;
            out.allocated_bytes += group_alloc;
            out.reclaimable_apparent += group_size - (group_size / rows) ; /* (rows-1) equal copies */
            out.reclaimable_allocated += group_alloc - group_max_alloc;
            if (rows > out.max_group_rows) out.max_group_rows = rows;
        }
    };
    while (api.step(s.get()) == SQLITE_ROW) {
        const std::string sha = col_text(s.get(), 0);
        const std::string repo = col_text(s.get(), 1);
        const uint64_t size = static_cast<uint64_t>(api.column_int64(s.get(), 2));
        const uint64_t alloc = static_cast<uint64_t>(api.column_int64(s.get(), 3));
        if (sha != cur_sha) {
            flush();
            cur_sha = sha;
            rows = 0;
            repos = 0;
            group_size = 0;
            group_alloc = 0;
            group_max_alloc = 0;
            last_repo.clear();
        }
        ++rows;
        if (repo != last_repo) { ++repos; last_repo = repo; }
        group_size += size;
        group_alloc += alloc;
        if (alloc > group_max_alloc) group_max_alloc = alloc;
    }
    flush();
    return out;
}

/* ------------------------------------------------------------------ digest */

std::string compute_digest(sqlite3* db) {
    std::string buf;
    auto append = [&buf](const std::string& s) {
        buf += s;
        buf.push_back('\x1f');
    };

    {
        Stmt s = prepare(db,
                         "SELECT repo_uid,rel_path,size,mtime_ns,sha256,language,parse_state "
                         "FROM files ORDER BY repo_uid,rel_path");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            append(col_text(s.get(), 0));
            append(col_text(s.get(), 1));
            append(std::to_string(SqliteApi::get().column_int64(s.get(), 2)));
            append(std::to_string(SqliteApi::get().column_int64(s.get(), 3)));
            append(col_text(s.get(), 4));
            append(col_text(s.get(), 5));
            append(col_text(s.get(), 6));
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT symbol_uid,repo_uid,language,usr,qname,kind,file,line,"
                         "signature_sha,signature_json,signature_digest_v2,signature_version "
                         "FROM symbols ORDER BY symbol_uid");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            for (int c = 0; c < 12; ++c) {
                if (c == 7 || c == 11) append(std::to_string(SqliteApi::get().column_int64(s.get(), c)));
                else append(col_text(s.get(), c));
            }
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT from_uid,to_uid,relation,confidence,evidence FROM edges "
                         "ORDER BY from_uid,to_uid,relation");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            for (int c = 0; c < 5; ++c) append(col_text(s.get(), c));
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT ref_uid,name,candidate_uids,confidence FROM proposals "
                         "ORDER BY ref_uid,name,candidate_uids");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            for (int c = 0; c < 4; ++c) append(col_text(s.get(), c));
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT ref_uid,name,chosen_uid,producer,confidence,evidence,"
                         "evidence_sha,source_generation,candidate_count,candidates "
                         "FROM promotions ORDER BY ref_uid,name,chosen_uid");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            for (int c = 0; c < 10; ++c) append(col_text(s.get(), c));
        }
    }
    {
        Stmt s = prepare(db, "SELECT scope,key,reason FROM nodata ORDER BY scope,key,reason");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            for (int c = 0; c < 3; ++c) append(col_text(s.get(), c));
        }
    }
    {
        Stmt s = prepare(db,
                         "SELECT repo_uid,rel_path,kind,span_offset,span_length,line,value_sha256 "
                         "FROM secret_findings "
                         "ORDER BY repo_uid,rel_path,kind,span_offset,span_length");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            append(col_text(s.get(), 0));
            append(col_text(s.get(), 1));
            append(col_text(s.get(), 2));
            append(std::to_string(SqliteApi::get().column_int64(s.get(), 3)));
            append(std::to_string(SqliteApi::get().column_int64(s.get(), 4)));
            append(std::to_string(SqliteApi::get().column_int64(s.get(), 5)));
            append(col_text(s.get(), 6));
        }
    }
    return cyber::core::sha256_hex(std::string_view(buf));
}

} // namespace

namespace {

json::Value json_string(std::string v) {
    json::Value out;
    out.kind = json::Value::Kind::String;
    out.text = std::move(v);
    return out;
}

json::Value json_bool(bool v) {
    json::Value out;
    out.kind = json::Value::Kind::Bool;
    out.boolean = v;
    return out;
}

json::Value json_u64(uint64_t v) {
    json::Value out;
    out.kind = json::Value::Kind::Number;
    out.number = static_cast<double>(v);
    out.literal = std::to_string(v);
    return out;
}

json::Value json_strings(const std::vector<std::string>& values) {
    json::Value out;
    out.kind = json::Value::Kind::Array;
    for (const std::string& v : values) out.items.push_back(json_string(v));
    return out;
}

} // namespace

std::string SymbolSignature::to_json() const {
    json::Value root;
    root.kind = json::Value::Kind::Object;
    auto add = [&root](std::string key, json::Value value) {
        root.fields.emplace_back(std::move(key), std::move(value));
    };
    add("version", json_u64(version));
    add("return_type", json_string(return_type));
    add("param_types", json_strings(param_types));
    add("is_const", json_bool(is_const));
    add("is_noexcept", json_bool(is_noexcept));
    add("qualifiers", json_string(qualifiers));
    add("contract_id", json_string(contract_id));
    add("abi_fingerprint", json_u64(abi_fingerprint));
    add("type_size", json_u64(type_size));
    std::string out;
    if (!json::serialize(root, &out)) return {};
    return out;
}

bool SymbolSignature::from_json(std::string_view text, SymbolSignature& out) {
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok || parsed.value.kind != json::Value::Kind::Object) return false;
    const json::Value& root = parsed.value;
    int64_t version = 0;
    if (!json::read_int64(root, "version", &version) || version < 0) return false;
    SymbolSignature tmp;
    tmp.version = static_cast<uint32_t>(version);
    if (!json::read_string(root, "return_type", &tmp.return_type)) return false;
    if (!json::read_strings(root, "param_types", &tmp.param_types)) return false;
    if (!json::read_bool(root, "is_const", &tmp.is_const)) return false;
    if (!json::read_bool(root, "is_noexcept", &tmp.is_noexcept)) return false;
    if (!json::read_string(root, "qualifiers", &tmp.qualifiers)) return false;
    if (!json::read_string(root, "contract_id", &tmp.contract_id)) return false;
    if (!json::read_uint64(root, "abi_fingerprint", &tmp.abi_fingerprint)) return false;
    if (!json::read_uint64(root, "type_size", &tmp.type_size)) return false;
    out = std::move(tmp);
    return true;
}

std::string SymbolSignature::digest_v2() const {
    const std::string material = "signature-v2|" + to_json();
    return "sigv2:" + cyber::core::sha256_hex(std::string_view(material));
}

/* ================================================= semantic embedding (MODEL) */

std::vector<float> semantic_embed(std::string_view text, size_t dim) {
    std::vector<float> v(dim, 0.0f);
    if (dim == 0) return v;
    const std::vector<std::string> toks = tokenize(text);
    for (const auto& t : toks) {
        embed_token(v, t, 1.0f + std::log(1.0f + static_cast<float>(t.size())));
    }
    for (size_t i = 1; i < toks.size(); ++i) {
        const std::string bigram = toks[i - 1] + "\x1f" + toks[i];
        embed_token(v, bigram, 0.5f);
    }
    double norm = 0.0;
    for (const float x : v) norm += static_cast<double>(x) * x;
    if (norm > 0.0) {
        const float inv = static_cast<float>(1.0 / std::sqrt(norm));
        for (float& x : v) x *= inv;
    }
    return v;
}

/* =============================================== completeness public entry */

WorkspaceCompleteness compute_workspace_completeness(const std::string& db_path) {
    const SqliteApi& api = SqliteApi::get();
    sqlite3* h = nullptr;
    if (api.open_v2(db_path.c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        h == nullptr) {
        if (h != nullptr) api.close_v2(h);
        return {};
    }
    WorkspaceCompleteness out = compute_completeness(h);
    api.close_v2(h);
    return out;
}

std::string render_completeness_table(const WorkspaceCompleteness& c) {
    return completeness_table(c);
}

/* ============================================ sharded repository ingest ====
 *
 * EXPERIMENT, opt-in with CYBER_WS_SHARDED=1 (CYBER_WS_SHARDS selects the
 * group count, 2..4, default 2).  The repository walk is CPU-parallel on the
 * parse side, but a ledger has exactly one writer, so the writer serialises
 * the run.  This prototype gives S writer groups a private SQLite staging
 * ledger each, walks disjoint repository subsets on them in parallel
 * (round-robin over the cheap-first order), then merges the staging ledgers
 * into the final one before resolution.
 *
 * Scope: cold bulk-load only (no prior file/symbol rows), no payload store
 * and no file/byte caps, so a per-shard budget cannot multiply the run's.
 * The merged ledger is identical to the serial one because repository
 * identity is a content hash of (dev, ino, root), symbol identity is
 * repository-scoped, and every other table is keyed by content.  The one
 * order-dependent decision - which copy of an exact-duplicate repository
 * owns the rows - is the first repository in walk order, so each shard
 * records its walk rank and the merge keeps the lowest rank and purges the
 * rest exactly as repo_end() would have.
 */

constexpr uint64_t kShardCacheDefaultMiB = 16;

void remove_shard_files(const fs::path& p) {
    std::error_code ec;
    fs::remove(p, ec);
    fs::remove(fs::path(p.string() + "-wal"), ec);
    fs::remove(fs::path(p.string() + "-shm"), ec);
}

sqlite3* open_shard_db(const fs::path& path, uint64_t cache_mib) {
    const SqliteApi& api = SqliteApi::get();
    sqlite3* db = nullptr;
    const int rc = api.open_v2(path.string().c_str(), &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                              nullptr);
    if (rc != SQLITE_OK || db == nullptr) {
        const std::string msg = db != nullptr ? std::string(api.errmsg(db))
                                             : std::string("sqlite3_open_v2 failed");
        if (db != nullptr) api.close_v2(db);
        throw SqlError("shard open failed: " + msg);
    }
    api.busy_timeout(db, 5000);
    const std::string pragmas =
        std::string("PRAGMA journal_mode=WAL;") +
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA temp_store=FILE;"
        "PRAGMA wal_autocheckpoint=0;"
        "PRAGMA cache_size=-" + std::to_string(cache_mib * 1024ull) + ";";
    exec_sql(db, pragmas.c_str());
    exec_sql(db, kSchema);
    return db;
}

std::string sql_quote(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (const char c : s) {
        if (c == '\'') out.push_back('\'');
        out.push_back(c);
    }
    return out;
}

void meta_del(sqlite3* db, const std::string& key) {
    Stmt s = prepare(db, "DELETE FROM meta WHERE key=?");
    bind_text(s.get(), 1, key);
    step_done(s.get(), "meta delete");
}

/* The repository fingerprint repo_end() folds: sorted (rel, sha, size) parts
 * under one version tag.  Recomputed from the merged file rows so a duplicate
 * split across shards is still recognised. */
std::string repo_fingerprint_of(sqlite3* db, const std::string& uid) {
    Stmt s = prepare(db, "SELECT rel_path,sha256,size FROM files WHERE repo_uid=?");
    bind_text(s.get(), 1, uid);
    std::vector<std::string> parts;
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
        parts.push_back(col_text(s.get(), 0) + '\x1f' + col_text(s.get(), 1) + '\x1f' +
                        std::to_string(SqliteApi::get().column_int64(s.get(), 2)));
    }
    if (parts.empty()) return {};
    std::sort(parts.begin(), parts.end());
    std::string buf = "repo-fingerprint-v1";
    for (const auto& part : parts) {
        buf.push_back('\n');
        buf += part;
    }
    return cyber::core::sha256_hex(buf);
}

struct ShardMergeStats {
    uint64_t merge_ns      = 0;
    size_t   duplicates    = 0;
    uint64_t duplicate_files = 0;
};

/* Copies every staging ledger into `db` and reconciles exact duplicates that
 * were split across shards.  The caller owns the shard files. */
ShardMergeStats merge_shards(sqlite3* db, const std::vector<fs::path>& shard_paths,
                             bool symbol_stage) {
    const auto t0 = std::chrono::steady_clock::now();
    ShardMergeStats out;
    for (size_t i = 0; i < shard_paths.size(); ++i) {
        const std::string sql = "ATTACH DATABASE '" + sql_quote(shard_paths[i].string()) +
                               "' AS shard" + std::to_string(i);
        exec_sql(db, sql.c_str());
    }
    exec_sql(db, "BEGIN");
    for (size_t i = 0; i < shard_paths.size(); ++i) {
        const std::string a = "shard" + std::to_string(i);
        const std::string copy =
            "INSERT OR IGNORE INTO repos SELECT * FROM " + a + ".repos;" +
            "INSERT OR IGNORE INTO files SELECT * FROM " + a + ".files;" +
            (symbol_stage
                 ? "INSERT INTO symbols_load(" + std::string(kSymbolColumnList) + ") SELECT " +
                       kSymbolColumnList + " FROM " + a + ".symbols_load ORDER BY rowid;"
                 : "INSERT OR IGNORE INTO symbols SELECT * FROM " + a + ".symbols;") +
            "INSERT OR IGNORE INTO nodata SELECT * FROM " + a + ".nodata;" +
            "INSERT OR IGNORE INTO secret_findings SELECT * FROM " + a + ".secret_findings;" +
            "INSERT OR IGNORE INTO meta SELECT * FROM " + a + ".meta;";
        exec_sql(db, copy.c_str());
    }
    exec_sql(db, "COMMIT");
    for (size_t i = 0; i < shard_paths.size(); ++i) {
        exec_sql(db, ("DETACH DATABASE shard" + std::to_string(i)).c_str());
    }

    /* Exact duplicates split across shards: the serial writer keeps the copy
     * that comes first in walk order and rolls the later body back.  Rank was
     * recorded by each shard, the fingerprint is recomputed from the merged
     * rows, and the losing copies are purged here. */
    std::map<std::string, std::vector<std::pair<uint64_t, std::string>>> groups;
    {
        Stmt s = prepare(db, "SELECT repo_uid FROM repos WHERE indexed_ns>0");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string uid = col_text(s.get(), 0);
            const std::string rank_text = meta_get(db, "shard:rank:" + uid);
            const uint64_t rank =
                rank_text.empty()
                    ? ~0ull
                    : static_cast<uint64_t>(std::strtoull(rank_text.c_str(), nullptr, 10));
            const std::string fp = repo_fingerprint_of(db, uid);
            if (!fp.empty()) groups[fp].emplace_back(rank, uid);
        }
    }
    exec_sql(db, "BEGIN");
    for (auto& [fp, v] : groups) {
        if (v.size() < 2) continue;
        std::sort(v.begin(), v.end());
        const std::string owner = v.front().second;
        for (size_t k = 1; k < v.size(); ++k) {
            const std::string uid = v[k].second;
            {
                Stmt c = prepare(db, "SELECT COUNT(*) FROM files WHERE repo_uid=?");
                bind_text(c.get(), 1, uid);
                if (SqliteApi::get().step(c.get()) == SQLITE_ROW) {
                    out.duplicate_files +=
                        static_cast<uint64_t>(SqliteApi::get().column_int64(c.get(), 0));
                }
            }
            purge_repo_rows(db, uid);
            if (symbol_stage) {
                /* The body's symbols are still in the staging heap: the final
                 * fold happens after this merge, so they must be dropped here
                 * or the rolled-back repository would reappear. */
                Stmt d = prepare(db, "DELETE FROM symbols_load WHERE repo_uid=?");
                bind_text(d.get(), 1, uid);
                step_done(d.get(), "duplicate staged-symbol purge");
            }
            {
                Stmt d = prepare(db, "DELETE FROM nodata WHERE scope='repo' AND key=?");
                bind_text(d.get(), 1, uid);
                step_done(d.get(), "duplicate nodata purge");
            }
            {
                Stmt u = prepare(db, "UPDATE repos SET state='duplicate', indexed_ns=0, "
                                     "duplicate_of_repo_uid=? WHERE repo_uid=?");
                bind_text(u.get(), 1, owner);
                bind_text(u.get(), 2, uid);
                step_done(u.get(), "duplicate repo row");
            }
            record_nodata(db, "repo", uid, "duplicate-of:" + owner);
            ++out.duplicates;
        }
        meta_del(db, "repo:fingerprint:" + fp);
        meta_put(db, "repo:fingerprint:" + fp, owner);
    }
    exec_sql(db, "COMMIT");
    exec_sql(db, "DELETE FROM meta WHERE key LIKE 'shard:rank:%'");
    out.merge_ns = ns_since(t0);
    return out;
}

struct ShardedRunStats {
    size_t   shards          = 0;
    size_t   parse_workers   = 0;
    uint64_t loop_ns         = 0;
    uint64_t merge_ns        = 0;
    size_t   duplicates      = 0;
    uint64_t duplicate_files = 0;
    bool     truncated       = false;
};

/* Runs the serial repository loop on S private staging ledgers (round-robin
 * over the sorted repository list), merges them, and folds their counters
 * back into `st`.  Returns without touching the main ledger when the run is
 * not eligible. */
ShardedRunStats run_sharded_repos(RunState& st, const fs::path& db_path,
                                  const std::vector<fs::path>& repo_roots, bool prune,
                                  uint64_t repo_file_budget, const IndexLimits& limits,
                                  size_t shards_wanted) {
    const size_t nshards = std::min<size_t>(std::max<size_t>(shards_wanted, 2), 4);
    ShardedRunStats out;
    out.shards = nshards;
    std::vector<fs::path> shard_paths;
    for (size_t i = 0; i < nshards; ++i) {
        shard_paths.emplace_back(db_path.string() + ".shard" + std::to_string(i));
    }
    std::vector<sqlite3*> shard_dbs(nshards, nullptr);
    try {
        const uint64_t cache_mib = env_u64("CYBER_WS_SHARD_CACHE_MIB", kShardCacheDefaultMiB);
        for (size_t i = 0; i < nshards; ++i) {
            remove_shard_files(shard_paths[i]);
            shard_dbs[i] = open_shard_db(shard_paths[i], cache_mib);
        }

        std::vector<IndexResult> results(nshards);
        std::vector<std::unique_ptr<RunState>> states;
        states.reserve(nshards);
        for (size_t i = 0; i < nshards; ++i) {
            auto sx = std::make_unique<RunState>();
            sx->db = shard_dbs[i];
            sx->lim = &limits;
            sx->res = &results[i];
            sx->start = st.start;
            sx->batch_rows = st.batch_rows;
            sx->bulk_load = true;
            if (st.symbol_stage) {
                exec_sql(shard_dbs[i], kSymbolStageCreate);
                sx->symbol_stage = true;
            }
            states.push_back(std::move(sx));
        }

        /* Split the parse pool (and its CPU pin list) across the shards; the
         * total worker count stays the one the machine would use serially.
         * The default comparison is the repository pipeline (repo_worker_count
         * parsers); an explicit CYBER_WS_PARSE_WORKERS still wins. */
        const uint64_t parse_override = env_u64("CYBER_WS_PARSE_WORKERS", 0);
        const size_t total_parse =
            parse_override != 0 ? parse_worker_count(parse_override)
                                : repo_worker_count(env_u64("CYBER_WS_REPO_WORKERS", 0));
        std::vector<uint32_t> pin;
        {
            const auto map = cyber::hardware::read_physical_core_map();
            if (map.measured) pin = cyber::hardware::avx2_pin_cpus(map);
        }
        std::vector<std::vector<uint32_t>> shard_pin(nshards);
        {
            size_t off = 0;
            for (size_t i = 0; i < nshards; ++i) {
                const size_t workers = total_parse / nshards + (i < total_parse % nshards ? 1 : 0);
                if (!pin.empty()) {
                    for (size_t w = 0; w < workers; ++w) {
                        shard_pin[i].push_back(pin[(off + w) % pin.size()]);
                    }
                }
                off += workers;
            }
        }
        out.parse_workers = total_parse;
        const uint64_t parse_bytes_mib = env_u64("CYBER_WS_PARSE_BYTES_MIB", 4);

        std::vector<std::thread> threads;
        std::vector<std::exception_ptr> errors(nshards);
        const auto t_loop = std::chrono::steady_clock::now();
        for (size_t si = 0; si < nshards; ++si) {
            threads.emplace_back([&, si]() {
                RunState& sx = *states[si];
                sqlite3* sdb = shard_dbs[si];
                const size_t workers =
                    total_parse / nshards + (si < total_parse % nshards ? 1 : 0);
                try {
                    std::unique_ptr<ParsePool> spool;
                    if (workers > 0) {
                        spool = std::make_unique<ParsePool>(
                            workers, std::max<size_t>(4, workers),
                            std::max<uint64_t>(1, parse_bytes_mib / nshards) * kMiB,
                            shard_pin[si]);
                    }
                    for (size_t ri = si; ri < repo_roots.size(); ri += nshards) {
                        if (sx.stop) break;
                        if (over_time(sx.start, limits.max_seconds)) {
                            set_truncated(sx, "max-seconds");
                            break;
                        }
                        if (!memory_envelope_ok()) {
                            set_truncated(sx, "memory-envelope");
                            break;
                        }
                        const fs::path& rr = repo_roots[ri];
                        RepoState repo;
                        repo.root = rr;
                        repo.file_budget = repo_file_budget;
                        /* Same slice the serial loop gives this rank, so a
                         * full run schedules repositories identically. */
                        if (limits.max_seconds != 0) {
                            const auto now = std::chrono::steady_clock::now();
                            const uint64_t elapsed = static_cast<uint64_t>(
                                std::chrono::duration_cast<std::chrono::seconds>(now - sx.start)
                                    .count());
                            const uint64_t remaining =
                                limits.max_seconds > elapsed ? limits.max_seconds - elapsed : 0;
                            const uint64_t repos_left =
                                static_cast<uint64_t>(repo_roots.size() - ri);
                            const uint64_t slice = repo_slice_seconds(remaining, repos_left);
                            repo.deadline = now + std::chrono::seconds(slice);
                            repo.has_deadline = true;
                        }
                        struct stat sb {};
                        if (::stat(rr.c_str(), &sb) == 0) {
                            repo.dev = static_cast<uint64_t>(sb.st_dev);
                            repo.ino = static_cast<uint64_t>(sb.st_ino);
                        }
                        repo.uid = repo_uid_for(sdb, rr, repo.dev, repo.ino);
                        {
                            Stmt s = prepare(sdb, "SELECT git_root_commit FROM repos WHERE repo_uid=?");
                            bind_text(s.get(), 1, repo.uid);
                            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                                repo.git_root_commit = col_text(s.get(), 0);
                            }
                        }
                        meta_put(sdb, "shard:rank:" + repo.uid, std::to_string(ri));
                        exec_sql(sdb, "BEGIN");
                        index_repo(sx, repo, sdb, prune, spool.get());
                        exec_sql(sdb, "COMMIT");
                        release_free_memory();
                    }
                } catch (...) {
                    errors[si] = std::current_exception();
                }
            });
        }
        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
        out.loop_ns = ns_since(t_loop);
        for (auto& e : errors) {
            if (e) std::rethrow_exception(e);
        }

        const ShardMergeStats merged = merge_shards(st.db, shard_paths, st.symbol_stage);
        out.merge_ns = merged.merge_ns;
        out.duplicates = merged.duplicates;
        out.duplicate_files = merged.duplicate_files;

        for (size_t i = 0; i < nshards; ++i) {
            RunState& sx = *states[i];
            st.res->files_seen += results[i].files_seen;
            st.res->files_skipped += results[i].files_skipped;
            st.res->files_indexed += results[i].files_indexed;
            st.res->symbols += results[i].symbols;
            st.res->secret_scanned += results[i].secret_scanned;
            st.res->secret_files_with_secrets += results[i].secret_files_with_secrets;
            st.res->secret_findings += results[i].secret_findings;
            st.t_enum_ns += sx.t_enum_ns;
            st.t_read_ns += sx.t_read_ns;
            st.t_parse_ns += sx.t_parse_ns;
            st.t_db_ns += sx.t_db_ns;
            st.t_commit_ns += sx.t_commit_ns;
            st.t_repo_ns += sx.t_repo_ns;
            st.t_persist_ns += sx.t_persist_ns;
            st.t_repo_end_ns += sx.t_repo_end_ns;
            st.files_parsed += sx.files_parsed;
            st.parse_us_sum += sx.parse_us_sum;
            if (results[i].truncated) {
                out.truncated = true;
                if (!st.res->truncated) {
                    set_truncated(st, results[i].reason.empty() ? "max-seconds"
                                                               : results[i].reason);
                }
            }
        }
        st.res->files_indexed -= static_cast<size_t>(
            std::min<uint64_t>(out.duplicate_files, st.res->files_indexed));
        {
            Stmt s = prepare(st.db, "SELECT COUNT(*) FROM repos WHERE indexed_ns>0");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                st.res->repos_indexed =
                    static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
        }
    } catch (...) {
        for (sqlite3*& d : shard_dbs) {
            if (d != nullptr) {
                SqliteApi::get().close_v2(d);
                d = nullptr;
            }
        }
        for (auto& p : shard_paths) remove_shard_files(p);
        throw;
    }
    for (sqlite3*& d : shard_dbs) {
        if (d != nullptr) {
            SqliteApi::get().close_v2(d);
            d = nullptr;
        }
    }
    for (auto& p : shard_paths) remove_shard_files(p);
    if (env_u64("CYBER_WS_PROFILE", 0) != 0) {
        std::fprintf(stderr,
                     "[ws-profile] sharded shards=%zu loop=%llums merge=%llums duplicates=%zu "
                     "rss=%lluMiB hwm=%lluMiB\n",
                     nshards, static_cast<unsigned long long>(out.loop_ns / 1000000ull),
                     static_cast<unsigned long long>(out.merge_ns / 1000000ull),
                     out.duplicates,
                     static_cast<unsigned long long>(rss_kib("VmRSS:") / 1024ull),
                     static_cast<unsigned long long>(rss_high_water_kib() / 1024ull));
    }
    return out;
}

/* ================================================================ Impl === */

struct WorkspaceIndexer::Impl {
    fs::path   db_path;
    sqlite3*   db = nullptr;
    /* Semantic retrieval state.  Mutable because a const search may lazily load
     * the persisted ANN index. */
    mutable std::unique_ptr<ann::HnswIndex> semantic;
    mutable std::vector<std::string>       semantic_ids; /* HNSW id -> symbol_uid */
    mutable bool                          semantic_attempted = false;

    explicit Impl(fs::path p) : db_path(std::move(p)) {
        const auto ctor_t0 = std::chrono::steady_clock::now();
        const bool prof = env_u64("CYBER_WS_PROFILE", 0) != 0;
        const fs::path parent = db_path.has_parent_path() ? db_path.parent_path() : fs::path(".");
        std::error_code ec;
        fs::create_directories(parent, ec);
        const SqliteApi& api = SqliteApi::get();
        const int rc = api.open_v2(db_path.string().c_str(), &db,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                       SQLITE_OPEN_NOMUTEX,
                                   nullptr);
        if (rc != SQLITE_OK || db == nullptr) {
            const std::string msg = db != nullptr ? std::string(api.errmsg(db))
                                                 : std::string("sqlite3_open_v2 failed");
            if (db != nullptr) {
                api.close_v2(db);
                db = nullptr;
            }
            throw SqlError("WorkspaceIndexer open failed: " + msg);
        }
        api.busy_timeout(db, 5000);
        /* Page cache: 8 MiB keeps the hot b-tree interior plus the WAL index
         * resident while staying inside the 256 MiB product envelope (the
         * 2 MiB default thrashes on a multi-hundred-MB ledger; 16 and 64 MiB
         * were measured to be pure headroom).  temp_store is FILE, never MEMORY:
         * the deferred symbol-index build sorts millions of rows and a
         * memory sorter holds the whole sorted run (measured: the run's peak
         * RSS doubled with MEMORY).  autocheckpoint is deferred: checkpointing
         * after every repository copies pages the next repository dirties
         * again, while one checkpoint at the end copies each page once.
         * Durability is unchanged - every repository commit is still in the
         * WAL. */
        const uint64_t cache_mib = env_u64("CYBER_WS_CACHE_MIB", 64);
        const std::string pragmas =
            std::string("PRAGMA journal_mode=WAL;") +
            "PRAGMA synchronous=NORMAL;"
            "PRAGMA busy_timeout=5000;"
            "PRAGMA cache_size=-" + std::to_string(cache_mib * 1024ull) + ";"
            "PRAGMA temp_store=FILE;"
            "PRAGMA wal_autocheckpoint=0;";
        exec_sql(db, pragmas.c_str());
        exec_sql(db, kSchema);
        ensure_column(db, "proposals", "reason", "TEXT NOT NULL DEFAULT ''");
        ensure_column(db, "proposals", "candidate_count", "INTEGER NOT NULL DEFAULT 0");
        ensure_column(db, "repos", "duplicate_of_repo_uid", "TEXT NOT NULL DEFAULT ''");
        ensure_column(db, "symbols", "signature_json", "TEXT");
        ensure_column(db, "symbols", "signature_digest_v2", "TEXT");
        ensure_column(db, "symbols", "signature_version", "INTEGER NOT NULL DEFAULT 0");
        if (prof) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - ctor_t0)
                                .count();
            std::fprintf(stderr, "[ws-profile] open-constructor=%lldms\n",
                         static_cast<long long>(ms));
        }
    }

    ~Impl() {
        const auto close_t0 = std::chrono::steady_clock::now();
        if (db != nullptr) {
            SqliteApi::get().close_v2(db);
            db = nullptr;
        }
        if (env_u64("CYBER_WS_PROFILE", 0) != 0) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - close_t0)
                                .count();
            std::fprintf(stderr, "[ws-profile] close-destructor=%lldms\n",
                         static_cast<long long>(ms));
        }
    }

    IndexResult index(const fs::path& root_in, const IndexLimits& limits) {
        IndexResult res;
        RunState st;
        st.db = db;
        st.lim = &limits;
        st.res = &res;
        st.start = std::chrono::steady_clock::now();
        /* Report-only phase RSS account (CYBER_WS_PROFILE=1).  VmHWM is
         * monotonic, so the phase where it rises is where the peak was made. */
        const bool profile = env_u64("CYBER_WS_PROFILE", 0) != 0;
        const auto rss_mark = [profile](const char* phase) {
            if (!profile) return;
            std::fprintf(stderr,
                         "[ws-profile] %s rss=%lluMiB hwm=%lluMiB\n", phase,
                         static_cast<unsigned long long>(rss_kib("VmRSS:") / 1024ull),
                         static_cast<unsigned long long>(rss_high_water_kib() / 1024ull));
        };
        rss_mark("start");
        /* Multi-row writes: the writer batches queued rows into one statement
         * per table.  CYBER_WS_BATCH_ROWS=0|1 is the per-row negative control. */
        st.batch_rows = batch_row_limit();

        std::error_code ec;
        fs::path root = fs::canonical(root_in, ec);
        if (ec || !fs::is_directory(root, ec)) {
            res.truncated = true;
            res.reason = "root-unreadable";
            record_nodata(db, "run", root_in.string(), "root-unreadable");
            return res;
        }

        /* CYBER_WS_NO_PRUNE=1 is the negative control: it restores the
         * unpruned walk so a test can prove the pruner is what bounds it. */
        const bool prune = env_u64("CYBER_WS_NO_PRUNE", 0) == 0;

        /* Stray artifact trees at the root are warned about, never walked as
         * repositories and never dropped without a trace. */
        report_hygiene(db, root);
        /* A stage left by a killed first pass is committed work of an earlier
         * run: fold it before the identity check (which may wipe an old
         * identity) and before this run decides whether the ledger is empty. */
        fold_symbol_stage(db);
        /* A ledger from another identity version is regenerated, never mixed. */
        ensure_identity_version(db);

        DiscoveryPruneStats dstat;
        const auto t_discover = std::chrono::steady_clock::now();
        std::vector<fs::path> repo_roots = discover_repos(root, prune, &dstat);
        res.repos_seen = repo_roots.size();
        if (prune) {
            uint64_t pruned_total = 0;
            for (const auto& [name, count] : dstat.pruned) {
                meta_put(db, "discovery:pruned:" + name, std::to_string(count));
                pruned_total += count;
            }
            meta_put(db, "discovery:pruned-dirs", std::to_string(pruned_total));
        }
        if (repo_roots.empty()) {
            record_nodata(db, "run", root.string(), "no-repositories-discovered");
            return res;
        }
        /* Plan 19 §6.5 fail-closed marker: export is refused until a scan
         * actually ran.  Disabling the scan is a matched control only. */
        if (secret_scan_enabled()) {
            meta_put(db, "secret:scan-version", "1");
        } else {
            meta_del(db, "secret:scan-version");
        }

        /* Cheap-first: a repository the ledger already knows sorts by its
         * persisted file count (ascending), so small repositories finish
         * before one huge tree can eat the shared budget.  On a first run
         * nothing is persisted yet, so a bounded readdir probe supplies the
         * same size class.  Unknown roots tie and keep path order. */
        {
            std::map<std::string, uint64_t> known_files;
            Stmt s = prepare(db,
                             "SELECT r.root_path,COUNT(f.rel_path) FROM repos r "
                             "LEFT JOIN files f ON f.repo_uid=r.repo_uid GROUP BY r.repo_uid");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                known_files[col_text(s.get(), 0)] =
                    static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1));
            }
            if (known_files.empty()) {
                const auto t_probe = std::chrono::steady_clock::now();
                const std::vector<uint64_t> sizes =
                    probe_repo_sizes(repo_roots, parse_worker_count(0));
                for (size_t i = 0; i < repo_roots.size(); ++i) {
                    known_files[repo_roots[i].string()] = sizes[i];
                }
                st.t_probe_ns += ns_since(t_probe);
            }
            if (!known_files.empty()) {
                std::stable_sort(repo_roots.begin(), repo_roots.end(),
                                 [&known_files](const fs::path& a, const fs::path& b) {
                                     const auto ia = known_files.find(a.string());
                                     const auto ib = known_files.find(b.string());
                                     const uint64_t ca = ia == known_files.end() ? 0 : ia->second;
                                     const uint64_t cb = ib == known_files.end() ? 0 : ib->second;
                                     return ca < cb;
                                 });
            }
        }
        st.t_discover_ns += ns_since(t_discover);
        rss_mark("discovery");

        /* MEM-05: the deduped payload store is opt-in (env) or already
         * attached to this ledger (<db>.chunks). */
        const std::string payload_dir = db_path.string() + ".chunks";
        std::unique_ptr<storage::ChunkStore> payload_store;
        {
            std::error_code pec;
            if (env_u64("CYBER_WS_PAYLOAD_STORE", 0) != 0 ||
                fs::is_directory(payload_dir, pec)) {
                const uint64_t cap_mib =
                    env_u64("CYBER_WS_CHUNK_STORE_CAP_MIB", 64ull * 1024ull);
                const uint64_t cache_mib = env_u64("CYBER_WS_CHUNK_CACHE_MIB", 64);
                payload_store = std::make_unique<storage::ChunkStore>(
                    payload_dir, cap_mib * kMiB, cache_mib * kMiB);
                st.payload_store = payload_store.get();
            }
        }

        const uint64_t repo_file_budget =
            env_u64("CYBER_WS_MAX_FILES_PER_REPO", kDefaultRepoFileBudget);

        /* Sharded ingest (experimental, CYBER_WS_SHARDED=1): only a cold
         * bulk-load with no payload store and no file/byte cap, so each
         * shard's budget is the run's budget and the merge is the serial
         * sequence.  Everything else keeps the one-writer pipeline. */
        bool sharded = false;
        if (env_u64("CYBER_WS_SHARDED", 0) != 0 && st.payload_store == nullptr &&
            limits.max_bytes == 0 && limits.max_files == 0 && repo_roots.size() >= 2) {
            Stmt sf = prepare(db, "SELECT 1 FROM files LIMIT 1");
            const bool have_files = SqliteApi::get().step(sf.get()) == SQLITE_ROW;
            Stmt ss = prepare(db, "SELECT 1 FROM symbols LIMIT 1");
            const bool have_symbols = SqliteApi::get().step(ss.get()) == SQLITE_ROW;
            sharded = !have_files && !have_symbols;
        }

        /* Repo pipeline: workers walk, probe and parse; the single writer
         * applies their ordered chunks.  CYBER_WS_REPO_WORKERS=1 selects the
         * serial walk below (with the parse pool), and an attached payload
         * store keeps the serial path (it is shared mutable state). */
        std::unique_ptr<RepoPool> repo_pool;
        if (!sharded && st.payload_store == nullptr) {
            const size_t repo_workers = repo_worker_count(env_u64("CYBER_WS_REPO_WORKERS", 0));
            if (repo_workers > 0) {
                repo_pool = std::make_unique<RepoPool>(
                    repo_workers, std::max<size_t>(1, env_u64("CYBER_WS_REPO_CHUNK", 32)),
                    std::max<size_t>(64, env_u64("CYBER_WS_REPO_QUEUE_FILES", 2048)),
                    env_u64("CYBER_WS_REPO_BYTES_MIB", 64) * kMiB, db_path.string(), prune,
                    st.start, &limits);
                if (!repo_pool->ok()) repo_pool.reset();
            }
        }

        /* Parse workers: one per physical core (SMT siblings are never used),
         * pinned to the primary thread of each core when the topology is
         * readable.  The repo pipeline parses on its own workers, so the pool
         * only exists on the serial walk.  An attached payload store keeps the
         * serial path (it is shared mutable state), as does
         * CYBER_WS_PARSE_WORKERS=1. */
        std::unique_ptr<ParsePool> pool;
        if (!sharded && st.payload_store == nullptr && repo_pool == nullptr) {
            const size_t workers = parse_worker_count(env_u64("CYBER_WS_PARSE_WORKERS", 0));
            if (workers > 0) {
                std::vector<uint32_t> pin;
                const auto map = cyber::hardware::read_physical_core_map();
                if (map.measured) pin = cyber::hardware::avx2_pin_cpus(map);
                pool = std::make_unique<ParsePool>(workers, std::max<size_t>(4, workers),
                                                  env_u64("CYBER_WS_PARSE_BYTES_MIB", 4) * kMiB,
                                                  pin);
            }
        }
        meta_put(db, "index:timing:parse-workers",
                 pool != nullptr ? std::to_string(pool->workers()) : std::string("0"));
        meta_put(db, "index:timing:repo-workers",
                 repo_pool != nullptr ? std::to_string(repo_pool->workers()) : std::string("0"));

        /* Bulk load: an empty symbol ledger means no per-file delete, duplicate
         * purge or probe can need the two secondary symbol indexes while the
         * repositories are written, so they are built once (sorted) before the
         * resolution pass instead of maintained for every row.  The indexes
         * are restored unconditionally after the loop.
         * CYBER_WS_DEFER_SYMBOL_INDEXES=0 is the matched control. */
        if (env_u64("CYBER_WS_DEFER_SYMBOL_INDEXES", 1) != 0) {
            Stmt s = prepare(db, "SELECT 1 FROM symbols LIMIT 1");
            st.bulk_load = SqliteApi::get().step(s.get()) != SQLITE_ROW;
        }
        if (st.bulk_load) {
            exec_sql(db,
                     "DROP INDEX IF EXISTS idx_symbols_repo_file;"
                     "DROP INDEX IF EXISTS idx_symbols_qname;");
            /* Stage the rows in a heap table and pay the primary-key B-tree
             * once, sequentially, at the end.  CYBER_WS_SYMBOL_STAGE=0 keeps
             * the per-row insert as the matched control. */
            if (env_u64("CYBER_WS_SYMBOL_STAGE", 1) != 0) {
                exec_sql(db, kSymbolStageCreate);
                st.symbol_stage = true;
            }
        }

        bool repo_pipeline = repo_pool != nullptr;
        if (sharded) {
            const ShardedRunStats sh =
                run_sharded_repos(st, db_path, repo_roots, prune, repo_file_budget, limits,
                                  static_cast<size_t>(env_u64("CYBER_WS_SHARDS", 2)));
            meta_put(db, "index:timing:shards", std::to_string(sh.shards));
            meta_put(db, "index:timing:parse-workers", std::to_string(sh.parse_workers));
            meta_put(db, "index:timing:shard-loop-ms", std::to_string(sh.loop_ns / 1000000ull));
            meta_put(db, "index:timing:shard-merge-ms", std::to_string(sh.merge_ns / 1000000ull));
            meta_put(db, "index:timing:shard-duplicates", std::to_string(sh.duplicates));
        } else if (repo_pipeline) {
            /* The writer applies the workers' chunks in submission order, so
             * the ledger sees exactly the serial sequence.  It opens one
             * repository transaction at a time and never begins a repository
             * after a budget cut; chunks already parsed for later repositories
             * are drained and discarded, so the cut still stops the run. */
            std::deque<RepoMeta> metas;
            size_t next_repo = 0;
            bool cut = false;
            bool have_repo = false;
            bool body_open = false;
            RepoState cur;
            RepoBodySnapshot cur_before;
            auto repo_t0 = std::chrono::steady_clock::now();
            /* Matched control: the pre-fix behavior blocked on a whole chunk
             * (up to CYBER_WS_REPO_CHUNK file parses) before it could notice
             * the run deadline.  Kept for the overshoot measurement. */
            const bool coarse_deadline = env_u64("CYBER_WS_COARSE_DEADLINE", 0) != 0;
            while (!cut) {
                while (next_repo < repo_roots.size()) {
                    if (over_time(st.start, limits.max_seconds)) {
                        set_truncated(st, "max-seconds");
                        cut = true;
                        break;
                    }
                    if (!memory_envelope_ok()) {
                        set_truncated(st, "memory-envelope");
                        cut = true;
                        break;
                    }
                    RepoMeta m = prepare_repo(st, repo_roots[next_repo], repo_file_budget);
                    RepoJob job;
                    job.seq = next_repo;
                    job.total = repo_roots.size();
                    job.repo = m.repo;
                    job.refused = m.refused;
                    job.prune = prune;
                    metas.push_back(std::move(m));
                    if (!repo_pool->try_submit(std::move(job))) {
                        metas.pop_back();
                        break;
                    }
                    ++next_repo;
                }
                if (cut) break; /* deadline hit while submitting: stop now */
                if (repo_pool->pending_repos() == 0) break;

                /* Wait for the next chunk in short slices so the run deadline
                 * is noticed between files, not after a whole chunk: the take
                 * is the coarse granularity that overshot --max-seconds while
                 * a worker was still parsing its batch. */
                RepoChunk c;
                if (limits.max_seconds != 0 && !coarse_deadline) {
                    while (!repo_pool->take_for(c, std::chrono::milliseconds(25))) {
                        if (!over_time(st.start, limits.max_seconds)) continue;
                        set_truncated(st, "max-seconds");
                        repo_pool->request_stop();
                        cut = true;
                        break;
                    }
                    if (cut) break;
                } else {
                    c = repo_pool->take();
                }
                if (c.error) std::rethrow_exception(c.error);
                if (c.begin) {
                    RepoMeta m = std::move(metas.front());
                    metas.pop_front();
                    have_repo = false;
                    body_open = false;
                    if (!cut && !st.stop) {
                        cur = std::move(m.repo);
                        const auto t_begin = std::chrono::steady_clock::now();
                        exec_sql(db, "BEGIN");
                        cur_before = repo_begin(st, cur, m.entry, db, body_open);
                        st.t_commit_ns += ns_since(t_begin);
                        repo_t0 = std::chrono::steady_clock::now();
                        have_repo = true;
                    }
                }
                if (have_repo && body_open) {
                    for (auto& f : c.files) {
                        /* The ledger owns the file count: the cut is enforced
                         * here, at the same file the serial walk would stop at. */
                        if (!st.stop && limits.max_files != 0 &&
                            st.res->files_indexed >= limits.max_files) {
                            set_truncated(st, "max-files");
                        }
                        if (!st.stop && over_time(st.start, limits.max_seconds)) {
                            set_truncated(st, "max-seconds");
                        }
                        if (st.stop) {
                            /* Stop the workers; this repository is finished as
                             * partial and later ones are discarded. */
                            repo_pool->request_stop();
                            break;
                        }
                        const auto t_apply = std::chrono::steady_clock::now();
                        apply_file_outcome(st, cur, f);
                        st.t_persist_ns += ns_since(t_apply);
                    }
                }
                st.t_enum_ns += c.enum_ns;
                if (c.end) {
                    if (have_repo) {
                        if (c.aborted && !st.stop) set_truncated(st, "max-seconds");
                        if (body_open) {
                            if (!c.aborted) cur.cwm_pruned = c.cwm_pruned;
                            const auto t_end = std::chrono::steady_clock::now();
                            repo_end(st, cur, db, cur_before, c.repo_cut && !c.aborted);
                            st.t_repo_end_ns += ns_since(t_end);
                        }
                        const auto t_commit = std::chrono::steady_clock::now();
                        exec_sql(db, "COMMIT");
                        st.t_commit_ns += ns_since(t_commit);
                        st.t_repo_ns += ns_since(repo_t0);
                        have_repo = false;
                        release_free_memory();
                    }
                    if (st.stop) cut = true;
                }
            }
            repo_pool->request_stop();
            if (have_repo && !coarse_deadline) {
                /* The run was cut while this repository was open: close its
                 * savepoint and commit exactly the rows already applied.  The
                 * worker's remaining files belong to no committed chunk, so
                 * waiting for its end chunk would only add that worker's
                 * current file parse to the overshoot. */
                if (body_open) repo_end(st, cur, db, cur_before, false);
                exec_sql(db, "COMMIT");
                have_repo = false;
            }
            /* Matched control: the pre-fix drain waited for every submitted
             * repository's end chunk (an aborted one publishes immediately).
             * It is bounded and cannot deadlock, but it is not free. */
            while (coarse_deadline && repo_pool->pending_repos() != 0) {
                RepoChunk c = repo_pool->take();
                if (c.error) std::rethrow_exception(c.error);
                if (c.begin && !have_repo) continue; /* discard: never begun */
                if (have_repo && c.end) {
                    if (c.aborted && !st.stop) set_truncated(st, "max-seconds");
                    if (body_open) {
                        if (!c.aborted) cur.cwm_pruned = c.cwm_pruned;
                        repo_end(st, cur, db, cur_before, c.repo_cut && !c.aborted);
                    }
                    exec_sql(db, "COMMIT");
                    have_repo = false;
                }
            }
            /* The workers' connections and probe caches are dead weight from
             * here on (resolution opens its own); release them before the
             * resolve pass so its peak does not stack on the walk's. */
            st.t_pub_wait_ns = repo_pool->pub_wait_ns();
            st.t_take_wait_ns = repo_pool->take_wait_ns();
            st.t_worker_parse_ns = repo_pool->parse_busy_ns();
            repo_pool.reset();
        } else {
        for (size_t ri = 0; ri < repo_roots.size(); ++ri) {
            if (st.stop) break;
            if (over_time(st.start, limits.max_seconds)) {
                set_truncated(st, "max-seconds");
                break;
            }
            if (!memory_envelope_ok()) {
                set_truncated(st, "memory-envelope");
                break;
            }

            const fs::path& rr = repo_roots[ri];
            RepoState repo;
            repo.root = rr;
            repo.file_budget = repo_file_budget;
            /* Each repository gets a bounded slice of the remaining run
             * budget, so one huge tree cannot starve the ones after it. */
            if (limits.max_seconds != 0) {
                const auto now = std::chrono::steady_clock::now();
                const uint64_t elapsed = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(now - st.start).count());
                const uint64_t remaining =
                    limits.max_seconds > elapsed ? limits.max_seconds - elapsed : 0;
                const uint64_t repos_left = static_cast<uint64_t>(repo_roots.size() - ri);
                const uint64_t slice = repo_slice_seconds(remaining, repos_left);
                repo.deadline = now + std::chrono::seconds(slice);
                repo.has_deadline = true;
            }
            struct stat sb {};
            if (::stat(rr.c_str(), &sb) == 0) {
                repo.dev = static_cast<uint64_t>(sb.st_dev);
                repo.ino = static_cast<uint64_t>(sb.st_ino);
            }
            repo.uid = repo_uid_for(db, rr, repo.dev, repo.ino);
            {
                Stmt s = prepare(db, "SELECT git_root_commit FROM repos WHERE repo_uid=?");
                bind_text(s.get(), 1, repo.uid);
                if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                    repo.git_root_commit = col_text(s.get(), 0);
                }
            }

            /* Streaming per-repo commit: one repository is durable before the
             * next begins (a huge later repo can never discard earlier work). */
            const auto t_begin = std::chrono::steady_clock::now();
            exec_sql(db, "BEGIN");
            st.t_commit_ns += ns_since(t_begin);
            const auto t_repo = std::chrono::steady_clock::now();
            index_repo(st, repo, db, prune, pool.get());
            st.t_repo_ns += ns_since(t_repo);
            const auto t_commit = std::chrono::steady_clock::now();
            exec_sql(db, "COMMIT");
            st.t_commit_ns += ns_since(t_commit);
            /* Per-repository buffers (fingerprints, parse backlog) die here;
             * return their arenas before the next repository grows new ones. */
            release_free_memory();
        }
        }
        /* How long the walk kept running after the budget cut: the open
         * repository's commit, the workers' current file and the join.  A
         * fine-grained deadline keeps this near one file parse; a coarse
         * (whole-chunk) one pays for the rest of the chunk. */
        if (st.cut_marked) st.t_cut_drain_ns = ns_since(st.cut_at);

        if (st.symbol_stage) {
            /* Copy the staged rows into the real ledger in primary-key order
             * (a sequential B-tree build) and drop the heap.  This runs on a
             * truncated run too: the rows of the repositories already committed
             * are exactly the rows the per-row path would have persisted. */
            const auto t_fold = std::chrono::steady_clock::now();
            flush_batch(st);
            fold_symbol_stage(db);
            st.symbol_stage = false;
            meta_put(db, "index:timing:symbol-stage-fold-ms",
                     std::to_string(ns_since(t_fold) / 1000000ull));
        }
        if (st.bulk_load) {
            /* Restore the exact schema before anything queries the ledger. */
            const auto t_idx = std::chrono::steady_clock::now();
            exec_sql(db,
                     "CREATE INDEX IF NOT EXISTS idx_symbols_repo_file ON symbols(repo_uid, file);"
                     "CREATE INDEX IF NOT EXISTS idx_symbols_qname ON symbols(qname);");
            meta_put(db, "index:timing:symbol-index-build-ms",
                     std::to_string(ns_since(t_idx) / 1000000ull));
        }
        rss_mark("index-loop");
        const auto t_resolve = std::chrono::steady_clock::now();
        /* An unchanged workspace replays nothing: the resolution input (file
         * and symbol rows) is identical to the last completed pass, so running
         * path/name/LSP/promotion again would rewrite the same derived rows.
         * The skip is refused when the last pass was cut (`resolved` != "1")
         * or an LSP server left a repository partial - those must resume. */
        bool lsp_unfinished = false;
        {
            Stmt s = prepare(db, "SELECT 1 FROM meta WHERE key LIKE 'lsp:%:state' "
                                 "AND value<>'complete' LIMIT 1");
            lsp_unfinished = SqliteApi::get().step(s.get()) == SQLITE_ROW;
        }
        const bool resolution_unchanged =
            !st.resolution_dirty && meta_get(db, "resolved") == "1" && !lsp_unfinished;
        if (!st.stop && !resolution_unchanged) {
            resolve_workspace(st);
        } else if (st.stop) {
            /* A cut run may have committed file/symbol rows but never
             * resolved them: the previous pass's resolved=1 no longer
             * describes the ledger, so the next run must replay resolution
             * instead of skipping it as unchanged. */
            if (st.resolution_dirty) meta_put(db, "resolved", "0");
            record_nodata(db, "run", root.string(), "truncated:" + res.reason);
        } else {
            meta_put(db, "index:timing:resolve-skipped", "1");
        }
        st.t_resolve_ns += ns_since(t_resolve);
        rss_mark("resolve");
        /* A resolution cut by the run budget is unfinished work: the ledger
         * keeps resolved=0 and the next run replays it.  The INDEX summary
         * must say so too - a walk that finished but a resolution that did
         * not is not a complete run, and truncated=false would claim it was. */
        if (!st.stop && meta_get(db, "resolved") != "1") {
            set_truncated(st, "max-seconds");
        }

        /* MEM-05: drop payload refs whose file rows are gone, then persist the
         * measured store economics. */
        if (payload_store != nullptr) {
            std::set<std::string> live;
            {
                Stmt s = prepare(db, "SELECT DISTINCT sha256 FROM files WHERE sha256<>''");
                while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                    live.insert(col_text(s.get(), 0));
                }
            }
            const uint64_t released = storage::reconcile_chunk_store(
                *payload_store, payload_dir, live,
                env_u64("CYBER_WS_CHUNK_GRACE_SECONDS", 0));
            meta_put(db, "chunks:live-blobs", std::to_string(live.size()));
            meta_put(db, "chunks:released", std::to_string(released));
            meta_put(db, "chunks:new", std::to_string(st.payload_new));
            meta_put(db, "chunks:dedup-hits", std::to_string(st.payload_dedup));
            meta_put(db, "chunks:payload-bytes", std::to_string(st.payload_bytes));
            meta_put(db, "chunks:allocated-bytes",
                     std::to_string(payload_store->allocated_bytes()));
            const storage::ChunkStore::RefStats refs = payload_store->ref_stats();
            meta_put(db, "chunks:refs", std::to_string(refs.total_refs));
            /* Plan 19 §7.3 bytes/day accounting: persist one usage sample per
             * index run so ChunkStore::economics() reports a measured slope
             * instead of a modelled NODATA. */
            payload_store->record_usage(cyber::core::now_ns());
        }

        {
            Stmt s = prepare(db, "SELECT COUNT(*) FROM nodata");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                res.nodata = static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
        }
        {
            Stmt s = prepare(db, "SELECT COUNT(*) FROM edges");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                res.edges = static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
        }
        {
            Stmt s = prepare(db, "SELECT COUNT(*) FROM proposals");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                res.proposals = static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
        }
        /* INDEX reports persisted rows, not emitted work: `symbols` is the
         * same COUNT(*) that `workspace stats` prints, so the two can never
         * disagree.  Emitted inserts stay visible as `symbols_emitted`. */
        res.symbols_emitted = res.symbols;
        {
            Stmt s = prepare(db, "SELECT COUNT(*) FROM symbols");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                res.symbols = static_cast<size_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
        }
        /* Report-only phase account.  meta is outside the content digest, so
         * these numbers can never change a ledger's identity: they exist to
         * say where the next second should go. */
        {
            auto ms = [](uint64_t ns) { return std::to_string(ns / 1000000ull); };
            meta_put(db, "index:timing:wall-ms", ms(ns_since(st.start)));
            meta_put(db, "index:timing:discovery-ms", ms(st.t_discover_ns));
            meta_put(db, "index:timing:enumerate-ms", ms(st.t_enum_ns));
            meta_put(db, "index:timing:read-ms", ms(st.t_read_ns));
            meta_put(db, "index:timing:parse-ms", ms(st.t_parse_ns));
            meta_put(db, "index:timing:db-ms", ms(st.t_db_ns));
            meta_put(db, "index:timing:resolve-ms", ms(st.t_resolve_ns));
            meta_put(db, "index:timing:parse-internal-ms", std::to_string(st.parse_us_sum / 1000ull));
            meta_put(db, "index:timing:files-parsed", std::to_string(st.files_parsed));
            meta_put(db, "index:timing:commit-ms", ms(st.t_commit_ns));
            meta_put(db, "index:timing:repo-total-ms", ms(st.t_repo_ns));
            meta_put(db, "index:timing:batch-rows", std::to_string(st.batch_rows));
            meta_put(db, "index:timing:probe-ms", ms(st.t_probe_ns));
            meta_put(db, "index:timing:persist-ms", ms(st.t_persist_ns));
            meta_put(db, "index:timing:repo-end-ms", ms(st.t_repo_end_ns));
            meta_put(db, "index:timing:publish-wait-ms", ms(st.t_pub_wait_ns));
            meta_put(db, "index:timing:take-wait-ms", ms(st.t_take_wait_ns));
            meta_put(db, "index:timing:worker-parse-ms", ms(st.t_worker_parse_ns));
            meta_put(db, "index:timing:cut-drain-ms", ms(st.t_cut_drain_ns));
            meta_put(db, "index:rss-hwm-mib", std::to_string(rss_high_water_kib() / 1024ull));
        }
        meta_put(db, "secret:last-run-files-scanned", std::to_string(res.secret_scanned));
        meta_put(db, "secret:last-run-findings", std::to_string(res.secret_findings));
        /* Fold the deferred WAL back into the ledger once, now that the run is
         * over: every page is copied to the database file a single time. */
        checkpoint_truncate(db);
        /* Persist the per-repo completeness account and its aggregate.  A repo
         * cut by a budget stays PARTIAL with its cursor; nothing here can
         * promote a truncated repository to COMPLETE. */
        persist_completeness(db);
        return res;
    }

    bool stats(WorkspaceStats& out, uint32_t cluster_limit) const {
        auto scalar = [this](const char* sql) -> uint64_t {
            Stmt s = prepare(db, sql);
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                return static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0));
            }
            return 0;
        };
        out.repos          = scalar("SELECT COUNT(*) FROM repos");
        out.repos_complete = scalar("SELECT COUNT(*) FROM repos WHERE indexed_ns>0");
        out.repos_partial  = out.repos >= out.repos_complete ? out.repos - out.repos_complete : 0;
        out.files          = scalar("SELECT COUNT(*) FROM files");
        out.symbols        = scalar("SELECT COUNT(*) FROM symbols");
        out.edges          = scalar("SELECT COUNT(*) FROM edges");
        out.proposals      = scalar("SELECT COUNT(*) FROM proposals");
        out.nodata         = scalar("SELECT COUNT(*) FROM nodata");
        out.indexed_bytes  = scalar("SELECT COALESCE(SUM(size),0) FROM files");

        out.languages.clear();
        {
            Stmt s = prepare(db,
                             "SELECT language,COUNT(*) FROM files GROUP BY language "
                             "ORDER BY COUNT(*) DESC, language ASC");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                out.languages.emplace_back(
                    col_text(s.get(), 0),
                    static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1)));
            }
        }

        out.top_clusters.clear();
        {
            Stmt s = prepare(db,
                             "SELECT uid,COUNT(*) AS deg FROM ("
                             "SELECT from_uid AS uid FROM edges UNION ALL "
                             "SELECT to_uid AS uid FROM edges) GROUP BY uid "
                             "ORDER BY deg DESC, uid ASC LIMIT ?");
            bind_i64(s.get(), 1, cluster_limit);
            std::vector<std::pair<std::string, uint64_t>> ids;
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                ids.emplace_back(col_text(s.get(), 0),
                                 static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1)));
            }
            for (const auto& [uid, deg] : ids) {
                SymbolCluster c;
                c.symbol_uid = uid;
                c.degree = deg;
                Stmt q = prepare(db, "SELECT qname,repo_uid FROM symbols WHERE symbol_uid=?");
                bind_text(q.get(), 1, uid);
                if (SqliteApi::get().step(q.get()) == SQLITE_ROW) {
                    c.qname = col_text(q.get(), 0);
                    c.repo_uid = col_text(q.get(), 1);
                }
                out.top_clusters.push_back(std::move(c));
            }
        }

        out.nodata_lines.clear();
        {
            Stmt s = prepare(db,
                             "SELECT scope,key,reason FROM nodata ORDER BY scope,key,reason LIMIT 200");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                out.nodata_lines.push_back(col_text(s.get(), 0) + " " + col_text(s.get(), 1) +
                                           " " + col_text(s.get(), 2));
            }
        }
        return true;
    }

    std::vector<QueryHit> query_name(std::string_view name, size_t limit) const {
        std::vector<QueryHit> hits;
        Stmt s = prepare(db,
                         "SELECT symbol_uid,repo_uid,qname,kind,file,line,"
                         "signature_json,signature_digest_v2,signature_version FROM symbols "
                         "WHERE qname=?1 OR usr=?1 OR qname LIKE '%::'||?1 OR qname LIKE '%.'||?1 "
                         "OR qname LIKE '%/'||?1 ORDER BY qname,symbol_uid LIMIT ?2");
        bind_text(s.get(), 1, name);
        bind_i64(s.get(), 2, limit);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            QueryHit h;
            h.symbol_uid = col_text(s.get(), 0);
            h.repo_uid = col_text(s.get(), 1);
            h.qname = col_text(s.get(), 2);
            h.kind = col_text(s.get(), 3);
            h.file = col_text(s.get(), 4);
            h.line = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 5));
            h.signature_json = col_text(s.get(), 6);
            h.signature_digest = col_text(s.get(), 7);
            h.signature_version = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 8));
            hits.push_back(std::move(h));
        }
        return hits;
    }

    std::vector<IncludeRef> query_who_includes(std::string_view name, size_t limit) const {
        std::vector<IncludeRef> out;
        if (name.empty() || limit == 0) return out;
        std::set<std::pair<std::string, std::string>> seen;

        /* 1. Semantic include/import edges in ledger. */
        {
            Stmt s = prepare(
                db,
                "SELECT COALESCE(fs.repo_uid,''), COALESCE(fs.file, e.from_uid), "
                "COALESCE(ts.file, ts.qname, e.to_uid), e.relation "
                "FROM edges e "
                "LEFT JOIN symbols fs ON fs.symbol_uid = e.from_uid "
                "LEFT JOIN symbols ts ON ts.symbol_uid = e.to_uid "
                "WHERE e.relation IN ('includes','imports','include','import') "
                "AND (ts.file LIKE '%'||?1||'%' OR ts.qname LIKE '%'||?1||'%' "
                "OR e.evidence LIKE '%'||?1||'%' OR e.to_uid LIKE '%'||?1||'%') "
                "ORDER BY fs.repo_uid, fs.file, e.from_uid LIMIT ?2");
            bind_text(s.get(), 1, name);
            bind_i64(s.get(), 2, limit);
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                IncludeRef ref;
                ref.repo_uid = col_text(s.get(), 0);
                ref.file = col_text(s.get(), 1);
                ref.target = col_text(s.get(), 2);
                ref.relation = col_text(s.get(), 3);
                if (seen.emplace(ref.repo_uid, ref.file).second) {
                    out.push_back(std::move(ref));
                }
            }
        }

        /* 2. Fallback scan of indexed C/C++ files on disk for #include lines. */
        if (out.size() < limit) {
            Stmt s = prepare(
                db,
                "SELECT f.repo_uid, r.root_path, f.rel_path FROM files f "
                "JOIN repos r ON r.repo_uid = f.repo_uid "
                "WHERE f.language IN ('cpp','c','h','hpp') "
                "ORDER BY f.repo_uid, f.rel_path LIMIT 2000");
            while (out.size() < limit && SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                const std::string repo_uid = col_text(s.get(), 0);
                const std::string root_path = col_text(s.get(), 1);
                const std::string rel_path = col_text(s.get(), 2);
                if (seen.count({repo_uid, rel_path}) != 0) continue;
                std::ifstream in(std::filesystem::path(root_path) / rel_path);
                if (!in) continue;
                std::string line;
                while (std::getline(in, line)) {
                    const size_t inc = line.find("#include");
                    if (inc == std::string::npos) continue;
                    if (line.find(name, inc + 8) == std::string::npos) continue;
                    IncludeRef ref;
                    ref.repo_uid = repo_uid;
                    ref.file = rel_path;
                    ref.target = std::string(name);
                    ref.relation = "include-scan";
                    seen.emplace(ref.repo_uid, ref.file);
                    out.push_back(std::move(ref));
                    break;
                }
            }
        }
        return out;
    }

    std::vector<QueryHit> query_namespace(std::string_view ns, size_t limit) const {
        std::vector<QueryHit> hits;
        if (ns.empty() || limit == 0) return hits;
        Stmt s = prepare(db,
                         "SELECT symbol_uid,repo_uid,qname,kind,file,line,"
                         "signature_json,signature_digest_v2,signature_version FROM symbols "
                         "WHERE qname=?1 OR qname LIKE ?1||'::%' OR qname LIKE ?1||'.%' "
                         "OR qname LIKE ?1||'/%' ORDER BY qname,symbol_uid LIMIT ?2");
        bind_text(s.get(), 1, ns);
        bind_i64(s.get(), 2, limit);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            QueryHit h;
            h.symbol_uid = col_text(s.get(), 0);
            h.repo_uid = col_text(s.get(), 1);
            h.qname = col_text(s.get(), 2);
            h.kind = col_text(s.get(), 3);
            h.file = col_text(s.get(), 4);
            h.line = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 5));
            h.signature_json = col_text(s.get(), 6);
            h.signature_digest = col_text(s.get(), 7);
            h.signature_version = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 8));
            hits.push_back(std::move(h));
        }
        return hits;
    }

    std::vector<std::string> check_staleness(size_t max_files) const {
        std::vector<std::string> stale;
        if (max_files == 0) return stale;
        Stmt s = prepare(
            db,
            "SELECT f.repo_uid, r.root_path, f.rel_path, f.size, f.mtime_ns FROM files f "
            "JOIN repos r ON r.repo_uid = f.repo_uid "
            "ORDER BY f.repo_uid, f.rel_path LIMIT ?1");
        bind_i64(s.get(), 1, max_files);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string repo_uid = col_text(s.get(), 0);
            const std::string root_path = col_text(s.get(), 1);
            const std::string rel_path = col_text(s.get(), 2);
            const int64_t db_size = SqliteApi::get().column_int64(s.get(), 3);
            const int64_t db_mtime = SqliteApi::get().column_int64(s.get(), 4);
            const std::string full = (std::filesystem::path(root_path) / rel_path).string();
            struct stat st {};
            if (::stat(full.c_str(), &st) != 0) {
                stale.push_back("MISSING " + repo_uid + " " + rel_path);
                continue;
            }
            const int64_t disk_size = static_cast<int64_t>(st.st_size);
            const int64_t disk_mtime =
                static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL +
                static_cast<int64_t>(st.st_mtim.tv_nsec);
            if (disk_size != db_size) {
                stale.push_back("SIZE_CHANGED " + repo_uid + " " + rel_path);
            } else if (disk_mtime != db_mtime) {
                stale.push_back("MTIME_CHANGED " + repo_uid + " " + rel_path);
            }
        }
        return stale;
    }

    std::vector<SymbolBridgeScore> compute_symbol_bridge_scores(std::string_view seed_name,
                                                                size_t max_nodes) const {
        std::vector<SymbolBridgeScore> out;
        if (max_nodes < 2) return out;
        struct SymNode {
            std::string uid;
            std::string qname;
        };
        std::vector<SymNode> nodes;
        std::unordered_map<std::string, uint32_t> idx_of;
        {
            Stmt s = prepare(db,
                             "SELECT symbol_uid, qname FROM symbols "
                             "ORDER BY symbol_uid LIMIT ?1");
            bind_i64(s.get(), 1, max_nodes);
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                const std::string uid = col_text(s.get(), 0);
                const std::string qname = col_text(s.get(), 1);
                idx_of[uid] = static_cast<uint32_t>(nodes.size());
                nodes.push_back({uid, qname});
            }
        }
        const uint32_t n = static_cast<uint32_t>(nodes.size());
        if (n < 2) return out;

        uint32_t seed_idx = 0;
        if (!seed_name.empty()) {
            for (uint32_t i = 0; i < n; ++i) {
                if (nodes[i].qname == seed_name || nodes[i].uid == seed_name ||
                    nodes[i].qname.find(seed_name) != std::string::npos) {
                    seed_idx = i;
                    break;
                }
            }
        }

        std::vector<cyber::frontier::MagneticEdge> mag_edges;
        std::vector<std::pair<uint32_t, uint32_t>> tree_edges;
        std::vector<uint32_t> parent(n, n);
        auto find_root = [&](uint32_t x) {
            while (parent[x] != x) {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            return x;
        };
        for (uint32_t i = 0; i < n; ++i) parent[i] = i;

        {
            Stmt s = prepare(db, "SELECT from_uid, to_uid, relation FROM edges LIMIT 8192");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                const auto it_u = idx_of.find(col_text(s.get(), 0));
                const auto it_v = idx_of.find(col_text(s.get(), 1));
                if (it_u == idx_of.end() || it_v == idx_of.end() || it_u->second == it_v->second) {
                    continue;
                }
                const uint32_t u = it_u->second;
                const uint32_t v = it_v->second;
                const std::string rel = col_text(s.get(), 2);
                cyber::frontier::MagneticEdge me;
                me.u = u;
                me.v = v;
                me.weight = 1.0;
                me.kind = (rel == "calls" || rel == "call" || rel == "includes")
                              ? cyber::frontier::CtqwEdgeKind::DirectedCall
                              : cyber::frontier::CtqwEdgeKind::Structural;
                mag_edges.push_back(me);
                const uint32_t ru = find_root(u);
                const uint32_t rv = find_root(v);
                if (ru != rv) {
                    parent[ru] = rv;
                    tree_edges.emplace_back(u, v);
                }
            }
        }
        /* Ensure a connected spanning tree for HS-DTE embedding. */
        for (uint32_t i = 1; i < n; ++i) {
            const uint32_t r0 = find_root(0);
            const uint32_t ri = find_root(i);
            if (r0 != ri) {
                parent[ri] = r0;
                tree_edges.emplace_back(0, i);
                if (mag_edges.size() < 4) {
                    mag_edges.push_back({0, i, 0.25, cyber::frontier::CtqwEdgeKind::Structural});
                }
            }
        }

        /* M3: Lorentz HS-DTE hyperbolic embedding + exact k-NN index. */
        cyber::frontier::HsdteEmbedConfig hcfg;
        hcfg.refine_steps = 8;
        const cyber::frontier::HsdteEmbedding emb =
            cyber::frontier::embed_tree_hsdte(n, tree_edges, hcfg);
        cyber::frontier::LorentzIndex lidx;
        std::vector<bool> in_knn(n, false);
        const cyber::frontier::LorentzPoint16 origin = cyber::frontier::lorentz_origin(hcfg.kappa);
        const bool lorentz_ok = emb.ok && lidx.build(emb.points, emb.kappa);
        if (lorentz_ok) {
            const auto knn = lidx.query_knn(lidx.at(seed_idx), std::min<size_t>(n, 8));
            for (const auto& nb : knn) {
                if (nb.id < n) in_knn[nb.id] = true;
            }
        }

        /* Q2: Multi-time Cesaro magnetic CTQW centrality from seed_idx. */
        const cyber::frontier::MagneticCsr csr =
            cyber::frontier::build_magnetic_csr(n, mag_edges);
        const cyber::frontier::CtqwCesaroResult ctqw =
            cyber::frontier::ctqw_cesaro_average(csr, seed_idx, 2.0, cyber::frontier::CtqwOptions{});

        out.reserve(n);
        for (uint32_t i = 0; i < n; ++i) {
            SymbolBridgeScore sc;
            sc.symbol_uid = nodes[i].uid;
            sc.qname = nodes[i].qname;
            sc.ctqw_score = (ctqw.ok && i < ctqw.prob.size()) ? ctqw.prob[i] : 0.0;
            sc.lorentz_radius = lorentz_ok
                                    ? static_cast<double>(cyber::frontier::lorentz_distance(
                                          origin, lidx.at(i), lidx.kappa()))
                                    : 0.0;
            sc.lorentz_depth = (lorentz_ok && i < emb.depth.size()) ? emb.depth[i] : 0;
            sc.in_lorentz_knn = in_knn[i];
            out.push_back(std::move(sc));
        }
        std::sort(out.begin(), out.end(), [](const SymbolBridgeScore& a, const SymbolBridgeScore& b) {
            if (a.ctqw_score != b.ctqw_score) return a.ctqw_score > b.ctqw_score;
            return a.symbol_uid < b.symbol_uid;
        });
        return out;
    }

    std::string digest() const { return compute_digest(db); }

    /* --------------------------------------- Plan 26 §6 semantic baseline */
    std::vector<kg::SemanticCandidate> semantic_edge_candidates() const {
        std::vector<kg::SemanticCandidate> out;
        Stmt s = prepare(db,
                         "SELECT from_uid,to_uid,relation,confidence,evidence FROM edges "
                         "ORDER BY from_uid,to_uid,relation");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string conf_text = col_text(s.get(), 3);
            kg::Confidence conf = kg::Confidence::NoData;
            for (const kg::Confidence c : {kg::Confidence::Exact, kg::Confidence::High,
                                           kg::Confidence::Medium, kg::Confidence::Low,
                                           kg::Confidence::NoData}) {
                if (conf_text == kg::confidence_name(c)) {
                    conf = c;
                    break;
                }
            }
            out.push_back(kg::semantic_candidate_from_workspace(
                col_text(s.get(), 0), col_text(s.get(), 1), col_text(s.get(), 2),
                conf, col_text(s.get(), 4), "workspace_index"));
        }
        return out;
    }

    kg::SemanticEdgeBaseline semantic_edge_baseline(
        const std::vector<kg::LabelledEdge>& labelled,
        const kg::SemanticCorpusFacts& corpus,
        const std::string& expected_fixture_sha256) const {
        kg::SemanticEdgeRequest req;
        req.candidates = semantic_edge_candidates();
        req.labelled = labelled;
        req.corpus = corpus;
        req.expected_fixture_sha256 = expected_fixture_sha256;
        return kg::evaluate_semantic_edges(req);
    }

    /* ----------------------------------------- Plan 19 §6.5 secret report */
    std::vector<SecretFinding> secret_findings(size_t limit) const {
        std::vector<SecretFinding> out;
        if (limit == 0) return out;
        Stmt s = prepare(db,
                         "SELECT repo_uid,rel_path,kind,span_offset,span_length,line,value_sha256 "
                         "FROM secret_findings "
                         "ORDER BY repo_uid,rel_path,kind,span_offset,span_length LIMIT ?1");
        bind_i64(s.get(), 1, limit);
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            SecretFinding f;
            f.repo_uid = col_text(s.get(), 0);
            f.file = col_text(s.get(), 1);
            f.kind = col_text(s.get(), 2);
            f.offset = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 3));
            f.length = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 4));
            f.line = static_cast<uint32_t>(SqliteApi::get().column_int64(s.get(), 5));
            f.value_sha256 = col_text(s.get(), 6);
            out.push_back(std::move(f));
        }
        return out;
    }

    bool secret_report(SecretScanSummary& out) const {
        out = SecretScanSummary{};
        const bool scanned = meta_get(db, "secret:scan-version") == "1";
        out.scanned = scanned;
        out.state = scanned ? "MEASURED:secret-scan" : "NODATA:secret-scan-not-run";
        {
            const std::string v = meta_get(db, "secret:last-run-files-scanned");
            out.files_scanned_last_run =
                v.empty() ? 0 : static_cast<uint64_t>(std::strtoull(v.c_str(), nullptr, 10));
        }
        {
            Stmt s = prepare(db,
                             "SELECT COUNT(*),COUNT(DISTINCT repo_uid||char(31)||rel_path) "
                             "FROM secret_findings");
            if (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                out.findings = static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0));
                out.files_with_findings =
                    static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1));
            }
        }
        {
            Stmt s = prepare(db,
                             "SELECT kind,COUNT(*) FROM secret_findings GROUP BY kind "
                             "ORDER BY COUNT(*) DESC, kind ASC");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                out.by_kind.emplace_back(
                    col_text(s.get(), 0),
                    static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 1)));
            }
        }
        out.export_blocked = out.findings != 0;
        return true;
    }

    std::string secret_report_json() const {
        SecretScanSummary summary;
        secret_report(summary);
        json::Value root;
        root.kind = json::Value::Kind::Object;
        auto add = [&root](std::string key, json::Value value) {
            root.fields.emplace_back(std::move(key), std::move(value));
        };
        add("by_kind", [&]() {
            json::Value arr;
            arr.kind = json::Value::Kind::Array;
            for (const auto& [kind, count] : summary.by_kind) {
                json::Value item;
                item.kind = json::Value::Kind::Object;
                item.fields.emplace_back("kind", json_string(kind));
                item.fields.emplace_back("count", json_u64(count));
                arr.items.push_back(std::move(item));
            }
            return arr;
        }());
        add("export_blocked", json_bool(summary.export_blocked));
        add("files_scanned_last_run", json_u64(summary.files_scanned_last_run));
        add("files_with_findings", json_u64(summary.files_with_findings));
        add("findings", json_u64(summary.findings));
        add("findings_rows", [&]() {
            json::Value arr;
            arr.kind = json::Value::Kind::Array;
            for (const SecretFinding& f : secret_findings(100000)) {
                json::Value item;
                item.kind = json::Value::Kind::Object;
                item.fields.emplace_back("file", json_string(f.file));
                item.fields.emplace_back("kind", json_string(f.kind));
                item.fields.emplace_back("length", json_u64(f.length));
                item.fields.emplace_back("line", json_u64(f.line));
                item.fields.emplace_back("offset", json_u64(f.offset));
                item.fields.emplace_back("repo_uid", json_string(f.repo_uid));
                item.fields.emplace_back("value_sha256", json_string(f.value_sha256));
                arr.items.push_back(std::move(item));
            }
            return arr;
        }());
        add("scanned", json_bool(summary.scanned));
        add("state", json_string(summary.state));
        std::string out;
        if (!json::serialize(root, &out)) return {};
        return out;
    }

    SecretExportDecision decide_export(const RepoEntry& entry, UsePurpose purpose) const {
        SecretExportDecision out;
        const RightsDecision rights = decide_repo_use(entry, purpose);
        if (rights != RightsDecision::Allow) {
            out.reason = std::string("denied:rights:") + rights_decision_name(rights);
            return out;
        }
        /* Plan 19 §2.4/§6.5 strict export gate.  The use policy admits a
         * locally-owned repo for every purpose, but export/pack/train must
         * still refuse unknown-rights (UnknownQuarantine) material regardless
         * of ownership (CW_A19_RIGHTS_NODATA_EXPORT / AGENTS.md law 6).
         * A measured Permissive/OwnerAuthorized LICENSE is the attribution /
         * grant evidence the classification was derived from; ownership alone
         * is never an override. */
        {
            export_rights::ExportEvidence ev;
            ev.repo_uid = entry.repo_uid;
            ev.material_id = entry.repo_uid;
            ev.operator_owned = entry.present;
            switch (entry.rights) {
                case RightsClass::OwnerAuthorized:
                    ev.rights = export_rights::MaterialRights::OwnerAuthorized;
                    ev.owner_grant = true; /* classify_rights saw owner-authorized */
                    break;
                case RightsClass::Permissive:
                    ev.rights = export_rights::MaterialRights::Permissive;
                    ev.attribution_present = true; /* measured licence text present */
                    break;
                case RightsClass::UnknownQuarantine:
                    ev.rights = export_rights::MaterialRights::UnknownQuarantine;
                    break;
            }
            const export_rights::ExportPurpose ep =
                purpose == UsePurpose::Pack
                    ? export_rights::ExportPurpose::Pack
                    : purpose == UsePurpose::Train
                          ? export_rights::ExportPurpose::Train
                          : export_rights::ExportPurpose::Export;
            const export_rights::ExportVerdict verdict =
                export_rights::decide_export_rights(ev, ep);
            if (!verdict.allowed) {
                out.reason = std::string("denied:") + verdict.state;
                return out;
            }
        }
        if (meta_get(db, "secret:scan-version") != "1") {
            out.reason = "denied:NODATA:secret-scan-not-run";
            return out;
        }
        {
            Stmt s = prepare(db, "SELECT state FROM repos WHERE repo_uid=?");
            bind_text(s.get(), 1, entry.repo_uid);
            if (SqliteApi::get().step(s.get()) != SQLITE_ROW) {
                out.reason = "denied:NODATA:repo-not-indexed";
                return out;
            }
            const std::string state = col_text(s.get(), 0);
            if (state != "complete") {
                out.reason = "denied:NODATA:repo-not-complete:" + state;
                return out;
            }
        }
        {
            Stmt s = prepare(db,
                             "SELECT COUNT(*) FROM secret_findings WHERE repo_uid=?");
            bind_text(s.get(), 1, entry.repo_uid);
            const uint64_t n =
                SqliteApi::get().step(s.get()) == SQLITE_ROW
                    ? static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0))
                    : 0;
            if (n != 0) {
                out.reason = "denied:secrets-present:" + std::to_string(n);
                return out;
            }
        }
        {
            Stmt s = prepare(db,
                             "SELECT COUNT(*) FROM files WHERE repo_uid=? AND parse_state IN "
                             "('NODATA:read-failed','NODATA:sparse-full-hash',"
                             "'NODATA:oversize-metadata-only')");
            bind_text(s.get(), 1, entry.repo_uid);
            const uint64_t n =
                SqliteApi::get().step(s.get()) == SQLITE_ROW
                    ? static_cast<uint64_t>(SqliteApi::get().column_int64(s.get(), 0))
                    : 0;
            if (n != 0) {
                out.reason = "denied:NODATA:secret-scan-incomplete:" + std::to_string(n);
                return out;
            }
        }
        out.allowed = true;
        out.reason = "allow:rights-clear-and-no-secrets";
        return out;
    }

    /* --------------------------------------------------- semantic retrieval */

    std::string semantic_index_path() const { return db_path.string() + ".semantic.hnsw"; }
    std::string semantic_map_path() const { return db_path.string() + ".semantic.map"; }

    bool load_semantic() const {
        semantic_attempted = true;
        auto idx = std::make_unique<ann::HnswIndex>(ann::HnswConfig{}, ann::Metric::Cosine);
        if (!idx->load(semantic_index_path())) return false;
        std::ifstream in(semantic_map_path(), std::ios::binary);
        if (!in) return false;
        std::vector<std::string> ids;
        std::string              line;
        while (std::getline(in, line)) {
            if (!line.empty()) ids.push_back(line);
        }
        if (ids.size() != idx->size()) return false;
        semantic = std::move(idx);
        semantic_ids = std::move(ids);
        return true;
    }

    bool hit_for_uid(const std::string& uid, SearchHit& h) const {
        Stmt s = prepare(db, "SELECT symbol_uid,repo_uid,qname,kind,file,line FROM symbols "
                             "WHERE symbol_uid=?");
        bind_text(s.get(), 1, uid);
        if (SqliteApi::get().step(s.get()) != SQLITE_ROW) return false;
        h.symbol_uid = col_text(s.get(), 0);
        h.repo_uid = col_text(s.get(), 1);
        h.qname = col_text(s.get(), 2);
        h.kind = col_text(s.get(), 3);
        h.file = col_text(s.get(), 4);
        h.line = static_cast<uint32_t>(SqliteApi::get().column_int(s.get(), 5));
        return true;
    }

    std::vector<SearchHit> exact_scan(const std::vector<float>& q, size_t k) const {
        struct Cand {
            float       distance = 0.0f;
            std::string uid;
        };
        std::vector<Cand> cands;
        Stmt s = prepare(db, "SELECT symbol_uid,qname,kind,file,language FROM symbols");
        while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
            const std::string doc = symbol_document(col_text(s.get(), 1), col_text(s.get(), 2),
                                                    col_text(s.get(), 3), col_text(s.get(), 4));
            cands.push_back(Cand{cosine_distance(q, semantic_embed(doc)), col_text(s.get(), 0)});
        }
        std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
            if (a.distance != b.distance) return a.distance < b.distance;
            return a.uid < b.uid;
        });
        if (cands.size() > k) cands.resize(k);
        std::vector<SearchHit> hits;
        hits.reserve(cands.size());
        for (const auto& c : cands) {
            SearchHit h;
            if (!hit_for_uid(c.uid, h)) continue;
            h.distance = c.distance;
            h.approximate = false;
            hits.push_back(std::move(h));
        }
        return hits;
    }

    bool build_semantic_index(size_t M, size_t ef_construction) {
        struct Rec {
            std::string uid;
            std::string qname;
            std::string kind;
            std::string file;
            std::string language;
        };
        std::vector<Rec> recs;
        {
            Stmt s = prepare(db, "SELECT symbol_uid,qname,kind,file,language FROM symbols "
                                 "ORDER BY symbol_uid");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                Rec r;
                r.uid = col_text(s.get(), 0);
                r.qname = col_text(s.get(), 1);
                r.kind = col_text(s.get(), 2);
                r.file = col_text(s.get(), 3);
                r.language = col_text(s.get(), 4);
                recs.push_back(std::move(r));
            }
        }
        if (recs.empty()) {
            semantic.reset();
            semantic_ids.clear();
            semantic_attempted = true;
            return false;
        }

        ann::HnswConfig cfg;
        cfg.M = M;
        cfg.Mmax0 = M * 2;
        cfg.ef_construction = ef_construction;
        /* The build path honours the same hnsw.ef_search knob as queries: the
         * registry default (82) is the measured recall-0.95 beam. */
        cfg.ef_search = 82;
        if (const auto tunable = cyber::tune::harness_tunables().get("hnsw.ef_search");
            tunable && tunable->value >= 1.0) {
            cfg.ef_search = static_cast<size_t>(tunable->value);
        }
        auto idx = std::make_unique<ann::HnswIndex>(cfg, ann::Metric::Cosine);
        std::vector<std::string> ids;
        ids.reserve(recs.size());
        for (size_t i = 0; i < recs.size(); ++i) {
            if (i > 0xFFFFFFFFull) break; /* HNSW ids are uint32 */
            const std::vector<float> v = semantic_embed(
                symbol_document(recs[i].qname, recs[i].kind, recs[i].file, recs[i].language));
            idx->insert(static_cast<uint32_t>(i), v.data(), v.size());
            ids.push_back(recs[i].uid);
        }

        /* Persist next to the ledger (best effort; the in-memory index is the
         * source of truth for this process). */
        if (idx->save(semantic_index_path())) {
            std::ofstream out(semantic_map_path(), std::ios::binary | std::ios::trunc);
            if (out) {
                for (const auto& id : ids) out << id << '\n';
            }
        }
        semantic = std::move(idx);
        semantic_ids = std::move(ids);
        semantic_attempted = true;
        return true;
    }

    std::vector<SearchHit> semantic_search(std::string_view query, size_t k, size_t ef) const {
        std::vector<SearchHit> hits;
        if (k == 0) return hits;
        const std::vector<float> q = semantic_embed(query);
        if (!semantic && !semantic_attempted) load_semantic();
        if (semantic && semantic->size() > 0) {
            const auto raw = semantic->search(q.data(), q.size(), k, ef);
            hits.reserve(raw.size());
            for (const auto& [id, dist] : raw) {
                if (id >= semantic_ids.size()) continue;
                SearchHit h;
                /* Re-resolve against the live table: a removed symbol can never
                 * be returned from a stale persisted index. */
                if (!hit_for_uid(semantic_ids[id], h)) continue;
                h.distance = dist;
                h.approximate = true;
                hits.push_back(std::move(h));
            }
            return hits;
        }
        return exact_scan(q, k);
    }

    size_t semantic_index_size() const {
        if (!semantic && !semantic_attempted) load_semantic();
        return semantic ? semantic->size() : 0;
    }
};

WorkspaceIndexer::WorkspaceIndexer(std::filesystem::path db_path)
    : impl_(std::make_unique<Impl>(std::move(db_path))) {}
WorkspaceIndexer::~WorkspaceIndexer() = default;
WorkspaceIndexer::WorkspaceIndexer(WorkspaceIndexer&&) noexcept = default;
WorkspaceIndexer& WorkspaceIndexer::operator=(WorkspaceIndexer&&) noexcept = default;

IndexResult WorkspaceIndexer::index(const std::filesystem::path& root,
                                    const IndexLimits& limits) {
    return impl_->index(root, limits);
}

bool WorkspaceIndexer::stats(WorkspaceStats& out, uint32_t cluster_limit) const {
    return impl_->stats(out, cluster_limit);
}

std::vector<QueryHit> WorkspaceIndexer::query_name(std::string_view name, size_t limit) const {
    return impl_->query_name(name, limit);
}

std::vector<IncludeRef> WorkspaceIndexer::query_who_includes(std::string_view name,
                                                             size_t limit) const {
    return impl_->query_who_includes(name, limit);
}

std::vector<QueryHit> WorkspaceIndexer::query_namespace(std::string_view ns, size_t limit) const {
    return impl_->query_namespace(ns, limit);
}

std::vector<std::string> WorkspaceIndexer::check_staleness(size_t max_files) const {
    return impl_->check_staleness(max_files);
}

std::vector<SymbolBridgeScore> WorkspaceIndexer::compute_symbol_bridge_scores(
    std::string_view seed_name, size_t max_nodes) const {
    return impl_->compute_symbol_bridge_scores(seed_name, max_nodes);
}

std::string WorkspaceIndexer::digest() const { return impl_->digest(); }

std::vector<kg::SemanticCandidate> WorkspaceIndexer::semantic_edge_candidates() const {
    return impl_->semantic_edge_candidates();
}

kg::SemanticEdgeBaseline WorkspaceIndexer::semantic_edge_baseline(
    const std::vector<kg::LabelledEdge>& labelled,
    const kg::SemanticCorpusFacts& corpus,
    const std::string& expected_fixture_sha256) const {
    return impl_->semantic_edge_baseline(labelled, corpus, expected_fixture_sha256);
}

std::vector<SecretFinding> WorkspaceIndexer::secret_findings(size_t limit) const {
    return impl_->secret_findings(limit);
}

bool WorkspaceIndexer::secret_report(SecretScanSummary& out) const {
    return impl_->secret_report(out);
}

std::string WorkspaceIndexer::secret_report_json() const {
    return impl_->secret_report_json();
}

SecretExportDecision WorkspaceIndexer::decide_export(const RepoEntry& entry,
                                                     UsePurpose purpose) const {
    return impl_->decide_export(entry, purpose);
}

bool WorkspaceIndexer::build_semantic_index(size_t M, size_t ef_construction) {
    return impl_->build_semantic_index(M, ef_construction);
}

std::vector<SearchHit> WorkspaceIndexer::semantic_search(std::string_view query, size_t k,
                                                         size_t ef) const {
    return impl_->semantic_search(query, k, ef);
}

size_t WorkspaceIndexer::semantic_index_size() const { return impl_->semantic_index_size(); }

/* ===================================================== gc / dedupe commands */

namespace {

/* Distinct payloads the workspace ledger still references (MEM-05). */
std::set<std::string> live_payload_blobs(sqlite3* db) {
    std::set<std::string> live;
    Stmt s = prepare(db, "SELECT DISTINCT sha256 FROM files WHERE sha256<>''");
    while (SqliteApi::get().step(s.get()) == SQLITE_ROW) live.insert(col_text(s.get(), 0));
    return live;
}

} // namespace

int run_workspace_gc(const std::string& db_path, bool apply, bool vacuum) {
    try {
        if (db_path.empty()) {
            std::cerr << "workspace gc: --db <path> required\n";
            return 1;
        }
        const uint64_t alloc_before = db_family_alloc_bytes(db_path);
        std::string why;
        sqlite3* raw = open_workspace_db_rw(db_path, why);
        if (raw == nullptr) {
            std::cerr << "workspace gc: refused: " << why << "\n";
            return 2;
        }
        DbHandle handle{raw};
        sqlite3* db = handle.db;
        if (!table_exists(db, "repos") || !table_exists(db, "files") ||
            !table_exists(db, "meta")) {
            std::cerr << "workspace gc: refused: " << db_path
                      << " is not a workspace index (missing repos/files/meta)\n";
            return 2;
        }

        /* Merge the WAL into the main DB so the receipt digest is taken over a
         * stable file, then take the exclusive lock (readers included). */
        checkpoint_truncate(db);
        if (!begin_exclusive(db)) {
            std::cerr << "workspace gc: refused: database is in use by another process\n";
            return 2;
        }

        const GcCounts predicted = count_gc_orphans(db);
        const std::string sha_before = apply ? file_sha256_streaming(db_path) : std::string{};
        GcCounts removed;
        if (apply) {
            removed.files_no_repo = exec_delete(
                db, "DELETE FROM files WHERE NOT EXISTS("
                    "SELECT 1 FROM repos r WHERE r.repo_uid=files.repo_uid)");
            removed.symbols_no_file = exec_delete(
                db, "DELETE FROM symbols WHERE NOT EXISTS("
                    "SELECT 1 FROM files f WHERE f.repo_uid=symbols.repo_uid AND f.rel_path=symbols.file)");
            removed.edges_missing_endpoint = exec_delete(
                db, "DELETE FROM edges WHERE NOT EXISTS("
                    "SELECT 1 FROM symbols s WHERE s.symbol_uid=edges.from_uid) OR NOT EXISTS("
                    "SELECT 1 FROM symbols s WHERE s.symbol_uid=edges.to_uid)");
            removed.proposals_ref_gone = exec_delete(
                db, "DELETE FROM proposals WHERE NOT EXISTS("
                    "SELECT 1 FROM symbols s WHERE s.symbol_uid=proposals.ref_uid)");
            if (exec_rc(db, "COMMIT") != SQLITE_OK) {
                std::cerr << "workspace gc: commit failed: " << SqliteApi::get().errmsg(db) << "\n";
                exec_rc(db, "ROLLBACK");
                return 2;
            }
        } else {
            exec_rc(db, "ROLLBACK");
        }

        /* Orphan chunk sweep only when a payload store is actually attached. */
        std::string chunk_line = "NODATA:no-index-payload-store";
        std::error_code ec;
        if (fs::is_directory(db_path + ".chunks", ec)) {
            cyber::storage::ChunkStore store(db_path + ".chunks");
            const uint64_t released = cyber::storage::reconcile_chunk_store(
                store, db_path + ".chunks", live_payload_blobs(db), 0);
            const auto r = store.gc(0, !apply);
            chunk_line = "manifests_removed=" + std::to_string(r.manifests_removed) +
                         " chunks_removed=" + std::to_string(r.chunks_removed) +
                         " allocated_bytes_freed=" + std::to_string(r.allocated_bytes_freed) +
                         " quarantined=" + std::to_string(r.quarantined) +
                         " stale_released=" + std::to_string(released);
            if (apply) {
                std::string err;
                store.compact_ledger(&err);
            }
        }

        std::string sha_after;
        std::string receipt_sha;
        if (apply) {
            if (vacuum && exec_rc(db, "VACUUM") != SQLITE_OK) {
                std::cerr << "workspace gc: vacuum failed: " << SqliteApi::get().errmsg(db) << "\n";
            }
            checkpoint_truncate(db);
            sha_after = file_sha256_streaming(db_path);
            if (removed.total() != 0) {
                const std::string canonical =
                    "cyber-workspace-gc-v1\nfiles_no_repo=" + std::to_string(removed.files_no_repo) +
                    "\nsymbols_no_file=" + std::to_string(removed.symbols_no_file) +
                    "\nedges_missing_endpoint=" + std::to_string(removed.edges_missing_endpoint) +
                    "\nproposals_ref_gone=" + std::to_string(removed.proposals_ref_gone) +
                    "\ndb_sha_before=" + sha_before + "\ndb_sha_after=" + sha_after;
                receipt_sha = cyber::core::sha256_hex(canonical);
                meta_set(db, "gc:files_no_repo", std::to_string(removed.files_no_repo));
                meta_set(db, "gc:symbols_no_file", std::to_string(removed.symbols_no_file));
                meta_set(db, "gc:edges_missing_endpoint", std::to_string(removed.edges_missing_endpoint));
                meta_set(db, "gc:proposals_ref_gone", std::to_string(removed.proposals_ref_gone));
                meta_set(db, "gc:deleted_total", std::to_string(removed.total()));
                meta_set(db, "gc:db_sha_before", sha_before);
                meta_set(db, "gc:db_sha_after", sha_after);
                meta_set(db, "gc:receipt_sha", receipt_sha);
            }
        }
        const uint64_t alloc_after = db_family_alloc_bytes(db_path);

        std::cout << "GC mode=" << (apply ? "apply" : "dry-run") << " db=" << db_path << "\n";
        if (apply) {
            std::cout << "GC deleted files_no_repo=" << removed.files_no_repo
                      << " symbols_no_file=" << removed.symbols_no_file
                      << " edges_missing_endpoint=" << removed.edges_missing_endpoint
                      << " proposals_ref_gone=" << removed.proposals_ref_gone
                      << " total=" << removed.total() << "\n";
        } else {
            std::cout << "GC would delete files_no_repo=" << predicted.files_no_repo
                      << " symbols_no_file=" << predicted.symbols_no_file
                      << " edges_missing_endpoint=" << predicted.edges_missing_endpoint
                      << " proposals_ref_gone=" << predicted.proposals_ref_gone
                      << " total=" << predicted.total() << "\n";
        }
        std::cout << "GC orphan_chunks=" << chunk_line << "\n";
        std::cout << "GC allocated_before=" << alloc_before << " allocated_after=" << alloc_after
                  << " (st_blocks*512 of db+wal+shm)\n";
        if (apply) {
            std::cout << "GC db_sha_before=" << sha_before << " db_sha_after=" << sha_after
                      << "\n";
            if (!receipt_sha.empty()) {
                std::cout << "GC receipt_sha=" << receipt_sha << "\n";
            } else {
                std::cout << "GC receipt=unchanged (no rows deleted)\n";
            }
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "workspace gc: " << e.what() << "\n";
        return 2;
    }
}

int run_workspace_dedupe(const std::string& db_path, bool apply) {
    try {
        if (db_path.empty()) {
            std::cerr << "workspace dedupe: --db <path> required\n";
            return 1;
        }
        const uint64_t alloc_before = db_family_alloc_bytes(db_path);
        std::string why;
        sqlite3* raw = open_workspace_db_rw(db_path, why);
        if (raw == nullptr) {
            std::cerr << "workspace dedupe: refused: " << why << "\n";
            return 2;
        }
        DbHandle handle{raw};
        sqlite3* db = handle.db;
        if (!table_exists(db, "files") || !table_exists(db, "meta")) {
            std::cerr << "workspace dedupe: refused: " << db_path
                      << " is not a workspace index (missing files/meta)\n";
            return 2;
        }
        checkpoint_truncate(db);
        if (!begin_exclusive(db)) {
            std::cerr << "workspace dedupe: refused: database is in use by another process\n";
            return 2;
        }

        const DedupeSummary sum = summarize_duplicates(db);

        /* A payload store exists only if an operator attached one; the index
         * itself never writes file payloads. */
        std::string state = "NODATA:no-index-payload-store";
        uint64_t store_before = 0;
        uint64_t store_after = 0;
        std::string store_line = "NODATA:no-index-payload-store";
        std::error_code ec;
        if (fs::is_directory(db_path + ".chunks", ec)) {
            cyber::storage::ChunkStore store(db_path + ".chunks");
            store_before = store.allocated_bytes();
            const uint64_t released = cyber::storage::reconcile_chunk_store(
                store, db_path + ".chunks", live_payload_blobs(db), 0);
            const auto r = store.gc(0, !apply);
            store_after = store.allocated_bytes();
            const auto refs = store.ref_stats();
            state = "CHUNK-STORE";
            store_line = "allocated_before=" + std::to_string(store_before) +
                         " allocated_after=" + std::to_string(store_after) +
                         " live_blobs=" + std::to_string(refs.live_blobs) +
                         " total_refs=" + std::to_string(refs.total_refs) +
                         " chunks_removed=" + std::to_string(r.chunks_removed) +
                         " allocated_bytes_freed=" + std::to_string(r.allocated_bytes_freed) +
                         " quarantined=" + std::to_string(r.quarantined) +
                         " stale_released=" + std::to_string(released);
            if (apply) {
                std::string err;
                store.compact_ledger(&err);
            }
        }

        std::string receipt_sha;
        if (apply) {
            const std::string canonical =
                "cyber-workspace-dedupe-v1\ngroups=" + std::to_string(sum.groups) +
                "\nfile_rows=" + std::to_string(sum.file_rows) +
                "\napparent_bytes=" + std::to_string(sum.apparent_bytes) +
                "\nallocated_bytes=" + std::to_string(sum.allocated_bytes) +
                "\nreclaimable_apparent=" + std::to_string(sum.reclaimable_apparent) +
                "\nreclaimable_allocated=" + std::to_string(sum.reclaimable_allocated) +
                "\nstore_state=" + state + "\nstore_allocated_before=" +
                std::to_string(store_before) + "\nstore_allocated_after=" +
                std::to_string(store_after);
            receipt_sha = cyber::core::sha256_hex(canonical);
            const std::string previous = meta_value(db, "dedupe:receipt_sha");
            if (previous != receipt_sha) {
                meta_set(db, "dedupe:groups", std::to_string(sum.groups));
                meta_set(db, "dedupe:file_rows", std::to_string(sum.file_rows));
                meta_set(db, "dedupe:apparent_bytes", std::to_string(sum.apparent_bytes));
                meta_set(db, "dedupe:allocated_bytes", std::to_string(sum.allocated_bytes));
                meta_set(db, "dedupe:reclaimable_apparent", std::to_string(sum.reclaimable_apparent));
                meta_set(db, "dedupe:reclaimable_allocated", std::to_string(sum.reclaimable_allocated));
                meta_set(db, "dedupe:store_state", state);
                meta_set(db, "dedupe:store_allocated_before", std::to_string(store_before));
                meta_set(db, "dedupe:store_allocated_after", std::to_string(store_after));
                meta_set(db, "dedupe:receipt_sha", receipt_sha);
            }
        }
        if (apply) {
            if (exec_rc(db, "COMMIT") != SQLITE_OK) {
                std::cerr << "workspace dedupe: commit failed: " << SqliteApi::get().errmsg(db)
                          << "\n";
                exec_rc(db, "ROLLBACK");
                return 2;
            }
        } else {
            exec_rc(db, "ROLLBACK");
        }
        const uint64_t alloc_after = db_family_alloc_bytes(db_path);

        std::cout << "DEDUPE mode=" << (apply ? "apply" : "dry-run") << " db=" << db_path << "\n";
        std::cout << "DEDUPE groups=" << sum.groups << " file_rows=" << sum.file_rows
                  << " max_group_rows=" << sum.max_group_rows
                  << " apparent_bytes=" << sum.apparent_bytes
                  << " allocated_bytes=" << sum.allocated_bytes
                  << " reclaimable_apparent=" << sum.reclaimable_apparent
                  << " reclaimable_allocated=" << sum.reclaimable_allocated << "\n";
        std::cout << "DEDUPE store=" << state << " " << store_line << "\n";
        std::cout << "DEDUPE allocated_before=" << alloc_before
                  << " allocated_after=" << alloc_after << " (st_blocks*512 of db+wal+shm)\n";
        if (apply) {
            std::cout << "DEDUPE receipt_sha=" << receipt_sha << "\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "workspace dedupe: " << e.what() << "\n";
        return 2;
    }
}

/* W13 F2: drain one batch of the proposal triage queue over an existing
 * workspace ledger.  `max_promotions` 0 keeps the derived batch cap.  The
 * summary line is the operator receipt: what was scanned, what was provable,
 * what was promoted and why the rest was refused. */
int run_workspace_triage(const std::string& db_path, size_t max_promotions) {
    try {
        if (db_path.empty()) {
            std::cerr << "workspace triage: --db <path> required\n";
            return 1;
        }
        std::string why;
        sqlite3* raw = open_workspace_db_rw(db_path, why);
        if (raw == nullptr) {
            std::cerr << "workspace triage: refused: " << why << "\n";
            return 2;
        }
        DbHandle handle{raw};
        sqlite3* db = handle.db;
        if (!table_exists(db, "symbols") || !table_exists(db, "proposals") ||
            !table_exists(db, "meta")) {
            std::cerr << "workspace triage: refused: " << db_path
                      << " is not a workspace index (missing symbols/proposals/meta)\n";
            return 2;
        }

        RunState st;
        IndexResult res;
        IndexLimits limits;
        st.db    = db;
        st.lim   = &limits;
        st.res   = &res;
        st.start = std::chrono::steady_clock::now();

        std::vector<RepoRootEntry> repo_roots;
        {
            Stmt s = prepare(db, "SELECT repo_uid,root_path FROM repos");
            while (SqliteApi::get().step(s.get()) == SQLITE_ROW) {
                repo_roots.push_back({norm_abs(col_text(s.get(), 1)), col_text(s.get(), 0)});
            }
        }
        std::sort(repo_roots.begin(), repo_roots.end(),
                  [](const RepoRootEntry& a, const RepoRootEntry& b) {
                      if (a.root.size() != b.root.size()) return a.root.size() > b.root.size();
                      return a.root < b.root;
                  });
        std::map<std::string, fs::path> root_by_uid;
        for (const auto& r : repo_roots) root_by_uid[r.uid] = r.root;

        std::map<std::string, RepoBuild> build_evidence;
        std::map<std::string, std::string> name_to_repo;
        discover_build_evidence(st, db, repo_roots, build_evidence, name_to_repo);

        const PromotionSummary sum =
            promote_proposals(st, db, root_by_uid, build_evidence, max_promotions);

        std::cout << "TRIAGE db=" << db_path << "\n";
        std::cout << "TRIAGE proposals=" << sum.proposals << " examined=" << sum.examined
                  << " eligible=" << sum.eligible << " promoted=" << sum.promoted
                  << " cap=" << sum.cap << " capped=" << sum.capped << "\n";
        const auto rank_of = [&sum](const char* name) {
            const auto it = sum.rank.find(name);
            return it == sum.rank.end() ? size_t{0} : it->second;
        };
        std::cout << "TRIAGE rank exact-usr=" << rank_of("exact-usr")
                  << " compdb-lsp=" << rank_of("compdb-lsp")
                  << " compdb=" << rank_of("compdb") << " lsp=" << rank_of("lsp")
                  << " none=" << rank_of("none") << "\n";
        std::cout << "TRIAGE refused";
        for (const char* reason : {"no-compdb", "ambiguous-qname", "no-parser"}) {
            const auto it = sum.refused.find(reason);
            std::cout << " " << reason << "="
                      << (it == sum.refused.end() ? 0 : it->second);
        }
        std::cout << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "workspace triage: " << e.what() << "\n";
        return 2;
    }
}

/* ================================================= indexer dispatch receipt */

namespace {

std::string workspace_host_id() {
    char buf[256] = {};
    if (::gethostname(buf, sizeof(buf) - 1) == 0 && buf[0] != '\0') {
        return std::string(buf);
    }
    return "unknown-host";
}

IndexerKernelCounters make_kernel_counters(const char* name, uint64_t avx2, uint64_t scalar,
                                           uint64_t fallback, const IndexerRungInfo& rung) {
    IndexerKernelCounters k;
    k.kernel = name;
    k.avx2_calls = avx2;
    k.scalar_calls = scalar;
    k.fallback_calls = fallback;
    k.advertised_avx2 = true;
    if (rung.avx2) {
        if (avx2 > 0 && scalar == 0 && fallback == 0) {
            k.state = "ATTESTED:avx2-only";
        } else if (scalar > 0 || fallback > 0) {
            k.state = "FAIL:scalar-calls-on-avx2-host";
        } else {
            k.state = "NODATA:kernel-not-exercised";
        }
    } else if (rung.hw_avx2 && rung.forced_scalar) {
        k.state = scalar > 0 ? "NODATA:scalar-fallback-exercised"
                             : "NODATA:kernel-not-exercised";
    } else {
        k.state = "NODATA:avx2-unsupported";
    }
    return k;
}

} // namespace

void reset_indexer_dispatch_counters() {
    g_ws_hash_avx2.store(0, std::memory_order_relaxed);
    g_ws_hash_scalar.store(0, std::memory_order_relaxed);
    g_ws_hash_fallback.store(0, std::memory_order_relaxed);
    g_ws_sniff_avx2.store(0, std::memory_order_relaxed);
    g_ws_sniff_scalar.store(0, std::memory_order_relaxed);
    g_ws_sniff_fallback.store(0, std::memory_order_relaxed);
}

IndexerDispatchReceipt indexer_dispatch_receipt() {
    const IndexerRungInfo& rung = indexer_rung_info();
    IndexerDispatchReceipt r;
    r.host_id = workspace_host_id();
    r.avx2_attested = rung.hw_avx2;
    r.selected_rung = rung.rung;
    r.kernels.push_back(make_kernel_counters(
        "indexer.sha256_batch8", g_ws_hash_avx2.load(std::memory_order_relaxed),
        g_ws_hash_scalar.load(std::memory_order_relaxed),
        g_ws_hash_fallback.load(std::memory_order_relaxed), rung));
    r.kernels.push_back(make_kernel_counters(
        "indexer.binary_sniff", g_ws_sniff_avx2.load(std::memory_order_relaxed),
        g_ws_sniff_scalar.load(std::memory_order_relaxed),
        g_ws_sniff_fallback.load(std::memory_order_relaxed), rung));

    bool any_fail = false;
    bool all_attested = true;
    bool any_nodata = false;
    for (const auto& k : r.kernels) {
        if (k.state.rfind("FAIL:", 0) == 0) any_fail = true;
        if (k.state != "ATTESTED:avx2-only") all_attested = false;
        if (k.state.rfind("NODATA:", 0) == 0) any_nodata = true;
    }
    if (!rung.hw_avx2) {
        r.state = "NODATA:avx2-unsupported";
    } else if (rung.forced_scalar) {
        r.state = "NODATA:scalar-fallback-exercised";
    } else if (any_fail) {
        r.state = "FAIL:dispatch-attestation";
    } else if (all_attested) {
        r.state = "ATTESTED:avx2-only";
    } else if (any_nodata) {
        r.state = "NODATA:kernel-not-exercised";
    } else {
        r.state = "FAIL:dispatch-attestation";
    }
    r.receipt_sha256 =
        cyber::core::sha256_hex(std::string_view(render_indexer_dispatch_receipt(r)));
    return r;
}

std::string render_indexer_dispatch_receipt(const IndexerDispatchReceipt& receipt) {
    std::string out = "workspace-indexer-dispatch-v1\n";
    out += "host_id=" + receipt.host_id + "\n";
    out += "avx2_attested=" + std::string(receipt.avx2_attested ? "1" : "0") + "\n";
    out += "selected_rung=" + receipt.selected_rung + "\n";
    out += "state=" + receipt.state + "\n";
    for (const auto& k : receipt.kernels) {
        out += "kernel=" + k.kernel + "|advertised_avx2=" +
               std::string(k.advertised_avx2 ? "1" : "0") + "|avx2=" +
               std::to_string(k.avx2_calls) + "|scalar=" +
               std::to_string(k.scalar_calls) + "|fallback=" +
               std::to_string(k.fallback_calls) + "|state=" + k.state + "\n";
    }
    return out;
}

/* ================================================= self-check probe seam ==== */

namespace {

bool file_family_contains(const fs::path& db, std::string_view needle) {
    if (needle.empty()) return false;
    for (const char* suffix : {"", "-wal", "-shm"}) {
        std::ifstream in(db.string() + suffix, std::ios::binary);
        if (!in) continue;
        std::vector<char> buf((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
        if (std::string_view(buf.data(), buf.size()).find(needle) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

struct ProbeDirCleanup {
    fs::path path;
    ~ProbeDirCleanup() {
        if (!path.empty()) {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    }
};

} // namespace

WorkspaceProbeResult workspace_dispatch_probe() {
    WorkspaceProbeResult out;
    reset_indexer_dispatch_counters();
    std::vector<std::string> inputs;
    inputs.reserve(16);
    for (int i = 0; i < 16; ++i) {
        inputs.push_back("indexer-dispatch-probe-" + std::to_string(i) +
                         "-0123456789abcdef0123456789abcdef");
    }
    std::vector<std::string> hex;
    hash_strings_hex(inputs, hex);
    const char probe_bytes[] = {'a', 'b', 'c', '\0', 'd', 'e', 'f'};
    const bool nul = indexer_contains_nul(probe_bytes, sizeof(probe_bytes));
    const IndexerDispatchReceipt receipt = indexer_dispatch_receipt();
    if (receipt.state == "ATTESTED:avx2-only" && !hex.empty() && hex[0].size() == 64 && nul &&
        receipt.receipt_sha256.size() == 64) {
        out.proved = true;
        out.state = "OK:" + receipt.state;
        out.receipt_sha256 = receipt.receipt_sha256;
        out.detail = receipt.selected_rung + " kernels=" +
                     std::to_string(receipt.kernels.size());
        return out;
    }
    out.state = receipt.state.empty() ? "NODATA:dispatch-not-proven" : receipt.state;
    out.detail = render_indexer_dispatch_receipt(receipt);
    return out;
}

WorkspaceProbeResult workspace_secret_scan_probe() {
    WorkspaceProbeResult out;
    const char* tmpbase = std::getenv("TMPDIR");
    fs::path base = (tmpbase != nullptr && tmpbase[0] != '\0')
                        ? fs::path(tmpbase)
                        : fs::path("/tmp/opencode");
    std::error_code ec;
    fs::create_directories(base, ec);
    std::string tmpl = (base / "cyber_ws_probe_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (::mkdtemp(buf.data()) == nullptr) {
        out.state = "NODATA:probe-tempdir-failed";
        return out;
    }
    ProbeDirCleanup cleanup{fs::path(buf.data())};
    const fs::path root = cleanup.path;
    const fs::path repo = root / "repo";
    fs::create_directories(repo / "src", ec);
    const std::string probe_key_a =
        std::string("sk") + "-probe-" + "0123456789abcdefghijklmn";
    const std::string probe_key_b =
        std::string("sk") + "-probe-" + "zyxwvutsrqponmlkjihg";
    {
        std::ofstream cmake(repo / "CMakeLists.txt", std::ios::binary | std::ios::trunc);
        cmake << "cmake_minimum_required(VERSION 3.25)\nproject(secret_probe)\n";
        std::ofstream cpp(repo / "src" / "main.cpp", std::ios::binary | std::ios::trunc);
        cpp << "const char* probe_key() {\n"
               "    return \""
            << probe_key_a << "\";\n"
                            "}\n"
                            "int probe_fn() { return 0; }\n";
        std::ofstream env(repo / ".env", std::ios::binary | std::ios::trunc);
        env << "PROBE_API_KEY=" << probe_key_b << "\n";
    }
    const fs::path db = root / "probe.sqlite";
    const char* old_lsp = std::getenv("CYBER_LSP_DISABLE");
    const bool had_lsp = old_lsp != nullptr;
    const std::string saved_lsp = had_lsp ? old_lsp : "";
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    IndexResult res;
    bool index_ok = false;
    SecretScanSummary summary;
    std::vector<SecretFinding> findings;
    SecretExportDecision export_decision;
    std::string report_json;
    try {
        WorkspaceIndexer idx(db);
        res = idx.index(root, IndexLimits{});
        index_ok = !res.truncated;
        idx.secret_report(summary);
        findings = idx.secret_findings(100);
        report_json = idx.secret_report_json();
        RepoEntry entry;
        if (!findings.empty()) {
            entry.repo_uid = findings.front().repo_uid;
            entry.root_path = repo.string();
            entry.rights = classify_rights(repo);
            entry.privacy = PrivacyClass::LocalOnly;
            entry.present = true;
            export_decision = idx.decide_export(entry);
        }
    } catch (...) {
        index_ok = false;
    }
    if (had_lsp) {
        ::setenv("CYBER_LSP_DISABLE", saved_lsp.c_str(), 1);
    } else {
        ::unsetenv("CYBER_LSP_DISABLE");
    }
    const bool plaintext_absent =
        !file_family_contains(db, probe_key_a) && !file_family_contains(db, probe_key_b) &&
        report_json.find(probe_key_a) == std::string::npos &&
        report_json.find(probe_key_b) == std::string::npos;
    const bool hash_shape =
        !findings.empty() && findings.front().value_sha256.size() == 64 &&
        findings.front().length > 0;
    if (index_ok && summary.scanned && summary.findings >= 2 && summary.export_blocked &&
        plaintext_absent && hash_shape && !export_decision.allowed) {
        const std::string material = "workspace-secret-scan-probe-v1|findings=" +
                                     std::to_string(summary.findings) + "|files=" +
                                     std::to_string(summary.files_with_findings) +
                                     "|scanned=" +
                                     std::to_string(summary.files_scanned_last_run) +
                                     "|report=" + report_json;
        out.proved = true;
        out.state = "OK:secret-scan-span-only";
        out.receipt_sha256 = cyber::core::sha256_hex(std::string_view(material));
        out.detail = "findings=" + std::to_string(summary.findings) +
                     " export=" + export_decision.reason;
        return out;
    }
    out.state = !index_ok ? "NODATA:probe-index-failed"
                          : !summary.scanned ? "NODATA:secret-scan-not-run"
                          : !plaintext_absent ? "FAIL:secret-plaintext-in-ledger"
                          : !export_decision.allowed ? "NODATA:export-not-denied"
                          : "NODATA:secret-scan-probe-failed";
    out.detail = "findings=" + std::to_string(summary.findings) +
                 " scanned=" + std::to_string(summary.files_scanned_last_run);
    return out;
}

WorkspaceProbeResult workspace_self_check_probe() {
    const WorkspaceProbeResult secret = workspace_secret_scan_probe();
    const WorkspaceProbeResult dispatch = workspace_dispatch_probe();
    WorkspaceProbeResult out;
    if (!secret.proved) {
        out.state = secret.state;
        out.detail = secret.detail;
        return out;
    }
    if (!dispatch.proved) {
        out.state = dispatch.state;
        out.detail = dispatch.detail;
        return out;
    }
    const std::string material = "workspace-self-check-probe-v1|" + secret.receipt_sha256 +
                                 "|" + dispatch.receipt_sha256;
    out.proved = true;
    out.state = "OK:workspace-secret-scan+indexer-dispatch";
    out.receipt_sha256 = cyber::core::sha256_hex(std::string_view(material));
    out.detail = secret.detail + "; " + dispatch.detail;
    return out;
}

} // namespace cyber::workspace
