/*
 * Plan 31 §4.4 (CW_31_20): pre-descent directory pruner, per-repo bounded
 * budget, duplicate-repository linking and workspace hygiene in
 * src/adapter/workspace_index.cpp.
 *
 * One synthetic workspace root holds:
 *   .preserve-<n>/   a repository with thousands of files   -> pruned
 *   .dist-snap/      a bulk snapshot carrying a manifest     -> pruned
 *   vendor/          a vendored tree carrying a manifest     -> pruned
 *   node_modules/    a dependency tree carrying a manifest   -> pruned
 *   build/ data/ plans/ receipts/   stray artifact trees     -> hygiene warning
 *   repo_a, repo_b   byte-identical repositories            -> repo_b linked
 *   repo_c           a distinct repository carrying
 *                    .opencode/state/cwm/... region blobs   -> CWM pruned
 *
 * The pruned run must stay bounded (max_seconds = 10), index the three real
 * repositories, link the copy through duplicate_of_repo_uid and warn about the
 * stray trees.  The negative control (CYBER_WS_NO_PRUNE=1) must walk far past
 * that bound, proving the assertions are not vacuous.
 */

#include "cyber/workspace_index.hpp"

#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <string>
#include <vector>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::workspace::IndexLimits;
using cyber::workspace::IndexResult;
using cyber::workspace::WorkspaceIndexer;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

constexpr int kPreserveFiles = 3000; /* "thousands", not a handful */
constexpr int kDistSnapFiles = 128;
constexpr int kCwmBlobs = 64;
constexpr int kMaxSeconds = 10;

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

fs::path make_root(const std::string& tag) {
    static int counter = 0;
    std::error_code ec;
    const fs::path base = "/tmp/opencode";
    fs::create_directories(base, ec);
    const fs::path p =
        base / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

std::string db_scalar(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    if (api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        h == nullptr) {
        return {};
    }
    std::string out;
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        if (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            if (t != nullptr) {
                out.assign(reinterpret_cast<const char*>(t),
                           static_cast<size_t>(api.column_bytes(st, 0)));
            }
        }
        api.finalize(st);
    }
    api.close_v2(h);
    return out;
}

uint64_t db_u64(const fs::path& db, const std::string& sql) {
    const std::string v = db_scalar(db, sql);
    return v.empty() ? 0 : std::stoull(v);
}

std::vector<std::string> db_rows(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    std::vector<std::string> out;
    sqlite3* h = nullptr;
    if (api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        h == nullptr) {
        return out;
    }
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        while (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            out.emplace_back(t == nullptr ? "" : reinterpret_cast<const char*>(t),
                             t == nullptr ? 0u : static_cast<size_t>(api.column_bytes(st, 0)));
        }
        api.finalize(st);
    }
    api.close_v2(h);
    return out;
}

/* Writable connection for test fixtures: the workspace indexer itself owns the
 * only connection while it runs, so seeding happens between two index passes. */
bool db_exec(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    if (api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK ||
        h == nullptr) {
        return false;
    }
    const int rc = api.exec(h, sql.c_str(), nullptr, nullptr, nullptr);
    api.close_v2(h);
    return rc == SQLITE_OK;
}

/* A 0..n-1 integer range as a SQL relation, expanded by SQLite itself. */
std::string range_sql(int n) {
    return "(WITH RECURSIVE c(x) AS (SELECT 0 UNION ALL SELECT x+1 FROM c WHERE x<" +
           std::to_string(n - 1) + ") SELECT x FROM c)";
}

/* Seeds the promotion backlog directly in the ledger:
 *   - `promotable` exact-USR proposals (reference and candidate share a USR);
 *   - `filler` proposals whose candidate symbol does not exist, so the scan
 *     examines them cheaply and refuses them.  They exist only to raise the
 *     open-proposal total (the drain rate is 1% of it).
 * `poison_first` makes the first promotable candidate match the reference
 * NAME but not its USR: the chooser accepts it, the verifier must not. */
bool seed_promotion_backlog(const fs::path& db, int promotable, int filler,
                            bool poison_first) {
    const std::string sym =
        "INSERT INTO symbols(symbol_uid,repo_uid,unit_id,language,usr,qname,kind,file,"
        "line,signature_sha) ";
    std::string sql;
    sql += sym +
           "SELECT 'a_ref_'||printf('%05d',x),'R','u','cpp','usr:ref:'||x,"
           "'ns::r_'||x,'function','synthetic/ref.cpp',x,'sig' FROM " +
           range_sql(promotable) + ";";
    sql += sym + "SELECT 'a_cand_'||printf('%05d',x),'R','u','cpp'," +
           (poison_first ? std::string("CASE WHEN x=0 THEN 'call_0' ELSE 'usr:ref:'||x END")
                         : std::string("'usr:ref:'||x")) +
           ",'ns::fn_'||x,'function','synthetic/ref.cpp',x,'sig' FROM " +
           range_sql(promotable) + ";";
    sql += "INSERT INTO proposals(ref_uid,name,candidate_uids,confidence,reason,"
           "candidate_count) SELECT 'a_ref_'||printf('%05d',x),'call_'||x,"
           "'a_cand_'||printf('%05d',x),'MEDIUM','',1 FROM " +
           range_sql(promotable) + ";";
    if (filler > 0) {
        sql += sym +
               "SELECT 'z_ref_'||printf('%05d',x),'R','u','cpp','usr:z:'||x,"
               "'zs::r_'||x,'function','synthetic/ref.cpp',x,'sig' FROM " +
               range_sql(filler) + ";";
        sql += "INSERT INTO proposals(ref_uid,name,candidate_uids,confidence,reason,"
               "candidate_count) SELECT 'z_ref_'||printf('%05d',x),'zcall_'||x,"
               "'z_missing_'||printf('%05d',x),'MEDIUM','',1 FROM " +
               range_sql(filler) + ";";
    }
    return db_exec(db, sql);
}

struct PromoFixture {
    fs::path root;
    fs::path db;
};

/* One tiny real repository so the indexer has a root, a repo row and a file;
 * the promotion backlog is then seeded into the same ledger. */
PromoFixture make_promo_fixture(const std::string& tag) {
    PromoFixture f;
    f.root = make_root(tag);
    f.db = f.root.parent_path() / (f.root.filename().string() + ".db");
    const fs::path repo = f.root / "repo";
    write_text(repo / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_text(repo / "src" / "a.cpp", "int only_fn() { return 0; }\n");
    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;
    WorkspaceIndexer idx(f.db);
    (void)idx.index(f.root, limits);
    return f;
}

void run_index(const PromoFixture& f) {
    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;
    WorkspaceIndexer idx(f.db);
    (void)idx.index(f.root, limits);
}

/* Force resolution (and therefore the promotion pass) on an otherwise
 * unchanged workspace, without touching any file or symbol row. */
bool force_resolution(const fs::path& db) {
    return db_exec(db, "INSERT OR REPLACE INTO meta(key,value) VALUES('resolved','0');");
}

/* Resolution output as a comparable set: every persisted edge.  Two ledgers
 * built from the same tree must agree exactly, whichever path produced them. */
std::set<std::string> edge_set(const fs::path& db) {
    const auto rows = db_rows(db, "SELECT from_uid||'|'||to_uid||'|'||relation FROM edges");
    return std::set<std::string>(rows.begin(), rows.end());
}

size_t count_substr(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t pos = hay.find(needle); pos != std::string::npos;
         pos = hay.find(needle, pos + needle.size())) {
        ++n;
    }
    return n;
}

/* Redirects fd 2 into a scratch file for the lifetime of the guard so the
 * emitted hygiene warnings can be asserted, not just assumed. */
class StderrCapture {
public:
    StderrCapture() {
        path_ = "/tmp/opencode/stderr_" + std::to_string(::getpid()) + ".log";
        file_ = std::fopen(path_.c_str(), "w");
        if (file_ == nullptr) return;
        saved_ = ::dup(STDERR_FILENO);
        std::fflush(stderr);
        ::dup2(::fileno(file_), STDERR_FILENO);
    }
    ~StderrCapture() { stop(); }
    std::string stop() {
        if (saved_ < 0) return {};
        std::fflush(stderr);
        ::dup2(saved_, STDERR_FILENO);
        ::close(saved_);
        saved_ = -1;
        if (file_ != nullptr) {
            std::fclose(file_);
            file_ = nullptr;
        }
        std::ifstream in(path_);
        return std::string(std::istreambuf_iterator<char>(in),
                           std::istreambuf_iterator<char>());
    }

private:
    int         saved_ = -1;
    FILE*       file_ = nullptr;
    std::string path_;
};

/* Builds one workspace root.  Every call is independent so the two runs of the
 * test start from identical bytes. */
fs::path build_tree() {
    const fs::path root = make_root("wsi_dotdir");

    /* A preserved repository: a real .git marker plus thousands of files. */
    write_text(root / ".preserve-p30" / ".git" / "HEAD", "ref: refs/heads/main\n");
    for (int i = 0; i < kPreserveFiles; ++i) {
        write_text(root / ".preserve-p30" / "src" / ("f" + std::to_string(i) + ".cpp"),
                   "int preserved_" + std::to_string(i) + "() { return " +
                       std::to_string(i) + "; }\n");
    }

    /* A snapshot tree with a manifest: if it were descended into it would be
     * discovered as a repository. */
    write_text(root / ".dist-snap" / "CMakeLists.txt", "project(dist_snap)\n");
    for (int i = 0; i < kDistSnapFiles; ++i) {
        write_text(root / ".dist-snap" / "snap" / ("s" + std::to_string(i) + ".cpp"),
                   "int snap_" + std::to_string(i) + "() { return " + std::to_string(i) +
                       "; }\n");
    }

    /* Vendored and dependency trees, both manifest-bearing. */
    write_text(root / "vendor" / "libx" / "CMakeLists.txt", "project(libx)\n");
    write_text(root / "vendor" / "libx" / "x.cpp", "int vendored_x() { return 0; }\n");
    write_text(root / "node_modules" / "pkg" / "package.json", "{\"name\":\"pkg\"}\n");
    write_text(root / "node_modules" / "pkg" / "index.js", "module.exports = 1;\n");

    /* Stray artifact trees at the workspace root. */
    write_text(root / "build" / "obj" / "x.o", "object");
    write_text(root / "data" / "blob.bin", "data");
    write_text(root / "plans" / "plan.md", "# plan\n");
    write_text(root / "receipts" / "r1.json", "{}\n");

    /* repo_a and repo_b are exact copies (same rel paths, same bytes). */
    for (const char* name : {"repo_a", "repo_b"}) {
        write_text(root / name / ".git" / "HEAD", "ref: refs/heads/main\n");
        write_text(root / name / "include" / "a.hpp", "int alpha_fn();\n");
        write_text(root / name / "src" / "a.cpp", "int alpha_fn() { return 1; }\n");
    }

    /* repo_c carries agent state (CWM region blobs) that is not source. */
    write_text(root / "repo_c" / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_text(root / "repo_c" / "src" / "c.cpp", "int gamma_fn() { return 3; }\n");
    for (int i = 0; i < kCwmBlobs; ++i) {
        write_text(root / "repo_c" / ".opencode" / "state" / "cwm" / "v1" / "regions" /
                       "blobs" / ("blob_" + std::to_string(i) + ".rgn"),
                   "cwm-region-blob");
    }
    /* Agent state and a generated build tree inside the same repository.  Both
     * are heavyweight, non-source trees that must be pruned before descent. */
    for (int i = 0; i < 16; ++i) {
        write_text(root / "repo_c" / ".codex" / "sessions" /
                       ("session_" + std::to_string(i) + ".jsonl"),
                   "{\"type\":\"turn\"}\n");
    }
    write_text(root / "repo_c" / "build_asan" / "CMakeCache.txt", "CMAKE_BUILD_TYPE=Debug\n");
    for (int i = 0; i < 16; ++i) {
        write_text(root / "repo_c" / "build_asan" / "CMakeFiles" /
                       ("obj_" + std::to_string(i) + ".o"),
                   "object");
    }
    return root;
}

bool test_pruned_bounded_linked_and_clean() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_MAX_FILES_PER_REPO");
    const fs::path root = build_tree();
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;

    IndexResult r;
    std::string err;
    double elapsed = 0.0;
    {
        StderrCapture cap;
        const auto t0 = std::chrono::steady_clock::now();
        WorkspaceIndexer idx(db);
        r = idx.index(root, limits);
        elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        err = cap.stop();
    }

    std::cout << "[MEASURED] pruned: repos_seen=" << r.repos_seen
              << " repos_indexed=" << r.repos_indexed << " files_seen=" << r.files_seen
              << " files_indexed=" << r.files_indexed << " elapsed_s=" << elapsed << "\n";

    /* Bounded budget: the huge trees never enter the walk. */
    CHECK(!r.truncated, "pruned run truncated: " + r.reason);
    CHECK(elapsed < static_cast<double>(kMaxSeconds),
          "pruned run took " + std::to_string(elapsed) + "s (budget " +
              std::to_string(kMaxSeconds) + "s)");

    /* Exactly the three real repositories, two independently indexed. */
    CHECK(r.repos_seen == 3, "expected 3 real repos, got " + std::to_string(r.repos_seen));
    CHECK(r.repos_indexed == 2,
          "expected 2 indexed repos, got " + std::to_string(r.repos_indexed));
    CHECK(r.files_seen >= 3, "no file was visited");
    CHECK(r.files_seen <= 16,
          "pruned run visited " + std::to_string(r.files_seen) + " files (unbounded)");
    /* The counters agree with the ledger: the linked copy contributed nothing. */
    CHECK(r.files_indexed == 3,
          "files_indexed counts rolled-back work: " + std::to_string(r.files_indexed));

    /* Skipped trees were counted during discovery, not silently dropped. */
    for (const char* name : {".preserve-p30", ".dist-snap", "vendor", "node_modules"}) {
        const std::string key = std::string("discovery:pruned:") + name;
        CHECK(db_u64(db, "SELECT value FROM meta WHERE key='" + key + "'") == 1,
              std::string("no prune count for ") + name);
    }
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='discovery:pruned-dirs'") >= 5,
          "discovery prune total is missing");

    /* Agent state inside repo_c was pruned pre-descent and counted. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE rel_path LIKE '%.rgn'") == 0,
          "CWM region blobs were indexed");
    CHECK(db_u64(db,
                 "SELECT value FROM meta WHERE key LIKE 'repo:cwm-pruned:%' AND value>0") >= 1,
          "the CWM subtree was not counted as pruned");
    /* .codex agent state and build_* trees never entered the walk either: the
     * repository pruner covers them at any depth. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE rel_path LIKE '.codex/%' OR "
                     "rel_path LIKE '%/.codex/%'") == 0,
          "Codex agent state was indexed");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE rel_path LIKE 'build_asan/%' OR "
                     "rel_path LIKE '%/build_asan/%'") == 0,
          "a generated build_* tree was indexed");

    /* No skipped tree became a repository. */
    for (const char* frag : {".preserve", ".dist-snap", "vendor", "node_modules"}) {
        CHECK(db_u64(db, std::string("SELECT COUNT(*) FROM repos WHERE root_path LIKE '%") +
                             frag + "%'") == 0,
              std::string("a skipped tree was registered as a repository: ") + frag);
    }

    /* Three repository records; exactly one is a linked copy. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos") == 3, "expected 3 repos rows");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE duplicate_of_repo_uid<>''") == 1,
          "the exact copy was not recorded as a duplicate");
    const std::string a_uid =
        db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%repo_a'");
    const std::string b_dup =
        db_scalar(db, "SELECT duplicate_of_repo_uid FROM repos WHERE root_path LIKE '%repo_b'");
    CHECK(!a_uid.empty(), "repo_a has no repository row");
    CHECK(b_dup == a_uid, "repo_b does not point at repo_a: '" + b_dup + "' vs '" + a_uid + "'");

    /* Per-repo shards committed independently: the copy has no file rows, the
     * two distinct repositories do. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files") == 3,
          "duplicate repository was double-indexed");
    CHECK(db_u64(db, "SELECT COUNT(DISTINCT repo_uid) FROM files") == 2,
          "file rows are not attributable to two committed repos");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='complete'") == 2,
          "expected two complete repo shards");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='duplicate'") == 1,
          "expected one duplicate repo shard");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='partial'") == 0,
          "the bounded run left a repository partial");

    /* Hygiene: one warning per stray artifact tree, on stderr and in the
     * ledger. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM nodata WHERE scope='hygiene'") == 4,
          "expected four hygiene warnings, got " +
              db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='hygiene'"));
    for (const char* name : {"build", "data", "plans", "receipts"}) {
        CHECK(db_u64(db, std::string("SELECT COUNT(*) FROM nodata WHERE scope='hygiene' "
                                    "AND key='") +
                             name + "'") == 1,
              std::string("no hygiene warning for ") + name);
    }
    CHECK(count_substr(err, "workspace hygiene: warning") == 4,
          "stderr carried " +
              std::to_string(count_substr(err, "workspace hygiene: warning")) +
              " hygiene warnings");

    /* A second run over the same root reuses the committed shards: the ledger
     * does not grow and the copy stays linked. */
    IndexResult r2;
    {
        WorkspaceIndexer idx(db);
        r2 = idx.index(root, limits);
    }
    std::cout << "[MEASURED] rerun: files_seen=" << r2.files_seen
              << " files_skipped=" << r2.files_skipped
              << " files_indexed=" << r2.files_indexed << "\n";
    CHECK(r2.files_skipped >= 3, "the rerun did not reuse committed file rows");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos") == 3, "rerun changed the repo count");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files") == 3, "rerun changed the file count");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE duplicate_of_repo_uid<>''") == 1,
          "rerun lost the duplicate link");
    return true;
}

bool test_unpruned_exceeds_the_bound() {
    ::setenv("CYBER_WS_NO_PRUNE", "1", 1);
    ::setenv("CYBER_WS_MAX_FILES_PER_REPO", "200", 1);
    const fs::path root = build_tree();
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_MAX_FILES_PER_REPO");

    std::cout << "[MEASURED] unpruned: repos_seen=" << r.repos_seen
              << " repos_indexed=" << r.repos_indexed << " files_seen=" << r.files_seen
              << "\n";
    CHECK(r.repos_seen >= 4,
          "the preserved repo was not discovered without the pruner: " +
              std::to_string(r.repos_seen));
    /* The per-repo budget caps the preserved tree instead of letting it run. */
    CHECK(r.files_seen >= 200,
          "negative control stayed bounded at " + std::to_string(r.files_seen) + " files");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE rel_path LIKE '%.rgn'") > 0,
          "CWM blobs were not walked without the pruner");
    /* One cut repository does not discard the ones already committed. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='partial'") >= 1,
          "the budget-cut repository was not left partial");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='complete'") >= 1,
          "a committed repository was lost when another was cut");
    return true;
}

bool test_warm_resolution_closure() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const fs::path root = make_root("wsi_warm");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    const fs::path repo = root / "repo_d";
    write_text(repo / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_text(repo / "include" / "util.hpp", "int util_fn();\n");
    write_text(repo / "src" / "a.cpp", "#include \"util.hpp\"\nint a_fn() { return util_fn(); }\n");
    write_text(repo / "src" / "b.cpp", "#include \"util.hpp\"\nint b_fn() { return 1; }\n");

    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;
    {
        WorkspaceIndexer idx(db);
        (void)idx.index(root, limits);
    }
    const std::string util_mod =
        db_scalar(db, "SELECT symbol_uid FROM symbols WHERE kind='module' AND file='include/util.hpp'");
    CHECK(!util_mod.empty(), "no module symbol for include/util.hpp");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE to_uid='" + util_mod + "'") == 2,
          "first pass did not resolve both includes");

    /* A second file with the same basename makes the suffix ambiguous.  Both
     * references keep their uid, so only the warm closure - a new name pulling
     * in every reference that targets it - can retire the now-stale edges. */
    write_text(repo / "other" / "util.hpp", "int other_util_fn();\n");
    {
        WorkspaceIndexer idx(db);
        (void)idx.index(root, limits);
    }
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:mode'") == "warm",
          "the second pass was not a warm closure");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE to_uid='" + util_mod + "'") == 0,
          "stale include edges survived the warm pass");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM proposals WHERE ref_uid IN "
                     "(SELECT symbol_uid FROM symbols WHERE kind='include')") == 2,
          "the ambiguous includes were not recorded as proposals");
    return true;
}

/* Differential: a warm pass after one header changed must resolve exactly the
 * same edges as a full pass over the same tree, and its closure must be small.
 * The fixture has 40 headers, each included once: the old stem-collapsed key
 * ("hpp") dirtied all 40 references for a one-header edit. */
bool test_warm_precise_matches_full() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const fs::path root = make_root("wsi_precise");
    const fs::path db_warm = root.parent_path() / (root.filename().string() + ".warm.db");
    const fs::path db_full = root.parent_path() / (root.filename().string() + ".full.db");
    const fs::path repo = root / "repo";
    write_text(repo / ".git" / "HEAD", "ref: refs/heads/main\n");
    constexpr int kHeaders = 40;
    for (int i = 0; i < kHeaders; ++i) {
        const std::string n = std::to_string(i);
        write_text(repo / "include" / ("h" + n + ".hpp"), "int fn_" + n + "();\n");
        write_text(repo / "src" / ("s" + n + ".cpp"), "#include \"h" + n + ".hpp\"\n");
    }

    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;
    {
        WorkspaceIndexer idx(db_warm);
        (void)idx.index(root, limits);
    }
    CHECK(db_u64(db_warm, "SELECT COUNT(*) FROM symbols WHERE kind='include'") ==
              static_cast<uint64_t>(kHeaders),
          "fixture did not produce one include reference per header");

    /* One header gains a definition.  Every other header is untouched. */
    write_text(repo / "include" / "h7.hpp", "struct Added { int x; };\n");
    {
        WorkspaceIndexer idx(db_warm);
        (void)idx.index(root, limits);
    }
    CHECK(db_scalar(db_warm, "SELECT value FROM meta WHERE key='resolve:mode'") == "warm",
          "the second pass was not a warm closure");
    const uint64_t dirty = db_u64(db_warm, "SELECT value FROM meta WHERE key='resolve:dirty-refs'");
    std::cout << "[MEASURED] precise closure: dirty_refs=" << dirty << " of "
              << kHeaders << " .hpp references\n";
    CHECK(dirty > 0, "the closure dirtied nothing after a real header change");
    CHECK(dirty < 10, "the closure is still stem-collapsed: " + std::to_string(dirty) +
                          " refs for one header change");

    const std::set<std::string> warm_edges = edge_set(db_warm);

    /* Full pass over the same root (same repository uid, same paths). */
    {
        WorkspaceIndexer idx(db_full);
        (void)idx.index(root, limits);
    }
    const std::set<std::string> full_edges = edge_set(db_full);
    CHECK(warm_edges == full_edges,
          "warm pass diverged from a full pass: warm=" + std::to_string(warm_edges.size()) +
              " full=" + std::to_string(full_edges.size()));
    return true;
}

/* Build evidence survives a warm pass through its cache and is invalidated
 * when the compile database it was derived from changes. */
bool test_build_evidence_cache_invalidated() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const fs::path root = make_root("wsi_bicache");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    const fs::path repo = root / "repo";
    write_text(repo / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_text(repo / "CMakeLists.txt", "project(bicache)\n");
    write_text(repo / "inc" / "a.hpp", "int a_fn();\n");
    write_text(repo / "other" / "b.hpp", "int b_fn();\n");
    write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\n");
    write_text(repo / "src" / "b.cpp", "#include \"b.hpp\"\n");
    const std::string inc = (repo / "inc").string();
    const std::string other = (repo / "other").string();
    const std::string obj_dir = (repo / "src").string();
    auto compdb = [&](bool with_other) {
        std::string s = "[{\"directory\":\"" + obj_dir + "\",\"file\":\"src/a.cpp\","
                        "\"arguments\":[\"g++\",\"-I" + inc + "\"]}";
        if (with_other) {
            s += ",{\"directory\":\"" + obj_dir + "\",\"file\":\"src/b.cpp\","
                 "\"arguments\":[\"g++\",\"-I" + other + "\"]}";
        }
        s += "]\n";
        return s;
    };
    write_text(repo / "compile_commands.json", compdb(false));

    IndexLimits limits;
    limits.max_seconds = kMaxSeconds;
    {
        WorkspaceIndexer idx(db);
        (void)idx.index(root, limits);
    }
    const std::string a_mod =
        db_scalar(db, "SELECT symbol_uid FROM symbols WHERE kind='module' AND file='inc/a.hpp'");
    CHECK(!a_mod.empty() && db_u64(db, "SELECT COUNT(*) FROM edges WHERE to_uid='" + a_mod + "'") == 1,
          "the first pass did not resolve the include through the compile database");

    /* A source edit forces resolution to run again while the compile
     * database is untouched: the cached evidence must be reused. */
    write_text(repo / "src" / "a.cpp", "#include \"a.hpp\"\nint extra_a() { return 1; }\n");
    {
        WorkspaceIndexer idx(db);
        (void)idx.index(root, limits);
    }
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='bi_cache:hit'") >= 1,
          "an unchanged compile database was rescanned instead of reused");

    /* The compile database gains a second include root.  Its size changes, so
     * the cache key changes and the stale evidence must not be replayed. */
    write_text(repo / "compile_commands.json", compdb(true));
    {
        WorkspaceIndexer idx(db);
        (void)idx.index(root, limits);
    }
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='bi_cache:miss'") >= 1,
          "the changed compile database was served from a stale cache");
    const std::string b_mod =
        db_scalar(db, "SELECT symbol_uid FROM symbols WHERE kind='module' AND file='other/b.hpp'");
    CHECK(!b_mod.empty() && db_u64(db, "SELECT COUNT(*) FROM edges WHERE to_uid='" + b_mod + "'") == 1,
          "the new include root from the changed compile database was not used");
    return true;
}

void run(bool ok) {
    if (!ok) ++g_failed;
}

/* ---------------------------------------------------------------------------
 * W13 / DSC-06: the promotion drain is gated by the precision precheck.
 * ------------------------------------------------------------------------- */

bool test_promotion_precheck_pass_drains() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const PromoFixture f = make_promo_fixture("wsi_promo_pass");
    /* 299 promotable + 29601 filler = 29900 open proposals -> 1% rate cap 299,
     * exactly the minimum all-correct sample that certifies CP95 >= 0.99. */
    CHECK(seed_promotion_backlog(f.db, 299, 29601, false), "seeding the backlog failed");
    CHECK(force_resolution(f.db), "forcing resolution failed");
    run_index(f);

    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM promotions") == 299,
          "the clean batch did not drain: " +
              db_scalar(f.db, "SELECT COUNT(*) FROM promotions"));
    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM edges WHERE evidence LIKE 'promote:%'") == 299,
          "promotion edges disagree with the promotion receipts");
    const std::string reason =
        db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'");
    CHECK(reason == "PASS:promotion-precision-certified",
          "the clean batch did not record PASS: '" + reason + "'");
    CHECK(db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-audit'") ==
              "PASS:promotion-precision-certified",
          "the audit verdict disagrees with the precheck row");
    CHECK(db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-rows'") ==
              "299/299",
          "the precheck sampled " +
              db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-rows'"));
    return true;
}

bool test_promotion_precheck_refuses_poisoned_batch() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const PromoFixture f = make_promo_fixture("wsi_promo_poison");
    CHECK(seed_promotion_backlog(f.db, 299, 29601, true), "seeding the backlog failed");
    CHECK(force_resolution(f.db), "forcing resolution failed");
    run_index(f);

    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM promotions") == 0,
          "a refused batch committed a promotion receipt");
    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM edges WHERE evidence LIKE 'promote:%'") == 0,
          "a refused batch committed a promotion edge");
    const std::string reason =
        db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'");
    CHECK(reason.rfind("RED:", 0) == 0, "the poisoned batch was not refused with RED: '" +
                                            reason + "'");
    CHECK(db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-audit'")
                  .rfind("RED:", 0) == 0,
          "the audit did not measure the contradiction as RED");
    /* The backlog is intact, not partially drained. */
    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM proposals") == 29900,
          "the refused pass consumed part of the backlog");
    return true;
}

bool test_promotion_precheck_small_batch_is_nodata() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const PromoFixture f = make_promo_fixture("wsi_promo_nodata");
    /* Two open proposals -> the 1% rate is floored at one sampled row.  One
     * all-correct row cannot certify 0.99, so it is absent evidence (NODATA),
     * never a silent pass. */
    CHECK(seed_promotion_backlog(f.db, 2, 0, false), "seeding the backlog failed");
    CHECK(force_resolution(f.db), "forcing resolution failed");
    run_index(f);

    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM promotions") == 0,
          "an under-sampled batch was promoted");
    const std::string reason =
        db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'");
    CHECK(reason.rfind("NODATA:insufficient-sample:", 0) == 0,
          "the under-sampled batch was not typed NODATA: '" + reason + "'");
    CHECK(db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-audit'")
                  .rfind("RED:", 0) == 0,
          "the audit verdict was not preserved alongside the NODATA reason");
    return true;
}

bool test_promotion_backlog_survives_refusal_and_drains_later() {
    ::unsetenv("CYBER_WS_NO_PRUNE");
    ::unsetenv("CYBER_WS_INCREMENTAL");
    const PromoFixture f = make_promo_fixture("wsi_promo_retry");
    CHECK(seed_promotion_backlog(f.db, 299, 29601, true), "seeding the backlog failed");
    CHECK(force_resolution(f.db), "forcing resolution failed");
    run_index(f);
    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM promotions") == 0,
          "the poisoned batch drained on the first pass");

    /* More evidence arrives: the poisoned candidate now carries the exact
     * reference USR.  The same untouched backlog must drain on the next pass. */
    CHECK(db_exec(f.db,
                  "UPDATE symbols SET usr='usr:ref:0' WHERE symbol_uid='a_cand_00000';"),
          "repairing the candidate USR failed");
    CHECK(force_resolution(f.db), "forcing resolution failed");
    run_index(f);
    CHECK(db_u64(f.db, "SELECT COUNT(*) FROM promotions") == 299,
          "the backlog did not drain after more evidence: " +
              db_scalar(f.db, "SELECT COUNT(*) FROM promotions"));
    CHECK(db_scalar(f.db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'") ==
              "PASS:promotion-precision-certified",
          "the retried batch did not record PASS");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    /* No --case dispatcher: the whole binary is the probe.  An unknown
     * argument is a hard error, never silently ignored. */
    if (argc > 1) {
        std::fprintf(stderr,
                     "test_workspace_index_dotdir: unknown argument '%s' (this binary takes no arguments)\n",
                     argv[1]);
        return 1;
    }

    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    run(test_pruned_bounded_linked_and_clean());
    run(test_warm_resolution_closure());
    run(test_warm_precise_matches_full());
    run(test_build_evidence_cache_invalidated());
    run(test_unpruned_exceeds_the_bound());
    run(test_promotion_precheck_pass_drains());
    run(test_promotion_precheck_refuses_poisoned_batch());
    run(test_promotion_precheck_small_batch_is_nodata());
    run(test_promotion_backlog_survives_refusal_and_drains_later());

    if (g_failed == 0) {
        std::cout << "[PASS] test_workspace_index_dotdir: all groups passed\n";
        return 0;
    }
    std::cout << "[FAIL] test_workspace_index_dotdir: " << g_failed << " check(s) failed\n";
    return 1;
}
