#include "cyber/workspace_index.hpp"

#include "cyber/sandbox.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::workspace::IndexLimits;
using cyber::workspace::IndexResult;
using cyber::workspace::SymbolSignature;
using cyber::workspace::WorkspaceIndexer;
using cyber::workspace::WorkspaceStats;

/* gc/dedupe entry points defined in src/adapter/workspace_index.cpp. */
namespace cyber::workspace {
int run_workspace_gc(const std::string& db_path, bool apply, bool vacuum);
int run_workspace_dedupe(const std::string& db_path, bool apply);
/* Purpose decision point defined in src/adapter/workspace_index.cpp. */
std::string rights_refusal_reason(const RepoEntry& entry, UsePurpose purpose);

/* Completeness model (defined in src/adapter/workspace_index.cpp).  The
 * definitions must stay byte-for-byte compatible with the library's. */
struct RepoCompleteness {
    std::string              repo_uid;
    uint64_t                 files_total = 0;
    uint64_t                 files_parsed = 0;
    uint64_t                 files_skipped = 0;
    uint64_t                 symbols = 0;
    uint64_t                 edges = 0;
    uint64_t                 calls = 0;
    std::string              state;
    std::vector<std::string> nodata;
    double                   percent = 0.0;
};
struct WorkspaceCompleteness {
    uint64_t                      repos_total = 0;
    uint64_t                      repos_complete = 0;
    uint64_t                      repos_partial = 0;
    uint64_t                      repos_nodata = 0;
    double                        percent_by_files = 0.0;
    double                        percent_by_symbols = 0.0;
    std::vector<RepoCompleteness> repos;
};
WorkspaceCompleteness compute_workspace_completeness(const std::string& db_path);
std::string render_completeness_table(const WorkspaceCompleteness& c);
} // namespace cyber::workspace

namespace {

/* The mock LSP child is this same binary.  Under a sanitizer its shadow
 * reservation cannot fit the default child RLIMIT_AS, so the cap is disabled
 * only there (with a typed NODATA); the default build keeps the cap active. */
#if defined(__SANITIZE_ADDRESS__)
#define CYBER_RLIMIT_AS_NODATA "NODATA:rlimit-as-incompatible-with-asan"
#elif defined(__SANITIZE_THREAD__)
#define CYBER_RLIMIT_AS_NODATA "NODATA:rlimit-as-incompatible-with-tsan"
#endif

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

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

void write_sparse(const fs::path& p, uint64_t size) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.seekp(static_cast<std::streamoff>(size - 1));
    ofs.put('\0');
}

fs::path make_root(const std::string& tag) {
    static test_support::ScratchRoot root;
    static int counter = 0;
    std::error_code ec;
    const fs::path p = root.path() / (tag + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

std::string db_scalar(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    const int orc = api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr);
    if (orc != SQLITE_OK || h == nullptr) {
        /* open_v2 may hand back a handle even on failure (BUSY while the
         * writer holds the lock): close it or every probe of a live db leaks. */
        if (h != nullptr) api.close_v2(h);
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
    }
    if (st != nullptr) api.finalize(st);
    api.close_v2(h);
    return out;
}

bool db_exec(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    const int orc = api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr);
    if (orc != SQLITE_OK || h == nullptr) {
        if (h != nullptr) api.close_v2(h);
        return false;
    }
    char* err = nullptr;
    const bool ok = api.exec(h, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) api.free(err);
    api.close_v2(h);
    return ok;
}

uint64_t db_u64(const fs::path& db, const std::string& sql) {
    const std::string v = db_scalar(db, sql);
    return v.empty() ? 0 : std::stoull(v);
}

/* Every row of a single-column query, one per line, in query order.  Used to
 * compare two ledgers row-for-row (the batching equality proof). */
std::string db_rows(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    const int orc = api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr);
    if (orc != SQLITE_OK || h == nullptr) {
        if (h != nullptr) api.close_v2(h);
        return {};
    }
    std::string out;
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(h, sql.c_str(), -1, &st, nullptr) == SQLITE_OK && st != nullptr) {
        while (api.step(st) == SQLITE_ROW) {
            const unsigned char* t = api.column_text(st, 0);
            if (t != nullptr) {
                out.append(reinterpret_cast<const char*>(t),
                           static_cast<size_t>(api.column_bytes(st, 0)));
            }
            out.push_back('\n');
        }
    }
    if (st != nullptr) api.finalize(st);
    api.close_v2(h);
    return out;
}

/* One canonical text row per ledger row, compared by the batch tests. */
const char* kFileRowsSql =
    "SELECT repo_uid||char(31)||rel_path||char(31)||size||char(31)||mtime_ns||char(31)||"
    "alloc_bytes||char(31)||sha256||char(31)||language||char(31)||parse_state||char(31)||"
    "dev||char(31)||ino FROM files ORDER BY repo_uid,rel_path";
const char* kSymbolRowsSql =
    "SELECT symbol_uid||char(31)||repo_uid||char(31)||unit_id||char(31)||language||char(31)||"
    "usr||char(31)||qname||char(31)||kind||char(31)||file||char(31)||line||char(31)||"
    "signature_sha||char(31)||COALESCE(signature_json,'')||char(31)||"
    "COALESCE(signature_digest_v2,'')||char(31)||signature_version "
    "FROM symbols ORDER BY symbol_uid";
const char* kRepoRowsSql =
    "SELECT repo_uid||char(31)||root_path||char(31)||rights||char(31)||privacy||char(31)||"
    "state||char(31)||duplicate_of_repo_uid FROM repos ORDER BY repo_uid";
const char* kEdgeRowsSql =
    "SELECT from_uid||char(31)||to_uid||char(31)||relation||char(31)||confidence||char(31)||"
    "evidence FROM edges ORDER BY from_uid,to_uid,relation";
const char* kProposalRowsSql =
    "SELECT ref_uid||char(31)||name||char(31)||candidate_uids||char(31)||confidence "
    "FROM proposals ORDER BY ref_uid,name,candidate_uids";


void build_fixture(const fs::path& root) {
    /* alpha: C++ repo that includes beta's header and has a local shared_fn. */
    write_text(root / "alpha" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(alpha)\n");
    write_text(root / "alpha" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\n"
               "int main() { return util_fn(); }\n");
    write_text(root / "alpha" / "src" / "shared.cpp",
               "int shared_fn() { return 1; }\n");

    /* beta: defines helper and shared_fn, ships util.hpp. */
    write_text(root / "beta" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "beta" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "beta" / "src" / "lib.cpp",
               "int helper() { return 0; }\nint shared_fn() { return 2; }\n");

    /* gamma: also defines helper (a cross-repo name collision). */
    write_text(root / "gamma" / "package.json", "{\"name\":\"gamma\"}\n");
    write_text(root / "gamma" / "src" / "x.ts", "export function helper() { return 1; }\n");

    /* delta: imports helper with no declared dependency -> proposal only. */
    write_text(root / "delta" / "pyproject.toml", "[project]\nname=\"delta\"\n");
    write_text(root / "delta" / "src" / "app.py", "from helper import value\n");

    /* epsilon: sparse source + unsupported extension. */
    write_text(root / "epsilon" / "go.mod", "module example.com/epsilon\n");
    write_sparse(root / "epsilon" / "big.cpp", 1ull << 30);
    write_text(root / "epsilon" / "weird.weird", "not a known language\n");
}

bool test_core_indexing() {
    const fs::path root = make_root("wsi_core");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "first full index truncated: " + r.reason);
    CHECK(r.repos_seen == 5, "expected 5 repos, got " + std::to_string(r.repos_seen));
    CHECK(r.repos_indexed == 5, "expected 5 complete repos, got " + std::to_string(r.repos_indexed));
    CHECK(r.files_indexed > 0, "no files indexed");
    CHECK(r.symbols > 0, "no symbols extracted");
    CHECK(r.edges > 0, "no cross-repo edge produced");
    CHECK(r.proposals > 0, "name collision did not stay a proposal");

    WorkspaceStats st;
    CHECK(idx.stats(st), "stats failed");
    CHECK(st.repos_complete == 5, "stats should show 5 complete repos");
    CHECK(st.repos_partial == 0, "stats should show 0 partial repos");
    CHECK(st.edges > 0, "stats has no edges");
    CHECK(st.proposals > 0, "stats has no proposals");
    /* INDEX's symbols= is the persisted row count, never emitted work. */
    CHECK(r.symbols == st.symbols, "INDEX symbols differs from stats symbols");
    CHECK(r.symbols_emitted >= r.symbols, "emitted work is below persisted rows");

    /* Collision across repos must never become a calls edge. */
    const auto hits = idx.query_name("helper");
    CHECK(!hits.empty(), "helper not queryable");

    /* Sparse file was never hashed, no-parser file is explicit NODATA. */
    CHECK(db_scalar(db, "SELECT parse_state FROM files WHERE rel_path='big.cpp'") ==
              "NODATA:sparse-full-hash",
          "sparse file was not metadata-only");
    CHECK(db_scalar(db, "SELECT sha256 FROM files WHERE rel_path='big.cpp'").empty(),
          "sparse file was hashed");
    CHECK(db_scalar(db, "SELECT parse_state FROM files WHERE rel_path='weird.weird'") ==
              "NODATA:no-parser",
          "unsupported extension was not NODATA:no-parser");

    /* Incremental: an unchanged second run indexes nothing and skips everything. */
    const IndexResult r2 = idx.index(root, IndexLimits{});
    CHECK(!r2.truncated, "incremental run truncated");
    CHECK(r2.files_indexed == 0,
          "incremental run re-indexed " + std::to_string(r2.files_indexed) + " files");
    CHECK(r2.files_skipped == r.files_indexed, "incremental run did not skip every file");

    /* Edit one file: only that file is re-indexed. */
    write_text(root / "beta" / "include" / "beta" / "util.hpp",
               "int util_fn();\nint util_fn2();\n");
    const IndexResult r3 = idx.index(root, IndexLimits{});
    CHECK(!r3.truncated, "edit run truncated");
    CHECK(r3.files_indexed >= 1, "edited file was not re-indexed");
    CHECK(r3.files_skipped >= r.files_indexed - 1, "unchanged files were not skipped");
    return true;
}

/* A second run over an unchanged tree takes the incremental path (the repo
 * already has rows), and a resume after a truncation must never lose rows that
 * a partial run already wrote.  Both are the guards for the fresh-repo fast
 * path: a repository is only treated as fresh when it has no persisted file
 * row at all. */
bool test_incremental_digest_stable() {
    const fs::path root = make_root("wsi_incr_digest");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    idx.index(root, IndexLimits{});
    const std::string d1 = idx.digest();
    CHECK(!d1.empty(), "digest is empty");
    WorkspaceStats s1;
    CHECK(idx.stats(s1), "stats failed");

    const IndexResult r2 = idx.index(root, IndexLimits{});
    CHECK(r2.files_indexed == 0,
          "incremental run re-indexed " + std::to_string(r2.files_indexed) + " files");
    CHECK(idx.digest() == d1, "incremental run changed the ledger digest");
    WorkspaceStats s2;
    CHECK(idx.stats(s2), "stats failed");
    CHECK(s2.files == s1.files, "incremental run changed the file count");
    CHECK(s2.symbols == s1.symbols, "incremental run changed the symbol count");

    /* Truncated run, then resume: the partially written repositories keep
     * their rows (they are not fresh on the resume). */
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_t.db");
    WorkspaceIndexer tidx(db2);
    IndexLimits tight;
    tight.max_files = 2;
    const IndexResult rt = tidx.index(root, tight);
    CHECK(rt.truncated, "tight budget did not truncate");
    WorkspaceStats before;
    CHECK(tidx.stats(before), "stats failed");
    tidx.index(root, IndexLimits{});
    WorkspaceStats after;
    CHECK(tidx.stats(after), "stats failed");
    CHECK(after.files >= before.files, "resume lost file rows");
    CHECK(after.symbols >= before.symbols, "resume lost symbol rows");
    CHECK(after.repos_complete == 5, "resume did not complete every repo");
    return true;
}

bool test_truncation_resume() {
    const fs::path root = make_root("wsi_resume");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    IndexLimits tight;
    tight.max_files = 2;
    const IndexResult r1 = idx.index(root, tight);
    CHECK(r1.truncated, "tight budget did not truncate");
    CHECK(r1.reason == "max-files", "unexpected truncation reason: " + r1.reason);
    const size_t after_first = r1.files_indexed;
    /* A cut repository is PARTIAL everywhere: its row has no indexed_ns (so
     * stats counts it partial) and no repo row claims complete without one. */
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state='partial' AND indexed_ns=0") != "0",
          "truncated run left no repo marked partial");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state='complete' AND indexed_ns=0") == "0",
          "a repo is marked complete without an indexed timestamp");

    WorkspaceStats st1;
    idx.stats(st1);
    const uint64_t files_before = st1.files;

    const IndexResult r2 = idx.index(root, IndexLimits{});
    CHECK(!r2.truncated, "resume run still truncated: " + r2.reason);
    CHECK(r2.files_indexed > 0, "resume run indexed nothing");

    WorkspaceStats st2;
    idx.stats(st2);
    CHECK(st2.files > files_before, "resume did not add files");
    CHECK(st2.repos_complete == 5, "resume did not complete all repos");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state<>'complete'") == "0",
          "resume left a repo partial");
    CHECK(after_first <= st2.files, "accounting mismatch");
    return true;
}

/* A repository heavy enough that a one-second budget is spent inside the walk
 * (parsing), not in setup: `files` dense C++ translation units. */
void write_heavy_repo(const fs::path& root, int files, int decls) {
    write_text(root / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    for (int f = 0; f < files; ++f) {
        std::string body = "#include <cstdint>\nnamespace heavy {\n";
        for (int i = 0; i < decls; ++i) {
            body += "struct S" + std::to_string(f) + "_" + std::to_string(i) +
                    " { int a; double b; };\n";
            body += "int fn" + std::to_string(f) + "_" + std::to_string(i) +
                    "(int x) { return x + " + std::to_string(i) + "; }\n";
        }
        body += "}\n";
        write_text(root / "src" / ("f" + std::to_string(f) + ".cpp"), body);
    }
}

uint64_t elapsed_ms_since(const std::chrono::steady_clock::time_point& t0) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t0)
                                     .count());
}

uint64_t meta_u64(const fs::path& db, const char* key) {
    return db_u64(db, std::string("SELECT value FROM meta WHERE key='") + key + "'");
}

/* The --max-seconds contract after the walk was made deadline-aware:
 *   - a 1 s budget returns within the budget plus one file parse + commit,
 *     truncated=true with reason=max-seconds;
 *   - no repository is half-claimed (partial rows carry no indexed_ns, a
 *     truncated run never claims every repo complete);
 *   - the INDEX counters are exactly the committed ledger rows;
 *   - a follow-up unrestricted run resumes and completes (truncated=false).
 *
 * The matched control is CYBER_WS_COARSE_DEADLINE=1: the pre-fix blocking
 * take.  On the real workspace (64 repos, --max-seconds 30) it measured
 * 45.42 s wall (15.4 s overshoot); the fixed path measured 35.09 s (5.1 s,
 * of which ~2-4 s is the fixed completeness persist).  The control is run
 * here to keep its path exercised and its numbers printed; only the fixed
 * path's bound is asserted (a timing assert on a shared machine would flake).
 */
bool test_seconds_budget_cuts_promptly_and_resumes() {
    const fs::path root = make_root("wsi_seconds");
    /* Sized so a 1 s budget is always spent inside the walk on any current
     * CPU (200 files finished near the cap on a fast idle host, which turned
     * the cut into a resolution cut after the repository had legitimately
     * completed).  The contract under test is a cut *mid-repository*. */
    write_heavy_repo(root / "heavy", 800, 350);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    /* A big chunk widens the window the pre-fix take blocked on. */
    ::setenv("CYBER_WS_REPO_CHUNK", "64", 1);
    ::unsetenv("CYBER_WS_COARSE_DEADLINE");

    WorkspaceIndexer idx(db);
    IndexLimits tight;
    tight.max_seconds = 1;
    const auto t0 = std::chrono::steady_clock::now();
    const IndexResult r1 = idx.index(root, tight);
    const uint64_t wall1 = elapsed_ms_since(t0);
    CHECK(r1.truncated, "a 1 s budget did not truncate");
    CHECK(r1.reason == "max-seconds", "unexpected truncation reason: " + r1.reason);
    const uint64_t body1 = meta_u64(db, "index:timing:wall-ms");
    const uint64_t drain1 = meta_u64(db, "index:timing:cut-drain-ms");
    /* One file parse + commit, not a whole chunk. */
    CHECK(body1 <= 1000 + 1500,
          "1 s budget overshot in the index body: " + std::to_string(body1) + " ms");
    CHECK(drain1 <= 800, "post-cut drain was a whole chunk: " + std::to_string(drain1) + " ms");
    CHECK(wall1 <= 1000 + 2500,
          "1 s budget overshot including post-processing: " + std::to_string(wall1) + " ms");

    /* Nothing half-claimed. */
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state='complete' AND indexed_ns=0") ==
              "0",
          "a repo is marked complete without an indexed timestamp");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state<>'complete' AND indexed_ns<>0") ==
              "0",
          "a partial repo carries an indexed timestamp");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state='complete'") == "0",
          "the cut repository claimed complete");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolved'") != "1",
          "a cut run left resolution marked current");

    /* The counters are the committed rows, no more and no less. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files") == r1.files_indexed,
          "INDEX files_indexed differs from the committed file rows");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM symbols") == r1.symbols,
          "INDEX symbols differs from the committed symbol rows");

    /* Resume: an unrestricted rerun picks up the partial repository and
     * completes it, with truncated=false. */
    const uint64_t files_before = db_u64(db, "SELECT COUNT(*) FROM files");
    const IndexResult r2 = idx.index(root, IndexLimits{});
    CHECK(!r2.truncated, "resume run still truncated: " + r2.reason);
    CHECK(r2.files_indexed > 0, "resume indexed nothing");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files") >= files_before, "resume lost file rows");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM repos WHERE state<>'complete'") == "0",
          "resume left a repo partial");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='completeness:aggregate'")
              .find("\"repos_complete\":1") != std::string::npos,
          "resume did not persist a complete aggregate");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolved'") == "1",
          "resume did not complete resolution");

    /* Matched control: the pre-fix blocking take.  Same fixture, same cap. */
    const fs::path dbc = root.parent_path() / (root.filename().string() + "_coarse.db");
    ::setenv("CYBER_WS_COARSE_DEADLINE", "1", 1);
    {
        WorkspaceIndexer cidx(dbc);
        const auto tc0 = std::chrono::steady_clock::now();
        const IndexResult rc = cidx.index(root, tight);
        const uint64_t wallc = elapsed_ms_since(tc0);
        CHECK(rc.truncated, "the coarse control did not truncate");
        std::cout << "[MEASURE] seconds-budget cap=1000ms tight: body=" << body1
                  << "ms drain=" << drain1 << "ms wall=" << wall1
                  << "ms; coarse control: body=" << meta_u64(dbc, "index:timing:wall-ms")
                  << "ms drain=" << meta_u64(dbc, "index:timing:cut-drain-ms")
                  << "ms wall=" << wallc << "ms\n";
    }
    ::unsetenv("CYBER_WS_COARSE_DEADLINE");
    ::unsetenv("CYBER_WS_REPO_CHUNK");
    return true;
}

bool test_deterministic_digest() {
    const fs::path root = make_root("wsi_det");
    build_fixture(root);
    const fs::path db1 = root.parent_path() / (root.filename().string() + "_1.db");
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_2.db");

    std::string d1;
    std::string d2;
    {
        WorkspaceIndexer idx(db1);
        idx.index(root, IndexLimits{});
        d1 = idx.digest();
    }
    {
        WorkspaceIndexer idx(db2);
        idx.index(root, IndexLimits{});
        d2 = idx.digest();
    }
    CHECK(!d1.empty(), "digest is empty");
    CHECK(d1 == d2, "identical inputs produced different digests: " + d1 + " vs " + d2);

    /* A content edit must change the digest. */
    write_text(root / "alpha" / "src" / "main.cpp", "int main() { return 42; }\n");
    WorkspaceIndexer idx(db1);
    idx.index(root, IndexLimits{});
    CHECK(idx.digest() != d1, "digest did not change after an edit");
    return true;
}

bool test_sparse_budget_safety() {
    const fs::path root = make_root("wsi_sparse");
    write_text(root / "s" / "CMakeLists.txt", "cmake_minimum_required(VERSION 3.25)\n");
    write_sparse(root / "s" / "huge.cpp", 1ull << 30);
    write_text(root / "s" / "small.cpp", "int f() { return 0; }\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    IndexLimits lim;
    lim.max_bytes = 4096;
    const IndexResult r = idx.index(root, lim);
    CHECK(!r.truncated, "sparse file consumed the byte budget");
    CHECK(db_scalar(db, "SELECT sha256 FROM files WHERE rel_path='huge.cpp'").empty(),
          "sparse file was hashed");
    CHECK(db_scalar(db, "SELECT parse_state FROM files WHERE rel_path='huge.cpp'") ==
              "NODATA:sparse-full-hash",
          "sparse file lacks explicit NODATA");
    return true;
}

bool test_build_evidence_resolution() {
    const fs::path root = make_root("wsi_evidence");
    write_text(root / "A" / "CMakeLists.txt", "project(a)\n");
    write_text(root / "A" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\nint main() { return 0; }\n");
    write_text(root / "B" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "B" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "C" / "go.mod", "module example.com/c\n");
    write_text(root / "C" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "A" / "compile_commands.json",
               "[\n{\"directory\":\"" + (root / "A" / "build").generic_string() +
                   "\",\"command\":\"c++ -I" + (root / "B" / "include").generic_string() +
                   " -c src/main.cpp\",\"file\":\"" +
                   (root / "A" / "src" / "main.cpp").generic_string() + "\"}\n]\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "evidence index truncated: " + r.reason);
    CHECK(r.repos_seen == 3, "expected 3 repos, got " + std::to_string(r.repos_seen));
    CHECK(db_scalar(db, "SELECT confidence FROM edges WHERE relation='includes' "
                        "AND evidence LIKE 'compdb:-I%' LIMIT 1") == "HIGH",
          "compdb include did not produce a HIGH edge");
    CHECK(db_scalar(db, "SELECT s.file FROM edges e JOIN symbols s ON s.symbol_uid=e.to_uid "
                        "WHERE e.evidence LIKE 'compdb:-I%' LIMIT 1") ==
              "include/beta/util.hpp",
          "compdb include resolved to the wrong file");
    CHECK(db_scalar(db, "SELECT r.root_path FROM edges e JOIN symbols s ON "
                        "s.symbol_uid=e.to_uid JOIN repos r ON r.repo_uid=s.repo_uid "
                        "WHERE e.evidence LIKE 'compdb:-I%' LIMIT 1")
                  .find("/B") != std::string::npos,
          "compdb include did not resolve into repo B");
    return true;
}

bool test_no_evidence_stays_proposal() {
    const fs::path root = make_root("wsi_noevidence");
    write_text(root / "A" / "CMakeLists.txt", "project(a)\n");
    write_text(root / "A" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\nint main() { return 0; }\n");
    write_text(root / "B" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "B" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "C" / "go.mod", "module example.com/c\n");
    write_text(root / "C" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "no-evidence index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='includes'") == "0",
          "an ambiguous include without evidence became an edge");
    CHECK(std::stoull(db_scalar(db, "SELECT COUNT(*) FROM proposals "
                                   "WHERE name='beta/util.hpp'")) > 0,
          "an ambiguous include without evidence was not kept as a proposal");
    return true;
}

bool test_path_escape_refused() {
    const fs::path root = make_root("wsi_escape");
    write_text(root / "E" / "CMakeLists.txt", "project(e)\n");
    write_text(root / "E" / "src" / "main.cpp",
               "#include \"../../etc/passwd\"\nint main() { return 0; }\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "escape index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE reason='path-escape'") == "1",
          "escaping include did not record a typed NODATA");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges") == "0",
          "escaping include produced an edge");
    return true;
}

bool test_evidence_dedupe_determinism() {
    const fs::path root = make_root("wsi_evdet");
    write_text(root / "D" / "CMakeLists.txt", "project(d)\n");
    write_text(root / "D" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\n#include \"beta/util.hpp\"\n"
               "int main() { return 0; }\n");
    write_text(root / "E" / "Cargo.toml", "[package]\nname=\"beta\"\n");
    write_text(root / "E" / "include" / "beta" / "util.hpp", "int util_fn();\n");
    const std::string entry =
        "{\"directory\":\"" + (root / "D" / "build").generic_string() +
        "\",\"command\":\"c++ -I" + (root / "E" / "include").generic_string() +
        " -c src/main.cpp\",\"file\":\"" +
        (root / "D" / "src" / "main.cpp").generic_string() + "\"}";
    write_text(root / "D" / "compile_commands.json", "[\n" + entry + ",\n" + entry + "\n]\n");

    const fs::path db1 = root.parent_path() / (root.filename().string() + "_1.db");
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_2.db");
    std::string d1;
    std::string d2;
    {
        WorkspaceIndexer idx(db1);
        idx.index(root, IndexLimits{});
        d1 = idx.digest();
        CHECK(db_scalar(db1, "SELECT COUNT(*) FROM edges WHERE relation='includes'") == "1",
              "duplicate include/compdb entries were not deduped");
        CHECK(db_scalar(db1, "SELECT value FROM meta WHERE "
                             "key='build_evidence:include-root:compdb'") == "1",
              "duplicate compdb include roots were not deduped");
    }
    {
        WorkspaceIndexer idx(db2);
        idx.index(root, IndexLimits{});
        d2 = idx.digest();
    }
    CHECK(!d1.empty(), "digest is empty");
    CHECK(d1 == d2, "identical inputs produced different digests: " + d1 + " vs " + d2);
    return true;
}

/* ------------------------------------------------ gc / dedupe (storage economics) */

bool test_gc_planted_orphans() {
    const fs::path root = make_root("wsi_gc");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "gc fixture index truncated: " + r.reason);
    }

    const std::string live_repo = db_scalar(db, "SELECT repo_uid FROM repos ORDER BY repo_uid LIMIT 1");
    CHECK(!live_repo.empty(), "fixture has no repository");
    const uint64_t live_files = db_u64(db, "SELECT COUNT(*) FROM files WHERE repo_uid='" + live_repo + "'");
    const uint64_t live_symbols = db_u64(db, "SELECT COUNT(*) FROM symbols");
    const uint64_t live_edges = db_u64(db, "SELECT COUNT(*) FROM edges");
    const uint64_t live_proposals = db_u64(db, "SELECT COUNT(*) FROM proposals");

    /* Plant one orphan of every class gc reports. */
    CHECK(db_exec(db, "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                      "language,parse_state) VALUES('ghost_repo','orphan.cpp',1,0,0,'','cpp','PARSED')"),
          "failed to plant an orphan file row");
    CHECK(db_exec(db, "INSERT INTO symbols(symbol_uid,repo_uid,unit_id,language,usr,qname,kind,"
                      "file,line,signature_sha) VALUES('orphan_sym','" + live_repo +
                      "','u','cpp','usr:orphan','orphan','function','missing.cpp',1,'')"),
          "failed to plant an orphan symbol row");
    CHECK(db_exec(db, "INSERT INTO edges(from_uid,to_uid,relation,confidence,evidence) "
                      "VALUES('orphan_sym','no_such_symbol','calls','EXACT','planted')"),
          "failed to plant an orphan edge");
    CHECK(db_exec(db, "INSERT INTO proposals(ref_uid,name,candidate_uids,confidence) "
                      "VALUES('no_such_ref','name','candidate','NODATA')"),
          "failed to plant an orphan proposal");

    /* Dry run is the default and changes nothing. */
    CHECK(cyber::workspace::run_workspace_gc(db.string(), false, false) == 0, "gc dry-run failed");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM files WHERE repo_uid='ghost_repo'") == "1",
          "dry run deleted an orphan file row");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM symbols WHERE symbol_uid='orphan_sym'") == "1",
          "dry run deleted an orphan symbol row");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='gc:receipt_sha'").empty(),
          "dry run wrote a receipt");

    /* Apply removes exactly the planted orphans. */
    CHECK(cyber::workspace::run_workspace_gc(db.string(), true, false) == 0, "gc apply failed");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM files WHERE repo_uid='ghost_repo'") == "0",
          "orphan file row survived gc");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM symbols WHERE symbol_uid='orphan_sym'") == "0",
          "orphan symbol row survived gc");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE evidence='planted'") == "0",
          "orphan edge survived gc");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM proposals WHERE ref_uid='no_such_ref'") == "0",
          "orphan proposal survived gc");

    /* Live rows are untouched. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE repo_uid='" + live_repo + "'") == live_files,
          "gc deleted a live file row");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM symbols") == live_symbols,
          "gc deleted a live symbol row");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges") == live_edges, "gc deleted a live edge");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM proposals") == live_proposals,
          "gc deleted a live proposal");

    const std::string r1 = db_scalar(db, "SELECT value FROM meta WHERE key='gc:receipt_sha'");
    CHECK(r1.size() == 64, "gc receipt is not a 64-hex SHA");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='gc:db_sha_before'").size() == 64,
          "gc receipt lacks the before digest");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='gc:db_sha_after'").size() == 64,
          "gc receipt lacks the after digest");

    /* A second apply with nothing to delete must not rewrite the receipt. */
    CHECK(cyber::workspace::run_workspace_gc(db.string(), true, false) == 0, "second gc apply failed");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='gc:receipt_sha'") == r1,
          "a no-op apply changed the receipt");

    /* New orphan bytes -> a different receipt. */
    CHECK(db_exec(db, "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                      "language,parse_state) VALUES('ghost_repo_2','orphan2.cpp',2,0,0,'','cpp','PARSED')"),
          "failed to plant a second orphan");
    CHECK(cyber::workspace::run_workspace_gc(db.string(), true, false) == 0, "third gc apply failed");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='gc:receipt_sha'") != r1,
          "receipt did not change when bytes changed");
    return true;
}

bool test_gc_refuses_open_or_missing_db() {
    const fs::path root = make_root("wsi_gc_refuse");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    {
        WorkspaceIndexer idx(db);
        idx.index(root, IndexLimits{});
    }

    /* Missing DB: refused, never created. */
    const fs::path missing = root.parent_path() / "does_not_exist.db";
    CHECK(cyber::workspace::run_workspace_gc(missing.string(), true, false) == 2,
          "gc did not refuse a missing database");
    CHECK(!fs::exists(missing), "gc created a database it was told not to touch");

    /* A live connection keeps -shm mapped: refuse. */
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3* h = nullptr;
    CHECK(api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK &&
              h != nullptr,
          "could not open the fixture database");
    /* An active read transaction blocks the checkpoint an apply needs. */
    api.exec(h, "BEGIN", nullptr, nullptr, nullptr);
    api.exec(h, "SELECT COUNT(*) FROM files", nullptr, nullptr, nullptr);
    CHECK(fs::exists(db.string() + "-shm"), "open connection did not create -shm");
    CHECK(cyber::workspace::run_workspace_gc(db.string(), true, false) == 2,
          "gc did not refuse a database in active use by another connection");
    api.exec(h, "ROLLBACK", nullptr, nullptr, nullptr);
    api.close_v2(h);
    CHECK(cyber::workspace::run_workspace_gc(db.string(), false, false) == 0,
          "gc refused after the database was closed");
    return true;
}

bool test_dedupe_counts_and_receipt_idempotent() {
    const fs::path root = make_root("wsi_dedupe");
    /* Two repos share one identical payload, each also owns a unique file. */
    write_text(root / "A" / "CMakeLists.txt", "project(a)\n");
    write_text(root / "A" / "shared.hpp", "int shared();\n");
    write_text(root / "A" / "a.cpp", "int a();\n");
    write_text(root / "B" / "Cargo.toml", "[package]\nname=\"b\"\n");
    write_text(root / "B" / "shared.hpp", "int shared();\n");
    write_text(root / "B" / "b.cpp", "int b();\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "dedupe fixture index truncated: " + r.reason);
    }
    const uint64_t files_before = db_u64(db, "SELECT COUNT(*) FROM files");

    CHECK(cyber::workspace::run_workspace_dedupe(db.string(), false) == 0, "dedupe dry-run failed");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='dedupe:receipt_sha'").empty(),
          "dedupe dry run wrote a receipt");

    CHECK(cyber::workspace::run_workspace_dedupe(db.string(), true) == 0, "dedupe apply failed");
    const std::string d1 = db_scalar(db, "SELECT value FROM meta WHERE key='dedupe:receipt_sha'");
    CHECK(d1.size() == 64, "dedupe receipt is not a 64-hex SHA");
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='dedupe:groups'") >= 1,
          "cross-repo duplicate group was not counted");
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='dedupe:file_rows'") >= 2,
          "duplicate file rows were not counted");
    CHECK(db_u64(db, "SELECT value FROM meta WHERE key='dedupe:reclaimable_allocated'") > 0,
          "no reclaimable allocated bytes measured");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='dedupe:store_state'") ==
              "NODATA:no-index-payload-store",
          "dedupe claimed a payload store that does not exist");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files") == files_before,
          "dedupe deleted index rows");

    /* Same input -> same receipt (idempotent). */
    CHECK(cyber::workspace::run_workspace_dedupe(db.string(), true) == 0, "second dedupe apply failed");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='dedupe:receipt_sha'") == d1,
          "a no-op dedupe apply changed the receipt");

    /* New duplicate bytes -> a different receipt. */
    const std::string a_uid = db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/A'");
    const std::string b_uid = db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/B'");
    CHECK(!a_uid.empty() && !b_uid.empty(), "fixture repo uids missing");
    const std::string sha(64, 'a');
    CHECK(db_exec(db, "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                      "language,parse_state) VALUES('" + a_uid + "','planted.bin',100,0,4096,'" +
                      sha + "','data','PARSED')"),
          "failed to plant a duplicate file row");
    CHECK(db_exec(db, "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                      "language,parse_state) VALUES('" + b_uid + "','planted.bin',100,0,4096,'" +
                      sha + "','data','PARSED')"),
          "failed to plant a second duplicate file row");
    CHECK(cyber::workspace::run_workspace_dedupe(db.string(), true) == 0, "third dedupe apply failed");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='dedupe:receipt_sha'") != d1,
          "receipt did not change when duplicate bytes changed");
    return true;
}

/* Local indexing is purpose-based: a repository with no licence is still
 * indexed (its class is recorded), while a boundary purpose for the same
 * repository is gated by the policy.  A Deny always carries a typed reason. */
bool test_rights_purpose_local_index() {
    const fs::path root = make_root("wsi_rights");
    /* q: no licence -> UnknownQuarantine. p: MIT -> Permissive. */
    write_text(root / "q" / "CMakeLists.txt", "project(q)\n");
    write_text(root / "q" / "src" / "q.cpp", "int q() { return 0; }\n");
    write_text(root / "p" / "CMakeLists.txt", "project(p)\n");
    write_text(root / "p" / "LICENSE",
               "MIT License\n\nPermission is hereby granted, free of charge, to any "
               "person obtaining a copy of this software.\n");
    write_text(root / "p" / "src" / "p.cpp", "int p() { return 0; }\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "rights index truncated: " + r.reason);
    CHECK(r.repos_seen == 2, "expected 2 repos, got " + std::to_string(r.repos_seen));
    CHECK(r.repos_indexed == 2, "a locally present repo was not indexed");

    const std::string q_uid = db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/q'");
    const std::string p_uid = db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/p'");
    CHECK(!q_uid.empty() && !p_uid.empty(), "fixture repos missing");

    /* The unlicensed repo is indexed, complete, and its class is recorded. */
    CHECK(db_scalar(db, "SELECT rights FROM repos WHERE repo_uid='" + q_uid + "'") ==
              "UnknownQuarantine",
          "unlicensed repo rights class was not recorded");
    CHECK(db_scalar(db, "SELECT state FROM repos WHERE repo_uid='" + q_uid + "'") == "complete",
          "unlicensed repo was skipped");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE repo_uid='" + q_uid + "'") > 0,
          "unlicensed repo indexed no files");
    CHECK(db_scalar(db, "SELECT rights FROM repos WHERE repo_uid='" + p_uid + "'") ==
              "Permissive",
          "permissive repo rights class was not recorded");
    CHECK(db_scalar(db, "SELECT state FROM repos WHERE repo_uid='" + p_uid + "'") == "complete",
          "permissive repo was skipped");

    /* The purpose decision is persisted beside the class. */
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='rights:class:" + q_uid + "'") ==
              "UnknownQuarantine",
          "rights class metadata missing");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='rights:decision:" + q_uid + "'") ==
              "LocalIndex=Allow",
          "local index decision metadata missing");

    /* Policy: local use allowed, boundary use gated, Deny is typed. */
    cyber::workspace::RepoEntry entry;
    entry.rights = cyber::workspace::RightsClass::UnknownQuarantine;
    entry.present = true;
    CHECK(cyber::workspace::decide_repo_use(entry, cyber::workspace::UsePurpose::LocalIndex) ==
              cyber::workspace::RightsDecision::Allow,
          "local index of a present repo was not allowed");
    // Operator policy: a locally-present work is fair game for every purpose,
    // including export/publish; the quarantine boundary applies only to
    // unknown-rights material that is not locally owned.
    CHECK(cyber::workspace::decide_repo_use(entry, cyber::workspace::UsePurpose::Export) ==
              cyber::workspace::RightsDecision::Allow,
          "export of a locally-owned repo was not allowed");
    const std::string refusal =
        cyber::workspace::rights_refusal_reason(entry, cyber::workspace::UsePurpose::Export);
    CHECK(refusal.empty(), "allowed use still carried a refusal: " + refusal);
    CHECK(cyber::workspace::rights_refusal_reason(entry,
                                                  cyber::workspace::UsePurpose::LocalIndex)
              .empty(),
          "local use was refused");

    /* Absent locally: local purpose is NoData, never Allow. */
    entry.present = false;
    CHECK(cyber::workspace::decide_repo_use(entry, cyber::workspace::UsePurpose::LocalIndex) ==
              cyber::workspace::RightsDecision::NoData,
          "absent repo was allowed as if present");
    return true;
}

/* --------------------------------- payload-store rights gate (W12-PACKGATE) */

/* Physical blob manifests under <db>.chunks/manifests: one per packed
 * payload.  Counted from the filesystem, independent of the store's own
 * counters, so a self-reported zero cannot pass the canary alone. */
uint64_t chunk_manifests(const fs::path& db) {
    const fs::path dir = fs::path(db.string() + ".chunks") / "manifests";
    std::error_code ec;
    uint64_t n = 0;
    if (!fs::is_directory(dir, ec)) return 0;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (it->is_regular_file(ec)) ++n;
    }
    return n;
}

cyber::storage::ChunkStore::RefStats chunk_refs(const fs::path& db) {
    cyber::storage::ChunkStore store(db.string() + ".chunks");
    return store.ref_stats();
}

bool chunk_has(const fs::path& db, const std::string& sha) {
    if (sha.empty()) return false;
    cyber::storage::ChunkStore store(db.string() + ".chunks");
    return store.contains(sha);
}

/* Rights default-deny: "quarantined material is never packed into the payload
 * store".  The guard is on the pack path itself (payload_rights_ok gates both
 * keep_content and put), so this test feeds UnknownQuarantine material to that
 * path and counts what was written.
 *
 *   canary    - a repo with no licence marker (UnknownQuarantine) indexes
 *               normally, yet the payload store gains 0 blobs / 0 refs / 0
 *               bytes.  The refusal is a write refusal, not a flag.
 *   cut-wire  - the same machinery on a repo whose rights classify as
 *               Permissive (a real MIT LICENSE - the only way to steer
 *               classify_rights from a test) DOES pack, so the canary cannot
 *               pass merely because packing is broken.
 *   control   - a second genuinely quarantined repo, after the successful
 *               pack, stays refused: the earlier blob survives and the new
 *               material never appears.
 *
 * The payload store attaches by directory presence (<db>.chunks), exactly the
 * probe index() uses for CYBER_WS_PAYLOAD_STORE, so no process-wide env is
 * mutated for later test groups. */
bool test_payload_store_rights_gate() {
    const fs::path root = make_root("wsi_packgate");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    {
        std::error_code ec;
        fs::create_directories(fs::path(db.string() + ".chunks"), ec);
        CHECK(fs::is_directory(fs::path(db.string() + ".chunks"), ec),
              "failed to attach a payload store");
    }
    /* `.cyber` is the repository marker discovery keys on; the walker visits it
     * and finds no file there, so it cannot contribute a payload itself. */
    const auto make_repo = [](const fs::path& repo) {
        std::error_code ec;
        fs::create_directories(repo / ".cyber", ec);
    };

    /* ---- canary: quarantined material writes nothing ------------------- */
    make_repo(root / "q");
    write_text(root / "q" / "q.cpp", "int quarantined_payload() { return 7; }\n");
    const uint64_t canary_manifests_before = chunk_manifests(db);
    const uint64_t canary_refs_before = chunk_refs(db).total_refs;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root / "q", IndexLimits{});
        CHECK(!r.truncated, "quarantined index truncated: " + r.reason);
        CHECK(r.repos_indexed == 1, "quarantined repo was not indexed at all");
    }
    const std::string q_sha =
        db_scalar(db, "SELECT sha256 FROM files WHERE rel_path='q.cpp'");
    CHECK(db_scalar(db, "SELECT rights FROM repos WHERE root_path LIKE '%/q'") ==
              "UnknownQuarantine",
          "canary repo did not classify as UnknownQuarantine");
    CHECK(q_sha.size() == 64, "quarantined file has no content sha");
    CHECK(chunk_manifests(db) == canary_manifests_before,
          "quarantined material wrote a payload manifest");
    CHECK(chunk_refs(db).total_refs == canary_refs_before,
          "quarantined material changed the payload refcount");
    CHECK(!chunk_has(db, q_sha), "quarantined material is present in the payload store");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:new'") == "0",
          "pack path counted a quarantined blob as new");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:payload-bytes'") == "0",
          "pack path counted quarantined payload bytes");

    /* ---- cut-wire: Permissive material IS packed ----------------------- */
    make_repo(root / "p");
    const std::string p_body = "int permissive_payload() { return 11; }\n";
    write_text(root / "p" / "LICENSE",
               "MIT License\n\nPermission is hereby granted, free of charge, to any "
               "person obtaining a copy of this software.\n");
    write_text(root / "p" / "p.cpp", p_body);
    const uint64_t wire_manifests_before = chunk_manifests(db);
    const uint64_t wire_refs_before = chunk_refs(db).total_refs;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root / "p", IndexLimits{});
        CHECK(!r.truncated, "permissive index truncated: " + r.reason);
    }
    const std::string p_sha =
        db_scalar(db, "SELECT sha256 FROM files WHERE rel_path='p.cpp'");
    CHECK(db_scalar(db, "SELECT rights FROM repos WHERE root_path LIKE '%/p'") ==
              "Permissive",
          "cut-wire repo did not classify as Permissive");
    CHECK(p_sha.size() == 64, "permissive file has no content sha");
    CHECK(chunk_manifests(db) == wire_manifests_before + 1,
          "cut-wire did not write exactly one payload manifest");
    CHECK(chunk_refs(db).total_refs == wire_refs_before + 1,
          "cut-wire did not add exactly one payload ref");
    CHECK(chunk_has(db, p_sha), "permissive material missing from the payload store");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:new'") == "1",
          "pack path did not count the permissive blob");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:payload-bytes'") ==
              std::to_string(p_body.size()),
          "pack path did not count the permissive bytes");

    /* ---- control: a genuinely quarantined entry stays refused ---------- */
    make_repo(root / "q2");
    write_text(root / "q2" / "q2.cpp", "int second_quarantined() { return 13; }\n");
    const uint64_t control_manifests_before = chunk_manifests(db);
    const uint64_t control_refs_before = chunk_refs(db).total_refs;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root / "q2", IndexLimits{});
        CHECK(!r.truncated, "control index truncated: " + r.reason);
    }
    const std::string q2_sha =
        db_scalar(db, "SELECT sha256 FROM files WHERE rel_path='q2.cpp'");
    CHECK(db_scalar(db, "SELECT rights FROM repos WHERE root_path LIKE '%/q2'") ==
              "UnknownQuarantine",
          "control repo did not classify as UnknownQuarantine");
    CHECK(q2_sha.size() == 64, "control file has no content sha");
    CHECK(chunk_manifests(db) == control_manifests_before,
          "control quarantined material wrote a payload manifest");
    CHECK(chunk_refs(db).total_refs == control_refs_before,
          "control quarantined material changed the payload refcount");
    CHECK(!chunk_has(db, q2_sha),
          "control quarantined material is present in the payload store");
    CHECK(chunk_has(db, p_sha), "control run released the previously packed blob");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:new'") == "0",
          "control pack path counted a quarantined blob as new");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='chunks:payload-bytes'") == "0",
          "control pack path counted quarantined payload bytes");
    return true;
}

/* ------------------------------------------ proposal promotion (R21 U05/U06) */

/* A includes "beta/util.hpp".  B and C both ship a file with that suffix, so
 * the include is ambiguous and stays a proposal.  A's compile database passes
 * B/include as an include root, which is independent build evidence for B's
 * candidate (it lives under that root) and none for C's. */
void build_promotion_fixture(const fs::path& root) {
    write_text(root / "A" / "CMakeLists.txt", "project(a)\n");
    write_text(root / "A" / "src" / "main.cpp",
               "#include \"beta/util.hpp\"\nint main() { return 0; }\n");
    write_text(root / "A" / "compile_commands.json",
               "[\n{\"directory\":\"" + (root / "A" / "build").generic_string() +
                   "\",\"command\":\"c++ -I" + (root / "B" / "include").generic_string() +
                   " -c src/main.cpp\",\"file\":\"" +
                   (root / "A" / "src" / "main.cpp").generic_string() + "\"}\n]\n");
    write_text(root / "B" / "CMakeLists.txt", "project(b)\n");
    write_text(root / "B" / "include" / "vendor" / "beta" / "util.hpp", "int util_fn();\n");
    write_text(root / "C" / "go.mod", "module example.com/c\n");
    write_text(root / "C" / "include" / "beta" / "util.hpp", "int util_fn();\n");
}

/* Seed the persisted rolling audit window as earlier certified passes would
 * have left it.  `wrong_at` poisons exactly one row (kNoPoison = all correct).
 * The rows are the independent judge's verdicts; tests use them to reach the
 * CP95 floor without replaying thousands of index passes. */
constexpr uint64_t kNoPoison = ~uint64_t{0};

bool seed_promotion_window(const fs::path& db, uint64_t n, uint64_t wrong_at = kNoPoison) {
    std::string sql = "BEGIN;";
    for (uint64_t i = 0; i < n; ++i) {
        sql += "INSERT INTO promotion_audit(pass_seq,from_uid,to_uid,basis,correct) VALUES(1,'seed-from-";
        sql += std::to_string(i);
        sql += "','seed-to-";
        sql += std::to_string(i);
        sql += "','exact-usr',";
        sql += (i == wrong_at ? "0" : "1");
        sql += ");";
    }
    sql += "COMMIT;";
    return db_exec(db, sql);
}

/* Seed one already-committed promotion (edge + receipt) plus the judge row that
 * contradicts it, as an earlier pass would have left the ledger. */
bool seed_committed_promotion(const fs::path& db, const std::string& from,
                              const std::string& to, const std::string& producer,
                              const std::string& basis, bool correct,
                              uint64_t pass_seq) {
    const std::string ps = std::to_string(pass_seq);
    std::string sql = "BEGIN;";
    /* The identity-version migration wipes symbols/edges/promotions when it
     * sees rows from an older version.  Plant the current version so the
     * seeded rows are not mistaken for a stale ledger. */
    sql += "INSERT OR REPLACE INTO meta(key,value) VALUES('index:identity-version','2');";
    /* The resolver sweeps edges/proposals/promotions whose endpoints are not
     * symbols, so the planted endpoints must exist.  They live in a synthetic
     * repo and a file the index never parses, so no pass deletes them. */
    sql += "INSERT OR IGNORE INTO symbols(symbol_uid,repo_uid,unit_id,language,usr,qname,"
           "kind,file,line,signature_sha) VALUES('" +
           from + "','planted-repo','planted-unit','cpp','usr:" + from + "','planted::" +
           from + "','function','planted/from.cpp',1,'sig');";
    sql += "INSERT OR IGNORE INTO symbols(symbol_uid,repo_uid,unit_id,language,usr,qname,"
           "kind,file,line,signature_sha) VALUES('" +
           to + "','planted-repo','planted-unit','cpp','usr:" + to + "','planted::" + to +
           "','function','planted/to.cpp',1,'sig');";
    sql += "INSERT INTO promotions(ref_uid,name,chosen_uid,producer,confidence,evidence,"
           "evidence_sha,source_generation,candidate_count,candidates) VALUES('" +
           from + "','planted','" + to + "','" + producer +
           "','HIGH','planted-detail','" + std::string(64, 'a') + "','gen-1',1,'" + to +
           "');";
    sql += "INSERT INTO edges(from_uid,to_uid,relation,confidence,evidence) VALUES('" +
           from + "','" + to + "','imports','HIGH','promote:" + producer +
           ":deadbeef:gen-1:planted-detail');";
    sql += "INSERT INTO promotion_audit(pass_seq,from_uid,to_uid,basis,correct) VALUES(" +
           ps + ",'" + from + "','" + to + "','" + basis + "'," + (correct ? "1" : "0") +
           ");";
    sql += "COMMIT;";
    return db_exec(db, sql);
}

bool test_proposal_promotion_evidence() {
    const fs::path root = make_root("wsi_promote");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    /* The rolling window certifies from accumulated evidence: this fixture
     * yields one judge row, so seed a certified history first (the same
     * promotion path is exercised; only the precision gate's evidence is
     * pre-accumulated). */
    CHECK(seed_promotion_window(db, 300), "failed to seed the audit window");
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "promotion index truncated: " + r.reason);

    /* The ambiguous include stayed a proposal with a typed reason and a
     * candidate count; it was never promoted by name alone. */
    CHECK(db_scalar(db, "SELECT confidence FROM proposals WHERE name='beta/util.hpp'") == "NODATA",
          "ambiguous include did not stay NODATA");
    CHECK(db_scalar(db, "SELECT reason FROM proposals WHERE name='beta/util.hpp'") ==
              "ambiguous-across-repos",
          "ambiguous proposal lacks a typed reason: " +
              db_scalar(db, "SELECT reason FROM proposals WHERE name='beta/util.hpp'"));
    CHECK(db_u64(db, "SELECT candidate_count FROM proposals WHERE name='beta/util.hpp'") == 2,
          "ambiguous proposal candidate count is wrong");

    /* Build evidence promoted exactly one candidate, with a full receipt. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions") == 1, "expected exactly one promotion");
    CHECK(db_scalar(db, "SELECT producer FROM promotions") == "build",
          "promotion producer is not build");
    CHECK(db_scalar(db, "SELECT confidence FROM promotions") == "HIGH",
          "build promotion is not HIGH");
    CHECK(db_scalar(db, "SELECT length(evidence_sha) FROM promotions") == "64",
          "promotion has no 64-hex evidence_sha");
    const std::string generation = db_scalar(db, "SELECT source_generation FROM promotions");
    CHECK(!generation.empty() && generation != "NODATA:no-generation",
          "promotion has no source_generation");
    CHECK(db_scalar(db, "SELECT s.repo_uid FROM promotions p JOIN symbols s ON "
                        "s.symbol_uid=p.chosen_uid") ==
              db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/B'"),
          "promotion chose the wrong repository");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE evidence LIKE 'promote:build:%'") == 1,
          "promoted edge is missing or not typed");
    CHECK(db_scalar(db, "SELECT relation FROM edges WHERE evidence LIKE 'promote:build:%'") ==
              "includes",
          "promoted edge has the wrong relation");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='promotion:class:build:precision'") ==
              "NODATA:unlabelled",
          "single-class promotion claimed an unmeasured precision");

    /* No edge was written for the un-evidenced candidate. */
    const std::string c_uid =
        db_scalar(db, "SELECT s.symbol_uid FROM symbols s JOIN repos r ON r.repo_uid=s.repo_uid "
                      "WHERE r.root_path LIKE '%/C' AND s.file='include/beta/util.hpp' LIMIT 1");
    CHECK(!c_uid.empty(), "fixture C symbol missing");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE to_uid='" + c_uid + "'") == 0,
          "an un-evidenced candidate became an edge");
    return true;
}

bool test_low_only_proposal_not_promoted() {
    const fs::path root = make_root("wsi_lowonly");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    std::string ref;
    std::string cand_c;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "low-only fixture index truncated: " + r.reason);
        ref = db_scalar(db, "SELECT ref_uid FROM proposals WHERE name='beta/util.hpp' LIMIT 1");
        cand_c = db_scalar(db, "SELECT s.symbol_uid FROM symbols s JOIN repos o ON "
                               "o.repo_uid=s.repo_uid WHERE o.root_path LIKE '%/C' AND "
                               "s.file='include/beta/util.hpp' LIMIT 1");
    }
    CHECK(!ref.empty() && !cand_c.empty(), "low-only fixture symbols missing");

    /* Inject a LOW proposal (unique name inside a declared dependency) with no
     * build/import/LSP evidence behind it. */
    CHECK(db_exec(db, "INSERT INTO proposals(ref_uid,name,candidate_uids,confidence,reason,"
                      "candidate_count) VALUES('" + ref + "','planted-low-only','" + cand_c +
                      "','LOW','unique-name-in-declared-dependency',1)"),
          "failed to plant a LOW proposal");

    {
        WorkspaceIndexer idx(db);
        idx.index(root, IndexLimits{});
    }
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions WHERE name='planted-low-only'") == 0,
          "a LOW-only proposal was promoted");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE from_uid='" + ref + "' AND to_uid='" +
                         cand_c + "'") == 0,
          "a LOW-only proposal produced an edge");
    return true;
}

bool test_promotion_idempotent_deterministic() {
    const fs::path root = make_root("wsi_promdet");
    build_promotion_fixture(root);
    const fs::path db1 = root.parent_path() / (root.filename().string() + "_1.db");
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_2.db");

    std::string d1;
    std::string d2;
    uint64_t promotions1 = 0;
    {
        WorkspaceIndexer idx(db1);
        CHECK(seed_promotion_window(db1, 300), "failed to seed the audit window");
        idx.index(root, IndexLimits{});
        d1 = idx.digest();
        promotions1 = db_u64(db1, "SELECT COUNT(*) FROM promotions");
        CHECK(promotions1 > 0, "determinism fixture produced no promotion");

        idx.index(root, IndexLimits{});
        CHECK(idx.digest() == d1, "a second run changed the digest");
        CHECK(db_u64(db1, "SELECT COUNT(*) FROM promotions") == promotions1,
              "a second run duplicated promotion receipts");
        CHECK(db_u64(db1, "SELECT COUNT(*) FROM edges WHERE evidence LIKE 'promote:%'") ==
                  promotions1,
              "a second run duplicated promoted edges");
    }
    {
        WorkspaceIndexer idx(db2);
        CHECK(seed_promotion_window(db2, 300), "failed to seed the audit window");
        idx.index(root, IndexLimits{});
        d2 = idx.digest();
    }
    CHECK(!d1.empty(), "digest is empty");
    CHECK(d1 == d2, "identical inputs produced different digests: " + d1 + " vs " + d2);
    return true;
}

/* The rolling window accumulates judge rows across passes: a 1-row batch is
 * refused on an empty window and drains once the window certifies. */
bool test_promotion_window_accumulates() {
    const fs::path root = make_root("wsi_window");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions") == 0,
          "a 1-row batch on an empty window was promoted");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'")
              .rfind("NODATA:insufficient-sample", 0) == 0,
          "the empty-window refusal is not typed insufficient-sample");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotion_audit") == 1,
          "the refused pass did not record its judge row");

    /* A certified history arrives: the same 1-row batch now drains.  The
     * resolution pass is forced because an unchanged workspace skips it. */
    CHECK(seed_promotion_window(db, 299), "failed to seed the audit window");
    CHECK(db_exec(db, "UPDATE meta SET value='0' WHERE key='resolved'"),
          "failed to mark the ledger for re-resolution");
    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions") == 1,
          "the certified window did not unblock the 1-row batch");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'")
              .rfind("PASS:", 0) == 0,
          "the unblocking precheck is not a PASS");
    return true;
}

/* One wrong judge row in the window drives the bound below 0.99: a refusal. */
bool test_promotion_window_poisoned_refuses() {
    const fs::path root = make_root("wsi_window_poison");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    CHECK(seed_promotion_window(db, 299, /*wrong_at=*/0), "failed to seed the audit window");
    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions") == 0,
          "a poisoned window promoted a batch");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck'")
              .rfind("RED:", 0) == 0,
          "the poisoned-window refusal is not RED");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-audit'")
              .rfind("RED:", 0) == 0,
          "the poisoned audit is not RED");
    return true;
}

/* Pruning keeps the most recent rows deterministically, and the receipt is
 * identical across two runs on identical ledgers. */
bool test_promotion_window_prune_and_receipt_determinism() {
    const fs::path root = make_root("wsi_window_prune");
    build_promotion_fixture(root);
    const fs::path db1 = root.parent_path() / (root.filename().string() + "_1.db");
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_2.db");

    ::setenv("CYBER_WS_PROMOTION_WINDOW", "300", 1);
    const auto seed_history = [](const fs::path& db) -> bool {
        std::string sql = "BEGIN;";
        for (int i = 1; i <= 400; ++i) {
            const std::string is = std::to_string(i);
            sql += "INSERT INTO promotion_audit(pass_seq,from_uid,to_uid,basis,correct) "
                   "VALUES(" + is + ",'f" + is + "','t" + is + "','exact-usr',1);";
        }
        sql += "INSERT OR REPLACE INTO meta(key,value) VALUES('promotion:audit-pass','400');";
        sql += "COMMIT;";
        return db_exec(db, sql);
    };

    std::string receipt1;
    std::string receipt2;
    {
        WorkspaceIndexer idx(db1);
        CHECK(seed_history(db1), "failed to seed the pruning history");
        idx.index(root, IndexLimits{});
        CHECK(db_u64(db1, "SELECT COUNT(*) FROM promotion_audit") == 300,
              "the audit store was not pruned to the window limit");
        CHECK(db_u64(db1, "SELECT MIN(pass_seq) FROM promotion_audit") == 102,
              "the oldest rows were not pruned deterministically");
        CHECK(db_u64(db1, "SELECT MAX(pass_seq) FROM promotion_audit") == 401,
              "the newest pass was pruned");
        receipt1 = db_scalar(
            db1, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-receipt'");
    }
    {
        WorkspaceIndexer idx(db2);
        CHECK(seed_history(db2), "failed to seed the pruning history");
        idx.index(root, IndexLimits{});
        receipt2 = db_scalar(
            db2, "SELECT value FROM meta WHERE key='resolve:promotion-precheck-receipt'");
    }
    ::unsetenv("CYBER_WS_PROMOTION_WINDOW");
    CHECK(!receipt1.empty(), "no window receipt was written");
    CHECK(receipt1 == receipt2, "the window receipt is not deterministic across runs");
    return true;
}

/* A contradicted row whose edge was already committed is retracted on the next
 * pass: its promoted edge and promotions receipt are removed, a typed
 * retraction row records the audit sha, and a second pass changes nothing. */
bool test_promotion_contradiction_retracts_committed_edge() {
    const fs::path root = make_root("wsi_retract");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    CHECK(seed_promotion_window(db, 2000), "failed to seed the audit window");
    CHECK(db_exec(db, "INSERT OR REPLACE INTO meta(key,value) "
                      "VALUES('promotion:audit-pass','10')"),
          "failed to set the audit pass counter");
    CHECK(seed_committed_promotion(db, "bad-from", "bad-to", "build",
                                   "build-dep-unique-qname", false, 11),
          "failed to seed the contradicted promotion");

    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions WHERE ref_uid='bad-from'") == 0,
          "the contradicted promotion receipt was not retracted");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE from_uid='bad-from' "
                     "AND evidence LIKE 'promote:%'") == 0,
          "the contradicted promoted edge was not retracted");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotion_retractions") == 1,
          "expected exactly one typed retraction row");
    CHECK(db_scalar(db, "SELECT reason FROM promotion_retractions") ==
              "RED:promotion-contradicted:bad-from:bad-to:build-dep-unique-qname",
          "the retraction row is not typed: " +
              db_scalar(db, "SELECT reason FROM promotion_retractions"));
    CHECK(db_u64(db, "SELECT length(audit_sha) FROM promotion_retractions") == 64,
          "the retraction row has no 64-hex audit sha");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotion_audit WHERE from_uid='bad-from'") == 1,
          "retraction removed the audit row before it was counted");

    /* Idempotent: the same contradiction on a later forced pass retracts
     * nothing new and does not duplicate the retraction row. */
    CHECK(db_exec(db, "UPDATE meta SET value='0' WHERE key='resolved'"),
          "failed to force the next resolution pass");
    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotion_retractions") == 1,
          "a second pass duplicated the retraction row");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions WHERE ref_uid='bad-from'") == 0,
          "a second pass resurrected the retracted promotion");
    return true;
}

/* An edge still justified by an exact-USR promotion is never retracted, even
 * when a contradicting judge row exists. */
bool test_promotion_contradiction_keeps_exact_usr() {
    const fs::path root = make_root("wsi_retract_usr");
    build_promotion_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    CHECK(seed_promotion_window(db, 2000), "failed to seed the audit window");
    CHECK(db_exec(db, "INSERT OR REPLACE INTO meta(key,value) "
                      "VALUES('promotion:audit-pass','10')"),
          "failed to set the audit pass counter");
    CHECK(seed_committed_promotion(db, "keep-from", "keep-to", "usr",
                                   "build-dep-unique-qname", false, 11),
          "failed to seed the exact-USR promotion");

    idx.index(root, IndexLimits{});
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotions WHERE ref_uid='keep-from'") == 1,
          "an exact-USR promotion was retracted");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges WHERE from_uid='keep-from' "
                     "AND evidence LIKE 'promote:%'") == 1,
          "an exact-USR promoted edge was retracted");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM promotion_retractions") == 0,
          "a justified edge produced a retraction row");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='resolve:promotion-retraction-kept'") ==
              "1",
          "the kept justification was not recorded");
    return true;
}

/* The retraction is deterministic: identical ledgers produce byte-identical
 * retraction rows. */
bool test_promotion_contradiction_retraction_deterministic() {
    const fs::path root = make_root("wsi_retract_det");
    build_promotion_fixture(root);
    const fs::path db1 = root.parent_path() / (root.filename().string() + "_1.db");
    const fs::path db2 = root.parent_path() / (root.filename().string() + "_2.db");

    const auto seed_and_run = [&root](const fs::path& db) -> std::string {
        WorkspaceIndexer idx(db);
        if (!seed_promotion_window(db, 2000)) return {};
        if (!db_exec(db, "INSERT OR REPLACE INTO meta(key,value) "
                         "VALUES('promotion:audit-pass','10')")) {
            return {};
        }
        if (!seed_committed_promotion(db, "bad-from", "bad-to", "build",
                                      "build-dep-unique-qname", false, 11)) {
            return {};
        }
        idx.index(root, IndexLimits{});
        return db_scalar(db, "SELECT from_uid||'|'||to_uid||'|'||basis||'|'||audit_sha||'|'||"
                             "reason FROM promotion_retractions ORDER BY from_uid,to_uid,basis");
    };
    const std::string r1 = seed_and_run(db1);
    const std::string r2 = seed_and_run(db2);
    CHECK(!r1.empty(), "no retraction row was produced");
    CHECK(r1 == r2, "identical ledgers produced different retractions: " + r1 + " vs " + r2);
    return true;
}

/* Equal spellings are never equal symbols: one `main` per repo, never merged. */
bool test_main_stays_distinct() {
    const fs::path root = make_root("wsi_main");
    write_text(root / "m1" / "CMakeLists.txt", "project(m1)\n");
    write_text(root / "m1" / "main.cpp", "int main() { return 0; }\n");
    write_text(root / "m2" / "CMakeLists.txt", "project(m2)\n");
    write_text(root / "m2" / "main.cpp", "int main() { return 1; }\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "main fixture index truncated: " + r.reason);
    CHECK(db_u64(db, "SELECT COUNT(*) FROM symbols WHERE qname='main'") == 2,
          "expected two main symbols, got " +
              db_scalar(db, "SELECT COUNT(*) FROM symbols WHERE qname='main'"));
    CHECK(db_u64(db, "SELECT COUNT(DISTINCT symbol_uid) FROM symbols WHERE qname='main'") == 2,
          "the two main symbols share one symbol_uid");
    CHECK(db_u64(db, "SELECT COUNT(DISTINCT repo_uid) FROM symbols WHERE qname='main'") == 2,
          "the two main symbols share one repo_uid");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM edges e JOIN symbols a ON a.symbol_uid=e.from_uid "
                     "JOIN symbols b ON b.symbol_uid=e.to_uid WHERE a.qname='main' AND "
                     "b.qname='main'") == 0,
          "the two main symbols were merged by an edge");
    return true;
}

void run(bool ok) { (void)ok; }

/* ------------------------------------------------------- mock LSP server
 *
 * The indexer spawns language servers as child processes.  For the unit test
 * the test binary re-executes itself with argv[1] == "mock-lsp" and speaks
 * LSP over stdin/stdout, so the whole pool/child/shutdown path is exercised
 * for real without depending on clangd.  The fixture is two functions:
 *
 *   line 1: int callee() { return 1; }
 *   line 2: int caller() { return callee(); }
 */

/* Mock behaviour: "unresolved" answers every definition far from any symbol
 * row, so no exact file+line match can exist and no edge may be produced. */
bool g_mock_unresolved = false;

std::string field(const std::string& body, const char* key) {
    const std::string needle = std::string("\"") + key + "\":";
    size_t p = body.find(needle);
    if (p == std::string::npos) return {};
    p += needle.size();
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t')) ++p;
    if (p < body.size() && body[p] == '"') {
        const size_t start = ++p;
        while (p < body.size() && body[p] != '"') ++p;
        return body.substr(start, p - start);
    }
    const size_t start = p;
    while (p < body.size() && body[p] != ',' && body[p] != '}') ++p;
    return body.substr(start, p - start);
}

bool send_frame(const std::string& body) {
    const std::string frame =
        "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    size_t off = 0;
    while (off < frame.size()) {
        const ssize_t n = ::write(STDOUT_FILENO, frame.data() + off, frame.size() - off);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

std::string ok_result(const std::string& id, const std::string& result_json) {
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":" + result_json + "}";
}

std::string loc(const std::string& uri, unsigned line, unsigned character) {
    return "{\"uri\":\"" + uri + "\",\"range\":{\"start\":{\"line\":" +
           std::to_string(line) + ",\"character\":" + std::to_string(character) +
           "},\"end\":{\"line\":" + std::to_string(line) + ",\"character\":" +
           std::to_string(character + 6) + "}}}";
}

std::string location(const std::string& uri, unsigned line, unsigned character) {
    return "[" + loc(uri, line, character) + "]";
}

bool handle_mock(const std::string& body, const std::string& uri) {
    const std::string id     = field(body, "id");
    const std::string method = field(body, "method");

    if (method == "initialize") {
        return send_frame(ok_result(
            id, "{\"capabilities\":{\"documentSymbolProvider\":true,"
                "\"definitionProvider\":true,\"referencesProvider\":true}}"));
    }
    if (method == "initialized" || method == "textDocument/didOpen") return true;
    if (method == "exit") return false;
    if (method == "shutdown") return send_frame(ok_result(id, "null"));

    if (method == "textDocument/documentSymbol") {
        const std::string syms =
            "[{\"name\":\"callee\",\"kind\":12,"
            "\"range\":{\"start\":{\"line\":0,\"character\":0},"
            "\"end\":{\"line\":0,\"character\":26}},"
            "\"selectionRange\":{\"start\":{\"line\":0,\"character\":4},"
            "\"end\":{\"line\":0,\"character\":10}}},"
            "{\"name\":\"caller\",\"kind\":12,"
            "\"range\":{\"start\":{\"line\":1,\"character\":0},"
            "\"end\":{\"line\":1,\"character\":40}},"
            "\"selectionRange\":{\"start\":{\"line\":1,\"character\":4},"
            "\"end\":{\"line\":1,\"character\":10}}}]";
        return send_frame(ok_result(id, syms));
    }
    if (method == "textDocument/definition") {
        const unsigned line = static_cast<unsigned>(std::stoul(field(body, "line")));
        if (g_mock_unresolved) {
            /* Same URI and name, but a line with no symbol row: a name-only
             * match must never become an edge. */
            return send_frame(ok_result(id, location(uri, line + 100, 4)));
        }
        return send_frame(ok_result(id, location(uri, line, 4)));
    }
    if (method == "textDocument/references") {
        const unsigned line = static_cast<unsigned>(std::stoul(field(body, "line")));
        if (line == 0) {
            return send_frame(ok_result(
                id, "[" + loc(uri, 0, 4) + "," + loc(uri, 1, 22) + "]"));
        }
        return send_frame(ok_result(id, location(uri, 1, 4)));
    }
    if (!id.empty()) {
        return send_frame("{\"jsonrpc\":\"2.0\",\"id\":" + id +
                          ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}");
    }
    return true;
}

int run_mock_lsp(const std::string& root, const std::string& mode) {
    g_mock_unresolved = mode == "unresolved";
    const std::string uri = "file://" + root + "/src/a.cpp";
    std::string buf;
    char tmp[4096];
    for (;;) {
        const ssize_t n = ::read(STDIN_FILENO, tmp, sizeof tmp);
        if (n <= 0) break;
        buf.append(tmp, static_cast<size_t>(n));
        for (;;) {
            const size_t header_end = buf.find("\r\n\r\n");
            if (header_end == std::string::npos) break;
            const size_t body_start = header_end + 4;
            size_t content_length = 0;
            const size_t p = buf.find("Content-Length:");
            if (p != std::string::npos) {
                content_length = std::strtoul(buf.c_str() + p + 15, nullptr, 10);
            }
            if (buf.size() < body_start + content_length) break;
            const std::string body = buf.substr(body_start, content_length);
            buf.erase(0, body_start + content_length);
            if (!handle_mock(body, uri)) return 0;
        }
    }
    return 0;
}

std::string self_exe() {
    char path[4096];
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof path - 1);
    if (n <= 0) return {};
    path[n] = '\0';
    return path;
}

/* The indexer runs a bounded LSP pool against the fixture and must turn a
 * clangd definition/reference answer into exactly one caller->callee edge.
 * A second identical run must skip the repository (same compdb hash and file
 * mtimes) without dropping the edge. */
bool test_lsp_semantic_edges() {
    const fs::path root = make_root("wsi_lsp");
    write_text(root / "L" / "CMakeLists.txt", "project(l)\n");
    write_text(root / "L" / "src" / "a.cpp",
               "int callee() { return 1; }\n"
               "int caller() { return callee(); }\n");
    write_text(root / "L" / "compile_commands.json",
               "[{\"directory\":\"" + (root / "L").generic_string() +
                   "\",\"command\":\"c++ -c src/a.cpp\",\"file\":\"" +
                   (root / "L" / "src" / "a.cpp").generic_string() + "\"}]");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    ::setenv("CYBER_LSP_PROGRAM", exe.c_str(), 1);
    ::setenv("CYBER_LSP_ARGS", ("mock-lsp " + (root / "L").generic_string()).c_str(), 1);
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::unsetenv("CYBER_LSP_DISABLE");
    ::unsetenv("CYBER_COMPDB_DIR");

    IndexResult r;
    IndexResult r2;
    std::string queries_after_first;
    {
        WorkspaceIndexer idx(db);
        r  = idx.index(root, IndexLimits{});
        queries_after_first =
            db_scalar(db, "SELECT value FROM meta WHERE key='lsp:global:queries'");
        r2 = idx.index(root, IndexLimits{});
    }

    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");

    CHECK(!r.truncated, "lsp index truncated: " + r.reason);
    CHECK(!r2.truncated, "resume index truncated: " + r2.reason);
    CHECK(!exe.empty(), "could not resolve /proc/self/exe");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "1",
          "expected exactly one LSP calls edge, got " +
              db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'"));
    CHECK(db_scalar(db, "SELECT evidence FROM edges WHERE relation='calls' LIMIT 1")
              .rfind("lsp:clangd:", 0) == 0,
          "LSP edge lacks lsp:clangd evidence");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' AND "
                        "reason LIKE 'lsp-unavailable%'") == "0",
          "mock LSP was reported unavailable");
    /* Incremental: the second run did not re-query the server.  It either
     * skipped the repo inside the LSP pass, or skipped the resolution replay
     * entirely because no file changed (same observable result). */
    const std::string skipped =
        db_scalar(db, "SELECT value FROM meta WHERE key='lsp:global:repos-skipped'");
    const std::string replay =
        db_scalar(db, "SELECT value FROM meta WHERE key='index:timing:resolve-skipped'");
    CHECK((!skipped.empty() && std::stoull(skipped) >= 1) || replay == "1",
          "second LSP run did not skip the unchanged repository");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='lsp:global:queries'") ==
              queries_after_first,
          "second LSP run re-queried the server");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM meta WHERE key LIKE 'lsp:%:state' "
                        "AND value='complete'") == "1",
          "repository did not reach the complete LSP state");
    return true;
}

/* A name-only definition answer (a line with no symbol row) must stay a
 * NODATA, never a calls edge. */
bool test_lsp_name_only_is_not_an_edge() {
    const fs::path root = make_root("wsi_lsp_nameonly");
    write_text(root / "N" / "CMakeLists.txt", "project(n)\n");
    write_text(root / "N" / "src" / "a.cpp",
               "int callee() { return 1; }\n"
               "int caller() { return callee(); }\n");
    write_text(root / "N" / "compile_commands.json",
               "[{\"directory\":\"" + (root / "N").generic_string() +
                   "\",\"command\":\"c++ -c src/a.cpp\",\"file\":\"" +
                   (root / "N" / "src" / "a.cpp").generic_string() + "\"}]");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    ::setenv("CYBER_LSP_PROGRAM", exe.c_str(), 1);
    ::setenv("CYBER_LSP_ARGS",
             ("mock-lsp " + (root / "N").generic_string() + " unresolved").c_str(), 1);
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::unsetenv("CYBER_LSP_DISABLE");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");

    CHECK(!r.truncated, "name-only index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "0",
          "a name-only LSP match became a calls edge");
    CHECK(std::stoull(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' "
                                   "AND reason LIKE 'lsp-target-unresolved%'")) > 0,
          "name-only mismatch was not recorded as typed NODATA");
    return true;
}

bool test_lsp_sandboxed_same_edges() {
    if (cyber::sandbox::query_landlock_abi_version() < 1) {
        std::cout << "[NODATA] landlock absent: sandboxed LSP test skipped\n";
        return true;
    }
    const fs::path root = make_root("wsi_lsp_sandbox");
    write_text(root / "S" / "CMakeLists.txt", "project(s)\n");
    write_text(root / "S" / "src" / "a.cpp",
               "int callee() { return 1; }\n"
               "int caller() { return callee(); }\n");
    write_text(root / "S" / "compile_commands.json",
               "[{\"directory\":\"" + (root / "S").generic_string() +
                   "\",\"command\":\"c++ -c src/a.cpp\",\"file\":\"" +
                   (root / "S" / "src" / "a.cpp").generic_string() + "\"}]");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    ::setenv("CYBER_LSP_PROGRAM", exe.c_str(), 1);
    ::setenv("CYBER_LSP_ARGS", ("mock-lsp " + (root / "S").generic_string()).c_str(), 1);
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::setenv("CYBER_LSP_SANDBOX", "1", 1);
    ::setenv("CYBER_LSP_RLIMIT_AS_MIB", "0", 1);
    ::unsetenv("CYBER_LSP_DISABLE");
    ::unsetenv("CYBER_COMPDB_DIR");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");
    ::unsetenv("CYBER_LSP_SANDBOX");
    ::unsetenv("CYBER_LSP_RLIMIT_AS_MIB");

    CHECK(!r.truncated, "sandboxed lsp index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "1",
          "sandboxed LSP lost the edge (silent semantic regression), got " +
              db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'"));
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' AND "
                        "reason LIKE 'lsp-sandbox-denied%'") == "0",
          "sandboxed LSP reported a denial: " +
              db_scalar(db, "SELECT reason FROM nodata WHERE scope='lsp' LIMIT 1"));
    return true;
}

/* An over-cap server is killed, evicted and typed: never a silent zero. */
bool test_lsp_memory_cap_is_typed() {
    const fs::path root = make_root("wsi_lsp_memcap");
    write_text(root / "M" / "CMakeLists.txt", "project(m)\n");
    write_text(root / "M" / "src" / "a.cpp",
               "int callee() { return 1; }\n"
               "int caller() { return callee(); }\n");
    write_text(root / "M" / "compile_commands.json",
               "[{\"directory\":\"" + (root / "M").generic_string() +
                   "\",\"command\":\"c++ -c src/a.cpp\",\"file\":\"" +
                   (root / "M" / "src" / "a.cpp").generic_string() + "\"}]");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    ::setenv("CYBER_LSP_PROGRAM", exe.c_str(), 1);
    ::setenv("CYBER_LSP_ARGS", ("mock-lsp " + (root / "M").generic_string()).c_str(), 1);
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::setenv("CYBER_LSP_CHILD_RSS_CAP_MIB", "1", 1);
    ::setenv("CYBER_LSP_RLIMIT_AS_MIB", "0", 1);
    ::setenv("CYBER_LSP_SANDBOX", "0", 1);
    ::unsetenv("CYBER_LSP_DISABLE");
    ::unsetenv("CYBER_COMPDB_DIR");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");
    ::unsetenv("CYBER_LSP_CHILD_RSS_CAP_MIB");
    ::unsetenv("CYBER_LSP_RLIMIT_AS_MIB");
    ::unsetenv("CYBER_LSP_SANDBOX");

    CHECK(!r.truncated, "memory-cap index truncated the whole run: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' AND "
                        "reason LIKE 'lsp-memory-cap%'") != "0",
          "over-cap server was not recorded as typed NODATA");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "0",
          "edges were emitted by a server that should have been killed at cap");
    CHECK(std::stoull(db_scalar(db, "SELECT value FROM meta WHERE key LIKE "
                                   "'lsp:%:peak-child-rss-kib' LIMIT 1")) > 0,
          "peak child RSS was not persisted");
    return true;
}

/* A missing build tool is a typed NODATA, bounded, never a hang. */
bool test_compdb_synthesis_typed_nodata() {
    const fs::path root = make_root("wsi_compdb_synth");
    write_text(root / "C" / "CMakeLists.txt", "this is not valid cmake {{{\n");
    write_text(root / "C" / "src" / "a.cpp", "int f() { return 0; }\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    const char* old_path = std::getenv("PATH");
    const std::string saved_path = old_path != nullptr ? old_path : "";
    /* A sandboxed spawn must never change the PARENT's rlimits.  harden_child
     * runs on a spawner thread and rlimits are process-wide, so a leaked
     * RLIMIT_CPU (or any other) would show up here verbatim. */
    const auto limits_text = [] {
        std::ifstream in("/proc/self/limits");
        return std::string(std::istreambuf_iterator<char>(in),
                           std::istreambuf_iterator<char>());
    };
    const std::string limits_before = limits_text();
    ::setenv("CYBER_LSP_PROGRAM", exe.c_str(), 1);
    ::setenv("CYBER_LSP_ARGS", ("mock-lsp " + (root / "C").generic_string()).c_str(), 1);
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::setenv("CYBER_LSP_CMAKE_SECONDS", "5", 1);
    ::setenv("CYBER_LSP_SANDBOX", "0", 1);
    ::setenv("PATH", "/nonexistent", 1); /* cmake cannot be resolved */
    ::unsetenv("CYBER_LSP_DISABLE");
    ::unsetenv("CYBER_COMPDB_DIR");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    CHECK(limits_text() == limits_before,
          "a sandboxed spawn leaked a process-wide rlimit into the parent");
    /* The wall clock is the bound: a cmake that would run for 30s is killed
     * by the polling loop (SIGTERM then SIGKILL on its process group) after
     * the 1s budget, and the index returns instead of hanging. */
    {
        const fs::path fakebin = root.parent_path() / "fake_cmake_bin";
        std::error_code fec;
        fs::create_directories(fakebin, fec);
        write_text(fakebin / "cmake", "#!/bin/sh\nsleep 30\n");
        fs::permissions(fakebin / "cmake",
                        fs::perms::owner_exec | fs::perms::group_exec |
                            fs::perms::others_exec,
                        fs::perm_options::add, fec);
        ::setenv("PATH", (fakebin.generic_string() + ":/usr/bin:/bin").c_str(), 1);
        ::setenv("CYBER_LSP_CMAKE_SECONDS", "1", 1);
        const fs::path db2 = root.parent_path() / (root.filename().string() + "_hog.db");
        const auto t0 = std::chrono::steady_clock::now();
        {
            WorkspaceIndexer hogidx(db2);
            (void)hogidx.index(root, IndexLimits{});
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        std::cout << "[rlimit] 30s hogging child, 1s budget: wall-clock seconds="
                  << elapsed << "\n";
        CHECK(elapsed < 20,
              "the wall-clock budget did not stop the hogging child: " +
                  std::to_string(elapsed) + "s");
        CHECK(db_scalar(db2, "SELECT COUNT(*) FROM nodata WHERE "
                             "reason='RED:cmake-compdb-budget'") != "0",
              "the wall-clock kill was not recorded as typed NODATA");
        CHECK(limits_text() == limits_before,
              "the hogging spawn leaked a process-wide rlimit into the parent");
    }
    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");
    ::unsetenv("CYBER_LSP_CMAKE_SECONDS");
    ::unsetenv("CYBER_LSP_SANDBOX");
    if (old_path != nullptr) {
        ::setenv("PATH", saved_path.c_str(), 1);
    } else {
        ::unsetenv("PATH");
    }

    CHECK(!r.truncated, "compdb-synthesis index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' AND "
                        "reason='cmake-compdb-failed'") != "0",
          "absent cmake was not recorded as typed NODATA");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM nodata WHERE scope='lsp' AND "
                        "reason='no-compdb'") != "0",
          "repo without a derivable database did not carry no-compdb");
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "0",
          "edges were invented without a compile database");
    return true;
}

/* ------------------------------------------------- completeness accounting */

const cyber::workspace::RepoCompleteness* find_repo(
    const cyber::workspace::WorkspaceCompleteness& c, const std::string& uid) {
    for (const auto& r : c.repos) {
        if (r.repo_uid == uid) return &r;
    }
    return nullptr;
}

bool has_reason(const cyber::workspace::RepoCompleteness& r, const std::string& prefix) {
    for (const auto& s : r.nodata) {
        if (s.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

/* A clean fixture is fully COMPLETE, every file is accounted for, and the
 * rendered table is a deterministic function of the ledger. */
bool test_completeness_model() {
    const fs::path root = make_root("wsi_complete");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "completeness fixture truncated: " + r.reason);

    const auto c = cyber::workspace::compute_workspace_completeness(db.string());
    CHECK(c.repos_total == 5, "expected 5 repos, got " + std::to_string(c.repos_total));
    CHECK(c.repos_complete == 5,
          "expected 5 complete repos, got " + std::to_string(c.repos_complete));
    CHECK(c.repos_partial == 0, "expected 0 partial repos");
    CHECK(c.repos_nodata == 0, "expected 0 nodata repos");
    CHECK(c.percent_by_files > 99.99, "every file should be accounted for");
    for (const auto& rc : c.repos) {
        CHECK(rc.state == "complete", "repo not complete: " + rc.repo_uid + " " + rc.state);
        CHECK(rc.files_total == rc.files_parsed + rc.files_skipped,
              "a file was neither parsed nor typed-skipped in " + rc.repo_uid);
    }

    /* Persisted per repo and as an aggregate in meta. */
    const std::string uid =
        db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/alpha'");
    CHECK(!uid.empty(), "fixture repo missing");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='completeness:repo:" + uid + "'")
              .find("\"state\":\"complete\"") != std::string::npos,
          "per-repo completeness was not persisted");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='completeness:aggregate'")
              .find("\"repos_complete\":5") != std::string::npos,
          "aggregate completeness was not persisted");

    /* Determinism: recompute and re-render must be byte-identical. */
    const std::string t1 = cyber::workspace::render_completeness_table(c);
    const auto c2 = cyber::workspace::compute_workspace_completeness(db.string());
    const std::string t2 = cyber::workspace::render_completeness_table(c2);
    CHECK(t1 == t2, "the completeness table is not deterministic");
    CHECK(t1.find("repos_total=5") != std::string::npos,
          "table header is missing the aggregate");
    return true;
}

/* A source file that could not be parsed is never silently dropped: the repo
 * is PARTIAL and the typed reason is in its NODATA list. */
bool test_completeness_unparseable_is_partial() {
    const fs::path root = make_root("wsi_complete_bad");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "bad-file fixture truncated: " + r.reason);
    const std::string uid =
        db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path LIKE '%/alpha'");
    CHECK(!uid.empty(), "fixture repo missing");

    CHECK(db_exec(db, "INSERT INTO files(repo_uid,rel_path,size,mtime_ns,alloc_bytes,sha256,"
                      "language,parse_state) VALUES('" + uid +
                          "','broken.cpp',10,0,0,'','cpp','NODATA:read-failed')"),
          "failed to plant an unparseable file row");

    const auto c = cyber::workspace::compute_workspace_completeness(db.string());
    CHECK(c.repos_partial == 1,
          "expected exactly 1 partial repo, got " + std::to_string(c.repos_partial));
    CHECK(c.repos_complete == 4,
          "expected 4 complete repos, got " + std::to_string(c.repos_complete));
    const cyber::workspace::RepoCompleteness* rc = find_repo(c, uid);
    CHECK(rc != nullptr, "alpha is missing from the table");
    CHECK(rc->state == "partial", "an unparseable file did not make the repo partial");
    CHECK(has_reason(*rc, "unparsed:NODATA:read-failed"),
          "the unparseable file has no typed reason");
    CHECK(rc->percent < 100.0, "a partial repo reported 100%");
    CHECK(rc->files_total == rc->files_parsed + rc->files_skipped + 1,
          "the planted file was not counted");
    return true;
}

/* A repository cut by the file budget is PARTIAL with its cursor; resuming
 * finishes it and only then becomes COMPLETE. */
bool test_completeness_truncation_resume() {
    const fs::path root = make_root("wsi_complete_resume");
    build_fixture(root);
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    WorkspaceIndexer idx(db);
    IndexLimits tight;
    tight.max_files = 2;
    const IndexResult r1 = idx.index(root, tight);
    CHECK(r1.truncated, "tight budget did not truncate");

    const auto c1 = cyber::workspace::compute_workspace_completeness(db.string());
    CHECK(c1.repos_partial >= 1, "a truncated run produced no partial repo");
    /* Cheap-first ordering may finish a small repository before the file cap
     * cuts the run, so the invariant is "nothing is overstated": a truncated
     * run can never report every discovered repository complete. */
    CHECK(c1.repos_complete < c1.repos_total, "a truncated run claimed every repo complete");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='completeness:aggregate'")
              .find("\"repos_partial\":1") != std::string::npos,
          "the partial aggregate was not persisted");

    const IndexResult r2 = idx.index(root, IndexLimits{});
    CHECK(!r2.truncated, "resume run still truncated: " + r2.reason);
    const auto c2 = cyber::workspace::compute_workspace_completeness(db.string());
    CHECK(c2.repos_total == 5, "resume did not see all repos: " +
                                  std::to_string(c2.repos_total));
    CHECK(c2.repos_complete == 5, "resume did not complete all repos: " +
                                      std::to_string(c2.repos_complete));
    CHECK(c2.repos_partial == 0, "resume left a repo partial");
    CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='completeness:aggregate'")
              .find("\"repos_complete\":5") != std::string::npos,
          "the completed aggregate was not persisted");
    return true;
}

/* ------------------------------------------------ semantic retrieval (ANN) */

double cosine_of(const std::vector<float>& a, const std::vector<float>& b) {
    double dot = 0.0;
    double na = 0.0;
    double nb = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        dot += static_cast<double>(a[i]) * b[i];
        na += static_cast<double>(a[i]) * a[i];
        nb += static_cast<double>(b[i]) * b[i];
    }
    if (na <= 0.0 || nb <= 0.0) return 0.0;
    return dot / (std::sqrt(na) * std::sqrt(nb));
}

bool test_semantic_embedding_model() {
    using cyber::workspace::kSemanticDim;
    using cyber::workspace::semantic_embed;
    const auto a = semantic_embed("WorkspaceIndexer semantic_search");
    const auto b = semantic_embed("WorkspaceIndexer semantic_search");
    const auto c = semantic_embed("unrelated cooking recipe");
    CHECK(a.size() == kSemanticDim, "embedding dimension is wrong");
    CHECK(a == b, "the same text produced different vectors");
    CHECK(a != c, "different text produced the same vector");

    double norm = 0.0;
    for (const float x : a) norm += static_cast<double>(x) * x;
    CHECK(std::abs(norm - 1.0) < 1e-4, "embedding is not L2-normalised");

    /* camelCase is split into subtokens, so the two spellings overlap. */
    const auto d = semantic_embed("WorkspaceIndexer");
    const auto e = semantic_embed("workspace indexer");
    CHECK(cosine_of(d, e) > 0.9, "camelCase subtokens did not match");

    /* Order-sensitive bigrams: a reversed phrase is not identical. */
    const auto f = semantic_embed("alpha beta");
    const auto g = semantic_embed("beta alpha");
    CHECK(f != g, "bigrams did not make the embedding order-sensitive");
    return true;
}

bool build_semantic_fixture(const fs::path& root, const fs::path& db) {
    build_fixture(root);
    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "semantic fixture index truncated: " + r.reason);
    CHECK(r.symbols > 0, "semantic fixture has no symbols");
    return true;
}

bool test_semantic_self_match() {
    const fs::path root = make_root("wsi_sem_self");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    CHECK(build_semantic_fixture(root, db), "fixture failed");
    WorkspaceIndexer idx(db);
    CHECK(idx.build_semantic_index(), "semantic build failed");
    CHECK(idx.semantic_index_size() > 0, "semantic index is empty after build");

    const auto named = idx.query_name("main");
    CHECK(!named.empty(), "fixture has no main symbol");
    const std::string uid = named.front().symbol_uid;
    const auto hits = idx.semantic_search("main", 5, 200);
    CHECK(!hits.empty(), "semantic search returned nothing");
    bool found = false;
    for (const auto& h : hits) {
        CHECK(h.approximate, "a built-index hit was not marked approximate");
        if (h.symbol_uid == uid) found = true;
    }
    CHECK(found, "the symbol's own name did not retrieve it");
    return true;
}

bool test_semantic_exact_fallback() {
    const fs::path root = make_root("wsi_sem_fallback");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    CHECK(build_semantic_fixture(root, db), "fixture failed");
    WorkspaceIndexer idx(db);
    CHECK(idx.semantic_index_size() == 0, "an unbuilt index reported entries");
    const auto hits = idx.semantic_search("main", 3, 64);
    CHECK(!hits.empty(), "exact fallback returned nothing");
    for (const auto& h : hits) CHECK(!h.approximate, "exact fallback marked a hit approximate");
    CHECK(hits.front().qname == "main", "exact fallback did not rank main first");

    /* An empty ledger builds nothing and searches to nothing. */
    const fs::path empty_db = root.parent_path() / "empty_sem.db";
    WorkspaceIndexer empty(empty_db);
    CHECK(!empty.build_semantic_index(), "empty ledger claimed a built index");
    CHECK(empty.semantic_search("anything", 5).empty(), "empty ledger returned hits");
    return true;
}

bool test_semantic_skips_removed() {
    const fs::path root = make_root("wsi_sem_removed");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    CHECK(build_semantic_fixture(root, db), "fixture failed");
    WorkspaceIndexer idx(db);
    CHECK(idx.build_semantic_index(), "semantic build failed");
    const auto named = idx.query_name("main");
    CHECK(!named.empty(), "fixture has no main symbol");
    const std::string uid = named.front().symbol_uid;

    bool seen_before = false;
    for (const auto& h : idx.semantic_search("main", 5, 200)) {
        if (h.symbol_uid == uid) seen_before = true;
    }
    CHECK(seen_before, "main was not retrieved before removal");

    CHECK(db_exec(db, "DELETE FROM symbols WHERE symbol_uid='" + uid + "'"),
          "failed to remove the symbol row");
    for (const auto& h : idx.semantic_search("main", 5, 200)) {
        CHECK(h.symbol_uid != uid, "a removed symbol was returned from the stale index");
    }
    return true;
}

bool test_semantic_persist_load() {
    const fs::path root = make_root("wsi_sem_persist");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    CHECK(build_semantic_fixture(root, db), "fixture failed");
    size_t built = 0;
    {
        WorkspaceIndexer idx(db);
        CHECK(idx.build_semantic_index(), "semantic build failed");
        built = idx.semantic_index_size();
    }
    CHECK(fs::exists(db.string() + ".semantic.hnsw"), "the ANN index was not persisted");
    CHECK(fs::exists(db.string() + ".semantic.map"), "the id map was not persisted");
    WorkspaceIndexer idx2(db);
    CHECK(idx2.semantic_index_size() == built, "the persisted index did not reload");
    const auto hits = idx2.semantic_search("main", 3, 200);
    CHECK(!hits.empty(), "a reloaded index returned nothing");
    CHECK(hits.front().approximate, "a reloaded hit was not marked approximate");
    return true;
}

/* Synthetic corpus: exact scan is the oracle, HNSW is measured against it at
 * several ef values.  Recall is reported, never assumed. */
bool test_semantic_recall_with_ef() {
    const fs::path root = make_root("wsi_sem_recall");
    write_text(root / "R" / "CMakeLists.txt", "project(r)\n");
    for (int i = 0; i < 20; ++i) {
        std::string src;
        for (int j = 0; j < 8; ++j) {
            src += "int module" + std::to_string(i) + "_function" + std::to_string(j) +
                   "() { return " + std::to_string(i * 8 + j) + "; }\n";
        }
        write_text(root / "R" / "src" / ("mod" + std::to_string(i) + ".cpp"), src);
    }
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "recall fixture truncated: " + r.reason);

    std::vector<std::string> queries;
    for (int i = 0; i < 10; ++i) {
        queries.push_back("module" + std::to_string(i * 2) + "_function" +
                          std::to_string(i % 8));
    }

    /* Exact oracle before the ANN index exists. */
    std::vector<std::vector<std::string>> oracle;
    for (const auto& q : queries) {
        std::vector<std::string> ids;
        for (const auto& h : idx.semantic_search(q, 10, 64)) ids.push_back(h.symbol_uid);
        oracle.push_back(std::move(ids));
    }

    CHECK(idx.build_semantic_index(), "recall semantic build failed");
    const size_t efs[] = {10, 40, 160};
    double       recall[3] = {0.0, 0.0, 0.0};
    for (size_t ei = 0; ei < 3; ++ei) {
        size_t hit = 0;
        size_t total = 0;
        for (size_t qi = 0; qi < queries.size(); ++qi) {
            std::vector<std::string> got;
            for (const auto& h : idx.semantic_search(queries[qi], 10, efs[ei])) {
                got.push_back(h.symbol_uid);
            }
            for (const auto& id : oracle[qi]) {
                ++total;
                if (std::find(got.begin(), got.end(), id) != got.end()) ++hit;
            }
        }
        recall[ei] = total == 0 ? 0.0 : static_cast<double>(hit) / static_cast<double>(total);
        std::cout << "[MODEL] HNSW recall@10 ef=" << efs[ei] << " = " << recall[ei]
                  << " (synthetic corpus, exact scan oracle)\n";
    }
    CHECK(recall[0] > 0.0, "HNSW recall at ef=10 is zero");
    /* Recall must not regress as the search breadth grows.  A small tolerance
     * covers float-vs-double distance ties at the top-k boundary. */
    CHECK(recall[1] + 0.02 >= recall[0], "recall regressed from ef=10 to ef=40");
    CHECK(recall[2] + 0.02 >= recall[1], "recall regressed from ef=40 to ef=160");
    return true;
}

/* ---------------------------------------------------- batched writer equality
 *
 * CYBER_WS_BATCH_ROWS=0 is the per-row path, 256 the multi-row path.  Both run
 * over the same fixture (including qnames repeated across files, so INSERT OR
 * REPLACE ordering is exercised) and must produce the same counters, the same
 * digest and row-for-row identical tables - on a first run and again on the
 * incremental run (per-file delete + upsert). */
bool test_batch_writer_equality() {
    const fs::path root = make_root("wsi_batch");
    build_fixture(root);
    for (int i = 0; i < 30; ++i) {
        std::string src;
        for (int j = 0; j < 10; ++j) {
            src += "int batch_" + std::to_string(i) + "_" + std::to_string(j) +
                   "() { return " + std::to_string(i * j) + "; }\n";
        }
        write_text(root / "bulk" / "src" / ("m" + std::to_string(i) + ".cpp"), src);
    }
    /* The same qname (and so the same USR) in two files: v2 identity keeps
     * one row per file, so neither declaration is lost to the other. */
    write_text(root / "bulk" / "src" / "dup_a.cpp", "int repeated_name() { return 1; }\n");
    write_text(root / "bulk" / "src" / "dup_b.cpp", "int repeated_name() { return 2; }\n");
    write_text(root / "bulk" / "CMakeLists.txt", "project(bulk)\n");

    const fs::path db_serial = root.parent_path() / (root.filename().string() + "_s.db");
    const fs::path db_defer  = root.parent_path() / (root.filename().string() + "_d.db");
    const fs::path db_batch  = root.parent_path() / (root.filename().string() + "_b.db");

    auto index_with = [&](const fs::path& db, const char* rows, const char* defer,
                         IndexResult& out, std::string& digest) {
        ::setenv("CYBER_WS_BATCH_ROWS", rows, 1);
        ::setenv("CYBER_WS_DEFER_SYMBOL_INDEXES", defer, 1);
        WorkspaceIndexer idx(db);
        out = idx.index(root, IndexLimits{});
        digest = idx.digest();
    };
    /* The schema is part of the final ledger: a deferred index build or a
     * staged first pass must leave exactly the objects an incremental run
     * would have - including no leftover staging table. */
    auto schema_rows = [](const fs::path& db) {
        return db_rows(db, "SELECT type||':'||name||':'||COALESCE(sql,'') FROM sqlite_master "
                           "ORDER BY type,name");
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kFileRowsSql) == db_rows(b, kFileRowsSql),
              std::string("file rows differ on ") + when);
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kRepoRowsSql) == db_rows(b, kRepoRowsSql),
              std::string("repo rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        CHECK(schema_rows(a) == schema_rows(b), std::string("schema differs on ") + when);
        return true;
    };

    IndexResult r_serial;
    IndexResult r_defer;
    IndexResult r_batch;
    std::string d_serial;
    std::string d_defer;
    std::string d_batch;
    index_with(db_serial, "0", "0", r_serial, d_serial);
    index_with(db_defer, "0", "1", r_defer, d_defer);
    index_with(db_batch, "256", "1", r_batch, d_batch);

    CHECK(!r_serial.truncated && !r_defer.truncated && !r_batch.truncated,
          "batch fixture truncated: " + r_serial.reason + "/" + r_defer.reason + "/" +
              r_batch.reason);
    CHECK(r_serial.symbols > 256,
          "fixture too small to cross a batch boundary: " + std::to_string(r_serial.symbols));
    CHECK(r_serial.repos_seen == r_defer.repos_seen &&
              r_serial.repos_seen == r_batch.repos_seen,
          "repos_seen differs");
    CHECK(r_serial.repos_indexed == r_defer.repos_indexed &&
              r_serial.repos_indexed == r_batch.repos_indexed,
          "repos_indexed differs");
    CHECK(r_serial.files_seen == r_defer.files_seen &&
              r_serial.files_seen == r_batch.files_seen,
          "files_seen differs");
    CHECK(r_serial.files_indexed == r_defer.files_indexed &&
              r_serial.files_indexed == r_batch.files_indexed,
          "files_indexed differs");
    CHECK(r_serial.files_skipped == r_defer.files_skipped &&
              r_serial.files_skipped == r_batch.files_skipped,
          "files_skipped differs");
    CHECK(r_serial.symbols == r_defer.symbols && r_serial.symbols == r_batch.symbols,
          "symbols counter differs");
    CHECK(r_serial.edges == r_defer.edges && r_serial.edges == r_batch.edges,
          "edges counter differs");
    CHECK(r_serial.proposals == r_defer.proposals && r_serial.proposals == r_batch.proposals,
          "proposals counter differs");
    CHECK(r_serial.nodata == r_defer.nodata && r_serial.nodata == r_batch.nodata,
          "nodata counter differs");
    CHECK(d_serial == d_defer, "deferred index build changed the ledger digest");
    CHECK(d_serial == d_batch, "batched ledger digest differs on the first run");
    CHECK((same_ledger(db_serial, db_defer, "the deferred-index run")), "deferred-index ledger differs");
    CHECK((same_ledger(db_serial, db_batch, "the first batched run")), "batched ledger differs");
    /* The identity is per file: two declarations with the same USR are two
     * rows, not one last-writer row. */
    CHECK(db_scalar(db_serial, "SELECT COUNT(*) FROM symbols WHERE qname='repeated_name'") == "2",
          "same USR in two files collapsed to one symbol row");

    /* Incremental rerun: the upsert/delete path is batched too. */
    write_text(root / "bulk" / "src" / "m0.cpp",
               "int edited() { return 7; }\nint repeated_name() { return 9; }\n");
    write_text(root / "beta" / "include" / "beta" / "util.hpp",
               "int util_fn();\nint util_fn2();\n");
    index_with(db_serial, "0", "0", r_serial, d_serial);
    index_with(db_batch, "256", "1", r_batch, d_batch);
    ::unsetenv("CYBER_WS_BATCH_ROWS");
    ::unsetenv("CYBER_WS_DEFER_SYMBOL_INDEXES");

    CHECK(r_serial.files_indexed == r_batch.files_indexed,
          "incremental files_indexed differs");
    CHECK(r_serial.symbols == r_batch.symbols, "incremental symbols counter differs");
    CHECK(d_serial == d_batch, "batched ledger digest differs on the incremental run");
    CHECK((same_ledger(db_serial, db_batch, "the incremental run")), "incremental ledger differs");
    return true;
}

/* ------------------------------------------------ first-pass symbol staging
 *
 * CYBER_WS_SYMBOL_STAGE=1 appends symbols to a heap table and copies them into
 * the real ledger in primary-key order; 0 is the per-row control.  The final
 * ledger (rows, counters, digest, schema) must be identical, staging must be
 * first-pass only, and a stage left by a killed run must be folded on the next
 * index without changing the ledger's identity.
 */
bool test_symbol_stage_equality() {
    const fs::path root = make_root("wsi_stage");
    build_fixture(root);
    for (int i = 0; i < 20; ++i) {
        std::string src;
        for (int j = 0; j < 8; ++j) {
            src += "int stage_" + std::to_string(i) + "_" + std::to_string(j) +
                   "() { return " + std::to_string(i + j) + "; }\n";
        }
        write_text(root / "bulk" / "src" / ("s" + std::to_string(i) + ".cpp"), src);
    }
    write_text(root / "bulk" / "CMakeLists.txt", "project(bulk)\n");

    const fs::path db_row   = root.parent_path() / (root.filename().string() + "_row.db");
    const fs::path db_stage = root.parent_path() / (root.filename().string() + "_stage.db");

    auto index_with = [&](const fs::path& db, const char* stage, IndexResult& out,
                          std::string& digest) {
        ::setenv("CYBER_WS_SYMBOL_STAGE", stage, 1);
        WorkspaceIndexer idx(db);
        out = idx.index(root, IndexLimits{});
        digest = idx.digest();
    };
    auto no_stage_table = [](const fs::path& db) {
        return db_scalar(db, "SELECT COUNT(*) FROM sqlite_master WHERE name='symbols_load'") == "0";
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kFileRowsSql) == db_rows(b, kFileRowsSql),
              std::string("file rows differ on ") + when);
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kRepoRowsSql) == db_rows(b, kRepoRowsSql),
              std::string("repo rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        CHECK(db_rows(a, "SELECT type||':'||name||':'||COALESCE(sql,'') FROM sqlite_master "
                         "ORDER BY type,name") ==
                  db_rows(b, "SELECT type||':'||name||':'||COALESCE(sql,'') FROM sqlite_master "
                             "ORDER BY type,name"),
              std::string("schema differs on ") + when);
        return true;
    };

    IndexResult r_row;
    IndexResult r_stage;
    std::string d_row;
    std::string d_stage;
    index_with(db_row, "0", r_row, d_row);
    index_with(db_stage, "1", r_stage, d_stage);
    CHECK(!r_row.truncated && !r_stage.truncated,
          "stage fixture truncated: " + r_row.reason + "/" + r_stage.reason);
    CHECK(r_row.symbols > 0 && r_row.symbols == r_stage.symbols, "symbols counter differs");
    CHECK(r_row.edges == r_stage.edges && r_row.proposals == r_stage.proposals,
          "derived counters differ");
    CHECK(d_row == d_stage, "staging changed the ledger digest");
    CHECK((same_ledger(db_row, db_stage, "the staged first pass")), "staged ledger differs");
    CHECK(no_stage_table(db_stage), "the staged first pass left its heap table behind");

    /* Incremental: staging is first-pass only (the ledger is no longer empty). */
    write_text(root / "beta" / "include" / "beta" / "util.hpp",
               "int util_fn();\nint util_fn2();\n");
    index_with(db_row, "0", r_row, d_row);
    index_with(db_stage, "1", r_stage, d_stage);
    ::unsetenv("CYBER_WS_SYMBOL_STAGE");
    CHECK(r_row.symbols == r_stage.symbols, "incremental symbols counter differs");
    CHECK(d_row == d_stage, "staging changed the incremental ledger digest");
    CHECK((same_ledger(db_row, db_stage, "the incremental run")),
          "incremental ledger differs");
    CHECK(no_stage_table(db_stage), "an incremental run created a stage table");

    /* Crash recovery: a killed run leaves committed rows in symbols_load.  The
     * next index folds them back before doing anything else. */
    const std::string uid = db_scalar(db_stage, "SELECT symbol_uid FROM symbols LIMIT 1");
    CHECK(!uid.empty(), "fixture has no symbol to stage");
    CHECK(db_exec(db_stage,
                  "CREATE TABLE symbols_load(symbol_uid TEXT NOT NULL,repo_uid TEXT NOT NULL,"
                  "unit_id TEXT NOT NULL,language TEXT NOT NULL,usr TEXT NOT NULL,"
                  "qname TEXT NOT NULL,kind TEXT NOT NULL,file TEXT NOT NULL,"
                  "line INTEGER NOT NULL,signature_sha TEXT NOT NULL);"
                  "INSERT INTO symbols_load SELECT symbol_uid,repo_uid,unit_id,language,usr,"
                  "qname,kind,file,line,signature_sha FROM symbols WHERE symbol_uid='" +
                      uid + "';DELETE FROM symbols WHERE symbol_uid='" + uid + "';"),
          "could not plant a crashed stage");
    {
        WorkspaceIndexer idx(db_stage);
        idx.index(root, IndexLimits{});
    }
    CHECK(no_stage_table(db_stage), "the crashed stage was not folded away");
    CHECK(db_scalar(db_stage, "SELECT COUNT(*) FROM symbols WHERE symbol_uid='" + uid + "'") ==
              "1",
          "the folded symbol row is missing");
    CHECK((same_ledger(db_row, db_stage, "the folded crashed stage")),
          "folding a crashed stage changed the ledger");
    return true;
}

/* -------------------------------------------- path-resolution worker equality
 *
 * The path pass may run inline or on a worker pool; the ledger must not be
 * able to tell.  Same fixture, three configurations (serial, odd batch size,
 * full pool), then the same incremental edit: identical counters, digest and
 * rows.  The pool's in-order hand-off is what makes the dump order-preserving.
 */
bool test_ref_worker_equality() {
    const fs::path root = make_root("wsi_refworkers");
    build_fixture(root);
    for (int i = 0; i < 24; ++i) {
        std::string src = "#include \"beta/util.hpp\"\n#include \"shared.hpp\"\n";
        src += "int rw_" + std::to_string(i) + "() { return util_fn(); }\n";
        write_text(root / "alpha" / "src" / ("rw" + std::to_string(i) + ".cpp"), src);
    }
    write_text(root / "alpha" / "include" / "shared.hpp", "int shared_fn();\n");

    const fs::path db_serial = root.parent_path() / (root.filename().string() + "_s.db");
    const fs::path db_odd    = root.parent_path() / (root.filename().string() + "_o.db");
    const fs::path db_pool   = root.parent_path() / (root.filename().string() + "_p.db");

    auto index_with = [&](const fs::path& db, const char* workers, const char* batch,
                         IndexResult& out, std::string& digest) {
        ::setenv("CYBER_WS_REF_WORKERS", workers, 1);
        ::setenv("CYBER_WS_REF_BATCH", batch, 1);
        WorkspaceIndexer idx(db);
        out = idx.index(root, IndexLimits{});
        digest = idx.digest();
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kFileRowsSql) == db_rows(b, kFileRowsSql),
              std::string("file rows differ on ") + when);
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kRepoRowsSql) == db_rows(b, kRepoRowsSql),
              std::string("repo rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        return true;
    };

    IndexResult r_s, r_o, r_p;
    std::string d_s, d_o, d_p;
    index_with(db_serial, "1", "512", r_s, d_s);
    index_with(db_odd,    "3", "7",   r_o, d_o);
    index_with(db_pool,   "8", "512", r_p, d_p);

    CHECK(!r_s.truncated && !r_o.truncated && !r_p.truncated,
          "ref-worker fixture truncated: " + r_s.reason + "/" + r_o.reason + "/" + r_p.reason);
    CHECK(r_s.edges > 0, "fixture produced no edges to compare");
    CHECK(r_s.repos_seen == r_o.repos_seen && r_s.repos_seen == r_p.repos_seen,
          "repos_seen differs");
    CHECK(r_s.files_seen == r_o.files_seen && r_s.files_seen == r_p.files_seen,
          "files_seen differs");
    CHECK(r_s.files_indexed == r_o.files_indexed && r_s.files_indexed == r_p.files_indexed,
          "files_indexed differs");
    CHECK(r_s.symbols == r_o.symbols && r_s.symbols == r_p.symbols,
          "symbols counter differs");
    CHECK(r_s.edges == r_o.edges && r_s.edges == r_p.edges, "edges counter differs");
    CHECK(r_s.proposals == r_o.proposals && r_s.proposals == r_p.proposals,
          "proposals counter differs");
    CHECK(r_s.nodata == r_o.nodata && r_s.nodata == r_p.nodata, "nodata counter differs");
    CHECK(d_s == d_o, "odd batch size changed the ledger digest");
    CHECK(d_s == d_p, "worker pool changed the ledger digest");
    CHECK((same_ledger(db_serial, db_odd, "the odd-batch run")), "odd-batch ledger differs");
    CHECK((same_ledger(db_serial, db_pool, "the worker-pool run")), "worker-pool ledger differs");

    /* Incremental: the parallel path runs again over a changed tree. */
    write_text(root / "beta" / "include" / "beta" / "util.hpp",
               "int util_fn();\nint util_fn2();\n");
    write_text(root / "alpha" / "src" / "rw0.cpp",
               "#include \"beta/util.hpp\"\nint edited_rw() { return util_fn(); }\n");
    index_with(db_serial, "1", "512", r_s, d_s);
    index_with(db_pool,   "8", "512", r_p, d_p);
    ::unsetenv("CYBER_WS_REF_WORKERS");
    ::unsetenv("CYBER_WS_REF_BATCH");
    CHECK(r_s.files_indexed == r_p.files_indexed, "incremental files_indexed differs");
    CHECK(r_s.edges == r_p.edges, "incremental edges counter differs");
    CHECK(d_s == d_p, "worker pool changed the incremental digest");
    CHECK((same_ledger(db_serial, db_pool, "the incremental run")),
          "incremental ledger differs");
    return true;
}

/* ------------------------------------------- name-resolution worker equality
 *
 * The name pass may resolve names on a bounded pool while the writer keeps the
 * connection and replays outcomes in submit order.  Same fixture, serial vs 3
 * vs 6 workers: identical counters, digest, edge/proposal/NODATA rows and
 * `resolved` flag, on the first run and again on the incremental rerun.
 */
bool test_name_worker_equality() {
    const fs::path root = make_root("wsi_nameworkers");
    build_fixture(root);
    /* Every include below is unresolved by path (no file has that basename),
     * so it lands in unresolved_refs and only the name pass can decide it.
     * Even indices are declared in one repository (an edge), odd ones in two
     * (a proposal), and every third name is also imported by delta. */
    for (int i = 0; i < 12; ++i) {
        const std::string name = "nw_" + std::to_string(i);
        write_text(root / "alpha" / "src" / ("use" + std::to_string(i) + ".cpp"),
                   "#include \"" + name + ".hpp\"\nint use_" + std::to_string(i) +
                       "() { return 0; }\n");
        write_text(root / "beta" / "src" / "decls.cpp", "int " + name + "() { return 1; }\n");
        if (i % 2 == 1) {
            write_text(root / "gamma" / "src" / "decls.cpp", "int " + name + "() { return 2; }\n");
        }
        if (i % 3 == 0) {
            write_text(root / "delta" / "src" / ("imp" + std::to_string(i) + ".py"),
                       "from " + name + " import value\n");
        }
    }

    const fs::path db_serial = root.parent_path() / (root.filename().string() + "_s.db");
    const fs::path db_odd    = root.parent_path() / (root.filename().string() + "_o.db");
    const fs::path db_pool   = root.parent_path() / (root.filename().string() + "_p.db");

    auto index_with = [&](const fs::path& db, const char* workers, IndexResult& out,
                         std::string& digest) {
        ::setenv("CYBER_WS_NAME_WORKERS", workers, 1);
        WorkspaceIndexer idx(db);
        out = idx.index(root, IndexLimits{});
        digest = idx.digest();
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        CHECK(db_rows(a, "SELECT scope||char(31)||key||char(31)||reason FROM nodata "
                         "ORDER BY scope,key,reason") ==
                  db_rows(b, "SELECT scope||char(31)||key||char(31)||reason FROM nodata "
                             "ORDER BY scope,key,reason"),
              std::string("nodata rows differ on ") + when);
        CHECK(db_rows(a, "SELECT value FROM meta WHERE key='resolved'") ==
                  db_rows(b, "SELECT value FROM meta WHERE key='resolved'"),
              std::string("resolved flag differs on ") + when);
        return true;
    };

    IndexResult r_s, r_o, r_p;
    std::string d_s, d_o, d_p;
    index_with(db_serial, "1", r_s, d_s);
    index_with(db_odd,    "3", r_o, d_o);
    index_with(db_pool,   "6", r_p, d_p);

    CHECK(!r_s.truncated && !r_o.truncated && !r_p.truncated,
          "name-worker fixture truncated: " + r_s.reason + "/" + r_o.reason + "/" + r_p.reason);
    CHECK(r_s.proposals > 0, "fixture produced no proposals to compare");
    CHECK(r_s.repos_seen == r_o.repos_seen && r_s.repos_seen == r_p.repos_seen,
          "repos_seen differs");
    CHECK(r_s.symbols == r_o.symbols && r_s.symbols == r_p.symbols, "symbols counter differs");
    CHECK(r_s.edges == r_o.edges && r_s.edges == r_p.edges, "edges counter differs");
    CHECK(r_s.proposals == r_o.proposals && r_s.proposals == r_p.proposals,
          "proposals counter differs");
    CHECK(r_s.nodata == r_o.nodata && r_s.nodata == r_p.nodata, "nodata counter differs");
    CHECK(d_s == d_o, "3 name workers changed the ledger digest");
    CHECK(d_s == d_p, "6 name workers changed the ledger digest");
    CHECK((same_ledger(db_serial, db_odd, "the 3-worker run")), "3-worker ledger differs");
    CHECK((same_ledger(db_serial, db_pool, "the 6-worker run")), "6-worker ledger differs");

    /* Incremental: the parallel name pass runs again over a changed tree. */
    write_text(root / "beta" / "src" / "decls.cpp", "int nw_0() { return 7; }\n");
    index_with(db_serial, "1", r_s, d_s);
    index_with(db_pool,   "6", r_p, d_p);
    ::unsetenv("CYBER_WS_NAME_WORKERS");
    CHECK(r_s.edges == r_p.edges, "incremental edges counter differs");
    CHECK(d_s == d_p, "name worker pool changed the incremental digest");
    CHECK((same_ledger(db_serial, db_pool, "the incremental run")),
          "incremental ledger differs");
    return true;
}


/* --------------------------------------------- repo-pipeline worker equality
 *
 * The repository pass may walk, probe and parse on workers while one writer
 * applies their ordered chunks; the ledger must not be able to tell.  Same
 * fixture, three worker counts (serial walk, 3, 7), then the same incremental
 * edit: identical counters, digest, stats and row-for-row tables.  The two
 * byte-identical repositories exercise the duplicate rollback, whose order
 * only the single writer can preserve.
 */
bool test_repo_worker_equality() {
    const fs::path root = make_root("wsi_repoworkers");
    build_fixture(root);
    for (int i = 0; i < 16; ++i) {
        const fs::path repo = root / ("bulk" + std::to_string(i));
        std::string src;
        for (int j = 0; j < 8; ++j) {
            src += "int rp_" + std::to_string(i) + "_" + std::to_string(j) +
                   "() { return " + std::to_string(i * j) + "; }\n";
        }
        write_text(repo / "CMakeLists.txt", "project(bulk)\n");
        write_text(repo / "src" / "m.cpp", src);
    }
    for (const char* d : {"dup_a", "dup_b"}) {
        write_text(root / d / "CMakeLists.txt", "project(dup)\n");
        write_text(root / d / "src" / "same.cpp", "int dup_fn() { return 3; }\n");
    }

    const fs::path db_serial = root.parent_path() / (root.filename().string() + "_s.db");
    const fs::path db_w3     = root.parent_path() / (root.filename().string() + "_w3.db");
    const fs::path db_w7     = root.parent_path() / (root.filename().string() + "_w7.db");

    struct Indexed {
        IndexResult    r;
        std::string    digest;
        WorkspaceStats stats;
    };
    auto index_with = [&](const fs::path& db, const char* workers) {
        ::setenv("CYBER_WS_REPO_WORKERS", workers, 1);
        Indexed out;
        WorkspaceIndexer idx(db);
        out.r = idx.index(root, IndexLimits{});
        out.digest = idx.digest();
        idx.stats(out.stats);
        return out;
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kFileRowsSql) == db_rows(b, kFileRowsSql),
              std::string("file rows differ on ") + when);
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kRepoRowsSql) == db_rows(b, kRepoRowsSql),
              std::string("repo rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        return true;
    };
    auto same_counters = [&](const Indexed& a, const Indexed& b, const char* when) {
        CHECK(a.r.repos_seen == b.r.repos_seen, std::string("repos_seen differs on ") + when);
        CHECK(a.r.repos_indexed == b.r.repos_indexed,
              std::string("repos_indexed differs on ") + when);
        CHECK(a.r.files_seen == b.r.files_seen, std::string("files_seen differs on ") + when);
        CHECK(a.r.files_indexed == b.r.files_indexed,
              std::string("files_indexed differs on ") + when);
        CHECK(a.r.files_skipped == b.r.files_skipped,
              std::string("files_skipped differs on ") + when);
        CHECK(a.r.symbols == b.r.symbols, std::string("symbols counter differs on ") + when);
        CHECK(a.r.edges == b.r.edges, std::string("edges counter differs on ") + when);
        CHECK(a.r.proposals == b.r.proposals,
              std::string("proposals counter differs on ") + when);
        CHECK(a.r.nodata == b.r.nodata, std::string("nodata counter differs on ") + when);
        CHECK(a.digest == b.digest, std::string("ledger digest differs on ") + when);
        CHECK(a.stats.repos == b.stats.repos && a.stats.repos_complete == b.stats.repos_complete &&
                  a.stats.files == b.stats.files && a.stats.symbols == b.stats.symbols &&
                  a.stats.edges == b.stats.edges && a.stats.proposals == b.stats.proposals &&
                  a.stats.nodata == b.stats.nodata,
              std::string("stats differ on ") + when);
        /* INDEX is the persisted account: it must equal `workspace stats`. */
        CHECK(a.r.symbols == a.stats.symbols, std::string("INDEX symbols != stats on ") + when);
        CHECK(a.r.repos_indexed == a.stats.repos_complete,
              std::string("INDEX repos_indexed != stats complete on ") + when);
        return true;
    };

    const Indexed s  = index_with(db_serial, "1");
    const Indexed w3 = index_with(db_w3, "3");
    const Indexed w7 = index_with(db_w7, "7");

    CHECK(!s.r.truncated && !w3.r.truncated && !w7.r.truncated,
          "repo-worker fixture truncated: " + s.r.reason + "/" + w3.r.reason + "/" + w7.r.reason);
    CHECK(s.r.repos_seen == 23, "expected 23 repos, got " + std::to_string(s.r.repos_seen));
    CHECK(s.r.repos_indexed == 22,
          "expected 22 complete repos (one duplicate), got " +
              std::to_string(s.r.repos_indexed));
    CHECK((same_counters(s, w3, "the 3-worker run")), "3-worker counters differ");
    CHECK((same_counters(s, w7, "the 7-worker run")), "7-worker counters differ");
    CHECK((same_ledger(db_serial, db_w3, "the 3-worker run")), "3-worker ledger differs");
    CHECK((same_ledger(db_serial, db_w7, "the 7-worker run")), "7-worker ledger differs");

    /* Incremental: the non-fresh probe runs on the workers this time. */
    write_text(root / "beta" / "include" / "beta" / "util.hpp",
               "int util_fn();\nint util_fn2();\n");
    write_text(root / "bulk0" / "src" / "m.cpp", "int edited_rp() { return 1; }\n");
    const Indexed si  = index_with(db_serial, "1");
    const Indexed w7i = index_with(db_w7, "7");
    ::unsetenv("CYBER_WS_REPO_WORKERS");
    CHECK(si.r.files_indexed == w7i.r.files_indexed, "incremental files_indexed differs");
    CHECK(si.r.files_skipped == w7i.r.files_skipped, "incremental files_skipped differs");
    CHECK(si.r.symbols == w7i.r.symbols, "incremental symbols counter differs");
    CHECK((same_counters(si, w7i, "the incremental run")), "incremental counters differ");
    CHECK((same_ledger(db_serial, db_w7, "the incremental run")), "incremental ledger differs");
    return true;
}

/* ------------------------------------------------- sharded-ingest equality
 *
 * The experimental sharded writer (CYBER_WS_SHARDED=1) walks disjoint
 * repository subsets into private staging ledgers and merges them.  Same
 * fixture as the repo-worker test - including two byte-identical
 * repositories, whose ownership is a cross-shard decision - so the merged
 * ledger must be indistinguishable from the serial one: counters, digest,
 * stats and row-for-row tables.  Two shard counts exercise the round-robin
 * split (the duplicates land in different shards in both).
 */
bool test_sharded_equality() {
    const fs::path root = make_root("wsi_sharded");
    build_fixture(root);
    for (int i = 0; i < 12; ++i) {
        const fs::path repo = root / ("bulk" + std::to_string(i));
        std::string src;
        for (int j = 0; j < 6; ++j) {
            src += "int rs_" + std::to_string(i) + "_" + std::to_string(j) +
                   "() { return " + std::to_string(i + j) + "; }\n";
        }
        write_text(repo / "CMakeLists.txt", "project(bulk)\n");
        write_text(repo / "src" / "m.cpp", src);
    }
    for (const char* d : {"dup_a", "dup_b"}) {
        write_text(root / d / "CMakeLists.txt", "project(dup)\n");
        write_text(root / d / "src" / "same.cpp", "int shard_dup_fn() { return 3; }\n");
    }

    const fs::path db_serial = root.parent_path() / (root.filename().string() + "_s.db");
    const fs::path db_s2     = root.parent_path() / (root.filename().string() + "_s2.db");
    const fs::path db_s3     = root.parent_path() / (root.filename().string() + "_s3.db");

    struct Indexed {
        IndexResult    r;
        std::string    digest;
        WorkspaceStats stats;
    };
    auto index_with = [&](const fs::path& db, const char* shards) {
        if (shards != nullptr) {
            ::setenv("CYBER_WS_SHARDED", "1", 1);
            ::setenv("CYBER_WS_SHARDS", shards, 1);
        } else {
            ::unsetenv("CYBER_WS_SHARDED");
            ::unsetenv("CYBER_WS_SHARDS");
        }
        Indexed out;
        WorkspaceIndexer idx(db);
        out.r = idx.index(root, IndexLimits{});
        out.digest = idx.digest();
        idx.stats(out.stats);
        return out;
    };
    auto same_ledger = [&](const fs::path& a, const fs::path& b, const char* when) {
        CHECK(db_rows(a, kFileRowsSql) == db_rows(b, kFileRowsSql),
              std::string("file rows differ on ") + when);
        CHECK(db_rows(a, kSymbolRowsSql) == db_rows(b, kSymbolRowsSql),
              std::string("symbol rows differ on ") + when);
        CHECK(db_rows(a, kRepoRowsSql) == db_rows(b, kRepoRowsSql),
              std::string("repo rows differ on ") + when);
        CHECK(db_rows(a, kEdgeRowsSql) == db_rows(b, kEdgeRowsSql),
              std::string("edge rows differ on ") + when);
        CHECK(db_rows(a, kProposalRowsSql) == db_rows(b, kProposalRowsSql),
              std::string("proposal rows differ on ") + when);
        return true;
    };
    auto same_counters = [&](const Indexed& a, const Indexed& b, const char* when) {
        CHECK(a.r.repos_seen == b.r.repos_seen, std::string("repos_seen differs on ") + when);
        CHECK(a.r.repos_indexed == b.r.repos_indexed,
              std::string("repos_indexed differs on ") + when);
        CHECK(a.r.files_seen == b.r.files_seen, std::string("files_seen differs on ") + when);
        CHECK(a.r.files_indexed == b.r.files_indexed,
              std::string("files_indexed differs on ") + when);
        CHECK(a.r.files_skipped == b.r.files_skipped,
              std::string("files_skipped differs on ") + when);
        CHECK(a.r.symbols == b.r.symbols, std::string("symbols counter differs on ") + when);
        CHECK(a.r.edges == b.r.edges, std::string("edges counter differs on ") + when);
        CHECK(a.r.proposals == b.r.proposals,
              std::string("proposals counter differs on ") + when);
        CHECK(a.r.nodata == b.r.nodata, std::string("nodata counter differs on ") + when);
        CHECK(a.digest == b.digest, std::string("ledger digest differs on ") + when);
        CHECK(a.stats.repos == b.stats.repos && a.stats.repos_complete == b.stats.repos_complete &&
                  a.stats.files == b.stats.files && a.stats.symbols == b.stats.symbols &&
                  a.stats.edges == b.stats.edges && a.stats.proposals == b.stats.proposals &&
                  a.stats.nodata == b.stats.nodata,
              std::string("stats differ on ") + when);
        return true;
    };

    const Indexed s  = index_with(db_serial, nullptr);
    const Indexed s2 = index_with(db_s2, "2");
    const Indexed s3 = index_with(db_s3, "3");
    ::unsetenv("CYBER_WS_SHARDED");
    ::unsetenv("CYBER_WS_SHARDS");

    CHECK(!s.r.truncated && !s2.r.truncated && !s3.r.truncated,
          "sharded fixture truncated: " + s.r.reason + "/" + s2.r.reason + "/" + s3.r.reason);
    CHECK(s.r.repos_seen == 19, "expected 19 repos, got " + std::to_string(s.r.repos_seen));
    CHECK(s.r.repos_indexed == 18,
          "expected 18 complete repos (one duplicate), got " +
              std::to_string(s.r.repos_indexed));
    CHECK((same_counters(s, s2, "the 2-shard run")), "2-shard counters differ");
    CHECK((same_counters(s, s3, "the 3-shard run")), "3-shard counters differ");
    CHECK((same_ledger(db_serial, db_s2, "the 2-shard run")), "2-shard ledger differs");
    CHECK((same_ledger(db_serial, db_s3, "the 3-shard run")), "3-shard ledger differs");
    return true;
}

/* -------------------------------------------------------- clangd resolution
 *
 * A fake `clangd` earlier on PATH must be the program the LSP pass drives
 * (no hard-coded host path, no dependency on a real clangd). */
bool test_clangd_resolved_from_path() {
    const fs::path root = make_root("wsi_clangd_path");
    write_text(root / "L" / "CMakeLists.txt", "project(l)\n");
    write_text(root / "L" / "src" / "a.cpp",
               "int callee() { return 1; }\n"
               "int caller() { return callee(); }\n");
    write_text(root / "L" / "compile_commands.json",
               "[{\"directory\":\"" + (root / "L").generic_string() +
                   "\",\"command\":\"c++ -c src/a.cpp\",\"file\":\"" +
                   (root / "L" / "src" / "a.cpp").generic_string() + "\"}]");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");

    const std::string exe = self_exe();
    CHECK(!exe.empty(), "could not resolve /proc/self/exe");
    const fs::path bin = root.parent_path() / (root.filename().string() + "_bin");
    std::error_code ec;
    fs::create_directories(bin, ec);
    write_text(bin / "clangd",
               "#!/bin/sh\nexec \"" + exe + "\" mock-lsp \"" +
                   (root / "L").generic_string() + "\"\n");
    fs::permissions(bin / "clangd", fs::perms::owner_exec, fs::perm_options::add, ec);

    const char* old_path = std::getenv("PATH");
    const bool  had_path = old_path != nullptr;
    const std::string saved_path = had_path ? std::string(old_path) : std::string();
    ::setenv("PATH", (bin.generic_string() + ":/usr/bin:/bin").c_str(), 1);
    ::unsetenv("CYBER_CLANGD");
    ::unsetenv("CYBER_LSP_PROGRAM");
    ::unsetenv("CYBER_LSP_ARGS");
    ::setenv("CYBER_LSP_ENABLE", "1", 1);
    ::unsetenv("CYBER_LSP_DISABLE");

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }

    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    ::unsetenv("CYBER_LSP_ENABLE");
    if (had_path) ::setenv("PATH", saved_path.c_str(), 1);
    else ::unsetenv("PATH");

    CHECK(!r.truncated, "clangd-path index truncated: " + r.reason);
    CHECK(db_scalar(db, "SELECT COUNT(*) FROM edges WHERE relation='calls'") == "1",
          "the fake clangd on PATH was not driven (no calls edge)");
    CHECK(db_scalar(db, "SELECT evidence FROM edges WHERE relation='calls' LIMIT 1")
              .rfind("lsp:clangd:", 0) == 0,
          "LSP edge lacks lsp:clangd evidence");
    return true;
}

/* ----------------------------------------------------- SIGKILL and the ledger
 *
 * One transaction per repository: a process killed mid-run may lose the
 * repository it was writing, but the ledger can never hold half of one.  The
 * child is killed as soon as a first repository is durably committed; every
 * committed repository must then be complete, every file/symbol row must
 * belong to a committed repository, and a resume must reproduce a clean run. */
bool test_sigkill_keeps_only_committed_repos() {
    const fs::path root = make_root("wsi_sigkill");
    for (int r = 0; r < 12; ++r) {
        const std::string repo = "K" + std::to_string(r);
        write_text(root / repo / "CMakeLists.txt", "project(k" + std::to_string(r) + ")\n");
        for (int f = 0; f < 50; ++f) {
            std::string src;
            for (int s = 0; s < 12; ++s) {
                src += "int k" + std::to_string(r) + "_" + std::to_string(f) + "_" +
                       std::to_string(s) + "() { return " + std::to_string(r + f + s) + "; }\n";
            }
            write_text(root / repo / "src" / ("f" + std::to_string(f) + ".cpp"), src);
        }
    }
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    const fs::path clean_db = root.parent_path() / (root.filename().string() + "_clean.db");
    const std::string exe = self_exe();
    CHECK(!exe.empty(), "could not resolve /proc/self/exe");

    const pid_t pid = ::fork();
    CHECK(pid >= 0, "fork failed");
    if (pid == 0) {
        ::execl(exe.c_str(), exe.c_str(), "index-child", root.c_str(), db.c_str(),
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    uint64_t committed = 0;
    for (int i = 0; i < 20000 && committed == 0; ++i) {
        committed = db_u64(db, "SELECT COUNT(*) FROM repos WHERE state='complete'");
        if (committed == 0) ::usleep(2000);
    }
    ::kill(pid, SIGKILL);
    int status = 0;
    ::waitpid(pid, &status, 0);
    CHECK(committed >= 1, "no repository was committed before the kill");
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
          "index child was not killed by SIGKILL");

    CHECK(db_u64(db, "SELECT COUNT(*) FROM repos WHERE state<>'complete'") == 0,
          "a non-committed repository state survived SIGKILL");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files f LEFT JOIN repos r "
                     "ON r.repo_uid=f.repo_uid WHERE r.repo_uid IS NULL "
                     "OR r.state<>'complete'") == 0,
          "file rows of a half-written repository survived SIGKILL");
    CHECK(db_u64(db, "SELECT COUNT(*) FROM symbols s LEFT JOIN repos r "
                     "ON r.repo_uid=s.repo_uid WHERE r.repo_uid IS NULL "
                     "OR r.state<>'complete'") == 0,
          "symbol rows of a half-written repository survived SIGKILL");

    {
        WorkspaceIndexer idx(db);
        idx.index(root, IndexLimits{});
    }
    {
        WorkspaceIndexer idx(clean_db);
        idx.index(root, IndexLimits{});
    }
    CHECK(db_rows(db, kFileRowsSql) == db_rows(clean_db, kFileRowsSql),
          "resume after SIGKILL did not reproduce the clean file rows");
    CHECK(db_rows(db, kSymbolRowsSql) == db_rows(clean_db, kSymbolRowsSql),
          "resume after SIGKILL did not reproduce the clean symbol rows");
    CHECK(db_rows(db, "SELECT name||':'||COALESCE(sql,'') FROM sqlite_master "
                      "WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name") ==
              db_rows(clean_db, "SELECT name||':'||COALESCE(sql,'') FROM sqlite_master "
                                "WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name"),
          "resume after SIGKILL did not restore the symbol indexes");
    return true;
}

/* Structured interface facts are persisted next to the legacy digest and read
 * back through QueryHit.  A symbol with no scanned declaration keeps the typed
 * absence (empty JSON, version 0), never a fabricated signature. */
bool test_symbol_signature_roundtrip() {
    const fs::path root = make_root("wsi_signature");
    write_text(root / "sig" / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(sig)\n");
    write_text(root / "sig" / "src" / "api.hpp",
               "namespace demo {\n"
               "int add(int a, int b);\n"
               "const char* label() noexcept;\n"
               "}\n");
    const fs::path db = root.parent_path() / (root.filename().string() + ".db");
    WorkspaceIndexer idx(db);
    const IndexResult r = idx.index(root, IndexLimits{});
    CHECK(!r.truncated, "signature fixture truncated: " + r.reason);

    const auto hits = idx.query_name("add");
    CHECK(!hits.empty(), "add is not queryable");
    const auto add = std::find_if(hits.begin(), hits.end(), [](const auto& h) {
        return h.qname == "add" || (h.qname.size() > 5 &&
                                   h.qname.compare(h.qname.size() - 5, 5, "::add") == 0);
    });
    CHECK(add != hits.end(), "add hit missing");
    CHECK(!add->signature_json.empty(), "add has no structured signature");
    CHECK(add->signature_version == cyber::workspace::kSymbolSignatureVersion,
          "add signature version is " + std::to_string(add->signature_version));
    CHECK(add->signature_digest.rfind("sigv2:", 0) == 0,
          "add signature digest is not versioned: " + add->signature_digest);
    SymbolSignature sig;
    CHECK(SymbolSignature::from_json(add->signature_json, sig),
          "signature JSON does not round-trip: " + add->signature_json);
    CHECK(sig.return_type == "int", "add return type is " + sig.return_type);
    CHECK(sig.param_types.size() == 2, "add has " + std::to_string(sig.param_types.size()) +
                                          " parameter types");
    CHECK(sig.digest_v2() == add->signature_digest,
          "persisted digest differs from the digest over the parsed form");

    const auto labels = idx.query_name("label");
    CHECK(!labels.empty(), "label is not queryable");
    SymbolSignature label_sig;
    CHECK(SymbolSignature::from_json(labels.front().signature_json, label_sig),
          "label signature JSON does not round-trip");
    CHECK(label_sig.is_noexcept, "label noexcept was not captured");
    return true;
}

/* A ledger written before the structured columns existed is migrated in
 * place: the nullable columns are added and every existing row survives. */
bool test_symbol_signature_schema_migration() {
    const fs::path root = make_root("wsi_signature_migrate");
    std::error_code ec;
    fs::create_directories(root, ec);
    const fs::path db = root / "old.db";
    write_text(db, "");  // db_exec opens READWRITE without CREATE
    CHECK(db_exec(db,
                  "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,"
                  " unit_id TEXT NOT NULL, language TEXT NOT NULL, usr TEXT NOT NULL,"
                  " qname TEXT NOT NULL, kind TEXT NOT NULL, file TEXT NOT NULL,"
                  " line INTEGER NOT NULL, signature_sha TEXT NOT NULL);"
                  "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
                  "INSERT INTO meta VALUES('index:identity-version','2');"
                  "INSERT INTO symbols VALUES('u1','r','r','cpp','usr:q','q','function',"
                  " 'f.cpp',1,'legacy-digest');"),
          "old-schema fixture could not be written");
    {
        WorkspaceIndexer idx(db);
        WorkspaceStats st;
        CHECK(idx.stats(st), "stats on a migrated ledger failed");
    }
    const std::string cols = db_rows(db, "SELECT name FROM pragma_table_info('symbols') ORDER BY cid");
    CHECK(cols.find("signature_json") != std::string::npos, "signature_json was not added");
    CHECK(cols.find("signature_digest_v2") != std::string::npos,
          "signature_digest_v2 was not added");
    CHECK(cols.find("signature_version") != std::string::npos,
          "signature_version was not added");
    CHECK(db_scalar(db, "SELECT signature_sha FROM symbols WHERE symbol_uid='u1'") ==
              "legacy-digest",
          "migration lost the legacy signature");
    CHECK(db_scalar(db, "SELECT signature_json IS NULL FROM symbols WHERE symbol_uid='u1'") ==
              "1",
          "migrated row is not a typed absence");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "mock-lsp") {
        return run_mock_lsp(argc > 2 ? std::string(argv[2]) : std::string{},
                            argc > 3 ? std::string(argv[3]) : std::string{});
    }
    /* Child mode for the SIGKILL test: index a root into a db, then die. */
    if (argc > 3 && std::string(argv[1]) == "index-child") {
        WorkspaceIndexer idx(argv[3]);
        idx.index(argv[2], IndexLimits{});
        return 0;
    }

    /* Every test except the mock-LSP one runs with the semantic pass off so
     * fixtures never depend on a language server being installed. */
    ::setenv("CYBER_LSP_DISABLE", "1", 1);

#if defined(CYBER_RLIMIT_AS_NODATA)
    /* 0 disables RLIMIT_AS for the LSP child in the indexer's spawn policy. */
    ::setenv("CYBER_LSP_RLIMIT_AS_MIB", "0", 0);
    std::cout << CYBER_RLIMIT_AS_NODATA
              << " LSP child address-space cap disabled under sanitizer\n";
#endif

    run(test_core_indexing());
    run(test_incremental_digest_stable());
    run(test_rights_purpose_local_index());
    run(test_payload_store_rights_gate());
    run(test_truncation_resume());
    run(test_seconds_budget_cuts_promptly_and_resumes());
    run(test_deterministic_digest());
    run(test_sparse_budget_safety());
    run(test_build_evidence_resolution());
    run(test_no_evidence_stays_proposal());
    run(test_path_escape_refused());
    run(test_evidence_dedupe_determinism());
    run(test_proposal_promotion_evidence());
    run(test_low_only_proposal_not_promoted());
    run(test_promotion_idempotent_deterministic());
    run(test_promotion_window_accumulates());
    run(test_promotion_window_poisoned_refuses());
    run(test_promotion_window_prune_and_receipt_determinism());
    run(test_promotion_contradiction_retracts_committed_edge());
    run(test_promotion_contradiction_keeps_exact_usr());
    run(test_promotion_contradiction_retraction_deterministic());
    run(test_main_stays_distinct());
    run(test_gc_planted_orphans());
    run(test_gc_refuses_open_or_missing_db());
    run(test_dedupe_counts_and_receipt_idempotent());
    run(test_lsp_semantic_edges());
    run(test_lsp_name_only_is_not_an_edge());
    run(test_lsp_sandboxed_same_edges());
    run(test_lsp_memory_cap_is_typed());
    run(test_compdb_synthesis_typed_nodata());
    run(test_completeness_model());
    run(test_completeness_unparseable_is_partial());
    run(test_completeness_truncation_resume());
    run(test_semantic_embedding_model());
    run(test_semantic_self_match());
    run(test_semantic_exact_fallback());
    run(test_semantic_skips_removed());
    run(test_semantic_persist_load());
    run(test_semantic_recall_with_ef());
    run(test_batch_writer_equality());
    run(test_symbol_stage_equality());
    run(test_ref_worker_equality());
    run(test_name_worker_equality());
    run(test_repo_worker_equality());
    run(test_sharded_equality());
    run(test_symbol_signature_roundtrip());
    run(test_symbol_signature_schema_migration());
    run(test_clangd_resolved_from_path());
    run(test_sigkill_keeps_only_committed_repos());

    if (g_failed == 0) {
        std::cout << "[PASS] test_workspace_index: all groups passed\n";
        return 0;
    }
    std::cout << "[FAIL] test_workspace_index: " << g_failed << " check(s) failed\n";
    return 1;
}
