#include "cyber/legacy_fold.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::fold::FoldOptions;
using cyber::fold::LegacyConcept;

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

struct FileSpec {
    std::string rel;
    std::string language;
    std::string content;
    uint64_t    mtime = 1000;
};

struct SymbolSpec {
    std::string qname;
    std::string language;
    std::string file;
};

struct RepoSpec {
    std::string              uid;
    std::string              rights = "Permissive";
    bool                     create_root = true;
    std::vector<FileSpec>    files;
    std::vector<SymbolSpec>  symbols;
};

fs::path fixture_base(const std::string& tag) {
    static int counter = 0;
    std::error_code ec;
    const fs::path base = "/tmp/opencode";
    fs::create_directories(base, ec);
    const fs::path p =
        base / ("legacy_fold_" + tag + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

bool exec_sql(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    const bool ok = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) {
        std::cerr << "sql: " << err << "\n";
        sqlite3_free(err);
    }
    return ok;
}

bool exec_bound(sqlite3_stmt* st) {
    const bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    return ok;
}

void bind_text(sqlite3_stmt* st, int idx, const std::string& v) {
    sqlite3_bind_text(st, idx, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}

/* Builds a workspace-index-shaped ledger.  `with_rights=false` models an older
 * ledger that has no rights column (policy unavailable). */
bool build_db(const fs::path& db_path, const fs::path& root, const std::vector<RepoSpec>& repos,
              bool with_rights) {
    std::error_code ec;
    fs::create_directories(root, ec);
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(db_path.string().c_str(), &db,
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        return false;
    }
    bool ok = true;
    if (with_rights) {
        ok = ok && exec_sql(db,
                            "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL,"
                            " rights TEXT NOT NULL, privacy TEXT NOT NULL DEFAULT 'LocalOnly')");
    } else {
        ok = ok && exec_sql(db,
                            "CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL,"
                            " privacy TEXT NOT NULL DEFAULT 'LocalOnly')");
    }
    ok = ok && exec_sql(db,
                        "CREATE TABLE files(repo_uid TEXT NOT NULL, rel_path TEXT NOT NULL,"
                        " size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL,"
                        " alloc_bytes INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '',"
                        " language TEXT NOT NULL, parse_state TEXT NOT NULL DEFAULT 'parsed',"
                        " PRIMARY KEY(repo_uid, rel_path))");
    ok = ok && exec_sql(db,
                        "CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT NOT NULL,"
                        " unit_id TEXT NOT NULL DEFAULT '', language TEXT NOT NULL,"
                        " usr TEXT NOT NULL DEFAULT '', qname TEXT NOT NULL,"
                        " kind TEXT NOT NULL DEFAULT 'function', file TEXT NOT NULL,"
                        " line INTEGER NOT NULL DEFAULT 0,"
                        " signature_sha TEXT NOT NULL DEFAULT '')");

    for (const RepoSpec& repo : repos) {
        const fs::path repo_root = root / repo.uid;
        if (repo.create_root) {
            fs::create_directories(repo_root, ec);
            for (const FileSpec& f : repo.files) {
                const fs::path full = repo_root / f.rel;
                fs::create_directories(full.parent_path(), ec);
                std::ofstream out(full, std::ios::binary | std::ios::trunc);
                out << f.content;
            }
        }
        sqlite3_stmt* st = nullptr;
        const std::string root_str = (root / repo.uid).string();
        if (with_rights) {
            sqlite3_prepare_v2(db, "INSERT INTO repos(repo_uid, root_path, rights) VALUES(?,?,?)",
                              -1, &st, nullptr);
        } else {
            sqlite3_prepare_v2(db, "INSERT INTO repos(repo_uid, root_path) VALUES(?,?)", -1, &st,
                              nullptr);
        }
        bind_text(st, 1, repo.uid);
        bind_text(st, 2, root_str);
        if (with_rights) bind_text(st, 3, repo.rights);
        ok = ok && exec_bound(st);
        sqlite3_finalize(st);

        for (const FileSpec& f : repo.files) {
            sqlite3_prepare_v2(db,
                              "INSERT INTO files(repo_uid, rel_path, mtime_ns, language)"
                              " VALUES(?,?,?,?)",
                              -1, &st, nullptr);
            bind_text(st, 1, repo.uid);
            bind_text(st, 2, f.rel);
            sqlite3_bind_int64(st, 3, static_cast<sqlite3_int64>(f.mtime));
            bind_text(st, 4, f.language);
            ok = ok && exec_bound(st);
            sqlite3_finalize(st);
        }
        size_t n = 0;
        for (const SymbolSpec& s : repo.symbols) {
            sqlite3_prepare_v2(db,
                              "INSERT INTO symbols(symbol_uid, repo_uid, language, qname, file)"
                              " VALUES(?,?,?,?,?)",
                              -1, &st, nullptr);
            bind_text(st, 1, repo.uid + ":sym:" + std::to_string(n++));
            bind_text(st, 2, repo.uid);
            bind_text(st, 3, s.language);
            bind_text(st, 4, s.qname);
            bind_text(st, 5, s.file);
            ok = ok && exec_bound(st);
            sqlite3_finalize(st);
        }
    }
    sqlite3_close(db);
    return ok;
}

const LegacyConcept* find_concept(const std::vector<LegacyConcept>& v, const std::string& phrase) {
    for (const LegacyConcept& c : v) {
        if (c.concept_text == phrase) return &c;
    }
    return nullptr;
}

bool has_evidence(const LegacyConcept& c, const std::string& needle) {
    for (const std::string& e : c.evidence) {
        if (e == needle || e.rfind(needle + ":", 0) == 0) return true;
    }
    return false;
}

bool has_evidence_prefix(const LegacyConcept& c, const std::string& prefix) {
    for (const std::string& e : c.evidence) {
        if (e.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool has_language(const std::vector<LegacyConcept>& v, const std::string& lang) {
    for (const LegacyConcept& c : v) {
        if (c.source_language == lang) return true;
    }
    return false;
}

std::string serialize(const std::vector<LegacyConcept>& v) {
    std::string out;
    for (const LegacyConcept& c : v) {
        out += c.repo + "|" + c.path + "|" + c.symbol + "|" + c.source_language + "|" +
               c.concept_text + "|" + c.target_kind + "|" + std::to_string(c.relevance) + "|" +
               (c.rights_ok ? "1" : "0");
        for (const std::string& e : c.evidence) out += "|" + e;
        out += "\n";
    }
    return out;
}

/* Builds a raw sqlite file from literal statements (for malformed ledgers). */
fs::path make_raw_db(const fs::path& base, const std::string& name,
                     const std::vector<std::string>& statements) {
    const fs::path p = base / name;
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(p.string().c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                       nullptr) != SQLITE_OK) {
        if (db != nullptr) sqlite3_close(db);
        return {};
    }
    for (const std::string& sql : statements) exec_sql(db, sql);
    sqlite3_close(db);
    return p;
}

std::string read_file_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* Runs a shell command, captures stdout and returns its exit code. */
int run_capture(const std::string& cmd, std::string* out) {
    FILE* pipe = popen(cmd.c_str(), "r");
    if (pipe == nullptr) return -1;
    char buf[4096];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, pipe)) > 0) out->append(buf, n);
    const int rc = pclose(pipe);
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
}

/* The shipped binary next to this test binary (both live in one build dir). */
std::string sibling_binary(const char* name) {
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    return (self.parent_path() / name).string();
}

/* Reference longest common contiguous run (O(n^2*m)); only for small strings. */
size_t naive_longest_run(const std::string& a, const std::string& b) {
    size_t best = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        for (size_t j = 0; j < b.size(); ++j) {
            size_t k = 0;
            while (i + k < a.size() && j + k < b.size() && a[i + k] == b[j + k]) ++k;
            best = std::max(best, k);
        }
    }
    return best;
}

/* --------------------------------------------------------------- fixtures */

std::vector<RepoSpec> three_language_repos() {
    return {
        {"repo_cpp",
         "Permissive",
         true,
         {{"src/kernel.cpp", "cpp", "// avx2 matmul kernel uses fma\nint x;\n", 3000}},
         {{"avx2_matmul_kernel", "cpp", "src/kernel.cpp"}}},
        {"repo_cs",
         "Permissive",
         true,
         {{"ui/Widget.cs", "csharp", "// widget factory builds views\n", 2000}},
         {{"WidgetFactory", "csharp", "ui/Widget.cs"}}},
        {"repo_py",
         "Permissive",
         true,
         {{"ml/train.py", "python", "# gradient descent optimizer\n", 1000}},
         {{"train_model", "python", "ml/train.py"}}},
    };
}

/* ---------------------------------------------------------------- tests */

bool test_verbatim_run() {
    const std::string copy =
        "a clean room guard must reject this exact forty plus character run";
    CHECK(copy.size() >= 40, "planted copy is long enough");
    const std::string a = "prefix " + copy + " suffix";
    const std::string b = "xx" + copy.substr(0, 40) + "yy";
    CHECK(cyber::fold::longest_verbatim_run(a, b) >= 40, "planted 40-char run is found");
    CHECK(cyber::fold::longest_verbatim_run("abc", "xyz") == 0, "disjoint strings share nothing");
    CHECK(cyber::fold::longest_verbatim_run("", copy) == 0, "empty input has no run");
    return true;
}

bool test_three_languages() {
    const fs::path root = fixture_base("three");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(!got.empty(), "concepts are produced");
    CHECK(has_language(got, "cpp"), "cpp repo yields concepts");
    CHECK(has_language(got, "csharp"), "csharp repo yields concepts");
    CHECK(has_language(got, "python"), "python repo yields concepts");

    const LegacyConcept* kernel = find_concept(got, "avx2 matmul kernel");
    CHECK(kernel != nullptr, "cpp symbol concept present");
    CHECK(kernel->target_kind == "kernel", "avx2/matmul/kernel maps to kernel");

    const LegacyConcept* widget = find_concept(got, "widget factory");
    CHECK(widget != nullptr, "csharp symbol concept present");
    CHECK(widget->target_kind == "architecture", "widget/factory maps to architecture");

    bool py_reexpress = false;
    bool py_port = false;
    for (const LegacyConcept& c : got) {
        if (c.source_language != "python") continue;
        if (has_evidence_prefix(c, "re-express-in:")) py_reexpress = true;
        if (has_evidence_prefix(c, "port")) py_port = true;
    }
    CHECK(py_reexpress, "python concepts carry re-express-in note");
    CHECK(!py_port, "python concepts are never marked as a port");
    CHECK(has_evidence(*kernel, "re-express-in") == false, "cpp is a target language");
    return true;
}

bool test_verbatim_reject() {
    const fs::path root = fixture_base("verbatim");
    const fs::path db = root / "ws.db";
    const std::string copied =
        "this heading is a very long copied sentence that easily exceeds forty characters";
    CHECK(copied.size() >= 40, "planted sentence is long enough");
    std::vector<RepoSpec> repos = {
        {"repo_docs",
         "Permissive",
         true,
         {{"notes.md", "markdown", "# " + copied + "\n# short note\n", 1000}},
         {}},
    };
    CHECK(build_db(db, root / "repos", repos, true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(err.find("REJECT:verbatim-run:") != std::string::npos,
          "planted 40-char copy is rejected");
    CHECK(find_concept(got, "short note") != nullptr, "short comment phrase survives");
    for (const LegacyConcept& c : got) {
        CHECK(c.concept_text.find("very long copied sentence") == std::string::npos,
              "the copied sentence never becomes a concept");
    }
    return true;
}

bool test_dedupe() {
    const fs::path root = fixture_base("dedupe");
    const fs::path db = root / "ws.db";
    std::vector<RepoSpec> repos = {
        {"repo_a",
         "Permissive",
         true,
         {{"a.cpp", "cpp", "// shared metric\n", 1000}},
         {{"shared_metric", "cpp", "a.cpp"}}},
        {"repo_b",
         "Permissive",
         true,
         {{"b.cpp", "cpp", "// shared metric\n", 2000}},
         {{"shared_metric", "cpp", "b.cpp"}}},
    };
    CHECK(build_db(db, root / "repos", repos, true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    size_t matches = 0;
    for (const LegacyConcept& c : got) {
        if (c.concept_text == "shared metric") {
            ++matches;
            CHECK(has_evidence(c, "reuse:2"), "cross-repo reuse is aggregated");
        }
    }
    CHECK(matches == 1, "same (concept,target_kind) is deduped to one entry");
    return true;
}

bool test_determinism() {
    const fs::path root = fixture_base("determinism");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err_a;
    std::string err_b;
    const std::vector<LegacyConcept> a = cyber::fold::fold(opts, &err_a);
    const std::vector<LegacyConcept> b = cyber::fold::fold(opts, &err_b);
    CHECK(serialize(a) == serialize(b), "two runs over the same ledger are identical");
    CHECK(err_a == err_b, "diagnostics are deterministic");
    return true;
}

bool test_caps() {
    const fs::path root = fixture_base("caps");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    {
        FoldOptions opts;
        opts.workspace_db = db.string();
        opts.max_repos = 1;
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(err.find("cap:max_repos=1") != std::string::npos, "max_repos cap is reported");
        for (const LegacyConcept& c : got) CHECK(c.repo == "repo_cpp", "only the first repo is folded");
    }
    {
        FoldOptions opts;
        opts.workspace_db = db.string();
        opts.max_concepts = 1;
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(got.size() <= 1, "max_concepts cap is enforced");
        CHECK(err.find("cap:max_concepts=1") != std::string::npos, "max_concepts cap is reported");
    }
    return true;
}

bool test_rights_gate() {
    const fs::path root = fixture_base("rights");
    const fs::path db = root / "ws.db";
    std::vector<RepoSpec> repos = {
        {"repo_absent",
         "Permissive",
         false, /* root is never created: not present locally */
         {{"x.cpp", "cpp", "// kernel note\n", 1000}},
         {{"absent_kernel", "cpp", "x.cpp"}}},
    };
    CHECK(build_db(db, root / "repos", repos, true), "fixture db builds");
    {
        FoldOptions opts;
        opts.workspace_db = db.string();
        opts.require_rights = true;
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(got.empty(), "rights gate drops concepts from a non-local repo");
        CHECK(err.find("rights-gate:1") != std::string::npos, "rights gate is reported");
    }
    {
        FoldOptions opts;
        opts.workspace_db = db.string();
        opts.require_rights = false;
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(!got.empty(), "concepts are kept when rights are not required");
        CHECK(!got.front().rights_ok, "rights_ok is false");
        CHECK(has_evidence_prefix(got.front(), "NODATA:rights-decision:"),
              "typed rights NODATA is carried in evidence");
    }
    {
        const fs::path db2 = root / "ws_no_rights.db";
        CHECK(build_db(db2, root / "repos2", repos, false), "rights-less ledger builds");
        FoldOptions opts;
        opts.workspace_db = db2.string();
        opts.require_rights = false;
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(!got.empty(), "concepts survive an unavailable rights policy");
        CHECK(has_evidence(got.front(), "NODATA:rights-policy-unavailable"),
              "unavailable policy is typed NODATA");
        CHECK(err.find("NODATA:rights-policy-unavailable") != std::string::npos,
              "unavailable policy is reported");
        FoldOptions strict;
        strict.workspace_db = db2.string();
        strict.require_rights = true;
        std::string err2;
        CHECK(cyber::fold::fold(strict, &err2).empty(),
              "strict mode gates when the policy is unavailable");
    }
    return true;
}

bool test_markdown() {
    const fs::path root = fixture_base("markdown");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    const std::string md = cyber::fold::to_markdown(got);
    CHECK(md.find("# Legacy fold summary") != std::string::npos, "markdown header");
    CHECK(md.find("MODEL") != std::string::npos, "relevance is labelled MODEL");
    CHECK(md.find("## repo:") != std::string::npos, "grouped by repo");
    CHECK(md.find("### kernel") != std::string::npos, "grouped by target kind");
    CHECK(md.find("by target kind:") != std::string::npos, "kind counts");
    CHECK(md.find("by source language:") != std::string::npos, "language counts");
    const std::string bounded = cyber::fold::to_markdown(got, 1);
    CHECK(bounded.find("truncated at 1 bullets") != std::string::npos, "summary is bounded");
    const std::string zero = cyber::fold::to_markdown(got, 0);
    CHECK(zero.find("truncated at 0 bullets") != std::string::npos,
          "a zero-line summary renders no bullets");
    return true;
}

bool test_longest_run_matches_naive() {
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"", ""},
        {"", "abc"},
        {"abc", "abc"},
        {"aaaa", "aa"},
        {"ababab", "bababa"},
        {"the quick brown fox", "quick brown"},
        {"xyz", "123"},
        {"aXbXcX", "XbXc"},
        {"same prefix and suffix tail", "prefix and suffix"},
    };
    for (const auto& [a, b] : cases) {
        CHECK(cyber::fold::longest_verbatim_run(a, b) == naive_longest_run(a, b),
              "DP longest run matches the naive reference");
        CHECK(cyber::fold::longest_verbatim_run(a, b) ==
                  cyber::fold::longest_verbatim_run(b, a),
              "longest run is symmetric");
        CHECK(cyber::fold::longest_verbatim_run(a, b) ==
                  cyber::fold::longest_verbatim_run(a, b),
              "longest run is deterministic");
    }
    return true;
}

bool test_ledger_errors_are_typed() {
    const fs::path root = fixture_base("ledger_errors");
    {
        FoldOptions opts;
        opts.workspace_db = (root / "absent.db").string();
        std::string err;
        const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
        CHECK(got.empty(), "an absent ledger yields no concepts");
        CHECK(err.rfind("NODATA:workspace-db-unreadable", 0) == 0,
              "an absent ledger is typed NODATA, not silence");
    }
    {
        const fs::path db = make_raw_db(root, "no_repos.db", {"CREATE TABLE other(x INTEGER)"});
        FoldOptions opts;
        opts.workspace_db = db.string();
        std::string err;
        CHECK(cyber::fold::fold(opts, &err).empty(), "no concepts without a repos table");
        CHECK(err.find("NODATA:workspace-index-missing-repos-table") != std::string::npos,
              "a ledger without repos is typed NODATA");
    }
    {
        const fs::path repo_root = root / "repos" / "r1";
        std::error_code ec;
        fs::create_directories(repo_root, ec);
        const fs::path db =
            make_raw_db(root, "no_files.db",
                        {"CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL,"
                         " rights TEXT NOT NULL)",
                         "INSERT INTO repos VALUES('r1','" + repo_root.string() +
                             "','Permissive')"});
        FoldOptions opts;
        opts.workspace_db = db.string();
        std::string err;
        CHECK(cyber::fold::fold(opts, &err).empty(), "a ledger without files yields no concepts");
        CHECK(err.find("NODATA:workspace-index-files-unreadable") != std::string::npos,
              "a missing files table is typed NODATA, not silently dropped");
    }
    {
        const fs::path repo_root = root / "repos" / "r2";
        std::error_code ec;
        fs::create_directories(repo_root, ec);
        const fs::path db =
            make_raw_db(root, "no_symbols.db",
                        {"CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL,"
                         " rights TEXT NOT NULL)",
                         "INSERT INTO repos VALUES('r2','" + repo_root.string() +
                             "','Permissive')",
                         "CREATE TABLE files(repo_uid TEXT, rel_path TEXT, language TEXT,"
                         " mtime_ns INTEGER)"});
        FoldOptions opts;
        opts.workspace_db = db.string();
        std::string err;
        (void)cyber::fold::fold(opts, &err);
        CHECK(err.find("NODATA:workspace-index-symbols-unreadable") != std::string::npos,
              "a missing symbols table is typed NODATA, not silently dropped");
    }
    return true;
}

bool test_readonly_and_idempotent() {
    const fs::path root = fixture_base("readonly");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    const std::string before = read_file_bytes(db);
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err_a;
    std::string err_b;
    const std::vector<LegacyConcept> a = cyber::fold::fold(opts, &err_a);
    const std::vector<LegacyConcept> b = cyber::fold::fold(opts, &err_b);
    CHECK(!a.empty(), "concepts produced");
    CHECK(serialize(a) == serialize(b), "fold is idempotent: same ledger => same concepts");
    CHECK(err_a == err_b, "fold diagnostics are idempotent");
    CHECK(read_file_bytes(db) == before, "fold never writes to the workspace ledger");
    CHECK(!fs::exists(db.string() + "-wal"), "no WAL side file is left behind");
    CHECK(!fs::exists(db.string() + "-journal"), "no rollback journal is left behind");
    return true;
}

bool test_repo_order_independent() {
    const fs::path root = fixture_base("order");
    std::vector<RepoSpec> repos = three_language_repos();
    const fs::path db_fwd = root / "fwd.db";
    const fs::path db_rev = root / "rev.db";
    CHECK(build_db(db_fwd, root / "repos_fwd", repos, true), "forward db builds");
    std::reverse(repos.begin(), repos.end());
    CHECK(build_db(db_rev, root / "repos_rev", repos, true), "reverse db builds");

    FoldOptions fwd;
    fwd.workspace_db = db_fwd.string();
    FoldOptions rev;
    rev.workspace_db = db_rev.string();
    std::string err_fwd;
    std::string err_rev;
    const std::vector<LegacyConcept> a = cyber::fold::fold(fwd, &err_fwd);
    const std::vector<LegacyConcept> b = cyber::fold::fold(rev, &err_rev);
    CHECK(!a.empty(), "forward fold produces concepts");
    CHECK(serialize(a) == serialize(b),
          "ledger insertion order does not change the folded concepts");
    CHECK(err_fwd == err_rev, "ledger insertion order does not change diagnostics");
    return true;
}

bool test_verbatim_boundary() {
    const fs::path root = fixture_base("boundary");
    const fs::path db = root / "ws.db";
    const std::string p39 = std::string(20, 'a') + " " + std::string(18, 'b');
    const std::string p40 = std::string(20, 'c') + " " + std::string(19, 'd');
    CHECK(p39.size() == 39, "planted 39-char phrase");
    CHECK(p40.size() == 40, "planted 40-char phrase");
    std::vector<RepoSpec> repos = {
        {"repo_docs",
         "Permissive",
         true,
         {{"notes.md", "markdown", "# " + p39 + "\n# " + p40 + "\n", 1000}},
         {}},
    };
    CHECK(build_db(db, root / "repos", repos, true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(find_concept(got, p39) != nullptr, "a 39-char phrase is below the guard and survives");
    CHECK(find_concept(got, p40) == nullptr, "a 40-char verbatim phrase is rejected");
    CHECK(err.find("REJECT:verbatim-run:40") != std::string::npos,
          "the 40-char rejection is reported with its run length");
    return true;
}

bool test_empty_target_languages() {
    const fs::path root = fixture_base("targets");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    opts.target_languages.clear();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(!got.empty(), "concepts are still produced");
    for (const LegacyConcept& c : got) {
        CHECK(has_evidence_prefix(c, "re-express-in:none"),
              "no target language is spelled 'none', never silently empty");
    }
    return true;
}

bool test_zero_repo_cap() {
    const fs::path root = fixture_base("zero_repos");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    opts.max_repos = 0;
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(got.empty(), "zero repo budget folds nothing");
    CHECK(err.find("cap:max_repos=0") != std::string::npos, "the repo cap is reported");
    return true;
}

bool test_unknown_language_is_kept() {
    const fs::path root = fixture_base("unknown_lang");
    const fs::path db = root / "ws.db";
    std::vector<RepoSpec> repos = {
        {"repo_x",
         "Permissive",
         true,
         {{"data/weird.zzz", "klingon", "klingon body\n", 1000}},
         {{"mystery_symbol", "unknown", "data/weird.zzz"}}},
    };
    CHECK(build_db(db, root / "repos", repos, true), "fixture db builds");
    FoldOptions opts;
    opts.workspace_db = db.string();
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    CHECK(!got.empty(), "unknown languages are not silently dropped");
    CHECK(has_language(got, "klingon"), "an unrecognised language is kept verbatim");
    CHECK(has_language(got, "unknown"), "an unresolvable extension stays the typed 'unknown'");
    return true;
}

/* The production caller: `cyber workspace fold` must be reachable and must
 * actually return folded concepts.  Disabling the CLI dispatch (or the fold()
 * call behind it) makes this test fail - it is not a unit-level tautology. */
bool test_cli_workspace_fold() {
    const fs::path root = fixture_base("cli");
    const fs::path db = root / "ws.db";
    CHECK(build_db(db, root / "repos", three_language_repos(), true), "fixture db builds");
    const std::string cyber = sibling_binary("cyber");
    CHECK(!cyber.empty(), "the test binary can locate its build directory");
    CHECK(fs::exists(cyber), "the cyber binary is built beside the test");

    std::string out;
    const std::string base = "'" + cyber + "' workspace fold --db '" + db.string() + "'";
    CHECK(run_capture(base, &out) == 0, "cyber workspace fold succeeds");
    CHECK(out.find("FOLD db=") != std::string::npos, "the fold summary line is printed");
    CHECK(out.find("concepts=0") == std::string::npos, "concepts were folded through the CLI");
    CHECK(out.find("KIND kernel") != std::string::npos, "the kernel concept group is reported");

    std::string md;
    CHECK(run_capture(base + " --md", &md) == 0, "markdown mode succeeds");
    CHECK(md.find("# Legacy fold summary") != std::string::npos, "markdown summary is printed");
    CHECK(md.find("avx2 matmul kernel") != std::string::npos, "a folded concept is rendered");

    std::string missing;
    const int bad = run_capture("'" + cyber + "' workspace fold --db '" +
                                    (root / "absent.db").string() + "'",
                                &missing);
    CHECK(bad == 3, "an unreadable ledger is a typed failure, not a pass");
    CHECK(missing.find("NODATA:workspace-db-unreadable") != std::string::npos,
          "the failure is typed NODATA");
    return true;
}

/* ---------------------------------------------------------------- smoke */

int smoke(const std::string& db) {
    FoldOptions opts;
    opts.workspace_db = db;
    std::string err;
    const std::vector<LegacyConcept> got = cyber::fold::fold(opts, &err);
    std::map<std::string, size_t> by_kind;
    std::map<std::string, size_t> by_language;
    for (const LegacyConcept& c : got) {
        ++by_kind[c.target_kind];
        ++by_language[c.source_language];
    }
    for (const auto& kv : by_kind) std::cout << "target_kind " << kv.first << " " << kv.second << "\n";
    for (const auto& kv : by_language) std::cout << "language " << kv.first << " " << kv.second << "\n";
    if (!err.empty()) std::cerr << "notes: " << err << "\n";
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--smoke") return smoke(argv[2]);

    const std::vector<std::pair<std::string, std::function<bool()>>> tests = {
        {"verbatim_run", test_verbatim_run},
        {"three_languages", test_three_languages},
        {"verbatim_reject", test_verbatim_reject},
        {"dedupe", test_dedupe},
        {"determinism", test_determinism},
        {"caps", test_caps},
        {"rights_gate", test_rights_gate},
        {"markdown", test_markdown},
        {"longest_run_matches_naive", test_longest_run_matches_naive},
        {"ledger_errors_are_typed", test_ledger_errors_are_typed},
        {"readonly_and_idempotent", test_readonly_and_idempotent},
        {"repo_order_independent", test_repo_order_independent},
        {"verbatim_boundary", test_verbatim_boundary},
        {"empty_target_languages", test_empty_target_languages},
        {"zero_repo_cap", test_zero_repo_cap},
        {"unknown_language_is_kept", test_unknown_language_is_kept},
        {"cli_workspace_fold", test_cli_workspace_fold},
    };
    for (const auto& t : tests) {
        const bool ok = t.second();
        std::cout << (ok ? "[ok] " : "[fail] ") << t.first << "\n";
    }
    std::cout << (g_failed == 0 ? "ALL PASS" : "FAILURES") << " (" << g_failed << ")\n";
    return g_failed == 0 ? 0 : 1;
}
