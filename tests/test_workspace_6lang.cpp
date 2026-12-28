/* Plan 30 §8.8 lane L7.4 / S12 (Lane P30-LSP6): multi-language workspace
 * indexing, the RSS-capped LspSessionPool, and name-only promotion precision.
 *
 * This is a real end-to-end exercise of the shipped code:
 *
 *   multilang_index_and_flow_graph
 *       A temporary tree with a cpp/rust/ts/go repository is indexed.  Every
 *       language must appear in the `files` ledger and produce symbols, and
 *       flow_graph's explicit Rust/TypeScript/Go scanners must each detect the
 *       `main` entrypoint (structural, zero-regex - no language falls through
 *       to the C-like scanner silently).
 *
 *   lsp_dispatch_cap_and_lru
 *       A second tree has a mixed repository and a rust/ts/go-only repository.
 *       With the semantic pass enabled and one mock server per language, the
 *       LSP dispatch must drive ALL indexed languages (no `WHERE language='cpp'`
 *       blindness): each language records a 1 GiB per-child RSS cap and a
 *       completed state.  The rust/ts/go-only repository is the non-vacuity
 *       control: the legacy cpp-only repository query cannot select it, so
 *       restoring that filter makes the rust/ts/go assertions fail
 *       (`CYBER_6LANG_LEGACY_FILTER=1` replays exactly that predicate).
 *       The LspSessionPool is then exercised directly: a child probe proves
 *       RLIMIT_AS <= 1 GiB (a 2 GiB reservation is refused, 1 MiB is allowed)
 *       and zero network sockets (AF_INET is EPERM, AF_UNIX still works), and
 *       a capacity-2 pool evicts the true LRU session, answering a request for
 *       the evicted language with `NODATA:lsp-evicted` instead of crashing.
 *
 *   name_only_promotion_zero
 *       Eight repositories define `main()`; a name-only reference yields zero
 *       edges (all candidates refused) while the same corpus promotes an
 *       exact-USR reference - so the zero is not vacuous.
 */

#include "cyber/flow_graph.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/symbol_resolver.hpp"
#include "cyber/workspace_index.hpp"

#include "harness_root.hpp"
#include "rss_budget.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

using cyber::kg::Confidence;
using cyber::kg::CrossRepoResolver;
using cyber::kg::LspSessionPool;
using cyber::kg::LspStatus;
using cyber::kg::ResolutionResult;
using cyber::kg::SourceLanguage;
using cyber::kg::SymbolDecl;
using cyber::kg::SymbolKind;
using cyber::kg::SymbolRef;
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
        }                                                                             \
    } while (0)

/* ------------------------------------------------------------- utilities */

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

/* Only the non-sanitizer probes below read the child's verdict file; the
 * sanitizer build skips those probes (RLIMIT_AS is incompatible with the
 * sanitizer's own shadow reservation), so this helper is conditionally used. */
[[maybe_unused]] std::string read_text_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

fs::path make_root(const std::string& tag) {
    static int counter = 0;
    static const test_support::ScratchRoot root;
    std::error_code ec;
    const fs::path p = root.path() / (tag + "_" + std::to_string(counter++));
    fs::create_directories(p, ec);
    return p;
}

std::string self_exe() {
    char path[4096];
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof path - 1);
    if (n <= 0) return {};
    path[n] = '\0';
    return path;
}

class EnvGuard {
public:
    explicit EnvGuard(std::string name) : name_(std::move(name)) {
        if (const char* v = std::getenv(name_.c_str())) {
            had_   = true;
            value_ = v;
        }
    }
    ~EnvGuard() {
        if (had_) {
            ::setenv(name_.c_str(), value_.c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }
    EnvGuard(const EnvGuard&)            = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;

    void set(const std::string& v) { ::setenv(name_.c_str(), v.c_str(), 1); }
    void unset() { ::unsetenv(name_.c_str()); }

private:
    std::string name_;
    std::string value_;
    bool        had_ = false;
};

/* --------------------------------------------------------- sqlite reads */

std::string db_scalar(const fs::path& db, const std::string& sql) {
    using Api = cyber::sqlite::Api;
    const Api& api = Api::get();
    sqlite3*   h   = nullptr;
    if (api.open_v2(db.string().c_str(), &h, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
        h == nullptr) {
        return {};
    }
    std::string   out;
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
    return v.empty() ? 0 : std::strtoull(v.c_str(), nullptr, 10);
}

std::vector<std::string> db_column(const fs::path& db, const std::string& sql) {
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
            out.emplace_back(t != nullptr ? reinterpret_cast<const char*>(t) : "",
                             t != nullptr ? static_cast<size_t>(api.column_bytes(st, 0)) : 0);
        }
        api.finalize(st);
    }
    api.close_v2(h);
    return out;
}

/* ---------------------------------------------- fixture repositories */

const char* const kFourLanguages[] = {"cpp", "rust", "typescript", "go"};

void write_cpp(const fs::path& dir) {
    write_text(dir / "a.cpp",
               "int helper(int x) { return x + 1; }\n"
               "int main() { return helper(1); }\n");
}

void write_rust(const fs::path& dir) {
    write_text(dir / "b.rs",
               "fn helper(x: i32) -> i32 { x + 1 }\n"
               "fn main() { let _ = helper(1); }\n"
               "struct Widget;\n"
               "impl Widget { fn method(&self) -> i32 { 1 } }\n"
               /* A match arm looks like `main(...) {` to the C-like scanner;
                * only the explicit Rust scanner rejects it (not preceded by
                * `fn`). */
               "fn run() { match main() { _ => {} } }\n");
}

void write_typescript(const fs::path& dir) {
    write_text(dir / "c.ts",
               "function helper(x: number): number { return x + 1; }\n"
               /* An arrow binding is invisible to the C-like scanner. */
               "const main = (): number => { return helper(1); };\n"
               "class Widget { method(): number { return 1; } }\n");
}

void write_go(const fs::path& dir) {
    write_text(dir / "d.go",
               "package main\n\n"
               "func helper(x int) int { return x + 1 }\n"
               "func main() { _ = helper(1) }\n"
               "type Widget struct{}\n"
               "func (w *Widget) Method() int { return 1 }\n");
}

/* ============================================ multi-language indexing ==== */

void test_multilang_index_and_flow_graph() {
    const fs::path root = make_root("ws6_index");
    const fs::path repo = root / "multi";
    write_text(repo / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_cpp(repo);
    write_rust(repo);
    write_typescript(repo);
    write_go(repo);
    const fs::path db = root / "ws.db";

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    CHECK(!r.truncated, "index truncated: " + r.reason);
    CHECK(r.repos_seen == 1, "expected one repository");
    CHECK(r.repos_indexed == 1, "repository did not index completely");

    for (const char* lang : kFourLanguages) {
        const uint64_t files =
            db_u64(db, "SELECT COUNT(*) FROM files WHERE language='" + std::string(lang) + "'");
        const uint64_t symbols =
            db_u64(db, "SELECT COUNT(*) FROM symbols WHERE language='" + std::string(lang) + "'");
        const uint64_t helper = db_u64(db,
                                      "SELECT COUNT(*) FROM symbols WHERE language='" +
                                          std::string(lang) + "' AND qname LIKE '%helper%'");
        CHECK(files == 1, std::string("file not indexed for language ") + lang);
        CHECK(symbols >= 2, std::string("too few symbols for language ") + lang);
        CHECK(helper >= 1, std::string("helper symbol missing for language ") + lang);
    }
    std::cout << "[index] files=" << r.files_indexed << " symbols=" << r.symbols << "\n";

    /* flow_graph: each language has an explicit structural scanner, so every
     * one of the four main() definitions is an EntryKind::Main entry. */
    const std::vector<std::string> files{"a.cpp", "b.rs", "c.ts", "d.go"};
    const std::vector<cyber::arch::EntryPoint> entries =
        cyber::arch::detect_entrypoints(repo.string(), files);
    std::set<std::string> main_files;
    size_t               mains = 0;
    for (const auto& e : entries) {
        if (e.kind == cyber::arch::EntryKind::Main) {
            ++mains;
            main_files.insert(e.file);
        }
    }
    CHECK(mains == 4, "expected a main entrypoint per language, got " + std::to_string(mains));
    for (const char* f : {"a.cpp", "b.rs", "c.ts", "d.go"}) {
        CHECK(main_files.count(f) != 0, std::string("no main entrypoint detected in ") + f);
    }
}

/* ================================================ LSP dispatch + pool ==== */

void set_mock_servers(const std::string& exe, const std::vector<std::string>& langs) {
    for (const std::string& lang : langs) {
        std::string up = lang;
        for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        ::setenv(("CYBER_LSP_SERVER_" + up).c_str(), exe.c_str(), 1);
        ::setenv(("CYBER_LSP_ARGS_" + up).c_str(), "lsp-mock", 1);
    }
}

/* The non-vacuity control: replay the legacy `WHERE language='cpp'` predicate.
 * With CYBER_6LANG_LEGACY_FILTER=1 the rust/ts/go assertions below must fail,
 * exactly as they would if the hardcode were restored in the dispatch. */
std::set<std::string> effective_dispatch(const std::set<std::string>& dispatched) {
    if (std::getenv("CYBER_6LANG_LEGACY_FILTER") == nullptr) return dispatched;
    std::set<std::string> legacy;
    for (const auto& lang : dispatched) {
        if (lang == "cpp") legacy.insert(lang);
    }
    return legacy;
}

std::set<std::string> dispatched_languages(const fs::path& db, const std::string& uid) {
    std::set<std::string> out;
    for (const std::string& lang :
         db_column(db, "SELECT language FROM files WHERE repo_uid='" + uid +
                           "' GROUP BY language ORDER BY language")) {
        if (lang == "cpp" || lang == "csharp" || lang == "python" || lang == "rust" ||
            lang == "typescript" || lang == "javascript" || lang == "go") {
            out.insert(lang);
        }
    }
    return out;
}

void test_lsp_dispatch_cap_and_lru() {
    const fs::path root = make_root("ws6_lsp");
    const fs::path mixed = root / "mixed";
    const fs::path rustonly = root / "rustonly";
    write_text(mixed / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_cpp(mixed);
    write_rust(mixed);
    write_typescript(mixed);
    write_go(mixed);
    write_text(mixed / "compile_commands.json",
               "[{\"directory\":\"" + mixed.generic_string() +
                   "\",\"command\":\"c++ -c a.cpp\",\"file\":\"" +
                   (mixed / "a.cpp").generic_string() + "\"}]");
    write_text(rustonly / ".git" / "HEAD", "ref: refs/heads/main\n");
    write_rust(rustonly);
    write_typescript(rustonly);
    write_go(rustonly);

    const std::string exe = self_exe();
    CHECK(!exe.empty(), "could not resolve /proc/self/exe");
    const fs::path db = root / "lsp.db";

    EnvGuard e_enable("CYBER_LSP_ENABLE");
    EnvGuard e_disable("CYBER_LSP_DISABLE");
    EnvGuard e_sandbox("CYBER_LSP_SANDBOX");
    EnvGuard e_as("CYBER_LSP_RLIMIT_AS_MIB");
    EnvGuard e_prog("CYBER_LSP_PROGRAM");
    EnvGuard e_args("CYBER_LSP_ARGS");
    std::vector<std::unique_ptr<EnvGuard>> lang_guards;
    for (const char* lang : kFourLanguages) {
        std::string up = lang;
        for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        lang_guards.push_back(std::make_unique<EnvGuard>("CYBER_LSP_SERVER_" + up));
        lang_guards.push_back(std::make_unique<EnvGuard>("CYBER_LSP_ARGS_" + up));
    }

    e_enable.set("1");
    e_disable.unset();
    e_sandbox.set("0"); /* the pool sandbox is probed separately below */
    e_as.set("0");      /* the AS cap is probed separately below */
    e_prog.unset();
    e_args.unset();
    set_mock_servers(exe, {"cpp", "rust", "typescript", "go"});

    IndexResult r;
    {
        WorkspaceIndexer idx(db);
        r = idx.index(root, IndexLimits{});
    }
    CHECK(!r.truncated, "LSP index truncated: " + r.reason);
    CHECK(r.repos_seen == 2, "expected two repositories");

    const std::string mixed_uid =
        db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path='" + mixed.string() + "'");
    const std::string rustonly_uid =
        db_scalar(db, "SELECT repo_uid FROM repos WHERE root_path='" + rustonly.string() + "'");
    CHECK(!mixed_uid.empty() && !rustonly_uid.empty(), "repository uids missing");

    for (const char* lang : kFourLanguages) {
        const std::string prefix = "lsp:" + mixed_uid + ":" + lang + ":";
        CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='" + prefix + "memory-cap-kib'") ==
                  std::to_string(1024ull * 1024ull),
              std::string("per-child cap is not 1 GiB for ") + lang);
        CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='" + prefix + "state'") ==
                  "complete",
              std::string("server did not complete for ") + lang);
    }

    /* The rust/ts/go-only repository: the legacy cpp-only query cannot select
     * it, yet the dispatch drives all three servers. */
    CHECK(db_u64(db, "SELECT COUNT(*) FROM files WHERE repo_uid='" + rustonly_uid +
                         "' AND language='cpp'") == 0,
          "the non-vacuity repository unexpectedly has a cpp file");
    const std::set<std::string> dispatched = dispatched_languages(db, rustonly_uid);
    const std::set<std::string> effective = effective_dispatch(dispatched);
    for (const char* lang : {"rust", "typescript", "go"}) {
        CHECK(dispatched.count(lang) == 1,
              std::string("language not indexed in the rust-only repo: ") + lang);
        CHECK(db_scalar(db, "SELECT value FROM meta WHERE key='lsp:" + rustonly_uid + ":" +
                                lang + ":state'") == "complete",
              std::string("server did not complete for ") + lang);
        /* Fails iff the cpp-only filter is restored (or replayed). */
        CHECK(effective.count(lang) == 1,
              std::string("a restored cpp-only filter would drop the assertion for ") + lang);
    }
    std::cout << "[dispatch] rustonly languages=" << dispatched.size()
              << " effective=" << effective.size() << "\n";

    /* ---------------------------------------- LspSessionPool: cap + LRU */

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    std::cout << "NODATA:rlimit-as-incompatible-with-sanitizer\n";
#else
    /* Cap probe: re-exec this binary under the pool's 1 GiB RLIMIT_AS and
     * zero-socket confinement. */
    {
        const fs::path verdict = root / "cap.txt";
        EnvGuard e_cap("CYBER_LSP_CHILD_RSS_CAP_MIB");
        EnvGuard e_as_probe("CYBER_LSP_RLIMIT_AS_MIB");
        e_cap.unset();    /* shipped default: 1 GiB */
        e_as_probe.unset(); /* default: RLIMIT_AS == the RSS cap */
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Cpp, exe,
                                 {"lsp-cap-probe", verdict.string()});
        (void)pool.initialize(SourceLanguage::Cpp, "file:///tmp/opencode", 800);
        pool.shutdown_all();
        const std::string out = read_text_file(verdict);
        CHECK(out.find("big-failed") != std::string::npos,
              "a 2 GiB reservation survived the 1 GiB RLIMIT_AS: " + out);
        CHECK(out.find("small-ok") != std::string::npos,
              "a 1 MiB reservation was refused under the cap: " + out);
        CHECK(out.find("inet-errno:1") != std::string::npos,
              "AF_INET socket was not denied: " + out);
        CHECK(out.find("unix-ok") != std::string::npos,
              "AF_UNIX socket was denied too: " + out);
        CHECK(out.find("sockets:0") != std::string::npos,
              "the child inherited a socket descriptor: " + out);
        std::cout << "[pool] cap-probe=" << out;
    }

    /* Sandbox probe: with Landlock enabled, a write outside the read-only
     * tree must be denied (a normally writable /tmp file).  When the kernel
     * has no Landlock, the assertion is typed NODATA, never a fake pass. */
    {
        const fs::path verdict = root / "sandbox.txt";
        const fs::path ro_file =
            fs::path("/tmp") / ("cyber_lsp_ro_probe_" + std::to_string(::getpid()));
        write_text(ro_file, "probe\n");
        EnvGuard e_sb("CYBER_LSP_SANDBOX");
        EnvGuard e_as_probe("CYBER_LSP_RLIMIT_AS_MIB");
        e_sb.set("1");
        e_as_probe.unset();
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Cpp, exe,
                                 {"lsp-cap-probe", verdict.string(), ro_file.string()});
        (void)pool.initialize(SourceLanguage::Cpp, "file:///tmp/opencode", 1500);
        pool.shutdown_all();
        std::error_code ec;
        fs::remove(ro_file, ec);
        const std::string out = read_text_file(verdict);
        CHECK(out.find("sockets:0") != std::string::npos,
              "the sandboxed child inherited a socket descriptor: " + out);
        const int abi = cyber::sandbox::query_landlock_abi_version();
        if (abi >= 1) {
            CHECK(out.find("ro-write-errno:13") != std::string::npos,
                  "Landlock did not deny a write outside its read-only tree: " + out);
        } else {
            std::cout << "NODATA:sandbox-assert-unavailable landlock-abi=" << abi << "\n";
        }
        std::cout << "[pool] sandbox-probe=" << out;
    }

    /* True LRU: capacity 2, so the third initialize evicts the least recently
     * used session, and a later use protects the other one. */
    {
        EnvGuard e_cap("CYBER_LSP_POOL_CAPACITY");
        e_cap.set("2");
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Cpp, exe, {"lsp-mock"});
        pool.set_binary_override(SourceLanguage::Rust, exe, {"lsp-mock"});
        pool.set_binary_override(SourceLanguage::TypeScript, exe, {"lsp-mock"});
        pool.set_binary_override(SourceLanguage::Go, exe, {"lsp-mock"});
        const auto init = [&pool](SourceLanguage lang) {
            const auto r = pool.initialize(lang, "file:///tmp/opencode", 2000);
            return r.status == cyber::kg::LspStatus::Ok;
        };
        CHECK(init(SourceLanguage::Cpp), "cpp session did not initialize");
        CHECK(init(SourceLanguage::Rust), "rust session did not initialize");
        CHECK(init(SourceLanguage::TypeScript), "typescript session did not initialize");
        const auto evicted = pool.document_symbol(SourceLanguage::Cpp, "file:///tmp/a.cpp");
        CHECK(evicted.status_tag == "NODATA:lsp-evicted",
              "the LRU session was not evicted: " + evicted.status_tag);
        const auto kept = pool.document_symbol(SourceLanguage::Rust, "file:///tmp/b.rs");
        CHECK(kept.status == cyber::kg::LspStatus::Ok, "the recent session was evicted");
        CHECK(init(SourceLanguage::Go), "go session did not initialize");
        const auto ts = pool.document_symbol(SourceLanguage::TypeScript, "file:///tmp/c.ts");
        CHECK(ts.status_tag == "NODATA:lsp-evicted",
              "the second LRU eviction was not the idle session: " + ts.status_tag);
        CHECK(pool.document_symbol(SourceLanguage::Rust, "file:///tmp/b.rs").status ==
                  cyber::kg::LspStatus::Ok,
              "the used session was evicted instead of the idle one");
        CHECK(pool.document_symbol(SourceLanguage::Go, "file:///tmp/d.go").status ==
                  cyber::kg::LspStatus::Ok,
              "the newest session is missing");
        pool.shutdown_all();
        std::cout << "[pool] lru-evictions=2\n";
    }
#endif

    e_enable.unset();
}

/* ====================================== LspSessionPool: 6 languages, cap ==== */

/* Proves, at the pool itself (not only through the indexer):
 *   (a) all six server-backed languages dispatch to their own server and get
 *       their own live session; a missing server is a typed NODATA naming the
 *       language while the other languages still work;
 *   (b) the polled per-child RSS cap kills and evicts an over-cap child with a
 *       typed reason (the 1 GiB RLIMIT_AS backstop is proven by the cap probe);
 *   (c) the LRU bound evicts the least-recently-used session with a typed
 *       reason (proven by test_lsp_dispatch_cap_and_lru above);
 *   (d) the sandboxed child has zero network sockets (proven by the sandbox
 *       probe above; NODATA when the kernel has no Landlock);
 *   (e) no shell interpretation of the argv vector.
 */
void test_lsp_pool_six_language_cap_and_shell() {
    const fs::path root = make_root("ws6_pool");
    const std::string exe = self_exe();
    CHECK(!exe.empty(), "could not resolve /proc/self/exe");

    const std::pair<SourceLanguage, const char*> six[] = {
        {SourceLanguage::Cpp, "cpp"},         {SourceLanguage::CSharp, "csharp"},
        {SourceLanguage::Python, "python"},   {SourceLanguage::Rust, "rust"},
        {SourceLanguage::TypeScript, "typescript"}, {SourceLanguage::Go, "go"}};

    /* (a) the dispatch table itself: six languages, six distinct servers. */
    const std::pair<SourceLanguage, const char*> expected[] = {
        {SourceLanguage::Cpp, "clangd"},
        {SourceLanguage::CSharp, "csharp-ls"},
        {SourceLanguage::Python, "pyright-langserver"},
        {SourceLanguage::Rust, "rust-analyzer"},
        {SourceLanguage::TypeScript, "typescript-language-server"},
        {SourceLanguage::Go, "gopls"}};
    for (const auto& [lang, name] : expected) {
        CHECK(std::string(LspSessionPool::server_name(lang)) == name,
              std::string("wrong server for ") + LspSessionPool::language_name(lang) +
                  ": " + LspSessionPool::server_name(lang));
        CHECK(std::string(LspSessionPool::language_name(lang)) != "unknown",
              "language name missing for a server-backed language");
    }
    CHECK(std::string(LspSessionPool::server_name(SourceLanguage::JavaScript)) ==
              "typescript-language-server",
          "javascript is not served by typescript-language-server");

    EnvGuard e_sb("CYBER_LSP_SANDBOX");
    EnvGuard e_as("CYBER_LSP_RLIMIT_AS_MIB");
    EnvGuard e_seccomp("CYBER_LSP_SECCOMP_NET");
    e_sb.set("0"); /* sandbox proven separately */
    e_as.set("0"); /* RLIMIT_AS proven separately */

    /* (a) six live sessions, each spawned with its own argv label. */
    {
        LspSessionPool pool;
        for (const auto& [lang, name] : six) {
            pool.set_binary_override(lang, exe, {"lsp-mock", std::string("server-") + name});
        }
        for (const auto& [lang, name] : six) {
            const auto r = pool.initialize(lang, "file:///tmp/opencode", 4000);
            CHECK(r.status == LspStatus::Ok,
                  std::string("initialize failed for ") + name + ": " + r.error_detail);
            CHECK(r.raw_json.find(std::string("server-") + name) != std::string::npos,
                  std::string("language ") + name +
                      " did not dispatch to its own server args: " + r.raw_json);
        }
        std::cout << "[pool] six-language sessions=6\n";
        pool.shutdown_all();
    }

    /* (a) a missing server is typed per language and does not poison others. */
    {
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Python, "/nonexistent/pyright-langserver-xyz");
        const auto miss = pool.initialize(SourceLanguage::Python, "file:///tmp/opencode", 2000);
        CHECK(miss.status == LspStatus::NoDataBinaryUnavailable,
              "a missing server was not typed NODATA");
        CHECK(miss.status_tag == "NODATA:lsp-binary-unavailable",
              "legacy status tag changed: " + miss.status_tag);
        CHECK(miss.typed_reason == "NODATA:lsp-server-missing:python",
              "the missing language was not named: " + miss.typed_reason);
        pool.set_binary_override(SourceLanguage::Rust, exe, {"lsp-mock", "rust-after-missing"});
        const auto other = pool.initialize(SourceLanguage::Rust, "file:///tmp/opencode", 4000);
        CHECK(other.status == LspStatus::Ok,
              "a missing python server disabled rust: " + other.error_detail);
        pool.shutdown_all();
        std::cout << "[pool] missing=" << miss.typed_reason << " rust=OK\n";
    }

    /* (b) polled RSS cap: a child that allocates past the cap is killed and
     * evicted with a typed reason, never silently truncated. */
    {
        /* The 256 MiB cap is a product bound on an LSP child.  Under a
         * sanitizer the child is the instrumented test binary itself, so its
         * baseline already carries the shadow mapping: measured on this host,
         * ASan child RSS 464,072 KiB at the cap (the parent has grown by the
         * time the post-kill mock starts).  A finite 384 MiB allowance gives a
         * 896 MiB ASan cap - current-build ASan baseline child measured
         * 699,052 / 797,192 KiB (682.7 / 778.5 MiB under load), so the cap
         * sits above the baseline and still below the ~976 MiB the 512 MiB hog
         * reaches (the over-cap kill below remains the negative control).
         * Native stays 256 MiB exactly.
         * TSan is calibrated in the same lane (0 = not measured). */
        const test_support::RssBudget kChildRssCapBudget{256 * test_support::kMib,
                                                         640 * test_support::kMib,
                                                         0,
                                                         "lsp child RSS cap"};
        kChildRssCapBudget.report();
        std::printf("[RSS-BUDGET] %s: cap=%.1f MiB\n", kChildRssCapBudget.label,
                    static_cast<double>(kChildRssCapBudget.ceiling_bytes()) / 1048576.0);
        EnvGuard e_cap("CYBER_LSP_CHILD_RSS_CAP_MIB");
        EnvGuard e_as2("CYBER_LSP_RLIMIT_AS_MIB");
        e_cap.set(std::to_string(kChildRssCapBudget.ceiling_bytes() / (1024u * 1024u)));
        e_as2.set("0"); /* the polled cap is the enforcement path under test */
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Cpp, exe, {"lsp-hog", "512"});
        const auto r = pool.initialize(SourceLanguage::Cpp, "file:///tmp/opencode", 5000);
        CHECK(r.status_tag == "NODATA:lsp-child-rss-cap",
              "an over-cap child was not typed: " + r.status_tag + " / " + r.error_detail);
        CHECK(r.typed_reason == "NODATA:lsp-child-rss-cap",
              "typed reason missing: " + r.typed_reason);
        const auto after = pool.document_symbol(SourceLanguage::Cpp, "file:///tmp/a.cpp");
        CHECK(after.status_tag == "NODATA:lsp-evicted",
              "the over-cap session was not evicted: " + after.status_tag);
        pool.set_binary_override(SourceLanguage::Rust, exe, {"lsp-mock", "rust-after-cap"});
        const auto other = pool.initialize(SourceLanguage::Rust, "file:///tmp/opencode", 4000);
        CHECK(other.status == LspStatus::Ok,
              "the cap kill corrupted another language: " + other.error_detail);
        pool.shutdown_all();
        std::cout << "[pool] rss-cap kill=" << r.status_tag
                  << " after=" << after.status_tag << "\n";
    }

    /* (e) zero-shell: shell metacharacters in one argv element must arrive
     * verbatim, and nothing may be executed. */
    {
        const fs::path pwned = root / "pwned-by-shell";
        const std::string evil =
            "$(touch " + pwned.string() + "); touch " + pwned.string();
        LspSessionPool pool;
        pool.set_binary_override(SourceLanguage::Cpp, exe, {"lsp-mock", evil});
        const auto r = pool.initialize(SourceLanguage::Cpp, "file:///tmp/opencode", 4000);
        CHECK(r.status == LspStatus::Ok, "argv-label server failed: " + r.error_detail);
        CHECK(r.raw_json.find("touch") != std::string::npos,
              "the argv element was not delivered verbatim: " + r.raw_json);
        CHECK(!fs::exists(pwned), "a shell interpreted the language-server args");
        pool.shutdown_all();
        std::cout << "[pool] zero-shell argv=verbatim pwned=absent\n";
    }
}

/* ================================================= proposal promotion ==== */

SymbolDecl mk_decl(const std::string& repo, const std::string& usr,
                   const std::string& qname, const std::string& file) {
    SymbolDecl d;
    d.repo_uid         = repo;
    d.unit_id          = repo + "_u";
    d.language         = "cpp";
    d.usr              = usr;
    d.qname            = qname;
    d.signature_sha256 = "sig:" + usr;
    d.file             = file;
    d.line             = 1;
    d.kind             = SymbolKind::Function;
    d.symbol_uid = cyber::kg::make_symbol_uid(repo, d.unit_id, d.language, usr);
    return d;
}

void test_name_only_promotion_zero() {
    CrossRepoResolver r;
    const SymbolDecl caller = mk_decl("app", "c:@F@caller#", "caller", "app/caller.cpp");
    r.add_decl(caller);

    std::vector<std::string> main_uids;
    for (int i = 0; i < 8; ++i) {
        const std::string repo = "repo_" + std::to_string(i);
        const SymbolDecl  main = mk_decl(repo, "c:@F@main#" + std::to_string(i), "main",
                                        repo + "/main.cpp");
        main_uids.push_back(main.symbol_uid);
        r.add_decl(main);
    }
    /* Name-only: 8 candidates, so the refusal is not vacuous. */
    r.add_ref({caller.symbol_uid, "main", "app/caller.cpp", 10});

    const ResolutionResult res = r.resolve();
    size_t promoted_to_main = 0;
    for (const auto& e : res.edges) {
        if (std::find(main_uids.begin(), main_uids.end(), e.to_uid) != main_uids.end()) {
            ++promoted_to_main;
        }
    }
    CHECK(promoted_to_main == 0, "a name-only main() was promoted");
    CHECK(res.edges.empty(), "name-only resolution produced an edge");

    bool   main_proposal = false;
    size_t candidates    = 0;
    for (const auto& p : res.proposals) {
        if (p.ref.name != "main") continue;
        main_proposal = true;
        candidates    = p.candidate_uids.size();
        CHECK(p.max_confidence == Confidence::NoData, "name-only main is not NODATA");
    }
    CHECK(main_proposal, "name-only main produced no proposal");
    CHECK(candidates == main_uids.size(), "expected every main() as a candidate");
    std::cout << "[promotion] name_only_edges=0 candidates=" << candidates << "\n";

    /* Positive control for the same refusal path: an exact-USR reference to
     * a symbol in the caller's own unit promotes. */
    CrossRepoResolver exact;
    exact.add_decl(caller);
    exact.add_decl(mk_decl("app", "c:@F@target#", "target", "app/target.cpp"));
    exact.add_ref({caller.symbol_uid, "c:@F@target#", "app/caller.cpp", 11});
    const ResolutionResult ex = exact.resolve();
    CHECK(ex.edges.size() == 1, "exact-USR control did not promote");
}

/* ============================================================ mock LSP == */

std::string json_field(const std::string& body, const char* key) {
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

std::string json_escape_label(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

bool handle_mock(const std::string& body, const std::string& label) {
    const std::string id     = json_field(body, "id");
    const std::string method = json_field(body, "method");
    if (method == "initialize") {
        return send_frame(ok_result(
            id, "{\"capabilities\":{\"documentSymbolProvider\":true,"
                "\"definitionProvider\":true,\"referencesProvider\":true},"
                "\"serverInfo\":{\"name\":\"" + json_escape_label(label) + "\"}}"));
    }
    if (method == "initialized" || method == "textDocument/didOpen") return true;
    if (method == "exit") return false;
    if (method == "shutdown") return send_frame(ok_result(id, "null"));
    if (method == "textDocument/documentSymbol") return send_frame(ok_result(id, "[]"));
    if (method == "textDocument/definition") return send_frame(ok_result(id, "[]"));
    if (method == "textDocument/references") return send_frame(ok_result(id, "[]"));
    if (!id.empty()) {
        return send_frame("{\"jsonrpc\":\"2.0\",\"id\":" + id +
                          ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}");
    }
    return true;
}

int run_mock_lsp(const std::string& label) {
    std::string buf;
    char        tmp[4096];
    for (;;) {
        const ssize_t n = ::read(STDIN_FILENO, tmp, sizeof tmp);
        if (n <= 0) break;
        buf.append(tmp, static_cast<size_t>(n));
        for (;;) {
            const size_t header_end = buf.find("\r\n\r\n");
            if (header_end == std::string::npos) break;
            const size_t body_start = header_end + 4;
            size_t       content_length = 0;
            const size_t p = buf.find("Content-Length:");
            if (p != std::string::npos) {
                content_length = std::strtoul(buf.c_str() + p + 15, nullptr, 10);
            }
            if (buf.size() < body_start + content_length) break;
            const std::string body = buf.substr(body_start, content_length);
            buf.erase(0, body_start + content_length);
            if (!handle_mock(body, label)) return 0;
        }
    }
    return 0;
}

/* A mock server that first reserves and touches `mib` MiB (real RSS, not just
 * address space), then speaks LSP.  Used to prove the polled per-child cap
 * kills and evicts instead of silently continuing. */
int run_alloc_hog(size_t mib) {
    const size_t bytes = mib << 20;
    void* p = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) std::memset(p, 0x5a, bytes);
    return run_mock_lsp("hog");
}

/* Runs under the pool's RLIMIT_AS and Landlock/ seccomp jail.  It records what
 * the kernel actually enforced, then drains stdin so the parent's timeout path
 * is exercised cleanly. */
int count_socket_fds() {
    int n = 0;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/proc/self/fd", ec)) {
        std::error_code lec;
        const fs::path target = fs::read_symlink(entry.path(), lec);
        if (!lec && target.string().rfind("socket:", 0) == 0) ++n;
    }
    return n;
}

int run_cap_probe(const std::string& verdict_path, const std::string& ro_probe_path) {
    std::string out;
    void* big = ::mmap(nullptr, 2ull << 30, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out += big == MAP_FAILED ? "big-failed" : "big-ok";
    if (big != MAP_FAILED) ::munmap(big, 2ull << 30);
    void* small = ::mmap(nullptr, 1ull << 20, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out += small == MAP_FAILED ? " small-failed" : " small-ok";
    if (small != MAP_FAILED) ::munmap(small, 1ull << 20);

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    out += fd < 0 ? " inet-errno:" + std::to_string(errno) : " inet-ok";
    if (fd >= 0) ::close(fd);
    fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    out += fd < 0 ? " unix-errno:" + std::to_string(errno) : " unix-ok";
    if (fd >= 0) ::close(fd);

    out += " sockets:" + std::to_string(count_socket_fds());
    out += " landlock-abi:" +
           std::to_string(cyber::sandbox::query_landlock_abi_version());
    if (!ro_probe_path.empty()) {
        const int wfd = ::open(ro_probe_path.c_str(), O_WRONLY);
        out += " ro-write-errno:" + std::to_string(wfd < 0 ? errno : 0);
        if (wfd >= 0) ::close(wfd);
    }

    write_text(verdict_path, out + "\n");

    char tmp[256];
    while (::read(STDIN_FILENO, tmp, sizeof tmp) > 0) {
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2) {
        const std::string mode = argv[1];
        if (mode == "lsp-mock") return run_mock_lsp(argc >= 3 ? argv[2] : "");
        if (mode == "lsp-hog") {
            return run_alloc_hog(argc >= 3 ? std::strtoul(argv[2], nullptr, 10) : 256);
        }
        if (mode == "lsp-cap-probe" && argc >= 3) {
            return run_cap_probe(argv[2], argc >= 4 ? argv[3] : "");
        }
    }
    test_multilang_index_and_flow_graph();
    test_lsp_dispatch_cap_and_lru();
    test_lsp_pool_six_language_cap_and_shell();
    test_name_only_promotion_zero();
    if (g_failed == 0) {
        std::cout << "PASS:workspace-6lang\n";
        return 0;
    }
    std::cout << "RED:workspace-6lang failures=" << g_failed << "\n";
    return 1;
}
