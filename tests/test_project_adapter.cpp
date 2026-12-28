/*
 * W2-ADAPTER proofs.
 *
 * PART A characterizes and exercises the adapter this lane owns:
 *   src/adapter/project_adapter.cpp / include/cyber/project_adapter.hpp
 *   - onboard_project(): read-only unless apply=true, bounded walk, project-scoped
 *   - cyber_init_repo(): writes by contract, typed failure on an absent root
 *   - list_registered_packs(): thread-safe registry read
 *
 * PART B proves the project-memory read-only projection properties over a
 * fixture .cyber/project_memory.db.  project_adapter.cpp itself exposes NO
 * project-memory projection and NO checksum: the adapter in src/adapter that
 * performs that projection is cyber::memory::MemoryQuery
 * (src/adapter/memory_query.cpp, read-only mode=ro, bounded LIMIT, project
 * scoped).  This lane does not own that file, so it is only exercised here.
 *
 * Every absence is a typed "NODATA:<reason>", never an empty success.
 */

#include "cyber/memory_query.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/kg.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::adapter::DetectedUnit;
using cyber::adapter::OnboardOptions;
using cyber::adapter::OnboardReport;
using cyber::memory::MemoryFilter;
using cyber::memory::MemoryQuery;
using cyber::memory::MemoryRecord;
using SqliteApi = cyber::sqlite::Api;

namespace {

int g_passed = 0;
int g_failed = 0;
std::mutex g_mu;

bool check(bool cond, const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    return cond;
}

bool starts_with(const std::string& s, const std::string& p) {
    return s.rfind(p, 0) == 0;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void write_text(const fs::path& p, const std::string& text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

struct FileState {
    uintmax_t size = 0;
    fs::file_time_type mtime{};
    std::string digest; /* content hash: mmap writes do not bump mtime */
    bool operator==(const FileState& o) const {
        return size == o.size && mtime == o.mtime && digest == o.digest;
    }
    bool operator!=(const FileState& o) const { return !(*this == o); }
};

FileState stat_file(const fs::path& p) {
    FileState s;
    std::error_code ec;
    s.size = fs::file_size(p, ec);
    if (ec) s.size = 0;
    s.mtime = fs::last_write_time(p, ec);
    s.digest = cyber::core::sha256_hex(read_all(p));
    return s;
}

/* path -> {size, mtime} for every regular file under dir. */
std::map<std::string, FileState> snapshot_tree(const fs::path& dir) {
    std::map<std::string, FileState> out;
    std::error_code ec;
    if (!fs::exists(dir, ec)) return out;
    for (fs::recursive_directory_iterator it(dir, ec), end; it != end; it.increment(ec)) {
        if (ec) break;
        std::error_code sec;
        if (!it->is_regular_file(sec)) continue;
        out[it->path().string()] = stat_file(it->path());
    }
    return out;
}

/* A throwaway root outside the source tree. */
struct Fixture {
    fs::path base;
    Fixture() {
        static test_support::ScratchRoot root;
        static std::atomic<int> counter{0};
        base = root.path() / ("w2_adp_" + std::to_string(counter.fetch_add(1)));
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base, ec);
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;

    fs::path mkdir(const std::string& name) const {
        const fs::path p = base / name;
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }
};

bool nodata_has(const OnboardReport& r, const std::string& needle) {
    for (const auto& s : r.nodata) {
        if (s.find(needle) != std::string::npos) return true;
    }
    return false;
}

const DetectedUnit* find_unit(const OnboardReport& r, const std::string& lang) {
    for (const auto& u : r.units) {
        if (u.language == lang) return &u;
    }
    return nullptr;
}

/* =====================================================================
 * PART A - src/adapter/project_adapter.cpp
 * ===================================================================== */

/* (b analog for the adapter) an absent root is a typed result, never a crash
 * and never a silently-empty success. */
void test_absent_root() {
    Fixture fx;
    const std::string missing = (fx.base / "absent-root").string();

    const OnboardReport rep = cyber::adapter::onboard_project(missing);
    check(!rep.ok, "onboard_project(absent) must not report ok");
    check(nodata_has(rep, "NODATA:root-not-directory"),
          "onboard_project(absent) must carry NODATA:root-not-directory");
    check(!fs::exists(missing), "onboard_project created an absent root");

    const auto init = cyber::adapter::cyber_init_repo(missing);
    check(!init.ok, "cyber_init_repo(absent) must not report ok");
    check(!init.error.empty(), "cyber_init_repo(absent) must carry an error");
    check(!fs::exists(missing), "cyber_init_repo created an absent root");

    /* Characterization note: compute_liveness_detailed(absent) returns an
     * empty report (no typed NODATA field exists in LivenessReport). */
    const auto live = cyber::adapter::compute_liveness_detailed(missing);
    check(live.symbols.empty() && live.total_symbols() == 0,
          "compute_liveness_detailed(absent) must be empty, not invented");
}

/* The generated project.toml and the ABI profile must carry the same quiet
 * hours as the code SSOT (21:00-09:00), never the stale 22:00 window. */
void test_init_repo_quiet_hours() {
    Fixture fx;
    const fs::path root = fx.mkdir("quiet");
    write_text(root / "CMakeLists.txt", "project(quiet CXX)\nadd_library(q q.cpp)\n");
    write_text(root / "q.cpp", "int q() { return 0; }\n");

    const auto init = cyber::adapter::cyber_init_repo(root.string());
    check(init.ok, "cyber_init_repo on a real root failed: " + init.error);
    if (!init.ok) return;

    const std::string toml = read_all(init.project_toml_path);
    check(toml.find("quiet_hours_local = \"21:00-09:00\"") != std::string::npos,
          "generated project.toml carries quiet_hours_local = 21:00-09:00");
    check(toml.find("22:00") == std::string::npos,
          "generated project.toml carries no stale 22:00 quiet hours");
    check(init.profile.quiet_start_hour == 21 && init.profile.quiet_end_hour == 9,
          "ABI profile quiet hours are 21-9");
}

/* (a analog) the non-apply path is read-only: every file's size and mtime is
 * unchanged and no .cyber tree is created. */
void test_onboard_read_only() {
    Fixture fx;
    const fs::path root = fx.mkdir("repo");
    write_text(root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(ro_fixture CXX)\n"
               "add_library(fixture src/core.cpp)\n");
    write_text(root / "src" / "core.cpp", "int add(int a, int b) { return a + b; }\n");
    write_text(root / "include" / "fixture.hpp", "#pragma once\nint add(int, int);\n");
    write_text(root / "README.md", "# read only fixture\n");

    const auto before = snapshot_tree(root);

    const OnboardReport r1 = cyber::adapter::onboard_project(root.string());
    check(r1.ok, "onboard_project on a real root failed");
    const OnboardReport r2 = cyber::adapter::onboard_project(root.string());
    OnboardOptions small;
    small.max_entries = 2;
    const OnboardReport r3 = cyber::adapter::onboard_project(root.string(), small);

    const auto after = snapshot_tree(root);
    check(before == after, "onboard_project(apply=false) changed the project tree");
    check(!fs::exists(root / ".cyber"), "onboard_project wrote .cyber without apply");
    check(r2.profile_sha256 == r1.profile_sha256, "onboard profile is not deterministic");
    check(r3.ok, "bounded onboard failed on a small tree");
}

/* (c analog) the walk honours max_entries and max_depth, so the work per
 * project is bounded regardless of how large the tree is. */
void test_onboard_bounded() {
    Fixture fx;
    const fs::path root = fx.mkdir("wide");
    write_text(root / "CMakeLists.txt", "project(wide CXX)\nadd_library(w src/root.cpp)\n");
    write_text(root / "src" / "root.cpp", "int root_fn() { return 0; }\n");
    for (int i = 0; i < 20; ++i) {
        const std::string d = "sub" + std::to_string(i);
        write_text(root / d / "CMakeLists.txt", "project(sub CXX)\nadd_library(s s.cpp)\n");
        write_text(root / d / "s.cpp", "int s() { return 1; }\n");
    }

    const OnboardReport full = cyber::adapter::onboard_project(root.string());
    check(full.ok && full.units.size() >= 20,
          "unbounded onboard should see the nested units (got " +
              std::to_string(full.units.size()) + ")");

    OnboardOptions capped;
    capped.max_entries = 5;
    const OnboardReport limited = cyber::adapter::onboard_project(root.string(), capped);
    check(limited.ok, "capped onboard failed");
    check(limited.units.size() <= 5,
          "max_entries=5 produced more than 5 units: " + std::to_string(limited.units.size()));
    check(limited.units.size() < full.units.size(),
          "max_entries did not reduce the detected unit count");

    OnboardOptions shallow;
    shallow.max_depth = 0; /* depth 0 disables recursion into any subdirectory */
    const OnboardReport depth1 = cyber::adapter::onboard_project(root.string(), shallow);
    check(depth1.ok, "depth-0 onboard failed");
    bool nested_seen = false;
    for (const auto& u : depth1.units) {
        if (u.path != ".") nested_seen = true;
    }
    check(!nested_seen, "max_depth=0 still descended into nested unit directories");

    OnboardOptions no_bytes;
    no_bytes.max_bytes_read = 0;
    const OnboardReport nob = cyber::adapter::onboard_project(root.string(), no_bytes);
    check(nob.ok, "max_bytes_read=0 onboard failed");
    bool unparsed_reason = false;
    for (const auto& u : nob.units) {
        if (u.reason.find("NODATA") != std::string::npos) unparsed_reason = true;
    }
    check(unparsed_reason, "unread manifests must surface a typed NODATA reason");
}

/* (c analog) two roots never leak into each other's report. */
void test_onboard_project_scoped() {
    Fixture fx;
    const fs::path a = fx.mkdir("root_a");
    const fs::path b = fx.mkdir("root_b");
    write_text(a / "CMakeLists.txt", "project(only_a CXX)\nadd_library(a a.cpp)\n");
    write_text(a / "a.cpp", "int a() { return 0; }\n");
    write_text(b / "Cargo.toml", "[package]\nname = \"only_b\"\nversion = \"0.1.0\"\n");
    write_text(b / "src" / "lib.rs", "pub fn b() -> u8 { 0 }\n");

    const OnboardReport ra = cyber::adapter::onboard_project(a.string());
    const OnboardReport rb = cyber::adapter::onboard_project(b.string());
    check(ra.ok && rb.ok, "scoped onboard failed");

    const std::string ca = fs::weakly_canonical(a).string();
    const std::string cb = fs::weakly_canonical(b).string();
    check(ra.root == ca, "root A is not the canonical A path");
    check(rb.root == cb, "root B is not the canonical B path");

    check(find_unit(ra, "cpp") != nullptr, "root A lost its cpp unit");
    check(find_unit(ra, "rust") == nullptr, "root A saw root B's rust unit");
    check(find_unit(rb, "rust") != nullptr, "root B lost its rust unit");
    check(find_unit(rb, "cpp") == nullptr, "root B saw root A's cpp unit");

    check(ra.profile_toml.find(cb) == std::string::npos, "root A profile leaked root B");
    check(rb.profile_toml.find(ca) == std::string::npos, "root B profile leaked root A");
}

/* (e analog) concurrent adapter calls have no shared mutable state: the
 * results match the sequential ones exactly. */
void test_onboard_concurrent() {
    Fixture fx;
    const fs::path a = fx.mkdir("conc_a");
    const fs::path b = fx.mkdir("conc_b");
    write_text(a / "CMakeLists.txt", "project(conc_a CXX)\n");
    write_text(a / "x.cpp", "int x() { return 0; }\n");
    write_text(b / "Cargo.toml", "[package]\nname = \"conc_b\"\nversion = \"0.1.0\"\n");
    write_text(b / "src" / "lib.rs", "pub fn y() -> u8 { 0 }\n");

    const std::string seq_a = cyber::adapter::onboard_project(a.string()).profile_sha256;
    const std::string seq_b = cyber::adapter::onboard_project(b.string()).profile_sha256;

    std::atomic<int> mismatches{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([&, t] {
            for (int i = 0; i < 4; ++i) {
                const bool use_a = ((t + i) % 2) == 0;
                const std::string got =
                    cyber::adapter::onboard_project((use_a ? a : b).string()).profile_sha256;
                if (got != (use_a ? seq_a : seq_b)) ++mismatches;
            }
        });
    }
    for (auto& th : ts) th.join();
    check(mismatches.load() == 0, "concurrent onboard results diverged from sequential");

    /* Registry reads are guarded by the adapter mutex. */
    const size_t base = cyber::adapter::list_registered_packs().size();
    std::atomic<int> pack_mismatch{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 8; ++t) {
        readers.emplace_back([&] {
            for (int i = 0; i < 100; ++i) {
                if (cyber::adapter::list_registered_packs().size() != base) ++pack_mismatch;
            }
        });
    }
    for (auto& th : readers) th.join();
    check(pack_mismatch.load() == 0, "list_registered_packs changed size under concurrency");
    check(cyber::adapter::universal_frontier_bars().size() >= 8,
          "universal frontier bars should be a stable non-empty set");
}

/* =====================================================================
 * PART A2 - grammar loading & AST ingestion (Plan 01 §2.2 / Plan 04 §2)
 * ===================================================================== */

/* A declared grammar that cannot be resolved is a typed NODATA, never a
 * pretend load.  The ABI-incompatibility and runtime-absent legs share the
 * same fail-closed shape. */
void test_grammar_probe_typed_absence() {
    using cyber::adapter::probe_grammar;

    const auto bogus = probe_grammar("cpp", "libtree-sitter-cyber-lane-does-not-exist.so");
    check(!bogus.grammar_loaded, "a non-existent grammar must not load");
    check(starts_with(bogus.status, "NODATA:"),
          "a missing grammar must be typed NODATA, got: " + bogus.status);
    check(bogus.resolved_so.empty(), "a missing grammar must not report a resolved path");
    check(bogus.symbol == "tree_sitter_cpp", "cpp grammar symbol is not derived");

    const auto unknown = probe_grammar("klingon");
    check(!unknown.grammar_loaded, "an unmapped language must not load a grammar");
    check(unknown.status == "NODATA:no-grammar-mapping:klingon",
          "unmapped language is not typed: " + unknown.status);
    check(starts_with(unknown.lsp_status, "NODATA:"),
          "unmapped language must not be granted LSP: " + unknown.lsp_status);

    /* Explicit diagnostic seam: forced absence still fails closed. */
    setenv("CYBER_TS_DISABLE", "1", 1);
    cyber::adapter::reset_grammar_cache();
    const auto disabled = probe_grammar("cpp");
    unsetenv("CYBER_TS_DISABLE");
    cyber::adapter::reset_grammar_cache();
    check(!disabled.grammar_loaded, "a disabled runtime must not load a grammar");
    check(disabled.status == "NODATA:tree-sitter-disabled",
          "disabled runtime is not typed: " + disabled.status);

    /* CYBER_TS_GRAMMAR_DIR pins the search: a grammar outside it is NODATA,
     * never silently taken from the system loader path. */
    const fs::path empty_dir = fs::temp_directory_path() / "cyber_ts_pinned_empty";
    std::error_code ec;
    fs::create_directories(empty_dir, ec);
    setenv("CYBER_TS_GRAMMAR_DIR", empty_dir.string().c_str(), 1);
    cyber::adapter::reset_grammar_cache();
    const auto pinned = probe_grammar("cpp", "libtree-sitter-cpp-pinned-probe.so");
    unsetenv("CYBER_TS_GRAMMAR_DIR");
    cyber::adapter::reset_grammar_cache();
    check(!pinned.grammar_loaded, "a pinned search path must not load a grammar outside it");
    check(pinned.status == "NODATA:grammar-not-in-pinned-dir:cpp:libtree-sitter-cpp-pinned-probe.so",
          "pinned-dir absence is not typed: " + pinned.status);
}

/* On a host with the runtime/grammar installed the probe reports the real
 * object and ABI version; on a bare host it reports NODATA.  The test asserts
 * the invariant, not the host's luck. */
void test_grammar_probe_installed_or_nodata() {
    using cyber::adapter::probe_grammar;
    const auto cpp = probe_grammar("cpp");
    if (cpp.grammar_loaded) {
        check(cpp.status == "LOADED", "a loaded grammar must say LOADED: " + cpp.status);
        check(!cpp.resolved_so.empty(), "a loaded grammar must name the object it loaded");
        check(!cpp.runtime_so.empty(), "a loaded grammar must name the runtime");
        check(cpp.language_version >= 13, "language ABI version is below the supported floor");
        check(cpp.lsp_status == "AVAILABLE" || starts_with(cpp.lsp_status, "NODATA:"),
              "LSP status is neither evidence nor NODATA: " + cpp.lsp_status);
    } else {
        check(starts_with(cpp.status, "NODATA:"),
              "an unloaded grammar must be typed NODATA: " + cpp.status);
    }
}

void test_ast_ingest_dispatch() {
    using cyber::adapter::ingest_source_ast;

    const std::string src = "int add(int a, int b) { return a + b; }\n";
    const auto ev = ingest_source_ast(".", "src/add.cpp", "cpp", src);
    check(ev.parse_status == "PARSED", "a real C++ source did not parse: " + ev.parse_status);
    check(ev.engine == "tree-sitter" || ev.engine == "native-lexer",
          "unknown AST engine: " + ev.engine);
    if (ev.engine == "tree-sitter") {
        check(ev.grammar_status == "LOADED", "tree-sitter ran without a LOADED grammar");
        check(ev.node_count > 0, "tree-sitter produced a tree with no nodes");
        check(!ev.root_type.empty(), "tree-sitter root node type is missing");
    } else {
        check(starts_with(ev.grammar_status, "NODATA:"),
              "the native fallback must keep the grammar NODATA: " + ev.grammar_status);
        check(ev.native_symbols > 0, "the native fallback produced no symbols");
    }

    /* Forced absence: safe fallback, typed grammar NODATA preserved. */
    setenv("CYBER_TS_DISABLE", "1", 1);
    cyber::adapter::reset_grammar_cache();
    const auto forced = ingest_source_ast(".", "src/add.cpp", "cpp", src);
    unsetenv("CYBER_TS_DISABLE");
    cyber::adapter::reset_grammar_cache();
    check(forced.engine == "native-lexer", "forced absence did not fall back to the native lexer");
    check(forced.grammar_status == "NODATA:tree-sitter-disabled",
          "forced absence lost its typed reason: " + forced.grammar_status);
    check(forced.parse_status == "PARSED", "the native fallback did not parse the file");
    check(forced.native_symbols > 0, "the native fallback produced no symbols");

    /* Binary input never becomes an AST (Plan 01 §2.2). */
    const std::string binary("abc\0def", 7);
    const auto bin = ingest_source_ast(".", "x.bin", "cpp", binary);
    check(bin.parse_status == "NODATA:binary-input",
          "binary input was not typed NODATA: " + bin.parse_status);
    check(bin.node_count == 0 && bin.native_symbols == 0,
          "binary input produced fabricated AST evidence");

    /* Empty input is typed, not a fake success. */
    const auto empty = ingest_source_ast(".", "empty.cpp", "cpp", "");
    check(empty.parse_status == "NODATA:empty-input",
          "empty input was not typed NODATA: " + empty.parse_status);
}

void test_onboard_ast_evidence() {
    Fixture fx;
    const fs::path root = fx.mkdir("ast_evidence");
    write_text(root / "CMakeLists.txt", "project(ast_evidence CXX)\nadd_library(a src/a.cpp)\n");
    write_text(root / "src" / "a.cpp", "int add(int a, int b) { return a + b; }\n");
    write_text(root / "src" / "b.rs", "pub fn id(x: u8) -> u8 { x }\n");

    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    check(r.ok, "onboard failed on the AST fixture");
    check(!r.grammars.empty(), "onboard emitted no grammar rows");
    bool cpp_row = false;
    for (const auto& g : r.grammars) {
        check(g.status == "LOADED" || starts_with(g.status, "NODATA:"),
              "grammar row is neither evidence nor NODATA: " + g.lang_id + "=" + g.status);
        check(g.lsp_status == "AVAILABLE" || starts_with(g.lsp_status, "NODATA:"),
              "LSP row is neither evidence nor NODATA: " + g.lsp_status);
        if (g.lang_id == "cpp") cpp_row = true;
    }
    check(cpp_row, "no cpp grammar row");
    check(!r.ast_evidence.empty(), "onboard ingested no source file");
    for (const auto& e : r.ast_evidence) {
        check(e.parse_status == "PARSED" || starts_with(e.parse_status, "NODATA:"),
              "AST row is neither evidence nor NODATA: " + e.parse_status);
        check(e.engine == "tree-sitter" || e.engine == "native-lexer",
              "AST row names an unknown engine: " + e.engine);
        if (e.engine == "native-lexer" && e.grammar_status == "LOADED") {
            check(!e.dispatch_note.empty(),
                  "a loaded grammar that failed to parse must record why");
        }
    }
    check(r.profile_toml.find("[[ast.grammar]]") != std::string::npos,
          "profile lacks grammar rows");
    check(r.profile_toml.find("[[ast.file]]") != std::string::npos,
          "profile lacks AST file rows");
    check(r.profile_sha256 == cyber::core::sha256_hex(r.profile_toml),
          "AST profile SHA does not match its own text");
    check(r.ast_files_parsed ==
              static_cast<uint32_t>(std::count_if(r.ast_evidence.begin(), r.ast_evidence.end(),
                                                 [](const auto& e) {
                                                     return e.parse_status == "PARSED";
                                                 })),
          "ast_files_parsed disagrees with the evidence rows");

    const OnboardReport r2 = cyber::adapter::onboard_project(root.string());
    check(r2.profile_sha256 == r.profile_sha256,
          "AST evidence made the profile non-deterministic");
}

/* The init path is the production caller of onboarding: no dead API. */
void test_init_repo_runs_onboarding() {
    Fixture fx;
    const fs::path root = fx.mkdir("init_onboard");
    write_text(root / "CMakeLists.txt", "project(init_onboard CXX)\nadd_library(io src/io.cpp)\n");
    write_text(root / "src" / "io.cpp", "int io() { return 0; }\n");

    const auto init = cyber::adapter::cyber_init_repo(root.string());
    check(init.ok, "cyber_init_repo failed: " + init.error);
    check(fs::exists(root / ".cyber" / "onboard.toml"),
          "cyber init did not run onboard_project (no .cyber/onboard.toml)");
    check(fs::exists(root / ".cyber" / "onboard_goals.txt"),
          "cyber init did not persist the onboarding goal seeds");
    check(init.onboard_units >= 1, "the init path reported no onboarded unit");
    check(init.onboard_profile_sha256.size() == 64,
          "the init path did not carry the onboarding profile SHA");
    check(init.ast_files_parsed >= 1, "the init path ingested no source file");
    for (const auto& s : init.ast_nodata) {
        check(starts_with(s, "NODATA:"), "init AST NODATA is not typed: " + s);
    }
    if (cyber::adapter::probe_grammar("cpp").grammar_loaded) {
        check(init.grammars_loaded >= 1, "the cpp grammar is installed but init loaded none");
    }
    const std::string onboard_toml = read_all(root / ".cyber" / "onboard.toml");
    check(onboard_toml.find("[[ast.grammar]]") != std::string::npos,
          "the applied onboarding profile lacks grammar evidence");
    check(fs::exists(root / ".cyber" / "kg.db"),
          "cyber init did not persist the onboarding KG to .cyber/kg.db");
    check(init.ast_kg_persisted_nodes > 0 && init.ast_kg_persisted_nodes == init.ast_kg_nodes,
          "cyber init did not report persisted KG nodes");
    check(init.ast_kg_sha256.size() == 64,
          "cyber init persisted KG has no canonical digest");
}

/* Language ids drive grammar selection; a non-source path has no id. */
void test_lang_id_for_path() {
    using cyber::adapter::lang_id_for_path;
    check(lang_id_for_path("src/a.cpp") == "cpp", "cpp path is not mapped");
    check(lang_id_for_path("src/a.rs") == "rust", "rust path is not mapped");
    check(lang_id_for_path("pkg.py") == "python", "python path is not mapped");
    check(lang_id_for_path("a.cs") == "csharp", "csharp path is not mapped");
    check(lang_id_for_path("main.go") == "go", "go path is not mapped");
    check(lang_id_for_path("web.ts") == "ts", "ts path is not mapped");
    check(lang_id_for_path("README.md").empty(), "a non-source path was given a language id");
    check(lang_id_for_path("data.bin").empty(), "a binary path was given a language id");
}

/* =====================================================================
 * PART B - read-only project-memory projection (cyber::memory::MemoryQuery)
 * ===================================================================== */

/* ---------------------------------------------------------- sqlite helpers */

sqlite3* create_db(const fs::path& p) {
    sqlite3* h = nullptr;
    const int rc = SqliteApi::get().open_v2(p.string().c_str(), &h,
                                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        std::cerr << "cannot create fixture " << p << "\n";
        std::exit(2);
    }
    return h;
}

void close_db(sqlite3* db) {
    if (db != nullptr) SqliteApi::get().close_v2(db);
}

void exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (SqliteApi::get().exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "fixture sql failed: " << (err != nullptr ? err : "?") << "\n";
        if (err != nullptr) SqliteApi::get().free(err);
        std::exit(2);
    }
}

std::string lit(const std::string& s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

const char* kA = "/work/projectA";
const char* kB = "/work/projectB";

void make_records_schema(sqlite3* db) {
    exec(db,
         "CREATE TABLE records(project_root TEXT NOT NULL, source TEXT NOT NULL, "
         "session_id TEXT NOT NULL, role TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'message', "
         "ts_ms INTEGER NOT NULL, text TEXT NOT NULL, sha256 TEXT PRIMARY KEY);");
    exec(db,
         "CREATE TABLE projects(project_root TEXT PRIMARY KEY, records INTEGER NOT NULL, "
         "first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL);");
}

void insert_row(sqlite3* db, const std::string& proj, const std::string& src,
                const std::string& ses, const std::string& role, int64_t ts,
                const std::string& text, const std::string& sha) {
    exec(db, "INSERT INTO records(project_root,source,session_id,role,ts_ms,text,sha256) "
             "VALUES(" +
                 lit(proj) + "," + lit(src) + "," + lit(ses) + "," + lit(role) + "," +
                 std::to_string(ts) + "," + lit(text) + "," + lit(sha) + ");");
}

/* Small fixture: A has 3 rows, B has 2. */
void make_base_store(const fs::path& p) {
    sqlite3* db = create_db(p);
    make_records_schema(db);
    insert_row(db, kA, "opencode", "s1", "user", 1000, "alpha build widget", "a1");
    insert_row(db, kA, "opencode", "s1", "assistant", 2000, "beta about widget", "a2");
    insert_row(db, kA, "codex", "s2", "user", 3000, "gamma final widget", "a3");
    insert_row(db, kB, "opencode", "s9", "user", 4000, "other project row", "b1");
    insert_row(db, kB, "opencode", "s9", "assistant", 5000, "other answer", "b2");
    exec(db, "INSERT INTO projects VALUES(" + lit(kA) + ",3,1000,3000);");
    exec(db, "INSERT INTO projects VALUES(" + lit(kB) + ",2,4000,5000);");
    close_db(db);
}

/* Large fixture: many A rows, few B rows. */
void make_bulk_store(const fs::path& p, int a_rows) {
    sqlite3* db = create_db(p);
    make_records_schema(db);
    exec(db, "BEGIN;");
    for (int i = 0; i < a_rows; ++i) {
        insert_row(db, kA, "opencode", "s1", (i % 2) ? "assistant" : "user", 1000 + i,
                   "bulk row " + std::to_string(i), "a" + std::to_string(i));
    }
    for (int i = 0; i < 10; ++i) {
        insert_row(db, kB, "opencode", "s9", "user", 100000 + i,
                   "bulk B row " + std::to_string(i), "b" + std::to_string(i));
    }
    exec(db, "COMMIT;");
    close_db(db);
}

std::string join_rows(const std::vector<MemoryRecord>& rows) {
    std::string out;
    for (const auto& r : rows) {
        out += r.project_root + "|" + r.source + "|" + r.session_id + "|" + r.role + "|" +
               r.kind + "|" + std::to_string(r.ts_ms) + "|" + r.text + "\n";
    }
    return out;
}

/* (a) exact rows + read-only invariance of the DB and its sidecars. */
void test_projection_readonly(const fs::path& dir) {
    const fs::path db = dir / "project_memory.db";
    make_base_store(db);

    const FileState before = stat_file(db);
    const bool wal_before  = fs::exists(db.string() + "-wal");
    const bool shm_before  = fs::exists(db.string() + "-shm");

    {
        MemoryQuery q;
        std::string err;
        check(q.open(db.string(), &err), "open(read-only) failed: " + err);
        check(err.empty(), "open left a stale error");

        MemoryFilter f;
        f.project = kA;
        f.limit   = 10;
        const auto rows = q.query(f, &err);
        check(err.empty(), "scoped query error: " + err);
        check(rows.size() == 3, "expected exactly 3 rows for project A, got " +
                                   std::to_string(rows.size()));
        if (rows.size() == 3) {
            check(rows[0].text == "gamma final widget", "newest row first (ts desc)");
            check(rows[1].text == "beta about widget", "second row");
            check(rows[2].text == "alpha build widget", "oldest row last");
            check(rows[0].ts_ms == 3000 && rows[1].ts_ms == 2000 && rows[2].ts_ms == 1000,
                  "exact ts_ms projection");
            check(rows[0].project_root == kA && rows[1].project_root == kA &&
                      rows[2].project_root == kA,
                  "every row is project-scoped to A");
            check(rows[0].kind == "message", "legacy rows project as kind=message");
        }

        /* Exercise every reader before the handle is closed. */
        MemoryFilter all;
        all.limit = 100;
        (void)q.query(all, &err);
        (void)q.projects(&err);
        (void)q.per_source(&err);
        std::string summary;
        (void)q.project_summary(kA, &summary, &err);
        (void)q.fts_search("widget", 5, &err);
    }

    const FileState after = stat_file(db);
    check(before == after, "read-only projection changed the DB size/mtime/content");
    check(wal_before == fs::exists(db.string() + "-wal"),
          "read-only projection changed -wal presence");
    check(shm_before == fs::exists(db.string() + "-shm"),
          "read-only projection changed -shm presence");

    /* WAL with a live writer: the sidecars exist.  Measure honestly whether a
     * read-only projection perturbs them. */
    sqlite3* writer = create_db(db);
    exec(writer, "PRAGMA journal_mode=WAL;");
    insert_row(writer, kA, "opencode", "s3", "user", 6000, "wal row", "a4");
    const fs::path wal = fs::path(db.string() + "-wal");
    const fs::path shm = fs::path(db.string() + "-shm");
    const bool have_wal = fs::exists(wal);
    const bool have_shm = fs::exists(shm);
    const FileState db0 = stat_file(db);
    const FileState wal0 = have_wal ? stat_file(wal) : FileState{};
    const FileState shm0 = have_shm ? stat_file(shm) : FileState{};

    {
        MemoryQuery wq;
        std::string werr;
        const bool opened = wq.open(db.string(), &werr);
        check(opened, "read-only open of a live WAL store failed: " + werr);
        if (opened) {
            MemoryFilter wf;
            wf.project = kA;
            wf.limit   = 10;
            (void)wq.query(wf, &werr);
        }
    }

    const FileState db1 = stat_file(db);
    const FileState wal1 = have_wal ? stat_file(wal) : FileState{};
    const FileState shm1 = have_shm ? stat_file(shm) : FileState{};
    /* Required invariant: size and mtime of DB, -wal and -shm are unchanged. */
    check(db0.size == db1.size && db0.mtime == db1.mtime,
          "read-only WAL projection changed the DB size/mtime");
    check(wal0.size == wal1.size && wal0.mtime == wal1.mtime,
          "read-only WAL projection changed -wal size/mtime");
    check(shm0.size == shm1.size && shm0.mtime == shm1.mtime,
          "read-only WAL projection changed -shm size/mtime");
    /* Content: the DB and -wal must be byte-identical.  -shm holds reader
     * marks; an mmap write there does not bump mtime, so report it honestly. */
    check(db0.digest == db1.digest, "read-only WAL projection changed DB content");
    check(wal0.digest == wal1.digest, "read-only WAL projection changed -wal content");
    if (shm0.digest != shm1.digest) {
        std::cerr << "[NOTE] -shm content changed under a read-only WAL projection "
                     "(size/mtime unchanged; SQLite reader marks)\n";
    }
    std::cout << "WAL sidecars: db "
              << (db0 == db1 ? "unchanged" : "CHANGED") << ", wal "
              << (wal0 == wal1 ? "unchanged" : "CHANGED") << ", shm size/mtime "
              << ((shm0.size == shm1.size && shm0.mtime == shm1.mtime) ? "unchanged"
                                                                       : "CHANGED")
              << " content " << (shm0.digest == shm1.digest ? "unchanged" : "changed")
              << "\n";
    close_db(writer);
}

/* (b) absent / corrupt / schema-less stores are typed NODATA, never a crash
 * and never an empty success. */
void test_projection_absence(const fs::path& dir) {
    MemoryQuery q;
    std::string err;

    const fs::path absent = dir / "no_such_project_memory.db";
    check(!q.open(absent.string(), &err), "open(absent) must fail");
    check(err == "NODATA:db-absent", "absent store must be NODATA:db-absent, got: " + err);
    check(!fs::exists(absent), "a read created the absent store");

    check(!q.open("", &err), "open(empty path) must fail");
    check(starts_with(err, "NODATA:"), "empty path must be typed NODATA");

    /* Garbage bytes: either the open or the first read must be typed NODATA.
     * The blob is built from the literal's MEASURED size and then padded: an
     * explicit std::string(literal, N) with N > strlen(literal) reads past the
     * end of the string-literal global (ASan: global-buffer-overflow). */
    const auto garbage_bytes = [](size_t n) {
        std::string s = "this is not a sqlite database at all........";
        if (s.size() < n) s.resize(n, '.');
        return s.substr(0, n);
    };
    const fs::path corrupt = dir / "corrupt.db";
    const std::string garbage = garbage_bytes(64);
    check(garbage.size() == 64, "corrupt fixture must be exactly 64 bytes");
    write_text(corrupt, garbage);
    MemoryQuery cq;
    std::string cerr;
    const bool copened = cq.open(corrupt.string(), &cerr);
    if (copened) {
        MemoryFilter f;
        (void)cq.query(f, &cerr);
    }
    check(!copened || starts_with(cerr, "NODATA:"),
          "corrupt store must be typed NODATA, got: " + cerr);

    /* Boundary sweep: every truncation of the garbage blob (empty, short of a
     * SQLite header, exactly 16, the literal's own 44/45, 64 and one past) must
     * be a typed NODATA - never a crash and never an empty success.  This also
     * pins the fixture length arithmetic: building these blobs from a guessed
     * length larger than the literal is the out-of-bounds read ASan catches. */
    for (const size_t n : {size_t{0}, size_t{1}, size_t{15}, size_t{16},
                           size_t{44}, size_t{45}, size_t{64}, size_t{65}}) {
        const fs::path p = dir / ("corrupt_" + std::to_string(n) + ".db");
        write_text(p, garbage_bytes(n));
        MemoryQuery gq;
        std::string gerr;
        const bool gopened = gq.open(p.string(), &gerr);
        if (gopened) {
            MemoryFilter gf;
            (void)gq.query(gf, &gerr);
        }
        check(!gopened || starts_with(gerr, "NODATA:"),
              "corrupt store of " + std::to_string(n) + " bytes must be typed NODATA, got: " + gerr);
    }

    /* A valid but empty SQLite file has no records table: typed NODATA. */
    const fs::path empty_db = dir / "empty.db";
    { sqlite3* h = create_db(empty_db); close_db(h); }
    MemoryQuery eq;
    check(eq.open(empty_db.string(), &err), "open(empty sqlite) failed: " + err);
    MemoryFilter f;
    const auto rows = eq.query(f, &err);
    check(rows.empty(), "schema-less store returned rows");
    check(starts_with(err, "NODATA:records-table-missing"),
          "schema-less store must be NODATA:records-table-missing, got: " + err);
}

/* (c) the LIMIT is clamped and project scoping holds with a huge limit. */
void test_projection_bounded(const fs::path& dir) {
    const fs::path db = dir / "bulk_memory.db";
    make_bulk_store(db, 3000);

    MemoryQuery q;
    std::string err;
    check(q.open(db.string(), &err), "open(bulk) failed: " + err);

    MemoryFilter huge;
    huge.project = kA;
    huge.limit   = 1000000; /* far above the hard cap */
    const auto rows = q.query(huge, &err);
    check(err.empty(), "huge-limit query error: " + err);
    check(rows.size() == MemoryQuery::kMaxLimit,
          "huge limit must clamp to kMaxLimit=" + std::to_string(MemoryQuery::kMaxLimit) +
              ", got " + std::to_string(rows.size()));
    bool all_a = true;
    for (const auto& r : rows) all_a = all_a && r.project_root == kA;
    check(all_a, "project A query returned a row from another project");

    MemoryFilter zero;
    zero.project = kA;
    zero.limit   = 0;
    check(q.query(zero, &err).size() == 100, "limit=0 must default to 100");

    MemoryFilter seven;
    seven.project = kA;
    seven.limit   = 7;
    check(q.query(seven, &err).size() == 7, "limit=7 must return 7 rows");

    MemoryFilter b;
    b.project = kB;
    b.limit   = 1000000;
    const auto brows = q.query(b, &err);
    check(brows.size() == 10, "project B must have exactly 10 rows, got " +
                                 std::to_string(brows.size()));
    bool all_b = true;
    for (const auto& r : brows) all_b = all_b && r.project_root == kB;
    check(all_b, "project B query returned a row from another project");

    MemoryFilter other;
    other.project = "/work/not-present";
    other.limit   = 1000;
    check(q.query(other, &err).empty(), "unknown project must return no rows");
    check(err.empty(), "unknown project is an empty set, not a read error");

    /* Scoped text search stays scoped too. */
    MemoryFilter txt;
    txt.project       = kB;
    txt.text_contains = "bulk row"; /* only A rows contain this */
    txt.limit         = 1000;
    check(q.query(txt, &err).empty(), "project scoping failed for a text filter");

    std::cout << "bounded projection: huge limit -> " << rows.size() << " rows (cap "
              << MemoryQuery::kMaxLimit << "), B rows -> " << brows.size() << "\n";
}

/* (d) the projection adapter exposes no checksum.  A one-byte tamper of a
 * stored row is returned verbatim, which is exactly why the ledger is
 * NODATA:no-checksum-in-adapter. */
void test_projection_tamper(const fs::path& dir) {
    const fs::path db = dir / "tamper.db";
    {
        sqlite3* h = create_db(db);
        make_records_schema(h);
        insert_row(h, kA, "opencode", "s1", "user", 1000, "TAMPER-MARKER-0123456789", "t1");
        close_db(h);
    }

    std::string bytes = read_all(db);
    const std::string marker = "TAMPER-MARKER-0123456789";
    const size_t at = bytes.find(marker);
    check(at != std::string::npos, "marker text not found in the stored page");
    if (at != std::string::npos) {
        bytes[at + marker.size() - 1] = 'X'; /* exactly one byte */
        std::ofstream out(db, std::ios::binary | std::ios::trunc);
        out << bytes;
    }

    MemoryQuery q;
    std::string err;
    const bool opened = q.open(db.string(), &err);
    check(opened, "open(tampered) failed: " + err);
    if (opened) {
        MemoryFilter f;
        f.project = kA;
        const auto rows = q.query(f, &err);
        check(err.empty(), "a tampered row must not be reported as a read error");
        check(rows.size() == 1, "tampered store should still project one row");
        if (rows.size() == 1) {
            check(rows[0].text == "TAMPER-MARKER-012345678X",
                  "expected the tampered text verbatim, got: " + rows[0].text);
            check(rows[0].text != marker,
                  "the adapter detected the tamper (unexpected: no checksum exists)");
        }
    }
    std::cout << "NODATA:no-checksum-in-adapter (1-byte tamper silently projected)\n";
}

/* (e) two independent read-only handles from two threads agree exactly. */
void test_projection_concurrent(const fs::path& dir) {
    const fs::path db = dir / "conc_memory.db";
    make_bulk_store(db, 500);

    MemoryQuery q1;
    MemoryQuery q2;
    std::string e1;
    std::string e2;
    check(q1.open(db.string(), &e1), "q1 open failed: " + e1);
    check(q2.open(db.string(), &e2), "q2 open failed: " + e2);

    std::string seq;
    {
        MemoryFilter f;
        f.project = kA;
        f.limit   = 50;
        seq = join_rows(q1.query(f, &e1));
        check(!seq.empty(), "sequential projection was empty");
    }

    std::string out1;
    std::string out2;
    std::thread t1([&] {
        std::string err;
        for (int i = 0; i < 50; ++i) {
            MemoryFilter f;
            f.project = kA;
            f.limit   = 50;
            const std::string r = join_rows(q1.query(f, &err));
            if (i == 0) out1 = r;
            if (r != out1) out1 = "DIVERGED";
        }
    });
    std::thread t2([&] {
        std::string err;
        for (int i = 0; i < 50; ++i) {
            MemoryFilter f;
            f.project = kA;
            f.limit   = 50;
            const std::string r = join_rows(q2.query(f, &err));
            if (i == 0) out2 = r;
            if (r != out2) out2 = "DIVERGED";
        }
    });
    t1.join();
    t2.join();

    check(out1 == seq, "handle 1 diverged from the sequential projection");
    check(out2 == seq, "handle 2 diverged from the sequential projection");
    check(out1 == out2, "the two concurrent handles disagreed");
}

} // namespace

/* Mock LSP server used by the session-probe tests: the test binary re-execs
 * itself with --mock-lsp-server and speaks Content-Length framed JSON-RPC on
 * stdio, so the probe exercises a real fork/exec/handshake - not a stub. */
namespace {

void mock_lsp_send(const std::string& json) {
    const std::string msg =
        "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + json;
    size_t off = 0;
    while (off < msg.size()) {
        const ssize_t n = ::write(1, msg.data() + off, msg.size() - off);
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

int run_mock_lsp_server(bool broken) {
    if (broken) return 3;
    std::string buf;
    char chunk[4096];
    for (;;) {
        size_t header_end = buf.find("\r\n\r\n");
        while (header_end == std::string::npos) {
            const ssize_t n = ::read(0, chunk, sizeof chunk);
            if (n <= 0) return 0;
            buf.append(chunk, static_cast<size_t>(n));
            header_end = buf.find("\r\n\r\n");
        }
        const std::string header = buf.substr(0, header_end);
        buf.erase(0, header_end + 4);
        const size_t cl = header.find("Content-Length:");
        if (cl == std::string::npos) return 1;
        const size_t len = std::strtoul(header.c_str() + cl + 15, nullptr, 10);
        while (buf.size() < len) {
            const ssize_t n = ::read(0, chunk, sizeof chunk);
            if (n <= 0) return 0;
            buf.append(chunk, static_cast<size_t>(n));
        }
        const std::string body = buf.substr(0, len);
        buf.erase(0, len);

        const size_t mp = body.find("\"method\"");
        if (mp == std::string::npos) continue;
        const size_t colon = body.find(':', mp);
        const size_t q1 = body.find('"', colon);
        const size_t q2 = body.find('"', q1 + 1);
        if (colon == std::string::npos || q1 == std::string::npos || q2 == std::string::npos) {
            continue;
        }
        const std::string method = body.substr(q1 + 1, q2 - q1 - 1);

        std::string id = "1";
        const size_t idp = body.find("\"id\":");
        if (idp != std::string::npos) {
            size_t i = idp + 5;
            while (i < body.size() && body[i] == ' ') ++i;
            size_t j = i;
            while (j < body.size() &&
                   (std::isdigit(static_cast<unsigned char>(body[j])) || body[j] == '-')) {
                ++j;
            }
            if (j > i) id = body.substr(i, j - i);
        }

        if (method == "initialize") {
            mock_lsp_send("{\"jsonrpc\":\"2.0\",\"id\":" + id +
                          ",\"result\":{\"capabilities\":{\"hoverProvider\":true,"
                          "\"documentSymbolProvider\":true,\"definitionProvider\":true}}}");
        } else if (method == "textDocument/documentSymbol") {
            mock_lsp_send(
                "{\"jsonrpc\":\"2.0\",\"id\":" + id +
                ",\"result\":[{\"name\":\"l_fn\",\"kind\":12,"
                "\"range\":{\"start\":{\"line\":0,\"character\":0},"
                "\"end\":{\"line\":0,\"character\":24}},"
                "\"selectionRange\":{\"start\":{\"line\":0,\"character\":4},"
                "\"end\":{\"line\":0,\"character\":8}}}]}");
        } else if (method == "textDocument/definition") {
            mock_lsp_send(
                "{\"jsonrpc\":\"2.0\",\"id\":" + id +
                ",\"result\":[{\"uri\":\"file:///proj/l.cpp\","
                "\"range\":{\"start\":{\"line\":0,\"character\":4},"
                "\"end\":{\"line\":0,\"character\":8}}}]}");
        } else if (method == "textDocument/hover") {
            mock_lsp_send(
                "{\"jsonrpc\":\"2.0\",\"id\":" + id +
                ",\"result\":{\"contents\":{\"kind\":\"markdown\","
                "\"value\":\"int l_fn()\"},"
                "\"range\":{\"start\":{\"line\":0,\"character\":4},"
                "\"end\":{\"line\":0,\"character\":8}}}}");
        } else if (method == "shutdown") {
            mock_lsp_send("{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":null}");
        } else if (method == "exit") {
            return 0;
        }
    }
}

std::string self_exe() {
    std::error_code ec;
    const fs::path p = fs::canonical("/proc/self/exe", ec);
    return ec ? std::string{} : p.string();
}

/* Real Tree-sitter parse -> KG mapping against the native fallback control. */
void test_ast_kg_mapping() {
    using cyber::adapter::ingest_source_to_kg;
    using cyber::adapter::reset_grammar_cache;

    const std::string src =
        "#include <vector>\n"
        "namespace demo {\n"
        "struct Point { int x; int y; };\n"
        "int add(int a, int b) { return a + b; }\n"
        "int use() { return add(1, 2); }\n"
        "}\n";

    cyber::kg::HyperKG kg;
    const auto ev = ingest_source_to_kg(kg, "plan04_repo", "src/math.cpp", "cpp", src);
    std::cout << "ast_kg: engine=" << ev.engine << " parser_source=" << ev.parser_source
              << " symbols=" << ev.symbols << " edges=" << ev.edges
              << " imports=" << ev.imports << " calls=" << ev.calls
              << " kg_nodes=" << ev.kg_nodes << " kg_edges=" << ev.kg_edges
              << " asserted_edges=" << ev.asserted_edges
              << " extraction_sha256=" << ev.extraction_sha256 << "\n";
    check(ev.status == "MAPPED", "AST->KG mapping failed: " + ev.status);
    check(ev.symbols >= 3, "expected >=3 extracted symbols, got " + std::to_string(ev.symbols));
    check(ev.calls >= 1, "expected >=1 call edge, got " + std::to_string(ev.calls));
    check(ev.imports >= 1, "expected >=1 import/include edge, got " +
                              std::to_string(ev.imports));
    check(ev.kg_nodes >= 4, "expected >=4 KG nodes, got " + std::to_string(ev.kg_nodes));
    check(ev.extraction_sha256.size() == 64, "extraction digest is not SHA-256");
    check(kg.find_by_qname("demo::add").has_value(), "demo::add missing from the KG");
    check(kg.find_by_qname("demo::Point").has_value(), "demo::Point missing from the KG");

    bool calls_edge = false;
    bool includes_edge = false;
    for (const auto& e : kg.edges()) {
        if (e.src >= kg.nodes().size() || e.dst >= kg.nodes().size()) continue;
        const std::string s = kg.node(e.src).qname;
        const std::string d = kg.node(e.dst).qname;
        if (e.relation_name == "calls" && s == "demo::use" && d == "demo::add") {
            calls_edge = true;
            if (ev.engine == "tree-sitter") {
                check(e.assertion.producer == "treesitter",
                      "tree-sitter edge lost its provenance: " + e.assertion.producer);
                check(e.assertion.confidence == 0xB000,
                      "resolved call should carry the name-resolved confidence");
                check(e.assertion.evidence_sha256.size() == 64,
                      "tree-sitter edge has no content-addressed evidence");
                check(e.assertion.generation >= 1,
                      "tree-sitter edge is not generation-stamped");
            }
        }
        if (e.relation_name == "includes") includes_edge = true;
    }
    check(calls_edge, "no demo::use -> demo::add calls edge in the KG");
    if (ev.engine == "tree-sitter") {
        check(includes_edge, "no include edge in the KG");
    } else {
        check(ev.parser_source == "native_recursive_descent_v2",
              "native evidence names no provenance: " + ev.parser_source);
    }

    /* Stable IDs: an unrelated edit must not change a symbol's CID. */
    cyber::kg::HyperKG kg2;
    const auto ev2 =
        ingest_source_to_kg(kg2, "plan04_repo", "src/math.cpp", "cpp", "// note\n" + src);
    check(ev2.status == "MAPPED", "AST->KG mapping failed after an edit: " + ev2.status);
    const auto a1 = kg.find_by_qname("demo::add");
    const auto a2 = kg2.find_by_qname("demo::add");
    check(a1.has_value() && a2.has_value(), "demo::add vanished after an unrelated edit");
    if (a1 && a2) {
        check(kg.node(*a1).cid == kg2.node(*a2).cid,
              "symbol CID changed across an unrelated edit");
    }

    /* Matched control: force the native fallback on the same source. */
    setenv("CYBER_TS_DISABLE", "1", 1);
    reset_grammar_cache();
    cyber::kg::HyperKG kg_native;
    const auto evn =
        ingest_source_to_kg(kg_native, "plan04_repo", "src/math.cpp", "cpp", src);
    unsetenv("CYBER_TS_DISABLE");
    reset_grammar_cache();
    check(evn.status == "MAPPED", "native control failed: " + evn.status);
    check(evn.engine == "native-lexer", "forced absence did not use the native lexer");
    uint32_t common = 0;
    for (const auto& n : kg_native.nodes()) {
        if (n.kind == "file") continue;
        if (kg.find_by_qname(n.qname).has_value()) ++common;
    }
    check(common >= 3, "tree-sitter and native control share only " +
                           std::to_string(common) + " qnames");
    std::cout << "matched_control: common_qnames=" << common
              << " tree_sitter_engine=" << (ev.engine == "tree-sitter" ? 1 : 0)
              << " native_engine=" << (evn.engine == "native-lexer" ? 1 : 0) << "\n";
}

/* ABI cut-wire: ParseResult (with its vector<ExtractedEdge>) crosses the
 * library boundary by value.  The caller must be able to copy, move and
 * destroy it without corrupting the heap - the 2026-12-23 `cyber self-check`
 * SIGSEGV was a mixed-layout destruction in ~ExtractedEdge. */
void test_parse_result_abi_canary() {
    using namespace cyber::kg;
    AstIngestor ingestor;
    for (int i = 0; i < 64; ++i) {
        ParseResult pr = ingestor.parse_file(
            "abi_repo", "src/abi.cpp",
            "namespace abi { struct S { int x; }; int f(int a) { return g(a); } }\n");
        check(!pr.symbols.empty(), "ABI canary parse produced no symbols");
        ParseResult copy = pr;
        ParseResult moved = std::move(copy);
        pr.edges.clear();
        check(moved.parser_source == pr.parser_source,
              "ABI canary move lost the parser source");
        check(moved.symbols.size() == pr.symbols.size(),
              "ABI canary copy lost symbols");
    }
}

/* Incremental reparse: ts_tree_edit + parse against the old tree + changed
 * ranges, or an honestly labelled native full reparse. */
void test_ast_incremental_reparse() {
    using cyber::adapter::reparse_source_ast;

    const std::string old_src =
        "int add(int a, int b) { return a + b; }\n"
        "int other() { return 7; }\n";
    const std::string inserted = "int extra() { return 1; }\n";
    const size_t pos = old_src.find("int other");
    check(pos != std::string::npos, "fixture lost its edit site");
    std::string new_src = old_src;
    new_src.insert(pos, inserted);

    const auto ev = reparse_source_ast(".", "src/inc.cpp", "cpp", old_src, new_src,
                                       static_cast<uint32_t>(pos), 0,
                                       static_cast<uint32_t>(inserted.size()));
    std::cout << "reparse: engine=" << ev.engine << " mode=" << ev.mode
              << " status=" << ev.status << " changed_ranges=" << ev.changed_ranges
              << " changed_bytes=" << ev.changed_bytes << " total_bytes=" << ev.total_bytes
              << " nodes_before=" << ev.nodes_before << " nodes_after=" << ev.nodes_after
              << "\n";
    check(ev.status == "PARSED", "incremental reparse failed: " + ev.status);
    if (ev.engine == "tree-sitter") {
        check(ev.incremental, "tree-sitter reparse was not marked incremental");
        check(ev.mode == "incremental", "tree-sitter reparse mode: " + ev.mode);
        check(ev.changed_ranges >= 1, "incremental reparse reported no changed range");
        check(ev.changed_bytes > 0 && ev.changed_bytes < ev.total_bytes,
              "incremental reparse reported the whole file changed (" +
                  std::to_string(ev.changed_bytes) + " of " +
                  std::to_string(ev.total_bytes) + " bytes)");
        check(ev.nodes_before > 0 && ev.nodes_after > 0,
              "incremental reparse lost its node counts");
    } else {
        check(ev.engine == "native-lexer", "unknown reparse engine: " + ev.engine);
        check(ev.mode == "native-full-reparse",
              "native reparse must not claim incremental: " + ev.mode);
        check(!ev.incremental, "native full reparse claimed incremental");
    }

    const auto bad = reparse_source_ast(".", "src/inc.cpp", "cpp", old_src, new_src,
                                        100000, 1, 1);
    check(bad.status == "NODATA:edit-out-of-range",
          "an out-of-range edit was not refused: " + bad.status);

    /* Native incremental path: with Tree-sitter disabled a lexically inert
     * edit (comment only) shifts the previous parse without a full reparse;
     * a structural edit still falls back to the labelled full reparse. */
    setenv("CYBER_TS_DISABLE", "1", 1);
    cyber::adapter::reset_grammar_cache();
    const std::string native_old =
        "int add(int a, int b) { return a + b; }\n"
        "int other() { return 7; }\n";
    const std::string comment = "// incremental note\n";
    const size_t cpos = native_old.find("int other");
    std::string native_new = native_old;
    native_new.insert(cpos, comment);
    const auto nat = reparse_source_ast(".", "src/inc.cpp", "cpp", native_old,
                                        native_new, static_cast<uint32_t>(cpos), 0,
                                        static_cast<uint32_t>(comment.size()));
    std::cout << "native_reparse: engine=" << nat.engine << " mode=" << nat.mode
              << " incremental=" << nat.incremental << " changed_bytes="
              << nat.changed_bytes << " note=" << nat.note << "\n";
    check(nat.status == "PARSED", "native incremental reparse failed: " + nat.status);
    check(nat.engine == "native-lexer", "native path named the wrong engine: " + nat.engine);
    check(nat.mode == "native-incremental", "native inert edit was not incremental: " + nat.mode);
    check(nat.incremental, "native incremental reparse was not marked incremental");
    check(nat.nodes_before == nat.nodes_after && nat.nodes_before > 0,
          "native incremental reparse changed the symbol count unexpectedly");
    check(nat.changed_bytes == comment.size(),
          "native incremental reparse reported the wrong changed byte count");

    std::string structural = native_old;
    const size_t spos = structural.find("other");
    structural.replace(spos, 5, "other2");
    const auto nat_full = reparse_source_ast(".", "src/inc.cpp", "cpp", native_old,
                                             structural, static_cast<uint32_t>(spos), 5, 6);
    check(nat_full.status == "PARSED", "native structural reparse failed: " + nat_full.status);
    check(nat_full.mode == "native-full-reparse" && !nat_full.incremental,
          "native structural edit must be labelled full reparse: " + nat_full.mode);
    unsetenv("CYBER_TS_DISABLE");
    cyber::adapter::reset_grammar_cache();
}

const cyber::adapter::AstIngestEvidence* find_ast_evidence(
    const cyber::adapter::OnboardReport& r, const std::string& path) {    for (const auto& e : r.ast_evidence) {
        if (e.path == path) return &e;
    }
    return nullptr;
}

/* Plan 01 §10: sparse and oversize files are metadata-only, never read. */
void test_ast_sparse_oversize_policy() {
    Fixture fx;
    const fs::path root = fx.mkdir("ast_policy");
    write_text(root / "CMakeLists.txt", "project(ast_policy CXX)\nadd_library(p src/small.cpp)\n");
    write_text(root / "src" / "small.cpp", "int small_fn(int x) { return x + 1; }\n");
    write_text(root / "src" / "big.cpp", std::string(8192, 'a'));

    const fs::path sparse = root / "src" / "sparse.cpp";
    {
        std::ofstream out(sparse, std::ios::binary | std::ios::trunc);
        out << "int sparse_anchor = 1;\n";
    }
    std::error_code ec;
    fs::resize_file(sparse, 4ull << 20, ec);
    check(!ec, "could not create the sparse fixture: " + ec.message());

    struct stat st {};
    const bool really_sparse =
        ::stat(sparse.c_str(), &st) == 0 && st.st_size >= (1 << 20) &&
        static_cast<uint64_t>(st.st_blocks) * 512ull * 8ull <
            static_cast<uint64_t>(st.st_size);

    setenv("CYBER_AST_MAX_SOURCE_BYTES", "4096", 1);
    cyber::adapter::OnboardOptions opts;
    opts.max_ast_files = 16;
    const cyber::adapter::OnboardReport r =
        cyber::adapter::onboard_project(root.string(), opts);

    const auto* small_ev = find_ast_evidence(r, "src/small.cpp");
    const auto* big_ev = find_ast_evidence(r, "src/big.cpp");
    const auto* sparse_ev = find_ast_evidence(r, "src/sparse.cpp");
    check(small_ev && small_ev->parse_status == "PARSED",
          "small source did not parse under the policy");
    std::cout << "policy: big=" << (big_ev ? big_ev->parse_status : "row-missing")
              << " big_apparent=" << (big_ev ? big_ev->apparent_bytes : 0)
              << " sparse=" << (sparse_ev ? sparse_ev->parse_status : "row-missing")
              << " sparse_apparent=" << (sparse_ev ? sparse_ev->apparent_bytes : 0)
              << " sparse_allocated=" << (sparse_ev ? sparse_ev->allocated_bytes : 0)
              << " sparse_materialized=" << (really_sparse ? 1 : 0) << "\n";
    check(big_ev && big_ev->oversize, "oversize source was not flagged");
    check(big_ev && big_ev->parse_status == "NODATA:oversize-metadata-only",
          "oversize source was not metadata-only: " +
              (big_ev ? big_ev->parse_status : std::string("row missing")));
    check(big_ev && big_ev->bytes == 0, "oversize source was read anyway");
    if (really_sparse) {
        check(sparse_ev && sparse_ev->sparse, "sparse source was not flagged");
        check(sparse_ev && sparse_ev->parse_status == "NODATA:sparse-full-hash",
              "sparse source was not refused: " +
                  (sparse_ev ? sparse_ev->parse_status : std::string("row missing")));
    } else {
        std::cout << "[skip] filesystem did not materialize a sparse file\n";
    }

    /* The content-boundary API applies the same rules. */
    const auto big_direct =
        cyber::adapter::ingest_source_ast(root.string(), "src/big.cpp", "cpp",
                                          std::string(8192, 'a'));
    check(big_direct.oversize &&
              big_direct.parse_status == "NODATA:oversize-metadata-only",
          "direct oversize content was parsed: " + big_direct.parse_status);
    if (really_sparse) {
        const auto sparse_direct =
            cyber::adapter::ingest_source_ast(root.string(), "src/sparse.cpp", "cpp", "int x;");
        check(sparse_direct.sparse &&
                  sparse_direct.parse_status == "NODATA:sparse-full-hash",
              "direct sparse content was parsed: " + sparse_direct.parse_status);
    }
    unsetenv("CYBER_AST_MAX_SOURCE_BYTES");
}

/* Adapter-side LSP session: a real child process handshake or typed NODATA. */
void test_lsp_session_probe() {
    Fixture fx;
    const fs::path root = fx.mkdir("lsp_probe");
    const std::string self = self_exe();
    check(!self.empty(), "cannot resolve /proc/self/exe for the mock LSP server");

    write_text(root / "src" / "l.cpp",
               "int l_fn() { return 1; }\nint l_use() { return l_fn(); }\n");
    cyber::adapter::LspProbeOptions probe_opts;
    probe_opts.probe_file = "src/l.cpp";
    probe_opts.timeout_ms = 5000;
    setenv("CYBER_LSP_PROBE_CMD", (self + " --mock-lsp-server").c_str(), 1);
    const auto ev = cyber::adapter::probe_lsp_session("cpp", root.string(), probe_opts);
    unsetenv("CYBER_LSP_PROBE_CMD");
    check(ev.status == "AVAILABLE", "real LSP handshake failed: " + ev.status +
                                        " detail=" + ev.detail);
    check(ev.handshake, "LSP probe claims no handshake after initialize");
    check(ev.pid > 0, "LSP probe did not report the spawned server pid");
    check(ev.root_uri.rfind("file://", 0) == 0,
          "LSP probe root is not a file URI: " + ev.root_uri);
    check(ev.semantic_status == "AVAILABLE",
          "mock LSP semantic probe failed: " + ev.semantic_status + " " + ev.detail);
    check(ev.document_symbols >= 1, "mock LSP returned no document symbols");
    check(ev.definitions >= 1, "mock LSP returned no definition");
    check(ev.hover && ev.hover_sha256.size() == 64,
          "mock LSP returned no hover digest");
    std::cout << "lsp_session: status=" << ev.status << " handshake=" << ev.handshake
              << " semantic=" << ev.semantic_status << " symbols=" << ev.document_symbols
              << " definitions=" << ev.definitions << " hover=" << ev.hover
              << " program=" << ev.program << " args=" << ev.args_joined
              << " pid_positive=" << (ev.pid > 0) << " root_uri=" << ev.root_uri << "\n";

    setenv("CYBER_LSP_PROBE_CMD", (self + " --mock-lsp-broken").c_str(), 1);
    const auto broken = cyber::adapter::probe_lsp_session("cpp", root.string());
    unsetenv("CYBER_LSP_PROBE_CMD");
    check(starts_with(broken.status, "NODATA:"),
          "a dying server was not typed NODATA: " + broken.status);
    check(!broken.handshake, "a dying server was reported as a handshake");
    std::cout << "lsp_broken: status=" << broken.status
              << " handshake=" << broken.handshake << "\n";

    cyber::adapter::LspProbeOptions absent_opts;
    absent_opts.program = "/nonexistent/definitely-not-an-lsp";
    const auto absent = cyber::adapter::probe_lsp_session("cpp", root.string(), absent_opts);
    check(starts_with(absent.status, "NODATA:lsp-not-installed:"),
          "an absent server was not typed: " + absent.status);
    std::cout << "lsp_absent: status=" << absent.status << "\n";

    /* Onboarding wiring: opt-in probe rows land in the report and profile. */
    Fixture fx2;
    const fs::path root2 = fx2.mkdir("lsp_onboard");
    write_text(root2 / "CMakeLists.txt", "project(lsp_onboard CXX)\nadd_library(l src/l.cpp)\n");
    write_text(root2 / "src" / "l.cpp", "int l_fn() { return 1; }\n");
    setenv("CYBER_LSP_PROBE_CMD", (self + " --mock-lsp-server").c_str(), 1);
    cyber::adapter::OnboardOptions opts;
    opts.probe_lsp_sessions = true;
    opts.lsp_timeout_ms = 5000;
    opts.max_ast_files = 4;
    const auto r = cyber::adapter::onboard_project(root2.string(), opts);
    unsetenv("CYBER_LSP_PROBE_CMD");
    check(!r.lsp_sessions.empty(), "opt-in LSP probe produced no session rows");
    for (const auto& le : r.lsp_sessions) {
        check(le.handshake && le.status == "AVAILABLE",
              "onboard LSP session was not a handshake: " + le.status);
        check(le.semantic_status == "AVAILABLE",
              "onboard LSP semantics did not exercise fully: " + le.semantic_status +
                  " detail=" + le.detail);
        check(le.document_symbols >= 1 && le.definitions >= 1 && le.hover,
              "onboard LSP semantic counts were empty");
    }
    check(r.profile_toml.find("[[ast.lsp_session]]") != std::string::npos,
          "profile lacks LSP session rows");
    check(r.profile_toml.find("semantic_status = \"AVAILABLE\"") != std::string::npos,
          "profile lacks LSP semantic evidence");

    /* Real server semantic probe: clangd + compile database when installed;
     * typed NODATA when the server is absent. */
    {
        std::string clangd;
        if (const char* env = std::getenv("CYBER_CLANGD"); env && *env) {
            clangd = env;
        } else {
            for (const char* cand : {"/home/linuxbrew/.linuxbrew/bin/clangd",
                                     "/usr/bin/clangd", "/usr/lib/llvm-18/bin/clangd"}) {
                if (::access(cand, X_OK) == 0) { clangd = cand; break; }
            }
        }
        if (clangd.empty()) {
            std::cout << "NODATA:lsp-server-not-installed real clangd semantic probe skipped\n";
        } else {
            Fixture real_fx;
            const fs::path rroot = real_fx.mkdir("lsp_real_sem");
            const std::string src =
                "int add(int a, int b) { return a + b; }\n"
                "int main() { return add(1, 2); }\n";
            write_text(rroot / "src" / "a.cpp", src);
            write_text(rroot / "compile_commands.json",
                       "[{\"directory\":\"" + rroot.generic_string() +
                           "\",\"command\":\"clang++ -std=c++17 -c src/a.cpp\","
                           "\"file\":\"" + (rroot / "src" / "a.cpp").generic_string() +
                           "\"}]\n");
            cyber::adapter::LspProbeOptions ropts;
            ropts.program = clangd;
            ropts.args = {"--background-index=0", "--log=error",
                          "--compile-commands-dir=" + rroot.generic_string()};
            ropts.timeout_ms = 20000;
            const auto sem = cyber::adapter::probe_lsp_semantics(
                "cpp", rroot.string(), "src/a.cpp", ropts);
            std::cout << "lsp_real_clangd: status=" << sem.status
                      << " program=" << clangd
                      << " handshake=" << sem.handshake << " opened=" << sem.opened
                      << " symbols=" << sem.document_symbols
                      << " definitions=" << sem.definitions << " hover=" << sem.hover
                      << " hover_sha256=" << sem.hover_sha256
                      << " detail=" << sem.detail << "\n";
            check(sem.status == "AVAILABLE", "real clangd semantic probe failed: " + sem.status +
                                               " detail=" + sem.detail);
            check(sem.handshake && sem.opened, "real clangd semantic probe missed handshake/open");
            check(sem.document_symbols >= 2, "real clangd returned too few document symbols");
            check(sem.definitions >= 1, "real clangd returned no definition");
            check(sem.hover && sem.hover_sha256.size() == 64,
                  "real clangd returned no hover digest");
        }
        cyber::adapter::LspProbeOptions absent_sem;
        absent_sem.program = "/nonexistent/definitely-not-an-lsp";
        const auto nodata = cyber::adapter::probe_lsp_semantics(
            "cpp", root.string(), "src/l.cpp", absent_sem);
        check(starts_with(nodata.status, "NODATA:lsp-not-installed:"),
              "absent semantic LSP server was not typed NODATA: " + nodata.status);
    }
}

/* Real clang CFG + liveness dataflow evidence (Plan 04 §2 Layer B). */
void test_clang_cfg_dataflow() {
    using cyber::adapter::analyze_clang_cfg;
    const std::string src =
        "int add(int a, int b) { int s = a + b; if (s > 0) return s; return -s; }\n"
        "int main() { return add(1, 2); }\n";
    const auto ev = analyze_clang_cfg(".", "src/cfg.cpp", "cpp", src);
    std::cout << "clang_cfg: status=" << ev.status << " engine=" << ev.engine
              << " tool=" << ev.tool << " functions=" << ev.functions
              << " blocks=" << ev.blocks << " edges=" << ev.edges
              << " statements=" << ev.statements << " live_blocks=" << ev.live_blocks
              << " live_vars=" << ev.live_vars.size()
              << " cfg_sha256=" << ev.cfg_sha256
              << " liveness_sha256=" << ev.liveness_sha256 << "\n";
    if (ev.status == "AVAILABLE") {
        check(ev.engine == "clang-cfg-liveness",
              "clang CFG engine label is wrong: " + ev.engine);
        check(ev.cfg_present && ev.liveness_present,
              "clang CFG/liveness marked AVAILABLE without both dumps");
        check(ev.functions >= 2, "clang CFG missed functions: " +
                                     std::to_string(ev.functions));
        check(ev.blocks >= 4 && ev.edges >= 1 && ev.statements >= 1,
              "clang CFG produced no blocks/edges/statements");
        check(ev.live_blocks >= 1 && !ev.live_vars.empty(),
              "clang liveness produced no live variables");
        check(ev.cfg_sha256.size() == 64 && ev.liveness_sha256.size() == 64,
              "clang CFG/liveness digest is not SHA-256");
        check(ev.fallback_note.find("treesitter-dataflow-fallback-documented") !=
                  std::string::npos,
              "clang CFG did not document the tree-sitter fallback");
        const auto ev2 = analyze_clang_cfg(".", "src/cfg.cpp", "cpp", src);
        check(ev2.status == "AVAILABLE" && ev2.cfg_sha256 == ev.cfg_sha256 &&
                  ev2.liveness_sha256 == ev.liveness_sha256,
              "clang CFG/liveness dump digest is not deterministic");
    } else {
        check(starts_with(ev.status, "NODATA:clang-"),
              "unexpected clang CFG status: " + ev.status);
        check(ev.engine == "none" && !ev.cfg_present && !ev.liveness_present,
              "clang CFG absence fabricated evidence");
    }

    const auto py = analyze_clang_cfg(".", "src/x.py", "python", "def f():\n    return 1\n");
    check(py.status == "NODATA:clang-cfg-unsupported-language:python",
          "non-C/C++ clang CFG request was not typed NODATA: " + py.status);

    setenv("CYBER_CLANG_BIN", "/nonexistent/definitely-not-clang", 1);
    const auto absent = analyze_clang_cfg(".", "src/cfg.cpp", "cpp", src);
    unsetenv("CYBER_CLANG_BIN");
    check(absent.status == "NODATA:clang-not-installed:/nonexistent/definitely-not-clang",
          "absent clang binary was not typed NODATA: " + absent.status);

    const auto bad = analyze_clang_cfg(".", "src/bad.cpp", "cpp", "int broken( { return ;\n");
    check(starts_with(bad.status, "NODATA:clang-"),
          "invalid C++ did not fail closed: " + bad.status);
}

/* Durably persist the onboarding HyperKG (Plan 01/04). */
void test_kg_sqlite_persistence() {
    using cyber::adapter::ingest_source_to_kg;
    using cyber::adapter::persist_kg_sqlite;

    Fixture fx;
    const fs::path root = fx.mkdir("kg_persist");
    const std::string src =
        "#include <vector>\n"
        "namespace persist {\n"
        "int add(int a, int b) { return a + b; }\n"
        "int use() { return add(1, 2); }\n"
        "}\n";
    cyber::kg::HyperKG kg;
    const auto ev = ingest_source_to_kg(kg, root.string(), "src/p.cpp", "cpp", src);
    check(ev.status == "MAPPED", "KG fixture did not map: " + ev.status);

    const fs::path db = root / "kg.db";
    const auto pr = persist_kg_sqlite(kg, db.string(), "onboarding");
    std::cout << "kg_persist: status=" << pr.status << " ok=" << pr.ok
              << " nodes=" << pr.nodes << " edges=" << pr.edges
              << " asserted=" << pr.asserted_edges
              << " sha=" << pr.kg_sha256 << "\n";
    check(pr.ok && pr.status == "PERSISTED", "KG persist failed: " + pr.status);
    check(pr.nodes >= 1 && pr.nodes == kg.nodes().size(),
          "KG persist node count mismatch: " + std::to_string(pr.nodes));
    check(pr.edges == kg.edges().size() && pr.edges >= 1,
          "KG persist edge count mismatch");
    check(pr.kg_sha256.size() == 64 && pr.persisted_ns > 0,
          "KG persist produced no digest/timestamp");
    check(fs::exists(db), "KG persist did not create the SQLite database");

    cyber::storage::ReadOnlyConnection ro(db.string());
    int64_t n_nodes = -1, n_edges = -1;
    std::string qerr;
    check(ro.query_int64("SELECT COUNT(*) FROM kg_onboard_nodes;", n_nodes, &qerr) == SQLITE_OK &&
              n_nodes == static_cast<int64_t>(kg.nodes().size()),
          "persisted KG node readback mismatch: " + qerr);
    check(ro.query_int64("SELECT COUNT(*) FROM kg_onboard_edges;", n_edges, &qerr) == SQLITE_OK &&
              n_edges == static_cast<int64_t>(kg.edges().size()),
          "persisted KG edge readback mismatch: " + qerr);
    std::string stored_sha, schema;
    check(ro.query_string("SELECT value FROM kg_onboard_meta WHERE key='kg_sha256';",
                          stored_sha, &qerr) == SQLITE_OK &&
              stored_sha == pr.kg_sha256,
          "persisted KG digest readback mismatch");
    check(ro.query_string("SELECT value FROM kg_onboard_meta WHERE key='schema';",
                          schema, &qerr) == SQLITE_OK &&
              schema == "cyber.kg_onboard.v1",
          "persisted KG schema row mismatch");

    const fs::path db2 = root / "kg2.db";
    const auto pr2 = persist_kg_sqlite(kg, db2.string(), "onboarding");
    check(pr2.ok && pr2.kg_sha256 == pr.kg_sha256,
          "equal KG graphs did not produce equal canonical digests");

    cyber::kg::HyperKG kg_edit;
    const auto ev_edit = ingest_source_to_kg(
        kg_edit, root.string(), "src/p.cpp", "cpp", src + "int extra() { return 3; }\n");
    const auto pr_edit = persist_kg_sqlite(kg_edit, (root / "kg3.db").string(), "onboarding");
    check(ev_edit.status == "MAPPED" && pr_edit.ok &&
              pr_edit.kg_sha256 != pr.kg_sha256,
          "changed KG graph did not change the canonical digest");

    const auto empty = persist_kg_sqlite(kg, "", "onboarding");
    check(!empty.ok && empty.status == "NODATA:kg-db-path-empty",
          "empty KG path was not typed NODATA: " + empty.status);
    const auto bad = persist_kg_sqlite(kg, "/dev/null/not-a-dir/kg.db", "onboarding");
    check(!bad.ok && starts_with(bad.status, "NODATA:kg-persist-"),
          "unwritable KG path was not typed NODATA: " + bad.status);

    /* Onboarding wiring: apply=false refuses persistence; apply=true persists. */
    Fixture fx2;
    const fs::path root2 = fx2.mkdir("kg_onboard");
    write_text(root2 / "CMakeLists.txt", "project(kg_onboard CXX)\nadd_library(k src/k.cpp)\n");
    write_text(root2 / "src" / "k.cpp", src);
    cyber::adapter::OnboardOptions noapply;
    noapply.apply = false;
    noapply.kg_db_path = (root2 / ".cyber" / "kg.db").string();
    const auto r_no = cyber::adapter::onboard_project(root2.string(), noapply);
    check(!r_no.kg_persisted && !fs::exists(root2 / ".cyber" / "kg.db"),
          "non-apply onboarding persisted the KG");
    bool refused = false;
    for (const auto& s : r_no.ast_kg_nodata) {
        if (s.find("kg-persist-requires-apply") != std::string::npos) refused = true;
    }
    check(refused, "non-apply onboarding did not record the typed refusal");

    cyber::adapter::OnboardOptions apply;
    apply.apply = true;
    apply.kg_db_path = (root2 / ".cyber" / "kg.db").string();
    const auto r_yes = cyber::adapter::onboard_project(root2.string(), apply);
    check(r_yes.kg_persisted && r_yes.kg_persisted_nodes >= 1 &&
              r_yes.kg_sha256.size() == 64 && fs::exists(root2 / ".cyber" / "kg.db"),
          "apply onboarding did not persist the KG durably");
}

/* Signed CBAM grants (Plan 01 §11.3): real HMAC-SHA256 verify path, fail-closed. */
void test_signed_cbam_grants() {
    using namespace cyber::adapter;
    const std::string key = "cbam-lane-test-key-0123456789abcdef";
    const auto make_grant = []() {
        CbamGrant g;
        g.schema_version = 1;
        g.repo_uid = "repo:sha256:0123456789abcdef";
        g.adapter = "packs/languages/cpp";
        g.adapter_version = "1.2.3";
        g.capabilities = {"parse", "lsp", "mcp-tool:harness_status"};
        g.scope = "repo:/work/demo";
        g.proposer = "mission-compiler";
        g.signer = "control-plane";
        g.nonce = "grant-nonce-1";
        g.issued_ns = 1000;
        g.expires_ns = 2000;
        return g;
    };

    CbamGrant g = make_grant();
    std::string err;
    check(sign_cbam_grant(g, key, &err), "CBAM signing failed: " + err);
    check(g.hmac_sig.size() == 64 && g.receipt_sha256.size() == 64,
          "CBAM signature/receipt is not SHA-256 hex");
    check(verify_cbam_grant(g, key, 1500, &err), "signed CBAM grant failed verify: " + err);
    check(verify_cbam_grant(g, key, 1000, &err) && verify_cbam_grant(g, key, 2000, &err),
          "CBAM validity window endpoints were rejected");
    check(!verify_cbam_grant(g, key, 2001, &err) && err == "NODATA:cbam-grant-expired",
          "expired CBAM grant was accepted: " + err);
    check(!verify_cbam_grant(g, key, 999, &err) && err == "NODATA:cbam-grant-not-yet-valid",
          "not-yet-valid CBAM grant was accepted: " + err);
    check(!verify_cbam_grant(g, "wrong-key", 1500, &err) &&
              err == "NODATA:cbam-grant-signature-mismatch",
          "CBAM grant verified under the wrong key: " + err);
    check(!verify_cbam_grant(g, "", 1500, &err) &&
              err == "NODATA:cbam-grant-verify-key-absent",
          "CBAM verify accepted an absent key: " + err);
    check(!verify_cbam_grant(g, "another-wrong-key", 1500, &err),
          "CBAM grant accepted an attacker key");

    const std::string serialized = serialize_cbam_grant(g);
    check(serialized.find("\"schema\":\"cyber.cbam_grant.v1\"") != std::string::npos &&
              serialized.find("\"repo_uid\":\"repo:sha256:0123456789abcdef\"") !=
                  std::string::npos &&
              serialized.find("\"hmac_sig\":\"" + g.hmac_sig + "\"") != std::string::npos,
          "CBAM grant serialization lost schema/fields: " + serialized);

    /* Every signed field is covered by the HMAC: tampering fails closed. */
    {
        auto t = g;
        t.scope = "repo:/other";
        check(!verify_cbam_grant(t, key, 1500, &err) &&
                  err == "NODATA:cbam-grant-signature-mismatch",
              "tampered CBAM scope was accepted: " + err);
    }
    {
        auto t = g;
        t.capabilities.push_back("mutator");
        check(!verify_cbam_grant(t, key, 1500, &err) &&
                  err == "NODATA:cbam-grant-signature-mismatch",
              "tampered CBAM capability was accepted: " + err);
    }
    {
        auto t = g;
        t.hmac_sig[0] = t.hmac_sig[0] == '0' ? '1' : '0';
        check(!verify_cbam_grant(t, key, 1500, &err) &&
                  err == "NODATA:cbam-grant-signature-mismatch",
              "tampered CBAM signature was accepted: " + err);
    }
    {
        auto t = g;
        t.receipt_sha256[0] = t.receipt_sha256[0] == '0' ? '1' : '0';
        check(!verify_cbam_grant(t, key, 1500, &err) &&
                  err == "NODATA:cbam-grant-receipt-mismatch",
              "tampered CBAM receipt digest was accepted: " + err);
    }
    {
        auto t = g;
        t.hmac_sig = "not-a-signature";
        check(!verify_cbam_grant(t, key, 1500, &err) &&
                  err == "NODATA:cbam-grant-unsigned",
              "malformed CBAM signature was accepted: " + err);
    }

    /* Schema/shape validation refuses incomplete, self-signed and privileged. */
    {
        CbamGrant t = make_grant();
        t.schema_version = 2;
        check(!sign_cbam_grant(t, key, &err) &&
                  err == "NODATA:cbam-grant-schema-unsupported",
              "unsupported CBAM schema was accepted: " + err);
    }
    {
        CbamGrant t = make_grant();
        t.signer = t.proposer;
        check(!sign_cbam_grant(t, key, &err) &&
                  err == "NODATA:cbam-grant-proposer-is-signer",
              "self-signed CBAM grant was accepted: " + err);
    }
    {
        CbamGrant t = make_grant();
        t.capabilities.push_back("control_commands");
        check(!sign_cbam_grant(t, key, &err) &&
                  err == "NODATA:cbam-grant-forbidden-capability:control_commands",
              "forbidden CBAM capability was accepted: " + err);
    }
    {
        CbamGrant t = make_grant();
        t.capabilities = {"bogus-capability"};
        check(!sign_cbam_grant(t, key, &err) &&
                  err == "NODATA:cbam-grant-capability-unknown:bogus-capability",
              "unknown CBAM capability was accepted: " + err);
    }
    {
        CbamGrant t = make_grant();
        t.expires_ns = t.issued_ns;
        check(!sign_cbam_grant(t, key, &err) &&
                  err == "NODATA:cbam-grant-invalid-window",
              "invalid CBAM validity window was accepted: " + err);
    }
    {
        CbamGrant t = make_grant();
        check(!sign_cbam_grant(t, "", &err) &&
                  err == "NODATA:cbam-grant-signing-key-absent",
              "CBAM signing accepted an absent key: " + err);
    }

    check(cbam_grant_allows(g, key, g.repo_uid, g.adapter, g.adapter_version,
                            "parse", 1500, &err),
          "matching CBAM capability was denied: " + err);
    check(!cbam_grant_allows(g, key, "repo:other", g.adapter, g.adapter_version,
                             "parse", 1500, &err) &&
              err == "NODATA:cbam-grant-out-of-scope:repo",
          "out-of-scope repo CBAM grant was allowed: " + err);
    check(!cbam_grant_allows(g, key, g.repo_uid, "packs/other", g.adapter_version,
                             "parse", 1500, &err) &&
              err == "NODATA:cbam-grant-out-of-scope:adapter",
          "out-of-scope adapter CBAM grant was allowed: " + err);
    check(!cbam_grant_allows(g, key, g.repo_uid, g.adapter, "9.9.9",
                             "parse", 1500, &err) &&
              err == "NODATA:cbam-grant-out-of-scope:adapter-version",
          "out-of-scope adapter version CBAM grant was allowed: " + err);
    check(!cbam_grant_allows(g, key, g.repo_uid, g.adapter, g.adapter_version,
                             "mutator", 1500, &err) &&
              err == "NODATA:cbam-grant-capability-denied:mutator",
          "unheld CBAM capability was allowed: " + err);

    /* Ledger: revocation is effective at the next epoch, never earlier. */
    CbamGrantLedger ledger;
    check(ledger.install(g, key, 1500, &err), "CBAM ledger install failed: " + err);
    check(ledger.active_count() == 1, "CBAM ledger active count wrong");
    check(ledger.install(g, key, 1500, &err) && ledger.active_count() == 1,
          "re-installing the same active CBAM grant was not idempotent");
    check(ledger.allows(key, g.repo_uid, g.adapter, g.adapter_version, "lsp", 1500, &err),
          "installed CBAM grant was denied: " + err);
    check(ledger.revoke(g.receipt_sha256, &err), "CBAM revoke failed: " + err);
    check(ledger.allows(key, g.repo_uid, g.adapter, g.adapter_version, "lsp", 1500, &err),
          "revocation took effect before the epoch advance");
    check(ledger.advance_epoch() == 2, "CBAM ledger epoch did not advance");
    check(ledger.active_count() == 0, "revoked CBAM grant stayed active after epoch");
    check(!ledger.allows(key, g.repo_uid, g.adapter, g.adapter_version, "lsp", 1500, &err),
          "revoked CBAM grant was allowed after the epoch advance");
    check(!ledger.install(g, key, 1500, &err) && err == "NODATA:cbam-grant-revoked",
          "replaying a revoked CBAM grant after the epoch advance was allowed: " + err);
    check(!ledger.revoke("0000000000000000000000000000000000000000000000000000000000000000",
                         &err) &&
              err == "NODATA:cbam-grant-not-found",
          "revoking an unknown CBAM grant did not fail closed: " + err);
}

/* Exercise every installed grammar (cpp/python/rust) end-to-end. */
void test_multilang_grammars() {
    using cyber::adapter::ingest_source_ast;
    using cyber::adapter::ingest_source_to_kg;
    using cyber::adapter::probe_grammar;

    struct LangCase {
        const char* lang;
        const char* path;
        const char* symbol;
        const char* src;
    };
    const LangCase cases[] = {
        {"cpp", "src/multi.cpp", "tree_sitter_cpp",
         "#include <vector>\n"
         "int add(int a, int b) { return a + b; }\n"
         "int use() { return add(1, 2); }\n"},
        {"python", "pkg/multi.py", "tree_sitter_python",
         "import os\n"
         "from math import sqrt\n"
         "class Foo:\n"
         "    def bar(self, x):\n"
         "        return sqrt(x) + helper(x)\n"
         "def helper(x):\n"
         "    return x * 2\n"},
        {"rust", "src/multi.rs", "tree_sitter_rust",
         "use std::io;\n"
         "fn add(a: i32, b: i32) -> i32 { a + b }\n"
         "struct Point { x: i32, y: i32 }\n"
         "impl Point { fn sum(&self) -> i32 { add(self.x, self.y) } }\n"},
    };
    uint32_t loaded = 0;
    uint32_t ts_parsed = 0;
    for (const auto& c : cases) {
        const auto g = probe_grammar(c.lang);
        const auto ev = ingest_source_ast(".", c.path, c.lang, c.src);
        std::cout << "grammar: lang=" << c.lang << " probe=" << g.status
                  << " symbol=" << g.symbol << " resolved=" << g.resolved_so
                  << " engine=" << ev.engine << " parse=" << ev.parse_status
                  << " root=" << ev.root_type << " symbols=" << ev.symbols
                  << " imports=" << ev.imports << " calls=" << ev.calls
                  << " sha=" << ev.extraction_sha256 << "\n";
        check(g.symbol == c.symbol,
              "grammar symbol mismatch for " + std::string(c.lang) + ": " + g.symbol);
        if (g.grammar_loaded) {
            ++loaded;
            check(g.status == "LOADED", "loaded grammar status wrong: " + g.status);
            check(ev.engine == "tree-sitter" && ev.grammar_status == "LOADED",
                  "grammar loaded but tree-sitter did not produce the AST: " + ev.engine);
            check(ev.parse_status == "PARSED", "tree-sitter parse failed: " + ev.parse_status);
            check(ev.node_count > 0 && !ev.root_type.empty(),
                  "tree-sitter produced no tree for " + std::string(c.lang));
            check(ev.symbols >= 1, "tree-sitter extracted no symbols for " +
                                       std::string(c.lang));
            check(ev.imports >= 1, "tree-sitter extracted no imports for " +
                                       std::string(c.lang));
            check(ev.calls >= 1, "tree-sitter extracted no calls for " +
                                     std::string(c.lang));
            check(ev.extraction_sha256.size() == 64,
                  "tree-sitter extraction digest missing for " + std::string(c.lang));

            cyber::kg::HyperKG kg;
            const auto kg_ev = ingest_source_to_kg(kg, "plan01_multi", c.path,
                                                   c.lang, c.src);
            check(kg_ev.status == "MAPPED" && kg_ev.kg_nodes >= 1,
                  "multi-lang KG mapping failed for " + std::string(c.lang) + ": " +
                      kg_ev.status);
            bool stamped = false;
            for (const auto& e : kg.edges()) {
                if (e.assertion.producer == "treesitter" &&
                    e.assertion.evidence_sha256.size() == 64 &&
                    e.assertion.generation >= 1) {
                    stamped = true;
                    break;
                }
            }
            check(stamped, "no provenance-stamped edge for " + std::string(c.lang));
            ++ts_parsed;
        } else {
            check(starts_with(g.status, "NODATA:"),
                  "unloaded grammar lacks typed NODATA: " + g.status);
            check(ev.engine == "native-lexer" && ev.parse_status == "PARSED",
                  "unloaded grammar did not fall back to the native lexer");
            check(starts_with(ev.grammar_status, "NODATA:"),
                  "native fallback lost the grammar NODATA: " + ev.grammar_status);
        }
    }
    std::cout << "grammar_coverage: loaded=" << loaded << "/3 tree_sitter_parsed="
              << ts_parsed << "\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1) {
        const std::string mode = argv[1];
        if (mode == "--mock-lsp-server") return run_mock_lsp_server(false);
        if (mode == "--mock-lsp-broken") return run_mock_lsp_server(true);
    }
    std::cout << "W2-ADAPTER project adapter proofs\n";

    /* PART A - project_adapter.cpp */
    test_absent_root();
    test_init_repo_quiet_hours();
    test_onboard_read_only();
    test_onboard_bounded();
    test_onboard_project_scoped();
    test_onboard_concurrent();

    /* PART A2 - grammar loading & AST ingestion */
    test_grammar_probe_typed_absence();
    test_grammar_probe_installed_or_nodata();
    test_ast_ingest_dispatch();
    test_ast_kg_mapping();
    test_parse_result_abi_canary();
    test_ast_incremental_reparse();
    test_ast_sparse_oversize_policy();
    test_lsp_session_probe();
    test_clang_cfg_dataflow();
    test_kg_sqlite_persistence();
    test_signed_cbam_grants();
    test_multilang_grammars();
    test_onboard_ast_evidence();
    test_init_repo_runs_onboarding();
    test_lang_id_for_path();

    /* PART B - read-only project-memory projection */
    {
        Fixture fx;
        const fs::path ro = fx.mkdir("ro");
        const fs::path ab = fx.mkdir("absence");
        const fs::path bd = fx.mkdir("bounded");
        const fs::path tp = fx.mkdir("tamper");
        const fs::path cc = fx.mkdir("concurrent");
        test_projection_readonly(ro);
        test_projection_absence(ab);
        test_projection_bounded(bd);
        test_projection_tamper(tp);
        test_projection_concurrent(cc);
    }

    std::cout << "checks passed=" << g_passed << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
