#include "cyber/core.hpp"
#include "cyber/doc_synthesis.hpp"
#include "cyber/domain_pack_abi.hpp"
#include "cyber/pipeline_templates.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/project_context.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/workflow_engine.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::adapter::DetectedUnit;
using cyber::adapter::OnboardOptions;
using cyber::adapter::OnboardReport;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return;                                                                   \
        }                                                                             \
        ++g_passed;                                                                   \
    } while (0)

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

fs::path make_root(const std::string& tag) {
    static int counter = 0;
    const fs::path base = "/tmp/opencode";
    std::error_code ec;
    fs::create_directories(base, ec);
    const fs::path p =
        base / (tag + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

class ScopedEnv {
public:
    ScopedEnv(const char* name, const std::string& value) : name_(name) {
        if (const char* old = std::getenv(name)) {
            had_old_ = true;
            old_ = old;
        }
        if (value.empty()) {
            ::unsetenv(name);
        } else {
            ::setenv(name, value.c_str(), 1);
        }
    }
    ~ScopedEnv() {
        if (had_old_) {
            ::setenv(name_.c_str(), old_.c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
    std::string old_;
    bool had_old_ = false;
};

const DetectedUnit* find_unit(const OnboardReport& r, const std::string& lang) {
    for (const auto& u : r.units) {
        if (u.language == lang) return &u;
    }
    return nullptr;
}

bool has_language(const OnboardReport& r, const std::string& lang) {
    return find_unit(r, lang) != nullptr;
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

size_t count_substr(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    size_t pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

bool nodata_has(const OnboardReport& r, const std::string& needle) {
    for (const auto& s : r.nodata) {
        if (s.find(needle) != std::string::npos) return true;
    }
    return false;
}

/* ------------------------------------------------------------------ C++ */

void test_cpp_fixture() {
    const fs::path root = make_root("onboard_cpp");
    write_text(root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(onboard_cpp_fixture CXX)\n"
               "add_library(fixture src/core.cpp)\n"
               "enable_testing()\n"
               "add_executable(core_test tests/test_core.cpp)\n"
               "add_test(NAME core_test COMMAND core_test)\n");
    write_text(root / "include" / "fixture.hpp",
               "#pragma once\nint add(int a, int b);\n");
    write_text(root / "src" / "core.cpp",
               "#include \"fixture.hpp\"\nint add(int a, int b) { return a + b; }\n");
    write_text(root / "tests" / "test_core.cpp",
               "#include \"fixture.hpp\"\nint main() { return add(1, 2) == 3 ? 0 : 1; }\n");

    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    CHECK(r.ok, "onboard failed");
    CHECK(r.units.size() == 1, "expected exactly one C++ unit");
    const DetectedUnit* u = find_unit(r, "cpp");
    CHECK(u != nullptr, "no cpp unit detected");
    CHECK(u->path == ".", "cpp unit path should be the root");
    CHECK(u->build_system == "cmake", "cpp build system should be cmake");
    CHECK(u->manifests.size() == 1 && u->manifests[0] == "CMakeLists.txt",
          "CMakeLists.txt manifest missing");
    CHECK(u->compile_cmd.rfind("g++ ", 0) == 0 || u->compile_cmd.rfind("clang++ ", 0) == 0,
          "compile command must use a real C++ compiler");
    CHECK(contains(u->compile_cmd, "-Iinclude"), "include dir was not derived");
    CHECK(contains(u->compile_cmd, "{SRC}"), "compile command is not a {SRC} template");
    CHECK(contains(u->test_cmd, "ctest"), "cmake test target was not discovered");
    CHECK(u->bench_cmd == "NODATA:no-bench-harness", "bench must be typed NODATA");
    CHECK(r.rights == "UnknownQuarantine", "no LICENSE must default-deny rights");

    CHECK(!fs::exists(root / ".cyber"), "onboarding wrote into the project without apply");

    /* The compile command must actually work on this host. */
    const std::string cmd = replace_all(u->compile_cmd, "{SRC}", "src/core.cpp");
    const std::string shell = "cd " + root.string() + " && " + cmd;
    CHECK(std::system(shell.c_str()) == 0, "derived compile command failed: " + cmd);

    /* Profile shape + SHA stability. */
    CHECK(contains(r.profile_toml, "schema_version = 1"), "profile lacks schema version");
    CHECK(contains(r.profile_toml, "[project]"), "profile lacks [project]");
    CHECK(contains(r.profile_toml, "[[build.unit]]"), "profile lacks [[build.unit]]");
    CHECK(contains(r.profile_toml, "[[tooling]]"), "profile lacks [[tooling]]");
    CHECK(contains(r.profile_toml, "[sources]"), "profile lacks [sources]");
    CHECK(r.profile_sha256 == cyber::core::sha256_hex(r.profile_toml),
          "profile SHA does not match its own text");

    const OnboardReport r2 = cyber::adapter::onboard_project(root.string());
    CHECK(r2.profile_sha256 == r.profile_sha256, "profile is not deterministic");
    CHECK(r2.units.size() == r.units.size(), "unit detection is not deterministic");

    /* Explicit apply is the only path that writes. */
    OnboardOptions opts;
    opts.apply = true;
    const OnboardReport applied = cyber::adapter::onboard_project(root.string(), opts);
    CHECK(fs::exists(root / ".cyber" / "onboard.toml"), "apply did not write the profile");
    CHECK(read_all(root / ".cyber" / "onboard.toml") == applied.profile_toml,
          "written profile differs from the returned profile");
    CHECK(fs::exists(root / ".cyber" / "onboard_goals.txt"), "apply did not write goal seeds");
}

/* ----------------------------------------------------------------- Rust */

void test_rust_fixture() {
    const fs::path root = make_root("onboard_rust");
    write_text(root / "Cargo.toml",
               "[package]\nname = \"onboard_rust_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    write_text(root / "src" / "lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n");
    write_text(root / "tests" / "cli_test.rs",
               "#[test]\nfn smoke() { assert_eq!(1 + 1, 2); }\n");

    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    CHECK(r.ok, "onboard failed");
    CHECK(r.units.size() == 1, "expected exactly one Rust unit");
    const DetectedUnit* u = find_unit(r, "rust");
    CHECK(u != nullptr, "no rust unit detected");
    CHECK(u->build_system == "cargo", "rust build system should be cargo");
    CHECK(u->compile_cmd == "cargo check --quiet", "rust compile command not derived from cargo");
    CHECK(u->test_cmd == "cargo test --quiet", "rust test command not derived from cargo");
    CHECK(u->bench_cmd == "NODATA:no-bench-harness", "rust bench must be typed NODATA");
    CHECK(!fs::exists(root / ".cyber"), "onboarding wrote into the project without apply");
}

/* --------------------------------------------------------------- Python */

void test_python_fixture() {
    const fs::path root = make_root("onboard_py");
    write_text(root / "pyproject.toml",
               "[project]\nname = \"onboard-py-fixture\"\nversion = \"0.1.0\"\n");
    write_text(root / "pkg" / "__init__.py", "def add(a, b):\n    return a + b\n");
    write_text(root / "tests" / "test_add.py",
               "from pkg import add\n\ndef test_add():\n    assert add(1, 2) == 3\n");

    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    CHECK(r.ok, "onboard failed");
    CHECK(r.units.size() == 1, "expected exactly one Python unit");
    const DetectedUnit* u = find_unit(r, "python");
    CHECK(u != nullptr, "no python unit detected");
    CHECK(u->build_system == "pyproject", "python build system should be pyproject");
    CHECK(contains(u->compile_cmd, "py_compile") && contains(u->compile_cmd, "{SRC}"),
          "python compile command not derived");
    CHECK(u->test_cmd != "NODATA:no-test-binary", "python test command was not discovered");
    CHECK(u->bench_cmd == "NODATA:no-bench-harness", "python bench must be typed NODATA");
}

/* ---------------------------------------------------------------- Mixed */

void test_mixed_fixture() {
    const fs::path root = make_root("onboard_mixed");
    write_text(root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\nproject(mixed)\nadd_executable(app src/main.cpp)\n");
    write_text(root / "src" / "main.cpp", "int main() { return 0; }\n");
    write_text(root / "Cargo.toml",
               "[package]\nname = \"mixed\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    write_text(root / "src" / "lib.rs", "pub fn id(x: i32) -> i32 { x }\n");
    write_text(root / "pyproject.toml", "[project]\nname = \"mixed\"\nversion = \"0.1.0\"\n");
    write_text(root / "package.json",
               "{\"name\": \"mixed\", \"scripts\": {\"build\": \"tsc\", \"test\": \"vitest\"}}\n");
    write_text(root / "tsconfig.json", "{\"compilerOptions\": {\"strict\": true}}\n");
    write_text(root / "go.mod", "module example.com/mixed\n\ngo 1.22\n");
    write_text(root / "main.go", "package main\n\nfunc main() {}\n");
    write_text(root / "plans" / "roadmap.md",
               "# Roadmap\n"
               "- Implement the parser in src/parser.cpp\n"
               "- Implement the parser in src/parser.cpp\n"
               "- Add documentation\n");
    write_text(root / "LICENSE",
               "MIT License\n\nPermission is hereby granted, free of charge, to any person "
               "obtaining a copy of this software.\n");

    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    CHECK(r.ok, "onboard failed");
    CHECK(r.units.size() == 5, "expected 5 units (cpp, rust, python, ts, go)");
    for (const char* lang : {"cpp", "rust", "python", "ts", "go"}) {
        CHECK(has_language(r, lang), std::string("missing unit: ") + lang);
    }
    CHECK(r.rights == "Permissive", "MIT LICENSE must classify Permissive");
    CHECK(r.plan_files.size() == 1 && r.plan_files[0] == "plans/roadmap.md",
          "plan file not discovered");

    CHECK(r.goal_seeds.size() == 2, "goal seeds were not deduped");
    bool target_seen = false;
    bool nodata_seen = false;
    for (const auto& g : r.goal_seeds) {
        if (contains(g, "target=src/parser.cpp")) target_seen = true;
        if (contains(g, "NODATA:no-target-path")) nodata_seen = true;
    }
    CHECK(target_seen, "goal with a target path was not resolved");
    CHECK(nodata_seen, "goal without a target did not carry a typed reason");

    CHECK(count_substr(r.profile_toml, "[[build.unit]]") == r.units.size(),
          "profile unit count mismatch");
    CHECK(count_substr(r.profile_toml, "[[tooling]]") == r.units.size(),
          "profile tooling count mismatch");
    CHECK(nodata_has(r, "no-prompt-sources"), "absent prompts must be typed NODATA");
    CHECK(!fs::exists(root / ".cyber"), "onboarding wrote into the project without apply");

    const OnboardReport r2 = cyber::adapter::onboard_project(root.string());
    CHECK(r2.profile_sha256 == r.profile_sha256, "mixed profile is not deterministic");
    CHECK(r2.goal_seeds == r.goal_seeds, "goal seeds are not deterministic");
}

/* ----------------------------------------------------------- Invalid root */

void test_invalid_root() {
    const OnboardReport r = cyber::adapter::onboard_project("/tmp/opencode/does-not-exist-onboard");
    CHECK(!r.ok, "invalid root must not report ok");
    CHECK(nodata_has(r, "root-not-directory"), "invalid root must be typed NODATA");
}

/* ========================================================================
 * Plan 30 §12.3 - generic project-agnostic onboarding
 *
 * Two throwaway external project roots under fs::temp_directory_path() are
 * described by their own .cyber/project.toml, registered in one portfolio,
 * and proven isolated: separate roots, ledgers and quotas, a V1-first
 * dependency edge, per-project SLA durability across a restart, and a
 * sentinel/inode + tree snapshot that never changes in the other root.
 *
 * The V1 descriptor fields depends_on / rights_basis / domain_packs /
 * [envelope] / [sla] are parsed exactly by load_project_config, and the
 * strict init path (load_project_descriptor) refuses an absent required
 * field instead of defaulting it.  Nothing here is hardcoded per project:
 * the same registry code path serves both ids.
 * ======================================================================== */

using cyber::project::ProjectContext;
using cyber::project::ProjectGoal;
using cyber::project::ProjectRegistry;

bool check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
    return cond;
}

uint64_t line_count(const fs::path& p) {
    std::ifstream in(p);
    uint64_t n = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) ++n;
    }
    return n;
}

struct FileStamp {
    std::uintmax_t     size = 0;
    fs::file_time_type mtime{};
    bool operator==(const FileStamp&) const = default;
};

/* path -> size + mtime for every regular file below `dir`. */
std::map<std::string, FileStamp> snapshot_tree(const fs::path& dir) {
    std::map<std::string, FileStamp> out;
    std::error_code dir_ec;
    if (!fs::exists(dir, dir_ec) || dir_ec) return out;
    for (const auto& entry : fs::recursive_directory_iterator(dir, dir_ec)) {
        std::error_code file_ec;
        if (!entry.is_regular_file(file_ec) || file_ec) continue;
        out[entry.path().string()] =
            FileStamp{entry.file_size(file_ec), entry.last_write_time(file_ec)};
    }
    return out;
}

/* inode + mtime + size of one sentinel file, read through stat(2). */
struct SentinelStamp {
    bool           valid = false;
    ino_t          ino = 0;
    std::int64_t   mtime_ns = 0;
    std::uintmax_t size = 0;
};

SentinelStamp stamp_of(const fs::path& p) {
    SentinelStamp s;
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) return s;
    s.valid = true;
    s.ino = st.st_ino;
    s.mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
    s.size = static_cast<std::uintmax_t>(st.st_size);
    return s;
}

bool same_stamp(const SentinelStamp& a, const SentinelStamp& b) {
    return a.valid && b.valid && a.ino == b.ino && a.mtime_ns == b.mtime_ns && a.size == b.size;
}

/* Two external project roots + one shared ledger/portfolio parent. */
struct OnboardFixture {
    fs::path base;
    fs::path ledger_dir;
    fs::path portfolio_db;
    fs::path root_a;
    fs::path root_b;

    OnboardFixture() {
        static int counter = 0;
        std::error_code ec;
        base = fs::temp_directory_path(ec) /
               ("cyber_pon_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
        fs::remove_all(base, ec);
        fs::create_directories(base, ec);
        ledger_dir = base / "ledger";
        portfolio_db = base / "portfolio.db";
        root_a = base / "project_alpha";
        root_b = base / "project_beta";
        fs::create_directories(root_a, ec);
        fs::create_directories(root_b, ec);
    }
    ~OnboardFixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
    OnboardFixture(const OnboardFixture&) = delete;
    OnboardFixture& operator=(const OnboardFixture&) = delete;
};

/* The repository root, whether the binary runs from it or from a build dir. */
fs::path find_source_root() {
    std::error_code ec;
    fs::path cand = fs::current_path(ec);
    if (ec) return {};
    for (int depth = 0; depth < 5 && !cand.empty(); ++depth) {
        if (fs::exists(cand / "src" / "control" / "project_context.cpp", ec) &&
            fs::exists(cand / "include" / "cyber" / "project_context.hpp", ec)) {
            return fs::weakly_canonical(cand, ec);
        }
        const fs::path parent = cand.parent_path();
        if (parent == cand) break;
        cand = parent;
    }
    return {};
}

/* ---------------------------------------------------------------- main -- */

void test_generic_onboarding_two_projects() {
    OnboardFixture fx;
    const fs::path toml_a = fx.root_a / ".cyber" / "project.toml";
    const fs::path toml_b = fx.root_b / ".cyber" / "project.toml";

    std::ostringstream a;
    a << "[project]\n"
      << "id = \"pon_alpha\"\n"
      << "root = \"" << fx.root_a.string() << "\"\n"
      << "rights = \"owned\"\n"
      << "privacy = \"private\"\n"
      << "depends_on = \"cyber-harness-v1\"\n"
      << "domain_packs = [\"cpp_code\"]\n"
      << "\n[quota]\n"
      << "max_cycles = 3\n"
      << "max_rss_mib = 0\n"
      << "\n[envelope]\n"
      << "ram_target_gib = 4.0\n"
      << "ram_ceiling_gib = 8.0\n"
      << "storage_ceiling_gib = 250.0\n"
      << "vram_ceiling_mib = 7680\n"
      << "quiet_hours_local = \"21:00-09:00\"\n";
    write_text(toml_a, a.str());

    std::ostringstream b;
    b << "[project]\n"
      << "id = \"pon_beta\"\n"
      << "root = \"" << fx.root_b.string() << "\"\n"
      << "rights = \"authorized\"\n"
      << "\n[sla]\n"
      << "enabled = true\n"
      << "duration_s = 3600\n"
      << "priority_rank = 10\n";
    write_text(toml_b, b.str());

    ProjectContext alpha;
    alpha.id = "pon_alpha";
    ProjectContext beta;
    beta.id = "pon_beta";
    std::vector<ProjectGoal> goals;
    std::string err;

    check(cyber::project::load_project_config(toml_a.string(), fx.root_a.string(), &alpha, &goals,
                                              &err),
          "alpha project.toml loads: " + err);
    check(cyber::project::load_project_config(toml_b.string(), fx.root_b.string(), &beta, &goals,
                                              &err),
          "beta project.toml loads: " + err);
    check(alpha.id == "pon_alpha" && alpha.root == fx.root_a.string(),
          "alpha id and root parsed exactly");
    check(beta.id == "pon_beta" && beta.root == fx.root_b.string(),
          "beta id and root parsed exactly");
    check(alpha.rights == "owned" && beta.rights == "authorized", "rights basis is per project");
    check(alpha.quota.max_cycles == 3 && alpha.quota.max_rss_mib == 0,
          "alpha [quota] parsed exactly");
    check(beta.quota.max_cycles == 0 && beta.quota.max_rss_mib == 0,
          "absent beta quota stays unbounded");

    /* The V1 descriptor names these; they are parsed exactly. */
    check(alpha.depends_on_id == "cyber-harness-v1",
          "descriptor depends_on populates the V1-first dependency edge");
    check(alpha.domain_packs == std::vector<std::string>({"cpp_code"}),
          "descriptor domain_packs list is parsed");
    check(alpha.envelope.present && alpha.envelope.ram_target_gib == 4.0 &&
              alpha.envelope.ram_ceiling_gib == 8.0 &&
              alpha.envelope.storage_ceiling_gib == 250.0 &&
              alpha.envelope.vram_ceiling_mib == 7680 &&
              alpha.envelope.quiet_hours_local == "21:00-09:00",
          "[envelope] bounds and quiet hours parsed exactly");
    check(alpha.domain_pack_receipt == "NODATA:domain-pack-not-found:cpp_code",
          "an unresolvable declared pack is a typed NODATA, never a silent load");
    check(alpha.quota.max_rss_mib == 0, "[envelope] does not overwrite [quota] max_rss_mib");
    check(beta.sla_enabled && beta.sla_duration_s == 3600 && beta.priority_rank == 10,
          "beta [sla] enabled/duration_s/priority_rank parsed exactly");

    ProjectRegistry reg;
    check(reg.attach_portfolio(fx.portfolio_db.string(), &err), "portfolio attaches: " + err);
    alpha.ledger_dir = fx.ledger_dir.string();
    beta.ledger_dir = fx.ledger_dir.string();
    const ProjectContext alpha_seed = alpha;
    const ProjectContext beta_seed = beta;
    check(reg.open(alpha, &err), "alpha registers: " + err);
    check(reg.open(beta, &err), "beta registers: " + err);
    check(reg.list() == std::vector<std::string>({"pon_alpha", "pon_beta"}),
          "both projects registered");

    const auto* pa = reg.get("pon_alpha");
    const auto* pb = reg.get("pon_beta");
    check(pa != nullptr && pb != nullptr, "both contexts readable");
    check(pa != nullptr && pb != nullptr && pa->root != pb->root, "project roots are isolated");
    check(pa != nullptr &&
              pa->meta_ledger_path == (fx.ledger_dir / "pon_alpha" / "meta_ledger.jsonl").string(),
          "alpha ledger path is project-scoped");
    check(pb != nullptr &&
              pb->meta_ledger_path == (fx.ledger_dir / "pon_beta" / "meta_ledger.jsonl").string(),
          "beta ledger path is project-scoped");
    check(pa != nullptr && pb != nullptr && pa->meta_ledger_path != pb->meta_ledger_path,
          "ledgers are distinct files");
    check(pa != nullptr && pa->quota.max_cycles == 3 && pb != nullptr &&
              pb->quota.max_cycles == 0,
          "quotas are per project");
    check(pa != nullptr && pa->rights_class == "OwnerAuthorized" &&
              pa->rights_decision == "Allow",
          "operator-owned local root is accepted");
    check(pb != nullptr && pb->rights_class == "OwnerAuthorized",
          "authorized basis records OwnerAuthorized");
    check(pb != nullptr && pb->sla_enabled && pb->sla_deadline_ns > 0,
          "[sla] enabled starts a wall-clock deadline at registration");
    check(pb != nullptr && pb->priority_rank == 10, "[sla] priority_rank reaches the registry");

    /* Dependency ordering: the V1-first edge gates EDF selection. */
    check(reg.set_sla("pon_alpha", 1000, 10, &err), "alpha SLA set: " + err);
    check(reg.set_sla("pon_beta", 1000, 100, &err), "beta SLA set: " + err);
    reg.get("pon_alpha")->depends_on_id = "pon_beta";
    std::string why;
    check(reg.select_next_edf_evi(&why) == "pon_beta",
          "dependency edge blocks alpha despite its earlier EDF deadline");
    check(reg.set_state("pon_beta", "COMPLETED", &err), "beta completes: " + err);
    check(reg.select_next_edf_evi(&why) == "pon_alpha",
          "alpha becomes admissible once its dependency is COMPLETED");
    check(reg.set_state("pon_beta", "ACTIVE", &err), "beta reactivated: " + err);
    reg.get("pon_alpha")->depends_on_id = "cyber-harness-v1";
    check(reg.select_next_edf_evi(&why) == "pon_alpha",
          "a dangling V1-first edge does not deadlock the portfolio");

    /* CW_M_PROJECT_STATE_BLEED: alpha's work must not touch beta's root. */
    const fs::path sentinel_b = fx.root_b / "sentinel.txt";
    write_text(sentinel_b, "beta-root-sentinel-v1\n");
    const SentinelStamp sb_before = stamp_of(sentinel_b);
    const auto snap_b = snapshot_tree(fx.root_b);
    check(sb_before.valid, "beta sentinel exists before alpha work");

    for (int i = 0; i < 3; ++i) {
        check(reg.record_cycle("pon_alpha", "{\"n\":" + std::to_string(i) + "}", &why),
              "alpha cycle " + std::to_string(i) + " within quota");
    }
    check(!reg.record_cycle("pon_alpha", "{\"n\":4}", &why), "alpha 4th cycle refused");
    check(why == "NODATA:quota-exhausted", "alpha quota refusal is typed: " + why);
    check(reg.get("pon_alpha")->cycles_used == 3, "alpha counter stops at its quota");
    check(reg.get("pon_beta")->cycles_used == 0, "alpha cycles never increment beta");

    check(same_stamp(sb_before, stamp_of(sentinel_b)),
          "beta sentinel inode/mtime/size unchanged by alpha work");
    check(snapshot_tree(fx.root_b) == snap_b,
          "CW_M_PROJECT_STATE_BLEED: no file in beta root changed while alpha ran");
    check(line_count(fx.ledger_dir / "pon_alpha" / "meta_ledger.jsonl") == 3,
          "alpha ledger holds exactly 3 records");
    check(line_count(fx.ledger_dir / "pon_beta" / "meta_ledger.jsonl") == 0,
          "beta ledger stays empty");

    /* And the reverse: beta's work must not touch alpha's root. */
    const fs::path sentinel_a = fx.root_a / "sentinel.txt";
    write_text(sentinel_a, "alpha-root-sentinel-v1\n");
    const SentinelStamp sa_before = stamp_of(sentinel_a);
    const auto snap_a = snapshot_tree(fx.root_a);
    check(reg.record_cycle("pon_beta", "{\"b\":1}", &why), "beta cycle runs");
    check(same_stamp(sa_before, stamp_of(sentinel_a)),
          "alpha sentinel inode/mtime/size unchanged by beta work");
    check(snapshot_tree(fx.root_a) == snap_a,
          "CW_M_PROJECT_STATE_BLEED: no file in alpha root changed while beta ran");
    check(reg.get("pon_beta")->cycles_used == 1, "beta counter is its own");

    /* One code path, one ledger schema, zero cross-project text. */
    const std::string led_a = read_all(fs::path(pa->meta_ledger_path));
    const std::string led_b = read_all(fs::path(pb->meta_ledger_path));
    check(led_a.find("\"project\":\"pon_alpha\"") != std::string::npos,
          "alpha ledger records its own id");
    check(led_b.find("\"project\":\"pon_beta\"") != std::string::npos,
          "beta ledger records its own id");
    check(led_a.find("pon_beta") == std::string::npos, "alpha ledger never names beta");
    check(led_b.find("pon_alpha") == std::string::npos, "beta ledger never names alpha");

    /* SLA + counters survive an rc=42-style restart. */
    const uint64_t alpha_deadline = reg.get("pon_alpha")->sla_deadline_ns;
    const uint64_t beta_deadline = reg.get("pon_beta")->sla_deadline_ns;
    check(alpha_deadline == 10000001000ull, "alpha SLA deadline is started_ns + duration_s");
    check(beta_deadline == 100000001000ull, "beta SLA deadline is started_ns + duration_s");
    {
        ProjectRegistry restarted;
        check(restarted.attach_portfolio(fx.portfolio_db.string(), &err),
              "restart attaches the same portfolio: " + err);
        check(restarted.open(alpha_seed, &err), "alpha reloads: " + err);
        check(restarted.open(beta_seed, &err), "beta reloads: " + err);
        const auto* ra = restarted.get("pon_alpha");
        const auto* rb = restarted.get("pon_beta");
        check(ra != nullptr && ra->sla_deadline_ns == alpha_deadline,
              "alpha SLA survives restart");
        check(rb != nullptr && rb->sla_deadline_ns == beta_deadline, "beta SLA survives restart");
        check(ra != nullptr && ra->cycles_used == 3, "alpha cycles survive restart");
        check(rb != nullptr && rb->cycles_used == 1, "beta cycles survive restart");
        check(ra != nullptr && ra->depends_on_id == "cyber-harness-v1",
              "V1-first dependency edge survives restart");
    }
}

void test_rights_and_typed_refusals() {
    OnboardFixture fx;
    ProjectRegistry reg;
    std::string err;

    ProjectContext owned;
    owned.id = "pon_owned";
    owned.root = fx.root_a.string();
    owned.ledger_dir = fx.ledger_dir.string();
    owned.rights = "owned";
    check(reg.open(owned, &err), "operator-owned local root accepted: " + err);
    const auto* o = reg.get("pon_owned");
    check(o != nullptr && o->rights_class == "OwnerAuthorized",
          "owned root records OwnerAuthorized");
    check(o != nullptr && o->rights_decision == "Allow", "owned root is allowed for local use");

    /* The one hard rights boundary: unowned QUARANTINE material. */
    cyber::workspace::RightsBasis quarantine;
    quarantine.cls = cyber::workspace::RightsClass::UnknownQuarantine;
    check(cyber::kg::decide_provenance_use(quarantine, cyber::workspace::UsePurpose::Export) ==
              cyber::workspace::RightsDecision::Deny,
          "unowned QUARANTINE basis refuses export");
    check(cyber::kg::decide_provenance_use(quarantine, cyber::workspace::UsePurpose::Pack) ==
              cyber::workspace::RightsDecision::Deny,
          "unowned QUARANTINE basis refuses pack");
    quarantine.operator_owned = true;
    check(cyber::kg::decide_provenance_use(quarantine, cyber::workspace::UsePurpose::Export) ==
              cyber::workspace::RightsDecision::Allow,
          "locally owned QUARANTINE is provenance, not an export gate");

    /* A declared rights_basis is authoritative: QUARANTINE is not promoted to
     * operator-owned just because the root is local, and it really gates use. */
    const fs::path qtoml = fx.base / "quarantine.toml";
    write_text(qtoml, "[project]\nid = \"pon_quarantine\"\nroot = \"" + fx.root_a.string() +
                          "\"\nrights_basis = \"QUARANTINE\"\n");
    ProjectContext qctx;
    qctx.id = "pon_quarantine";
    qctx.ledger_dir = fx.ledger_dir.string();
    check(cyber::project::load_project_config(qtoml.string(), "", &qctx, nullptr, &err),
          "QUARANTINE descriptor loads: " + err);
    check(qctx.rights_basis == "QUARANTINE", "rights_basis is parsed exactly");
    ProjectRegistry qreg;
    check(qreg.open(qctx, &err), "quarantined project registers (held, not silently dropped): " + err);
    check(qreg.get("pon_quarantine") != nullptr &&
              qreg.get("pon_quarantine")->rights_quarantined,
          "the registry records the declared quarantine");
    std::string why;
    check(!qreg.authorize_use("pon_quarantine", cyber::workspace::UsePurpose::Export, &why),
          "QUARANTINE refuses export");
    check(why.rfind("NODATA:rights-denied:UnknownQuarantine:Export", 0) == 0,
          "export refusal is typed: " + why);
    check(!qreg.authorize_use("pon_quarantine", cyber::workspace::UsePurpose::Transfer, &why),
          "QUARANTINE refuses transfer");
    check(!qreg.record_cycle("pon_quarantine", "{}", &why) && why == "NODATA:rights-quarantined",
          "QUARANTINE refuses a work cycle");

    const fs::path ptoml = fx.base / "permissive.toml";
    write_text(ptoml, "[project]\nid = \"pon_permissive\"\nroot = \"" + fx.root_a.string() +
                          "\"\nrights_basis = \"PERMISSIVE_OSS\"\n");
    ProjectContext pctx;
    pctx.id = "pon_permissive";
    check(cyber::project::load_project_config(ptoml.string(), "", &pctx, nullptr, &err),
          "PERMISSIVE_OSS descriptor loads: " + err);
    ProjectRegistry preg;
    check(preg.open(pctx, &err), "permissive project registers: " + err);
    check(preg.get("pon_permissive") != nullptr &&
              preg.get("pon_permissive")->rights_class == "Permissive",
          "PERMISSIVE_OSS records the Permissive licence class");
    check(!preg.authorize_use("pon_permissive", cyber::workspace::UsePurpose::Export, &why) &&
              why.find("RequireAuthorization") != std::string::npos,
          "non-owned permissive export requires authorization, never a silent allow: " + why);

    /* Malformed descriptors: typed refusal naming the field, never a default. */
    const fs::path bad = fx.base / "bad.toml";
    auto expect_refusal = [&](const std::string& body, const std::string& prefix,
                             const std::string& what) {
        write_text(bad, body);
        ProjectContext ctx;
        ctx.id = "pon_alpha";
        std::string e;
        const bool ok = cyber::project::load_project_config(bad.string(), fx.root_a.string(), &ctx,
                                                           nullptr, &e);
        check(!ok, what + " is refused");
        check(e.rfind(prefix, 0) == 0, what + " names " + prefix + " (got " + e + ")");
    };
    expect_refusal("[project]\nid = \"pon_alpha\"\n[quota]\nmax_cycles = \"three\"\n",
                   "NODATA:project-toml-bad-value:max_cycles", "non-numeric max_cycles");
    expect_refusal("[project]\nid = \"pon_alpha\"\n[quota]\nmax_rss_mib = -5\n",
                   "NODATA:project-toml-bad-value:max_rss_mib", "negative max_rss_mib");
    expect_refusal("[project]\nroot = /unquoted\n", "NODATA:project-toml-bad-value:root",
                   "unquoted root");
    expect_refusal("[project]\nthis line has no equals\n", "NODATA:project-toml-bad-line:2",
                   "line without '='");
    expect_refusal("[project\nid = \"pon_alpha\"\n", "NODATA:project-toml-bad-header:1",
                   "unterminated section header");
    expect_refusal("[project]\nid = \"someone_else\"\n", "NODATA:project-id-mismatch",
                   "descriptor id that disagrees with the registry id");

    /* V1 descriptor values: every malformed or unknown value names its field. */
    expect_refusal("[project]\nrights_basis = \"GPL\"\n",
                   "NODATA:project-toml-bad-value:rights_basis", "unknown rights_basis");
    expect_refusal("[project]\ndepends_on = \"\"\n",
                   "NODATA:project-toml-bad-value:depends_on", "empty depends_on");
    expect_refusal("[project]\ndomain_packs = \"cpp_code\"\n",
                   "NODATA:project-toml-bad-value:domain_packs", "non-array domain_packs");
    expect_refusal("[project]\nroot = \"/a\"\nrepo_root = \"/b\"\n",
                   "NODATA:project-toml-conflicting-field:repo_root",
                   "conflicting root/repo_root");
    expect_refusal("[envelope]\nram_target_gib = \"lots\"\n",
                   "NODATA:project-toml-bad-value:ram_target_gib", "non-numeric ram_target_gib");
    expect_refusal("[envelope]\nvram_ceiling_mib = -1\n",
                   "NODATA:project-toml-bad-value:vram_ceiling_mib", "negative vram_ceiling_mib");
    expect_refusal("[envelope]\nquiet_hours_local = \"25:00-09:00\"\n",
                   "NODATA:project-toml-bad-value:quiet_hours_local", "invalid quiet hours");
    expect_refusal("[envelope]\nram_target_gb = 4.0\n",
                   "NODATA:project-toml-unknown-key:envelope:ram_target_gb",
                   "unknown envelope key");
    expect_refusal("[sla]\nenabled = maybe\n", "NODATA:project-toml-bad-value:enabled",
                   "non-bool sla enabled");
    expect_refusal("[sla]\nenabled = true\nduration_s = 0\n",
                   "NODATA:project-toml-bad-value:sla.duration_s", "enabled SLA without duration");
    expect_refusal("[sla]\npriority_rank = -2\n",
                   "NODATA:project-toml-bad-value:priority_rank", "negative priority_rank");
    expect_refusal("[sla]\ndeadline = 5\n", "NODATA:project-toml-unknown-key:sla:deadline",
                   "unknown sla key");

    /* Positive control: an integer literal is a valid TOML float. */
    write_text(bad, "[project]\nid = \"pon_alpha\"\nroot = \"" + fx.root_a.string() +
                         "\"\n[envelope]\nram_target_gib = 4\n[quota]\nmax_cycles = 1\n");
    ProjectContext int_env;
    int_env.id = "pon_alpha";
    check(cyber::project::load_project_config(bad.string(), "", &int_env, nullptr, &err),
          "integer envelope value is accepted: " + err);
    check(int_env.envelope.ram_target_gib == 4.0, "integer ram_target_gib parsed exactly");

    ProjectContext missing;
    missing.id = "pon_alpha";
    std::string e;
    check(!cyber::project::load_project_config((fx.base / "absent.toml").string(),
                                              fx.root_a.string(), &missing, nullptr, &e),
          "missing descriptor is refused");
    check(e.rfind("NODATA:project-toml-unreadable", 0) == 0,
          "missing descriptor is typed: " + e);

    /* Envelope keys have a typed home and must not leak into ProjectQuota. */
    const fs::path env = fx.base / "envelope.toml";
    write_text(env,
               "[project]\nid = \"pon_alpha\"\n[envelope]\nram_target_gib = 4.0\n"
               "ram_ceiling_gib = 8.0\nstorage_ceiling_gib = 250.0\nvram_ceiling_mib = 7680\n"
               "quiet_hours_local = \"21:00-09:00\"\n");
    ProjectContext envelope_ctx;
    envelope_ctx.id = "pon_alpha";
    check(cyber::project::load_project_config(env.string(), fx.root_a.string(), &envelope_ctx,
                                             nullptr, &e),
          "[envelope] descriptor loads");
    check(envelope_ctx.quota.max_rss_mib == 0 && envelope_ctx.quota.max_cycles == 0,
          "[envelope] limits do not leak into ProjectQuota");
    check(envelope_ctx.envelope.present && envelope_ctx.envelope.ram_target_gib == 4.0 &&
              envelope_ctx.envelope.ram_ceiling_gib == 8.0 &&
              envelope_ctx.envelope.storage_ceiling_gib == 250.0 &&
              envelope_ctx.envelope.vram_ceiling_mib == 7680 &&
              envelope_ctx.envelope.quiet_hours_local == "21:00-09:00",
          "[envelope] every field lands in its typed ProjectEnvelope");
}

void test_negative_required_fields() {
    OnboardFixture fx;
    const fs::path toml = fx.base / "project.toml";
    std::string err;

    /* id removed: refused, naming the field; the directory name is never a default id. */
    write_text(toml, "[project]\nroot = \"" + fx.root_a.string() + "\"\n");
    ProjectContext no_id;
    check(cyber::project::load_project_config(toml.string(), fx.root_a.string(), &no_id, nullptr,
                                             &err),
          "descriptor without id still loads");
    check(no_id.id.empty(), "id was not defaulted from the directory name");
    ProjectRegistry reg;
    check(!reg.open(no_id, &err), "registry refuses a context without id");
    check(err == "NODATA:empty-id", "refusal names the id field: " + err);

    /* root removed and no fallback exists: refused, naming the field. */
    write_text(toml, "[project]\nid = \"pon_orphan\"\n");
    ProjectContext no_root;
    no_root.id = "pon_orphan";
    const fs::path absent = fx.base / "not-a-root";
    check(cyber::project::load_project_config(toml.string(), absent.string(), &no_root, nullptr,
                                             &err),
          "descriptor without root loads against a fallback");
    check(!reg.open(no_root, &err), "registry refuses a root that does not exist");
    check(err == "NODATA:missing-root", "refusal names the root field: " + err);

    /* Documented legacy default: an existing fallback is adopted by the
     * permissive helper.  The strict V1 init path refuses instead. */
    write_text(toml, "[project]\nid = \"pon_defaulted\"\n");
    ProjectContext defaulted;
    defaulted.id = "pon_defaulted";
    check(cyber::project::load_project_config(toml.string(), fx.root_b.string(), &defaulted,
                                             nullptr, &err),
          "descriptor without root loads");
    check(defaulted.root == fx.root_b.string(), "absent root falls back to the caller root");

    /* Strict V1 init path: no silent fallback even when one exists. */
    write_text(toml, "[project]\nid = \"pon_defaulted\"\n[quota]\nmax_cycles = 5\n");
    ProjectContext strict_root;
    strict_root.id = "pon_defaulted";
    check(!cyber::project::load_project_descriptor(toml.string(), &strict_root, nullptr, &err),
          "strict V1 descriptor refuses an absent root");
    check(err == "NODATA:project-toml-missing-field:root",
          "root refusal names the field: " + err);

    /* An optional quota key removed is unbounded for the legacy helper, and a
     * recorded (not silent) default; the strict path refuses it. */
    write_text(toml, "[project]\nid = \"pon_unbounded\"\nroot = \"" + fx.root_a.string() +
                         "\"\n[quota]\nmax_rss_mib = 256\n");
    ProjectContext no_cycles;
    no_cycles.id = "pon_unbounded";
    check(cyber::project::load_project_config(toml.string(), fx.root_a.string(), &no_cycles,
                                             nullptr, &err),
          "descriptor without max_cycles loads");
    check(no_cycles.quota.max_cycles == 0, "absent max_cycles means unbounded");
    check(!no_cycles.quota_max_cycles_declared, "the unbounded default is recorded, not silent");
    check(no_cycles.quota.max_rss_mib == 256, "present max_rss_mib is parsed exactly");

    ProjectContext strict_cycles;
    strict_cycles.id = "pon_unbounded";
    check(!cyber::project::load_project_descriptor(toml.string(), &strict_cycles, nullptr, &err),
          "strict V1 descriptor refuses silently unbounded cycles");
    check(err == "NODATA:project-toml-missing-field:max_cycles",
          "max_cycles refusal names the field: " + err);
}

/* -------------------------------------------------------- domain packs -- */

/* Build a real domain pack against the shipped ABI header. */
struct PackSpec {
    uint32_t    abi_version = CYBER_DOMAIN_PACK_ABI_V1;
    uint32_t    struct_size = 0; // 0 => sizeof(CyberPackManifestV1)
    std::string build_cmd = "g++ -std=c++23 -c {SRC}";
    std::string test_cmd = "ctest --output-on-failure";
    std::string rights_policy = "OPERATOR_OWNED";
    bool        link_crypto = false;
};

std::string test_pack_source(const PackSpec& spec) {
    std::ostringstream s;
    s << "#include \"cyber/domain_pack_abi.hpp\"\n"
      << "#include <cstdint>\n"
      << "extern \"C\" {\n"
      << "static const CyberPackManifestV1 kManifest = {\n"
      << "    " << spec.abi_version << "u,\n"
      << "    "
      << (spec.struct_size == 0
              ? "static_cast<uint32_t>(sizeof(CyberPackManifestV1))"
              : std::to_string(spec.struct_size) + "u")
      << ",\n"
      << "    \"pon_test_pack\", \"cpp\", \"" << spec.build_cmd << "\", \""
      << spec.test_cmd << "\", nullptr, \"" << spec.rights_policy << "\", 0, 1, 0};\n"
      << "const CyberPackManifestV1* cyber_domain_pack_manifest_v1(void) { return &kManifest; }\n"
      << "int32_t cyber_domain_pack_verify_v1(const char*, const char*, CyberOracleVerdictV1*)"
         " { return 0; }\n"
      << "}\n";
    if (spec.link_crypto) {
        s << "#include <openssl/sha.h>\n"
          << "extern \"C\" int pon_crypto_probe(void) {\n"
          << "    unsigned char out[SHA256_DIGEST_LENGTH];\n"
          << "    const unsigned char* rc = SHA256("
             "reinterpret_cast<const unsigned char*>(\"x\"), 1, out);\n"
          << "    return rc == nullptr ? 1 : 0;\n"
          << "}\n";
    }
    return s.str();
}

void test_domain_pack_contract() {
    OnboardFixture fx;

    /* The shipped pack-shaped type is still the doc synthesis pack. */
    cyber::doc::DocSynthesisPack doc_pack;
    check(doc_pack.pack_id() == "doc_synthesis", "the shipped pack id is doc_synthesis");

    const fs::path src_root = find_source_root();
    check(!src_root.empty(), "source root is locatable for the pack include path");
    const std::string include_flag = "-I" + (src_root / "include").string();

    auto build_pack = [&](const std::string& name, const PackSpec& spec) -> fs::path {
        const fs::path src = fx.base / (name + ".cpp");
        const fs::path so = fx.base / (name + ".so");
        write_text(src, test_pack_source(spec));
        std::string cmd = "g++ -std=c++17 -shared -fPIC -O1 " + include_flag + " -o " +
                          so.string() + " " + src.string();
        if (spec.link_crypto) cmd += " -lcrypto";
        check(std::system(cmd.c_str()) == 0, "build test pack " + name);
        return so;
    };
    auto load = [](const fs::path& so, const std::string& expected,
                   const std::string& computed = {},
                   const fs::path& root = {}) {
        return cyber::domain::load_native_domain_pack(so, expected, computed, root);
    };

    const fs::path so_v1 = build_pack("pack_v1", PackSpec{});
    const std::string sha_v1 = cyber::core::sha256_hex(read_all(so_v1));

    cyber::domain::LoadedDomainPack loaded =
        cyber::domain::load_native_domain_pack(so_v1, sha_v1);
    check(loaded.load_error.empty(), "v1 pack loads: " + loaded.load_error);
    check(loaded.manifest.pack_id != nullptr &&
              std::string(loaded.manifest.pack_id) == "pon_test_pack",
          "manifest pack_id is read");
    check(loaded.manifest.test_cmd != nullptr &&
              std::string(loaded.manifest.test_cmd) == "ctest --output-on-failure",
          "manifest test_cmd is read");
    check(loaded.pack_sha256 == sha_v1, "loaded pack records its SHA-256 pin");
    check(loaded.verify_fn != nullptr, "optional verify symbol is resolved");

    {
        auto bad = load(so_v1, "deadbeef");
        check(bad.load_error == "DOMAIN_PACK_SHA256_MISMATCH",
              "SHA mismatch refused: " + bad.load_error);
    }
    {
        auto bad = load(so_v1, sha_v1, "deadbeef");
        check(bad.load_error == "DOMAIN_PACK_SHA256_MISMATCH",
              "caller-computed SHA mismatch refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.abi_version = 2u;
        const fs::path so = build_pack("pack_v2", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error == "ABI_VERSION_OR_SIZE_MISMATCH",
              "ABI v2 pack is refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.struct_size = static_cast<uint32_t>(sizeof(CyberPackManifestV1)) - 1u;
        const fs::path so = build_pack("pack_size", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error == "ABI_VERSION_OR_SIZE_MISMATCH",
              "wrong struct_size is refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.test_cmd = "-fsyntax-only";
        const fs::path so = build_pack("pack_stub", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error == "HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD",
              "-fsyntax-only pack is refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.test_cmd = "true";
        const fs::path so = build_pack("pack_vacuous", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error == "HONESTY_FLOOR_REJECTED_SYNTAX_ONLY_TEST_CMD",
              "vacuous `true` test command is refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.link_crypto = true;
        const fs::path so = build_pack("pack_crypto", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error.rfind("DOMAIN_PACK_R19_CRYPTO_SYMBOL:", 0) == 0,
              "R19 crypto symbol is refused: " + bad.load_error);
    }
    {
        auto bad = load(fx.base / "absent.so", sha_v1);
        check(bad.load_error.rfind("DOMAIN_PACK_READ_FAILED", 0) == 0,
              "absent pack is refused: " + bad.load_error);
    }

    /* Pack confinement enforced by the real Landlock sandbox. */
    const fs::path wt = fx.base / "worktree";
    const fs::path outside = fx.base / "outside_secret.txt";
    write_text(wt / "inside.txt", "inside-worktree\n");
    write_text(outside, "outside-worktree-secret\n");
    const int abi = cyber::sandbox::query_landlock_abi_version();
    if (abi >= 1) {
        cyber::sandbox::LandlockPolicy policy;
        policy.read_only_paths = {wt.string()};
        policy.block_network = true;
        const auto res = cyber::sandbox::run_in_landlock_jail(policy, [&]() -> int {
            int mask = 0;
            {
                std::ifstream in(wt / "inside.txt");
                if (in.good()) mask |= 1;
            }
            {
                std::ifstream in(outside);
                if (in.good()) mask |= 2;
            }
            return mask;
        });
        check(res.ok, "landlock jail applied: " + res.error);
        check(res.exit_code == 1, "pack read inside worktree_root and was refused outside");
        check((res.exit_code & 2) == 0, "CW_M_PROJECT_STATE_BLEED: no read outside worktree_root");
    } else {
        std::cout << "[NODATA] landlock-unavailable: abi=" << abi
                  << " (pack confinement not exercised)\n";
    }

    /* Worktree confinement on the manifest policy (Landlock, exercised just
     * above, is the runtime enforcement). */
    {
        const fs::path wt = fx.base / "worktree";
        PackSpec outside;
        outside.test_cmd = "cat /etc/passwd";
        const fs::path so_outside = build_pack("pack_outside", outside);
        auto bad = load(so_outside, cyber::core::sha256_hex(read_all(so_outside)), {}, wt);
        check(bad.load_error.rfind("DOMAIN_PACK_PATH_OUTSIDE_WORKTREE:/etc/passwd", 0) == 0,
              "a pack naming a path outside worktree_root is refused: " + bad.load_error);

        PackSpec dotdot;
        dotdot.build_cmd = "../escape/g++ -c {SRC}";
        const fs::path so_dotdot = build_pack("pack_dotdot", dotdot);
        auto bad_dotdot =
            load(so_dotdot, cyber::core::sha256_hex(read_all(so_dotdot)), {}, wt);
        check(bad_dotdot.load_error.rfind("DOMAIN_PACK_PATH_OUTSIDE_WORKTREE:", 0) == 0,
              "a `..` path is refused: " + bad_dotdot.load_error);

        auto good = load(so_v1, sha_v1, {}, wt);
        check(good.load_error.empty(),
              "a relative command inside worktree_root loads: " + good.load_error);
    }
    {
        PackSpec spec;
        spec.rights_policy = "GPL";
        const fs::path so = build_pack("pack_bad_rights", spec);
        auto bad = load(so, cyber::core::sha256_hex(read_all(so)));
        check(bad.load_error.rfind("DOMAIN_PACK_UNKNOWN_RIGHTS_POLICY:", 0) == 0,
              "unknown rights policy is refused: " + bad.load_error);
    }
    {
        PackSpec spec;
        spec.rights_policy = "QUARANTINE";
        const fs::path so = build_pack("pack_quarantine", spec);
        auto pack = load(so, cyber::core::sha256_hex(read_all(so)));
        check(pack.load_error.empty(), "a QUARANTINE pack loads (held): " + pack.load_error);
        const auto policy = cyber::domain::domain_pack_rights_policy(pack.manifest.rights_policy);
        check(!cyber::domain::domain_pack_may_export(policy), "QUARANTINE pack may never export");
        check(cyber::domain::domain_pack_may_export(
                  cyber::domain::domain_pack_rights_policy("OPERATOR_OWNED")),
              "OPERATOR_OWNED pack may export");
    }

    /* The shipped files are real, not a [MODEL] reference in the test. */
    check(!src_root.empty() &&
              fs::exists(src_root / "include" / "cyber" / "domain_pack_abi.hpp"),
          "the shipped ABI header exists");
    check(!src_root.empty() && fs::exists(src_root / "src" / "core" / "domain_pack_loader.cpp"),
          "the shipped loader source exists");
}

/* ---------------------------------------------- project-agnostic proof -- */

void test_project_init_domain_pack_wiring() {
    OnboardFixture fx;
    const fs::path packs = fx.root_a / ".cyber" / "packs";
    fs::create_directories(packs);

    const fs::path src_root = find_source_root();
    check(!src_root.empty(), "source root is locatable for the pack include path");
    const fs::path src = packs / "pon_wired.cpp";
    const fs::path so = packs / "pon_wired.so";
    write_text(src, test_pack_source(PackSpec{}));
    const std::string build = "g++ -std=c++17 -shared -fPIC -O1 -I" +
                              (src_root / "include").string() + " -o " + so.string() + " " +
                              src.string();
    check(std::system(build.c_str()) == 0, "build the wired domain pack");
    write_text(packs / "pon_wired.so.sha256", cyber::core::sha256_hex(read_all(so)) + "\n");

    const fs::path toml = fx.root_a / ".cyber" / "project.toml";
    write_text(toml, "[project]\nid = \"pon_wired\"\nroot = \"" + fx.root_a.string() +
                         "\"\ndomain_packs = [\"pon_wired\"]\n"
                         "[quota]\nmax_cycles = 5\n");

    ProjectContext ctx;
    ctx.id = "pon_wired";
    std::string err;
    check(cyber::project::load_project_descriptor(toml.string(), &ctx, nullptr, &err),
          "V1 descriptor with a resolvable pack loads: " + err);
    check(ctx.loaded_domain_packs == std::vector<std::string>({"pon_test_pack"}),
          "declared pack was loaded through the shipped loader");
    check(ctx.domain_pack_receipt == "OK:pon_test_pack",
          "pack receipt recorded: " + ctx.domain_pack_receipt);

    /* A tampered SHA pin is a hard typed refusal. */
    write_text(packs / "pon_wired.so.sha256", "deadbeef\n");
    ProjectContext bad;
    bad.id = "pon_wired";
    check(!cyber::project::load_project_descriptor(toml.string(), &bad, nullptr, &err),
          "a bad SHA pin refuses the project");
    check(err.rfind("NODATA:domain-pack-load:pon_wired:DOMAIN_PACK_SHA256_MISMATCH", 0) == 0,
          "bad SHA refusal is typed: " + err);

    /* Without a pin file the pack is never loaded on trust. */
    fs::remove(packs / "pon_wired.so.sha256");
    ProjectContext no_pin;
    no_pin.id = "pon_wired";
    check(!cyber::project::load_project_descriptor(toml.string(), &no_pin, nullptr, &err),
          "an unpinned pack refuses the project");
    check(err.rfind("NODATA:domain-pack-sha256-missing:pon_wired", 0) == 0,
          "missing pin refusal is typed: " + err);
}

void test_project_agnostic_source() {
    const fs::path src_root = find_source_root();
    if (src_root.empty()) {
        std::cout << "[NODATA] source-root-unavailable: run from the repository root to prove the "
                     "project-agnostic grep\n";
        return;
    }
    const std::vector<std::string> needles = {"pon_alpha", "pon_beta"};
    std::uint64_t scanned = 0;
    std::uint64_t hits = 0;
    for (const char* sub : {"src", "include"}) {
        std::error_code dir_ec;
        for (const auto& entry : fs::recursive_directory_iterator(src_root / sub, dir_ec)) {
            std::error_code file_ec;
            if (!entry.is_regular_file(file_ec) || file_ec) continue;
            const std::string ext = entry.path().extension().string();
            if (ext != ".cpp" && ext != ".hpp" && ext != ".h") continue;
            ++scanned;
            const std::string text = read_all(entry.path());
            for (const auto& needle : needles) {
                if (text.find(needle) != std::string::npos) {
                    ++hits;
                    std::cerr << "[BLEED] " << entry.path().string() << " hardcodes " << needle
                              << "\n";
                }
            }
        }
    }
    check(scanned >= 50,
          "scanned the microkernel sources (" + std::to_string(scanned) + " files)");
    check(hits == 0, "no project-specific hardcoding of the throwaway project ids");
    const fs::path self = src_root / "tests" / "test_project_onboard.cpp";
    check(fs::exists(self) && read_all(self).find("pon_alpha") != std::string::npos,
          "the grep needle is real (present in this test)");
}

/* ------------------------------------------- Plan 01 §8 adapter matrix -- */

void test_build_adapter_matrix() {
    const fs::path cpp_root = make_root("matrix_cpp");
    write_text(cpp_root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(matrix_fixture CXX)\n"
               "add_library(matrix src/main.cpp)\n");
    write_text(cpp_root / "src" / "main.cpp", "int matrix_main() { return 0; }\n");

    const OnboardReport cpp = cyber::adapter::onboard_project(cpp_root.string());
    CHECK(cpp.ok, "onboard_project failed on the matrix fixture");
    bool cmake_detected = false;
    bool cargo_typed = false;
    for (const auto& row : cpp.adapter_matrix) {
        CHECK(row.status == "DETECTED" || row.status.rfind("NODATA:", 0) == 0,
              "matrix row is neither evidence nor typed NODATA: " + row.adapter + "=" +
                  row.status);
        if (row.adapter == "cmake") {
            cmake_detected = row.status == "DETECTED" && row.unit_count >= 1 &&
                             !row.manifests.empty();
        }
        if (row.adapter == "cargo") {
            cargo_typed = row.status == "NODATA:no-manifest" && row.unit_count == 0;
        }
    }
    CHECK(cmake_detected, "the cmake adapter has no evidence row");
    CHECK(cargo_typed, "an undetected adapter is not an explicit typed NODATA row");

    const fs::path unknown_root = make_root("matrix_unknown");
    write_text(unknown_root / "BUILD.bazel", "cc_library(name = \"x\")\n");
    const OnboardReport unknown = cyber::adapter::onboard_project(unknown_root.string());
    CHECK(unknown.ok, "onboarding an unsupported build system failed");
    CHECK(unknown.units.empty(), "an unsupported manifest was guessed into a unit");
    CHECK(nodata_has(unknown, "NODATA:no-build-adapter"),
          "an unsupported repo did not report NODATA:no-build-adapter");
}

/* ------------------- Plan 01 §2.2 / Plan 04 §2 grammar + AST ------- */

void test_ast_grammar_dispatch() {
    const fs::path root = make_root("ast_csharp");
    write_text(root / "app.csproj",
               "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>"
               "<TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>\n");
    write_text(root / "Program.cs",
               "class P { static void Main() { System.Console.WriteLine(1); } }\n");

    const auto grammar = cyber::adapter::probe_grammar("csharp");
    const OnboardReport r = cyber::adapter::onboard_project(root.string());
    CHECK(r.ok, "onboarding the csharp fixture failed");

    bool grammar_row = false;
    for (const auto& g : r.grammars) {
        if (g.lang_id != "csharp") continue;
        grammar_row = true;
        CHECK(g.status == "LOADED" || g.status.rfind("NODATA:", 0) == 0,
              "grammar row is neither evidence nor NODATA: " + g.status);
        CHECK(g.lsp_status == "AVAILABLE" || g.lsp_status.rfind("NODATA:", 0) == 0,
              "LSP row is neither evidence nor NODATA: " + g.lsp_status);
    }
    CHECK(grammar_row, "no csharp grammar row");

    bool file_row = false;
    for (const auto& e : r.ast_evidence) {
        if (e.lang_id != "csharp" || e.path != "Program.cs") continue;
        file_row = true;
        CHECK(e.parse_status == "PARSED", "csharp file did not parse: " + e.parse_status);
        if (grammar.grammar_loaded) {
            CHECK(e.engine == "tree-sitter",
                  "an installed grammar did not dispatch to tree-sitter: " + e.engine);
            CHECK(e.grammar_status == "LOADED", "tree-sitter dispatch lost its LOADED grammar");
            CHECK(e.node_count > 0, "tree-sitter produced no nodes");
        } else {
            CHECK(e.engine == "native-lexer",
                  "absent grammar did not fall back to the native lexer: " + e.engine);
            CHECK(e.grammar_status.rfind("NODATA:", 0) == 0,
                  "absent grammar lost its typed reason: " + e.grammar_status);
            CHECK(e.native_symbols > 0, "native fallback produced no symbols");
            CHECK(nodata_has(r, "csharp"),
                  "the grammar NODATA is not surfaced in the report");
        }
    }
    CHECK(file_row, "Program.cs was not ingested");
    CHECK(r.profile_toml.find("[[ast.grammar]]") != std::string::npos,
          "profile lacks grammar rows");
    CHECK(r.profile_sha256 == cyber::core::sha256_hex(r.profile_toml),
          "profile SHA does not match its own text");
}

/* ------------------------------- Plan 01 §5 production mission bootstrap -- */

void test_mission_bootstrap_production_init() {
    const fs::path root = make_root("mission_bootstrap");
    write_text(root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(mission_fixture CXX)\n"
               "add_library(m src/m.cpp)\n");
    write_text(root / "src" / "m.cpp", "int m() { return 0; }\n");
    write_text(root / ".cyber" / "mission.md",
               "# Mission\n"
               "Raise verify.mull_kill_rate to 0.90.\n"
               "Keep hw.harness_rss_mib under 250.\n");

    const auto init = cyber::adapter::cyber_init_repo(root.string());
    CHECK(init.ok, "cyber_init_repo failed: " + init.error);
    CHECK(!init.mission_db_path.empty(), "the init path did not report a mission db");
    CHECK(fs::exists(init.mission_db_path), "the init path did not create the mission db");
    CHECK(init.bars_seeded == cyber::adapter::universal_frontier_bars().size(),
          "the init path did not seed every universal bar");
    CHECK(init.clauses_compiled == 2, "the init path did not compile the mission directives");

    const auto again = cyber::adapter::cyber_init_repo(root.string());
    CHECK(again.ok, "idempotent re-init failed: " + again.error);
    CHECK(again.bars_seeded == init.bars_seeded, "re-init duplicated frontier bars");
    CHECK(again.clauses_compiled == init.clauses_compiled, "re-init duplicated mission clauses");

    cyber::storage::AsyncWalWriter wal(init.mission_db_path, true);
    std::string qerr;
    int64_t bars = 0;
    {
        auto rd = wal.open_reader();
        CHECK(rd.query_int64("SELECT COUNT(*) FROM frontier_bars", bars, &qerr) == SQLITE_OK,
              "frontier bar count failed: " + qerr);
        int64_t clauses = 0;
        CHECK(rd.query_int64("SELECT COUNT(*) FROM mission_clauses", clauses, &qerr) == SQLITE_OK,
              "mission clause count failed: " + qerr);
        CHECK(clauses == 2, "mission directives were not persisted");
    }
    CHECK(bars == static_cast<int64_t>(cyber::adapter::universal_frontier_bars().size()),
          "persisted bar count differs from the universal bar set");

    cyber::adapter::MissionCompiler compiler;
    const auto clause = compiler.compile_clause(
        wal, ".cyber/mission.md", "Raise verify.mull_kill_rate after the fixture",
        "Signed bar mutation", "verify.mull_kill_rate", 1.0, 0.90);
    CHECK(clause.ok, "compile_clause failed: " + clause.error);
    const cyber::adapter::FrontierBarSpec bar{
        "verify.mull_kill_rate", "Oracle Strength", "MAX", 0.70, 0.90, 0.95,
        "fixture mutation"};
    const auto mutation = compiler.mutate_frontier_bar(
        wal, "unit-test-operator-key", "operator", clause.clause_sha256, bar);
    CHECK(mutation.ok && mutation.receipt.receipt_sha256.size() == 64,
          "signed bar mutation failed: " + mutation.error);
    {
        auto rd = wal.open_reader();
        int64_t receipts = 0;
        CHECK(rd.query_int64("SELECT COUNT(*) FROM mutation_receipts", receipts, &qerr) ==
                  SQLITE_OK,
              "mutation receipt count failed: " + qerr);
        CHECK(receipts == 1, "the signed bar mutation receipt was not persisted");
    }

    /* The onboarding path uses the same bootstrap, but only when apply is set. */
    const fs::path onboard_root = make_root("mission_onboard");
    write_text(onboard_root / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\nproject(onboard_mission CXX)\n");
    write_text(onboard_root / "plans" / "p.md", "- Raise verify.test_pass_rate to 1.0\n");
    OnboardOptions dry;
    dry.mission_db_path = (onboard_root / "dry.db").string();
    const OnboardReport dry_report = cyber::adapter::onboard_project(onboard_root.string(), dry);
    CHECK(dry_report.ok, "read-only onboarding failed");
    CHECK(!fs::exists(dry.mission_db_path), "read-only onboarding seeded a mission db");
    OnboardOptions apply_opts;
    apply_opts.apply = true;
    apply_opts.mission_db_path = (onboard_root / "onboard.db").string();
    const OnboardReport applied_report =
        cyber::adapter::onboard_project(onboard_root.string(), apply_opts);
    CHECK(applied_report.ok, "onboarding with a mission db failed");
    CHECK(fs::exists(apply_opts.mission_db_path), "onboarding did not seed the mission db");
    {
        cyber::storage::AsyncWalWriter onboard_wal(apply_opts.mission_db_path, true);
        auto rd = onboard_wal.open_reader();
        int64_t onboard_bars = 0;
        CHECK(rd.query_int64("SELECT COUNT(*) FROM frontier_bars", onboard_bars, &qerr) ==
                  SQLITE_OK,
              "onboard bar count failed: " + qerr);
        CHECK(onboard_bars ==
                  static_cast<int64_t>(cyber::adapter::universal_frontier_bars().size()),
              "onboarding did not seed every universal bar");
    }

    /* Empty mission text preserves bootstrap behavior: bars seeded, no
     * clauses invented, and a second call is idempotent. */
    const fs::path empty_db = root / "empty_mission.db";
    const auto empty_boot =
        cyber::adapter::bootstrap_mission_ssot(empty_db.string(), "");
    CHECK(empty_boot.ok, "empty-mission bootstrap failed: " + empty_boot.error);
    CHECK(empty_boot.bars_present ==
              static_cast<uint32_t>(cyber::adapter::universal_frontier_bars().size()),
          "empty-mission bootstrap did not seed every universal bar");
    CHECK(empty_boot.clause_sha256.empty(),
          "empty mission text invented a clause");
    const auto empty_again =
        cyber::adapter::bootstrap_mission_ssot(empty_db.string(), "");
    CHECK(empty_again.ok && empty_again.bars_present == empty_boot.bars_present,
          "empty-mission bootstrap is not idempotent");
    {
        cyber::storage::AsyncWalWriter empty_wal(empty_db.string(), true);
        auto rd = empty_wal.open_reader();
        int64_t empty_clauses = -1;
        CHECK(rd.query_int64("SELECT COUNT(*) FROM mission_clauses", empty_clauses, &qerr) ==
                  SQLITE_OK,
              "empty-mission clause count failed: " + qerr);
        CHECK(empty_clauses == 0, "empty mission text persisted a clause");
    }
}

/* ------------------------- Plan 01 §13 / REQ-A01-13..17 profile settings -- */

void test_local_profile_settings() {
    const fs::path root = make_root("local_profile");
    const fs::path path = root / "profile.toml";
    const std::string path_s = path.string();

    const auto absent = cyber::adapter::load_local_profile(path_s);
    CHECK(absent.ok && !absent.present, "an absent profile is not a default-ok read");
    CHECK(absent.profile.grants.empty(), "an absent profile invented a grant");
    CHECK(!cyber::adapter::profile_grant_allows(absent.profile, "cpp", "parse", 1),
          "an absent profile allowed a capability");
    CHECK(!cyber::adapter::profile_may_learn(absent.profile, true),
          "an absent profile synthesized templates");
    CHECK(cyber::adapter::profile_may_learn(absent.profile, false),
          "an absent profile cannot even observe counters");

    cyber::adapter::LocalProfile p;
    p.learning = cyber::adapter::LearningClass::LearnLocal;
    p.ui_theme = "compact";
    cyber::adapter::ProfileGrant grant;
    grant.extension_id = "packs/languages/cpp";
    grant.version = "1.2.0";
    grant.capabilities = {"parse", "lsp"};
    grant.scope = "repo:demo";
    grant.expires_ns = 1000;
    grant.receipt_sha256 = cyber::core::sha256_hex("grant");
    p.grants.push_back(grant);
    const std::string text = cyber::adapter::serialize_local_profile(p);
    write_text(path, text);
    CHECK(::chmod(path.c_str(), 0600) == 0, "chmod 0600 failed");

    const auto loaded = cyber::adapter::load_local_profile(path_s);
    CHECK(loaded.ok && loaded.present, "roundtrip load failed: " + loaded.error);
    CHECK(loaded.profile_sha256 == cyber::adapter::local_profile_sha256(loaded.profile),
          "the profile sha is not recomputable");
    CHECK(cyber::adapter::serialize_local_profile(loaded.profile) == text,
          "the profile roundtrip changed bytes");
    CHECK(cyber::adapter::profile_grant_allows(loaded.profile, "packs/languages/cpp", "parse",
                                              999),
          "a granted capability was denied");
    CHECK(!cyber::adapter::profile_grant_allows(loaded.profile, "packs/languages/cpp",
                                               "mutator", 999),
          "a capability outside the grant was allowed");
    CHECK(!cyber::adapter::profile_grant_allows(loaded.profile, "packs/languages/cpp", "parse",
                                               1001),
          "an expired grant was allowed");

    write_text(path, "profile_version = nope\n");
    (void)::chmod(path.c_str(), 0600);
    const auto malformed = cyber::adapter::load_local_profile(path_s);
    CHECK(!malformed.ok && malformed.error.rfind("NODATA:profile-malformed", 0) == 0,
          "a malformed profile was not a typed refusal: " + malformed.error);
    CHECK(malformed.profile.learning == cyber::adapter::LearningClass::ObserveNone,
          "a malformed profile did not fail closed");

    write_text(path, "profile_version = 2\n");
    (void)::chmod(path.c_str(), 0600);
    const auto too_new = cyber::adapter::load_local_profile(path_s);
    CHECK(!too_new.ok && too_new.error.rfind("NODATA:profile-too-new", 0) == 0,
          "a too-new profile was not refused: " + too_new.error);

    write_text(path, "profile_version = 1\n[privacy]\nlearning = \"LEARN_EVERYTHING\"\n");
    (void)::chmod(path.c_str(), 0600);
    const auto unknown = cyber::adapter::load_local_profile(path_s);
    CHECK(!unknown.ok &&
              unknown.error.rfind("NODATA:profile-learning-class-unknown", 0) == 0,
          "an unknown learning class was not refused: " + unknown.error);
    CHECK(unknown.profile.learning == cyber::adapter::LearningClass::ObserveNone,
          "an unknown learning class did not fail closed");
    CHECK(!cyber::adapter::profile_may_learn(unknown.profile, true),
          "an unknown learning class authorized synthesis");

    write_text(path, text);
    (void)::chmod(path.c_str(), 0644);
    const auto insecure = cyber::adapter::load_local_profile(path_s);
    CHECK(!insecure.ok && insecure.error == "NODATA:profile-permissions-insecure",
          "an insecure profile mode was accepted: " + insecure.error);
    (void)::chmod(path.c_str(), 0600);

    /* Invalid grants fail closed with typed NODATA and no executable grant. */
    {
        using cyber::adapter::LocalProfile;
        LocalProfile bad = p;
        bad.grants[0].receipt_sha256 = "not-a-receipt";
        write_text(path, cyber::adapter::serialize_local_profile(bad));
        (void)::chmod(path.c_str(), 0600);
        const auto r = cyber::adapter::load_local_profile(path_s);
        CHECK(!r.ok && r.error.rfind("NODATA:profile-grant-unreceipted", 0) == 0,
              "an unreceipted grant was accepted: " + r.error);
        CHECK(r.profile.grants.empty() &&
                  r.profile.learning == cyber::adapter::LearningClass::ObserveNone,
              "an unreceipted grant did not fail closed");

        bad = p;
        bad.grants[0].capabilities = {"rootkit"};
        write_text(path, cyber::adapter::serialize_local_profile(bad));
        (void)::chmod(path.c_str(), 0600);
        const auto r2 = cyber::adapter::load_local_profile(path_s);
        CHECK(!r2.ok && r2.error.rfind("NODATA:profile-grant-capability-unknown", 0) == 0,
              "an unknown grant capability was accepted: " + r2.error);

        bad = p;
        bad.grants[0].scope.clear();
        write_text(path, cyber::adapter::serialize_local_profile(bad));
        (void)::chmod(path.c_str(), 0600);
        const auto r3 = cyber::adapter::load_local_profile(path_s);
        CHECK(!r3.ok && r3.error.rfind("NODATA:profile-grant-incomplete", 0) == 0,
              "a scopeless grant was accepted: " + r3.error);

        bad = p;
        bad.learning = cyber::adapter::LearningClass::ShareWorkspace;
        bad.share_workspace = false;
        write_text(path, cyber::adapter::serialize_local_profile(bad));
        (void)::chmod(path.c_str(), 0600);
        const auto r4 = cyber::adapter::load_local_profile(path_s);
        CHECK(!r4.ok && r4.error.rfind("NODATA:profile-share-workspace-not-opted-in", 0) == 0,
              "SHARE_WORKSPACE without opt-in was accepted: " + r4.error);
        CHECK(r4.profile.learning == cyber::adapter::LearningClass::ObserveNone,
              "SHARE_WORKSPACE refusal did not fail closed");
    }

    /* OBSERVE_NONE is a valid explicit class that records nothing. */
    {
        cyber::adapter::LocalProfile none = p;
        none.learning = cyber::adapter::LearningClass::ObserveNone;
        none.grants.clear();
        write_text(path, cyber::adapter::serialize_local_profile(none));
        (void)::chmod(path.c_str(), 0600);
        const auto r = cyber::adapter::load_local_profile(path_s);
        CHECK(r.ok && r.present, "OBSERVE_NONE profile failed to load: " + r.error);
        CHECK(r.profile.learning == cyber::adapter::LearningClass::ObserveNone,
              "OBSERVE_NONE class did not round-trip");
        CHECK(!cyber::adapter::profile_may_learn(r.profile, false) &&
                  !cyber::adapter::profile_may_learn(r.profile, true),
              "OBSERVE_NONE authorized learning");
        CHECK(!cyber::adapter::profile_grant_allows(r.profile, "packs/languages/cpp",
                                                    "parse", 999),
              "profile load failed to preserve/deny grants under OBSERVE_NONE");
    }
    write_text(path, text);
    (void)::chmod(path.c_str(), 0600);

    const std::string key = "unit-test-settings-key";
    const auto applied = cyber::adapter::apply_local_profile_change(
        path_s, p, "planner", "operator", "nonce-1", key, 1000000, 500000);
    CHECK(applied.ok, "settings apply failed: " + applied.error);
    CHECK(applied.receipt.proposer == "planner" && applied.receipt.signer == "operator",
          "the settings receipt lost its proposer/signer");
    CHECK(cyber::adapter::verify_settings_receipt(applied.receipt, key),
          "the settings receipt does not verify");
    CHECK(!cyber::adapter::verify_settings_receipt(applied.receipt, "wrong-key"),
          "the settings receipt verified under a wrong key");
    CHECK(fs::exists(path_s + ".receipts"), "the settings receipt log is missing");
    const auto reread = cyber::adapter::load_local_profile(path_s);
    CHECK(reread.ok && reread.profile_sha256 == applied.new_profile_sha256,
          "the applied profile sha does not match the receipt");
    struct stat st {};
    CHECK(::stat(path.c_str(), &st) == 0 && (st.st_mode & 077) == 0,
          "the profile is not mode 0600");

    cyber::adapter::LocalProfile escalated = p;
    escalated.grants[0].capabilities.push_back("control_commands");
    const auto refused = cyber::adapter::apply_local_profile_change(
        path_s, escalated, "planner", "operator", "nonce-2", key, 1000001, 500000);
    CHECK(!refused.ok && refused.error.rfind("NODATA:setting-violates-invariant", 0) == 0,
          "an invariant-violating grant was accepted: " + refused.error);

    const auto self_approved = cyber::adapter::apply_local_profile_change(
        path_s, p, "operator", "operator", "nonce-3", key, 1000002, 500000);
    CHECK(!self_approved.ok && self_approved.error == "NODATA:settings-proposer-is-approver",
          "the proposer was allowed to approve its own settings change");

    const auto unsigned_change = cyber::adapter::apply_local_profile_change(
        path_s, p, "planner", "", "nonce-4", key, 1000003, 500000);
    CHECK(!unsigned_change.ok && unsigned_change.error == "NODATA:settings-unsigned",
          "an unsigned settings change was accepted");
}

/* --------------------- Plan 01 §15 TemplateStore production resolution -- */

void test_template_store_resolution() {
    const fs::path root = make_root("template_store");
    const ScopedEnv profile_env("CYBER_PROFILE_PATH",
                                (root / "absent_profile.toml").string());
    const std::string db = (root / "templates.db").string();
    {
        cyber::templates::TemplateStore store(db);
        std::string err;
        CHECK(store.open(&err), "template store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_e01";
        t.name = "E01 template";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L4_Recursive";
        t.phases = {"L2_ReasoningEngine", "no-recursion"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "template save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "template record_use failed");
        }
        CHECK(store.promote(t.id, 1.0, 3, &err), "template promote failed: " + err);
    }

    const auto r1 = cyber::templates::resolve_active_template(
        db, "workflow|turn|L4_Recursive", false);
    const auto r2 = cyber::templates::resolve_active_template(
        db, "workflow|turn|L4_Recursive", false);
    CHECK(r1.found && r1.status == "resolved", "a promoted template was not resolved: " + r1.status);
    CHECK(r2.found && r2.template_info.id == r1.template_info.id,
          "template resolution is not deterministic");
    const auto missing = cyber::templates::resolve_active_template(
        (root / "absent.db").string(), "workflow|turn|L4_Recursive", false);
    CHECK(!missing.found && missing.status == "NODATA:template-store-absent",
          "an absent store is not a typed NODATA: " + missing.status);

    CHECK(::setenv("CYBER_TEMPLATE_DB", db.c_str(), 1) == 0, "setenv failed");
    cyber::control::CognitiveTurnRequest req;
    req.ablation_stage = cyber::control::AblationStage::L4_Recursive;
    req.enable_recursion = true;
    req.raw_context = "int main() { return 0; }";
    req.user_query = "summarize the fixture";
    const auto applied = cyber::control::prepare_cognitive_turn(req);
    CHECK(applied.ablation_stage_name == "L2_ReasoningEngine",
          "the workflow did not apply the template stage: " + applied.ablation_stage_name);
    CHECK(applied.template_status == "resolved" && applied.template_id == "tpl_e01",
          "the workflow did not surface the resolved template: " + applied.template_status);
    CHECK(applied.template_outcome == "selection",
          "prepare did not record a selection outcome");
    {
        cyber::templates::TemplateStore store(db);
        std::string err;
        CHECK(store.open(&err), "template store reopen failed: " + err);
        const auto row = store.get("tpl_e01");
        CHECK(row.has_value() && row->uses == 4 && row->successes == 3,
              "the workflow path did not record the template selection only");
    }
    CHECK(::unsetenv("CYBER_TEMPLATE_DB") == 0, "unsetenv failed");
    const auto control = cyber::control::prepare_cognitive_turn(req);
    CHECK(control.ablation_stage_name == "L4_Recursive",
          "a run without a template store was changed: " + control.ablation_stage_name);
    CHECK(control.template_status == "NODATA:template-store-unconfigured",
          "unconfigured template status is not typed NODATA: " + control.template_status);
    {
        cyber::templates::TemplateStore store(db);
        std::string err;
        CHECK(store.open(&err), "template store reopen failed: " + err);
        const auto row = store.get("tpl_e01");
        CHECK(row.has_value() && row->uses == 4,
              "a run without a store still consumed a template");
    }
}

/* Producer path: workflow planning/execution drives TemplateStore selection,
 * candidate promotion, persistence from a usage ledger, outcome recording and
 * failure retirement, while learning obeys the operator profile gate. */
void test_template_store_workflow_lifecycle() {
    const fs::path root = make_root("template_lifecycle");
    const std::string missing_profile = (root / "missing_profile.toml").string();

    // 1. Absent store fails closed with typed NODATA and leaves request intact.
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", missing_profile);
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", (root / "absent.db").string());
        cyber::control::CognitiveTurnRequest req;
        req.ablation_stage = cyber::control::AblationStage::L4_Recursive;
        req.enable_recursion = true;
        req.raw_context = "int main() { return 0; }";
        req.user_query = "fixture";
        const auto prep = cyber::control::prepare_cognitive_turn(req);
        CHECK(prep.template_status == "NODATA:template-store-absent",
              "absent template store is not typed NODATA: " + prep.template_status);
        CHECK(prep.ablation_stage_name == "L4_Recursive",
              "absent template store changed the request");
    }

    // 2. Promoted template: prepare records selection, execute records success.
    const std::string success_db = (root / "success.db").string();
    {
        cyber::templates::TemplateStore store(success_db);
        std::string err;
        CHECK(store.open(&err), "success store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_good";
        t.name = "good template";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L4_Recursive";
        t.phases = {"L2_ReasoningEngine", "no-recursion"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "success template save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "success template record_use failed");
        }
        CHECK(store.promote(t.id, 1.0, 3, &err), "success template promote failed: " + err);
    }
    cyber::control::CognitiveTurnRequest req_success;
    req_success.ablation_stage = cyber::control::AblationStage::L4_Recursive;
    req_success.enable_recursion = true;
    req_success.raw_context = "int main() { return 0; }";
    req_success.user_query = "summarize the fixture";
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", missing_profile);
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", success_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_success);
        CHECK(prep.template_id == "tpl_good" && prep.template_status == "resolved",
              "success template was not selected");
        CHECK(prep.ablation_stage_name == "L2_ReasoningEngine",
              "success template phases were not applied");
        const auto ran = cyber::control::execute_cognitive_turn(
            req_success,
            [](std::string_view, std::string_view) { return std::string("verified answer"); });
        CHECK(ran.template_id == "tpl_good" && ran.template_status == "resolved",
              "execute lost the resolved template");
        CHECK(ran.template_outcome == "success",
              "execute did not record a successful template use: " + ran.template_outcome);
        CHECK(ran.ablation_stage_name == "L2_ReasoningEngine",
              "execute did not apply the resolved template phases");
    }
    {
        cyber::templates::TemplateStore store(success_db);
        std::string err;
        CHECK(store.open(&err), "success store reopen failed: " + err);
        const auto row = store.get("tpl_good");
        /* prepare selection: uses 3->4. execute success: uses 4->5, successes 3->4. */
        CHECK(row.has_value() && row->uses == 5 && row->successes == 4 &&
                  row->state == "promoted",
              "persisted success counters do not match selection+success");
    }

    // 3. Failure retires the template and the next planning pass fails closed.
    const std::string fail_db = (root / "fail.db").string();
    {
        cyber::templates::TemplateStore store(fail_db);
        std::string err;
        CHECK(store.open(&err), "fail store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_fail";
        t.name = "fail template";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L3_QuantumSyntergic";
        t.phases = {"L1_ContextOs"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "fail template save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "fail template record_use failed");
        }
        CHECK(store.promote(t.id, 1.0, 3, &err), "fail template promote failed: " + err);
    }
    cyber::control::CognitiveTurnRequest req_fail;
    req_fail.ablation_stage = cyber::control::AblationStage::L3_QuantumSyntergic;
    req_fail.raw_context = "int main() { return 0; }";
    req_fail.user_query = "fixture";
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", missing_profile);
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", fail_db);
        const auto failed = cyber::control::execute_cognitive_turn(
            req_fail, std::function<std::string(std::string_view, std::string_view)>{});
        CHECK(failed.template_outcome == "failure-retired",
              "failed execute did not retire the template: " + failed.template_outcome);
        CHECK(failed.template_status == "retired:template-run-failed",
              "failed execute lost the retire status: " + failed.template_status);
        const auto after = cyber::control::prepare_cognitive_turn(req_fail);
        CHECK(after.template_status == "NODATA:template-not-promoted",
              "retired template was still schedulable: " + after.template_status);
        CHECK(after.ablation_stage_name == "L3_QuantumSyntergic",
              "retired template still changed the request");
    }
    {
        cyber::templates::TemplateStore store(fail_db);
        std::string err;
        CHECK(store.open(&err), "fail store reopen failed: " + err);
        const auto row = store.get("tpl_fail");
        CHECK(row.has_value() && row->state == "retired" && row->uses == 4 &&
                  row->successes == 3,
              "failed run did not persist retired state and failed-use counter");
    }

    // 4. Candidate promotion requires evidence and LEARN_LOCAL consent.
    const fs::path learn_profile = root / "learn_profile.toml";
    write_text(learn_profile,
               "profile_version = 1\n\n[privacy]\nlearning = \"LEARN_LOCAL\"\n"
               "share_workspace = false\n");
    CHECK(::chmod(learn_profile.c_str(), 0600) == 0, "chmod learn profile failed");
    const fs::path observe_profile = root / "observe_profile.toml";
    write_text(observe_profile,
               "profile_version = 1\n\n[privacy]\nlearning = \"OBSERVE_LOCAL\"\n"
               "share_workspace = false\n");
    CHECK(::chmod(observe_profile.c_str(), 0600) == 0, "chmod observe profile failed");

    const std::string promote_db = (root / "promote.db").string();
    {
        cyber::templates::TemplateStore store(promote_db);
        std::string err;
        CHECK(store.open(&err), "promote store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_candidate";
        t.name = "candidate template";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L5_TierAVulkanLatent";
        t.phases = {"L4_Recursive"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "candidate save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "candidate record_use failed");
        }
    }
    cyber::control::CognitiveTurnRequest req_promote;
    req_promote.ablation_stage = cyber::control::AblationStage::L5_TierAVulkanLatent;
    req_promote.raw_context = "int main() { return 0; }";
    req_promote.user_query = "fixture";
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", learn_profile.string());
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", promote_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_promote);
        CHECK(prep.template_id == "tpl_candidate" && prep.template_status == "resolved",
              "candidate with evidence was not promoted/resolved: " + prep.template_status);
        CHECK(prep.ablation_stage_name == "L4_Recursive",
              "promoted candidate phases were not applied");
    }
    {
        cyber::templates::TemplateStore store(promote_db);
        std::string err;
        CHECK(store.open(&err), "promote store reopen failed: " + err);
        const auto row = store.get("tpl_candidate");
        CHECK(row.has_value() && row->state == "promoted" && row->uses == 4,
              "promotion was not persisted with the selection counter");
    }

    const std::string nopromote_db = (root / "nopromote.db").string();
    {
        cyber::templates::TemplateStore store(nopromote_db);
        std::string err;
        CHECK(store.open(&err), "nopromote store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_noconsent";
        t.name = "no-consent candidate";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L5_TierAVulkanLatent";
        t.phases = {"L4_Recursive"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "nopromote candidate save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "nopromote candidate record_use failed");
        }
    }
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", observe_profile.string());
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", nopromote_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_promote);
        CHECK(prep.template_status == "NODATA:template-not-promoted",
              "OBSERVE_LOCAL promoted a candidate without consent: " + prep.template_status);
        CHECK(prep.ablation_stage_name == "L5_TierAVulkanLatent",
              "unconsented candidate changed the request");
    }
    {
        cyber::templates::TemplateStore store(nopromote_db);
        std::string err;
        CHECK(store.open(&err), "nopromote store reopen failed: " + err);
        const auto row = store.get("tpl_noconsent");
        CHECK(row.has_value() && row->state == "candidate" && row->uses == 3,
              "unconsented candidate was modified");
    }

    // 5. Usage-ledger persistence requires LEARN_LOCAL; OBSERVE_LOCAL writes nothing.
    const std::string learn_db = (root / "learn.db").string();
    write_text(learn_db + ".ledger",
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w1\",\"receipt_sha\":\"r1\"}\n"
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w2\",\"receipt_sha\":\"r2\"}\n"
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w3\",\"receipt_sha\":\"r3\"}\n");
    cyber::control::CognitiveTurnRequest req_learn;
    req_learn.ablation_stage = cyber::control::AblationStage::L0_RawNaive;
    req_learn.raw_context = "int main() { return 0; }";
    req_learn.user_query = "fixture";
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", learn_profile.string());
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", learn_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_learn);
        CHECK(prep.template_status.rfind("NODATA:template-promotion-refused", 0) == 0,
              "ledger candidate without uses was scheduled instead of refused: " +
                  prep.template_status);
    }
    {
        cyber::templates::TemplateStore store(learn_db);
        std::string err;
        CHECK(store.open(&err), "learn store open failed: " + err);
        const auto rows = store.all();
        bool found_sig = false;
        for (const auto& row : rows) {
            if (row.signature == "workflow|turn|L0_RawNaive" && row.state == "candidate") {
                found_sig = true;
            }
        }
        CHECK(found_sig, "LEARN_LOCAL did not persist the mined candidate template");
    }

    const std::string nolearn_db = (root / "nolearn.db").string();
    write_text(nolearn_db + ".ledger",
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w1\",\"receipt_sha\":\"r1\"}\n"
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w2\",\"receipt_sha\":\"r2\"}\n"
               "{\"action\":\"L0_RawNaive\",\"owning_plan\":\"workflow\","
               "\"target_file\":\"fixture.turn\",\"work_id\":\"w3\",\"receipt_sha\":\"r3\"}\n");
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", observe_profile.string());
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", nolearn_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_learn);
        CHECK(prep.template_status == "NODATA:template-store-absent",
              "OBSERVE_LOCAL mined the ledger: " + prep.template_status);
    }
    CHECK(!fs::exists(nolearn_db),
          "OBSERVE_LOCAL created a template store without consent");

    // 6. Invalid profile fails closed with typed NODATA and applies nothing.
    const std::string invalid_db = (root / "invalid_profile_store.db").string();
    {
        cyber::templates::TemplateStore store(invalid_db);
        std::string err;
        CHECK(store.open(&err), "invalid profile store open failed: " + err);
        cyber::templates::PipelineTemplate t;
        t.id = "tpl_blocked";
        t.name = "blocked by invalid profile";
        t.owning_plan = "01";
        t.signature = "workflow|turn|L4_Recursive";
        t.phases = {"L2_ReasoningEngine"};
        t.state = "candidate";
        CHECK(store.save(t, &err), "blocked template save failed: " + err);
        for (int i = 0; i < 3; ++i) {
            CHECK(store.record_use(t.id, true), "blocked template record_use failed");
        }
        CHECK(store.promote(t.id, 1.0, 3, &err), "blocked template promote failed: " + err);
    }
    const fs::path bad_profile = root / "bad_profile.toml";
    write_text(bad_profile, "profile_version = nope\n");
    CHECK(::chmod(bad_profile.c_str(), 0600) == 0, "chmod bad profile failed");
    {
        const ScopedEnv profile_env("CYBER_PROFILE_PATH", bad_profile.string());
        const ScopedEnv store_env("CYBER_TEMPLATE_DB", invalid_db);
        const auto prep = cyber::control::prepare_cognitive_turn(req_success);
        CHECK(prep.template_status.rfind("NODATA:profile-malformed", 0) == 0,
              "invalid profile did not fail closed with typed NODATA: " + prep.template_status);
        CHECK(prep.ablation_stage_name == "L4_Recursive",
              "invalid profile still allowed template selection");
    }
    {
        cyber::templates::TemplateStore store(invalid_db);
        std::string err;
        CHECK(store.open(&err), "invalid profile store reopen failed: " + err);
        const auto row = store.get("tpl_blocked");
        CHECK(row.has_value() && row->uses == 3,
              "invalid profile path still consumed the template");
    }
}

} // namespace

int main() {
    const auto run = [](const char* name, void (*fn)()) {
        const int before = g_passed + g_failed;
        fn();
        std::cout << "[CHECKCOUNT] " << name << "=" << (g_passed + g_failed - before) << "\n";
    };
    run("cpp_fixture", test_cpp_fixture);
    run("rust_fixture", test_rust_fixture);
    run("python_fixture", test_python_fixture);
    run("mixed_fixture", test_mixed_fixture);
    run("invalid_root", test_invalid_root);
    run("generic_onboarding_two_projects", test_generic_onboarding_two_projects);
    run("rights_and_typed_refusals", test_rights_and_typed_refusals);
    run("negative_required_fields", test_negative_required_fields);
    run("domain_pack_contract", test_domain_pack_contract);
    run("project_init_domain_pack_wiring", test_project_init_domain_pack_wiring);
    run("project_agnostic_source", test_project_agnostic_source);
    run("build_adapter_matrix", test_build_adapter_matrix);
    run("ast_grammar_dispatch", test_ast_grammar_dispatch);
    run("mission_bootstrap_production_init", test_mission_bootstrap_production_init);
    run("local_profile_settings", test_local_profile_settings);
    run("template_store_resolution", test_template_store_resolution);
    run("template_store_workflow_lifecycle", test_template_store_workflow_lifecycle);

    if (g_failed == 0) {
        std::cout << "[PASS] test_project_onboard: " << g_passed << " checks passed\n";
        return 0;
    }
    std::cout << "[FAIL] test_project_onboard: " << g_failed << " failed, " << g_passed
              << " passed\n";
    return 1;
}
