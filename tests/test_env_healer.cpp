/*
 * W23 · Continuous Self-Healing Dependency, Compiler, LSP & Environment
 * Ecosystem (Plan 31 Wave 9, REQ-31-51, CW_31_09).
 *
 * Every case is a typed classification with a deterministic, receipted
 * decision:
 *   - corrupted compile_commands.json       -> CompdbStale, ROLL_FORWARD,
 *                                             byte-identical regenerated digest
 *   - crashing / hanging mock LSP wrapper  -> LspCrashLoop, PIN_LKG,
 *                                             NODATA:lsp-quarantined, bounded
 *   - compiler upgrade with -Werror        -> CompilerUpgrade, PIN_LKG,
 *                                             deterministic repair plan
 *   - plain code error                     -> negative control: NOT an upgrade
 *
 * No network, no mock binary that is not a local script.
 */

#include "cyber/core.hpp"
#include "cyber/env_healer.hpp"
#include "cyber/hermetic_env.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::env;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            return false;                                                          \
        }                                                                          \
    } while (0)

std::string read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_text(const fs::path& path, const std::string& data) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

void make_executable(const fs::path& path) {
    std::error_code ec;
    fs::permissions(path,
                    fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                        fs::perms::others_read | fs::perms::others_exec,
                    fs::perm_options::replace, ec);
}

class TempDir {
public:
    TempDir() {
        static std::atomic<uint64_t> counter{0};
        std::error_code ec;
        path_ = fs::temp_directory_path(ec) /
                ("p31w23_test-" + std::to_string(::getpid()) + "-" +
                 std::to_string(counter.fetch_add(1)));
        fs::remove_all(path_, ec);
        fs::create_directories(path_, ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

bool has_kind(const EnvHealReceipt& receipt, EnvDriftKind kind) {
    return std::find(receipt.detected_kinds.begin(), receipt.detected_kinds.end(), kind) !=
           receipt.detected_kinds.end();
}

uint64_t wall_ms_since(const std::chrono::steady_clock::time_point& started) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - started)
                                     .count());
}

void check_sandbox_status(const EnvHealReceipt& receipt) {
    const bool named = receipt.sandbox_status.rfind("landlock-abi:", 0) == 0;
    if (!named) {
        std::cout << "  [NODATA] " << receipt.sandbox_status << "\n";
    }
}

HealOptions base_options(const fs::path& repo, const fs::path& scratch) {
    HealOptions options;
    options.repo_root = repo;
    options.scratch_root = scratch;
    options.compile_timeout_ms = 10000;
    options.write_back_compdb = false;
    return options;
}

/* ------------------------------------------------------------ compdb stale */

bool test_compdb_stale_regenerated_deterministically() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "include" / "answer.hpp",
               "#pragma once\ninline int answer() { return 42; }\n");
    write_text(repo / "src" / "main.cpp",
               "#include \"answer.hpp\"\nint main() { return answer() == 42 ? 0 : 1; }\n");
    write_text(repo / "compile_commands.json", "{ this is not json\n");

    HealOptions options = base_options(repo, scratch);
    const EnvHealReceipt first = heal_environment(options);
    const EnvHealReceipt second = heal_environment(options);

    std::cout << "  compdb=" << first.compdb_status << "\n"
              << "  decision=" << first.decision << " verdict=" << first.verdict
              << " sandbox=" << first.sandbox_status << "\n"
              << "  receipt_sha256=" << first.receipt_sha256 << "\n";
    check_sandbox_status(first);
    CHECK(first.kind == EnvDriftKind::CompdbStale, "compdb drift not classified");
    CHECK(has_kind(first, EnvDriftKind::CompdbStale), "CompdbStale missing from detected_kinds");
    CHECK(first.compdb_status.rfind("REGENERATED-SCRATCH:", 0) == 0,
          "compdb not regenerated: " + first.compdb_status);
    CHECK(first.reproducible_build_ok, "shadow build not proven");
    CHECK(first.decision == "ROLL_FORWARD", "healed compdb did not roll forward");
    CHECK(first.verdict == "HEALED", "unexpected verdict: " + first.verdict);
    CHECK(first.receipt_sha256 == second.receipt_sha256,
          "two identical runs produced different receipts");
    CHECK(first.compdb_status == second.compdb_status,
          "regenerated compdb digest is not deterministic");
    CHECK(read_text(repo / "compile_commands.json") == "{ this is not json\n",
          "write_back_compdb=false still mutated the repository");

    /* With write-back enabled the repository is replaced atomically only after
     * the digest above was proven. */
    options.write_back_compdb = true;
    const EnvHealReceipt third = heal_environment(options);
    std::cout << "  write-back compdb=" << third.compdb_status << "\n";
    CHECK(third.compdb_status.rfind("REGENERATED:", 0) == 0,
          "write-back did not produce REGENERATED:<sha>: " + third.compdb_status);
    CHECK(third.repos_healed == 1, "write-back was not counted as a healed repo");
    CHECK(validate_compile_commands(repo / "compile_commands.json").has_value(),
          "written compile_commands.json is invalid");
    CHECK(read_text(repo / "compile_commands.json").find(scratch.string()) ==
              std::string::npos,
          "regenerated compdb leaked the scratch path");
    return true;
}

/* ------------------------------------------------------------ LSP crash loop */

bool test_lsp_crash_loop_quarantined_bounded() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { return 0; }\n");
    const fs::path crashing = dir.path() / "lsp_crash.sh";
    write_text(crashing, "#!/bin/sh\nexit 3\n");
    make_executable(crashing);

    HealOptions options = base_options(repo, scratch);
    options.lsp_wrapper = crashing;
    options.lsp_probe_timeout_ms = 250;
    options.lsp_crash_threshold = 2;

    const auto started = std::chrono::steady_clock::now();
    const EnvHealReceipt first = heal_environment(options);
    const uint64_t wall_ms = wall_ms_since(started);
    const EnvHealReceipt second = heal_environment(options);

    std::cout << "  lsp=" << first.lsp_status << " probes=" << first.lsp_probes
              << " crashes=" << first.lsp_crashes << " wall_ms=" << wall_ms << "\n"
              << "  decision=" << first.decision << " verdict=" << first.verdict
              << " quarantine=" << first.quarantine_path << "\n";
    CHECK(wall_ms < 5000, "crash loop was not bounded");
    CHECK(first.lsp_status.rfind("NODATA:lsp-quarantined", 0) == 0,
          "crashing LSP was not quarantined: " + first.lsp_status);
    CHECK(first.lsp_probes >= 2 && first.lsp_crashes >= 2, "crash loop was not observed twice");
    CHECK(first.kind == EnvDriftKind::LspCrashLoop, "LSP crash loop was not the primary kind");
    CHECK(has_kind(first, EnvDriftKind::LspCrashLoop), "LspCrashLoop missing from detected_kinds");
    CHECK(first.decision == "PIN_LKG", "crash-looping LSP did not pin the environment");
    CHECK(!first.quarantine_path.empty() && fs::exists(first.quarantine_path),
          "quarantine marker missing");
    CHECK(first.receipt_sha256 == second.receipt_sha256,
          "LSP classification is not deterministic");
    return true;
}

bool test_lsp_hang_is_bounded_and_quarantined() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { return 0; }\n");
    const fs::path hanging = dir.path() / "lsp_hang.sh";
    write_text(hanging, "#!/bin/sh\nsleep 60\n");
    make_executable(hanging);

    HealOptions options = base_options(repo, scratch);
    options.lsp_wrapper = hanging;
    options.lsp_probe_timeout_ms = 150;
    options.lsp_crash_threshold = 2;

    const auto started = std::chrono::steady_clock::now();
    const EnvHealReceipt receipt = heal_environment(options);
    const uint64_t wall_ms = wall_ms_since(started);

    std::cout << "  hang wall_ms=" << wall_ms << " lsp=" << receipt.lsp_status
              << " probes=" << receipt.lsp_probes << " crashes=" << receipt.lsp_crashes << "\n";
    CHECK(wall_ms < 5000, "hanging LSP was not killed at the probe budget");
    CHECK(receipt.lsp_status.rfind("NODATA:lsp-quarantined", 0) == 0,
          "hanging LSP was not quarantined: " + receipt.lsp_status);
    CHECK(receipt.lsp_probes >= 2 && receipt.lsp_crashes >= 2,
          "hang was not counted as a crash loop");
    return true;
}

/* --------------------------------------------------------- compiler upgrade */

bool test_compiler_upgrade_routed_to_repair_plan() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { int x; return 0; }\n");
    const fs::path upgraded = dir.path() / "cxx_upgraded.sh";
    write_text(upgraded,
               "#!/bin/sh\n"
               "echo \"main.cpp:1:18: error: unused variable 'x' [-Werror=unused-variable]\" >&2\n"
               "exit 1\n");
    make_executable(upgraded);

    HealOptions options = base_options(repo, scratch);
    options.compiler = upgraded.string();

    const EnvHealReceipt first = heal_environment(options);
    const EnvHealReceipt second = heal_environment(options);

    std::cout << "  compdb=" << first.compdb_status << "\n"
              << "  kind=" << env_drift_kind_name(first.kind) << " decision=" << first.decision
              << " verdict=" << first.verdict << "\n"
              << "  repair_plan=" << first.repair_plan << "\n";
    CHECK(first.kind == EnvDriftKind::CompilerUpgrade, "compiler upgrade not the primary kind");
    CHECK(has_kind(first, EnvDriftKind::CompilerUpgrade),
          "CompilerUpgrade missing from detected_kinds");
    CHECK(first.compdb_status.rfind("NODATA:compiler-upgrade-shadow-build-failed:", 0) == 0,
          "shadow failure not typed as a compiler upgrade: " + first.compdb_status);
    CHECK(first.decision == "PIN_LKG", "compiler upgrade did not pin the LKG compiler");
    CHECK(first.verdict == "PINNED_LKG_ENV", "unexpected verdict: " + first.verdict);
    CHECK(first.repair_plan.rfind("repair-plan:v1:", 0) == 0, "no repair plan was routed");
    CHECK(first.repair_plan.find("diagnostic=-Werror=unused-variable") != std::string::npos,
          "repair plan lost the offending -Werror flag: " + first.repair_plan);
    CHECK(first.repair_plan.find("actions=pin-lkg-compiler") != std::string::npos,
          "repair plan has no pin action: " + first.repair_plan);
    CHECK(first.receipt_sha256 == second.receipt_sha256,
          "compiler-upgrade decision is not deterministic");
    CHECK(first.repair_plan == second.repair_plan, "repair plan is not deterministic");
    return true;
}

bool test_plain_compile_error_is_not_an_upgrade() {
    TempDir dir;
    const fs::path repo = dir.path() / "repo";
    const fs::path scratch = dir.path() / "scratch";
    write_text(repo / "main.cpp", "int main() { return missing_symbol; }\n");
    const fs::path broken = dir.path() / "cxx_plain_error.sh";
    write_text(broken,
               "#!/bin/sh\n"
               "echo \"main.cpp:1:23: error: 'missing_symbol' was not declared\" >&2\n"
               "exit 1\n");
    make_executable(broken);

    HealOptions options = base_options(repo, scratch);
    options.compiler = broken.string();
    const EnvHealReceipt receipt = heal_environment(options);

    std::cout << "  compdb=" << receipt.compdb_status << " kind="
              << env_drift_kind_name(receipt.kind) << " repair_plan='"
              << receipt.repair_plan << "'\n";
    CHECK(!has_kind(receipt, EnvDriftKind::CompilerUpgrade),
          "a plain code error was misclassified as a compiler upgrade");
    CHECK(receipt.repair_plan.empty(), "a plain code error produced a repair plan");
    CHECK(receipt.compdb_status.rfind("NODATA:shadow-build-failed:", 0) == 0,
          "plain failure not typed: " + receipt.compdb_status);
    CHECK(receipt.decision == "PIN_LKG", "failed repair did not pin the environment");
    return true;
}

} // namespace

int main(int argc, char** argv) {
    struct Test {
        const char* name;
        bool (*fn)();
    };
    const Test tests[] = {
        {"compdb_stale_regenerated_deterministically",
         test_compdb_stale_regenerated_deterministically},
        {"lsp_crash_loop_quarantined_bounded", test_lsp_crash_loop_quarantined_bounded},
        {"lsp_hang_is_bounded_and_quarantined", test_lsp_hang_is_bounded_and_quarantined},
        {"compiler_upgrade_routed_to_repair_plan", test_compiler_upgrade_routed_to_repair_plan},
        {"plain_compile_error_is_not_an_upgrade", test_plain_compile_error_is_not_an_upgrade},
    };

    std::string only;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--case" && i + 1 < argc) only = argv[++i];
    }
    bool found = only.empty();
    for (const Test& test : tests) {
        if (!only.empty() && only != test.name) continue;
        found = true;
        if (test.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << test.name << "\n";
        } else {
            ++g_failed;
        }
    }
    if (!found) {
        std::cerr << "unknown case: " << only << "\n";
        return 2;
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
