#include "cyber/plan_audit.hpp"

#include "cyber/cutwire_synth.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::metrology;

namespace {

/* The suite's own check helper. Unlike assert(), it is never compiled away by
 * NDEBUG, so every check still runs (and can still fail) in Release builds. */
[[noreturn]] void check_failed(const char* expr, const char* file, int line) {
    std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", expr, file, line);
    std::abort();
}

void check_impl(bool ok, const char* expr, const char* file, int line) {
    if (!ok) check_failed(expr, file, line);
}

#define CHECK(cond) check_impl(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

/* Non-aborting check for subprocess assertions: a timed-out or misbehaving
 * external tool records a failure and lets the rest of the suite run, instead
 * of aborting the whole binary at the first bad return code. */
int g_failed = 0;

void check_soft_impl(bool ok, const char* expr, const char* file, int line) {
    if (!ok) {
        ++g_failed;
        std::fprintf(stderr, "CHECK FAILED (recorded): %s (%s:%d)\n", expr, file, line);
    }
}

#define CHECK_SOFT(cond) check_soft_impl(static_cast<bool>(cond), #cond, __FILE__, __LINE__)

void write_file(const fs::path& p, std::string_view content) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    CHECK(static_cast<bool>(out));
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    CHECK(static_cast<bool>(out));
}

void set_mtime(const fs::path& p, std::time_t t) {
    struct utimbuf ut {};
    ut.actime = t;
    ut.modtime = t;
    const int rc = ::utime(p.c_str(), &ut);
    CHECK(rc == 0);
}

const PlanAuditItem* find_item(const PlanAuditReport& r, std::string_view id,
                               AuditItemKind kind) {
    for (const PlanAuditItem& it : r.items) {
        if (it.id == id && it.kind == kind) return &it;
    }
    return nullptr;
}

bool vec_contains(const std::vector<std::string>& v, std::string_view needle) {
    for (const std::string& s : v) {
        if (s.find(needle) != std::string::npos) return true;
    }
    return false;
}

std::string run_shell_capture(const std::string& cmd, int* rc_out) {
    std::FILE* pipe = ::popen(cmd.c_str(), "r");
    CHECK(pipe != nullptr);
    std::string out;
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), pipe)) > 0) out.append(buf, n);
    const int raw = ::pclose(pipe);
    if (rc_out != nullptr) *rc_out = WIFEXITED(raw) ? WEXITSTATUS(raw) : -1;
    return out;
}

/* ============================================================================
 * Hermetic path resolution (mirrors tests/test_e2e_integration.cpp).
 *
 * The subprocess sub-tests must exercise the binaries built from THIS tree next
 * to THIS test executable. A shared ./build/cyber from an older build made the
 * suite green while measuring a stale CLI (and aborted on an ABI-drifted
 * library), and a private BUILD_DIR without that path made it red with rc=127.
 * Both are one bug: a hard-coded relative binary path. Resolution order:
 *   1. $CYBER_<TOOL>_BIN  explicit override (installed layout, debugging)
 *   2. $CYBER_BUILD_DIR  the build directory handed in by the caller
 *   3. the directory holding this executable (/proc/self/exe) - the build dir
 *      the test was linked in, so test and tool always come from one build
 *   4. no ./build fallback: an unresolved tool is typed NODATA, never a
 *      silently reused stale binary and never rc=127.
 * ========================================================================== */
fs::path self_exe_dir() {
    std::error_code ec;
    const fs::path self = fs::read_symlink("/proc/self/exe", ec);
    if (ec || self.empty()) return {};
    return self.parent_path();
}

std::string resolve_tool(const char* tool, const char* env_override) {
    if (const char* env = std::getenv(env_override); env != nullptr && env[0] != '\0') {
        return env;
    }
    if (const char* bd = std::getenv("CYBER_BUILD_DIR"); bd != nullptr && bd[0] != '\0') {
        return (fs::path(bd) / tool).string();
    }
    const fs::path dir = self_exe_dir();
    if (!dir.empty()) return (dir / tool).string();
    return {};
}

bool tool_available(const std::string& path) {
    return !path.empty() && ::access(path.c_str(), X_OK) == 0;
}

/* Repository root independent of the cwd: $CYBER_HARNESS_ROOT, else the first
 * ancestor of the cwd (or of this executable) that holds plans/plans. Running
 * the suite from /tmp must not change its answers. */
fs::path harness_root_hermetic() {
    if (const char* env = std::getenv("CYBER_HARNESS_ROOT"); env != nullptr && env[0] != '\0') {
        return env;
    }
    auto looks_like_root = [](const fs::path& p) {
        std::error_code ec;
        return fs::is_directory(p / "plans" / "plans", ec);
    };
    std::error_code ec;
    for (fs::path p = fs::current_path(ec); !ec && !p.empty(); p = p.parent_path()) {
        if (looks_like_root(p)) return p;
        if (p == p.parent_path()) break;
    }
    for (fs::path p = self_exe_dir(); !p.empty(); p = p.parent_path()) {
        if (looks_like_root(p)) return p;
        if (p == p.parent_path()) break;
    }
    return {};
}

/* Typed absence for a sub-test that cannot run: printed apart from passes and
 * failures, counted, and never treated as a pass. */
int g_nodata = 0;

void nodata(const char* reason, const std::string& detail) {
    ++g_nodata;
    std::cout << "  [NODATA] " << reason << (detail.empty() ? "" : ": " + detail) << "\n";
}

/* ============================================================================
 * 1. Differential temp-repo tests (Anti-Smokescreen Rules 1 & 2)
 * ========================================================================== */

void test_differential_temp_repo() {
    const fs::path root = fs::path("/tmp/opencode") /
                          ("test_plan_audit_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    // Minimal Makefile + CMakeLists.txt
    const std::string mk_clean =
        "CXXFLAGS := -std=c++23 -O3 -Wall -Wextra -Werror\n"
        "LIB_SRCS := \\\n"
        "\tsrc/core/foo.cpp \\\n"
        "\tsrc/core/bar.cpp\n"
        "TEST_BINS := \\\n"
        "\t$(BUILD_DIR)/test_foo\n";
    const std::string cm_clean =
        "add_compile_options(-O3 -Wall -Wextra -Werror)\n"
        "set(CYBER_LIB_SOURCES\n"
        "    src/core/foo.cpp\n"
        "    src/core/bar.cpp\n"
        ")\n"
        "foreach(t\n"
        "    test_foo\n"
        ")\n";

    write_file(root / "Makefile", mk_clean);
    write_file(root / "CMakeLists.txt", cm_clean);
    write_file(root / "include/cyber/foo.hpp",
               "#pragma once\nint foo_compute(int x);\nint bar_compute(int x);\n");
    write_file(root / "src/core/foo.cpp",
               "#include \"cyber/foo.hpp\"\nint foo_compute(int x) { return x + 1; }\n");
    write_file(root / "src/core/bar.cpp",
               "#include \"cyber/foo.hpp\"\nint bar_compute(int x) { return x + 2; }\n");
    write_file(root / "src/surfaces/cyber_cli.cpp",
               "#include \"cyber/foo.hpp\"\nint main() { return foo_compute(1) + bar_compute(2); }\n");
    write_file(root / "tests/test_foo.cpp",
               "#include <cassert>\nint main() { int v = 3; assert(v == 3); return 0; }\n");
    write_file(root / "build/libcyber_harness.so", "elf-lib");
    write_file(root / "build/test_foo", "elf-test");
    set_mtime(root / "build/libcyber_harness.so", 1700000100);
    set_mtime(root / "build/test_foo", 1700000200);
    set_mtime(root / "tests/test_foo.cpp", 1700000050);

    // Synthetic Plan 30 & Plan 31 documents exercising brace & range expansion
    write_file(root / "plans/plans/30-SYNTH-PLAN30.md",
               "# Plan 30 Synthetic\n"
               "## 8. Runbook\n"
               "### 8.1 Wave 0 · Hygiene\n"
               "#### Lane `L0.1` · Foo & Bar Core\n"
               "- **Owned Files:** `[NEW] include/cyber/foo.hpp`, `[MODIFY] src/core/{foo.cpp,bar.cpp}`, `[NEW] tests/test_foo.cpp`\n"
               "## 10. Requirements\n"
               "| Req ID | Plane | Title | Owning File(s) | Wave | Bar | Cut-Wire(s) |\n"
               "|---|---|---|---|---|---|---|\n"
               "| `REQ-30-01` | L1 | **Foo Core** | `src/core/foo.cpp`, `tests/test_foo.cpp` | W0 | pass | - |\n"
               "| `REQ-30-02` | L1 | **Title a \\| b** | `src/core/foo.cpp` | W0 | pass | `CW_30_01` |\n"
               "| `REQ-30-03` | L1 | **Bar overflow** | `src/core/bar.cpp` | W0 | quotes \"|||\" here | - |\n");
    write_file(root / "plans/plans/31-SYNTH-PLAN31.md",
               "# Plan 31 Synthetic\n"
               "## 11. Waves\n"
               "### 11.1 `Wave 8.0` · Bridge\n"
               "| Lane | Owned Files | Deliverables |\n"
               "|---|---|---|\n"
               "| `L8.0a` | `src/core/{foo,bar}.cpp`, `tests/test_foo.cpp` | Wire foo & bar (`U99`). |\n"
               "## 15. Crosswalk\n"
               "| Subsystem | Files | Req |\n"
               "|---|---|---|\n"
               "| Foo | `src/core/foo.cpp` | `REQ-31-01..02` |\n"
               "## 12. Requirements\n"
               "| Range | Domain | Exact Falsifiable Requirements |\n"
               "|---|---|---|\n"
               "| `REQ-31-01..02` | **Bridge** | First clause (`01`), second clause (`02`). |\n"
               "| `REQ-31-03..04` | **No Artifact Domain** | first thing (`03`), second thing (`04`). |\n");

    PlanAuditOptions opts;
    opts.repo_root = root.string();
    opts.plans = {"30", "31"};
    opts.run_entropy_scan = true;
    opts.run_anti_slop_scan = true;
    opts.require_fresh_head = false;

    // Baseline: all files present, registered, wired, fresh, clean -> IMPLEMENTED_UNVERIFIED (never fake DONE!)
    const PlanAuditReport base = run_plan_audit(opts);
    const PlanAuditItem* l01 = find_item(base, "L0.1", AuditItemKind::Lane);
    const PlanAuditItem* l80a = find_item(base, "L8.0a", AuditItemKind::Lane);
    const PlanAuditItem* r30 = find_item(base, "REQ-30-01", AuditItemKind::Requirement);
    const PlanAuditItem* r30_esc = find_item(base, "REQ-30-02", AuditItemKind::Requirement);
    const PlanAuditItem* r30_bar = find_item(base, "REQ-30-03", AuditItemKind::Requirement);
    const PlanAuditItem* r31_1 = find_item(base, "REQ-31-01", AuditItemKind::Requirement);
    const PlanAuditItem* r31_2 = find_item(base, "REQ-31-02", AuditItemKind::Requirement);
    const PlanAuditItem* r31_3 = find_item(base, "REQ-31-03", AuditItemKind::Requirement);
    const PlanAuditItem* r31_4 = find_item(base, "REQ-31-04", AuditItemKind::Requirement);
    CHECK(l01 != nullptr);
    CHECK(l80a != nullptr);
    CHECK(r30 != nullptr);
    CHECK(r30_esc != nullptr);
    CHECK(r30_bar != nullptr);
    CHECK(r31_1 != nullptr);
    CHECK(r31_2 != nullptr);
    CHECK(r31_3 != nullptr);
    CHECK(r31_4 != nullptr);
    CHECK(l01->expected_files.size() == 4); // brace expansion worked
    CHECK(l80a->expected_files.size() == 3); // brace suffix expansion worked
    CHECK(l01->status == AuditStatus::ImplementedUnverified);
    CHECK(l80a->status == AuditStatus::ImplementedUnverified);
    CHECK(r30->status == AuditStatus::ImplementedUnverified);
    // Escaped `\|` in a title must not shift the file/wave/cut-wire columns.
    CHECK(r30_esc->title.find("a | b") != std::string::npos);
    CHECK(r30_esc->wave == "W0");
    CHECK(vec_contains(r30_esc->expected_files, "src/core/foo.cpp"));
    CHECK(vec_contains(r30_esc->linked_cutwires, "CW_30_01"));
    CHECK(r30_esc->status != AuditStatus::NoData);
    // Unescaped `|` in a later column (Bar) must not swallow the file column.
    CHECK(r30_bar->wave == "W0");
    CHECK(vec_contains(r30_bar->expected_files, "src/core/bar.cpp"));
    CHECK(r30_bar->status != AuditStatus::NoData);
    // §12.1 range rows expand to every REQ and inherit the §S.3 file mapping.
    CHECK(vec_contains(r31_1->expected_files, "src/core/foo.cpp"));
    CHECK(vec_contains(r31_2->expected_files, "src/core/foo.cpp"));
    CHECK(r31_1->status != AuditStatus::NoData);
    CHECK(r31_2->status != AuditStatus::NoData);
    // A requirement that genuinely declares no artifact stays typed absent.
    CHECK(r31_3->expected_files.empty());
    CHECK(r31_3->status == AuditStatus::NoData);
    CHECK(r31_3->status_reason == "NODATA:no-concrete-artifacts-declared");
    CHECK(r31_4->status == AuditStatus::NoData);
    CHECK(base.hygiene.unregistered_src_cpp.empty());
    CHECK(base.hygiene.makefile_cmake_drift.empty());
    CHECK(base.hygiene.stale_binaries.empty());
    CHECK(base.hygiene.built_only_modules.empty());

    // Knob flip 6 (Receipt tamper fail-closed): clean receipt passes, 1-char edit fails closed
    const std::string base_json = render_plan_audit_json(base);
    std::string verr;
    CHECK(verify_plan_audit_receipt_json(base_json, &verr));
    std::string tampered = base_json;
    const std::size_t pos = tampered.find("IMPLEMENTED_UNVERIFIED");
    CHECK(pos != std::string::npos);
    tampered[pos] = 'X';
    CHECK(!verify_plan_audit_receipt_json(tampered, &verr));
    CHECK(verr.find("RED:receipt-sha-mismatch") != std::string::npos);

    const fs::path snap_a = root / "snap_a.json";
    write_file(snap_a, base_json);

    // Knob flip 1 (Missing file): delete src/core/foo.cpp -> L0.1 drops to PARTIAL with missing_files
    fs::remove(root / "src/core/foo.cpp", ec);
    const PlanAuditReport rep_missing = run_plan_audit(opts);
    const PlanAuditItem* l01_miss = find_item(rep_missing, "L0.1", AuditItemKind::Lane);
    CHECK(l01_miss != nullptr);
    CHECK(l01_miss->status == AuditStatus::Partial);
    CHECK(vec_contains(l01_miss->missing_files, "src/core/foo.cpp"));

    // Knob flip 7 (--compare diff): regression detected from snap_a -> rep_missing
    PlanAuditDiff diff_reg;
    std::string derr;
    CHECK(compare_plan_audit_receipt(snap_a.string(), rep_missing, diff_reg, &derr));
    CHECK(vec_contains(diff_reg.regressed, "30:lane:L0.1:IMPLEMENTED_UNVERIFIED->PARTIAL"));

    // Restore foo.cpp
    write_file(root / "src/core/foo.cpp",
               "#include \"cyber/foo.hpp\"\nint foo_compute(int x) { return x + 1; }\n");

    // Knob flip 2 (Unregistered / Makefile-CMake drift): remove foo.cpp from CMakeLists.txt
    write_file(root / "CMakeLists.txt",
               "add_compile_options(-O3 -Wall -Wextra -Werror)\n"
               "set(CYBER_LIB_SOURCES\n"
               "    src/core/bar.cpp\n"
               ")\n"
               "foreach(t\n"
               "    test_foo\n"
               ")\n");
    const PlanAuditReport rep_unreg = run_plan_audit(opts);
    const PlanAuditItem* l01_unreg = find_item(rep_unreg, "L0.1", AuditItemKind::Lane);
    CHECK(l01_unreg != nullptr);
    CHECK(l01_unreg->status == AuditStatus::Partial);
    CHECK(vec_contains(rep_unreg.hygiene.makefile_cmake_drift, "missing-in-cmake:lib:src/core/foo.cpp"));
    CHECK(vec_contains(rep_unreg.hygiene.unregistered_src_cpp, "src/core/foo.cpp"));
    write_file(root / "CMakeLists.txt", cm_clean);

    // Knob flip 3 (built_only unwired): remove call to bar_compute from cyber_cli.cpp
    write_file(root / "src/surfaces/cyber_cli.cpp",
               "#include \"cyber/foo.hpp\"\nint main() { return foo_compute(1); }\n");
    const PlanAuditReport rep_unwired = run_plan_audit(opts);
    const PlanAuditItem* l01_unwired = find_item(rep_unwired, "L0.1", AuditItemKind::Lane);
    CHECK(l01_unwired != nullptr);
    CHECK(l01_unwired->status == AuditStatus::Partial);
    CHECK(vec_contains(rep_unwired.hygiene.built_only_modules, "src/core/bar.cpp"));
    CHECK(vec_contains(l01_unwired->built_only_files, "src/core/bar.cpp"));
    write_file(root / "src/surfaces/cyber_cli.cpp",
               "#include \"cyber/foo.hpp\"\nint main() { return foo_compute(1) + bar_compute(2); }\n");

    // Knob flip 4 (stale binary): make libcyber_harness.so newer than build/test_foo
    set_mtime(root / "build/libcyber_harness.so", 1700000500);
    const PlanAuditReport rep_stale = run_plan_audit(opts);
    const PlanAuditItem* l01_stale = find_item(rep_stale, "L0.1", AuditItemKind::Lane);
    CHECK(l01_stale != nullptr);
    CHECK(l01_stale->status == AuditStatus::Partial);
    CHECK(vec_contains(rep_stale.hygiene.stale_binaries, "build/test_foo"));
    set_mtime(root / "build/libcyber_harness.so", 1700000100);

    // Knob flip 5 (anti_slop tautology): inject assert(true) into tests/test_foo.cpp
    write_file(root / "tests/test_foo.cpp",
               "#include <cassert>\nint main() { assert(true); return 0; }\n");
    set_mtime(root / "tests/test_foo.cpp", 1700000050);
    const PlanAuditReport rep_slop = run_plan_audit(opts);
    const PlanAuditItem* l01_slop = find_item(rep_slop, "L0.1", AuditItemKind::Lane);
    CHECK(l01_slop != nullptr);
    CHECK(l01_slop->status == AuditStatus::BlockedFail);
    CHECK(vec_contains(rep_slop.hygiene.anti_slop_violations, "RED:tautology-or-clamped-assert"));

    fs::remove_all(root, ec);
    std::cout << "[PASS] differential temp-repo tests (7 knob flips + tamper + diff)\n";
    std::cout << "[PASS] md escaping, §12.1 range expansion, and typed absence\n";
}

/* ============================================================================
 * 2. Real-repository Plan 30 + Plan 31 parsing & receipt check
 * ========================================================================== */

void test_real_repo_audit() {
    const fs::path root = harness_root_hermetic();
    if (root.empty()) {
        nodata("NODATA:harness-root-missing", "no plans/plans ancestor of cwd or executable");
        return;
    }
    PlanAuditOptions opts;
    opts.repo_root = root.string();
    opts.plans = {"30", "31"};
    opts.exec_probes = false;
    opts.run_entropy_scan = true;
    opts.run_anti_slop_scan = true;

    const PlanAuditReport rep = run_plan_audit(opts);
    std::size_t p30_lanes = 0, p30_reqs = 0, p30_cws = 0, p30_gates = 0;
    std::size_t p31_lanes = 0, p31_reqs = 0, p31_cws = 0, p31_gates = 0;
    for (const PlanAuditItem& it : rep.items) {
        if (it.plan == "30") {
            if (it.kind == AuditItemKind::Lane) ++p30_lanes;
            else if (it.kind == AuditItemKind::Requirement) ++p30_reqs;
            else if (it.kind == AuditItemKind::Cutwire) ++p30_cws;
            else if (it.kind == AuditItemKind::Gate) ++p30_gates;
        } else if (it.plan == "31") {
            if (it.kind == AuditItemKind::Lane) ++p31_lanes;
            else if (it.kind == AuditItemKind::Requirement) ++p31_reqs;
            else if (it.kind == AuditItemKind::Cutwire) ++p31_cws;
            else if (it.kind == AuditItemKind::Gate) ++p31_gates;
        }
    }
    CHECK(p30_lanes >= 44);
    CHECK(p30_reqs == 54);
    CHECK(p30_cws == 40);
    CHECK(p30_gates == 14);
    CHECK(p31_lanes >= 59);
    CHECK(p31_reqs == 64);
    CHECK(p31_cws == 50);
    CHECK(p31_gates == 10);

    const std::string json_doc = render_plan_audit_json(rep);
    std::string err;
    CHECK(verify_plan_audit_receipt_json(json_doc, &err));

    const std::string md_doc = render_plan_audit_markdown(rep);
    CHECK(md_doc.find("# Plan-vs-Code Completion Audit") != std::string::npos);
    CHECK(md_doc.find(rep.receipt_sha256) != std::string::npos);

    std::cout << "[PASS] real-repo audit: P30(lanes=" << p30_lanes << " reqs=" << p30_reqs
              << " cws=" << p30_cws << " gates=" << p30_gates << ") P31(lanes=" << p31_lanes
              << " reqs=" << p31_reqs << " cws=" << p31_cws << " gates=" << p31_gates << ")\n";
}

/* ============================================================================
 * 3. Subprocess E2E: `cyber plan-audit` & `cyber-mcp`
 *
 * Both tools are resolved from THIS build (never ./build) and run with the
 * harness root as cwd, so the answer does not depend on where the suite was
 * started. A missing tool is typed NODATA, never rc=127 and never a stale
 * binary borrowed from a shared ./build.
 * ========================================================================== */

void test_subprocess_e2e() {
    const fs::path root = harness_root_hermetic();
    const std::string cyber_bin = resolve_tool("cyber", "CYBER_CLI_BIN");
    const std::string mcp_bin = resolve_tool("cyber-mcp", "CYBER_MCP_BIN");
    std::cout << "  [INFO] plan-audit CLI: "
              << (cyber_bin.empty() ? std::string("<unresolved>") : cyber_bin)
              << " MCP: " << (mcp_bin.empty() ? std::string("<unresolved>") : mcp_bin)
              << " cwd: " << (root.empty() ? std::string("<unresolved>") : root.string()) << "\n";
    const std::string cd = root.empty() ? std::string() : ("cd '" + root.string() + "' && ");

    if (tool_available(cyber_bin) && !root.empty()) {
        int rc = -1;
        const std::string out = run_shell_capture(
            cd + "'" + cyber_bin +
                "' plan-audit --plans 30,31 --no-entropy --json --max-items 20",
            &rc);
        CHECK(rc == 0 || rc == 3);
        std::string err;
        CHECK(verify_plan_audit_receipt_json(out, &err));
        CHECK(out.find("\"schema\":\"cyber_plan_audit.v1\"") != std::string::npos);
        std::cout << "[PASS] subprocess CLI: cyber plan-audit --json rc=" << rc << "\n";
    } else {
        nodata("NODATA:plan-audit-cli-missing", cyber_bin);
    }

    if (tool_available(mcp_bin) && !root.empty()) {
        int rc = -1;
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
        constexpr int kMcpAuditTimeoutS = 180;
#else
        constexpr int kMcpAuditTimeoutS = 120;
#endif
        const std::string cmd =
            cd +
            "printf '%s\\n%s\\n%s\\n' "
            "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}' "
            "'{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}' "
            "'{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"harness_plan_audit\",\"arguments\":{\"plans\":\"30,31\",\"filter\":\"remaining\",\"include_entropy\":false,\"max_items\":10}}}' "
            "| timeout " + std::to_string(kMcpAuditTimeoutS) + " '" + mcp_bin + "'";
        const std::string out = run_shell_capture(cmd, &rc);
        const int failures_before = g_failed;
        CHECK_SOFT(rc == 0);
        CHECK_SOFT(out.find("harness_plan_audit") != std::string::npos);
        CHECK_SOFT(out.find("cyber_plan_audit.v1") != std::string::npos);
        CHECK_SOFT(out.find("\"isError\":false") != std::string::npos);
        if (g_failed == failures_before) {
            std::cout << "[PASS] subprocess MCP: harness_plan_audit tools/list + tools/call\n";
        } else {
            std::cout << "  [FAIL] subprocess MCP: harness_plan_audit rc=" << rc
                      << " (recorded, suite continues)\n";
        }
    } else {
        nodata("NODATA:plan-audit-mcp-missing", mcp_bin);
    }
}

/* REQ-31-13: the git probes are shell-mediated spawns; their child must not
 * inherit a parent SKIP_* escape hatch, while a control variable survives. A
 * fake git on PATH records the environment it was given. */
void test_git_probe_is_sanitized() {
    const fs::path root = fs::path("/tmp/opencode") /
                          ("test_plan_audit_env_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "bin", ec);
    const fs::path log = root / "child_env.txt";
    {
        std::ofstream out(root / "bin" / "git", std::ios::binary | std::ios::trunc);
        out << "#!/bin/sh\n"
            << "env > '" << log.string() << "'\n"
            << "case \"$*\" in\n"
            << "  *\"rev-parse HEAD\"*) echo 0123456789abcdef0123456789abcdef01234567 ;;\n"
            << "  *\"--format=%ct\"*) echo 1700000000 ;;\n"
            << "esac\n"
            << "exit 0\n";
    }
    CHECK(::chmod((root / "bin" / "git").c_str(), 0755) == 0);

    const char* old_path = std::getenv("PATH");
    const std::string saved_path = old_path != nullptr ? old_path : "";
    ::setenv("PATH", ((root / "bin").string() + ":" + saved_path).c_str(), 1);
    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);

    PlanAuditOptions opts;
    opts.repo_root = root.string();
    opts.plans = {"30"};
    opts.exec_probes = false;
    opts.run_entropy_scan = false;
    opts.run_anti_slop_scan = false;
    (void)run_plan_audit(opts);

    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");
    ::setenv("PATH", saved_path.c_str(), 1);

    std::ifstream in(log);
    const std::string child_env((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    CHECK(!child_env.empty());
    CHECK(child_env.rfind("SKIP_FOO=", 0) != 0 &&
           child_env.find("\nSKIP_FOO=") == std::string::npos);
    CHECK(child_env.find("W7_CONTROL=present") != std::string::npos);
    fs::remove_all(root, ec);
}

} // namespace

int main() {
    test_differential_temp_repo();
    test_real_repo_audit();
    test_git_probe_is_sanitized();
    test_subprocess_e2e();
    if (g_nodata > 0) std::cout << "  [NODATA] total=" << g_nodata << " (not passes)\n";
    if (g_failed > 0) {
        std::cout << "  [FAILED] total=" << g_failed << " (recorded, not aborted)\n";
        return 1;
    }
    std::cout << "ALL test_plan_audit CHECKS PASSED\n";
    return 0;
}
