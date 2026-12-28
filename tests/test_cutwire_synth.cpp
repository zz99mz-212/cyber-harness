/*
 * tests/test_cutwire_synth.cpp - Plan 31 U32 / CW_31_10 Contract-to-CutWire
 * Auto-Synthesizer differential & non-vacuity test suite.
 *
 * Proves:
 *   1. An unregistered requirement (`REQ-31-99`) declared in `plans/` is
 *      flagged as `RED:uncovered-req:REQ-31-99` and blocks merge
 *      (`blocks_merge() == true`).
 *   2. Registering `REQ-31-99` in `include/cyber/contracts.hpp` clears the
 *      uncovered finding (`blocks_merge() == false`, `covered_by_cutwire >= 1`).
 *   3. `synthesize_cutwire_skeleton("REQ-31-99", ...)` emits a deterministic
 *      non-empty draft with `id`, `red_token`, `injection_hook`, and
 *      `generated_test_cpp`.
 *   4. Missing `plans/` directory returns typed `NODATA:plans-dir-missing:...`
 *      rather than a silent pass.
 */

#include "cyber/cutwire_synth.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::metrology;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        if (detail.empty()) {
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[FAIL] %s (%s)\n", name, detail.c_str());
        }
    }
}

void write_file(const fs::path& p, std::string_view content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

bool contains(const std::vector<std::string>& v, std::string_view needle) {
    for (const auto& s : v) {
        if (s == needle) return true;
    }
    return false;
}

bool any_starts_with(const std::vector<std::string>& v, std::string_view prefix) {
    for (const auto& s : v) {
        if (s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0) return true;
    }
    return false;
}

int case_req_31_99_blocks_merge() {
    const fs::path root = fs::path("/tmp/opencode") /
                          ("test_cutwire_synth_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);

    // 1. Negative control: REQ-31-99 declared in plans/, absent from contracts.hpp
    write_file(root / "plans/31-synthetic.md",
               "# Synthetic Plan\n"
               "Requirement REQ-31-99 must be covered by a blocking cut-wire.\n");
    write_file(root / "include/cyber/contracts.hpp",
               "#pragma once\n"
               "// Empty authority: no requirement is registered here.\n");

    const CoverageAudit uncovered = audit_req_to_cutwire_coverage(root);
    check(uncovered.declared_reqs >= 1, "declared REQ-31-99 detected");
    check(uncovered.blocks_merge(), "unregistered REQ-31-99 blocks merge");
    check(contains(uncovered.uncovered_reqs, "REQ-31-99"),
          "uncovered_reqs contains REQ-31-99");
    check(contains(uncovered.red_tokens(), "RED:uncovered-req:REQ-31-99"),
          "red_tokens emits exact RED:uncovered-req:REQ-31-99");

    // 2. Synthesizer emits deterministic non-empty skeleton for REQ-31-99
    const CutwireSpecDraft draft =
        synthesize_cutwire_skeleton("REQ-31-99", "include/cyber/contracts.hpp");
    check(!draft.id.empty(), "synthesized draft has non-empty id");
    check(draft.red_token == "RED:uncovered-req:REQ-31-99",
          "synthesized draft carries the exact red token");
    check(!draft.canonical_probe.empty() &&
              draft.canonical_probe.find("REQ-31-99") != std::string::npos &&
              draft.canonical_probe.find("contracts verify") != std::string::npos,
          "synthesized draft has a canonical probe for the requirement");
    check(!draft.injection_hook.empty(), "synthesized draft has non-empty injection_hook");
    check(!draft.generated_test_cpp.empty(), "synthesized draft has non-empty test skeleton");

    // 3. Positive control: registering REQ-31-99 in contracts.hpp unblocks merge
    write_file(root / "include/cyber/contracts.hpp",
               "#pragma once\n"
               "// Registered authority covering REQ-31-99 via CW_31_99.\n");
    const CoverageAudit covered = audit_req_to_cutwire_coverage(root);
    check(!covered.blocks_merge(), "registered REQ-31-99 does not block merge");
    check(covered.covered_by_cutwire >= 1, "covered_by_cutwire >= 1 after registration");
    check(covered.uncovered_reqs.empty(), "uncovered_reqs empty after registration");
    check(covered.red_tokens().empty(), "no red tokens after registration");

    // 3b. An unparseable req id gets a typed NODATA probe, never a fake one.
    const CutwireSpecDraft bad = synthesize_cutwire_skeleton("not-a-req", "include/cyber/contracts.hpp");
    check(bad.canonical_probe.rfind("NODATA:", 0) == 0,
          "unparseable req id has a typed NODATA canonical probe");

    // 4. Typed absence: missing plans/ directory emits NODATA
    const fs::path empty_root = root / "missing_plans";
    fs::create_directories(empty_root, ec);
    const CoverageAudit missing = audit_req_to_cutwire_coverage(empty_root);
    check(any_starts_with(missing.nodata, "NODATA:plans-dir-missing:"),
          "missing plans/ emits typed NODATA:plans-dir-missing");

    fs::remove_all(root, ec);
    if (g_fail != 0) {
        std::fprintf(stderr, "RED:uncovered-req:test_cutwire_synth_failed\n");
        return 1;
    }
    std::printf("PASS:req_31_99_blocks_merge (%d/%d)\n", g_pass, g_pass + g_fail);
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::fprintf(stderr, "usage: %s [--case req_31_99_blocks_merge]\n", argv[0]);
            return 2;
        }
    }
    if (!case_name.empty() && case_name != "req_31_99_blocks_merge") {
        std::fprintf(stderr, "[FAIL] unknown --case %s\n", case_name.c_str());
        return 2;
    }
    return case_req_31_99_blocks_merge();
}
