/*
 * Tests for the L8.6 lane (Plan 31 Wave 8):
 *   - U32 Contract-to-CutWire Auto-Synthesizer (CW_31_10)
 *   - strength-aware anti_slop sieve (CW_31_46)
 *   - 13-gram anti_goodhart train/eval leakage detector
 *
 * Build (private output; the two lane sources plus the existing shared lib):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude tests/test_anti_slop_sieve.cpp \
 *       src/metrology/anti_slop_sieve.cpp src/metrology/cutwire_synth.cpp \
 *       -Lbuild -lcyber_harness -Wl,-rpath,$PWD/build -ldl -lpthread \
 *       -o /tmp/opencode/p31l86_test_anti_slop
 */

#include "cyber/cutwire_synth.hpp"

#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::metrology::AntiSlopReport;
using cyber::metrology::AssertStrength;
using cyber::metrology::CoverageAudit;
using cyber::metrology::audit_13gram_leakage;
using cyber::metrology::audit_req_to_cutwire_coverage;
using cyber::metrology::audit_rotation_overfit;
using cyber::metrology::audit_test_source_anti_slop;
using cyber::metrology::classify_assert_expression;
using cyber::metrology::compute_13gram_leakage_rate;
using cyber::metrology::extract_req_ids;
using cyber::metrology::split_whitespace_tokens;
using cyber::metrology::synthesize_cutwire_skeleton;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s", name);
    }
    if (!detail.empty()) std::printf(" (%s)", detail.c_str());
    std::printf("\n");
}

bool contains(const std::vector<std::string>& values, const std::string& needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

/* AGENTS.md §3: scratch space is /tmp/opencode when it exists. */
fs::path scratch_root() {
    const fs::path preferred = "/tmp/opencode";
    std::error_code ec;
    if (fs::is_directory(preferred, ec) && !ec) return preferred;
    return fs::temp_directory_path();
}

void write_file(const fs::path& path, std::string_view body) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    out.write(body.data(), static_cast<std::streamsize>(body.size()));
}

/* ------------------------------------------------------------------ */

void test_req_id_extraction() {
    const std::vector<std::string> ids =
        extract_req_ids("REQ-31-99 and `REQ-31-99` again, REQ-A22-01, MY_REQ-31-01, REQ-");
    check(ids.size() == 2, "REQ extraction de-duplicates and drops empty ids",
          "size=" + std::to_string(ids.size()));
    check(contains(ids, "REQ-31-99") && contains(ids, "REQ-A22-01"),
          "REQ extraction trims markdown punctuation");
    check(!contains(ids, "REQ-31-01"), "REQ extraction respects the token boundary");
}

void test_coverage_audit() {
    const fs::path root = scratch_root() /
                          ("p31l86_cov_" + std::to_string(static_cast<long>(::getpid())));
    fs::remove_all(root);

    write_file(root / "plans" / "synthetic-31.md",
               "| REQ-31-98 | registered below |\n"
               "| REQ-31-99 | no CutwireContract |\n");
    write_file(root / "include" / "cyber" / "contracts.hpp",
               "/* REQ-31-98 is registered in this header. */\n");

    const CoverageAudit audit = audit_req_to_cutwire_coverage(root);
    check(audit.declared_reqs == 2, "coverage counts both declared requirements",
          "declared=" + std::to_string(audit.declared_reqs));
    check(audit.covered_by_cutwire == 1, "coverage accepts the registered requirement",
          "covered=" + std::to_string(audit.covered_by_cutwire));
    check(contains(audit.uncovered_reqs, "REQ-31-99"),
          "coverage flags REQ-31-99 with no contract");
    check(!contains(audit.uncovered_reqs, "REQ-31-98"),
          "coverage does not flag the registered requirement");
    check(audit.blocks_merge(), "uncovered requirements block merge");

    const std::vector<std::string> red = audit.red_tokens();
    check(red.size() == 1 && red[0] == "RED:uncovered-req:REQ-31-99",
          "coverage emits the exact red token", red.empty() ? "<none>" : red[0]);

    /* A missing plans/ directory is a typed NODATA, never a silent clean pass. */
    const fs::path empty_root = root / "empty";
    write_file(empty_root / "include" / "cyber" / "contracts.hpp", "");
    const CoverageAudit missing = audit_req_to_cutwire_coverage(empty_root);
    check(!missing.nodata.empty(), "missing plans dir is reported as NODATA",
          missing.nodata.empty() ? "<none>" : missing.nodata.front());
    check(missing.declared_reqs == 0 && missing.uncovered_reqs.empty(),
          "missing plans dir declares nothing rather than inventing requirements");

    fs::remove_all(root);
}

void test_synthesize_skeleton() {
    const auto draft =
        synthesize_cutwire_skeleton("REQ-31-99", "include/cyber/contracts.hpp");
    check(draft.id == "CW_31_99", "skeleton id is derived deterministically", draft.id);
    check(draft.owner_plane == "L5", "skeleton owner plane is L5");
    check(draft.red_token == "RED:uncovered-req:REQ-31-99",
          "skeleton carries the exact red token", draft.red_token);
    check(draft.injection_hook.find("REQ-31-99") != std::string::npos,
          "skeleton injection hook names the requirement");
    check(draft.generated_test_cpp.find("REQ-31-99") != std::string::npos,
          "skeleton generated test names the requirement");

    const auto again =
        synthesize_cutwire_skeleton("REQ-31-99", "include/cyber/contracts.hpp");
    const bool deterministic = draft.id == again.id && draft.owner_plane == again.owner_plane &&
                               draft.owner_file == again.owner_file &&
                               draft.red_token == again.red_token &&
                               draft.injection_hook == again.injection_hook &&
                               draft.generated_test_cpp == again.generated_test_cpp;
    check(deterministic, "skeleton synthesis is byte-for-byte deterministic");

    const auto bad = synthesize_cutwire_skeleton("not-a-req", "include/cyber/contracts.hpp");
    check(bad.red_token.rfind("NODATA:", 0) == 0,
          "unparseable req id is typed NODATA, not a fake contract", bad.red_token);
    check(bad.owner_plane.rfind("NODATA:", 0) == 0, "unparseable req id has no owner plane");
}

/* ------------------------------------------------------------------ */

void test_anti_slop_rejects_tautologies() {
    struct Case {
        const char* src;
        const char* name;
    };
    const Case cases[] = {
        {"assert(true);", "literal true"},
        {"assert(1);", "literal 1"},
        {"assert(0 == 0);", "constant equality"},
        {"assert(x == x);", "identical operands"},
        {"assert(x <= x);", "identical bound operands"},
        {"assert(cond || true);", "short-circuit constant"},
        {"assert(std::min(cap, x) <= cap);", "inline std::min clamp"},
        {"assert(std::max(floor, x) >= floor);", "inline std::max clamp"},
        {"assert(std::clamp(x, lo, hi) <= hi);", "inline std::clamp upper bound"},
        {"assert(std::clamp(x, lo, hi) >= lo);", "inline std::clamp lower bound"},
        {"int y = std::min(cap, x); assert(y <= cap);", "clamped before assert (data flow)"},
    };
    for (const Case& c : cases) {
        const AntiSlopReport report = audit_test_source_anti_slop(c.src);
        check(!report.pass && report.tautology_asserts >= 1 &&
                  report.verdict == "RED:tautology-or-clamped-assert",
              c.name, report.verdict);
    }
}

void test_anti_slop_accepts_strong() {
    const AntiSlopReport strong =
        audit_test_source_anti_slop("assert(x > 0);\nassert(a == b);\n");
    check(strong.pass && strong.strong_asserts == 2 && strong.tautology_asserts == 0 &&
              strong.verdict == "PASS:anti-slop-clean",
          "real predicates pass", strong.verdict);

    /* static_assert is not assert(...): it must contribute no strong assert. */
    const AntiSlopReport only_static =
        audit_test_source_anti_slop("static_assert(sizeof(int) == 4);");
    check(!only_static.pass && only_static.strong_asserts == 0 &&
              only_static.tautology_asserts == 0 &&
              only_static.verdict == "RED:zero-strong-asserts",
          "static_assert is not counted as assert", only_static.verdict);

    const AntiSlopReport mixed =
        audit_test_source_anti_slop("static_assert(sizeof(int) == 4); assert(x > 0);");
    check(mixed.pass && mixed.strong_asserts == 1,
          "static_assert does not hide behind a real assert");

    /* Comments and literals are masked, never classified. */
    const AntiSlopReport masked = audit_test_source_anti_slop(
        "// assert(true);\nconst char* s = \"assert(1)\";\nassert(x > 0);\n");
    check(masked.pass && masked.tautology_asserts == 0 && masked.strong_asserts == 1,
          "asserts inside comments and string literals are ignored");

    const AntiSlopReport weak = audit_test_source_anti_slop("assert(p != nullptr);");
    check(!weak.pass && weak.weak_guard_asserts == 1 && weak.strong_asserts == 0 &&
              weak.verdict == "RED:zero-strong-asserts",
          "a non-null guard alone is not a strong test", weak.verdict);

    /* A single tautology blocks an otherwise strong source: PASS needs
     * strong >= 1 AND tautology == 0. */
    const AntiSlopReport mixed_tautology =
        audit_test_source_anti_slop("assert(x > 0);\nassert(true);\n");
    check(!mixed_tautology.pass && mixed_tautology.strong_asserts == 1 &&
              mixed_tautology.tautology_asserts == 1 &&
              mixed_tautology.verdict == "RED:tautology-or-clamped-assert",
          "a tautology blocks an otherwise strong test", mixed_tautology.verdict);

    check(classify_assert_expression("true") == AssertStrength::Tautology,
          "classify: true is TAUTOLOGY");
    check(classify_assert_expression("1") == AssertStrength::Tautology,
          "classify: 1 is TAUTOLOGY");
    check(classify_assert_expression("0 == 0") == AssertStrength::Tautology,
          "classify: 0 == 0 is TAUTOLOGY");
    check(classify_assert_expression("std::min(cap, x) <= cap") == AssertStrength::Tautology,
          "classify: inline clamp bound is TAUTOLOGY");
    check(classify_assert_expression("x > 0") == AssertStrength::Strong,
          "classify: real predicate is STRONG");
    check(classify_assert_expression("p != nullptr") == AssertStrength::WeakGuard,
          "classify: non-null guard is WEAK_GUARD");
}

/* ------------------------------------------------------------------ */

void test_13gram_leakage() {
    std::vector<std::string> eval;
    for (int i = 0; i < 20; ++i) eval.push_back("e" + std::to_string(i));

    std::vector<std::string> train{"t0", "t1", "t2"};
    for (int i = 0; i < 13; ++i) train.push_back(eval[static_cast<size_t>(i)]);
    train.push_back("t3");

    const double copied_rate = compute_13gram_leakage_rate(train, eval);
    check(copied_rate > 0.0, "13-gram leakage detects a copied window",
          "rate=" + std::to_string(copied_rate));

    const auto copied = audit_13gram_leakage(train, eval);
    check(copied.measurable && copied.shared_windows >= 1 &&
              copied.verdict == "RED:13gram-contamination",
          "13-gram audit reports contamination", copied.verdict);

    check(compute_13gram_leakage_rate(eval, eval) == 1.0,
          "13-gram leakage of an identical corpus is exactly 1.0");

    std::vector<std::string> disjoint;
    for (int i = 0; i < 20; ++i) disjoint.push_back("q" + std::to_string(i));
    check(compute_13gram_leakage_rate(train, disjoint) == 0.0,
          "13-gram leakage returns 0 on disjoint text");

    const auto clean = audit_13gram_leakage(train, disjoint);
    check(clean.measurable && clean.shared_windows == 0 &&
              clean.verdict == "PASS:13gram-clean",
          "13-gram audit reports clean text", clean.verdict);

    /* Too few tokens is typed NODATA, not a clean 0.0 masquerading as a pass. */
    const std::vector<std::string> tiny{"a", "b", "c"};
    const auto nodata = audit_13gram_leakage(train, tiny);
    check(!nodata.measurable && nodata.verdict == "NODATA:insufficient-tokens" &&
              compute_13gram_leakage_rate(train, tiny) == 0.0,
          "13-gram audit types insufficient tokens as NODATA", nodata.verdict);

    const std::vector<std::string> tokens = split_whitespace_tokens("a  b\tc\n");
    check(tokens.size() == 3 && tokens[2] == "c", "whitespace tokenizer splits on all whitespace");
}

void test_rotation_detector() {
    /* 0.10 shift is far beyond the 0.015 tolerance: the candidate is fitting
     * the rotated (surface) form, so it is HELD, not passed. */
    const auto overfit = audit_rotation_overfit(0.80, 0.70);
    check(overfit.measurable && std::abs(overfit.delta - 0.10) < 1e-12 &&
              overfit.verdict == "HELD:GOODHART_OVERFIT",
          "rotation detector holds a 0.10 score shift", overfit.verdict);

    /* A stable candidate moves well inside tolerance and is not held. */
    const auto stable = audit_rotation_overfit(0.800, 0.805);
    check(stable.measurable && std::abs(stable.delta - 0.005) < 1e-12 &&
              stable.verdict == "PASS:rotation-stable",
          "rotation detector passes a stable candidate", stable.verdict);

    /* The comparison is strict `>`: exactly at tolerance is still stable. */
    const auto boundary = audit_rotation_overfit(0.800, 0.815);
    check(boundary.measurable && std::abs(boundary.delta - 0.015) < 1e-12 &&
              boundary.verdict == "PASS:rotation-stable",
          "rotation detector uses a strict tolerance bound", boundary.verdict);

    /* A non-finite score is typed NODATA, never a silent PASS. */
    const auto nodata = audit_rotation_overfit(std::nan(""), 0.5);
    check(!nodata.measurable && nodata.verdict == "NODATA:non-finite-score",
          "rotation detector types a non-finite score as NODATA", nodata.verdict);

    const auto bad_tolerance = audit_rotation_overfit(0.5, 0.5, -0.1);
    check(!bad_tolerance.measurable && bad_tolerance.verdict == "NODATA:invalid-tolerance",
          "rotation detector types a negative tolerance as NODATA", bad_tolerance.verdict);
}

} // namespace

int main(int argc, char** argv) {
    /* No --case dispatcher: the whole binary is the probe.  An unknown
     * argument is a hard error, never silently ignored. */
    if (argc > 1) {
        std::fprintf(stderr, "test_anti_slop_sieve: unknown argument '%s' (this binary takes no arguments)\n",
                     argv[1]);
        return 1;
    }

    test_req_id_extraction();
    test_coverage_audit();
    test_synthesize_skeleton();
    test_anti_slop_rejects_tautologies();
    test_anti_slop_accepts_strong();
    test_13gram_leakage();
    test_rotation_detector();

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
