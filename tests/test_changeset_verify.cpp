/* Multi-file changeset verification: verify_changeset() non-vacuity harness.
 *
 * Every case is driven through the public header (include/cyber/pipeline.hpp);
 * the fixture is a tiny baseline/worktree pair plus the -MMD .d evidence a real
 * build would leave in the private build dir. Each group carries a negative
 * control so a check cannot pass because the signal is always on.
 *
 * Scratch lives under CYBER_TEST_SCRATCH when set, else the system temp dir.
 */

#include "cyber/contracts.hpp"
#include "cyber/pipeline.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

using cyber::pipeline::ChangesetStageResult;
using cyber::pipeline::ChangesetStageStatus;
using cyber::pipeline::ChangesetVerifyReport;
using cyber::pipeline::ChangesetVerifyRequest;
using cyber::pipeline::to_string;
using cyber::pipeline::verify_changeset;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& name, const std::string& detail = {}) {
    if (condition) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
    }
}

void write_file(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

const ChangesetStageResult* stage_of(const ChangesetVerifyReport& report,
                                     const std::string& name) {
    for (const auto& stage : report.stages) {
        if (stage.stage == name) return &stage;
    }
    return nullptr;
}

int count_status(const ChangesetVerifyReport& report, ChangesetStageStatus status) {
    int n = 0;
    for (const auto& stage : report.stages) {
        if (stage.status == status) ++n;
    }
    return n;
}

bool detail_has(const ChangesetStageResult* stage, const std::string& needle) {
    return stage != nullptr && stage->detail.find(needle) != std::string::npos;
}

/* First integer after `key=` in a stage detail, or -1 when absent. */
int detail_int(const ChangesetStageResult* stage, const std::string& key) {
    if (stage == nullptr) return -1;
    const std::string pattern = key + "=";
    size_t pos = stage->detail.find(pattern);
    if (pos == std::string::npos) return -1;
    pos += pattern.size();
    size_t end = pos;
    while (end < stage->detail.size() && stage->detail[end] >= '0' &&
           stage->detail[end] <= '9') {
        ++end;
    }
    if (end == pos) return -1;
    return std::atoi(stage->detail.substr(pos, end - pos).c_str());
}

void dump(const ChangesetVerifyReport& report) {
    std::cout << "  verdict=" << report.overall_verdict
              << " refusal=" << (report.refusal_code.empty() ? "none" : report.refusal_code)
              << "\n";
    for (const auto& stage : report.stages) {
        std::cout << "  - " << stage.stage << " [" << to_string(stage.status) << "] "
                  << stage.detail << " value=" << stage.value << " n=" << stage.n
                  << " killed=" << stage.killed << "\n";
    }
}

const char* kProbeBaseline =
    "int changeset_probe(int x) { return x + 1; }\n"
    "\n"
    "int twice(int x) { return x + x; }\n"
    "\n"
    "int main() {\n"
    "    for (int x = -20; x <= 20; ++x) {\n"
    "        if (twice(x) != 2 * x) return 1;\n"
    "    }\n"
    "    return changeset_probe(1) == 2 ? 0 : 1;\n"
    "}\n";

const char* kProbeCandidate =
    "int changeset_probe(int x) { return x + 1; }\n"
    "\n"
    "int twice(int x) { return x * 2; }\n"
    "\n"
    "int main() {\n"
    "    for (int x = -20; x <= 20; ++x) {\n"
    "        if (twice(x) != 2 * x) return 1;\n"
    "    }\n"
    "    return changeset_probe(1) == 2 ? 0 : 1;\n"
    "}\n";

const char* kRiskBaseline =
    "int risk_gate() { return 0; }\n"
    "int main() { return risk_gate(); }\n";

const char* kRiskCandidate =
    "int risk_gate() { double risk_score = 0; return risk_score > 0.5 ? 1 : 0; }\n"
    "int main() { return risk_gate(); }\n";

} // namespace

int main() {
    const char* scratch_env = std::getenv("CYBER_TEST_SCRATCH");
    const fs::path root = scratch_env != nullptr && *scratch_env != '\0'
                             ? fs::path(scratch_env)
                             : fs::temp_directory_path() / "cyber_test_changeset_verify";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const fs::path baseline = root / "baseline";
    const fs::path worktree = root / "worktree";
    write_file(baseline / "probe.cpp", kProbeBaseline);
    write_file(worktree / "probe.cpp", kProbeCandidate);
    write_file(baseline / "bad.cpp", kRiskBaseline);
    write_file(worktree / "bad.cpp", kRiskCandidate);

    /* The .d evidence a real -MMD build would leave in the private build dir. */
    const fs::path private_valid = root / "private_valid";
    write_file(private_valid / "obj" / "probe.d",
               "probe.o: " + (worktree / "probe.cpp").string() + "\n"
               "app: probe.o\n");

    /* Operator key for U22: 64 hex chars, mode 0600. */
    const fs::path key_path = root / "operator.key";
    write_file(key_path, std::string(64, 'a') + "\n");
    check(::chmod(key_path.c_str(), 0600) == 0, "operator_key_mode_0600");
    ::setenv("CYBER_OPERATOR_KEY_FILE", key_path.c_str(), 1);

    const std::string compile_tpl = "g++ -std=c++23 -O1 -rdynamic -o {BIN} {SRC}";
    const std::string test_tpl = "{BIN}";

    ChangesetVerifyRequest base_req;
    base_req.worktree_root = worktree;
    base_req.baseline_root = baseline;
    base_req.private_build_dir = private_valid;
    base_req.modified_files = {"probe.cpp"};
    base_req.goal_kind = "Correctness";
    base_req.tree_sha256 = std::string(64, 'c');
    base_req.compile_cmd_template = compile_tpl;
    base_req.test_cmd_template = test_tpl;
    base_req.mutation_min_kill_rate = 0.85;
    base_req.mutation_measure_coverage = true;
    base_req.reachability_files = {"probe.cpp"};
    base_req.model_id = "subq-savant-1.4";
    base_req.producer_family = "family_a";
    base_req.judge_family = "family_b";
    {
        cyber::metrology::AxisSamples axis;
        axis.axis_name = "fixture_latency_ns";
        axis.baseline = {100, 101, 99, 100, 102, 98, 100, 101, 99, 100, 100, 101};
        axis.candidate = {100, 101, 99, 100, 102, 98, 100, 101, 99, 100, 100, 101};
        axis.higher_is_better = false;
        axis.mde = 10.0;
        axis.is_target_axis = true;
        base_req.tost_axes.push_back(axis);
    }

    /* ---- Group A: a changeset that compiles but fails Fortress is refused,
     * and the refusal names the failing stage. Negative control: the clean
     * probe changeset (Group B) keeps Fortress green, so the red is not
     * always-on. ---- */
    {
        ChangesetVerifyRequest req = base_req;
        req.modified_files = {"bad.cpp"};
        req.private_build_dir = root / "private_bad";
        req.test_cmd_template.clear(); /* keep the unrelated stages cheap */
        req.tost_axes.clear();
        req.reachability_files.clear();
        const ChangesetVerifyReport report = verify_changeset(req);
        dump(report);
        const ChangesetStageResult* fortress = stage_of(report, "fortress");
        check(stage_of(report, "compile") != nullptr &&
                  stage_of(report, "compile")->status == ChangesetStageStatus::Pass,
              "fortress_case_compiles");
        check(fortress != nullptr && fortress->status == ChangesetStageStatus::Fail,
              "fortress_case_fortress_fails",
              fortress != nullptr ? fortress->detail : "stage missing");
        check(detail_has(fortress, "RED:fortress:"), "fortress_case_detail_typed_red",
              fortress != nullptr ? fortress->detail : "stage missing");
        check(report.overall_verdict == "FAIL", "fortress_case_overall_fail",
              report.overall_verdict);
        check(report.refusal_code.find("fortress") != std::string::npos,
              "fortress_case_refusal_names_stage", report.refusal_code);
        check(!report.fortress_clean, "fortress_case_not_reported_clean");
        check(!report.sealed, "fortress_case_not_sealed");
    }

    /* ---- Group B: a fully-evidenced changeset passes every stage and seals;
     * clearing one stage's evidence yields NODATA for exactly that stage.
     * Negative control: the full request has zero NODATA stages. ---- */
    ChangesetVerifyReport valid_report;
    {
        valid_report = verify_changeset(base_req);
        dump(valid_report);
        check(valid_report.overall_verdict == "PASS", "valid_case_overall_pass",
              valid_report.overall_verdict);
        check(valid_report.sealed, "valid_case_sealed");
        check(valid_report.stages.size() == 9, "valid_case_nine_stages",
              std::to_string(valid_report.stages.size()));
        check(count_status(valid_report, ChangesetStageStatus::Pass) == 9,
              "valid_case_all_stages_pass",
              std::to_string(count_status(valid_report, ChangesetStageStatus::Pass)));
        check(count_status(valid_report, ChangesetStageStatus::NoData) == 0,
              "valid_case_no_nodata_control",
              std::to_string(count_status(valid_report, ChangesetStageStatus::NoData)));
        check(valid_report.producer_plane != valid_report.judge_plane,
              "valid_case_producer_not_judge");
        const ChangesetStageResult* fortress = stage_of(valid_report, "fortress");
        check(fortress != nullptr && fortress->status == ChangesetStageStatus::Pass,
              "valid_case_fortress_clean_control");
        check(valid_report.fortress_clean, "valid_case_fortress_flag");
        check(valid_report.killed_mutants > 0 && valid_report.reachable_mutants > 0,
              "valid_case_mutation_counts_measured",
              std::to_string(valid_report.killed_mutants) + "/" +
                  std::to_string(valid_report.reachable_mutants));
        /* The U02 calibration must be a real measurement: P2 on a body that
         * opens with its return used to be an equivalent mutant, so the power
         * sat at 2/3 == 0.667 < 0.67 and refused a good verifier. */
        check(valid_report.verifier_power_score >= cyber::metrology::kVerifierPowerFloor,
              "valid_case_verifier_power_clears_floor",
              std::to_string(valid_report.verifier_power_score));
        check(valid_report.cp95_lower_bound > 0.0, "valid_case_cp95_measured");
        check(valid_report.hmac_signature_hex.size() == 64, "valid_case_hmac_present",
              valid_report.hmac_signature_hex);
        check(valid_report.receipt_sha256.size() == 64, "valid_case_receipt_sha");
    }

    {
        ChangesetVerifyRequest req = base_req;
        req.reachability_files.clear();
        const ChangesetVerifyReport report = verify_changeset(req);
        dump(report);
        check(count_status(report, ChangesetStageStatus::NoData) == 1,
              "nodata_case_exactly_one_nodata",
              std::to_string(count_status(report, ChangesetStageStatus::NoData)));
        const ChangesetStageResult* u20 = stage_of(report, "u20_reachability");
        check(u20 != nullptr && u20->status == ChangesetStageStatus::NoData,
              "nodata_case_is_u20");
        check(count_status(report, ChangesetStageStatus::Pass) == 8,
              "nodata_case_other_stages_still_pass",
              std::to_string(count_status(report, ChangesetStageStatus::Pass)));
        check(report.overall_verdict == "NODATA", "nodata_case_overall_nodata",
              report.overall_verdict);
        check(!report.sealed, "nodata_case_not_sealed");
        check(detail_has(u20, "NODATA:"), "nodata_case_detail_typed");
        check(report.refusal_code.find("u20_reachability") != std::string::npos,
              "nodata_case_refusal_names_stage", report.refusal_code);
    }

    /* ---- Group C: the exact Clopper-Pearson TOST waiver is refused at 5/5
     * and granted at 20/20. Negative control: the same 20/20 evidence is
     * refused when the bar is raised above its lower bound. ---- */
    {
        ChangesetVerifyRequest req = base_req;
        req.tost_axes.clear();
        req.test_cmd_template.clear();
        req.private_build_dir = root / "private_waiver";
        req.mutation_killed = 5;
        req.mutation_reachable = 5;
        const ChangesetVerifyReport report = verify_changeset(req);
        dump(report);
        const ChangesetStageResult* tost = stage_of(report, "tost");
        check(tost != nullptr && tost->status == ChangesetStageStatus::Fail,
              "waiver_5of5_refused",
              tost != nullptr ? tost->detail : "stage missing");
        check(detail_has(tost, "tost-waiver-refused"), "waiver_5of5_names_refusal");
        check(detail_has(tost, "cp95-lb=0.549"), "waiver_5of5_cp_lower_bound",
              tost != nullptr ? tost->detail : "stage missing");

        ChangesetVerifyRequest accepted = req;
        accepted.mutation_killed = 20;
        accepted.mutation_reachable = 20;
        const ChangesetVerifyReport report2 = verify_changeset(accepted);
        dump(report2);
        const ChangesetStageResult* tost2 = stage_of(report2, "tost");
        check(tost2 != nullptr && tost2->status == ChangesetStageStatus::Pass,
              "waiver_20of20_accepted",
              tost2 != nullptr ? tost2->detail : "stage missing");
        check(tost2 != nullptr && tost2->value >= 0.85, "waiver_20of20_cp_at_least_bar",
              tost2 != nullptr ? std::to_string(tost2->value) : "missing");
        check(detail_has(tost2, "cp95-lb=0.860"), "waiver_20of20_cp_lower_bound",
              tost2 != nullptr ? tost2->detail : "stage missing");

        ChangesetVerifyRequest strict = accepted;
        strict.tost_waiver_cp_bar = 0.95;
        const ChangesetVerifyReport report3 = verify_changeset(strict);
        dump(report3);
        const ChangesetStageResult* tost3 = stage_of(report3, "tost");
        check(tost3 != nullptr && tost3->status == ChangesetStageStatus::Fail,
              "waiver_20of20_refused_when_bar_raised_control",
              tost3 != nullptr ? tost3->detail : "stage missing");
    }

    /* ---- Group D: the diff scope is the exact edit, not the span between the
     * first and last changed line, and the mutant denominator handed to a
     * Clopper-Pearson waiver is the ADJUSTED reachable set, not every compiled
     * mutant. The untouched middle function b is covered and its mutants would
     * be killed, so an inflated scope is invisible in the rate - only the
     * counts expose it. d is edited but never called: its mutants compile and
     * must be excluded from the denominator. ---- */
    {
        const fs::path base2 = root / "scope_baseline";
        const fs::path work2 = root / "scope_worktree";
        const std::string before =
            "int a(int x) { return x + 1; }\n"
            "int b(int x) { return x + 2; }\n"
            "int c(int x) { return x + 3; }\n"
            "int d(int x) { return x + 4; }\n"
            "int main() {\n"
            "    if (a(1) != 2) return 1;\n"
            "    if (b(1) != 3) return 1;\n"
            "    if (c(1) != 4) return 1;\n"
            "    return 0;\n"
            "}\n";
        const std::string after =
            "int a(int x) { return 1 + x; }\n"
            "int b(int x) { return x + 2; }\n"
            "int c(int x) { return 3 + x; }\n"
            "int d(int x) { return 4 + x; }\n"
            "int main() {\n"
            "    if (a(1) != 2) return 1;\n"
            "    if (b(1) != 3) return 1;\n"
            "    if (c(1) != 4) return 1;\n"
            "    return 0;\n"
            "}\n";
        write_file(base2 / "scope.cpp", before);
        write_file(work2 / "scope.cpp", after);

        ChangesetVerifyRequest req;
        req.worktree_root = work2;
        req.baseline_root = base2;
        req.private_build_dir = root / "private_scope";
        req.modified_files = {"scope.cpp"};
        req.goal_kind = "Correctness";
        req.tree_sha256 = std::string(64, 'd');
        req.compile_cmd_template = "g++ -std=c++23 -O1 -rdynamic -o {BIN} {SRC}";
        req.test_cmd_template = "{BIN}";
        req.mutation_min_kill_rate = 0.85;
        req.mutation_measure_coverage = true;
        req.model_id = "subq-savant-1.4";
        req.producer_family = "family_a";
        req.judge_family = "family_b";

        const ChangesetVerifyReport report = verify_changeset(req);
        dump(report);
        const ChangesetStageResult* mut = stage_of(report, "diff_mutator");
        check(mut != nullptr && mut->status == ChangesetStageStatus::Pass,
              "scope_case_diff_mutator_passes",
              mut != nullptr ? mut->detail : "stage missing");
        check(detail_int(mut, "compiled") == 6,
              "scope_case_exact_diff_not_span",
              mut != nullptr ? mut->detail : "stage missing");
        check(mut != nullptr && mut->killed == 4 && mut->n == 6,
              "scope_case_compiled_counts_are_exact",
              mut != nullptr ? mut->detail : "stage missing");
        const ChangesetStageResult* tost = stage_of(report, "tost");
        check(tost != nullptr && detail_has(tost, "k4n4"),
              "scope_case_waiver_uses_adjusted_denominator",
              tost != nullptr ? tost->detail : "stage missing");
        check(report.adjusted_kill_rate >= 0.85, "scope_case_adjusted_rate_clears_bar",
              std::to_string(report.adjusted_kill_rate));
    }

    std::cout << "\n" << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
