#include "cyber/assurance.hpp"
#include "cyber/core.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

void check(bool cond, const char* name, const std::string& detail = "") {
    if (cond) {
        ++g_tests_passed;
        std::cout << "[PASS] " << name;
        if (!detail.empty()) std::cout << " (" << detail << ")";
        std::cout << '\n';
    } else {
        ++g_tests_failed;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << '\n';
    }
}

volatile uint64_t g_bench_sink = 0;

void workload_n_log_n(size_t n) {
    static std::vector<uint32_t> data;
    data.resize(n);
    for (size_t i = 0; i < n; ++i) {
        data[i] = static_cast<uint32_t>(i * 2654435761u);
    }
    std::stable_sort(data.begin(), data.end());
    g_bench_sink = g_bench_sink ^ data[n / 2];
}

void workload_quadratic(size_t n) {
    uint64_t acc = 0;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            acc += (i ^ j) & 7u;
        }
    }
    g_bench_sink = g_bench_sink ^ acc;
}

// Count version-controlled files at `root` with `git ls-files` (no path
// exclusions) and the untracked, non-ignored files beside them. Returns false
// with a typed reason in `err` when git cannot be run: absence is NODATA,
// never a zero-as-pass.
bool count_version_controlled(const std::string& root, size_t* tracked, size_t* untracked,
                              std::string* err) {
    auto git_count = [&](const char* extra, size_t* out) -> bool {
        const std::string cmd = "git -C \"" + root + "\" ls-files -z " + extra + " 2>/dev/null";
        FILE* fp = ::popen(cmd.c_str(), "r");
        if (fp == nullptr) {
            *err = "NODATA:git-popen-failed";
            return false;
        }
        size_t n = 0;
        char buf[4096];
        size_t got = 0;
        while ((got = std::fread(buf, 1, sizeof buf, fp)) > 0) {
            for (size_t i = 0; i < got; ++i) {
                if (buf[i] == '\0') ++n;
            }
        }
        const int rc = ::pclose(fp);
        if (rc != 0) {
            *err = "NODATA:git-ls-files-rc=" + std::to_string(rc);
            return false;
        }
        *out = n;
        return true;
    };
    return git_count("", tracked) && git_count("--others --exclude-standard", untracked);
}

} // namespace

int main() {
    using namespace cyber::assurance;

    const std::string harness_root = test_support::harness_root();

    // Portable root: no hardcoded absolute workspace path, and the resolved
    // root actually contains the repo markers.
    {
        namespace fs = std::filesystem;
        const bool portable =
            harness_root.find("/working_dir/") == std::string::npos &&
            fs::exists(fs::path(harness_root) / "CMakeLists.txt") &&
            fs::is_directory(fs::path(harness_root) / "include" / "cyber");
        check(portable, "HarnessRoot_Portable_EnvOrWalkUp", harness_root);
    }

    /* ==================== 1. 72-PLANE GRANULAR GAN SUITE ==================== */
    {
        GranularGanSuite suite;
        const auto groups = suite.coverage_groups();
        check(suite.planes().size() == 72 && groups.size() == 8,
              "GAN_72Planes_And_8CoverageGroups",
              "planes=" + std::to_string(suite.planes().size()) +
                  " groups=" + std::to_string(groups.size()));

        GanRunContext ctx;
        ctx.workspace_root = harness_root;
        ctx.target_revision = "wave-c2-test";
        ctx.seed = 42;

        const auto fast_rep = suite.run(GanTier::FAST_INCREMENTAL, ctx);
        bool all_sha_bound = (fast_rep.findings.size() == 72);
        std::unordered_set<std::string> unique_fids;
        std::unordered_set<std::string> unique_evidence;
        bool any_nodata = false;
        for (const auto& f : fast_rep.findings) {
            if (f.finding_id.size() != 15 || f.finding_id.rfind("GF-", 0) != 0) {
                all_sha_bound = false;
            }
            if (!is_valid_sha256_hex(f.evidence_sha256)) {
                all_sha_bound = false;
            }
            if (f.verdict.rfind("NODATA", 0) == 0) {
                any_nodata = true;
            }
            unique_fids.insert(f.finding_id);
            unique_evidence.insert(f.evidence_sha256);
        }

        std::ostringstream dur_ss;
        dur_ss << std::fixed << std::setprecision(2) << fast_rep.total_duration_ms << "ms";
        check(fast_rep.executed_planes == 72 && fast_rep.passed_planes == 72 &&
                  fast_rep.failed_planes == 0 && fast_rep.within_fast_budget &&
                  fast_rep.total_duration_ms < 200.0 && all_sha_bound &&
                  unique_fids.size() == 72 && is_valid_sha256_hex(fast_rep.suite_sha256) &&
                  !any_nodata,
              "GAN_FastIncremental_72Planes_Under200ms_ShaBound",
              dur_ss.str());

        // 72 planes must yield 72 distinct normalized evidence payloads.
        check(unique_evidence.size() == 72,
              "GAN_72Planes_72DistinctEvidencePayloads",
              "distinct=" + std::to_string(unique_evidence.size()));

        const auto deep_rep = suite.run(GanTier::DEEP_PROBE, ctx);
        check(deep_rep.executed_planes == 72 && deep_rep.passed_planes == 72 &&
                  is_valid_sha256_hex(deep_rep.suite_sha256),
              "GAN_DeepProbe_72Planes_AllPass");

        // Duplicate detection: two planes emitting identical evidence
        // (modulo plane ID) must be reported as NODATA, never PASS.
        {
            GranularGanSuite dup_suite;
            const auto duplicate_probe = [](const GanPlaneSpec&, GanTier,
                                            const GanRunContext&) {
                GanProbeOutcome o;
                o.passed = true;
                o.verdict = "PASS";
                o.detail = "duplicate";
                o.evidence_payload = "shared|evidence|without|plane|id";
                return o;
            };
            dup_suite.register_probe("GAN-01", duplicate_probe);
            dup_suite.register_probe("GAN-02", duplicate_probe);
            const auto dup_rep = dup_suite.run(GanTier::FAST_INCREMENTAL, ctx);
            bool dup_detected = false;
            size_t nodata_count = 0;
            for (const auto& f : dup_rep.findings) {
                if (f.plane_id == "GAN-01" || f.plane_id == "GAN-02") {
                    if (!f.passed && f.verdict == "NODATA:duplicate-plane-probe") {
                        ++nodata_count;
                    }
                }
            }
            dup_detected = (nodata_count == 2);
            check(dup_detected, "GAN_DuplicateNormalizedEvidence_IsNODATA",
                  "nodata=" + std::to_string(nodata_count));
        }
    }

    // Cut-Wire: validate_honest_claim()
    {
        ClaimAuditInput fabricated;
        fabricated.claim_id = "C-FAB";
        fabricated.reported_mutation_score = 1.0;
        fabricated.real_mutation_fixtures = 0;
        const auto r_fab = validate_honest_claim(fabricated);

        ClaimAuditInput nodata_in;
        nodata_in.claim_id = "C-NODATA";
        nodata_in.reported_mutation_score = 0.0;
        nodata_in.real_mutation_fixtures = 0;
        const auto r_nodata = validate_honest_claim(nodata_in);

        ClaimAuditInput mismatch_in;
        mismatch_in.claim_id = "C-MISMATCH";
        mismatch_in.reported_mutation_score = 0.95;
        mismatch_in.real_mutation_fixtures = 5;
        mismatch_in.compiled_mutants = 20;
        mismatch_in.killed_mutants = 10;
        mismatch_in.has_verified_sha = true;
        mismatch_in.artifact_sha256 = cyber::core::sha256_hex("real-artifact");
        const auto r_mismatch = validate_honest_claim(mismatch_in);

        ClaimAuditInput honest_in;
        honest_in.claim_id = "C-OK";
        honest_in.reported_mutation_score = 0.90;
        honest_in.real_mutation_fixtures = 5;
        honest_in.compiled_mutants = 20;
        honest_in.killed_mutants = 18;
        honest_in.has_verified_sha = true;
        honest_in.artifact_sha256 = cyber::core::sha256_hex("verified-mutant-run");
        const auto r_ok = validate_honest_claim(honest_in);

        check(!r_fab.accepted && r_fab.verdict.rfind("REVERTED-CLAIM:", 0) == 0 &&
                  !r_nodata.accepted && r_nodata.verdict == "NODATA:no-real-mutation-fixtures" &&
                  !r_mismatch.accepted && r_mismatch.verdict.rfind("REVERTED-CLAIM:", 0) == 0 &&
                  r_ok.accepted && r_ok.verdict == "OK",
              "CW_GAN_ValidateHonestClaim",
              r_fab.verdict + " | " + r_nodata.verdict + " | " + r_ok.verdict);
    }

    /* ==================== 2. 24-NODE GSN-LITE ENGINE ==================== */
    {
        auto gsn = GsnAssuranceEngine::build_canonical_24();
        check(gsn.node_count() == 24 && gsn.get_node("G0").has_value() &&
                  gsn.get_node("S1").has_value() && gsn.get_node("S2").has_value() &&
                  gsn.get_node("G1.1").has_value() && gsn.get_node("G1.8").has_value() &&
                  gsn.get_node("G2.1").has_value() && gsn.get_node("A1").has_value() &&
                  gsn.get_node("A2").has_value() && gsn.get_node("J1").has_value() &&
                  gsn.get_node("C1").has_value(),
              "GSN_Canonical_24Node_Topology",
              "nodes=" + std::to_string(gsn.node_count()));

        // Initially NODATA because solutions have no SHA evidence yet
        const auto init_rep = gsn.derive("G0");
        check(init_rep.root_state == GsnState::NODATA,
              "GSN_Initial_NoEvidence_Is_NODATA");

        // Populate all 8 solutions with valid 64-hex SHAs -> SUPPORTED
        for (const auto& sid : gsn.solution_ids()) {
            gsn.set_solution_evidence(sid, cyber::core::sha256_hex("evidence:" + sid), true);
        }
        gsn.attach_finding("G1.1", FindingClass::A, "substrate verified",
                           cyber::core::sha256_hex("f-a"));
        gsn.attach_finding("G2.1", FindingClass::H, "ratchets verified",
                           cyber::core::sha256_hex("f-h"));

        const auto sup_rep = gsn.derive("G0");
        check(sup_rep.root_state == GsnState::SUPPORTED &&
                  sup_rep.supported_count == 24 && sup_rep.contradicted_count == 0 &&
                  sup_rep.findings.size() == 2,
              "GSN_AllValidSolutionSHAs_Derives_SUPPORTED",
              "supported=" + std::to_string(sup_rep.supported_count) + "/24");

        // Cut-Wire: Falsified ASSUMPTION propagates CONTRADICTED up to G0
        gsn.falsify_assumption("A1", "fabricated mutation score detected");
        const auto contra_assump = gsn.derive("G0");
        check(contra_assump.root_state == GsnState::CONTRADICTED &&
                  contra_assump.derived_states.at("A1") == GsnState::CONTRADICTED &&
                  contra_assump.derived_states.at("G0") == GsnState::CONTRADICTED,
              "CW_GSN_FalsifiedAssumption_Propagates_CONTRADICTED_To_G0");

        // Restore A1 and break a SOLUTION SHA -> CONTRADICTED propagates Sn3 -> G1.5 -> S1 -> G0
        gsn.set_node_state("A1", GsnState::SUPPORTED);
        gsn.set_solution_evidence("Sn3", "not-a-valid-sha", true);
        const auto contra_sol = gsn.derive("G0");
        check(contra_sol.root_state == GsnState::CONTRADICTED &&
                  contra_sol.derived_states.at("Sn3") == GsnState::CONTRADICTED &&
                  contra_sol.derived_states.at("G1.5") == GsnState::CONTRADICTED &&
                  contra_sol.derived_states.at("S1") == GsnState::CONTRADICTED &&
                  contra_sol.derived_states.at("G0") == GsnState::CONTRADICTED,
              "CW_GSN_FailedSolutionSHA_Propagates_CONTRADICTED_To_G0");
    }

    /* ==================== 3. 7 PERMANENT G0 RATCHETS ==================== */
    {
        // Clean run of all 7 ratchets with O(n log n) workload
        G0RatchetInputs clean_in;
        clean_in.harness_root = harness_root;
        /* Harness sprawl uses the shipped pinned-baseline + growth-allowance
         * policy (the default); no unbounded cap is substituted. */
        clean_in.kg_source_snippets = {"// AST-only KG walker using libclang cursors"};
        clean_in.wo_source_snippets = {"bool execute_work_order() { return commit_wal(); }"};
        clean_in.config_and_source_snippets = {"CXXFLAGS=-std=c++23 -fno-fast-math -ffp-contract=off"};
        clean_in.eye_samples = {
            {"cell.0", "OK", 1.25, true, true},
            {"cell.1", "NODATA:rapl-unprivileged", -1.0, false, false},
        };
        clean_in.gui_source_snippets = {"// pure software framebuffer blit"};
        clean_in.scaling_workload = workload_n_log_n;
        clean_in.max_scaling_alpha = 1.25;

        const auto clean_rep = G0RatchetSuite::run_all(clean_in);
        bool clean_has_nodata = false;
        // Report every non-GREEN ratchet by name. Printing only the last
        // result's detail hid which of the 7 actually failed.
        std::ostringstream clean_detail;
        clean_detail << clean_rep.passed_count << "/" << clean_rep.results.size() << " GREEN";
        for (const auto& r : clean_rep.results) {
            if (r.status == "NODATA" || r.detail.rfind("NODATA", 0) == 0) {
                clean_has_nodata = true;
            }
            if (r.status != "GREEN") {
                clean_detail << " | " << r.name << "=" << r.status
                             << " (" << r.detail << ")";
            }
        }
        check(clean_rep.results.size() == 7 && clean_rep.all_passed &&
                  clean_rep.passed_count == 7 && clean_rep.failed_count == 0 &&
                  is_valid_sha256_hex(clean_rep.bundle_sha256) && !clean_has_nodata,
              "G0Ratchets_All7_Pass_CleanBaseline",
              clean_detail.str());

        // Harness sprawl: the shipped policy is a pinned baseline plus a
        // growth allowance, and the detail must expose count/baseline/delta.
        // Two measures are reported: the working-tree walk (which counts
        // untracked files too) and the version-controlled count from
        // `git ls-files`. Only the latter is stable across a commit, so the
        // walk alone would go slack if planned work were deleted instead of
        // committed.
        {
            const auto sprawl = G0RatchetSuite::check_harness_file_sprawl(harness_root);
            const bool reports = sprawl.detail.find("baseline=") != std::string::npos &&
                                 sprawl.detail.find("allowance=") != std::string::npos &&
                                 sprawl.detail.find("delta=") != std::string::npos;
            size_t tracked_n = 0;
            size_t untracked_n = 0;
            std::string git_err;
            const bool vcs_ok =
                count_version_controlled(harness_root, &tracked_n, &untracked_n, &git_err);
            const size_t tracked_cap =
                kHarnessTrackedFilesPinnedBaseline + kHarnessFileSprawlGrowthAllowance;
            const long long tracked_delta = static_cast<long long>(tracked_n) -
                                           static_cast<long long>(kHarnessTrackedFilesPinnedBaseline);
            std::ostringstream detail;
            detail << "walk[" << sprawl.detail << "] vcs["
                   << (vcs_ok ? "" : git_err + " ")
                   << "tracked=" << tracked_n << " untracked=" << untracked_n
                   << " baseline=" << kHarnessTrackedFilesPinnedBaseline
                   << " allowance=" << kHarnessFileSprawlGrowthAllowance
                   << " delta=" << (tracked_delta >= 0 ? "+" : "") << tracked_delta
                   << " cap=" << tracked_cap << "]";
            check(sprawl.passed && sprawl.status == "GREEN" && reports && vcs_ok &&
                      tracked_n <= tracked_cap &&
                      sprawl.measured_value <=
                          static_cast<double>(kHarnessFileSprawlPinnedBaseline +
                                              kHarnessFileSprawlGrowthAllowance),
                  "G0Ratchet_HarnessSprawl_PinnedBaselinePlusGrowth_Green",
                  detail.str());
        }

        // Planted-file boundary experiment: the trip-wire must be exact and
        // non-vacuous independent of the repository's current count. A fixture
        // of N files passes at cap N, fails at cap N-1, and one extra planted
        // file re-introduces the sprawl (RED) at the original cap.
        // The fixture also carries a .cyber runtime-state subtree: those files
        // must be excluded exactly like build/ output, which is asserted by the
        // measured count staying at N (and N+1 after the extra file).
        {
            namespace fs = std::filesystem;
            std::error_code ec;
            const fs::path planted =
                fs::temp_directory_path(ec) / "cyber_sprawl_planted_fixture";
            fs::remove_all(planted, ec);
            fs::create_directories(planted, ec);
            constexpr size_t kPlanted = 17;
            for (size_t i = 0; i < kPlanted; ++i) {
                std::ofstream(planted / ("f" + std::to_string(i) + ".txt")) << "x";
            }
            fs::create_directories(planted / ".cyber" / "sessions", ec);
            std::ofstream(planted / ".cyber" / "project_memory.db") << "x";
            std::ofstream(planted / ".cyber" / "lattice_journal.log") << "x";
            std::ofstream(planted / ".cyber" / "control.db-wal") << "x";
            std::ofstream(planted / ".cyber" / "control.db-shm") << "x";
            std::ofstream(planted / ".cyber" / "sessions" / "s1.json") << "x";
            const auto at_cap =
                G0RatchetSuite::check_harness_file_sprawl(planted.string(), kPlanted);
            const auto over_cap =
                G0RatchetSuite::check_harness_file_sprawl(planted.string(), kPlanted - 1);
            std::ofstream(planted / "extra.txt") << "x";
            const auto after_extra =
                G0RatchetSuite::check_harness_file_sprawl(planted.string(), kPlanted);
            fs::remove_all(planted, ec);

            // Version-controlled measure: an untracked file must not count,
            // and staging it must. `git init` + `git add` need no identity.
            const fs::path vcs = fs::temp_directory_path(ec) / "cyber_tracked_fixture";
            fs::remove_all(vcs, ec);
            fs::create_directories(vcs, ec);
            constexpr size_t kVcs = 11;
            for (size_t i = 0; i < kVcs; ++i) {
                std::ofstream(vcs / ("g" + std::to_string(i) + ".txt")) << "x";
            }
            const auto git = [&vcs](const std::string& args) {
                return std::system(("git -C \"" + vcs.string() + "\" " + args +
                                    " >/dev/null 2>&1")
                                       .c_str()) == 0;
            };
            const bool vcs_init = git("init -q") && git("add -A");
            size_t v_tracked = 0;
            size_t v_untracked = 0;
            std::string vcs_err;
            const bool vcs_m1 =
                count_version_controlled(vcs.string(), &v_tracked, &v_untracked, &vcs_err);
            std::ofstream(vcs / "extra_untracked.txt") << "x";
            size_t v_tracked2 = 0;
            size_t v_untracked2 = 0;
            const bool vcs_m2 =
                count_version_controlled(vcs.string(), &v_tracked2, &v_untracked2, &vcs_err);
            const bool vcs_stage = git("add -A");
            size_t v_tracked3 = 0;
            size_t v_untracked3 = 0;
            const bool vcs_m3 =
                count_version_controlled(vcs.string(), &v_tracked3, &v_untracked3, &vcs_err);
            fs::remove_all(vcs, ec);

            check(at_cap.passed && at_cap.status == "GREEN" &&
                      at_cap.measured_value == static_cast<double>(kPlanted) &&
                      !over_cap.passed && over_cap.status == "RED" &&
                      !after_extra.passed && after_extra.status == "RED" &&
                      after_extra.measured_value == static_cast<double>(kPlanted + 1) &&
                      vcs_init && vcs_m1 && v_tracked == kVcs && v_untracked == 0 &&
                      vcs_m2 && v_tracked2 == kVcs && v_untracked2 == 1 &&
                      vcs_stage && vcs_m3 && v_tracked3 == kVcs + 1,
                  "G0Ratchet_HarnessSprawl_PlantedFile_BoundaryTrips_DotCyberExcluded_TrackedOnly",
                  "at_cap=" + at_cap.detail + " | over=" + over_cap.detail +
                      " | planted=" + after_extra.detail +
                      " | vcs=" + std::to_string(v_tracked) + "/" + std::to_string(v_untracked) +
                      " -> " + std::to_string(v_tracked2) + "/" + std::to_string(v_untracked2) +
                      " -> " + std::to_string(v_tracked3) + "/" + std::to_string(v_untracked3) +
                      (vcs_err.empty() ? "" : " " + vcs_err));
        }

        // Cut-Wire: NO_QUADRATIC_REGRESSION PASSES on O(n log n) and FAILS (RED) on O(n^2)
        const auto nlogn_res = G0RatchetSuite::check_no_quadratic_regression(workload_n_log_n, 1.25);
        const auto quad_res = G0RatchetSuite::check_no_quadratic_regression(workload_quadratic, 1.25);
        check(nlogn_res.passed && nlogn_res.status == "GREEN" && nlogn_res.measured_value <= 1.25 &&
                  !quad_res.passed && quad_res.status == "RED" && quad_res.measured_value > 1.25,
              "CW_G0Ratchet_NoQuadraticRegression_NLogN_Pass_Quad_Fail",
              "nlogn=" + nlogn_res.detail + " | quad=" + quad_res.detail);

        // The calibration controls must decide both directions: the linear
        // control passes and the quadratic control fails.
        check(nlogn_res.passed && nlogn_res.status == "GREEN",
              "G0Ratchet_LinearControl_Passes", nlogn_res.detail);
        check(!quad_res.passed && quad_res.status == "RED",
              "G0Ratchet_QuadraticControl_Fails", quad_res.detail);

        // Simulated noisy host: injected timing noise must produce the typed
        // NODATA:noisy-host, never a false PASS or FAIL. TSan's own timing
        // overhead swamps 1e-3 ns/n^2 (the linear calibration still passed at
        // alpha=1.1061 in one sweep and failed at 1.8113 in another), so under
        // TSan the injected noise is raised to 1e-1: still a finite, named
        // contamination that the controls must reject, with a wide margin.
#if defined(__SANITIZE_THREAD__)
        constexpr bool kTsan = true;
#elif defined(__has_feature)
        constexpr bool kTsan = __has_feature(thread_sanitizer);
#else
        constexpr bool kTsan = false;
#endif
        {
            setenv("CYBER_RATCHET_TEST_NOISE_NS_PER_N2", kTsan ? "1e-1" : "1e-3", 1);
            const auto noisy_res =
                G0RatchetSuite::check_no_quadratic_regression(workload_n_log_n, 1.25);
            unsetenv("CYBER_RATCHET_TEST_NOISE_NS_PER_N2");
            check(!noisy_res.passed && noisy_res.status == "NODATA" &&
                      noisy_res.detail.rfind("NODATA:noisy-host", 0) == 0,
                  "CW_G0Ratchet_NoisyHost_IsTypedNODATA_NotVerdict",
                  noisy_res.detail);
        }

        // Cut-Wires for the other 6 ratchets
        const auto r_sprawl = G0RatchetSuite::check_harness_file_sprawl(harness_root, 1);
        const auto r_regex = G0RatchetSuite::check_zero_regex_kg({"#include <regex>\nstd::regex re;"});
        const auto r_wo = G0RatchetSuite::check_zero_fake_wo_stubs({"return true; // fake stub"});
        const auto r_def = G0RatchetSuite::check_zero_banned_defaults({"FLAGS=-O3 -ffast-math"});
        const auto r_eye = G0RatchetSuite::check_reward_eye_nodata(
            {{"cell.bad", "NODATA:missing", 0.0, true, false}});
        const auto r_gui = G0RatchetSuite::check_gui_pure_software_clean({"vkCreateInstance(&ci, 0, &inst);"});

        check(!r_sprawl.passed && r_sprawl.status == "RED" &&
                  !r_regex.passed && r_regex.status == "RED" &&
                  !r_wo.passed && r_wo.status == "RED" &&
                  !r_def.passed && r_def.status == "RED" &&
                  !r_eye.passed && r_eye.status == "RED" &&
                  !r_gui.passed && r_gui.status == "RED",
              "CW_G0Ratchets_Other6_FailRed_OnViolations");

        // Empty / degenerate input is NODATA, never a vacuous PASS.
        const auto e_sprawl = G0RatchetSuite::check_harness_file_sprawl("", 100);
        const auto e_regex = G0RatchetSuite::check_zero_regex_kg({});
        const auto e_wo = G0RatchetSuite::check_zero_fake_wo_stubs({});
        const auto e_def = G0RatchetSuite::check_zero_banned_defaults({});
        const auto e_eye = G0RatchetSuite::check_reward_eye_nodata({});
        const auto e_gui = G0RatchetSuite::check_gui_pure_software_clean({});
        const auto e_quad = G0RatchetSuite::check_no_quadratic_regression(nullptr, 1.25);

        auto is_empty_nodata = [](const RatchetResult& r) {
            return !r.passed && r.status == "NODATA" &&
                   r.detail.rfind("NODATA:empty-input", 0) == 0;
        };
        check(is_empty_nodata(e_sprawl) && is_empty_nodata(e_regex) &&
                  is_empty_nodata(e_wo) && is_empty_nodata(e_def) &&
                  is_empty_nodata(e_eye) && is_empty_nodata(e_gui) &&
                  is_empty_nodata(e_quad),
              "G0Ratchets_EmptyInput_IsNODATA_NotPass");

        // Every ratchet must have a seeded defect it catches (a non-zero
        // empty-input guard alone is not discriminating power).
        const auto s_sprawl = G0RatchetSuite::check_harness_file_sprawl(harness_root, 0);
        const auto s_regex = G0RatchetSuite::check_zero_regex_kg({"std::regex re;"});
        const auto s_wo = G0RatchetSuite::check_zero_fake_wo_stubs({"TODO_STUB_WORK_ORDER"});
        const auto s_def = G0RatchetSuite::check_zero_banned_defaults({"skip_verification = true"});
        const auto s_eye = G0RatchetSuite::check_reward_eye_nodata(
            {{"cell.seeded", "NODATA:seeded", 0.0, true, false}});
        const auto s_gui = G0RatchetSuite::check_gui_pure_software_clean({"glBegin(GL_TRIANGLES);"});
        const auto s_quad = G0RatchetSuite::check_no_quadratic_regression(workload_quadratic, 1.25);
        // Name every seeded ratchet's verdict: a bare && hid which control was
        // vacuous when this check failed.
        std::ostringstream seeded_detail;
        seeded_detail << "sprawl=" << s_sprawl.status
                      << " regex=" << s_regex.status
                      << " wo=" << s_wo.status
                      << " defaults=" << s_def.status
                      << " eye=" << s_eye.status
                      << " gui=" << s_gui.status
                      << " quad=" << s_quad.status << "(alpha=" << s_quad.measured_value << ")";
        check(!s_sprawl.passed && s_sprawl.status == "RED" &&
                  !s_regex.passed && s_regex.status == "RED" &&
                  !s_wo.passed && s_wo.status == "RED" &&
                  !s_def.passed && s_def.status == "RED" &&
                  !s_eye.passed && s_eye.status == "RED" &&
                  !s_gui.passed && s_gui.status == "RED" &&
                  !s_quad.passed && s_quad.status == "RED",
              "G0Ratchets_All7_SeededDefect_IsCaught",
              seeded_detail.str());
    }

    /* ==================== 4. 101-METRIC BIJECTION & DYNAMIC TOML ==================== */
    {
        MetricBijectionRegistry reg;
        const bool ok101 = reg.populate_canonical_101("universal");
        const auto m1 = reg.by_index(1);
        const auto m101 = reg.by_index(101);
        const bool roundtrip = m1.has_value() && m101.has_value() &&
                               reg.by_key(m1->canonical_key).has_value() &&
                               reg.by_name(m101->metric_name).has_value();

        // Reject duplicate registration
        MetricBijectionEntry dup = *m1;
        const bool dup_rejected = !reg.register_metric(dup);

        // Layer x Phase expansion: 101 * 3 * 2 = 606
        const auto lp_cells = reg.expand_layer_phase_cells({"L0", "L1", "L2"}, {"train", "eval"});

        // Dynamic TOML pack axis expansion (4 * 3 * 6 * 3 = 216)
        const std::string pack_toml = harness_root + "/packs/domains/syntergiclm/eye_216.toml";
        const bool toml_ok = reg.load_axes_from_toml_file(pack_toml);
        const auto axis_cells = reg.expand_cartesian_axis_cells();

        check(ok101 && reg.metric_count() == 101 && reg.verify_bijection() &&
                  roundtrip && dup_rejected && lp_cells.size() == 606 &&
                  toml_ok && axis_cells.size() == 216,
              "MetricBijection_101_And_DynamicToml216Expansion",
              "metrics=" + std::to_string(reg.metric_count()) +
                  " lp_cells=" + std::to_string(lp_cells.size()) +
                  " axis_cells=" + std::to_string(axis_cells.size()));
    }

    /* ==================== 5. OPT-IN ZERO-PROSE COMMENT STRIPPER ==================== */
    {
        const std::string cpp_src =
            "#!/usr/bin/env -S g++ -std=c++23\n"
            "#include <iostream> // keep include, strip comment\n"
            "#define MAGIC 42 /* strip macro block */\n"
            "int/*no-paste*/val = MAGIC;\n"
            "const char* url = \"https://example.com /* keep inside string */\"; // trailing\n"
            "const char* raw = R\"delim(// keep raw /* comment */)delim\";\n"
            "/* full block\n"
            "   comment */\n"
            "int main() { return val; }\n";

        // Opt-in disabled -> unchanged
        ZeroProseConfig off_cfg;
        off_cfg.enforce_zero_comments = false;
        off_cfg.language = SourceLanguage::CPP;
        const auto off_res = strip_comments_zero_prose(cpp_src, off_cfg);
        check(!off_res.modified && off_res.output == cpp_src &&
                  off_res.stripped_line_comments == 0 && off_res.stripped_block_comments == 0,
              "ZeroProse_OptInDisabled_Unchanged");

        // Opt-in enabled (C++)
        ZeroProseConfig cpp_cfg;
        cpp_cfg.enforce_zero_comments = true;
        cpp_cfg.language = SourceLanguage::CPP;
        const auto cpp_res = strip_comments_zero_prose(cpp_src, cpp_cfg);

        const bool cpp_ok =
            cpp_res.modified &&
            cpp_res.output.find("#!/usr/bin/env -S g++ -std=c++23\n") == 0 &&
            cpp_res.output.find("#include <iostream>\n") != std::string::npos &&
            cpp_res.output.find("#define MAGIC 42\n") != std::string::npos &&
            cpp_res.output.find("int val = MAGIC;\n") != std::string::npos &&
            cpp_res.output.find("\"https://example.com /* keep inside string */\"") != std::string::npos &&
            cpp_res.output.find("R\"delim(// keep raw /* comment */)delim\"") != std::string::npos &&
            cpp_res.output.find("strip macro block") == std::string::npos &&
            cpp_res.output.find("trailing") == std::string::npos &&
            cpp_res.output.find("full block") == std::string::npos &&
            cpp_res.stripped_line_comments == 2 &&
            cpp_res.stripped_block_comments == 3;
        check(cpp_ok, "ZeroProse_CPP_PreservesShebangStringsRawPreprocessor_StripsComments");

        // Opt-in enabled (Python)
        const std::string py_src =
            "#!/usr/bin/env python3\n"
            "msg = 'keep # hash in string' # strip python comment\n"
            "doc = \"\"\"multiline # keep\"\"\"\n"
            "# full line comment\n"
            "x = 1\n";
        ZeroProseConfig py_cfg;
        py_cfg.enforce_zero_comments = true;
        py_cfg.language = SourceLanguage::PYTHON;
        const auto py_res = strip_comments_zero_prose(py_src, py_cfg);

        const bool py_ok =
            py_res.modified &&
            py_res.output.find("#!/usr/bin/env python3\n") == 0 &&
            py_res.output.find("'keep # hash in string'") != std::string::npos &&
            py_res.output.find("\"\"\"multiline # keep\"\"\"") != std::string::npos &&
            py_res.output.find("strip python comment") == std::string::npos &&
            py_res.output.find("full line comment") == std::string::npos &&
            py_res.stripped_line_comments == 2;
        check(py_ok, "ZeroProse_Python_PreservesShebangAndStrings_StripsHashComments");

        // Opt-in enabled (C#)
        const std::string cs_src =
            "#region Demo\n"
            "string s = @\"http://keep /* literal */ \"\"quoted\"\"\"; // csharp comment\n"
            "/* block */ int k = 7;\n"
            "#endregion\n";
        ZeroProseConfig cs_cfg;
        cs_cfg.enforce_zero_comments = true;
        cs_cfg.language = SourceLanguage::CSHARP;
        const auto cs_res = strip_comments_zero_prose(cs_src, cs_cfg);
        const bool cs_ok =
            cs_res.modified &&
            cs_res.output.find("#region Demo\n") != std::string::npos &&
            cs_res.output.find("@\"http://keep /* literal */ \"\"quoted\"\"\"") != std::string::npos &&
            cs_res.output.find("csharp comment") == std::string::npos &&
            cs_res.output.find("/* block */") == std::string::npos;
        check(cs_ok, "ZeroProse_CSharp_PreservesVerbatimAndPreprocessor_StripsComments");
    }

    std::cout << "\nSummary: " << g_tests_passed << " passed, "
              << g_tests_failed << " failed.\n";
    return (g_tests_failed == 0) ? 0 : 1;
}
