#include "cyber/core.hpp"
#include "cyber/resources.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

using namespace cyber::resources;

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

bool is_hex64(const std::string& value) {
    if (value.size() != 64) return false;
    for (const char c : value) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower) return false;
    }
    return true;
}

void write_thp_fixture(const test_support::ScratchRoot& scratch,
                       const std::string& name, const std::string& content) {
    const std::filesystem::path dir =
        scratch.path() / name / "kernel" / "mm" / "transparent_hugepage";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    std::ofstream out(dir / "enabled");
    out << content;
}

HugepageExperimentConfig small_config(const std::string& sysfs_root, uint32_t pairs = 30) {
    HugepageExperimentConfig config;
    config.baseline.size_bytes = kHugepageMinBytes;
    config.treatment.size_bytes = kHugepageMinBytes;
    config.baseline.repeats = 1;
    config.treatment.repeats = 1;
    config.pairs = pairs;
    config.mde_relative = 0.05;
    config.sysfs_root = sysfs_root;
    return config;
}

void test_thp_probe_unavailable_and_modes(test_support::ScratchRoot& scratch) {
    /* Missing sysfs tree: unreadable, never assumed. */
    const ThpProbe missing =
        probe_transparent_hugepage((scratch / "does_not_exist").string());
    check(!missing.readable, "missing THP file must not be readable");
    check(missing.mode == ThpMode::NoData, "missing THP file must be NoData mode");
    check(missing.state == "NODATA:thp-unreadable",
          "missing THP file must carry NODATA:thp-unreadable");

    write_thp_fixture(scratch, "thp_never", "always [never] madvise\n");
    write_thp_fixture(scratch, "thp_madvise", "always [madvise] never\n");
    write_thp_fixture(scratch, "thp_always", "[always] madvise never\n");
    write_thp_fixture(scratch, "thp_unknown", "nonsense\n");

    const ThpProbe never = probe_transparent_hugepage((scratch / "thp_never").string());
    check(never.readable && never.mode == ThpMode::Never,
          "[never] fixture parses to Never");
    check(never.state == "MEASURED", "[never] fixture is a measured probe");

    const ThpProbe madvise = probe_transparent_hugepage((scratch / "thp_madvise").string());
    check(madvise.readable && madvise.mode == ThpMode::Madvise,
          "[madvise] fixture parses to Madvise");

    const ThpProbe always = probe_transparent_hugepage((scratch / "thp_always").string());
    check(always.readable && always.mode == ThpMode::Always,
          "[always] fixture parses to Always");

    const ThpProbe unknown = probe_transparent_hugepage((scratch / "thp_unknown").string());
    check(!unknown.readable, "unrecognised THP text is not treated as measured");
    check(unknown.state == "NODATA:thp-mode-unknown",
          "unrecognised THP text is NODATA:thp-mode-unknown");
}

void test_thp_unavailable_is_nodata(test_support::ScratchRoot& scratch) {
    HugepageExperimentConfig config = small_config((scratch / "missing_root").string());
    const HugepageExperimentResult result = run_hugepage_experiment(config);
    check(result.state == "NODATA:thp-unreadable",
          "unreadable THP must yield NODATA:thp-unreadable");
    check(result.state.rfind("NODATA:", 0) == 0, "unavailable state is typed NODATA");
    check(result.verdict == HugepageVerdict::NoData, "unavailable verdict is NoData");
    check(!result.speedup_claimed, "unavailable THP never claims a speedup");
    check(result.pairs_completed == 0, "unavailable THP runs no pairs");
    check(is_hex64(result.receipt_sha256), "NODATA result still has a receipt digest");
    check(result.receipt_sha256 == cyber::core::sha256_hex(result.receipt_json),
          "NODATA receipt digest matches receipt JSON");

    /* Deterministic NODATA receipt: same config and state => same digest. */
    const HugepageExperimentResult again = run_hugepage_experiment(config);
    check(again.state == result.state, "unavailable state is stable across runs");
    check(again.config_sha256 == result.config_sha256,
          "config digest is stable across runs");
    check(again.receipt_sha256 == result.receipt_sha256,
          "receipt digest is stable for a deterministic NODATA outcome");
}

void test_thp_never_is_nodata(test_support::ScratchRoot& scratch) {
    HugepageExperimentConfig config = small_config((scratch / "thp_never").string());
    const HugepageExperimentResult result = run_hugepage_experiment(config);
    check(result.thp.readable && result.thp.mode == ThpMode::Never,
          "THP [never] probe is measured as Never");
    check(result.state == "NODATA:thp-disabled",
          "THP [never] yields NODATA:thp-disabled, not fake numbers");
    check(result.verdict == HugepageVerdict::NoData,
          "THP [never] verdict is NoData");
    check(!result.speedup_claimed, "THP [never] never claims a speedup");
    check(result.pairs_completed == 0, "THP [never] runs no pairs");
    check(is_hex64(result.receipt_sha256), "THP [never] emits a receipt digest");
    check(result.config_sha256 == hugepage_config_sha256(config),
          "config digest matches standalone helper");
}

void test_equal_arm_validation(test_support::ScratchRoot& scratch) {
    const std::string root = (scratch / "thp_madvise").string();
    const HugepageExperimentConfig base = small_config(root);
    std::string reason;
    check(validate_hugepage_experiment(base, &reason), "default small config validates");

    {
        HugepageExperimentConfig c = base;
        c.treatment.size_bytes = c.baseline.size_bytes + 4096;
        check(!validate_hugepage_experiment(c, &reason), "mismatched sizes are rejected");
        check(reason == "unmatched-arm-sizes", "mismatched sizes reason is typed");
        const HugepageExperimentResult r = run_hugepage_experiment(c);
        check(r.state == "NODATA:unmatched-arm-sizes", "unmatched sizes yield NODATA");
        check(!r.speedup_claimed, "unmatched sizes cannot claim a speedup");
        check(r.pairs_completed == 0, "unmatched sizes run no pairs");
    }
    {
        HugepageExperimentConfig c = base;
        c.treatment.repeats = 2;
        check(!validate_hugepage_experiment(c, &reason), "mismatched repeats are rejected");
        check(reason == "unmatched-arm-repeats", "mismatched repeats reason is typed");
        const HugepageExperimentResult r = run_hugepage_experiment(c);
        check(r.state == "NODATA:unmatched-arm-repeats",
              "unmatched repeats yield NODATA");
    }
    {
        HugepageExperimentConfig c = base;
        c.pairs = kHugepageMinPairs - 1;
        check(!validate_hugepage_experiment(c, &reason), "fewer than 30 pairs rejected");
        check(reason == "pairs-below-30", "pair floor reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.baseline.size_bytes = kHugepageMaxBytes + 4096;
        c.treatment.size_bytes = c.baseline.size_bytes;
        check(!validate_hugepage_experiment(c, &reason), "over-cap allocation rejected");
        check(reason == "size-out-of-range", "over-cap reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.baseline.size_bytes = 4096;
        c.treatment.size_bytes = 4096;
        check(!validate_hugepage_experiment(c, &reason), "under-floor allocation rejected");
        check(reason == "size-out-of-range", "under-floor reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.treatment.advice = HugepageAdvice::NoHugepage;
        check(!validate_hugepage_experiment(c, &reason), "identical advice rejected");
        check(reason == "identical-arm-advice", "identical advice reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.baseline.advice = HugepageAdvice::Hugepage;
        c.treatment.advice = HugepageAdvice::NoHugepage;
        check(!validate_hugepage_experiment(c, &reason), "reversed advice rejected");
        check(reason == "arm-advice-not-paired", "reversed advice reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.baseline.name = c.treatment.name;
        check(!validate_hugepage_experiment(c, &reason), "identical arm names rejected");
        check(reason == "arm-names-identical", "identical names reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.mde_relative = 0.0;
        check(!validate_hugepage_experiment(c, &reason), "zero MDE rejected");
        check(reason == "mde-invalid", "invalid MDE reason is typed");
    }
    {
        HugepageExperimentConfig c = base;
        c.baseline.size_bytes = 2 * 1024 * 1024 + 1;
        c.treatment.size_bytes = c.baseline.size_bytes;
        check(!validate_hugepage_experiment(c, &reason), "unaligned size rejected");
        check(reason == "size-not-page-aligned", "unaligned size reason is typed");
    }
}

void test_pure_effect_evaluation() {
    /* Identical arms / all-zero paired differences: no difference. */
    std::vector<uint64_t> same(30, 1000);
    const HugepageEffect identical =
        evaluate_hugepage_paired_timings(same, same, 0.05, 12345);
    check(identical.median_diff_ns == 0.0, "identical arms have zero median difference");
    check(identical.ci_low_ns == 0.0 && identical.ci_high_ns == 0.0,
          "identical arms have a zero-width CI at zero");
    check(!identical.ci_excludes_zero, "identical arms CI includes zero");
    check(!identical.observed, "identical arms are not observed");
    check(!identical.speedup_claimed, "identical arms never claim a speedup");

    /* Clear hugepage speedup: 1000 ns -> 800 ns, 30 pairs. */
    std::vector<uint64_t> baseline(30, 1000);
    std::vector<uint64_t> faster(30, 800);
    const HugepageEffect clear =
        evaluate_hugepage_paired_timings(baseline, faster, 0.05, 12345);
    check(clear.ci_excludes_zero, "clear effect CI excludes zero");
    check(clear.mde_met, "clear 20% effect meets 5% MDE");
    check(clear.observed, "clear effect is observed");
    check(clear.speedup_claimed, "clear faster arm claims speedup");
    check(clear.median_diff_ns == 200.0, "paired median difference is 200 ns");

    /* Same CI-excluding-zero effect but below the pre-registered MDE. */
    std::vector<uint64_t> slightly_faster(30, 980);
    const HugepageEffect small =
        evaluate_hugepage_paired_timings(baseline, slightly_faster, 0.05, 12345);
    check(small.ci_excludes_zero, "2% effect CI still excludes zero");
    check(!small.mde_met, "2% effect does not meet 5% MDE");
    check(!small.observed, "below-MDE effect is not published as observed");
    check(!small.speedup_claimed, "below-MDE effect never claims a speedup");

    /* Unequal paired vectors are rejected from evaluation. */
    std::vector<uint64_t> short_arm(29, 800);
    const HugepageEffect unequal =
        evaluate_hugepage_paired_timings(baseline, short_arm, 0.05, 12345);
    check(!unequal.observed && !unequal.speedup_claimed,
          "unequal paired vectors cannot claim an effect");

    /* Same seed and inputs => deterministic effect statistics. */
    std::vector<uint64_t> noisy_base(30);
    std::vector<uint64_t> noisy_treat(30);
    for (size_t i = 0; i < 30; ++i) {
        noisy_base[i] = 1000 + (i * 37) % 211;
        noisy_treat[i] = 930 + (i * 53) % 173;
    }
    const HugepageEffect a =
        evaluate_hugepage_paired_timings(noisy_base, noisy_treat, 0.02, 999);
    const HugepageEffect b =
        evaluate_hugepage_paired_timings(noisy_base, noisy_treat, 0.02, 999);
    check(a.median_diff_ns == b.median_diff_ns && a.ci_low_ns == b.ci_low_ns &&
              a.ci_high_ns == b.ci_high_ns,
          "paired evaluation is deterministic for a fixed seed");
}

void test_live_matched_experiment_sanity(test_support::ScratchRoot& scratch) {
    /* [madvise] fixture allows the real paired allocation run. */
    HugepageExperimentConfig config = small_config((scratch / "thp_madvise").string());
    config.mde_relative = 0.99; /* deliberately unreachable MDE => INCONCLUSIVE */
    const HugepageExperimentResult result = run_hugepage_experiment(config);

    check(result.state == "INCONCLUSIVE" || result.state == "OBSERVED",
          "madvise fixture runs and yields OBSERVED or INCONCLUSIVE");
    check(result.state != "OBSERVED" || result.verdict == HugepageVerdict::Observed,
          "state/verdict agree for observed run");
    check(result.state == "INCONCLUSIVE",
          "unreachable MDE 0.99 yields INCONCLUSIVE honestly");
    check(result.verdict == HugepageVerdict::Inconclusive,
          "unreachable MDE verdict is Inconclusive");
    check(!result.speedup_claimed, "unreachable MDE cannot claim a speedup");
    check(result.pairs_completed == 30, "all 30 matched pairs completed");
    check(result.effect.baseline_median_ns > 0.0,
          "baseline median latency is a positive measurement");
    check(result.effect.treatment_median_ns > 0.0,
          "treatment median latency is a positive measurement");
    check(result.effect.ci_low_ns <= result.effect.ci_high_ns,
          "bootstrap CI is ordered low <= high");
    check(result.effect.mde_relative == 0.99, "effect records the pre-registered MDE");
    check(result.timing_volatile, "timing is flagged volatile");
    check(result.faults_measured, "minor fault counter is measured via getrusage");
    if (result.faults_measured) {
        check(result.baseline_minor_faults_median > 0,
              "touching 2 MiB faults in pages (baseline)");
        check(result.treatment_minor_faults_median > 0,
              "touching 2 MiB faults in pages (treatment)");
    }

    check(is_hex64(result.config_sha256), "config digest is 64-hex");
    check(is_hex64(result.receipt_sha256), "receipt digest is 64-hex");
    check(is_hex64(result.measurement_record_sha256),
          "measurement record digest is 64-hex");
    check(result.config_sha256 == hugepage_config_sha256(config),
          "run config digest matches helper");
    check(result.receipt_sha256 == cyber::core::sha256_hex(result.receipt_json),
          "receipt digest is SHA-256 of receipt JSON");
    check(result.measurement_record_sha256 ==
              cyber::core::sha256_hex(result.measurement_record_json),
          "measurement record digest is SHA-256 of measurement record JSON");

    /* Receipt fixed-hash excludes volatile timing fields; the full record
     * carries them and flags them. */
    check(result.receipt_json.find("baseline_median_ns") == std::string::npos,
          "receipt JSON excludes baseline timing");
    check(result.receipt_json.find("ci_low_ns") == std::string::npos,
          "receipt JSON excludes CI timing");
    check(result.receipt_json.find("timing_volatile") != std::string::npos,
          "receipt JSON flags timing_volatile");
    check(result.measurement_record_json.find("baseline_median_ns") !=
              std::string::npos,
          "measurement record includes baseline timing");
    check(result.measurement_record_json.find("timing_volatile") != std::string::npos,
          "measurement record flags timing_volatile");

    /* Config digest is stable across calls and independent of sysfs_root, but
     * changes when the experiment definition changes. */
    const HugepageExperimentConfig same_again = config;
    check(hugepage_config_sha256(same_again) == result.config_sha256,
          "config digest is stable across repeated calls");
    HugepageExperimentConfig other_root = config;
    other_root.sysfs_root = "/some/other/root";
    check(hugepage_config_sha256(other_root) == result.config_sha256,
          "config digest excludes the injection sysfs root");
    HugepageExperimentConfig different_seed = config;
    different_seed.seed ^= 1;
    check(hugepage_config_sha256(different_seed) != result.config_sha256,
          "config digest changes with the seed");
    HugepageExperimentConfig different_size = config;
    different_size.baseline.size_bytes = 2 * kHugepageMinBytes;
    different_size.treatment.size_bytes = 2 * kHugepageMinBytes;
    check(hugepage_config_sha256(different_size) != result.config_sha256,
          "config digest changes with allocation size");

    /* A clean fixed-size NODATA config digest/receipt is also stable. */
    const HugepageExperimentConfig never_cfg = small_config((scratch / "thp_never").string());
    const HugepageExperimentResult never_a = run_hugepage_experiment(never_cfg);
    const HugepageExperimentResult never_b = run_hugepage_experiment(never_cfg);
    check(never_a.receipt_sha256 == never_b.receipt_sha256,
          "NODATA receipt digest is deterministic across runs");
    check(never_a.measurement_record_sha256 == never_b.measurement_record_sha256,
          "NODATA measurement record digest is deterministic across runs");
}

void test_live_host_probe_smoke() {
    /* Default platform root must be a measured mode or typed NODATA. */
    const ThpProbe probe = probe_transparent_hugepage();
    check(probe.readable || probe.state.rfind("NODATA:", 0) == 0,
          "live THP probe is MEASURED or typed NODATA");
    if (probe.readable) {
        check(probe.mode != ThpMode::NoData, "readable live probe has a mode");
    }
    const HugepageExperimentConfig defaults;
    check(validate_hugepage_experiment(defaults), "default experiment config validates");
    check(defaults.pairs >= 30, "default pairs meet the >=30 requirement");
    check(defaults.baseline.size_bytes <= kHugepageMaxBytes &&
              defaults.treatment.size_bytes <= kHugepageMaxBytes,
          "default allocation respects the 256 MiB cap");
    check(defaults.baseline.size_bytes == defaults.treatment.size_bytes &&
              defaults.baseline.repeats == defaults.treatment.repeats,
          "default arms are equal size and repeats");
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    write_thp_fixture(scratch, "thp_never", "always [never] madvise\n");
    write_thp_fixture(scratch, "thp_madvise", "always [madvise] never\n");

    test_thp_probe_unavailable_and_modes(scratch);
    test_thp_unavailable_is_nodata(scratch);
    test_thp_never_is_nodata(scratch);
    test_equal_arm_validation(scratch);
    test_pure_effect_evaluation();
    test_live_matched_experiment_sanity(scratch);
    test_live_host_probe_smoke();

    std::printf("\n=== test_hugepage_experiment summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
