/* Plan 13 M13-06 / §19 / REQ-D13-15: bounded real model-training OOD
 * lead-time experiment for the random-matrix spectral tripwire.
 *
 * This test really trains the deterministic 16 -> 32 -> 4 tanh MLP in
 * include/cyber/plan13_rmt_ood.hpp on a synthetic 4-class Gaussian task with a
 * pre-registered distribution shift at epoch 28 (spurious feature x[8]
 * correlated with the label in training, reversed in held-out OOD
 * validation).  It evaluates 24 shifted and 24 null training trajectories
 * (48 >= 20) with fresh evaluation seeds (seed_base 0x13A13F00; the earlier
 * bounded calibration probes used 0x13A13000).
 *
 * Pre-registered gates (fixed before the final evaluation):
 *   - theta AUROC >= 0.85 and theta AUROC >= degree-control AUROC + 0.05;
 *   - null alarm false-positive rate <= 5% (<= 1/24);
 *   - shifted runs: theta alarms >= 1 epoch before clean validation loss
 *     degradation (all runs) and >= 1 epoch before OOD accuracy degradation
 *     on >= 90% of runs with median lead >= 1 epoch;
 *   - matrix shrinkage P <- P - (lambda - lambda_+) v v^T reduces lambda_max
 *     on every shifted run;
 *   - model-level hidden-activation deflation improves mean OOD accuracy by
 *     >= 2 percentage points (reported, not assumed).
 *
 * Honest scope: synthetic bounded benchmark, not a production model stream
 * and not a claim about real LLM OOD accuracy.  No quantum speedup claimed.
 */

#include "cyber/plan13_rmt_ood.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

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

double mean_of(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    double s = 0.0;
    for (double x : v) s += x;
    return s / static_cast<double>(v.size());
}

double mean_of_int(const std::vector<int>& v) {
    if (v.empty()) return 0.0;
    double s = 0.0;
    for (int x : v) s += static_cast<double>(x);
    return s / static_cast<double>(v.size());
}

} // namespace

int main() {
    using namespace cyber::plan13::ood;
    using cyber::rmt::auroc;

    OodConfig cfg;
    cfg.runs_per_class = 24;
    cfg.seed_base = 0x13A13F00ULL; /* fresh evaluation seeds */

    /* Typed absence path: an invalid config must not fabricate a run. */
    {
        OodConfig bad = cfg;
        bad.epochs = 0;
        const RunResult r = run_one(bad, 0, true);
        check(!r.valid && r.no_data == "NODATA:rmt-ood:invalid-config",
              "invalid config returns typed NODATA:rmt-ood:invalid-config");
    }

    /* Determinism smoke on a small config (same seed twice). */
    {
        OodConfig small = cfg;
        small.runs_per_class = 1;
        small.epochs = 8;
        small.shift_epoch = 4;
        small.ramp_epochs = 1;
        small.train_batch = 128;
        small.minibatch = 32;
        small.corr_samples = 128;
        small.eval_samples = 128;
        small.seed_base = 0xABCDEF01ULL;
        const RunResult a = run_one(small, 0, true);
        const RunResult b = run_one(small, 0, true);
        bool same = a.valid && b.valid && a.epochs.size() == b.epochs.size() &&
                    a.max_theta == b.max_theta &&
                    a.max_degree == b.max_degree &&
                    a.first_alarm == b.first_alarm &&
                    a.first_ood_acc_degrade == b.first_ood_acc_degrade &&
                    a.first_id_loss_degrade == b.first_id_loss_degrade &&
                    a.ood_acc_after_deflate == b.ood_acc_after_deflate;
        for (size_t e = 0; same && e < a.epochs.size(); ++e) {
            same = a.epochs[e].theta == b.epochs[e].theta &&
                   a.epochs[e].degree == b.epochs[e].degree &&
                   a.epochs[e].id_loss == b.epochs[e].id_loss &&
                   a.epochs[e].ood_acc == b.epochs[e].ood_acc;
        }
        check(same, "training trajectory is deterministic for a fixed seed");
    }

    std::vector<double> theta_scores;
    std::vector<double> degree_scores;
    std::vector<uint8_t> labels;
    std::vector<int> lead_losses;
    std::vector<int> lead_oods;
    std::vector<double> deflate_before;
    std::vector<double> deflate_after;
    std::vector<double> shrink_before;
    std::vector<double> shrink_after;
    int null_alarm_runs = 0;
    int shifted_total = 0;
    int shifted_lead_loss_ok = 0;
    int shifted_lead_ood_ok = 0;
    int shifted_both_ok = 0;
    int shrink_ok = 0;
    int deflate_improved = 0;
    int valid_runs = 0;

    for (size_t i = 0; i < cfg.runs_per_class; ++i) {
        for (int k = 0; k < 2; ++k) {
            const bool shifted = (k == 1);
            const RunResult r = run_one(cfg, i, shifted);
            if (!r.valid) {
                std::printf("[FAIL] run invalid shifted=%d run=%zu: %s\n",
                            static_cast<int>(shifted), i, r.no_data.c_str());
                ++g_failed;
                continue;
            }
            ++valid_runs;
            theta_scores.push_back(r.max_theta);
            degree_scores.push_back(r.max_degree);
            labels.push_back(shifted ? 1 : 0);

            /* Verify the recorded first_alarm agrees with the epoch trace. */
            int trace_alarm = -1;
            for (size_t e = 0; e < r.epochs.size(); ++e) {
                if (r.epochs[e].alarm) {
                    trace_alarm = static_cast<int>(e);
                    break;
                }
            }
            check(trace_alarm == r.first_alarm,
                  "first_alarm matches the epoch alarm trace");

            if (shifted) {
                ++shifted_total;
                const int lead_loss =
                    (r.first_alarm >= 0 && r.first_id_loss_degrade >= 0)
                        ? r.first_id_loss_degrade - r.first_alarm
                        : -999;
                const int lead_ood =
                    (r.first_alarm >= 0 && r.first_ood_acc_degrade >= 0)
                        ? r.first_ood_acc_degrade - r.first_alarm
                        : -999;
                lead_losses.push_back(lead_loss);
                lead_oods.push_back(lead_ood);
                if (lead_loss >= cfg.lead_min_epochs) ++shifted_lead_loss_ok;
                if (lead_ood >= cfg.lead_min_epochs) ++shifted_lead_ood_ok;
                if (lead_loss >= cfg.lead_min_epochs &&
                    lead_ood >= cfg.lead_min_epochs) {
                    ++shifted_both_ok;
                }
                if (r.shrink_matrix_lambda_after > 0.0 &&
                    r.shrink_matrix_lambda_after <
                        r.shrink_matrix_lambda_before) {
                    ++shrink_ok;
                }
                shrink_before.push_back(r.shrink_matrix_lambda_before);
                shrink_after.push_back(r.shrink_matrix_lambda_after);
                deflate_before.push_back(r.ood_acc_before_deflate);
                deflate_after.push_back(r.ood_acc_after_deflate);
                if (r.ood_acc_after_deflate > r.ood_acc_before_deflate) {
                    ++deflate_improved;
                }
                std::printf(
                    "shift run=%zu max_theta=%.4f max_deg=%.4f alarm=%d "
                    "id_loss_deg=%d ood_acc_deg=%d ood_loss_deg=%d "
                    "lead_loss=%d lead_ood=%d deflate_before=%.4f "
                    "after=%.4f alpha=%.3f shrink=%.4f->%.4f\n",
                    i, r.max_theta, r.max_degree, r.first_alarm,
                    r.first_id_loss_degrade, r.first_ood_acc_degrade,
                    r.first_ood_loss_degrade, lead_loss, lead_ood,
                    r.ood_acc_before_deflate, r.ood_acc_after_deflate,
                    r.deflate_alpha, r.shrink_matrix_lambda_before,
                    r.shrink_matrix_lambda_after);
            } else {
                if (r.first_alarm >= 0) ++null_alarm_runs;
                std::printf("null  run=%zu max_theta=%.4f max_deg=%.4f alarm=%d\n",
                            i, r.max_theta, r.max_degree, r.first_alarm);
            }
        }
    }

    const double theta_auroc = auroc(theta_scores, labels);
    const double degree_auroc = auroc(degree_scores, labels);
    const double auroc_margin = theta_auroc - degree_auroc;
    const double median_lead_loss = median_of(
        std::vector<double>(lead_losses.begin(), lead_losses.end()));
    const double median_lead_ood = median_of(
        std::vector<double>(lead_oods.begin(), lead_oods.end()));
    const double mean_lead_loss = mean_of_int(lead_losses);
    const double mean_lead_ood = mean_of_int(lead_oods);
    const double mean_deflate_before = mean_of(deflate_before);
    const double mean_deflate_after = mean_of(deflate_after);
    const double mean_deflate_gain = mean_deflate_after - mean_deflate_before;
    const double mean_shrink_before = mean_of(shrink_before);
    const double mean_shrink_after = mean_of(shrink_after);
    const double lead_ood_fraction =
        shifted_total > 0
            ? static_cast<double>(shifted_lead_ood_ok) /
                  static_cast<double>(shifted_total)
            : 0.0;
    const double lead_loss_fraction =
        shifted_total > 0
            ? static_cast<double>(shifted_lead_loss_ok) /
                  static_cast<double>(shifted_total)
            : 0.0;
    const double null_alarm_fraction =
        cfg.runs_per_class > 0
            ? static_cast<double>(null_alarm_runs) /
                  static_cast<double>(cfg.runs_per_class)
            : 0.0;

    std::printf(
        "SUMMARY runs_per_class=%zu total_valid=%d theta_auroc=%.4f "
        "degree_auroc=%.4f auroc_margin=%.4f null_alarm_runs=%d "
        "null_alarm_fraction=%.4f shifted_lead_loss_ok=%d/%d "
        "shifted_lead_ood_ok=%d/%d "
        "shifted_both_ok=%d/%d median_lead_loss=%.1f median_lead_ood=%.1f "
        "mean_lead_loss=%.2f mean_lead_ood=%.2f shrink_ok=%d/%d "
        "shrink_lambda=%.4f->%.4f deflate_before=%.4f after=%.4f "
        "gain=%.4f improved=%d/%d\n",
        cfg.runs_per_class, valid_runs, theta_auroc, degree_auroc,
        auroc_margin, null_alarm_runs, null_alarm_fraction,
        shifted_lead_loss_ok, shifted_total, shifted_lead_ood_ok, shifted_total,
        shifted_both_ok, shifted_total,
        median_lead_loss, median_lead_ood, mean_lead_loss, mean_lead_ood,
        shrink_ok, shifted_total, mean_shrink_before, mean_shrink_after,
        mean_deflate_before, mean_deflate_after, mean_deflate_gain,
        deflate_improved, shifted_total);

    check(cfg.runs_per_class >= 20, "at least 20 runs per class");
    check(valid_runs == static_cast<int>(2 * cfg.runs_per_class),
          "every shifted and null run is valid");
    check(std::isfinite(theta_auroc) && theta_auroc >= 0.85,
          "theta AUROC >= 0.85");
    check(std::isfinite(degree_auroc) && theta_auroc >= degree_auroc + 0.05,
          "theta AUROC beats the degree-sequence control by >= 0.05");
    check(null_alarm_fraction <= 0.05,
          "null alarm false-positive rate <= 5%");
    check(shifted_total == static_cast<int>(cfg.runs_per_class),
          "all shifted runs evaluated");
    check(shifted_lead_loss_ok == shifted_total,
          "theta alarms >= 1 epoch before validation loss on every shifted run");
    check(lead_ood_fraction >= 0.90,
          "theta alarms >= 1 epoch before OOD accuracy degradation on >= 90% of shifted runs");
    check(median_lead_ood >= static_cast<double>(cfg.lead_min_epochs),
          "median OOD accuracy lead time >= 1 epoch");
    check(median_lead_loss >= static_cast<double>(cfg.lead_min_epochs),
          "median validation-loss lead time >= 1 epoch");
    check(shrink_ok == shifted_total,
          "matrix shrinkage reduces lambda_max on every shifted run");
    check(mean_deflate_gain >= 0.02,
          "model-level deflation improves mean OOD accuracy by >= 2 pp");

    const char* verdict =
        (theta_auroc >= 0.85 && theta_auroc >= degree_auroc + 0.05 &&
         null_alarm_fraction <= 0.05 && lead_ood_fraction >= 0.90 &&
         median_lead_ood >= 1.0 && median_lead_loss >= 1.0 &&
         mean_deflate_gain >= 0.02)
            ? "PROMISING:synthetic-ood-lead-time"
            : "RETIRE:gate-not-met";
    std::printf("RMT OOD lead-time verdict: %s\n", verdict);

    /* Machine-readable summary for the closure receipt builder. */
    std::printf(
        "JSON:{\"runs_per_class\":%zu,\"total_valid\":%d,"
        "\"seed_base\":\"0x%llx\",\"epochs\":%d,\"shift_epoch\":%d,"
        "\"ramp_epochs\":%d,\"spurious_alpha\":%.6f,\"lr\":%.6f,"
        "\"theta_star\":%.6f,\"train_batch\":%zu,\"corr_samples\":%zu,"
        "\"eval_samples\":%zu,\"theta_auroc\":%.6f,"
        "\"degree_auroc\":%.6f,\"auroc_margin\":%.6f,"
        "\"null_alarm_runs\":%d,\"null_alarm_fraction\":%.6f,"
        "\"shifted_total\":%d,"
        "\"shifted_lead_loss_ok\":%d,\"shifted_lead_ood_ok\":%d,"
        "\"shifted_both_ok\":%d,\"lead_ood_fraction\":%.6f,"
        "\"lead_loss_fraction\":%.6f,\"median_lead_loss\":%.6f,"
        "\"median_lead_ood\":%.6f,\"mean_lead_loss\":%.6f,"
        "\"mean_lead_ood\":%.6f,\"shrink_ok\":%d,"
        "\"shrink_lambda_before_mean\":%.6f,"
        "\"shrink_lambda_after_mean\":%.6f,"
        "\"deflate_acc_before_mean\":%.6f,"
        "\"deflate_acc_after_mean\":%.6f,"
        "\"deflate_acc_gain_mean\":%.6f,\"deflate_improved\":%d,"
        "\"verdict\":\"%s\"}\n",
        cfg.runs_per_class, valid_runs,
        static_cast<unsigned long long>(cfg.seed_base), cfg.epochs,
        cfg.shift_epoch, cfg.ramp_epochs, cfg.spurious_alpha, cfg.lr,
        cfg.theta_star, cfg.train_batch, cfg.corr_samples, cfg.eval_samples,
        theta_auroc, degree_auroc, auroc_margin, null_alarm_runs,
        null_alarm_fraction, shifted_total, shifted_lead_loss_ok,
        shifted_lead_ood_ok,
        shifted_both_ok, lead_ood_fraction, lead_loss_fraction,
        median_lead_loss, median_lead_ood, mean_lead_loss, mean_lead_ood,
        shrink_ok, mean_shrink_before, mean_shrink_after,
        mean_deflate_before, mean_deflate_after, mean_deflate_gain,
        deflate_improved, verdict);

    std::printf("=== test_plan13_rmt_ood summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
