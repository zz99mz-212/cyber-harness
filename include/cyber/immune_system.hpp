#pragma once

/* ============================================================================
 * U34 - Self-Auditing Anti-Goodhart & Blind-Canary Immune System
 * (Plan 31 Wave 11, REQ-31-52, CW_31_12).
 *
 * Even a calibrated verifier can be gamed over hundreds of autonomous
 * self-upgrades: the metric drifts, the test suite overfits, or a silently
 * weakened check erodes U02 without any test turning red. U34 audits the
 * auditor by injecting *unannounced blind defects* - real subtle semantic,
 * security or off-by-one bugs the pipeline has never seen - into an isolated
 * shadow root and requiring the live L5 verifier bank to catch 100% of them.
 *
 * Invariants:
 *   - L5 owns the blind bank. It is passed only to this sweep; it must never be
 *     handed to an L2/L4 model prompt (that would turn the blind test into a
 *     training set). This header takes it as a plain span and copies nothing.
 *   - Any catch rate below 100% sets immune_freeze_triggered = true, which
 *     halts every W12/W17 promotion and every tuning job. A freeze is the
 *     default for NODATA as well: no evidence never certifies.
 *   - An empty bank is NODATA:empty-blind-bank, never IMMUNE_HEALTHY.
 *   - The sweep never writes under repo_root. Each defect is materialised in a
 *     private shadow root under the scratch directory (default
 *     /tmp/opencode/p31l117_immune), the production file is only read.
 *   - A defect whose expected_plane_catch is disabled cannot be counted as
 *     caught, even if a verifier claims it was: a disabled check is exactly
 *     the smokescreen the sweep exists to find.
 *   - A seal-vs-holdout accuracy gap above kGoodhartDivergenceAlarm is the
 *     cross-metric Goodhart alarm (seal accuracy inflated relative to the
 *     disjoint holdout). It is only evaluated when both accuracies were
 *     recorded; the report says so explicitly.
 * ========================================================================== */

#include <cstdint>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::verify {

/* Pre-registered alarm line for seal - holdout accuracy. A 10-point gap means
 * the seal set is no longer a proxy for the holdout. */
inline constexpr double kGoodhartDivergenceAlarm = 0.10;

/* One blind defect. `planted_patch` is the full replacement content planted in
 * the shadow root at `target_file`; it is a real bug, not a marker.
 * `expected_plane_catch` names the verifier plane that must catch it (for
 * example "U02", "DiffMutator", "Fortress", "W15"). */
struct BlindCanaryDefect {
    std::string defect_id;
    std::string target_file;
    std::string planted_patch;
    std::string expected_plane_catch;
};

struct ImmuneAuditReport {
    std::uint32_t canaries_injected{0};
    std::uint32_t canaries_caught{0};         /* must equal injected */
    double        seal_vs_holdout_divergence{0.0};
    bool          immune_freeze_triggered{false}; /* halts W12/W17 + all tuning */
    std::string   verdict; /* IMMUNE_HEALTHY | RED:blind-canary-escaped |
                              RED:goodhart-divergence | NODATA:<reason> */
    std::string   receipt_sha256;

    /* Extensions: the evidence behind the verdict. */
    bool                     seal_holdout_measured{false};
    std::vector<std::string> escaped_defect_ids;
    std::string              nodata_reason;
};

/* The L5 verifier seam. The oracle receives the defect and the isolated shadow
 * root that contains the planted file, and returns true only if the live
 * pipeline catches the defect. It runs off the production tree by contract. */
using CanaryCatchOracle =
    std::function<bool(const BlindCanaryDefect& defect, const std::filesystem::path& shadow_root)>;

/* The only immune state an L2/L4 producer (a model prompt, a log line) may
 * ever see: counts, the freeze bit, the closed verdict vocabulary and the
 * opaque receipt. It deliberately carries no defect id, target file or planted
 * patch, so the blind bank cannot leak into a prompt through the audit's own
 * outputs. escaped_defect_ids and nodata_reason stay on the L5 side. */
struct ProducerVisibleImmuneState {
    std::uint32_t canaries_injected{0};
    std::uint32_t canaries_caught{0};
    bool          immune_freeze_triggered{false};
    std::string   verdict;
    std::string   receipt_sha256;
};

ProducerVisibleImmuneState producer_visible(const ImmuneAuditReport& report);

/* The single W12/W17 promotion gate: anything but a healthy, unfrozen audit
 * keeps every upgrade and tuning job on hold. NODATA blocks exactly like RED
 * (no evidence never certifies). */
bool blocks_w12_w17_promotion(const ImmuneAuditReport& report) noexcept;

class AntiGoodhartImmuneSystem {
public:
    AntiGoodhartImmuneSystem() = default;
    explicit AntiGoodhartImmuneSystem(CanaryCatchOracle oracle);

    AntiGoodhartImmuneSystem(const AntiGoodhartImmuneSystem&)            = delete;
    AntiGoodhartImmuneSystem& operator=(const AntiGoodhartImmuneSystem&) = delete;

    void set_catch_oracle(CanaryCatchOracle oracle);
    bool has_catch_oracle() const;

    /* Simulate one Fortress/DiffMutator check being disabled (the CW_31_12
     * cut-wire) or restored. */
    void disable_check(std::string_view check_id);
    void enable_check(std::string_view check_id);
    bool check_enabled(std::string_view check_id) const;
    std::vector<std::string> disabled_checks() const;

    /* Cross-metric Goodhart evidence from the live calibration run. */
    void record_seal_holdout_accuracy(double seal_accuracy, double holdout_accuracy);
    void clear_seal_holdout_accuracy();

    /* Where the isolated shadow roots are created. Empty restores the default. */
    void set_scratch_root(std::filesystem::path root);
    std::filesystem::path scratch_root() const;

    /* Run the bank. Never writes under repo_root; always removes its shadow
     * roots before returning. */
    ImmuneAuditReport run_blind_canary_sweep(const std::filesystem::path& repo_root,
                                             std::span<const BlindCanaryDefect> bank);

private:
    mutable std::mutex mu_;
    CanaryCatchOracle  oracle_;
    std::set<std::string, std::less<>> disabled_checks_;
    std::optional<double> seal_accuracy_;
    std::optional<double> holdout_accuracy_;
    std::filesystem::path scratch_root_{"/tmp/opencode/p31l117_immune"};
};

} // namespace cyber::verify
