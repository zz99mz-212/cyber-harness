#pragma once

/* ============================================================================
 * W17 - Zero-Downtime Dual-Daemon Shadow-Canary A/B Self-Evolution
 * (Plan 31 Wave 11, REQ-31-46, CW_31_05; specification F.1.2
 * ShadowCanaryHandoff.tla).
 *
 * W12 can detect a bad upgrade only after the binary swap ("swap then pray
 * during the 60 s boot canary"). W17 promotes the U27 mirror session into a
 * pre-swap certificate: the candidate cyberd' runs beside production in a
 * Landlock + RO-repo + tmpfs-ledger shadow jail, consumes mirrored traffic,
 * and only a certified session may proceed to the W12 drain -> atomic swap ->
 * rc=42.
 *
 * This module owns the *policy* and the *receipt*, not the process spawning
 * (W12/dual_supervisor owns the swap authority) and not the ring (U27 owns the
 * mirror). The decision is a pure function of the mirror's counters and
 * samples, so it is replayable and unit-testable:
 *
 *   policy.min_mirrored_ticks          lower bound on mirrored traffic
 *   policy.max_duration_s             wall-clock budget of the session
 *   policy.max_rss_regression_ratio    shadow / prod peak RSS ceiling
 *   policy.max_p99_latency_ratio       shadow / prod p99 latency ceiling
 *   policy.max_verdict_divergences     strict 0 for safety/seal decisions
 *
 * Verdict vocabulary (closed):
 *   SHADOW_CERTIFIED        every bound holds; W12 may execute the swap.
 *   RED:shadow-divergence   verdict divergences, or an RSS/p99 regression,
 *                           beyond policy. The swap is blocked.
 *   RED:shadow-crash        the shadow crashed, or its containment was
 *                           breached (it touched the production tree). The
 *                           swap is blocked.
 *   NODATA:<reason>         not enough evidence to certify (never a pass).
 *
 * `blocks_rc42_swap()` is the single gate W12 consults: anything that is not
 * SHADOW_CERTIFIED keeps production on the LKG. Production downtime on a
 * divergent shadow is exactly 0 ms because nothing here can stop or mutate the
 * running production daemon.
 * ========================================================================== */

#include "cyber/shadow_mirror.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>

/* Forward declaration: the combined promotion gate consumes the U34 immune
 * audit without making every shadow header include the immune system. */
namespace cyber::verify { struct ImmuneAuditReport; }

namespace cyber::upgrade {

struct ShadowCanaryPolicy {
    std::uint32_t min_mirrored_ticks{200};
    std::uint32_t max_duration_s{180};
    double        max_rss_regression_ratio{1.15};
    double        max_p99_latency_ratio{1.20};
    std::uint32_t max_verdict_divergences{0}; /* strict 0 for safety/seal decisions */
};

struct ShadowCanaryReport {
    std::string   candidate_sha256;
    std::uint32_t ticks_mirrored{0};
    std::uint32_t verdict_divergences{0};
    double        prod_p99_ms{0.0};
    double        shadow_p99_ms{0.0};
    std::uint32_t prod_peak_rss_mib{0};
    std::uint32_t shadow_peak_rss_mib{0};
    bool          shadow_touched_prod_tree{false};
    std::string   verdict; /* SHADOW_CERTIFIED | RED:shadow-* | NODATA:* */
    std::string   receipt_sha256;

    /* Extensions: the mirror evidence behind the verdict, so the receipt can
     * be replayed without the live ring. */
    std::uint64_t dropped_backpressure{0};
    double        e_value_divergence{1.0};
    std::string   nodata_reason;
};

/* Metadata fingerprint of a tree: relative path -> "type:size:mtime_ns".
 * Cheap (one stat per entry), order-independent and enough to detect a shadow
 * that wrote, created or deleted anything under the production root. It is an
 * audit, not the enforcement: Landlock RO is the containment. */
using TreeSnapshot = std::map<std::string, std::string>;

TreeSnapshot snapshot_tree(const std::filesystem::path& root);

/* True when the tree differs from the snapshot (added, removed or changed). */
bool tree_touched(const std::filesystem::path& root, const TreeSnapshot& before);

/* Pure audit of a mirror session against a policy. `elapsed_s` is supplied by
 * the caller (this module reads no clock); `shadow_touched_prod_tree` comes
 * from a snapshot diff, never from a candidate's self-report. */
ShadowCanaryReport audit_shadow_canary(std::string_view candidate_sha256,
                                       const ShadowCanaryPolicy& policy,
                                       const ShadowTrafficMirror& mirror,
                                       double elapsed_s = 0.0,
                                       bool shadow_touched_prod_tree = false);

/* Plan 31's two-argument form: hashes the candidate binary and audits the
 * session. With no attached mirror it reports NODATA:shadow-not-attached (the
 * process orchestration lives in W12, not here). */
ShadowCanaryReport run_shadow_canary(const std::filesystem::path& candidate_cyberd,
                                     const ShadowCanaryPolicy& policy);

/* Live form: hash the candidate, drain the attached mirror with `evaluate`,
 * snapshot/diff `prod_tree_root` around the drain, and audit. Bounded and
 * non-blocking: it drains what is queued, it does not wait for more traffic -
 * the wall-clock loop belongs to the W17 caller, which passes elapsed_s. */
ShadowCanaryReport run_shadow_canary(const std::filesystem::path& candidate_cyberd,
                                     const ShadowCanaryPolicy& policy,
                                     ShadowTrafficMirror& mirror,
                                     const ShadowVerdictFn& evaluate,
                                     const std::filesystem::path& prod_tree_root,
                                     double elapsed_s = 0.0);

/* The rc=42 gate: true unless the session is SHADOW_CERTIFIED. A divergent,
 * crashed or unmeasured shadow always keeps production on the LKG. */
bool blocks_rc42_swap(const ShadowCanaryReport& report) noexcept;

/* Combined W12/W17 promotion gate: a certified shadow session is necessary
 * but not sufficient - the U34 immune audit must also be healthy. An immune
 * freeze (escaped blind canary, Goodhart alarm or NODATA) blocks the swap and
 * every tuning job even when the shadow session itself certified. */
bool blocks_promotion(const ShadowCanaryReport& shadow,
                      const cyber::verify::ImmuneAuditReport& immune) noexcept;

} // namespace cyber::upgrade
