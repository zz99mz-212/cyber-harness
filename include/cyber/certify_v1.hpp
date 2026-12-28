#pragma once

/* ============================================================================
 * certify_v1 - the 14-gate V1 self-hosting certification aggregator.
 *
 * Plan 30 §12.2 fixes the V1 bar: `cyber-harness` is V1 Certified only when
 * all fourteen quantitative gates (G01..G14) pass on its own repository with
 * zero failures and zero waived gates. This module is the *aggregator*: it
 * reads one persisted receipt per gate, re-derives every claimed number from
 * the receipt's measured fields, verifies the receipt's own SHA-256 binding and
 * its evidence bindings, and reports PASS / FAIL / NODATA:<reason> per gate.
 *
 * It never runs a gate and never invents a result. A missing receipt is typed
 * absence (`NODATA:artifact-missing:<path>`), never PASS, and a receipt that
 * claims PASS without its measured proof is FAIL, never PASS.
 *
 * ---------------------------------------------------------------------------
 * Receipt layout
 * ---------------------------------------------------------------------------
 *   <root>/G01.json ... <root>/G14.json
 *
 * Each receipt is one JSON object:
 *
 *   {
 *     "schema":  "certify_v1_gate.v1",
 *     "gate":    "G01",                      // must match the file's gate
 *     "title":   "Clean Build & Reproducibility",
 *     "producer_plane": "L4_INFERENCE",      // optional pair; a PASS is
 *     "judge_plane":    "L5_VERIFY",          // refused when they are equal
 *     "status":  "PASS" | "FAIL" | "NODATA:<reason>",
 *     "measured": { ... gate-specific fields ... },
 *     "evidence": [                          // optional; each entry is checked
 *       {"path": "repro_a.sha256", "sha256": "<64 hex>"}
 *     ],
 *     "payload_sha256": "<64 hex>"
 *   }
 *
 * `payload_sha256` is SHA-256 over the *canonical* JSON of this object with the
 * `payload_sha256` member removed. Canonical JSON is: object members sorted by
 * key (byte-wise), array order preserved, no insignificant whitespace, strings
 * escaped with `\" \\ \b \f \n \r \t` and `\u00XX` for other control bytes, and
 * numbers rendered as the shortest round-trip decimal (`std::to_chars`).
 * Duplicate object keys are rejected rather than silently resolved.
 *
 * Evidence paths are relative to the receipt's directory, must not escape it,
 * and each referenced file's SHA-256 must match the declared digest. A
 * referenced-but-missing evidence file is NODATA; a mismatching one is FAIL.
 *
 * ---------------------------------------------------------------------------
 * Gate evaluation
 * ---------------------------------------------------------------------------
 *   1. receipt file missing / unreadable / empty  -> NODATA:<reason>
 *   2. malformed JSON, wrong schema, wrong gate id, duplicate key,
 *      missing/invalid payload digest, digest mismatch -> FAIL:<reason>
 *   3. status "NODATA:<reason>"                     -> NODATA:<reason>
 *   4. status "FAIL" / "FAIL:<reason>"              -> FAIL:<reason>
 *   5. status "PASS" with producer_plane == judge_plane (or only one of the
 *      pair declared)                              -> FAIL:producer-is-judge
 *   6. status "PASS"                               -> every §12.2 criterion is
 *      re-derived from `measured`; one miss -> FAIL:<criterion>
 *
 * The thresholds below are transcribed from Plan 30 §12.2 (and §11 where the
 * mutation bound is defined). They are reported next to every measured value
 * and are never clamped, rounded in the harness's favour, or adjusted to make
 * a fixture pass. Clopper-Pearson is computed exactly from raw kill counts -
 * a receipt's self-reported rate is checked for consistency but is never the
 * authority.
 *
 * Aggregate: CERTIFIED iff passed == 14 and failed == 0 and nodata == 0.
 * `certified_v1` is the same predicate written explicitly; it is never true
 * for a partial aggregate. Otherwise NOT-CERTIFIED with the blocking
 * `<gate>:<reason>` list.
 *
 * Freshness (`--require-fresh-sha`): a PASS gate whose persisted receipt is
 * older than the repository HEAD commit is downgraded to
 * `NODATA:stale-artifact`; when HEAD cannot be resolved it is
 * `NODATA:head-unknown`. Without the flag the check does not run at all.
 *
 * The composite receipt is HMAC-SHA256 signed with
 * `cyber::auth::sign_envelope` only when the aggregate is CERTIFIED. A partial
 * aggregate is explicitly `UNSIGNED:not-certified` (or `UNSIGNED:<reason>` when
 * the operator key is unavailable); its signature fields are empty.
 * ========================================================================== */

#include "cyber/auth_sign.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::certify {

inline constexpr std::size_t kGateCount = 14;
inline constexpr std::string_view kReceiptSchema = "certify_v1_gate.v1";
inline constexpr std::string_view kReportSchema  = "certify_v1_report.v1";

enum class GateStatus { Pass, Fail, NoData };

/* "PASS" | "FAIL" | "NODATA". */
const char* gate_status_name(GateStatus status) noexcept;

/* One re-derived criterion: what was measured, what §12.2 requires, verdict. */
struct GateCheck {
    std::string name;
    std::string measured;
    std::string required;
    bool        ok = false;
};

struct GateReport {
    std::string           id;
    std::string           title;
    GateStatus            status = GateStatus::NoData;
    std::string           reason;  /* "NODATA:<reason>" or "FAIL:<reason>" */
    std::filesystem::path artifact_path;
    bool                  artifact_present = false;
    std::string           artifact_sha256;  /* SHA-256 of the receipt bytes */
    std::string           receipt_sha256;   /* verified payload digest */
    std::vector<GateCheck> checks;

    std::size_t failed_checks() const noexcept;
};

/* The composite receipt's HMAC signature state.
 *
 *   status "SIGNED"                  present == true, envelope is populated
 *   status "UNSIGNED:not-certified"   partial aggregate: nothing is signed
 *   status "UNSIGNED:<reason>"        CERTIFIED but the operator key could not
 *                                    be used (e.g. "key-unavailable")
 *
 * `envelope.canonical_payload` is the canonical aggregate payload that was
 * signed; flipping any single bit of it makes verify_envelope() report
 * Tampered. */
struct AggregateSignature {
    bool                    present = false;
    std::string             status = "UNSIGNED:not-certified";
    auth::SignedEnvelope    envelope;
    std::string             payload_sha256;
};

struct CertifyReport {
    std::filesystem::path    root;
    bool                     certified = false;
    /* Exactly: passed == kGateCount && failed == 0 && nodata == 0. */
    bool                     certified_v1 = false;
    std::size_t              passed = 0;
    std::size_t              failed = 0;
    std::size_t              nodata = 0;
    std::vector<GateReport>  gates;
    std::string              gates_sha256; /* canonical gate table digest */
    AggregateSignature       signature;    /* signed only when certified_v1 */
    std::string              json;         /* machine report (--json) */
    std::string              text;         /* human report */

    /* "<gate>:<reason>" for every FAIL and NODATA gate, in gate order. */
    std::vector<std::string> blocking() const;
};

struct Options {
    std::filesystem::path root = ".cyber/certify-v1";
    bool                  json = false;
    /* Written only by cli_main when non-empty; never written by run(). */
    std::filesystem::path receipt_out;
    /* --require-fresh-sha: downgrade a PASS whose receipt mtime is older than
     * the HEAD commit to NODATA:stale-artifact. */
    bool                  require_fresh_sha = false;
    /* HEAD commit time (epoch seconds) used by require_fresh_sha. 0 resolves
     * it from the git repository containing `root`; a negative value forces
     * the honest NODATA:head-unknown path. Tests set it explicitly. */
    std::int64_t          head_commit_time = 0;
};

/* Reads every receipt under `options.root` and aggregates. Pure: no writes. */
CertifyReport run(const Options& options);

/* `cyber certify-v1 [--root <dir>] [--json] [--receipt <path>]
 *                   [--require-fresh-sha] [--head-time <epoch>] [--self-test]`
 * Exit: 0 CERTIFIED, 2 NOT-CERTIFIED (>= 1 FAIL), 3 NOT-CERTIFIED (NODATA
 * only), 1 usage/IO error. The CLI dispatch hook lives in cyber_cli.cpp. */
int cli_main(int argc, char** argv);

/* Exact one-sided Clopper-Pearson lower bound for `successes` out of `trials`
 * at `confidence` (e.g. 0.95). Returns 0 for degenerate input (trials == 0,
 * successes == 0, or an out-of-range confidence). Deterministic bisection on
 * the regularized incomplete beta. */
double clopper_pearson_lower(std::uint64_t successes, std::uint64_t trials,
                             double confidence);

/* Executable self-test: builds all 14 receipts under `scratch`, certifies,
 * then proves deletion -> exactly-one NODATA, SHA tamper -> FAIL, forged PASS
 * -> FAIL, and a NODATA reason string is never admissible. Returns 0 iff every
 * case passed. Runs entirely under `scratch` (use /tmp/opencode). */
int run_self_test(const std::filesystem::path& scratch);

}  // namespace cyber::certify
