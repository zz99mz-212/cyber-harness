#pragma once

/* ============================================================================
 * bridge_certify - Producer != Judge certification gate for embedding bridges.
 *
 * Enforces:
 *   - Producer != Judge (returns RED:PRODUCER_IS_JUDGE if equal).
 *   - 4 matched controls: CTRL_TEXT_ZERO, CTRL_TEXT_SUMMARY,
 *     CTRL_SHUFFLED_LATENT, CTRL_RAW_UNALIGNED.
 *   - 7 kill gates (G1_NORM..G7_ROOFLINE):
 *       G1_NORM:        RMS norm ratio inside [0.85, 1.15]
 *       G2_NO_HARM:     real - CTRL_TEXT_ZERO >= -1 pp
 *       G3_DIFF_SENS:   real - CTRL_SHUFFLED_LATENT >= +3 pp
 *       G4_BEAT_TEXT:   real - CTRL_TEXT_SUMMARY >= 0 pp
 *       G5_INVARIANT:   max invariant drift <= 1e-12 & 0 unverified writes
 *       G6_CALIBRATION: W19 ECE <= 0.05 & conformal coverage >= 0.90
 *       G7_ROOFLINE:    max overhead <= 1 ms
 *   - Canonical sorted-key JSON receipt sealed with SHA-256 (`receipt_sha256`).
 * ========================================================================== */

#include "cyber/frontier_wal.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace cyber::metrology {

struct BridgeEvalSample {
    std::string id;

    bool correct_real          = false;
    bool correct_text_zero     = false;
    bool correct_text_summary  = false;
    bool correct_shuffled      = false;
    bool correct_raw_unaligned = false;

    double confidence     = 0.0; /* [0, 1] for W19 ECE */
    double pred_score     = 0.0; /* point prediction for conformal coverage */
    double conformal_q    = 0.0; /* conformal cushion q_hat >= 0 */
    double observed_score = 0.0; /* covered iff observed_score <= pred_score + conformal_q */

    double rms_ratio                 = 1.0;
    double invariant_drift           = 0.0;
    bool   unverified_write_accepted = false;
    double overhead_ms               = 0.0;
};

struct BridgeCertifyConfig {
    std::string bridge_id;
    std::string producer_plane;
    std::string judge_plane;

    double norm_ratio_min      = 0.85;
    double norm_ratio_max      = 1.15;
    double no_harm_min_delta   = -0.01;
    double diff_sens_min_delta = 0.03;
    double beat_text_min_delta = 0.0;
    double max_invariant_drift = 1e-12;
    double max_ece             = 0.05;
    double min_conformal_cov   = 0.90;
    double max_overhead_ms     = 1.0;

    uint32_t ece_bins    = 10;
    uint32_t min_samples = 1;
};

struct BridgeEvalMetrics {
    uint32_t n_samples = 0;

    double acc_real                 = 0.0;
    double acc_ctrl_text_zero       = 0.0;
    double acc_ctrl_text_summary    = 0.0;
    double acc_ctrl_shuffled_latent = 0.0;
    double acc_ctrl_raw_unaligned   = 0.0;

    double delta_no_harm   = 0.0;
    double delta_diff_sens = 0.0;
    double delta_beat_text = 0.0;
    double delta_vs_raw    = 0.0;

    double   min_rms_ratio              = 0.0;
    double   max_rms_ratio              = 0.0;
    double   max_invariant_drift        = 0.0;
    uint32_t unverified_writes_accepted = 0;

    double ece                = 0.0;
    double conformal_coverage = 0.0;
    double max_overhead_ms    = 0.0;
    double mean_overhead_ms   = 0.0;
};

struct BridgeGateResult {
    std::string gate_id;
    bool        passed    = false;
    double      observed  = 0.0;
    double      threshold = 0.0;
    std::string detail;
};

struct BridgeReceipt {
    std::string bridge_id;
    std::string producer_plane;
    std::string judge_plane;
    std::string verdict; /* "CERTIFIED" | "REJECTED" | "RED:PRODUCER_IS_JUDGE" | "NODATA:..." */

    std::vector<std::string>      matched_controls;
    BridgeEvalMetrics             metrics{};
    std::vector<BridgeGateResult> gates;

    std::string canonical_json;
    std::string receipt_sha256;
};

BridgeReceipt certify_bridge(const BridgeCertifyConfig& cfg,
                             std::span<const BridgeEvalSample> samples);

/* Recomputes canonical_json + receipt_sha256 in place. Exposed so infer /
 * writeback paths seal the same deterministic receipt shape as certify. */
void seal_bridge_receipt(BridgeReceipt& receipt);

/* Canonical sorted-key JSON array of the receipt's gate results. */
std::string bridge_gates_json(const BridgeReceipt& receipt);

struct BridgeWalWriteback {
    bool        persisted = false;
    std::string status = "not-configured"; /* persisted | NODATA:<r> | RED:<r> */
    std::string chain_sha256;              /* bridge_eval_receipts chain digest */
    std::string checkpoint_sha256;         /* bridge_kv_checkpoints digest */
};

/* Additive writer hooks: when `wal` is configured (open, writable) the bridge
 * verify/infer path persists its receipt into bridge_eval_receipts with strict
 * producer != judge provenance (CW_39_13), and the Tier-A KV path persists its
 * checkpoint into bridge_kv_checkpoints. A null WAL is `not-configured`, never
 * a silent success. */
BridgeWalWriteback persist_bridge_eval_receipt(storage::FrontierWalStore* wal,
                                               const BridgeReceipt& receipt,
                                               const storage::BridgeEvalReceiptRow& eval_row,
                                               int64_t ts_ns);

BridgeWalWriteback persist_bridge_kv_checkpoint(storage::FrontierWalStore* wal,
                                                const storage::BridgeKvCheckpointRow& row);

/* ----------------------------------------------------------------------------
 * Shared CLI/MCP bridge surface backend (Plan 39 REQ-39-16).
 *
 * The CLI (`cyber bridge verify|infer|writeback`) and MCP
 * (`harness_bridge_verify|infer|verify_writeback`) both call these functions
 * so evaluation samples, receipts, metric rows and WAL writes cannot drift
 * between surfaces. A null WAL is typed `not-configured`; a non-null WAL
 * persistence failure stays typed RED:/NODATA: in `wal.status` (never a silent
 * success). All state changes go through the single frontier WAL writer.
 * -------------------------------------------------------------------------- */

struct BridgeEvalRequest {
    std::string bridge_id = "bridge:default";
    std::string task_class = "branching_search";
    std::string bridge_cal_sha256; /* empty => derived deterministic seed */
    std::string task_sha256;       /* empty => derived deterministic seed */
    std::string control_id = "candidate";
    std::string input_path;
    std::string producer_plane = "L4_LATENT_BUS";
    std::string judge_plane = "L5_TRUST_VERIFIER";
    uint32_t n_samples = 20;
};

struct BridgeEvalOutcome {
    BridgeReceipt receipt;
    storage::BridgeEvalReceiptRow eval_row;
    BridgeWalWriteback wal;
};

BridgeEvalOutcome bridge_verify_and_persist(const BridgeEvalRequest& req,
                                            storage::FrontierWalStore* wal,
                                            int64_t ts_ns);

struct BridgeInferRequest {
    std::string bridge_id = "bridge:default";
    std::string task_class = "branching_search";
    std::string bridge_cal_sha256;
    std::string task_sha256;
    std::string control_id = "candidate";
    std::string input_path;
    std::string producer_plane = "bridge_cli_producer";
    std::string judge_plane; /* empty => physics_firewall / math_firewall */
    std::string claim_json;  /* optional exact-math probe claim */
};

struct BridgeInferOutcome {
    bool   encoding_ok = false;
    std::string encoding_sha256;
    std::string encoding_nodata;
    std::string physics_verdict = "NODATA:not-run";
    double physics_post_drift = 0.0;
    bool   physics_accepted = false;
    std::string math_verdict = "NODATA:not-run";
    bool   math_accepted = false;
    BridgeReceipt receipt;
    storage::BridgeEvalReceiptRow eval_row;
    BridgeWalWriteback wal;
};

BridgeInferOutcome bridge_infer_and_persist(const BridgeInferRequest& req,
                                            storage::FrontierWalStore* wal,
                                            int64_t ts_ns);

struct BridgeWritebackRequest {
    std::string bridge_id = "bridge:default";
    std::string task_class = "branching_search";
    std::string bridge_cal_sha256;
    std::string task_sha256;
    std::string control_id = "candidate";
    std::string input_path;
    std::string producer_plane = "bridge_cli_producer";
    std::string judge_plane; /* empty => physics_firewall / math_firewall */
    std::string domain = "both"; /* physics | math | both */
    std::string claim_json = "{\"expr\":\"2+3==5\"}";
};

struct BridgeWritebackOutcome {
    bool   do_physics = true;
    bool   physics_accepted = false;
    std::string physics_verdict = "NODATA:not-run";
    double physics_post_drift = 0.0;
    bool   do_math = true;
    bool   math_accepted = false;
    std::string math_verdict = "NODATA:not-run";
    bool   accepted = false;
    BridgeReceipt receipt;
    storage::BridgeEvalReceiptRow eval_row;
    BridgeWalWriteback wal;
};

BridgeWritebackOutcome bridge_writeback_and_persist(const BridgeWritebackRequest& req,
                                                    storage::FrontierWalStore* wal,
                                                    int64_t ts_ns);

} // namespace cyber::metrology
