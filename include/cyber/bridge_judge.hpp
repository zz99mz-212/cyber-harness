#pragma once

/* ============================================================================
 * bridge_judge - independent judge plane for Plan 39 bridge / DAG receipts.
 *
 * The producers (bridge_certify, git_harness_dag, the bridge CLI) write
 * receipts into the frontier WAL. This module is the SEPARATE verifier path:
 * it never imports the producer's sealing or chain code. It opens the SQLite
 * WAL read-only through its own SQL, re-derives every canonical hash, chain
 * link, typed provenance envelope, parent edge and merge receipt, and seals
 * its own judge receipt.
 *
 * Enforced invariants (producer != judge in every direction):
 *   - every judged receipt has non-empty producer_plane != judge_plane;
 *   - the judging process's plane is never the producer plane;
 *   - merge DAG nodes carry a producer != judge merge receipt (when the
 *     plane identity is persisted at all - older nodes are typed NODATA);
 *   - tampered payloads/seals, replayed rows and invalid parents are FAIL;
 *   - a calibration row's BridgeTransform seal is re-derived from
 *     weights_json with the judge's own byte-layout code (never the
 *     producer's sealing function) and must match the persisted sha;
 *   - typed eval columns must equal the producer-sealed receipt metrics.
 *
 * Partial REQ-39 rows are reported honestly, never promoted:
 *   - REQ-39-01 tier tag: resolved from bridge_calibrations, or NODATA when
 *     the eval row's calibration is not in the WAL (no tier column exists on
 *     bridge_eval_receipts);
 *   - REQ-39-04 BOS@0: KV checkpoints with bos_pos_zero=0 are FAIL;
 *   - REQ-39-08 OOD: unmeasured OOD is NODATA; a measured score with no
 *     abstention decision (and no persisted threshold) is NODATA, never PASS;
 *   - REQ-39-09 gallery watchdog: enforced only when the caller supplies the
 *     gallery window (no gallery_max_ticks column exists in the WAL);
 *   - REQ-39-14 roofline: unmeasured bus bytes / latency are NODATA; the caps
 *     are checked when measured (the eval rows currently persist 0/0).
 *
 * Classical deterministic CPU code only.
 * ========================================================================== */

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::metrology {

struct JudgeCheck {
    std::string check_id; /* stable: <category>:<subject> */
    std::string status;   /* PASS | FAIL | NODATA */
    std::string detail;
};

struct BridgeJudgeConfig {
    std::string db_path;                 /* empty => no WAL checks */
    std::string judge_plane = "L5_TRUST_VERIFIER";
    std::string expected_producer_plane; /* optional: all receipts must match */

    /* Optional external producer receipt to re-judge (e.g. CLI JSON output). */
    std::string producer_receipt_json;

    bool judge_bridge_eval = true;
    bool judge_kv = true;
    bool judge_dag = true;
    bool judge_calibrations = true;

    /* Gallery-decay watchdog (REQ-39-09). gallery_max_ticks == 0 => the
     * window is not supplied and the check is typed NODATA. */
    uint64_t gallery_now_ns = 0; /* 0 => wall clock */
    uint64_t gallery_max_ticks = 0;
    uint64_t gallery_tick_ms = 1000;

    /* Roofline (REQ-39-14). decode_ms == 0 => the p95 overhead fraction is
     * NODATA; the absolute bus-byte cap is still checked when measured. */
    double decode_ms = 0.0;
    double bus_max_bytes_q8 = 5022679.0; /* 4.79 MiB Q8_0 target */
    double overhead_max_frac = 0.15;
};

struct BridgeJudgeReceipt {
    std::string schema = "cyber.plan39.independent_judge_receipt.v1";
    std::string judge_plane;
    std::string verdict; /* PASS | FAIL | NODATA:<reason> */
    std::vector<JudgeCheck> checks;

    uint64_t bridge_eval_rows = 0;
    uint64_t kv_rows = 0;
    uint64_t dag_nodes = 0;
    uint64_t calibration_rows = 0;
    uint64_t rows_replayed = 0;
    uint64_t rows_tampered = 0;

    std::string db_sha256;
    uint64_t db_bytes = 0;
    std::string wal_sha256;
    uint64_t wal_bytes = 0;

    std::vector<std::string> limits;

    std::string canonical_json;   /* full sealed receipt JSON */
    std::string payload_sha256;   /* sha256 of canonical_json without payload_sha256 */
};

/* Runs the independent judge. Never opens the WAL for write and never calls a
 * producer sealing function. */
BridgeJudgeReceipt run_bridge_judge(const BridgeJudgeConfig& cfg);

/* Recomputes canonical_json + payload_sha256 in place. */
void seal_judge_receipt(BridgeJudgeReceipt& receipt);

/* Canonical sorted-key JSON array of the receipt's checks. */
std::string judge_checks_json(const BridgeJudgeReceipt& receipt);

/* Canonical sorted-key JSON of a JSON document (no insignificant whitespace,
 * object keys sorted recursively, exact number literals preserved). false on
 * a non-object document or a parse error. */
bool canonicalize_json_object(const std::string& raw, std::string* out);

} // namespace cyber::metrology
