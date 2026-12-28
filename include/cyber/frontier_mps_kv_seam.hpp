#pragma once

/* ============================================================================
 * Plan 44 REQ-44-06 / CW_44_06: bounded classical MPS-KV / CKV2 seam probe.
 *
 * This module is deliberately honest about the layers:
 *
 *   1. Harness classical tensor-train kernel probe. It exercises the shipped
 *      cyber::tt::TensorTrain TT-SVD kernel on a deterministic low-rank
 *      tokens x dim float "KV block" fixture, with:
 *        - a rank-1 cut-wire control (CW_44_06) that violates the requested
 *          relative reconstruction budget;
 *        - a dense/high-entropy negative fixture where the rank cap also
 *          cannot meet the budget (honest negative result);
 *        - non-finite fail-closed guard; repeated-run determinism;
 *        - SHA-256 over the canonical observed artifact.
 *
 *   2. Production MPS-KV/CKV2 seam probe through the real cyber-llama C ABI
 *      (DlLlamaApi dlopen/dlsym, never a link-time dependency). ABI v8 adds
 *      the MPS-KV seam (block compress/restore + snapshot compress/restore).
 *      When the loaded library is older, the probe returns a typed NODATA gap
 *      receipt with the observed bridge surface as evidence; it never
 *      fabricates a comparison. When v8 is bound it runs a matched comparison
 *      of the MPS lane and the CKV2 lane on the SAME bytes, plus cut-wire,
 *      tamper, non-finite, determinism and shape-probe contracts.
 *
 *   3. Explicit canary-bundle canonicalization. The bundle hash is SHA-256
 *      over a declared canonical form (recursively key-sorted compact JSON),
 *      not over an ad-hoc concatenation order, so an independent judge can
 *      recompute it from the receipt's parsed canary_bundle object.
 *
 * Classical CPU linear algebra only. No quantum speedup is claimed and no
 * physical/codec production path is invented by this module.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>

namespace cyber::frontier {

inline constexpr const char* kMpsKvSeamExecutionClass =
    "CLASSICAL-ANALOG:tt-svd-kv";
inline constexpr const char* kMpsKvSeamQuantumTag =
    "no_quantum_speedup_claimed";
inline constexpr const char* kMpsKvSeamGapStatus =
    "NODATA:mps-kv-ckv2-production-seam-absent";
inline constexpr const char* kMpsKvSeamGapReason =
    "NODATA:cyber-llama-abi-v8-mps-kv-hook-absent";
inline constexpr const char* kMpsKvSeamProductionStatus =
    "OBSERVED:mps-kv-ckv2-production-seam";
inline constexpr const char* kMpsKvSeamProductionReason =
    "OK:cyber-llama-abi-v8-mps-kv-hook-bound";
inline constexpr const char* kMpsKvSeamCutwireToken =
    "RED:mps-kv:rank1-reconstruction-bound-violated";
inline constexpr const char* kMpsKvAbiCutwireToken =
    "RED:mps-kv:abi-rank1-error-bound-not-enforced";

/* Observed harness bridge surface; absence is typed NODATA, never a claim. */
struct MpsKvSeamGapProbe {
    bool        production_seam_available{false};
    std::string status;
    std::string reason;
    int32_t     bridge_abi_version{-1};
    int32_t     ext_symbol_count{0};
    bool        ckv2_compress_hook_in_bridge{false};
    bool        ckv2_restore_hook_in_bridge{false};
    bool        mps_compress_hook_in_bridge{false};
    bool        mps_restore_hook_in_bridge{false};
    bool        mps_snapshot_hooks_in_bridge{false};
    std::string artifact_json;
    std::string artifact_sha256;
};

/* Harness TT-SVD probe results. All metrics are measured on this fixture. */
struct MpsKvTtProbeResult {
    bool        ok{false};
    std::string status;

    uint32_t    tokens{0};
    uint32_t    dim{0};
    double      target_eps{0.0};

    size_t      treatment_rank{0};
    size_t      treatment_storage_bytes{0};
    size_t      dense_bytes{0};
    double      treatment_compression_ratio{0.0};
    double      treatment_abs_error{0.0};
    double      treatment_rel_error{0.0};
    double      treatment_analytic_bound{0.0};
    double      treatment_rel_bound{0.0};
    bool        treatment_bound_holds{false};
    bool        treatment_bound_met{false};

    size_t      cutwire_rank{0};
    double      cutwire_abs_error{0.0};
    double      cutwire_rel_error{0.0};
    double      cutwire_rel_bound{0.0};
    bool        cutwire_bound_violated{false};
    std::string cutwire_status;

    bool        high_entropy_bound_met{false};
    double      high_entropy_rel_error{0.0};
    double      high_entropy_rel_bound{0.0};
    size_t      high_entropy_rank{0};

    bool        nonfinite_rejected{false};
    bool        deterministic{false};
    uint32_t    nan_inf_count{0};
    std::string artifact_json;
    std::string artifact_sha256;
};

/* Matched production-seam probe through DlLlamaApi (dlopen/dlsym). The MPS
 * lane and the CKV2 lane consume identical raw float bytes; the judge fields
 * are recomputed from the restored payload, never copied from the codec. */
struct MpsKvAbiProbeResult {
    bool        ok{false};
    bool        library_available{false};
    bool        v8_hooks_bound{false};
    std::string status;
    std::string reason;
    std::string library_path;
    int32_t     bridge_abi_version{-1};
    int32_t     ext_symbol_count{0};
    bool        mps_compress_hook_in_bridge{false};
    bool        mps_restore_hook_in_bridge{false};
    bool        mps_snapshot_hooks_in_bridge{false};

    uint32_t    tokens{0};
    uint32_t    dim{0};
    size_t      raw_bytes{0};

    /* MPS lane (treatment). */
    int32_t     mps_rc{-1};
    uint32_t    mps_codec{0};
    uint32_t    mps_rank{0};
    size_t      mps_wire_bytes{0};
    double      mps_ratio{0.0};
    bool        mps_lossless{false};
    bool        mps_restore_ok{false};
    uint32_t    mps_restored_tokens{0};
    uint32_t    mps_restored_dim{0};
    double      mps_producer_reported_rel_error{0.0};
    double      mps_judge_measured_rel_error{0.0};
    bool        mps_bound_honest{false};
    bool        mps_size_probe_contract{false};

    /* CKV2 lane (matched control on the same bytes). */
    int32_t     ckv2_rc{-1};
    uint32_t    ckv2_codec{0};
    bool        ckv2_fallback_used{false};
    int32_t     ckv2_fallback_status{0};
    size_t      ckv2_wire_bytes{0};
    double      ckv2_ratio{0.0};
    bool        ckv2_lossless{false};
    bool        ckv2_restore_bitexact{false};

    /* Matched comparison (measured, no advantage claim). */
    double      mps_minus_ckv2_bytes{0.0};
    bool        mps_smaller_than_ckv2{false};

    /* Controls / guards. */
    int32_t     cutwire_rc{0};
    std::string cutwire_status;
    bool        cutwire_bound_enforced{false};
    bool        tamper_rejected{false};
    bool        nonfinite_rejected{false};
    bool        deterministic{false};
    bool        snapshot_null_ctx_rejected{false};
    int32_t     snapshot_null_ctx_rc{0};
    uint32_t    nan_inf_count{0};

    std::string artifact_json;
    std::string artifact_sha256;
};

struct MpsKvSeamCanaryResult {
    bool                   ok{false};
    std::string            status;
    std::string            harness_tt_status;
    std::string            production_seam_status;
    MpsKvTtProbeResult     tt;
    MpsKvSeamGapProbe      gap;
    MpsKvAbiProbeResult    abi;
    std::string            artifact_json;
    std::string            artifact_sha256;
};

MpsKvSeamGapProbe mps_kv_seam_gap_probe();
MpsKvTtProbeResult mps_kv_tt_kernel_probe();
MpsKvAbiProbeResult mps_kv_abi_probe();
MpsKvSeamCanaryResult mps_kv_seam_canary();

/* Aggregated classical frontier canary/probe bundle for Plan 44 receipts:
 * existing superposition / MI-coupling / adaptive-tuner canaries plus the
 * harness TT-SVD MPS probe, the ABI v8 production-seam probe and the typed
 * production-seam gap (when v8 is absent). */
struct Plan44FrontierProbeBundle {
    bool        ok{false};
    std::string status;
    std::string json;
    /* SHA-256 over the exact emitted `json` string. */
    std::string sha256;
    /* Declared canonicalization: SHA-256 over
     * canonicalize_canary_bundle_json(json) - recursively key-sorted,
     * compact JSON. An independent judge can parse the receipt's
     * canary_bundle object, canonicalize it the same way and match. */
    std::string canary_bundle_sha256;
    std::string production_seam_status;
};

Plan44FrontierProbeBundle plan44_frontier_probe_bundle();

/* Explicit canonicalization used for canary_bundle_sha256:
 *   1. parse the bundle as strict JSON (cyber::json, RFC 8259);
 *   2. recursively sort object fields by key (byte-wise ascending);
 *   3. serialize compact (no insignificant whitespace), arrays in order,
 *      numbers from their exact source literal.
 * Returns an empty string on any parse/serialize failure (fail-closed, never
 * a guessed hash). */
std::string canonicalize_canary_bundle_json(const std::string& bundle_json);
std::string canary_bundle_sha256(const std::string& bundle_json);

} // namespace cyber::frontier
