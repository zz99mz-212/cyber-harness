/* Plan 44 REQ-44-06 / REQ-44-11: bounded classical MPS-KV / CKV2 seam probe.
 *
 * Covers:
 *   1. Production seam gap probe: the DlLlamaApi bridge surface is observed
 *      dynamically. When the loaded cyber-llama library is older than ABI v8
 *      the probe is an honest typed NODATA; when v8 MPS-KV hooks are bound it
 *      reports the observed production seam. No comparison is fabricated.
 *   2. Harness TensorTrain TT-SVD probe: deterministic low-rank fixture with
 *      explicit relative error bound, rank-1 cut-wire CW_44_06, dense/high-
 *      entropy negative control, non-finite rejection and repeated-run
 *      determinism.
 *   3. ABI v8 matched MPS-vs-CKV2 probe through the real dlopen/dlsym bridge
 *      (when v8 is bound): size-probe contract, judge-recomputed error bound,
 *      bit-exact CKV2 lane, rank-1 cut-wire, tamper, non-finite, determinism
 *      and null-context snapshot rejection.
 *   4. Seam canary + aggregated classical frontier canary bundle with an
 *      explicit, independently recomputable canary-bundle canonicalization.
 *   5. Optional bundle dump to CYBER_PLAN44_BUNDLE_OUT / canonical dump to
 *      CYBER_PLAN44_CANONICAL_OUT for receipt sealing.
 */

#include "cyber/adaptive_intelligence_tuner.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_mi_coupling.hpp"
#include "cyber/frontier_mps_kv_seam.hpp"
#include "cyber/frontier_superposition.hpp"
#include "cyber/tensor_train.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);            \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

namespace {

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool starts_with(const std::string& s, std::string_view prefix) {
    return s.rfind(std::string(prefix), 0) == 0;
}

void test_gap_probe() {
    using namespace cyber::frontier;
    const MpsKvSeamGapProbe a = mps_kv_seam_gap_probe();
    const MpsKvSeamGapProbe b = mps_kv_seam_gap_probe();
    CHECK(a.production_seam_available ==
          (a.status == kMpsKvSeamProductionStatus));
    if (a.production_seam_available) {
        CHECK(a.status == kMpsKvSeamProductionStatus);
        CHECK(a.reason == kMpsKvSeamProductionReason);
        CHECK(a.bridge_abi_version >= 8);
        CHECK(a.mps_compress_hook_in_bridge);
        CHECK(a.mps_restore_hook_in_bridge);
        CHECK(a.mps_snapshot_hooks_in_bridge);
        CHECK(a.ckv2_compress_hook_in_bridge);
        CHECK(a.ckv2_restore_hook_in_bridge);
        CHECK(a.ext_symbol_count == 36);
    } else {
        CHECK(a.status == kMpsKvSeamGapStatus);
        CHECK(starts_with(a.reason, "NODATA:"));
        CHECK(!a.mps_compress_hook_in_bridge);
        CHECK(!a.mps_restore_hook_in_bridge);
        CHECK(a.bridge_abi_version <= 7);
        if (a.bridge_abi_version >= 7) {
            CHECK(a.ckv2_compress_hook_in_bridge);
            CHECK(a.ckv2_restore_hook_in_bridge);
            CHECK(a.ext_symbol_count == 32);
        }
        CHECK(a.artifact_json.find("\"live_ckv2_vs_mps_comparison\":\"NODATA:") !=
              std::string::npos);
    }
    CHECK(is_hex64(a.artifact_sha256));
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_sha256 ==
          cyber::core::sha256_hex(std::string_view(a.artifact_json)));
    CHECK(a.artifact_json.find("\"status\":\"" + a.status + "\"") !=
          std::string::npos);
    std::printf("gap probe: abi=%d ext_syms=%d status=%s reason=%s sha=%.16s\n",
                a.bridge_abi_version, a.ext_symbol_count, a.status.c_str(),
                a.reason.c_str(), a.artifact_sha256.c_str());
}

void test_tt_kernel_probe() {
    using namespace cyber::frontier;
    const MpsKvTtProbeResult a = mps_kv_tt_kernel_probe();
    const MpsKvTtProbeResult b = mps_kv_tt_kernel_probe();
    CHECK(a.ok);
    CHECK(a.status == "PASS");
    CHECK(a.tokens == 32 && a.dim == 16);
    CHECK(a.treatment_rank >= 3 && a.treatment_rank <= 8);
    CHECK(a.treatment_storage_bytes > 0);
    CHECK(a.dense_bytes == 32u * 16u * sizeof(float));
    CHECK(a.treatment_storage_bytes < a.dense_bytes);
    CHECK(a.treatment_compression_ratio > 1.0);
    CHECK(a.treatment_abs_error >= 0.0);
    CHECK(a.treatment_rel_error <= a.target_eps + 1e-9);
    CHECK(a.treatment_rel_bound <= a.target_eps + 1e-9);
    CHECK(a.treatment_bound_holds);
    CHECK(a.treatment_bound_met);
    CHECK(a.cutwire_rank == 1);
    CHECK(a.cutwire_rel_error > a.treatment_rel_error);
    CHECK(a.cutwire_rel_error > 10.0 * a.target_eps);
    CHECK(a.cutwire_bound_violated);
    CHECK(a.cutwire_status == kMpsKvSeamCutwireToken);
    CHECK(!a.high_entropy_bound_met);
    CHECK(a.high_entropy_rel_bound > a.target_eps);
    CHECK(a.high_entropy_rank >= 1 && a.high_entropy_rank <= 4);
    CHECK(a.nonfinite_rejected);
    CHECK(a.deterministic);
    CHECK(a.nan_inf_count == 0);
    CHECK(is_hex64(a.artifact_sha256));
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_sha256 ==
          cyber::core::sha256_hex(std::string_view(a.artifact_json)));
    CHECK(a.artifact_json.find(
              "\"execution_class\":\"CLASSICAL-ANALOG:tt-svd-kv\"") !=
          std::string::npos);
    CHECK(a.artifact_json.find("\"quantum_claim\":\"no_quantum_speedup_claimed\"") !=
          std::string::npos);
    CHECK(a.artifact_json.find("\"nan_inf_count\":0") != std::string::npos);
    std::printf("tt probe: rank=%zu ratio=%.3f rel_err=%.3e rel_bound=%.3e cutwire_rel=%.3f sha=%.16s\n",
                a.treatment_rank, a.treatment_compression_ratio,
                a.treatment_rel_error, a.treatment_rel_bound,
                a.cutwire_rel_error, a.artifact_sha256.c_str());
}

void test_abi_probe() {
    using namespace cyber::frontier;
    const MpsKvAbiProbeResult a = mps_kv_abi_probe();
    const MpsKvAbiProbeResult b = mps_kv_abi_probe();
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(is_hex64(a.artifact_sha256));
    CHECK(a.artifact_sha256 ==
          cyber::core::sha256_hex(std::string_view(a.artifact_json)));
    CHECK(a.artifact_json.find("\"advantage_claimed\":false") != std::string::npos);
    CHECK(a.artifact_json.find("\"quantum_claim\":\"no_quantum_speedup_claimed\"") !=
          std::string::npos);

    if (!a.v8_hooks_bound) {
        CHECK(!a.library_available || a.bridge_abi_version <= 7);
        CHECK(starts_with(a.status, "NODATA:"));
        CHECK(a.artifact_json.find("\"live_ckv2_vs_mps_observed\":false") !=
              std::string::npos);
        std::printf("abi probe: NODATA (%s, abi=%d)\n", a.reason.c_str(),
                    a.bridge_abi_version);
        return;
    }

    /* ABI v8 bound: the matched production-seam probe must be genuinely observed. */
    CHECK(a.bridge_abi_version >= 8);
    CHECK(a.ext_symbol_count == 36);
    CHECK(a.mps_compress_hook_in_bridge);
    CHECK(a.mps_restore_hook_in_bridge);
    CHECK(a.mps_snapshot_hooks_in_bridge);
    CHECK(a.ok);
    CHECK(a.status == "PASS:MPS_KV_ABI_V8_PRODUCTION_SEAM");
    CHECK(a.reason == kMpsKvSeamProductionReason);

    /* MPS lane: real codec, bound enforced and independently judged. */
    CHECK(a.mps_rc == 0);
    CHECK(a.mps_codec == 1);
    CHECK(a.mps_rank >= 1);
    CHECK(a.mps_wire_bytes > 0);
    CHECK(a.mps_ratio > 0.0);
    CHECK(!a.mps_lossless);
    CHECK(a.mps_restore_ok);
    CHECK(a.mps_restored_tokens == a.tokens);
    CHECK(a.mps_restored_dim == a.dim);
    CHECK(a.mps_producer_reported_rel_error <= 1e-3 + 1e-9);
    CHECK(a.mps_judge_measured_rel_error <=
          a.mps_producer_reported_rel_error + 1e-6);
    CHECK(a.mps_bound_honest);
    CHECK(a.mps_size_probe_contract);

    /* CKV2 lane on the same bytes: lossless and bit-exact. */
    CHECK(a.ckv2_rc == 0);
    CHECK(a.ckv2_codec == 0);
    CHECK(a.ckv2_fallback_used);
    CHECK(a.ckv2_fallback_status < 0);
    CHECK(a.ckv2_lossless);
    CHECK(a.ckv2_restore_bitexact);

    /* Matched comparison is measured, not asserted a priori. */
    CHECK(a.mps_minus_ckv2_bytes ==
          static_cast<double>(a.mps_wire_bytes) -
              static_cast<double>(a.ckv2_wire_bytes));
    CHECK(a.mps_smaller_than_ckv2 == (a.mps_wire_bytes < a.ckv2_wire_bytes));

    /* Controls and guards. */
    CHECK(a.cutwire_rc < 0);
    CHECK(a.cutwire_bound_enforced);
    CHECK(starts_with(a.cutwire_status, "OK:cutwire-rejected:"));
    CHECK(a.tamper_rejected);
    CHECK(a.nonfinite_rejected);
    CHECK(a.deterministic);
    CHECK(a.snapshot_null_ctx_rejected);
    CHECK(a.snapshot_null_ctx_rc == -1);
    CHECK(a.nan_inf_count == 0);

    std::printf("abi probe: abi=%d mps(rank=%u wire=%zu rel=%.3e judge=%.3e) "
                "ckv2(wire=%zu lossless=%d bit_exact=%d) delta_bytes=%.0f\n",
                a.bridge_abi_version, a.mps_rank, a.mps_wire_bytes,
                a.mps_producer_reported_rel_error,
                a.mps_judge_measured_rel_error, a.ckv2_wire_bytes,
                a.ckv2_lossless ? 1 : 0, a.ckv2_restore_bitexact ? 1 : 0,
                a.mps_minus_ckv2_bytes);
}

void test_seam_canary_and_bundle() {
    using namespace cyber::frontier;
    const MpsKvSeamCanaryResult a = mps_kv_seam_canary();
    const MpsKvSeamCanaryResult b = mps_kv_seam_canary();
    CHECK(a.ok);
    CHECK(a.harness_tt_status == "PASS");
    CHECK(a.tt.ok);
    CHECK(a.production_seam_status == a.gap.status);
    CHECK(a.gap.production_seam_available ==
          (a.status == "PASS:HARNESS_TT_PROBE;OBSERVED:PRODUCTION_SEAM"));
    CHECK(is_hex64(a.artifact_sha256));
    CHECK(a.artifact_sha256 == b.artifact_sha256);
    CHECK(a.artifact_json == b.artifact_json);
    CHECK(a.artifact_json.find("\"advantage_claimed\":false") !=
          std::string::npos);
    CHECK(a.artifact_json.find("\"live_ckv2_vs_mps_observed\":") !=
          std::string::npos);

    const Plan44FrontierProbeBundle bundle = plan44_frontier_probe_bundle();
    const Plan44FrontierProbeBundle bundle2 = plan44_frontier_probe_bundle();
    CHECK(bundle.ok);
    CHECK(bundle.production_seam_status == bundle2.production_seam_status);
    if (bundle.production_seam_status == kMpsKvSeamProductionStatus) {
        CHECK(bundle.status ==
              "PASS:HARNESS_CANARIES;OBSERVED:MPS_KV_CKV2_PRODUCTION_SEAM");
    } else {
        CHECK(bundle.production_seam_status == kMpsKvSeamGapStatus);
        CHECK(bundle.status ==
              "PASS:HARNESS_CANARIES;NODATA:MPS_KV_CKV2_PRODUCTION_SEAM");
    }
    CHECK(is_hex64(bundle.sha256));
    CHECK(bundle.sha256 == bundle2.sha256);
    CHECK(bundle.json == bundle2.json);
    CHECK(bundle.sha256 == cyber::core::sha256_hex(std::string_view(bundle.json)));
    CHECK(bundle.json.find("\"superposition\":{") != std::string::npos);
    CHECK(bundle.json.find("\"mi_coupling\":{") != std::string::npos);
    CHECK(bundle.json.find("\"adaptive_intelligence_tuner\":{") != std::string::npos);
    CHECK(bundle.json.find("\"mps_kv_tt_probe\":{") != std::string::npos);
    CHECK(bundle.json.find("\"mps_kv_abi_probe\":{") != std::string::npos);
    CHECK(bundle.json.find("\"mps_kv_seam_gap\":{") != std::string::npos);
    CHECK(bundle.json.find("\"quantum_claim\":\"no_quantum_speedup_claimed\"") !=
          std::string::npos);

    /* Explicit canonicalization: recursively key-sorted compact JSON. */
    const std::string canonical = canonicalize_canary_bundle_json(bundle.json);
    CHECK(!canonical.empty());
    CHECK(canonical == canonicalize_canary_bundle_json(canonical)); // idempotent
    CHECK(canonical.find("{\"adaptive_intelligence_tuner\":") == 0);
    CHECK(canonical.find("\n") == std::string::npos);
    CHECK(canonical.find(", ") == std::string::npos);
    CHECK(canary_bundle_sha256(bundle.json) ==
          cyber::core::sha256_hex(std::string_view(canonical)));
    CHECK(bundle.canary_bundle_sha256 == canary_bundle_sha256(bundle.json));
    CHECK(bundle.canary_bundle_sha256 == bundle2.canary_bundle_sha256);
    CHECK(is_hex64(bundle.canary_bundle_sha256));
    /* A judge recomputing from a reordered but equivalent document must match. */
    CHECK(canary_bundle_sha256(bundle.json) ==
          canary_bundle_sha256(canonical));
    /* Malformed JSON is fail-closed, never a guessed hash. */
    CHECK(canonicalize_canary_bundle_json("{not json").empty());
    CHECK(canary_bundle_sha256("{not json").empty());

    std::printf("bundle: status=%s sha=%.16s canonical_sha=%.16s\n",
                bundle.status.c_str(), bundle.sha256.c_str(),
                bundle.canary_bundle_sha256.c_str());

    if (const char* out_path = std::getenv("CYBER_PLAN44_BUNDLE_OUT");
        out_path != nullptr && *out_path != '\0') {
        std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
        if (out) {
            out << bundle.json;
        }
        CHECK(static_cast<bool>(out));
    }
    if (const char* out_path = std::getenv("CYBER_PLAN44_CANONICAL_OUT");
        out_path != nullptr && *out_path != '\0') {
        std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
        if (out) {
            out << canonical;
        }
        CHECK(static_cast<bool>(out));
    }
}

} // namespace

int main() {
    test_gap_probe();
    test_tt_kernel_probe();
    test_abi_probe();
    test_seam_canary_and_bundle();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("PASS frontier_mps_kv_seam\n");
        return 0;
    }
    std::printf("FAIL frontier_mps_kv_seam\n");
    return 1;
}
