#include "cyber/frontier_mps_kv_seam.hpp"

#include "cyber/adaptive_intelligence_tuner.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_mi_coupling.hpp"
#include "cyber/frontier_superposition.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/llama_bridge.hpp"
#include "cyber/tensor_train.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::frontier {
namespace {

uint64_t splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double signed_unit(uint64_t& state) noexcept {
    const double u =
        static_cast<double>(splitmix64(state) >> 11) * (1.0 / 9007199254740992.0);
    return 2.0 * u - 1.0;
}

std::string fmt_double(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "null";
    return std::string(buf, res.ptr);
}

std::string fmt_bool(bool v) { return v ? "true" : "false"; }

cyber::tt::DenseTensor make_lowrank_block(uint32_t tokens, uint32_t dim,
                                          uint32_t true_rank,
                                          const double* svals,
                                          uint64_t seed) {
    std::vector<double> left(static_cast<size_t>(tokens) * true_rank);
    std::vector<double> right(static_cast<size_t>(true_rank) * dim);
    uint64_t rng = seed;
    for (double& v : left) v = signed_unit(rng);
    for (double& v : right) v = signed_unit(rng);

    cyber::tt::DenseTensor out;
    out.shape = {tokens, dim};
    out.data.assign(static_cast<size_t>(tokens) * dim, 0.0f);
    for (uint32_t i = 0; i < tokens; ++i) {
        for (uint32_t j = 0; j < dim; ++j) {
            double acc = 0.0;
            for (uint32_t k = 0; k < true_rank; ++k) {
                acc += left[static_cast<size_t>(i) * true_rank + k] * svals[k] *
                       right[static_cast<size_t>(k) * dim + j];
            }
            out.data[static_cast<size_t>(i) * dim + j] = static_cast<float>(acc);
        }
    }
    return out;
}

cyber::tt::DenseTensor make_dense_block(uint32_t tokens, uint32_t dim,
                                        uint64_t seed) {
    cyber::tt::DenseTensor out;
    out.shape = {tokens, dim};
    out.data.assign(static_cast<size_t>(tokens) * dim, 0.0f);
    uint64_t rng = seed;
    for (float& v : out.data) v = static_cast<float>(signed_unit(rng));
    return out;
}

double relative_error(double abs_err, double norm) {
    if (!(norm > 0.0) || !std::isfinite(norm)) return std::numeric_limits<double>::quiet_NaN();
    return abs_err / norm;
}

double frobenius(const std::vector<float>& v) {
    double acc = 0.0;
    for (float x : v) acc += static_cast<double>(x) * static_cast<double>(x);
    return std::sqrt(acc);
}

double frobenius_diff(const std::vector<float>& a, const std::vector<float>& b) {
    if (a.size() != b.size()) return std::numeric_limits<double>::infinity();
    double acc = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        acc += d * d;
    }
    return std::sqrt(acc);
}

bool bit_equal(const std::vector<float>& a, const std::vector<float>& b) {
    return a.size() == b.size() &&
           (a.empty() || std::memcmp(a.data(), b.data(), a.size() * sizeof(float)) == 0);
}

/* Stable reason for the v8 C-ABI return codes (cyber_llama_ext.h). */
std::string abi_status_reason(int32_t rc) {
    switch (rc) {
        case 0:   return "OK";
        case -1:  return "NODATA:invalid-argument";
        case -2:  return "NODATA:buffer-too-small";
        case -3:  return "NODATA:unavailable";
        case -4:  return "NODATA:capture-failed";
        case -5:  return "NODATA:mps-error-bound-not-met";
        case -6:  return "NODATA:mps-ratio-not-improved";
        case -7:  return "NODATA:malformed-wire";
        case -8:  return "NODATA:tamper-detected";
        case -9:  return "NODATA:unsupported-config";
        case -10: return "NODATA:non-finite-input";
        case -11: return "NODATA:restore-failed";
        case -99: return "NODATA:internal";
        default:  break;
    }
    return "NODATA:unknown";
}

/* Recursively sorts object keys; arrays keep their order. */
cyber::json::Value sort_json_keys(const cyber::json::Value& in) {
    cyber::json::Value out = in;
    if (in.kind == cyber::json::Value::Kind::Object) {
        std::vector<std::pair<std::string, cyber::json::Value>> fields = in.fields;
        std::sort(fields.begin(), fields.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        out.fields.clear();
        out.fields.reserve(fields.size());
        for (const auto& f : fields) {
            out.fields.emplace_back(f.first, sort_json_keys(f.second));
        }
    } else if (in.kind == cyber::json::Value::Kind::Array) {
        out.items.clear();
        out.items.reserve(in.items.size());
        for (const auto& item : in.items) {
            out.items.push_back(sort_json_keys(item));
        }
    }
    return out;
}

std::vector<float> dense_to_floats(const cyber::tt::DenseTensor& dense) {
    return dense.data;
}

} // namespace

MpsKvSeamGapProbe mps_kv_seam_gap_probe() {
    MpsKvSeamGapProbe out;
    cyber::control::DlLlamaApi api;
    const bool loaded = api.load();
    out.bridge_abi_version =
        (loaded && api.ext_abi_version != nullptr) ? api.ext_abi_version() : -1;
    out.ext_symbol_count = loaded ? api.ext_symbol_count() : 0;
    out.ckv2_compress_hook_in_bridge =
        loaded && api.ext_kv_compress_ckv2 != nullptr;
    out.ckv2_restore_hook_in_bridge =
        loaded && api.ext_kv_restore_ckv2 != nullptr;
    out.mps_compress_hook_in_bridge =
        loaded && api.ext_mps_kv_compress_block != nullptr;
    out.mps_restore_hook_in_bridge =
        loaded && api.ext_mps_kv_restore_block != nullptr;
    out.mps_snapshot_hooks_in_bridge =
        loaded && api.ext_kv_compress_mps_snapshot != nullptr &&
        api.ext_kv_restore_mps_snapshot != nullptr;
    out.production_seam_available = loaded && api.has_cyber_ext_v8();

    if (out.production_seam_available) {
        out.status = kMpsKvSeamProductionStatus;
        out.reason = kMpsKvSeamProductionReason;
    } else {
        out.status = kMpsKvSeamGapStatus;
        out.reason = loaded ? kMpsKvSeamGapReason
                            : (api.error().empty()
                                       ? "NODATA:libllama-unavailable"
                                       : api.error());
    }

    out.artifact_json =
        std::string("{\"module\":\"frontier_mps_kv_seam\"") +
        ",\"probe\":\"production-seam-gap\"" +
        ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
        ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
        ",\"status\":\"" + out.status + "\"" +
        ",\"reason\":\"" + out.reason + "\"" +
        ",\"library_available\":" + fmt_bool(loaded) +
        ",\"library_path\":\"" + api.loaded_path() + "\"" +
        ",\"production_seam_available\":" +
        fmt_bool(out.production_seam_available) +
        ",\"bridge_abi_version\":" + std::to_string(out.bridge_abi_version) +
        ",\"ext_symbol_count\":" + std::to_string(out.ext_symbol_count) +
        ",\"ckv2_compress_hook\":\"cyber_llama_kv_compress_ckv2\"" +
        ",\"ckv2_restore_hook\":\"cyber_llama_kv_restore_ckv2\"" +
        ",\"ckv2_compress_hook_in_bridge\":" +
        fmt_bool(out.ckv2_compress_hook_in_bridge) +
        ",\"ckv2_restore_hook_in_bridge\":" +
        fmt_bool(out.ckv2_restore_hook_in_bridge) +
        ",\"mps_compress_hook\":\"" +
        (out.mps_compress_hook_in_bridge ? std::string("cyber_llama_mps_kv_compress_block")
                                         : std::string(kMpsKvSeamGapReason)) + "\"" +
        ",\"mps_restore_hook\":\"" +
        (out.mps_restore_hook_in_bridge ? std::string("cyber_llama_mps_kv_restore_block")
                                        : std::string(kMpsKvSeamGapReason)) + "\"" +
        ",\"mps_compress_hook_in_bridge\":" +
        fmt_bool(out.mps_compress_hook_in_bridge) +
        ",\"mps_restore_hook_in_bridge\":" +
        fmt_bool(out.mps_restore_hook_in_bridge) +
        ",\"mps_snapshot_hooks_in_bridge\":" +
        fmt_bool(out.mps_snapshot_hooks_in_bridge) +
        ",\"live_ckv2_vs_mps_comparison\":\"" +
        (out.production_seam_available ? std::string(kMpsKvSeamProductionReason)
                                       : out.reason) + "\"}";
    out.artifact_sha256 =
        cyber::core::sha256_hex(std::string_view(out.artifact_json));
    return out;
}

MpsKvTtProbeResult mps_kv_tt_kernel_probe() {
    using namespace cyber::tt;
    MpsKvTtProbeResult out;
    constexpr uint32_t kTokens = 32;
    constexpr uint32_t kDim = 16;
    constexpr uint32_t kTrueRank = 3;
    constexpr size_t kMaxRank = 8;
    constexpr double kEps = 1.0e-3;
    constexpr uint64_t kSeed = 0x4406A11CEULL;
    const double svals[kTrueRank] = {4.0, 2.0, 1.0};

    out.tokens = kTokens;
    out.dim = kDim;
    out.target_eps = kEps;

    const DenseTensor dense =
        make_lowrank_block(kTokens, kDim, kTrueRank, svals, kSeed);
    const double norm = frobenius_norm(dense);
    if (!(norm > 0.0) || !std::isfinite(norm)) {
        out.status = "FAIL:fixture-norm-nonfinite";
        return out;
    }
    out.dense_bytes = dense.data.size() * sizeof(float);

    /* Treatment: TT-SVD with rank cap 8 and relative budget eps=1e-3. */
    TensorTrain tt = TensorTrain::from_dense(dense, kMaxRank, kEps);
    if (!tt.ok()) {
        out.status = std::string("FAIL:treatment-kernel:") + to_string(tt.status);
        return out;
    }
    out.treatment_rank = tt.cores.front().right_rank();
    out.treatment_storage_bytes = tt.storage_bytes();
    out.treatment_compression_ratio = tt.compression_ratio();
    out.treatment_abs_error = tt.measured_error(dense);
    out.treatment_rel_error = relative_error(out.treatment_abs_error, norm);
    out.treatment_analytic_bound = tt.analytic_bound;
    out.treatment_rel_bound = relative_error(out.treatment_analytic_bound, norm);
    out.treatment_bound_holds = tt.bound_holds(dense);
    out.treatment_bound_met =
        std::isfinite(out.treatment_rel_bound) &&
        std::isfinite(out.treatment_rel_error) &&
        out.treatment_rel_bound <= kEps + 1.0e-9 &&
        out.treatment_rel_error <= kEps + 1.0e-9;

    /* Cut-wire CW_44_06: forcing rank=1 violates the same reconstruction
     * budget; this is the required observable failure of the severed wire. */
    TensorTrain cut = TensorTrain::from_dense(dense, 1, kEps);
    if (cut.ok()) {
        out.cutwire_rank = cut.cores.front().right_rank();
        out.cutwire_abs_error = cut.measured_error(dense);
        out.cutwire_rel_error = relative_error(out.cutwire_abs_error, norm);
        out.cutwire_rel_bound =
            relative_error(cut.analytic_bound, norm);
        const bool cut_bound_met =
            std::isfinite(out.cutwire_rel_bound) &&
            std::isfinite(out.cutwire_rel_error) &&
            out.cutwire_rel_bound <= kEps + 1.0e-9 &&
            out.cutwire_rel_error <= kEps + 1.0e-9;
        out.cutwire_bound_violated = !cut_bound_met &&
                                     out.cutwire_rel_error > 10.0 * kEps;
        out.cutwire_status = cut.bound_holds(dense)
                                 ? (out.cutwire_bound_violated
                                        ? kMpsKvSeamCutwireToken
                                        : "NODATA:cutwire-no-difference")
                                 : "FAIL:cutwire-analytic-bound-invalid";
    } else {
        out.cutwire_status = "FAIL:cutwire-kernel";
    }

    /* Honest negative: a dense/high-entropy block cannot meet eps=1e-3 at a
     * bounded rank cap, so the TT analytic bound stays above the budget. */
    const DenseTensor dense_hi =
        make_dense_block(kTokens, kDim, kSeed ^ 0x9E3779B97F4A7C15ULL);
    const double norm_hi = frobenius_norm(dense_hi);
    TensorTrain hi = TensorTrain::from_dense(dense_hi, 4, kEps);
    if (hi.ok()) {
        out.high_entropy_rank = hi.cores.front().right_rank();
        const double hi_abs = hi.measured_error(dense_hi);
        out.high_entropy_rel_error = relative_error(hi_abs, norm_hi);
        out.high_entropy_rel_bound =
            relative_error(hi.analytic_bound, norm_hi);
        out.high_entropy_bound_met =
            std::isfinite(out.high_entropy_rel_bound) &&
            std::isfinite(out.high_entropy_rel_error) &&
            out.high_entropy_rel_bound <= kEps + 1.0e-9 &&
            out.high_entropy_rel_error <= kEps + 1.0e-9;
    }

    /* Non-finite fail-closed guard. */
    DenseTensor bad = dense;
    bad.data[0] = std::numeric_limits<float>::quiet_NaN();
    const TensorTrain rejected = TensorTrain::from_dense(bad, kMaxRank, kEps);
    out.nonfinite_rejected = rejected.status == TtStatus::NonFinite;

    /* Determinism: repeat the same fixture and compare exact decoded bytes. */
    TensorTrain tt2 = TensorTrain::from_dense(dense, kMaxRank, kEps);
    out.deterministic =
        tt2.ok() && tt2.storage_bytes() == tt.storage_bytes() &&
        tt2.analytic_bound == tt.analytic_bound &&
        tt2.measured_error(dense) == out.treatment_abs_error &&
        tt2.to_dense().data == tt.to_dense().data;

    auto check_finite = [&](double v) {
        if (!std::isfinite(v)) ++out.nan_inf_count;
    };
    check_finite(out.treatment_compression_ratio);
    check_finite(out.treatment_abs_error);
    check_finite(out.treatment_rel_error);
    check_finite(out.treatment_analytic_bound);
    check_finite(out.treatment_rel_bound);
    check_finite(out.cutwire_abs_error);
    check_finite(out.cutwire_rel_error);
    check_finite(out.cutwire_rel_bound);
    check_finite(out.high_entropy_rel_error);
    check_finite(out.high_entropy_rel_bound);

    out.artifact_json =
        std::string("{\"module\":\"frontier_mps_kv_seam\"") +
        ",\"probe\":\"harness-tt-svd-mps\"" +
        ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
        ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
        ",\"tokens\":" + std::to_string(kTokens) +
        ",\"dim\":" + std::to_string(kDim) +
        ",\"target_eps\":" + fmt_double(kEps) +
        ",\"treatment_rank\":" + std::to_string(out.treatment_rank) +
        ",\"treatment_storage_bytes\":" +
        std::to_string(out.treatment_storage_bytes) +
        ",\"dense_bytes\":" + std::to_string(out.dense_bytes) +
        ",\"treatment_compression_ratio\":" +
        fmt_double(out.treatment_compression_ratio) +
        ",\"treatment_abs_error\":" + fmt_double(out.treatment_abs_error) +
        ",\"treatment_rel_error\":" + fmt_double(out.treatment_rel_error) +
        ",\"treatment_analytic_bound\":" +
        fmt_double(out.treatment_analytic_bound) +
        ",\"treatment_rel_bound\":" + fmt_double(out.treatment_rel_bound) +
        ",\"treatment_bound_holds\":" + fmt_bool(out.treatment_bound_holds) +
        ",\"treatment_bound_met\":" + fmt_bool(out.treatment_bound_met) +
        ",\"cutwire_rank\":" + std::to_string(out.cutwire_rank) +
        ",\"cutwire_abs_error\":" + fmt_double(out.cutwire_abs_error) +
        ",\"cutwire_rel_error\":" + fmt_double(out.cutwire_rel_error) +
        ",\"cutwire_rel_bound\":" + fmt_double(out.cutwire_rel_bound) +
        ",\"cutwire_bound_violated\":" +
        fmt_bool(out.cutwire_bound_violated) +
        ",\"cutwire_status\":\"" + out.cutwire_status + "\"" +
        ",\"high_entropy_rank\":" + std::to_string(out.high_entropy_rank) +
        ",\"high_entropy_rel_error\":" +
        fmt_double(out.high_entropy_rel_error) +
        ",\"high_entropy_rel_bound\":" +
        fmt_double(out.high_entropy_rel_bound) +
        ",\"high_entropy_bound_met\":" +
        fmt_bool(out.high_entropy_bound_met) +
        ",\"nonfinite_input_rejected\":" +
        fmt_bool(out.nonfinite_rejected) +
        ",\"deterministic\":" + fmt_bool(out.deterministic) +
        ",\"nan_inf_count\":" + std::to_string(out.nan_inf_count) + "}";
    out.artifact_sha256 =
        cyber::core::sha256_hex(std::string_view(out.artifact_json));

    if (out.nan_inf_count != 0) {
        out.status = "FAIL:non-finite-output";
        return out;
    }
    if (!out.nonfinite_rejected) {
        out.status = "FAIL:nonfinite-input-not-rejected";
        return out;
    }
    if (!out.deterministic) {
        out.status = "FAIL:nondeterministic";
        return out;
    }
    if (!out.treatment_bound_holds || !out.treatment_bound_met) {
        out.status = "FAIL:treatment-bound-not-met";
        return out;
    }
    if (!out.cutwire_bound_violated) {
        out.status = "FAIL:CW_44_06-cutwire-no-difference";
        return out;
    }
    if (out.high_entropy_bound_met) {
        out.status = "FAIL:high-entropy-negative-unexpectedly-passed";
        return out;
    }
    out.ok = true;
    out.status = "PASS";
    return out;
}

MpsKvAbiProbeResult mps_kv_abi_probe() {
    using cyber::control::DlLlamaApi;
    using cyber::control::MpsKvParams;
    using cyber::control::MpsKvStats;

    MpsKvAbiProbeResult out;
    constexpr uint32_t kTokens = 32;
    constexpr uint32_t kDim = 16;
    constexpr uint32_t kTrueRank = 3;
    constexpr double kMpsTargetEps = 1.0e-3;
    constexpr double kTightEps = 1.0e-12;
    const double svals[kTrueRank] = {4.0, 2.0, 1.0};

    out.tokens = kTokens;
    out.dim = kDim;

    DlLlamaApi api;
    out.library_available = api.load();
    out.library_path = api.loaded_path();
    out.bridge_abi_version =
        (out.library_available && api.ext_abi_version != nullptr)
            ? api.ext_abi_version() : -1;
    out.ext_symbol_count = out.library_available ? api.ext_symbol_count() : 0;
    out.mps_compress_hook_in_bridge =
        out.library_available && api.ext_mps_kv_compress_block != nullptr;
    out.mps_restore_hook_in_bridge =
        out.library_available && api.ext_mps_kv_restore_block != nullptr;
    out.mps_snapshot_hooks_in_bridge =
        out.library_available && api.ext_kv_compress_mps_snapshot != nullptr &&
        api.ext_kv_restore_mps_snapshot != nullptr;
    out.v8_hooks_bound = out.library_available && api.has_cyber_ext_v8();

    if (!out.v8_hooks_bound) {
        out.reason = out.library_available ? kMpsKvSeamGapReason
                                           : (api.error().empty()
                                                      ? "NODATA:libllama-unavailable"
                                                      : api.error());
        out.status = out.reason; /* already a typed NODATA:<reason> token */
        out.artifact_json =
            std::string("{\"module\":\"frontier_mps_kv_seam\"") +
            ",\"probe\":\"abi-v8-matched-mps-vs-ckv2\"" +
            ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
            ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
            ",\"status\":\"" + out.status + "\"" +
            ",\"reason\":\"" + out.reason + "\"" +
            ",\"library_available\":" + fmt_bool(out.library_available) +
            ",\"library_path\":\"" + out.library_path + "\"" +
            ",\"bridge_abi_version\":" + std::to_string(out.bridge_abi_version) +
            ",\"ext_symbol_count\":" + std::to_string(out.ext_symbol_count) +
            ",\"v8_hooks_bound\":false" +
            ",\"live_ckv2_vs_mps_observed\":false" +
            ",\"advantage_claimed\":false}";
        out.artifact_sha256 =
            cyber::core::sha256_hex(std::string_view(out.artifact_json));
        return out;
    }

    const cyber::tt::DenseTensor dense =
        make_lowrank_block(kTokens, kDim, kTrueRank, svals, 0x4408A11CEULL);
    const std::vector<float> block = dense_to_floats(dense);
    const double norm = frobenius(block);
    out.raw_bytes = block.size() * sizeof(float);

    auto base_params = [&]() {
        MpsKvParams p;
        p.min_tokens = 1;
        p.min_dim = 1;
        p.seed = 0x4408A11CEULL;
        return p;
    };

    /* ---- MPS treatment lane --------------------------------------------- */
    MpsKvParams mps_params = base_params();
    mps_params.max_rank = 8;
    mps_params.power_iters = 64;
    mps_params.max_rel_error = kMpsTargetEps;
    mps_params.fallback_to_ckv2 = 0;
    mps_params.lossless_fallback = 0;
    mps_params.min_compression_ratio = 1.0;

    std::vector<uint8_t> mps_wire;
    MpsKvStats mps_stats;
    size_t mps_wire_bytes = 0;
    /* Two-pass size probe, then the real buffer. */
    const int32_t probe_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, nullptr, 0,
        &mps_wire_bytes, &mps_stats);
    const int32_t probe_high_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, nullptr, 16,
        nullptr, nullptr);
    mps_wire.resize(mps_wire_bytes);
    MpsKvStats mps_stats_full;
    out.mps_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, mps_wire.data(),
        mps_wire.size(), &mps_wire_bytes, &mps_stats_full);
    mps_wire.resize(mps_wire_bytes);
    const int32_t small_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, mps_wire.data(),
        mps_wire.size() > 0 ? mps_wire.size() - 1 : 0, nullptr, nullptr);
    out.mps_size_probe_contract =
        probe_rc == 0 && mps_wire_bytes > 0 &&
        probe_high_rc == -1 && small_rc == -2;
    out.mps_wire_bytes = mps_wire.size();
    out.mps_codec = mps_stats_full.codec;
    out.mps_rank = mps_stats_full.rank_used;
    out.mps_lossless = mps_stats_full.lossless != 0;
    out.mps_producer_reported_rel_error = mps_stats_full.rel_frobenius_error;
    out.mps_ratio = mps_stats_full.compression_ratio;

    std::vector<float> restored(static_cast<size_t>(kTokens) * kDim, 0.0f);
    MpsKvStats restore_stats;
    uint32_t restored_tokens = 0;
    uint32_t restored_dim = 0;
    const int32_t restore_rc = api.mps_kv_restore_block(
        mps_wire.data(), mps_wire.size(), restored.data(), restored.size(),
        &restored_tokens, &restored_dim, &restore_stats);
    out.mps_restore_ok = restore_rc == 0;
    out.mps_restored_tokens = restored_tokens;
    out.mps_restored_dim = restored_dim;
    const double judge_err = relative_error(
        frobenius_diff(block, restored), norm);
    out.mps_judge_measured_rel_error = judge_err;
    out.mps_bound_honest =
        std::isfinite(judge_err) &&
        std::isfinite(out.mps_producer_reported_rel_error) &&
        judge_err <= out.mps_producer_reported_rel_error + 1.0e-6 &&
        out.mps_producer_reported_rel_error <= kMpsTargetEps + 1.0e-9;

    /* Determinism: identical inputs produce byte-identical wire. */
    std::vector<uint8_t> mps_wire2;
    MpsKvStats mps_stats2;
    size_t mps_wire2_bytes = 0;
    const int32_t rc2 = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, nullptr, 0,
        &mps_wire2_bytes, &mps_stats2);
    mps_wire2.resize(mps_wire2_bytes);
    const int32_t rc2b = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &mps_params, mps_wire2.data(),
        mps_wire2.size(), &mps_wire2_bytes, &mps_stats2);
    mps_wire2.resize(mps_wire2_bytes);
    out.deterministic = rc2 == 0 && rc2b == 0 && mps_wire2 == mps_wire;

    /* ---- CKV2 matched control on the SAME bytes ------------------------- */
    MpsKvParams ckv2_params = base_params();
    ckv2_params.max_rank = 1;
    ckv2_params.power_iters = 8;
    ckv2_params.max_rel_error = kTightEps;
    ckv2_params.fallback_to_ckv2 = 1;
    ckv2_params.lossless_fallback = 0;
    ckv2_params.min_compression_ratio = 1.0;

    size_t ckv2_wire_bytes = 0;
    MpsKvStats ckv2_stats;
    out.ckv2_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &ckv2_params, nullptr, 0,
        &ckv2_wire_bytes, &ckv2_stats);
    std::vector<uint8_t> ckv2_wire(ckv2_wire_bytes);
    MpsKvStats ckv2_stats_full;
    out.ckv2_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &ckv2_params, ckv2_wire.data(),
        ckv2_wire.size(), &ckv2_wire_bytes, &ckv2_stats_full);
    ckv2_wire.resize(ckv2_wire_bytes);
    out.ckv2_wire_bytes = ckv2_wire.size();
    out.ckv2_codec = ckv2_stats_full.codec;
    out.ckv2_fallback_used = ckv2_stats_full.fallback_used != 0;
    out.ckv2_fallback_status = ckv2_stats_full.fallback_status;
    out.ckv2_lossless = ckv2_stats_full.lossless != 0;
    out.ckv2_ratio = ckv2_stats_full.compression_ratio;

    std::vector<float> ckv2_restored(static_cast<size_t>(kTokens) * kDim, 0.0f);
    MpsKvStats ckv2_restore_stats;
    uint32_t ckv2_tokens = 0;
    uint32_t ckv2_dim = 0;
    const int32_t ckv2_restore_rc = api.mps_kv_restore_block(
        ckv2_wire.data(), ckv2_wire.size(), ckv2_restored.data(),
        ckv2_restored.size(), &ckv2_tokens, &ckv2_dim, &ckv2_restore_stats);
    out.ckv2_restore_bitexact =
        ckv2_restore_rc == 0 && bit_equal(block, ckv2_restored);

    out.mps_minus_ckv2_bytes =
        static_cast<double>(out.mps_wire_bytes) -
        static_cast<double>(out.ckv2_wire_bytes);
    out.mps_smaller_than_ckv2 = out.mps_wire_bytes < out.ckv2_wire_bytes;

    /* ---- Cut-wire: rank-1 with a tight budget and no fallback ----------- */
    MpsKvParams cut_params = ckv2_params;
    cut_params.fallback_to_ckv2 = 0;
    size_t cut_bytes = 0;
    MpsKvStats cut_stats;
    out.cutwire_rc = api.mps_kv_compress_block(
        block.data(), kTokens, kDim, &cut_params, nullptr, 0,
        &cut_bytes, &cut_stats);
    if (out.cutwire_rc == 0) {
        std::vector<uint8_t> cut_wire(cut_bytes);
        MpsKvStats cut_full;
        const int32_t rc = api.mps_kv_compress_block(
            block.data(), kTokens, kDim, &cut_params, cut_wire.data(),
            cut_wire.size(), &cut_bytes, &cut_full);
        out.cutwire_rc = rc;
        if (rc == 0) {
            std::vector<float> cut_restored(block.size(), 0.0f);
            uint32_t ct = 0;
            uint32_t cd = 0;
            const int32_t rrc = api.mps_kv_restore_block(
                cut_wire.data(), cut_wire.size(), cut_restored.data(),
                cut_restored.size(), &ct, &cd, nullptr);
            const double cut_err = relative_error(
                frobenius_diff(block, cut_restored), norm);
            const bool met = rrc == 0 && std::isfinite(cut_err) &&
                             cut_err <= kTightEps + 1.0e-9;
            out.cutwire_bound_enforced = met;
            out.cutwire_status = met
                ? "OK:cutwire-met-bound"
                : std::string(kMpsKvAbiCutwireToken);
        } else {
            out.cutwire_bound_enforced = true;
            out.cutwire_status =
                std::string("OK:cutwire-rejected:") + abi_status_reason(rc);
        }
    } else {
        out.cutwire_bound_enforced = true;
        out.cutwire_status =
            std::string("OK:cutwire-rejected:") +
            abi_status_reason(out.cutwire_rc);
    }

    /* ---- Tamper: a single flipped payload byte must fail closed --------- */
    {
        std::vector<uint8_t> bad = mps_wire;
        if (!bad.empty()) bad.back() ^= 0x01u;
        std::vector<float> sink(block.size(), 0.0f);
        const int32_t rc = api.mps_kv_restore_block(
            bad.data(), bad.size(), sink.data(), sink.size(),
            nullptr, nullptr, nullptr);
        out.tamper_rejected = rc < 0;
    }

    /* ---- Non-finite input must be rejected by the MPS lane ------------- */
    {
        std::vector<float> bad = block;
        bad[5] = std::numeric_limits<float>::quiet_NaN();
        MpsKvParams strict = mps_params;
        strict.fallback_to_ckv2 = 0;
        size_t bad_bytes = 0;
        const int32_t rc = api.mps_kv_compress_block(
            bad.data(), kTokens, kDim, &strict, nullptr, 0,
            &bad_bytes, nullptr);
        out.nonfinite_rejected = rc == -10;
    }

    /* ---- Snapshot hooks exist and fail closed on a null context -------- */
    {
        MpsKvParams p = mps_params;
        out.snapshot_null_ctx_rc = api.kv_compress_mps_snapshot(
            nullptr, 0, &p, nullptr, 0, nullptr, nullptr);
        const int32_t restore_rc = api.kv_restore_mps_snapshot(
            nullptr, 0, mps_wire.data(), mps_wire.size(), nullptr);
        out.snapshot_null_ctx_rejected =
            out.snapshot_null_ctx_rc == -1 && restore_rc == -1;
    }

    auto check_finite = [&](double v) {
        if (!std::isfinite(v)) ++out.nan_inf_count;
    };
    check_finite(out.mps_ratio);
    check_finite(out.mps_producer_reported_rel_error);
    check_finite(out.mps_judge_measured_rel_error);
    check_finite(out.ckv2_ratio);
    check_finite(out.mps_minus_ckv2_bytes);

    out.ok = out.mps_rc == 0 && out.mps_restore_ok &&
             out.mps_bound_honest && out.mps_size_probe_contract &&
             out.ckv2_rc == 0 && out.ckv2_codec == 0 &&
             out.ckv2_fallback_used && out.ckv2_lossless &&
             out.ckv2_restore_bitexact &&
             out.cutwire_bound_enforced && out.tamper_rejected &&
             out.nonfinite_rejected && out.deterministic &&
             out.snapshot_null_ctx_rejected && out.nan_inf_count == 0;
    out.reason = out.ok ? kMpsKvSeamProductionReason
                        : (out.nan_inf_count != 0
                                   ? "NODATA:non-finite-output"
                                   : "NODATA:mps-kv-abi-v8-probe-failed");
    out.status = out.ok ? "PASS:MPS_KV_ABI_V8_PRODUCTION_SEAM"
                        : "FAIL:mps-kv-abi-v8-probe";

    out.artifact_json =
        std::string("{\"module\":\"frontier_mps_kv_seam\"") +
        ",\"probe\":\"abi-v8-matched-mps-vs-ckv2\"" +
        ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
        ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
        ",\"status\":\"" + out.status + "\"" +
        ",\"reason\":\"" + out.reason + "\"" +
        ",\"library_available\":" + fmt_bool(out.library_available) +
        ",\"library_path\":\"" + out.library_path + "\"" +
        ",\"bridge_abi_version\":" + std::to_string(out.bridge_abi_version) +
        ",\"ext_symbol_count\":" + std::to_string(out.ext_symbol_count) +
        ",\"v8_hooks_bound\":" + fmt_bool(out.v8_hooks_bound) +
        ",\"mps_compress_hook_in_bridge\":" +
        fmt_bool(out.mps_compress_hook_in_bridge) +
        ",\"mps_restore_hook_in_bridge\":" +
        fmt_bool(out.mps_restore_hook_in_bridge) +
        ",\"mps_snapshot_hooks_in_bridge\":" +
        fmt_bool(out.mps_snapshot_hooks_in_bridge) +
        ",\"tokens\":" + std::to_string(out.tokens) +
        ",\"dim\":" + std::to_string(out.dim) +
        ",\"raw_bytes\":" + std::to_string(out.raw_bytes) +
        ",\"mps_rc\":" + std::to_string(out.mps_rc) +
        ",\"mps_codec\":" + std::to_string(out.mps_codec) +
        ",\"mps_rank\":" + std::to_string(out.mps_rank) +
        ",\"mps_wire_bytes\":" + std::to_string(out.mps_wire_bytes) +
        ",\"mps_ratio\":" + fmt_double(out.mps_ratio) +
        ",\"mps_lossless\":" + fmt_bool(out.mps_lossless) +
        ",\"mps_restore_ok\":" + fmt_bool(out.mps_restore_ok) +
        ",\"mps_restored_tokens\":" + std::to_string(out.mps_restored_tokens) +
        ",\"mps_restored_dim\":" + std::to_string(out.mps_restored_dim) +
        ",\"mps_producer_reported_rel_error\":" +
        fmt_double(out.mps_producer_reported_rel_error) +
        ",\"mps_judge_measured_rel_error\":" +
        fmt_double(out.mps_judge_measured_rel_error) +
        ",\"mps_bound_honest\":" + fmt_bool(out.mps_bound_honest) +
        ",\"mps_size_probe_contract\":" +
        fmt_bool(out.mps_size_probe_contract) +
        ",\"ckv2_rc\":" + std::to_string(out.ckv2_rc) +
        ",\"ckv2_codec\":" + std::to_string(out.ckv2_codec) +
        ",\"ckv2_fallback_used\":" + fmt_bool(out.ckv2_fallback_used) +
        ",\"ckv2_fallback_status\":" +
        std::to_string(out.ckv2_fallback_status) +
        ",\"ckv2_wire_bytes\":" + std::to_string(out.ckv2_wire_bytes) +
        ",\"ckv2_ratio\":" + fmt_double(out.ckv2_ratio) +
        ",\"ckv2_lossless\":" + fmt_bool(out.ckv2_lossless) +
        ",\"ckv2_restore_bitexact\":" +
        fmt_bool(out.ckv2_restore_bitexact) +
        ",\"mps_minus_ckv2_bytes\":" +
        fmt_double(out.mps_minus_ckv2_bytes) +
        ",\"mps_smaller_than_ckv2\":" +
        fmt_bool(out.mps_smaller_than_ckv2) +
        ",\"cutwire_rc\":" + std::to_string(out.cutwire_rc) +
        ",\"cutwire_status\":\"" + out.cutwire_status + "\"" +
        ",\"cutwire_bound_enforced\":" +
        fmt_bool(out.cutwire_bound_enforced) +
        ",\"tamper_rejected\":" + fmt_bool(out.tamper_rejected) +
        ",\"nonfinite_rejected\":" + fmt_bool(out.nonfinite_rejected) +
        ",\"deterministic\":" + fmt_bool(out.deterministic) +
        ",\"snapshot_null_ctx_rejected\":" +
        fmt_bool(out.snapshot_null_ctx_rejected) +
        ",\"snapshot_null_ctx_rc\":" +
        std::to_string(out.snapshot_null_ctx_rc) +
        ",\"nan_inf_count\":" + std::to_string(out.nan_inf_count) +
        ",\"live_ckv2_vs_mps_observed\":" +
        fmt_bool(out.mps_rc == 0 && out.ckv2_rc == 0) +
        ",\"probe_pass\":" + fmt_bool(out.ok) +
        ",\"advantage_claimed\":false}";
    out.artifact_sha256 =
        cyber::core::sha256_hex(std::string_view(out.artifact_json));
    return out;
}

MpsKvSeamCanaryResult mps_kv_seam_canary() {
    MpsKvSeamCanaryResult out;
    out.tt = mps_kv_tt_kernel_probe();
    out.gap = mps_kv_seam_gap_probe();
    out.abi = mps_kv_abi_probe();
    out.harness_tt_status = out.tt.status;
    out.production_seam_status = out.gap.status;

    out.artifact_json =
        std::string("{\"module\":\"frontier_mps_kv_seam\"") +
        ",\"probe\":\"classical-frontier-seam-canary\"" +
        ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
        ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
        ",\"harness_tt_status\":\"" + out.harness_tt_status + "\"" +
        ",\"harness_tt_sha256\":\"" + out.tt.artifact_sha256 + "\"" +
        ",\"production_seam_status\":\"" +
        out.production_seam_status + "\"" +
        ",\"production_seam_reason\":\"" + out.gap.reason + "\"" +
        ",\"production_seam_sha256\":\"" +
        out.gap.artifact_sha256 + "\"" +
        ",\"abi_probe_status\":\"" + out.abi.status + "\"" +
        ",\"abi_probe_sha256\":\"" + out.abi.artifact_sha256 + "\"" +
        ",\"harness_tt_ok\":" + fmt_bool(out.tt.ok) +
        ",\"live_ckv2_vs_mps_observed\":" + fmt_bool(out.abi.ok) +
        ",\"advantage_claimed\":false}";
    out.artifact_sha256 =
        cyber::core::sha256_hex(std::string_view(out.artifact_json));

    out.ok = out.tt.ok &&
             ((out.gap.production_seam_available && out.abi.ok) ||
              (!out.gap.production_seam_available &&
               out.gap.status == kMpsKvSeamGapStatus));
    out.status = out.ok
                     ? (out.gap.production_seam_available
                            ? "PASS:HARNESS_TT_PROBE;OBSERVED:PRODUCTION_SEAM"
                            : "PASS:HARNESS_TT_PROBE;NODATA:PRODUCTION_SEAM")
                     : "FAIL:seam-probe";
    return out;
}

Plan44FrontierProbeBundle plan44_frontier_probe_bundle() {
    Plan44FrontierProbeBundle out;
    const SuperpositionCanaryResult sup = superposition_canary();
    const MiCouplingCanaryResult mi = mi_coupling_canary();
    const cyber::AdaptiveTunerCanaryResult tuner = cyber::adaptive_tuner_canary();
    const MpsKvSeamCanaryResult seam = mps_kv_seam_canary();

    out.production_seam_status = seam.production_seam_status;
    out.ok = sup.ok && mi.ok && tuner.ok && seam.ok && seam.tt.ok;
    out.status = out.ok
                     ? (seam.gap.production_seam_available
                            ? "PASS:HARNESS_CANARIES;OBSERVED:MPS_KV_CKV2_PRODUCTION_SEAM"
                            : "PASS:HARNESS_CANARIES;NODATA:MPS_KV_CKV2_PRODUCTION_SEAM")
                     : "FAIL:frontier-canary-bundle";

    out.json =
        std::string("{\"schema\":\"cyber.plan44.frontier_canary_bundle.v1\"") +
        ",\"plan\":\"44\"" +
        ",\"execution_class\":\"" + kMpsKvSeamExecutionClass + "\"" +
        ",\"quantum_claim\":\"" + kMpsKvSeamQuantumTag + "\"" +
        ",\"status\":\"" + out.status + "\"" +
        ",\"superposition\":" + sup.artifact_json +
        ",\"mi_coupling\":" + mi.artifact_json +
        ",\"adaptive_intelligence_tuner\":" + tuner.artifact_json +
        ",\"mps_kv_seam\":" + seam.artifact_json +
        ",\"mps_kv_tt_probe\":" + seam.tt.artifact_json +
        ",\"mps_kv_abi_probe\":" + seam.abi.artifact_json +
        ",\"mps_kv_seam_gap\":" + seam.gap.artifact_json + "}";
    out.sha256 = cyber::core::sha256_hex(std::string_view(out.json));
    out.canary_bundle_sha256 = canary_bundle_sha256(out.json);
    return out;
}

std::string canonicalize_canary_bundle_json(const std::string& bundle_json) {
    const cyber::json::ParseResult parsed = cyber::json::parse(bundle_json, 128);
    if (!parsed.ok) {
        return {};
    }
    const cyber::json::Value sorted = sort_json_keys(parsed.value);
    std::string out;
    if (!cyber::json::serialize(sorted, &out)) {
        return {};
    }
    return out;
}

std::string canary_bundle_sha256(const std::string& bundle_json) {
    const std::string canonical = canonicalize_canary_bundle_json(bundle_json);
    if (canonical.empty()) {
        return {};
    }
    return cyber::core::sha256_hex(std::string_view(canonical));
}

} // namespace cyber::frontier
