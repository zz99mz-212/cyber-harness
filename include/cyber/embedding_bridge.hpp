#pragma once

/* ============================================================================
 * embedding_bridge - geometry-aware cross-model latent embedding bridge.
 *
 * Classical CPU mathematics only (ADR-0004 runtime CPUID dispatch with
 * per-function target("avx2,fma") kernels + independent scalar oracles; NO
 * global -mavx2 required, NO heap allocations in hot AVX2 loops).
 *
 * Supported bridge geometries:
 *   - EuclideanProcrustes: centering, optional ZCA/ridge whitening, one-sided
 *     Jacobi thin-SVD Orthogonal Procrustes Q* + Plato's Key global scalar s.
 *   - RidgeLinearWa: LatentMAS closed-form ridge W_a = (H^T H + lam I)^{-1} H^T W_in.
 *   - UnbalancedGW_OT: alternating linearized Unbalanced Entropic GW-OT via
 *     cyber::frontier::solve_unbalanced_sinkhorn.
 *   - PoincareTangent: hyperbolic log-map tangent pre-transform at origin.
 *   - FisherWhitened: damped Fisher-Rao inverse-square-root pre-whitening.
 *   - BottleneckMlpQ8: block-quantized Q8_0 L3-resident 2-layer MLP
 *     (d_src -> hidden -> d_dst).
 *
 * Every transform is sealed with a canonical SHA-256 (`calibration_sha256`).
 * Single-byte tampering, non-finite inputs, or missing calibration fail closed
 * with typed NODATA:<reason>.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::bridge {

/* ==========================================================================
 * Enums
 * ======================================================================== */

enum class BridgeTier : uint8_t {
    TierA_WhiteBox = 0,
    TierB_GrayBox  = 1,
    TierC_BlackBox = 2,
};

enum class GeometryKind : uint8_t {
    EuclideanProcrustes = 0,
    RidgeLinearWa       = 1,
    UnbalancedGW_OT     = 2,
    PoincareTangent     = 3,
    FisherWhitened      = 4,
    BottleneckMlpQ8     = 5,
};

const char* to_string(BridgeTier tier) noexcept;
const char* to_string(GeometryKind kind) noexcept;
bool parse_bridge_tier(std::string_view text, BridgeTier* out) noexcept;
bool parse_geometry_kind(std::string_view text, GeometryKind* out) noexcept;

/* ==========================================================================
 * Quantization & configuration structs
 * ======================================================================== */

inline constexpr uint32_t kQ8BlockSize = 32;

struct Q8_0Block {
    float  scale = 0.0f;
    int8_t qs[kQ8BlockSize]{};
};

struct MlpQ8Weights {
    uint32_t d_src  = 0;
    uint32_t hidden = 0;
    uint32_t d_dst  = 0;
    std::vector<Q8_0Block> w1; /* hidden * blocks_per_row(d_src)  */
    std::vector<float>     b1; /* hidden (optional, may be empty) */
    std::vector<Q8_0Block> w2; /* d_dst * blocks_per_row(hidden)  */
    std::vector<float>     b2; /* d_dst (optional, may be empty)  */
};

inline constexpr uint32_t q8_blocks_per_row(uint32_t cols) noexcept {
    return (cols + kQ8BlockSize - 1u) / kQ8BlockSize;
}

std::vector<Q8_0Block> quantize_q8_0(const float* src, uint32_t rows, uint32_t cols);
std::vector<float>     dequantize_q8_0(const std::vector<Q8_0Block>& blocks,
                                       uint32_t rows, uint32_t cols);

struct NormEnvelope {
    double target_rms                = 1.0;
    double rho_min                   = 0.85;
    double rho_max                   = 1.15;
    double max_outlier_sigma         = 6.0;
    double vocab_anchor_alpha        = 0.0;  /* convex-hull anchoring weight in [0, 1] */
    bool   enable_rmsnorm_calibration = true; /* ON vs OFF differential control */
    bool   enable_outlier_check      = true;
    bool   fail_on_outlier           = false;
};

struct BridgeTransform {
    std::string  bridge_id;
    std::string  src_model_id;
    std::string  dst_model_id;
    BridgeTier   tier     = BridgeTier::TierB_GrayBox;
    GeometryKind geometry = GeometryKind::EuclideanProcrustes;

    uint32_t d_src        = 0;
    uint32_t d_dst        = 0;
    uint32_t anchor_count = 0;

    double global_scale = 1.0; /* Plato's Key global scalar s */

    std::vector<double> mu_src;          /* d_src (optional) */
    std::vector<double> mu_dst;          /* d_dst (optional) */
    std::vector<double> whiten_src;      /* d_src x d_src row-major (optional) */
    std::vector<double> fisher_inv_sqrt; /* d_src x d_src row-major (optional) */
    std::vector<double> matrix;          /* d_dst x d_src row-major */
    std::vector<double> bias;            /* d_dst (optional) */
    std::vector<double> vocab_anchors;   /* k x d_dst row-major (optional) */

    MlpQ8Weights mlp_q8;

    NormEnvelope envelope{};

    double      fit_residual = 0.0;
    std::string calibration_sha256;

    bool        ok = false;
    std::string nodata_reason;
};

struct BridgeProjectResult {
    bool        ok = false;
    std::string nodata_reason;

    std::vector<float> soft_tokens; /* n_tokens x d_dst row-major */
    uint32_t n_tokens = 0;
    uint32_t d_dst    = 0;

    double raw_rms_mean        = 0.0;
    double calibrated_rms_mean = 0.0;
    double rms_ratio           = 0.0;
    double max_abs_zscore      = 0.0;
    bool   outlier_detected    = false;

    bool     used_avx2    = false;
    uint64_t avx2_calls   = 0;
    uint64_t scalar_calls = 0;
};

struct KernelDispatchCounters {
    uint64_t avx2_calls       = 0;
    uint64_t scalar_calls     = 0;
    bool     cpu_has_avx2_fma = false;
};

/* ==========================================================================
 * Seal & integrity
 * ======================================================================== */

std::string compute_bridge_calibration_sha256(const BridgeTransform& bt);
bool        verify_bridge_seal(const BridgeTransform& bt, std::string* reason = nullptr);

/* ==========================================================================
 * Fitting routines
 * ======================================================================== */

/* Fits Orthogonal Procrustes Q* (thin-SVD via one-sided cyclic Jacobi) plus
 * Plato's Key global scalar s. Refuses n_anchors < 16 with
 * "NODATA:insufficient-anchors" and non-finite inputs with
 * "NODATA:non-finite". When whiten_ridge > 0, applies ZCA/ridge whitening to
 * centered source anchors and stores it in `whiten_src`. */
BridgeTransform fit_procrustes_bridge(
    const double* src_anchors,
    const double* dst_anchors,
    uint32_t n_anchors,
    uint32_t d_src,
    uint32_t d_dst,
    double whiten_ridge = 0.0,
    const std::string& bridge_id = "procrustes",
    const std::string& src_model_id = "",
    const std::string& dst_model_id = "");

/* LatentMAS closed-form ridge alignment: W_a = (H^T H + lam I)^{-1} H^T W_in.
 * Stored as matrix = W_a^T (d_dst x d_src). */
BridgeTransform fit_ridge_wa_bridge(
    const double* H,
    const double* W_in,
    uint32_t n_anchors,
    uint32_t d_src,
    uint32_t d_dst,
    double lambda = 1e-2,
    const std::string& bridge_id = "ridge_wa",
    const std::string& src_model_id = "",
    const std::string& dst_model_id = "");

/* Alternating linearized Unbalanced Entropic Gromov-Wasserstein OT calling
 * cyber::frontier::solve_unbalanced_sinkhorn. Fits a linear projection from
 * the resulting barycentric correspondence. Requires
 * 2 <= n_src <= cyber::frontier::kMaxSinkhornTasks and
 * 2 <= n_dst <= cyber::frontier::kMaxSinkhornSlots. */
BridgeTransform fit_unbalanced_gw_bridge(
    const double* src_anchors,
    const double* dst_anchors,
    uint32_t n_src,
    uint32_t n_dst,
    uint32_t d_src,
    uint32_t d_dst,
    float eps = 0.05f,
    float tau = 2.0f,
    uint32_t gw_iters = 8,
    const std::string& bridge_id = "gw_ot",
    const std::string& src_model_id = "",
    const std::string& dst_model_id = "");

/* ==========================================================================
 * Tangent-space pre-transforms
 * ======================================================================== */

/* Poincare ball log map at origin with curvature c > 0. Fails (returns false)
 * if curvature <= 0, inputs are non-finite, or sqrt(c)*||x|| >= 1. */
bool poincare_log_map_origin(const double* x, uint32_t d, double curvature,
                             double* out) noexcept;

/* Damped Fisher-Rao pre-whitening: out = (F + ridge I)^{-1/2} x. */
bool fisher_prewhiten_apply(const double* x, const double* fisher_matrix,
                            uint32_t d, double ridge, double* out);

/* Zero-alloc overload using a precomputed inverse-square-root matrix. */
bool fisher_prewhiten_apply_matrix(const double* x, const double* fisher_inv_sqrt,
                                   uint32_t d, double* out) noexcept;

/* ==========================================================================
 * Hot projection & serialization
 * ======================================================================== */

/* Projects n_tokens source vectors (n_tokens x d_src) through `bt`, enforcing
 * calibration_sha256 seal integrity, NaN/Inf fail-closed checks, optional
 * RMSNorm radius calibration, optional vocabulary convex-hull anchoring, and
 * MQuant outlier checking. */
BridgeProjectResult project_soft_tokens(const BridgeTransform& bt,
                                        const float* src_tokens,
                                        uint32_t n_tokens,
                                        bool force_scalar = false);

/* Byte-exact canonical JSON round-trip with seal verification on load. */
std::string     serialize_bridge_json(const BridgeTransform& bt);
BridgeTransform deserialize_bridge_json(std::string_view json_text);

/* ==========================================================================
 * Runtime-dispatched AVX2 + scalar kernels & counters (zero heap alloc)
 * ======================================================================== */

KernelDispatchCounters get_dispatch_counters() noexcept;
void                   reset_dispatch_counters() noexcept;

void matvec_fp32_scalar(const float* A, const float* x, float* y,
                        uint32_t rows, uint32_t cols) noexcept;
void matvec_fp32_avx2(const float* A, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept;
void matvec_fp32(const float* A, const float* x, float* y,
                 uint32_t rows, uint32_t cols, bool force_scalar = false) noexcept;

void matvec_q8_0_scalar(const Q8_0Block* W, const float* x, float* y,
                        uint32_t rows, uint32_t cols) noexcept;
void matvec_q8_0_avx2(const Q8_0Block* W, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept;
void matvec_q8_0(const Q8_0Block* W, const float* x, float* y,
                 uint32_t rows, uint32_t cols, bool force_scalar = false) noexcept;

/* Scales x in place toward target_rms and returns the resulting ratio
 * (calibrated_rms / target_rms). */
double rmsnorm_radius_calibrate_scalar(float* x, uint32_t d, double target_rms,
                                       double rho_min = 0.85,
                                       double rho_max = 1.15) noexcept;
double rmsnorm_radius_calibrate_avx2(float* x, uint32_t d, double target_rms,
                                     double rho_min = 0.85,
                                     double rho_max = 1.15) noexcept;
double rmsnorm_radius_calibrate(float* x, uint32_t d, double target_rms,
                                double rho_min = 0.85, double rho_max = 1.15,
                                bool force_scalar = false) noexcept;

} // namespace cyber::bridge
