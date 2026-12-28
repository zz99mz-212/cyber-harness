#pragma once

/* ============================================================================
 * Next-gen Phase-2 (P2-M3) deeper frontier math / quantization R&D module.
 *
 * Classical CPU arithmetic only.  No quantum state, quantum hardware,
 * physical time-crystal, spacetime, live-model or production-wiring claim.
 * This is a new R&D module (unowned), not wired into any inference path.
 *
 * Three mechanism families extending the P2-M2 promising frontiers:
 *
 *  A) LEARNED / QAT SPARSE TERNARY + OUTLIER + GROUP/BITPACK STREAM FORMATS
 *     Real serialized byte formats (40-B header, meta scales, payload,
 *     4-B FNV-1a checksum, alignment padding): dense ternary per-row,
 *     sparse bit-packed fixed-width indices + 2-bit trits per row,
 *     block16 occupancy masks + group fp16 scales, sparse ternary backbone
 *     with per-row int8 outliers (indices + values + separate outlier scale),
 *     int8 dense/group/sparse controls.  Deterministic quantization-aware
 *     training (QAT) with straight-through estimator (STE) on a synthetic
 *     multi-class linear task for fp32/int8/ternary/sparse/hybrid modes.
 *     No hot-path allocations; scalar fp32-x and exact int8-activation
 *     scalar kernels; corrupt/truncation rejection.
 *
 *  B) CALIBRATED / ADAPTIVE / CUSUM / ENSEMBLE WATCHDOG VARIANTS
 *     Streaming 2-D ring buffer features (sign-flip rate, log-norm OLS
 *     slope and R^2, growth ratio, per-dimension DFT concentration and
 *     spectral entropy, short-window concentration/peak, lag correlation,
 *     change score) feeding pre-registered fusion/adaptive/CUSUM/ensemble/
 *     latched/multiscale variants with on/off hysteresis.  Zero heap
 *     allocation on push; typed guards for invalid config/dim/NaN.
 *
 *  C) OPTIMIZED CACHE LAYOUTS + REAL WORKSPACE KEY TRACES
 *     Concrete byte-accounted 64-B aligned arenas: bucketed sorted array,
 *     flat sorted binary search, packed u16 crit-bit (6-B internal node,
 *     prefetch variant), adaptive radix tree (node4/16/48/256 with path
 *     compression), radix16x6 compact bitmap.  Exact cache-line traces for
 *     a deterministic set-associative model; driver times real lookups on
 *     synthetic and owned-workspace-derived key traces.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier::p2m3 {

/* ---------------------------------------------------------------------------
 * A) Sparse ternary / hybrid / group / bitpack formats and QAT
 * ------------------------------------------------------------------------- */
enum class M3Format : std::uint8_t {
    DenseTernaryRow = 0,
    SparseBitpacked = 1,
    SparseBlock16Group = 2,
    SparseOutlierHybrid = 3,
    Int8Dense = 4,
    Int8Group = 5,
    Int8SparseBitpacked = 6,
};

const char* m3_format_name(M3Format fmt) noexcept;

struct M3QuantParams {
    double density{1.0};
    std::size_t block_size{16};
    std::size_t group_size{128};
    std::size_t outlier_k{0};
};

struct M3QuantMatrix {
    M3Format format{M3Format::DenseTernaryRow};
    std::size_t rows{0};
    std::size_t cols{0};
    std::size_t block_size{0};
    std::size_t group_size{0};
    std::size_t outlier_k{0};
    double density{1.0};
    double alpha_used{0.0};
    std::size_t header_bytes{0};
    std::size_t meta_bytes{0};
    std::size_t payload_bytes{0};
    std::size_t padding_bytes{0};
    std::size_t checksum_bytes{4};
    std::size_t nnz_total{0};
    std::vector<std::uint8_t> bytes;
    std::size_t total_bytes() const noexcept { return bytes.size(); }
    std::size_t equivalent_fp32_bytes() const noexcept {
        return rows * cols * sizeof(float);
    }
    double bits_per_weight() const noexcept {
        return (rows && cols) ? static_cast<double>(bytes.size()) * 8.0 /
                                    static_cast<double>(rows * cols)
                              : 0.0;
    }
};

/* Post-training quantization from row-major fp32 W.  Support for sparse
 * formats keeps the largest |w| entries per row (ties row-major).  Ternary
 * trits use exact per-row/per-group least-squares scale; int8 uses per-row /
 * per-group symmetric scales; outlier hybrid stores the top outlier_k
 * residual entries per row as int8 with a separate per-row outlier scale. */
bool m3_quantize_ptq(const float* W, std::size_t rows, std::size_t cols,
                     M3Format fmt, const M3QuantParams& params,
                     M3QuantMatrix& out);

/* Structural + length + checksum validation. */
bool m3_validate(const M3QuantMatrix& m) noexcept;

/* Reconstruct dense fp32 matrix. */
bool m3_dequantize(const M3QuantMatrix& m, std::vector<float>& out);

/* Relative L2 error vs original W. */
double m3_weight_rel_l2(const M3QuantMatrix& m, const float* W) noexcept;

/* Scalar fp32-x and exact int8-activation kernels.  No hot allocations.
 * Returns false on unsupported cols (> kM3MaxKernelCols) or invalid matrix. */
inline constexpr std::size_t kM3MaxKernelCols = 8192u;
void m3_matvec_fp32weights_scalar(const M3QuantMatrix& m, const float* x,
                                  float* y) noexcept;
bool m3_matvec_int8act_scalar(const M3QuantMatrix& m, const float* x,
                              float* y) noexcept;

enum class M3QatMode : std::uint8_t {
    Fp32 = 0,
    Int8DenseRow,
    Int8Group,
    TernaryDenseRow,
    TernarySparseD25,
    TernarySparseD50,
    TernaryHybridOutlierD25,
    TernaryHybridOutlierD50,
};

const char* m3_qat_mode_name(M3QatMode mode) noexcept;

struct M3QatResult {
    M3QatMode mode{M3QatMode::Fp32};
    std::size_t epochs{0};
    double lr{0.0};
    double test_accuracy{0.0};
    double train_accuracy{0.0};
    double logit_rel_l2{0.0}; /* vs fp32-trained reference logits */
    double weight_rel_l2{0.0}; /* quantized final weights vs fp32-trained */
    std::size_t serialized_bytes{0};
    bool has_serialized{false};
    M3QuantMatrix serialized;
    std::vector<float> final_wq; /* dequantized final weights row-major */
};

/* Deterministic QAT with straight-through estimator.  Student is linear
 * rows x cols; cross-entropy on one-hot labels; Adam updates on the fp32
 * latent weights; forward uses the mode's quantized-dequantized weights.
 * The driver generates X/y from the teacher weights; module only trains. */
bool m3_qat_train(const float* Xtrain, const int* ytrain, std::size_t ntrain,
                  const float* Xtest, const int* ytest, std::size_t ntest,
                  std::size_t rows, std::size_t cols, M3QatMode mode,
                  std::uint64_t seed, std::size_t epochs, double lr,
                  M3QatResult& out);

/* Reference fp32 logits for a weight matrix. */
void m3_linear_logits(const float* W, std::size_t rows, std::size_t cols,
                      const float* X, std::size_t n, float* logits) noexcept;

/* ---------------------------------------------------------------------------
 * B) Watchdog variants
 * ------------------------------------------------------------------------- */
inline constexpr std::size_t kM3WatchMaxDim = 2u;
inline constexpr std::size_t kM3WatchMaxWindow = 64u;

enum class M3WatchKind : std::uint8_t {
    FusionConservative = 0,
    FusionAdaptive,
    CusumRegime,
    EnsembleVote,
    LatchedConservative,
    MultiscalePeak,
};

const char* m3_watch_kind_name(M3WatchKind kind) noexcept;

struct M3WatchConfig {
    M3WatchKind kind{M3WatchKind::FusionConservative};
    std::size_t window{24};
    std::size_t short_window{12};
    std::size_t consec_on{2};
    std::size_t consec_off{2};
    double conc{0.40};
    double flip_thr{0.75};
    double min_ratio{0.02};
    double slope_floor{-0.02};
    double slope_threshold{0.04879016416943201};
    double growth_ratio{1.5};
    double corr_thr{0.5};
    double entropy_max{0.55};
    double r2_min{0.60};
    double score_thr{1.0};
    double adapt_gain{0.05};
    double cusum_k{0.4};
    double cusum_h{4.0};
    double change_max{0.35};
    double burst_flip_thr{0.50};
    bool require_short_agree{true};
    double min_norm{1e-9};
};

struct M3WatchVerdict {
    bool trip{false};
    bool raw_hit{false};
    bool insufficient{true};
    bool invalid{false};
    bool nan_rejected{false};
    std::uint32_t period{0};
    double flip_rate{0.0};
    double slope{0.0};
    double growth_ratio{0.0};
    double concentration{0.0};
    double short_concentration{0.0};
    double correlation{0.0};
    double entropy{0.0};
    double norm_r2{0.0};
    double score{0.0};
    double confidence{0.0};
    double change_score{0.0};
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};
    const char* reason{"NODATA:watch-warmup"};
};

class M3Watchdog {
public:
    explicit M3Watchdog(M3WatchConfig cfg) noexcept;
    void reset() noexcept;
    bool config_valid() const noexcept { return valid_; }
    std::size_t sample_count() const noexcept { return count_; }
    M3WatchVerdict push(const double* state, std::size_t dim) noexcept;
    M3WatchVerdict push_pair(double x0, double x1) noexcept;

private:
    M3WatchConfig cfg_{};
    bool valid_{false};
    double ring_[kM3WatchMaxWindow][kM3WatchMaxDim]{};
    std::size_t head_{0};
    std::size_t count_{0};
    std::size_t consec_hits_{0};
    std::size_t consec_clean_{0};
    bool tripped_{false};
    double ewma_flip_{0.0};
    double ewma_slope_{0.0};
    double ewma_conc_{0.0};
    double cusum_flip_{0.0};
    double cusum_slope_{0.0};
    double prev_flip_{0.0};
    double prev_slope_{0.0};
    bool ewma_init_{false};
};

/* ---------------------------------------------------------------------------
 * C) Optimized cache prototypes
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kM3KeyBits = 24u;
inline constexpr std::uint32_t kM3KeyLimit = 1u << kM3KeyBits;
inline constexpr std::size_t kM3LineBytes = 64u;

enum class M3CacheKind : std::uint8_t {
    BucketedSorted = 0,
    SortedBinary,
    CritBitU16,
    CritBitU16Prefetch,
    ArtCompact,
    Radix16x6Compact,
};

const char* m3_cache_kind_name(M3CacheKind kind) noexcept;

struct M3CacheStats {
    M3CacheKind kind{M3CacheKind::BucketedSorted};
    std::size_t keys{0};
    std::size_t nodes{0};
    std::size_t node_struct_bytes{0};
    std::size_t pool_entries{0};
    std::size_t pool_bytes{0};
    std::size_t padding_bytes{0};
    std::size_t total_bytes{0};
    std::size_t max_depth{0};
    std::uint64_t base_address{0};
};

class M3Cache {
public:
    M3Cache();
    ~M3Cache();
    M3Cache(M3Cache&&) noexcept;
    M3Cache& operator=(M3Cache&&) noexcept;
    M3Cache(const M3Cache&) = delete;
    M3Cache& operator=(const M3Cache&) = delete;

    void clear();
    bool build(M3CacheKind kind, const std::vector<std::uint32_t>& keys);
    bool empty() const noexcept { return kind_ < 0; }
    bool lookup(std::uint32_t key, std::uint32_t* payload,
                std::vector<std::uint64_t>* line_addrs = nullptr,
                std::uint32_t* node_visits = nullptr) const noexcept;
    const M3CacheStats& stats() const noexcept { return stats_; }

private:
    struct Impl;
    Impl* impl_{nullptr};
    int kind_{-1};
    M3CacheStats stats_{};
};

} // namespace cyber::frontier::p2m3
