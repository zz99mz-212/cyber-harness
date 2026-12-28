#pragma once

/* ============================================================================
 * Next-gen Phase-2 (P2-M2) deeper frontier math / quantization R&D module.
 *
 * Classical CPU arithmetic only.  No quantum state, quantum hardware,
 * physical time-crystal, spacetime, live-model or production-wiring claim.
 * This is a new R&D module (unowned), not wired into any inference path.
 *
 * Three mechanism families:
 *
 *  A) HYBRID / MAJORITY / CASCADE / MULTIWINDOW FLOQUET WATCHDOGS
 *     Streaming ring-buffer features (sign-flip rate, log-norm regression
 *     slope, growth ratio, per-dimension DFT peak concentration, short-window
 *     concentration, lag autocorrelation) feeding pre-registered variants
 *     with optional on/off hysteresis.  Zero heap allocation on push; typed
 *     guards for invalid config, NaN/non-finite input and dim mismatch.
 *
 *  B) TRUE SPARSE TERNARY BITSTREAM + SPARSE/DENSE HYBRID KERNELS
 *     Real serialized byte formats: fixed 32-B header, row directory
 *     (byte offsets, fp32 row scales, nnz counts, optional hybrid mode),
 *     per-row payload (LEB128 index deltas + 2-bit packed trits, or fixed
 *     block occupancy masks + nonzeros-only 2-bit trits, or dense 2-bit),
 *     trailing FNV-1a checksum, 4-B alignment padding accounted.  Int8
 *     sparse/dense controls.  Scalar fp32-x decode kernels and exact
 *     int8-activation int32 kernels (scalar + AVX2, bit-identical outputs).
 *     Validation rejects truncated/corrupt buffers and invalid trit codes.
 *
 *  C) CONCRETE C++ RADIX / CRIT-BIT CACHE PROTOTYPE
 *     64-B aligned node arrays with exact byte accounting and exact cache
 *     line traces per lookup: dense binary, dense radix-256, compact bitmap
 *     radix-256/64/60 (rank-packed child pool), flat path-compressed crit-bit
 *     and crit-bit with software prefetch.  Deterministic build/lookup.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cyber::frontier::p2m2 {

/* ---------------------------------------------------------------------------
 * A) Watchdog variants
 * ------------------------------------------------------------------------- */
inline constexpr std::size_t kM2WatchMaxDim = 8u;
inline constexpr std::size_t kM2WatchMaxWindow = 64u;

enum class M2WatchKind : std::uint8_t {
    Majority = 0,
    MajorityHyst,
    Cascade,
    CascadeHyst,
    HybridTuned,
    MultiWindow,
};

const char* m2_watch_kind_name(M2WatchKind kind) noexcept;

struct M2WatchConfig {
    M2WatchKind kind{M2WatchKind::HybridTuned};
    std::size_t window{36};
    std::size_t consec_on{2};
    std::size_t consec_off{2};
    double conc{0.35};
    double slope_floor{-0.02};
    double slope_threshold{0.04879016416943201};
    double flip_thr{0.8};
    double min_ratio{0.05};
    double growth_ratio{1.5};
    double growth_min_ratio{1.2};
    double corr_thr{0.5};
    bool flip_decay_gate{false};
};

struct M2WatchVerdict {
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
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};
    const char* reason{"NODATA:watch-warmup"};
};

class M2Watchdog {
public:
    explicit M2Watchdog(M2WatchConfig cfg) noexcept;
    void reset() noexcept;
    bool config_valid() const noexcept { return valid_; }
    std::size_t sample_count() const noexcept { return count_; }
    M2WatchVerdict push(const double* state, std::size_t dim) noexcept;
    M2WatchVerdict push_pair(double x0, double x1) noexcept;

private:
    M2WatchConfig cfg_{};
    bool valid_{false};
    double ring_[kM2WatchMaxWindow][kM2WatchMaxDim]{};
    std::size_t head_{0};
    std::size_t count_{0};
    std::size_t consec_hits_{0};
    std::size_t consec_clean_{0};
    bool tripped_{false};
};

/* ---------------------------------------------------------------------------
 * B) Sparse ternary bitstream formats and kernels
 * ------------------------------------------------------------------------- */
enum class M2SparseFormat : std::uint8_t {
    DensePacked2 = 0,
    SparseIndexed = 1,
    SparseBlock8 = 2,
    SparseBlock16 = 3,
    SparseBlock32 = 4,
    HybridRow = 5,
    Int8SparseIndexed = 6,
    Int8Dense = 7,
};

const char* m2_sparse_format_name(M2SparseFormat fmt) noexcept;

struct M2QuantizedMatrix {
    M2SparseFormat format{M2SparseFormat::DensePacked2};
    std::size_t rows{0};
    std::size_t cols{0};
    std::size_t block_size{0};
    double density{1.0};
    double alpha_used{0.0};
    std::size_t header_bytes{0};
    std::size_t meta_bytes{0};
    std::size_t payload_bytes{0};
    std::size_t padding_bytes{0};
    std::size_t checksum_bytes{4};
    std::size_t nnz_total{0};
    /* Complete serialized bitstream: header | meta | payload | pad | crc. */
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

/* Quantize row-major fp32 W with support sparsity `density` and per-row
 * calibration (alpha grid 0.20..1.00 step 0.05 + exact least-squares scale on
 * support).  `block_size` used for SparseBlock* (8/16/32); ignored otherwise.
 * Returns false on invalid shape/format/density/non-finite W. */
bool m2_sparse_quantize(const float* W, std::size_t rows, std::size_t cols,
                        M2SparseFormat format, std::size_t block_size,
                        double density, M2QuantizedMatrix& out);

/* Structural and checksum validation of serialized bytes. */
bool m2_sparse_validate(const M2QuantizedMatrix& m) noexcept;

/* Reconstruct dense fp32 matrix. */
bool m2_sparse_dequantize(const M2QuantizedMatrix& m, std::vector<float>& out);

/* Relative L2 error of dequantized vs original W. */
double m2_sparse_weight_rel_l2(const M2QuantizedMatrix& m,
                               const float* W) noexcept;

/* Matvec controls and sparse kernels.  `x` has cols elements, `y` rows.
 * int8-activation kernels quantize x per call (symmetric global absmax/127)
 * and return exact int32 weight dot scaled by row_scale*x_scale. */
void m2_matvec_fp32_scalar(const float* W, std::size_t rows, std::size_t cols,
                           const float* x, float* y) noexcept;
bool m2_avx2_available() noexcept;
void m2_matvec_fp32_avx2(const float* W, std::size_t rows, std::size_t cols,
                         const float* x, float* y) noexcept;
void m2_matvec_fp32weights_scalar(const M2QuantizedMatrix& m, const float* x,
                                  float* y) noexcept;

bool m2_sparse_matvec_int8act_scalar(const M2QuantizedMatrix& m, const float* x,
                                     float* y) noexcept;
bool m2_sparse_matvec_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                   float* y) noexcept;
bool m2_dense_packed2_int8act_scalar(const M2QuantizedMatrix& m, const float* x,
                                     float* y) noexcept;
bool m2_dense_packed2_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                   float* y) noexcept;
bool m2_int8_dense_int8act_scalar(const M2QuantizedMatrix& m, const float* x,
                                  float* y) noexcept;
bool m2_int8_dense_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                float* y) noexcept;

/* Quantize x exactly as the int8-activation kernels do (for tests). */
bool m2_quantize_x_int8(const float* x, std::size_t cols,
                        std::vector<std::int8_t>& xq, float& xscale) noexcept;

/* ---------------------------------------------------------------------------
 * C) Concrete radix / crit-bit cache prototype
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kM2KeyBits = 24u;
inline constexpr std::uint32_t kM2KeyLimit = 1u << kM2KeyBits;
inline constexpr std::size_t kM2LineBytes = 64u;

enum class M2CacheKind : std::uint8_t {
    BinaryDense = 0,
    Radix256Dense,
    Radix256Compact,
    Radix64Compact,
    Radix60Compact,
    CritBitCompact,
    CritBitPrefetch,
};

const char* m2_cache_kind_name(M2CacheKind kind) noexcept;

struct M2CacheStats {
    M2CacheKind kind{M2CacheKind::BinaryDense};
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

class M2Cache {
public:
    M2Cache();
    ~M2Cache();
    M2Cache(M2Cache&&) noexcept;
    M2Cache& operator=(M2Cache&&) noexcept;
    M2Cache(const M2Cache&) = delete;
    M2Cache& operator=(const M2Cache&) = delete;

    void clear();
    bool build(M2CacheKind kind, const std::vector<std::uint32_t>& keys);
    bool empty() const noexcept { return kind_ < 0; }
    bool lookup(std::uint32_t key, std::uint32_t* payload,
                std::vector<std::uint64_t>* line_addrs = nullptr,
                std::uint32_t* node_visits = nullptr) const noexcept;
    const M2CacheStats& stats() const noexcept { return stats_; }

private:
    struct Impl;
    Impl* impl_{nullptr};
    int kind_{-1};
    M2CacheStats stats_{};
};

} // namespace cyber::frontier::p2m2
