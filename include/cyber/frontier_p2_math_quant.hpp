#pragma once

/* ============================================================================
 * Next-gen Phase-2 (P2-M1) frontier classical math / quantization R&D module.
 *
 * Classical CPU arithmetic only.  No quantum state, quantum hardware,
 * physical time-crystal or quantum speedup is claimed.  This module is new
 * R&D and is not wired into production inference paths.
 *
 * Three mechanism families, all with honest byte/line accounting:
 *
 *  A) RADIX / BASE-60 CACHES AND TRIES
 *     - dense binary (16 B node, 24 fixed levels),
 *     - dense radix-60 (256 B node, base-60 digits),
 *     - dense radix-64 (260 B node, 6-bit digits),
 *     - bitmap-sparse radix-16 / radix-60 / radix-64 / radix-256 nodes
 *       (bitmap + rank-packed child pool),
 *     - hybrid radix partition [256, 16, 16, 16, 16],
 *     - path-compressed crit-bit binary trie.
 *     Every lookup can emit the exact cache-line addresses actually read and
 *     the exact number of nodes visited; build stats report node array bytes
 *     plus child-pool bytes (no hidden accounting).
 *     Base-60 sparse arithmetic kernel: exact weighted sum via base-60 digit
 *     planes using the reciprocal-multiply divmod60 of plan13_base60, with a
 *     plain uint64 reference.
 *
 *  B) TERNARY / TWN QUANTIZATION VARIANTS
 *     - standard TWN per-tensor / per-row / per-group scaling,
 *     - calibration-aware (alpha grid + least-squares scale) per-row and
 *       per-group variants,
 *     - sparse ternary (target density) variant,
 *     - int8 per-row / per-group symmetric controls,
 *     - packed 2-bit codec and ternary-native matvec kernels:
 *         * fp32-x ternary reference (scalar / AVX2),
 *         * int8-activation ternary kernel (bias-corrected maddubs, scalar
 *           twin bit-identical to AVX2),
 *         * packed-2-bit decoded int8-activation kernel (scalar + AVX2),
 *         * sparse/row fp32 fallback hybrid selector and matvec.
 *     All int8-activation integer accumulations are exact int32; scalar and
 *     AVX2 float outputs are bit-identical by construction.
 *
 *  C) FLOQUET MONODROMY WATCHDOG VARIANTS
 *     - static sign-alternation / norm-growth baseline (N7 control),
 *     - spectral watchdog (DFT peak concentration + log-norm regression
 *       slope + non-decay gating),
 *     - hybrid spectral+growth watchdog (spectral flip/oscillation plus
 *       regression-slope instability).
 *     Zero heap allocation on push; typed NODATA classification for invalid
 *     config and non-finite inputs.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier::p2 {

/* ---------------------------------------------------------------------------
 * A) Radix / base-60 tries
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kTrieKeyBits = 24u;
inline constexpr std::uint32_t kTrieKeyLimit = 1u << kTrieKeyBits;
inline constexpr std::uint32_t kNoChild = 0xFFFFFFFFu;
inline constexpr std::size_t kTrieLineBytes = 64u;

enum class RadixKind : std::uint8_t {
    BinaryDense = 0,
    Radix60Dense,
    Radix64Dense,
    Radix16Bitmap,
    Radix60Bitmap,
    Radix64Bitmap,
    Radix256Bitmap,
    Hybrid256_16,
    CritBitBinary,
};

const char* radix_kind_name(RadixKind kind) noexcept;

struct RadixTrieStats {
    RadixKind kind{RadixKind::BinaryDense};
    std::size_t keys{0};
    std::size_t nodes{0};
    std::size_t max_depth{0};
    std::size_t node_struct_bytes{0};
    std::size_t node_array_bytes{0};
    std::size_t pool_entries{0};
    std::size_t pool_bytes{0};
    std::size_t total_bytes{0};
};

class P2RadixTrie {
public:
    P2RadixTrie();
    ~P2RadixTrie();
    P2RadixTrie(P2RadixTrie&&) noexcept;
    P2RadixTrie& operator=(P2RadixTrie&&) noexcept;
    P2RadixTrie(const P2RadixTrie&) = delete;
    P2RadixTrie& operator=(const P2RadixTrie&) = delete;

    void clear();
    /* Keys must be < 2^24 and unique; payload emitted is the insertion index.
     * Returns false on invalid key/duplicate. */
    bool build(RadixKind kind, const std::vector<std::uint32_t>& keys);
    bool empty() const noexcept { return kind_ < 0; }

    /* When line_addrs is non-null, appends the aligned 64-B addresses of every
     * cache line actually read while traversing.  node_visits receives the
     * number of trie nodes visited. */
    bool lookup(std::uint32_t key, std::uint32_t* payload,
                std::vector<std::uint64_t>* line_addrs = nullptr,
                std::uint32_t* node_visits = nullptr) const noexcept;

    const RadixTrieStats& stats() const noexcept { return stats_; }

private:
    struct Impl;
    Impl* impl_{nullptr};
    int kind_{-1};
    RadixTrieStats stats_{};
};

/* Exact base-60 sparse weighted sum via base-60 digit planes.  Each entry has
 * value < 60^5; dense_weights has at least max(index)+1 elements. */
struct Base60SparseEntry {
    std::uint32_t index{0};
    std::uint32_t value{0};
};

struct Base60SparseResult {
    std::uint64_t sum{0};
    bool overflow{false};
};

/* Base-60 digit-plane accumulation using reciprocal divmod60. */
Base60SparseResult base60_sparse_weighted_sum(
    const std::vector<Base60SparseEntry>& entries,
    const std::vector<std::uint32_t>& dense_weights) noexcept;
/* Plain uint64 reference control. */
Base60SparseResult base60_sparse_weighted_sum_u64ref(
    const std::vector<Base60SparseEntry>& entries,
    const std::vector<std::uint32_t>& dense_weights) noexcept;

/* ---------------------------------------------------------------------------
 * B) Ternary / TWN quantization variants and ternary-native kernels
 * ------------------------------------------------------------------------- */
enum class P2QuantScheme : std::uint8_t {
    TernaryPerTensorStd = 0,
    TernaryPerRowStd,
    TernaryPerGroupStd,
    TernaryPerRowCalib,
    TernaryPerGroupCalib,
    TernarySparseRow,
    Int8PerRow,
    Int8PerGroup,
};

const char* p2_quant_scheme_name(P2QuantScheme scheme) noexcept;

struct P2QuantMatrix {
    std::size_t rows{0};
    std::size_t cols{0};
    std::size_t group_size{0};
    P2QuantScheme scheme{P2QuantScheme::TernaryPerRowStd};
    double alpha_used{0.0};
    double density_used{0.0};
    /* Row-major int8 q: ternary in {-1,0,+1}; int8 in [-127,127]. */
    std::vector<std::int8_t> q;
    /* Scales: rows entries for per-row/per-tensor, rows*groups for per-group. */
    std::vector<float> scales;
    /* 2-bit packed trits, four per byte (code 0=>-1, 1=>0, 2=>+1, 3 invalid);
     * row-major, each row padded to a byte boundary. */
    std::vector<std::uint8_t> packed2;
    /* Sum of q over each (row, group) for bias-corrected int8 kernels. */
    std::vector<std::int32_t> group_wsum;
    std::size_t groups_per_row{0};
    bool ternary() const noexcept {
        return scheme != P2QuantScheme::Int8PerRow &&
               scheme != P2QuantScheme::Int8PerGroup;
    }
    std::size_t weight_bytes() const noexcept {
        return packed2.size() + scales.size() * sizeof(float) +
               (ternary() ? 0u : q.size() * sizeof(std::int8_t));
    }
    std::size_t equivalent_fp32_bytes() const noexcept {
        return rows * cols * sizeof(float);
    }
    std::size_t q_scale_bytes() const noexcept { return q.size(); }
};

/* Quantize row-major fp32 W[rows*cols].  Returns false on invalid shape or
 * non-finite inputs.  For calib schemes alpha is the grid maximum; the search
 * grid is 0.20..alpha in 0.05 steps with exact least-squares scales.  For
 * sparse scheme, density in (0,1] keeps the top |density| fraction of weights
 * by magnitude (ties deterministic row-major). */
bool p2_quantize(const float* W, std::size_t rows, std::size_t cols,
                 P2QuantScheme scheme, std::size_t group_size, double alpha,
                 double density, P2QuantMatrix& out);

void p2_dequantize(const P2QuantMatrix& m, std::vector<float>& out);

/* Build/verify 2-bit trit packing from q (ternary only). */
bool p2_pack_trits(const P2QuantMatrix& m, std::vector<std::uint8_t>& out);
bool p2_trits_roundtrip(const P2QuantMatrix& m) noexcept;

/* Scalar fp32 matvec on row-major W. */
void p2_matvec_fp32_scalar(const float* W, std::size_t rows, std::size_t cols,
                           const float* x, float* y) noexcept;
bool p2_avx2_available() noexcept;
void p2_matvec_fp32_avx2(const float* W, std::size_t rows, std::size_t cols,
                         const float* x, float* y) noexcept;

/* fp32-x ternary/int8 scalar matvec (uses dequantized weights; exact order). */
void p2_matvec_fp32weights_scalar(const P2QuantMatrix& m, const float* x,
                                  float* y) noexcept;

/* Integer-activation kernels: quantize x to int8 (symmetric global absmax
 * scale) and compute exact int32 dots.  Scalar and AVX2 outputs are
 * bit-identical (same integer sums and same group-order float scaling). */
void p2_matvec_int8act_scalar(const P2QuantMatrix& m, const float* x,
                              float* y) noexcept;
void p2_matvec_int8act_avx2(const P2QuantMatrix& m, const float* x,
                            float* y) noexcept;
void p2_matvec_packed2_int8act_scalar(const P2QuantMatrix& m, const float* x,
                                      float* y) noexcept;
void p2_matvec_packed2_int8act_avx2(const P2QuantMatrix& m, const float* x,
                                    float* y) noexcept;

/* Sparse/row fp32 fallback hybrid: rows with the highest ternary row relative
 * squared error (top fallback_fraction) keep their fp32 weights. */
struct P2HybridMatrix {
    P2QuantMatrix ternary;
    std::vector<std::uint8_t> fp32_row;
    std::vector<float> fp32_data;
    std::size_t rows{0};
    std::size_t cols{0};
    std::size_t bytes() const noexcept {
        return ternary.weight_bytes() +
               fp32_row.size() * sizeof(std::uint8_t) +
               fp32_data.size() * sizeof(float);
    }
};

bool p2_quantize_hybrid(const float* W, std::size_t rows, std::size_t cols,
                        P2QuantScheme scheme, std::size_t group_size,
                        double alpha, double fallback_fraction,
                        P2HybridMatrix& out);
void p2_hybrid_matvec_scalar(const P2HybridMatrix& h, const float* x,
                             float* y) noexcept;
void p2_hybrid_matvec_avx2(const P2HybridMatrix& h, const float* x,
                           float* y) noexcept;

/* Row-level reconstruction diagnostics. */
double p2_relative_l2_error(const P2QuantMatrix& m, const float* W) noexcept;
double p2_relative_l2_error_hybrid(const P2HybridMatrix& h,
                                   const float* W) noexcept;

/* ---------------------------------------------------------------------------
 * C) Floquet monodromy watchdog variants
 * ------------------------------------------------------------------------- */
inline constexpr std::size_t kP2WatchMaxDim = 16u;
inline constexpr std::size_t kP2WatchMaxWindow = 64u;

enum class P2WatchClass : std::uint8_t {
    Benign = 0,
    FlipCycle,
    Oscillation,
    Instability,
    InvalidConfig,
    NonFiniteInput,
    InsufficientData,
};

const char* p2_watch_class_name(P2WatchClass cls) noexcept;

struct P2WatchOptions {
    std::size_t dim{2};
    std::size_t window{36};
    std::uint32_t consec_required{2};
    /* Regression slope per step threshold for instability: ln(1.05). */
    double slope_threshold{0.04879016416943201};
    double growth_ratio_threshold{1.5};
    double sign_flip_threshold{0.8};
    /* DFT peak energy fraction among non-DC bins. */
    double spectral_concentration{0.35};
    /* Slopes above this are "not decaying" (damped maps trip nothing). */
    double nondecay_slope_floor{-0.02};
    double min_signal_norm{1e-9};
};

struct P2WatchVerdict {
    P2WatchClass cls{P2WatchClass::InsufficientData};
    bool trip{false};
    std::uint32_t period{0};
    double score{0.0};
    double growth_ratio{0.0};
    double slope{0.0};
    double spectral_concentration{0.0};
    std::size_t consec_hits{0};
    bool nan_rejected{false};
    const char* reason{"NODATA:watch-warmup"};
};

/* Shared neutral-buffer implementation for all three watchdog variants. */
class P2Watchdog {
public:
    enum class Variant : std::uint8_t { Static = 0, Spectral, Hybrid };
    P2Watchdog(Variant variant, P2WatchOptions options) noexcept;
    void reset() noexcept;
    bool config_valid() const noexcept { return valid_; }
    std::size_t sample_count() const noexcept { return count_; }
    std::size_t consec_hits() const noexcept { return consec_hits_; }
    P2WatchVerdict push(const double* state, std::size_t dim) noexcept;
    P2WatchVerdict push_pair(double x0, double x1) noexcept;

private:
    P2WatchVerdict classify_() const noexcept;
    P2WatchVerdict classify_static_() const noexcept;
    P2WatchVerdict classify_spectral_(bool hybrid) const noexcept;

    Variant variant_{Variant::Static};
    P2WatchOptions opt_{};
    bool valid_{false};
    std::array<std::array<double, kP2WatchMaxDim>, kP2WatchMaxWindow> ring_{};
    std::size_t head_{0};
    std::size_t count_{0};
    std::size_t consec_hits_{0};
    bool tripped_{false};
};

} // namespace cyber::frontier::p2
