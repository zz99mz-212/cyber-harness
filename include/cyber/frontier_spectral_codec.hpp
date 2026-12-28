#pragma once

/* ============================================================================
 * Plan 31 Wave 12, lane P31-L12.5 (E12, CW_31_32, Appendix D.3 / O.3):
 * spectral/lattice codec primitives - KulischI128 Q32.32 exact accumulation,
 * wire-strict CodecByteReceipt, AVX2 Fast Walsh-Hadamard Transform with a
 * scalar twin, and a deterministic byte-rANS round-trip.
 *
 * Classical CPU arithmetic only. No quantum speedup is claimed.
 *
 *   KulischI128  an integer Q32.32 accumulator. Every addend is converted to
 *                an exact integer number of 2^-32 units and accumulated in
 *                __int128, so the sum is independent of order: two
 *                permutation orders differ by exactly 0 ULP. A float/double
 *                accumulation of the same terms is not order independent.
 *
 *   CodecByteReceipt  the only place a compression ratio is produced:
 *                wire_ratio() == raw_input_bytes / exact_wire_bytes, and
 *                exact_wire_bytes must equal the serialized buffer size with
 *                every header/payload/trailer byte accounted for. A receipt
 *                that does not add up is not wire-strict.
 *
 *   fwht_*       in-place Fast Walsh-Hadamard Transform (n a power of two).
 *                The AVX2 stage and the scalar stage perform the same
 *                add/sub butterflies in the same order, so their float
 *                results are bit-identical (add/sub are exactly rounded).
 *
 *   rans_*       byte-wise range Asymmetric Numeral Systems with a static
 *                frequency model carried in the wire header. The codec is
 *                lossless for any valid model; the model only changes size.
 * ========================================================================== */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cyber/capability.hpp"

namespace cyber::frontier {

/* ------------------------------------------------------------------------ */
/* KulischI128 - Q32.32 bit-exact accumulator                               */
/* ------------------------------------------------------------------------ */

#if !defined(__SIZEOF_INT128__)
#error "KulischI128 needs a 128-bit integer type (__int128)"
#endif

using I128 = __int128;
using U128 = unsigned __int128;

/* One ULP of the Q32.32 accumulator is exactly 2^-32. */
inline constexpr double kQ32_32Scale = 4294967296.0;

class KulischI128 {
public:
    void clear() noexcept { acc_ = 0; }

    /* Adds x rounded to the nearest exact Q32.32 integer. Returns false for a
     * non-finite x, an out-of-range magnitude, or 128-bit overflow. */
    bool add_q32_32(double x) noexcept;

    /* Adds the exact product of a and b after rounding each operand to Q16.16
     * (the Plan 31 D.3 formulation: Q16.16 x Q16.16 -> exact Q32.32). Returns
     * false for a non-finite/out-of-range operand or 128-bit overflow. */
    bool add_product_q16_16(double a, double b) noexcept;

    /* Overflow-checked addition of another accumulator. */
    bool add(const KulischI128& other) noexcept;

    I128 raw() const noexcept { return acc_; }
    double to_double() const noexcept {
        return static_cast<double>(acc_) / kQ32_32Scale;
    }

    /* |this - other| in ULP (units of 2^-32), saturated at uint64 max. */
    std::uint64_t abs_ulp_distance(const KulischI128& other) const noexcept;

    bool operator==(const KulischI128&) const = default;

private:
    I128 acc_{0};
};

/* Exact dot product of Q16.16-rounded operands, accumulated order-free. */
KulischI128 kulisch_dot_q16_16(const double* a, const double* b, std::size_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* CodecByteReceipt - wire-strict byte accounting                            */
/* ------------------------------------------------------------------------ */

struct CodecByteReceipt {
    std::uint64_t raw_input_bytes = 0;
    std::uint64_t header_bytes = 0;
    std::uint64_t payload_bytes = 0;
    std::uint64_t trailer_bytes = 0;
    std::uint64_t exact_wire_bytes = 0; /* MUST equal the serialized buffer size */

    std::uint64_t accounted_bytes() const noexcept {
        return header_bytes + payload_bytes + trailer_bytes;
    }

    /* Every wire byte is attributed to a region and the regions equal the
     * serialized size. Zero-length wires are never strict. */
    bool wire_strict() const noexcept {
        return exact_wire_bytes > 0 && accounted_bytes() == exact_wire_bytes;
    }

    /* The one ratio: exactly raw_input_bytes / exact_wire_bytes. */
    double wire_ratio() const noexcept {
        return exact_wire_bytes > 0
                   ? static_cast<double>(raw_input_bytes) /
                         static_cast<double>(exact_wire_bytes)
                   : 0.0;
    }

    bool operator==(const CodecByteReceipt&) const = default;
};

/* ------------------------------------------------------------------------ */
/* FWHT - AVX2 and scalar twins                                              */
/* ------------------------------------------------------------------------ */

bool fwht_is_power_of_two(std::size_t n) noexcept;

/* Compile-time AVX2 availability of this translation unit. */
bool fwht_avx2_available() noexcept;

/* In-place unnormalised Hadamard transform: H x, H = H^T, H^2 = n I.
 * `n` must be a power of two (n <= 1 is a no-op). */
void fwht_scalar(float* x, std::size_t n) noexcept;

/* AVX2 twin. Requires n a power of two and a multiple of 8; returns false
 * otherwise (or when AVX2 is not compiled in), leaving x untouched. */
bool fwht_avx2(float* x, std::size_t n) noexcept;

/* Dispatch helper: uses the AVX2 twin when `use_avx2` and it is available,
 * otherwise the scalar twin. */
void fwht_inplace(float* x, std::size_t n, bool use_avx2 = true) noexcept;

/* max_i |a_i - b_i| (0 when the two transforms are bit-identical). */
double fwht_max_abs_diff(const float* a, const float* b, std::size_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* FFT - mixed-radix radix-4/2 SoA complex transform (T1, Plan 37)           */
/* ------------------------------------------------------------------------ */

/* Runtime dispatch counters (ADR-0004: CPUID at runtime, never #ifdef). */
struct FftDispatchCounters {
    std::uint64_t avx2_calls = 0;
    std::uint64_t scalar_calls = 0;
};

FftDispatchCounters fft_dispatch_counters() noexcept;
void fft_reset_dispatch_counters() noexcept;

/* In-place unnormalised complex FFT in split (SoA) layout:
 *     forward:  X[k] = sum_j x[j] e^{-2 pi i j k / n}
 *     inverse:  X[k] = sum_j x[j] e^{+2 pi i j k / n}   (caller divides by n)
 *
 * Mixed-radix decimation-in-time after binary bit-reversal: radix-4 stages
 * (two fused radix-2 spans) and one radix-2 stage when log2(n) is odd. This is
 * the even-radix sibling of split-radix; the split-radix 2/4/8 L-shaped
 * butterflies are not implemented here (documented, not claimed).
 *
 * `n` must be a power of two and re/im non-null; otherwise returns false
 * leaving the buffers untouched. The AVX2 twin performs the identical
 * arithmetic sequence (mul/add only, no FMA contraction), so its output is
 * bit-identical to the scalar twin. Deterministic. */
bool fft_soa(float* re, float* im, std::size_t n, bool inverse = false) noexcept;

/* Scalar-only twin of fft_soa (forces the scalar path). */
bool fft_soa_scalar(float* re, float* im, std::size_t n, bool inverse = false) noexcept;

/* max_k |FFT(x)[k] - DFT(x)[k]| against a double-precision O(n^2) oracle,
 * using the scalar twin. Returns 0 for n == 0 and quiet NaN when n is not a
 * power of two or a pointer is null. */
double fft_max_abs_error_vs_dft(const float* re, const float* im, std::size_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* Deterministic byte-rANS                                                   */
/* ------------------------------------------------------------------------ */

struct RansModel {
    static constexpr std::uint32_t kScaleBits = 12;
    static constexpr std::uint32_t kTotal = 1u << kScaleBits;

    std::array<std::uint16_t, 256> freq{};
    std::array<std::uint32_t, 256> cumulative{};

    bool valid() const noexcept;

    /* Rebuilds `cumulative` from `freq`; false unless sum(freq) == kTotal. */
    bool rebuild_cumulative() noexcept;
};

/* Normalises the byte histogram to kTotal. Every present symbol keeps at
 * least one count; absent symbols keep 0. For n == 0 a uniform model is
 * returned. The result is deterministic and always valid. */
RansModel build_rans_model(const std::uint8_t* data, std::size_t n) noexcept;

struct RansEncoded {
    std::vector<std::uint8_t> wire;
    CodecByteReceipt receipt;
    bool ok = false;
};

/*
 * Wire layout (little-endian scalars):
 *   [0..4)   magic "CRNS"
 *   [4]      version = 1
 *   [5]      scale_bits = 12
 *   [6..14)  raw_size (u64)
 *   [14..526) 256 x u16 frequency table
 *   [526..530) FNV-1a 32 of the raw input
 *   [530..)  rANS payload
 * The 530-byte header is counted in the receipt; a ratio that ignored it
 * would not be wire-strict.
 */
inline constexpr std::uint32_t kRansHeaderBytes =
    4 + 1 + 1 + 8 + 256 * 2 + 4; /* = 530 */

RansEncoded rans_encode(const std::uint8_t* data, std::size_t n,
                        const RansModel& model);

/* Decodes exactly `raw_size` bytes and verifies magic, version, scale, model,
 * checksum and that the whole payload was consumed. */
bool rans_decode(const std::uint8_t* wire, std::size_t wire_size,
                 std::uint8_t* out, std::size_t raw_size,
                 const RansModel& model);

/* FNV-1a 32-bit (the wire checksum). */
std::uint32_t fnv1a32(const std::uint8_t* data, std::size_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* Leech-24 lattice vector quantizer                                        */
/* ------------------------------------------------------------------------ */

/*
 * Integer model of the Leech lattice (Conway-Sloane / Wilson):
 *
 *   x in Z^24 belongs to sqrt(8)*Lambda_24 iff there is m in {0,1}, a Golay
 *   codeword c in G_24 and z in Z^24 with
 *
 *       x_i = m + 2*c_i + 4*z_i        and        sum_i z_i = m (mod 2).
 *
 * Dividing by sqrt(8) gives the even unimodular Leech lattice (minimum
 * squared norm 4; the integer model has minimum squared norm 32). All of
 * this is exact integer arithmetic - no quantum speedup is claimed.
 */

inline constexpr std::size_t kLeech24Dim = 24;
inline constexpr std::uint32_t kGolay24Codewords = 4096;

/* 12-bit message -> 24-bit extended Golay codeword G_24 = [I_12 | B]. The
 * code is linear, doubly even and has minimum Hamming distance 8. */
std::uint32_t golay24_encode(std::uint32_t message12) noexcept;
bool golay24_is_codeword(std::uint32_t codeword24) noexcept;

/* Membership in sqrt(8)*Lambda_24. Optionally reports the parity class m and
 * the 12-bit Golay message index. */
bool leech24_is_lattice_point(const std::int32_t x[24],
                              std::uint8_t* m_out = nullptr,
                              std::uint16_t* golay_index_out = nullptr) noexcept;

/* Exact minimum squared norm of the integer model (32). */
std::uint32_t leech24_minimum_squared_norm() noexcept;

struct Leech24Quantized {
    bool ok = false;
    std::uint8_t m = 0;
    std::uint16_t golay_index = 0;
    std::array<std::int32_t, 24> z{};
    std::array<std::int32_t, 24> point{};   /* integer Leech coordinates */
    std::array<double, 24> reconstructed{}; /* point / sqrt(8) */
    double squared_error = 0.0;
    std::string nodata; /* typed absence when !ok */
};

/*
 * Exact nearest-point search over sqrt(8)*Lambda_24: all 8192 parity/Golay
 * classes are examined, with closed-form integer rounding inside each class.
 * The result is bounded to max_radius; a nearest point farther away is a
 * typed absence, never a pass. Deterministic tie-break:
 * (squared_error, m, golay_index).
 */
Leech24Quantized leech24_quantize(const double target[24], double max_radius) noexcept;

/* Reduced 8-D analog of the same construction using the [8,4,4] extended
 * Hamming code. The structured encoder is compared against a scalar
 * brute-force box search; their agreement is the oracle. */
struct Leech8OracleReport {
    bool ok = false;
    bool structured_matches_bruteforce = false;
    double structured_squared_error = 0.0;
    double bruteforce_squared_error = 0.0;
    std::uint64_t bruteforce_candidates = 0;
    std::string nodata;
};

Leech8OracleReport leech8_bruteforce_oracle(const double target[8],
                                            double max_radius) noexcept;

/* ------------------------------------------------------------------------ */
/* Contractive Cayley RevDEQ codec                                          */
/* ------------------------------------------------------------------------ */

/* Cayley multiplier m_j = (1 - omega*d_j) / (1 + omega*d_j). For omega > 0
 * and d_j > 0 every |m_j| < 1 strictly. */
bool revdeq_cayley_multipliers(double omega, const double* d, std::size_t n,
                              double* m_out) noexcept;

struct RevDeqCertificate {
    bool passed = false;
    double spectral_radius = 1.0;    /* max_j |m_j| */
    double contraction_margin = 0.0; /* 1 - spectral_radius */
    double residual = 0.0;           /* max_j |F(x)_j - x_j| */
    double a_priori_error = 0.0;     /* rho^k / (1-rho) * ||x_1 - x_0|| */
    std::uint32_t iterations = 0;
    std::string nodata; /* typed absence when !passed */
};

/* |m_j| < 1 for every j, finite, with strict margin > tolerance. */
RevDeqCertificate revdeq_certify_contractive(const double* m, std::size_t n,
                                             double tolerance = 1e-9) noexcept;

struct RevDeqSolution {
    std::vector<double> x;
    RevDeqCertificate certificate;
};

/* Fixed-point iteration x_{k+1} = m (.) x_k + b under the contraction
 * certificate. Stops on max_j |x_{k+1}-x_k| <= tolerance. */
RevDeqSolution revdeq_fixed_point(const double* m, const double* b,
                                  const double* x0, std::size_t n,
                                  std::uint32_t max_iterations,
                                  double tolerance = 1e-12) noexcept;

/* Exact algebraic inverse of F(x) = m (.) x + b: x = (y - b) / m. On a fixed
 * point y = F(y) this returns y exactly (up to floating-point division). */
bool revdeq_inverse_on_fixed_point(const double* m, const double* b,
                                  const double* y, double* x_out,
                                  std::size_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* Raw SYS_io_uring_* NVMe slab reader                                       */
/* ------------------------------------------------------------------------ */

enum class SlabReadBackend : std::uint8_t { None = 0, IoUring = 1, Preadv = 2 };

struct SlabReadResult {
    bool ok = false;
    std::size_t bytes_read = 0;
    SlabReadBackend backend = SlabReadBackend::None;
    std::string nodata; /* typed absence, empty on a full read */
};

/*
 * Single-slot io_uring ring built from raw SYS_io_uring_setup / _enter
 * syscalls (no liburing). On Linux it submits IORING_OP_READV; if the kernel
 * lacks io_uring or seccomp blocks it, reads fall back to preadv and
 * io_uring_nodata() reports the typed reason. Never a silent no-op.
 */
class NvmeSlabReader {
public:
    explicit NvmeSlabReader(int fd) noexcept;
    ~NvmeSlabReader();
    NvmeSlabReader(const NvmeSlabReader&) = delete;
    NvmeSlabReader& operator=(const NvmeSlabReader&) = delete;
    NvmeSlabReader(NvmeSlabReader&& other) noexcept;
    NvmeSlabReader& operator=(NvmeSlabReader&& other) noexcept;

    bool valid() const noexcept;
    int fd() const noexcept;
    SlabReadBackend backend() const noexcept;
    /* Empty when io_uring is live; otherwise e.g.
     * "NODATA:io_uring-unavailable:EPERM" or "NODATA:platform-feature-absent". */
    std::string io_uring_nodata() const;

    SlabReadResult read(std::uint64_t offset, void* dst, std::size_t bytes) noexcept;

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

/* ------------------------------------------------------------------------ */
/* Self-check + registration hooks                                          */
/* ------------------------------------------------------------------------ */

/* Runs a fixed FWHT parity check and a fixed rANS round-trip in this process.
 * Returns true only when both ran and agreed (a CallPath-style probe). */
bool spectral_codec_self_check(double* fwht_abs_diff = nullptr) noexcept;

/*
 * Plan 24 capability registration hook. An integrator calls
 * register_spectral_codec_capability(registry); this lane may not edit
 * build_default_registry(). NoData until a shipped call path exists.
 */
inline cyber::capability::Capability spectral_codec_capability() {
    cyber::capability::Capability cap;
    cap.id = "cognitive.frontier.spectral_codec";
    cap.entry_point = "cyber::frontier::KulischI128";
    cap.production_binary = "NODATA:no-shipped-call-path";
    cap.telemetry = "frontier.codec.wire_ratio";
    cap.test_ids = {"test_frontier_qile_codec"};
    cap.state = cyber::capability::CapState::NoData;
    cap.probe = cyber::capability::ProbeKind::CallPath;
    cap.nodata_reason = "NODATA:not-wired-in-shipped-binary";
    return cap;
}

inline void register_spectral_codec_capability(cyber::capability::CapabilityRegistry& registry) {
    registry.add(spectral_codec_capability());
}

} // namespace cyber::frontier
