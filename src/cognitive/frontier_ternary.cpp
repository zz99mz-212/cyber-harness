// Frontier balanced-ternary matvec and 2-bit codec. See
// include/cyber/frontier_ternary.hpp for the operator and parity argument.

#include "cyber/frontier_ternary.hpp"

#include "cyber/cognitive.hpp"

#include <atomic>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace cyber::frontier {

namespace {

std::atomic<std::uint64_t> g_ternary_avx2_calls{0};
std::atomic<std::uint64_t> g_ternary_scalar_calls{0};
std::atomic<std::uint64_t> g_ternary_fallback_calls{0};

bool ternary_trit_valid(std::int8_t v) noexcept {
    return v >= -1 && v <= 1;
}

bool ternary_shape_mul_overflow(std::size_t rows, std::size_t cols,
                                std::size_t& count) noexcept {
    if (rows == 0 || cols == 0) return false;
    if (rows > std::numeric_limits<std::size_t>::max() / cols) return true;
    count = rows * cols;
    if (count > std::numeric_limits<std::size_t>::max() / 2u) return true;
    return false;
}

TernaryStatus ternary_finish_scalar_check(const TernaryMatrix& m, const float* x,
                                          const float* y) noexcept {
    if (x == nullptr || y == nullptr) return TernaryStatus::NullBuffer;
    const TernaryStatus valid = ternary_validate(m);
    if (valid != TernaryStatus::Ok) return valid;
    const std::size_t count = m.cols;
    for (std::size_t i = 0; i < count; ++i) {
        if (!std::isfinite(x[i])) return TernaryStatus::NonFinite;
    }
    return TernaryStatus::Ok;
}

} // namespace

const char* ternary_status_name(TernaryStatus status) noexcept {
    switch (status) {
        case TernaryStatus::Ok: return "OK";
        case TernaryStatus::NullBuffer: return "NODATA:null-buffer";
        case TernaryStatus::EmptyInput: return "NODATA:empty-input";
        case TernaryStatus::InvalidShape: return "NODATA:invalid-shape";
        case TernaryStatus::InvalidTolerance: return "NODATA:invalid-alpha";
        case TernaryStatus::NonFinite: return "NODATA:non-finite";
        case TernaryStatus::ValueOutOfRange: return "NODATA:value-out-of-range";
        case TernaryStatus::BufferTooSmall: return "NODATA:buffer-too-small";
        case TernaryStatus::Avx2Unavailable: return "NODATA:avx2-unavailable";
        case TernaryStatus::InvalidPacked: return "NODATA:invalid-packed";
        case TernaryStatus::Overflow: return "NODATA:overflow";
    }
    return "NODATA:unknown";
}

TernaryDispatchCounters ternary_dispatch_counters() noexcept {
    return TernaryDispatchCounters{
        g_ternary_avx2_calls.load(std::memory_order_relaxed),
        g_ternary_scalar_calls.load(std::memory_order_relaxed),
        g_ternary_fallback_calls.load(std::memory_order_relaxed),
    };
}

void ternary_reset_dispatch_counters() noexcept {
    g_ternary_avx2_calls.store(0, std::memory_order_relaxed);
    g_ternary_scalar_calls.store(0, std::memory_order_relaxed);
    g_ternary_fallback_calls.store(0, std::memory_order_relaxed);
}

bool ternary_avx2_available() noexcept {
#if defined(__x86_64__) || defined(__i386__)
    return cyber::cognitive::avx2_attested();
#else
    return false;
#endif
}

TernaryStatus ternary_validate(const TernaryMatrix& m) noexcept {
    if (m.rows == 0 || m.cols == 0) return TernaryStatus::InvalidShape;
    std::size_t count = 0;
    if (ternary_shape_mul_overflow(m.rows, m.cols, count)) {
        return TernaryStatus::Overflow;
    }
    if (m.data.size() != count) return TernaryStatus::InvalidShape;
    if (m.row_scale.size() != m.rows) return TernaryStatus::InvalidShape;
    for (std::size_t i = 0; i < count; ++i) {
        if (!ternary_trit_valid(m.data[i])) return TernaryStatus::ValueOutOfRange;
    }
    for (float s : m.row_scale) {
        if (!std::isfinite(s)) return TernaryStatus::NonFinite;
    }
    return TernaryStatus::Ok;
}

TernaryStatus ternary_from_row_major_int8(std::size_t rows, std::size_t cols,
                                         const std::int8_t* row_major,
                                         TernaryMatrix& out) {
    if (rows == 0 || cols == 0) return TernaryStatus::InvalidShape;
    if (row_major == nullptr) return TernaryStatus::NullBuffer;
    std::size_t count = 0;
    if (ternary_shape_mul_overflow(rows, cols, count)) {
        return TernaryStatus::Overflow;
    }
    for (std::size_t i = 0; i < count; ++i) {
        if (!ternary_trit_valid(row_major[i])) {
            return TernaryStatus::ValueOutOfRange;
        }
    }
    TernaryMatrix m;
    m.rows = rows;
    m.cols = cols;
    m.data.resize(count);
    m.row_scale.assign(rows, 1.0f);
    for (std::size_t r = 0; r < rows; ++r) {
        for (std::size_t c = 0; c < cols; ++c) {
            m.data[c * rows + r] = row_major[r * cols + c];
        }
    }
    out = std::move(m);
    return TernaryStatus::Ok;
}

TernaryStatus ternary_quantize_row_major(const float* row_major,
                                         std::size_t rows, std::size_t cols,
                                         double alpha, TernaryMatrix& out) {
    if (rows == 0 || cols == 0) return TernaryStatus::InvalidShape;
    if (row_major == nullptr) return TernaryStatus::NullBuffer;
    if (!std::isfinite(alpha) || !(alpha > 0.0)) {
        return TernaryStatus::InvalidTolerance;
    }
    std::size_t count = 0;
    if (ternary_shape_mul_overflow(rows, cols, count)) {
        return TernaryStatus::Overflow;
    }
    for (std::size_t i = 0; i < count; ++i) {
        if (!std::isfinite(row_major[i])) return TernaryStatus::NonFinite;
    }
    TernaryMatrix m;
    m.rows = rows;
    m.cols = cols;
    m.data.assign(count, 0);
    m.row_scale.assign(rows, 0.0f);
    for (std::size_t r = 0; r < rows; ++r) {
        double abs_sum = 0.0;
        for (std::size_t c = 0; c < cols; ++c) {
            abs_sum += std::fabs(static_cast<double>(row_major[r * cols + c]));
        }
        const double delta = alpha * abs_sum / static_cast<double>(cols);
        m.row_scale[r] = static_cast<float>(delta);
        if (!(delta > 0.0)) continue;
        for (std::size_t c = 0; c < cols; ++c) {
            const double v = static_cast<double>(row_major[r * cols + c]);
            std::int8_t trit = 0;
            if (v > delta) trit = 1;
            else if (v < -delta) trit = -1;
            m.data[c * rows + r] = trit;
        }
    }
    out = std::move(m);
    return TernaryStatus::Ok;
}

TernaryStatus ternary_matvec_scalar(const TernaryMatrix& m, const float* x,
                                   float* y) noexcept {
    const TernaryStatus st = ternary_finish_scalar_check(m, x, y);
    if (st != TernaryStatus::Ok) return st;
    const std::size_t rows = m.rows;
    const std::size_t cols = m.cols;
    for (std::size_t r = 0; r < rows; ++r) {
        float acc = 0.0f;
        for (std::size_t c = 0; c < cols; ++c) {
            const float w = static_cast<float>(m.data[c * rows + r]);
            const float term = w * x[c];
            acc = acc + term;
        }
        y[r] = m.row_scale[r] * acc;
    }
    g_ternary_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return TernaryStatus::Ok;
}

#if defined(__x86_64__) || defined(__i386__)
__attribute__((target("avx2")))
static void ternary_matvec_avx2_kernel(const TernaryMatrix& m, const float* x,
                                      float* y) noexcept {
    const std::size_t rows = m.rows;
    const std::size_t cols = m.cols;
    const std::int8_t* data = m.data.data();
    const float* scale = m.row_scale.data();
    std::size_t r = 0;
    for (; r + 8 <= rows; r += 8) {
        __m256 acc = _mm256_setzero_ps();
        for (std::size_t c = 0; c < cols; ++c) {
            const std::int8_t* col = data + c * rows + r;
            const __m128i packed8 =
                _mm_loadl_epi64(reinterpret_cast<const __m128i*>(col));
            const __m256i wi = _mm256_cvtepi8_epi32(packed8);
            const __m256 wf = _mm256_cvtepi32_ps(wi);
            const __m256 xv = _mm256_set1_ps(x[c]);
            const __m256 term = _mm256_mul_ps(wf, xv);
            acc = _mm256_add_ps(acc, term);
        }
        const __m256 sc = _mm256_loadu_ps(scale + r);
        const __m256 scaled = _mm256_mul_ps(sc, acc);
        _mm256_storeu_ps(y + r, scaled);
    }
    for (; r < rows; ++r) {
        float acc = 0.0f;
        for (std::size_t c = 0; c < cols; ++c) {
            const float w = static_cast<float>(data[c * rows + r]);
            const float term = w * x[c];
            acc = acc + term;
        }
        y[r] = scale[r] * acc;
    }
}
#endif

TernaryStatus ternary_matvec_avx2(const TernaryMatrix& m, const float* x,
                                 float* y) noexcept {
    const TernaryStatus st = ternary_finish_scalar_check(m, x, y);
    if (st != TernaryStatus::Ok) return st;
#if defined(__x86_64__) || defined(__i386__)
    if (!ternary_avx2_available()) return TernaryStatus::Avx2Unavailable;
    ternary_matvec_avx2_kernel(m, x, y);
    g_ternary_avx2_calls.fetch_add(1, std::memory_order_relaxed);
    return TernaryStatus::Ok;
#else
    return TernaryStatus::Avx2Unavailable;
#endif
}

TernaryStatus ternary_matvec(const TernaryMatrix& m, const float* x, float* y,
                             bool use_avx2) {
    const TernaryStatus st = ternary_finish_scalar_check(m, x, y);
    if (st != TernaryStatus::Ok) return st;
#if defined(__x86_64__) || defined(__i386__)
    if (use_avx2 && ternary_avx2_available()) {
        ternary_matvec_avx2_kernel(m, x, y);
        g_ternary_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        return TernaryStatus::Ok;
    }
    if (use_avx2) {
        g_ternary_fallback_calls.fetch_add(1, std::memory_order_relaxed);
    }
#endif
    g_ternary_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    for (std::size_t r = 0; r < m.rows; ++r) {
        float acc = 0.0f;
        for (std::size_t c = 0; c < m.cols; ++c) {
            const float w = static_cast<float>(m.data[c * m.rows + r]);
            const float term = w * x[c];
            acc = acc + term;
        }
        y[r] = m.row_scale[r] * acc;
    }
    return TernaryStatus::Ok;
}

TernaryStatus ternary_dot_row_int_exact(const TernaryMatrix& m, std::size_t row,
                                        const std::int8_t* x,
                                        std::int64_t& out) noexcept {
    if (x == nullptr) return TernaryStatus::NullBuffer;
    const TernaryStatus valid = ternary_validate(m);
    if (valid != TernaryStatus::Ok) return valid;
    if (row >= m.rows) return TernaryStatus::ValueOutOfRange;
    std::int64_t acc = 0;
    for (std::size_t c = 0; c < m.cols; ++c) {
        acc += static_cast<std::int64_t>(m.data[c * m.rows + row]) *
               static_cast<std::int64_t>(x[c]);
    }
    out = acc;
    return TernaryStatus::Ok;
}

TernaryStatus ternary_pack_2bit(const TernaryMatrix& m, TernaryPacked& out) {
    const TernaryStatus valid = ternary_validate(m);
    if (valid != TernaryStatus::Ok) return valid;
    const std::size_t count = m.rows * m.cols;
    const std::size_t byte_count = (count * 2u + 7u) / 8u;
    TernaryPacked packed;
    packed.rows = m.rows;
    packed.cols = m.cols;
    packed.bytes.assign(byte_count, 0);
    packed.row_scale = m.row_scale;
    for (std::size_t i = 0; i < count; ++i) {
        const std::int8_t trit = m.data[i];
        const std::uint8_t code =
            trit < 0 ? 0u : (trit == 0 ? 1u : 2u);
        const std::size_t bit = i * 2u;
        packed.bytes[bit / 8u] |=
            static_cast<std::uint8_t>(code << (bit % 8u));
    }
    out = std::move(packed);
    return TernaryStatus::Ok;
}

TernaryStatus ternary_unpack_2bit(const TernaryPacked& packed,
                                  TernaryMatrix& out) {
    if (packed.rows == 0 || packed.cols == 0) return TernaryStatus::InvalidShape;
    std::size_t count = 0;
    if (ternary_shape_mul_overflow(packed.rows, packed.cols, count)) {
        return TernaryStatus::Overflow;
    }
    if (packed.row_scale.size() != packed.rows) {
        return TernaryStatus::InvalidShape;
    }
    const std::size_t byte_count = (count * 2u + 7u) / 8u;
    if (packed.bytes.size() != byte_count) return TernaryStatus::InvalidPacked;
    TernaryMatrix m;
    m.rows = packed.rows;
    m.cols = packed.cols;
    m.data.resize(count);
    m.row_scale = packed.row_scale;
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t bit = i * 2u;
        const std::uint8_t code = static_cast<std::uint8_t>(
            (packed.bytes[bit / 8u] >> (bit % 8u)) & 0x3u);
        if (code == 3u) return TernaryStatus::InvalidPacked;
        m.data[i] = code == 0u ? -1 : (code == 1u ? 0 : 1);
    }
    const std::size_t used_bits = count * 2u;
    if (used_bits % 8u != 0) {
        const std::uint8_t tail_mask =
            static_cast<std::uint8_t>(~((1u << (used_bits % 8u)) - 1u));
        if ((packed.bytes.back() & tail_mask) != 0) {
            return TernaryStatus::InvalidPacked;
        }
    }
    out = std::move(m);
    return TernaryStatus::Ok;
}

bool ternary_matrices_bit_equal(const TernaryMatrix& a,
                                const TernaryMatrix& b) noexcept {
    if (a.rows != b.rows || a.cols != b.cols) return false;
    if (a.data.size() != b.data.size() ||
        a.row_scale.size() != b.row_scale.size()) {
        return false;
    }
    const std::size_t count = a.rows * a.cols;
    if (count == 0 || a.data.size() != count || a.row_scale.size() != a.rows) {
        return false;
    }
    if (std::memcmp(a.data.data(), b.data.data(),
                    a.data.size() * sizeof(std::int8_t)) != 0) {
        return false;
    }
    return std::memcmp(a.row_scale.data(), b.row_scale.data(),
                       a.row_scale.size() * sizeof(float)) == 0;
}

} // namespace cyber::frontier
