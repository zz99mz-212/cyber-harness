// P2-M3 deeper Phase-2 sparse ternary / QAT / outlier / group quantization R&D.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m3_math_quant.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace cyber::frontier::p2m3 {

namespace {

constexpr std::uint32_t kMagic = 0x3151334Du; /* "M3Q1" LE */
constexpr std::size_t kHeaderBytes = 48u;
constexpr std::uint8_t kVersion = 1u;

inline void put_u16(std::uint8_t* b, std::size_t o, std::uint16_t v) noexcept {
    b[o] = static_cast<std::uint8_t>(v & 0xFFu);
    b[o + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
}
inline std::uint16_t get_u16(const std::uint8_t* b, std::size_t o) noexcept {
    return static_cast<std::uint16_t>(b[o]) |
           static_cast<std::uint16_t>(b[o + 1]) << 8;
}
inline void put_u32(std::uint8_t* b, std::size_t o, std::uint32_t v) noexcept {
    b[o] = static_cast<std::uint8_t>(v & 0xFFu);
    b[o + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    b[o + 2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    b[o + 3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
}
inline std::uint32_t get_u32(const std::uint8_t* b, std::size_t o) noexcept {
    return static_cast<std::uint32_t>(b[o]) |
           static_cast<std::uint32_t>(b[o + 1]) << 8 |
           static_cast<std::uint32_t>(b[o + 2]) << 16 |
           static_cast<std::uint32_t>(b[o + 3]) << 24;
}
inline void put_f32(std::uint8_t* b, std::size_t o, float v) noexcept {
    std::uint32_t u;
    std::memcpy(&u, &v, 4);
    put_u32(b, o, u);
}
inline float get_f32(const std::uint8_t* b, std::size_t o) noexcept {
    const std::uint32_t u = get_u32(b, o);
    float v;
    std::memcpy(&v, &u, 4);
    return v;
}
std::uint32_t fnv1a32(const std::uint8_t* d, std::size_t n) noexcept {
    std::uint32_t h = 2166136261u;
    for (std::size_t i = 0; i < n; ++i) {
        h ^= d[i];
        h *= 16777619u;
    }
    return h;
}

/* IEEE-754 binary16 round-to-nearest-even conversion. */
std::uint16_t f32_to_f16(float f) noexcept {
    std::uint32_t x;
    std::memcpy(&x, &f, 4);
    const std::uint32_t sign = (x >> 16) & 0x8000u;
    std::uint32_t absx = x & 0x7FFFFFFFu;
    if (absx >= 0x7F800000u) {
        if (absx > 0x7F800000u) return static_cast<std::uint16_t>(sign | 0x7E00u);
        return static_cast<std::uint16_t>(sign | 0x7C00u);
    }
    if (absx >= 0x47800000u)
        return static_cast<std::uint16_t>(sign | 0x7C00u);
    if (absx < 0x38800000u) {
        if (absx < 0x33000000u) return static_cast<std::uint16_t>(sign);
        const std::uint32_t exp = absx >> 23;
        const std::uint32_t mant = (absx & 0x7FFFFFu) | 0x800000u;
        const std::uint32_t shift = 126u - exp;
        std::uint32_t m = mant >> shift;
        const std::uint32_t rem_mask = (1u << shift) - 1u;
        const std::uint32_t rem = mant & rem_mask;
        const std::uint32_t half = 1u << (shift - 1u);
        if (rem > half || (rem == half && (m & 1u))) ++m;
        return static_cast<std::uint16_t>(sign | m);
    }
    const std::uint32_t exp = ((absx >> 23) - 112u) << 10;
    std::uint32_t mant = absx & 0x7FFFFFu;
    const std::uint32_t rem = mant & 0x1FFFu;
    mant >>= 13;
    if (rem > 0x1000u || (rem == 0x1000u && (mant & 1u))) ++mant;
    std::uint32_t out = sign | exp | mant;
    if ((out & 0x7C00u) == 0x7C00u) out = sign | 0x7C00u;
    return static_cast<std::uint16_t>(out);
}
float f16_to_f32(std::uint16_t h) noexcept {
    const std::uint32_t sign = (static_cast<std::uint32_t>(h & 0x8000u)) << 16;
    const std::uint32_t exp = (h >> 10) & 0x1Fu;
    const std::uint32_t mant = h & 0x3FFu;
    std::uint32_t x;
    if (exp == 0) {
        if (mant == 0) {
            x = sign;
        } else {
            std::uint32_t m = mant;
            std::uint32_t e = 113u;
            while ((m & 0x400u) == 0) {
                m <<= 1;
                --e;
            }
            m &= 0x3FFu;
            x = sign | (e << 23) | (m << 13);
        }
    } else if (exp == 31u) {
        x = sign | 0x7F800000u | (mant << 13);
    } else {
        x = sign | ((exp + 112u) << 23) | (mant << 13);
    }
    float f;
    std::memcpy(&f, &x, 4);
    return f;
}

inline constexpr std::int8_t trit_from_code(unsigned c) noexcept {
    return c == 0u ? -1 : (c == 1u ? 0 : (c == 2u ? 1 : 0));
}
inline constexpr std::uint8_t code_from_trit(int t) noexcept {
    return t < 0 ? 0u : (t > 0 ? 2u : 1u);
}
inline std::size_t ceil_div(std::size_t a, std::size_t b) noexcept {
    return b ? (a + b - 1u) / b : 0u;
}
std::size_t index_bits(std::size_t cols) noexcept {
    std::size_t bits = 1;
    while (bits < 16 && (static_cast<std::size_t>(1) << bits) < cols) ++bits;
    return bits;
}

struct BitWriter {
    std::vector<std::uint8_t>& out;
    std::size_t bitpos{0};
    explicit BitWriter(std::vector<std::uint8_t>& o) : out(o) {}
    void put(std::uint32_t v, unsigned bits) {
        for (unsigned i = 0; i < bits; ++i) {
            if (bitpos % 8u == 0u) out.push_back(0u);
            if ((v >> (bits - 1u - i)) & 1u)
                out.back() |= static_cast<std::uint8_t>(1u << (7u - (bitpos % 8u)));
            ++bitpos;
        }
    }
    void align_byte() {
        if (bitpos % 8u != 0u) bitpos += 8u - (bitpos % 8u);
    }
};
struct BitReader {
    const std::uint8_t* p;
    std::size_t pos{0};
    std::size_t bitpos{0};
    explicit BitReader(const std::uint8_t* pp) : p(pp) {}
    std::uint32_t get(unsigned bits) {
        std::uint32_t v = 0;
        for (unsigned i = 0; i < bits; ++i) {
            v = (v << 1) | ((p[pos] >> (7u - (bitpos % 8u))) & 1u);
            ++bitpos;
            if (bitpos % 8u == 0u) ++pos;
        }
        return v;
    }
    void align_byte() {
        if (bitpos % 8u != 0u) {
            bitpos += 8u - (bitpos % 8u);
            ++pos;
        }
    }
};

void append_packed_trits(std::vector<std::uint8_t>& out,
                         const std::int8_t* q, std::size_t n) {
    for (std::size_t i = 0; i < n; i += 4) {
        std::uint8_t byte = 0;
        for (std::size_t j = 0; j < 4; ++j) {
            const unsigned code =
                (i + j < n) ? code_from_trit(q[i + j]) : 1u;
            byte |= static_cast<std::uint8_t>(code << (2u * j));
        }
        out.push_back(byte);
    }
}

/* Quantize one row to ternary via magnitude top-k support or dense TWN-calib.
 * Returns support trits q and row/group scales. */
void ternary_row(const float* w, std::size_t cols, bool sparse, std::size_t k,
                 std::int8_t* q, double& alpha) {
    if (sparse) {
        for (std::size_t c = 0; c < cols; ++c) q[c] = 0;
        std::vector<std::size_t> idx(cols);
        for (std::size_t c = 0; c < cols; ++c) idx[c] = c;
        std::stable_sort(idx.begin(), idx.end(), [&](std::size_t a, std::size_t b) {
            const double aa = std::fabs(static_cast<double>(w[a]));
            const double bb = std::fabs(static_cast<double>(w[b]));
            if (aa != bb) return aa > bb;
            return a < b;
        });
        double s = 0.0;
        const std::size_t kk = std::min(k, cols);
        for (std::size_t i = 0; i < kk; ++i) {
            const std::size_t c = idx[i];
            q[c] = w[c] >= 0.0f ? 1 : -1;
            s += std::fabs(static_cast<double>(w[c]));
        }
        alpha = kk ? s / static_cast<double>(kk) : 0.0;
        return;
    }
    double mean_abs = 0.0;
    for (std::size_t c = 0; c < cols; ++c)
        mean_abs += std::fabs(static_cast<double>(w[c]));
    mean_abs = cols ? mean_abs / static_cast<double>(cols) : 0.0;
    double best_err = std::numeric_limits<double>::infinity();
    double best_alpha = 0.0;
    const double factors[6] = {0.35, 0.50, 0.60, 0.70, 0.80, 0.90};
    for (double f : factors) {
        const double thr = f * mean_abs;
        double num = 0.0;
        std::size_t cnt = 0;
        for (std::size_t c = 0; c < cols; ++c) {
            const double a = std::fabs(static_cast<double>(w[c]));
            if (a > thr) {
                num += a;
                ++cnt;
            }
        }
        const double alpha = cnt ? num / static_cast<double>(cnt) : 0.0;
        double err = 0.0;
        for (std::size_t c = 0; c < cols; ++c) {
            const double a = std::fabs(static_cast<double>(w[c]));
            const double dq = a > thr ? alpha * (w[c] >= 0.0f ? 1.0 : -1.0) : 0.0;
            const double e = static_cast<double>(w[c]) - dq;
            err += e * e;
        }
        if (err < best_err - 1e-12) {
            best_err = err;
            best_alpha = alpha;
        }
    }
    const double thr = 0.0; /* threshold picked implicitly by best_alpha;
                               reconstruct exact signs from best factor */
    (void)thr;
    /* Recompute best factor exactly with tie ordering identical above. */
    std::size_t best_fi = 0;
    double best_err2 = std::numeric_limits<double>::infinity();
    for (std::size_t fi = 0; fi < 6; ++fi) {
        const double t = factors[fi] * mean_abs;
        double num = 0.0;
        std::size_t cnt = 0;
        for (std::size_t c = 0; c < cols; ++c) {
            const double a = std::fabs(static_cast<double>(w[c]));
            if (a > t) { num += a; ++cnt; }
        }
        const double al = cnt ? num / static_cast<double>(cnt) : 0.0;
        double err = 0.0;
        for (std::size_t c = 0; c < cols; ++c) {
            const double a = std::fabs(static_cast<double>(w[c]));
            const double dq = a > t ? al * (w[c] >= 0.0f ? 1.0 : -1.0) : 0.0;
            const double e = static_cast<double>(w[c]) - dq;
            err += e * e;
        }
        if (err < best_err2 - 1e-12) { best_err2 = err; best_fi = fi; }
    }
    const double t = factors[best_fi] * mean_abs;
    double num = 0.0;
    std::size_t cnt = 0;
    for (std::size_t c = 0; c < cols; ++c) {
        const double a = std::fabs(static_cast<double>(w[c]));
        if (a > t) {
            q[c] = w[c] >= 0.0f ? 1 : -1;
            num += a;
            ++cnt;
        } else {
            q[c] = 0;
        }
    }
    alpha = cnt ? num / static_cast<double>(cnt) : best_alpha;
}

void int8_quantize_vals(const float* w, const std::size_t* idx,
                        std::size_t count, std::int8_t* q, double& scale) {
    double maxabs = 0.0;
    for (std::size_t i = 0; i < count; ++i) {
        const double a = std::fabs(static_cast<double>(w[idx[i]]));
        if (a > maxabs) maxabs = a;
    }
    if (maxabs <= 0.0) {
        for (std::size_t i = 0; i < count; ++i) q[i] = 0;
        scale = 0.0;
        return;
    }
    double s = maxabs / 127.0;
    std::vector<int> qi(count);
    for (int pass = 0; pass < 2; ++pass) {
        double dot = 0.0, qq = 0.0;
        for (std::size_t i = 0; i < count; ++i) {
            double v = static_cast<double>(w[idx[i]]) / s;
            v = std::max(-127.0, std::min(127.0, std::round(v)));
            qi[i] = static_cast<int>(v);
            dot += static_cast<double>(w[idx[i]]) * v;
            qq += v * v;
        }
        if (qq > 0.0) s = dot / qq;
        if (s <= 0.0) s = maxabs / 127.0;
    }
    for (std::size_t i = 0; i < count; ++i) {
        double v = static_cast<double>(w[idx[i]]) / s;
        v = std::max(-127.0, std::min(127.0, std::round(v)));
        q[i] = static_cast<std::int8_t>(v);
    }
    scale = s;
}

} // namespace

const char* m3_format_name(M3Format fmt) noexcept {
    switch (fmt) {
        case M3Format::DenseTernaryRow: return "m3_dense_ternary_row";
        case M3Format::SparseBitpacked: return "m3_sparse_bitpacked";
        case M3Format::SparseBlock16Group: return "m3_sparse_block16_group";
        case M3Format::SparseOutlierHybrid: return "m3_sparse_outlier_hybrid";
        case M3Format::Int8Dense: return "m3_int8_dense";
        case M3Format::Int8Group: return "m3_int8_group";
        case M3Format::Int8SparseBitpacked: return "m3_int8_sparse_bitpacked";
    }
    return "unknown";
}

bool m3_quantize_ptq(const float* W, std::size_t rows, std::size_t cols,
                     M3Format fmt, const M3QuantParams& params,
                     M3QuantMatrix& out) {
    out = M3QuantMatrix{};
    if (!W || rows == 0 || cols == 0 || cols > kM3MaxKernelCols) return false;
    for (std::size_t i = 0; i < rows * cols; ++i)
        if (!std::isfinite(W[i])) return false;
    const double d = params.density;
    const bool sparse_fmt =
        fmt == M3Format::SparseBitpacked ||
        fmt == M3Format::SparseBlock16Group ||
        fmt == M3Format::SparseOutlierHybrid ||
        fmt == M3Format::Int8SparseBitpacked;
    if (!std::isfinite(d) || d <= 0.0 || d > 1.0) return false;
    if (fmt == M3Format::SparseBlock16Group &&
        (params.block_size != 16 || params.group_size == 0 ||
         params.group_size % 16 != 0 || params.group_size > cols))
        return false;
    if ((fmt == M3Format::Int8Group) &&
        (params.group_size == 0 || params.group_size > cols))
        return false;
    if (fmt == M3Format::SparseOutlierHybrid &&
        (params.outlier_k == 0 || params.outlier_k > cols)) return false;
    const std::size_t k_row =
        sparse_fmt ? std::min<std::size_t>(
                         cols, static_cast<std::size_t>(
                                   std::llround(d * static_cast<double>(cols))))
                   : cols;
    if (sparse_fmt && k_row == 0) return false;

    const std::size_t groups =
        (fmt == M3Format::SparseBlock16Group || fmt == M3Format::Int8Group)
            ? ceil_div(cols, params.group_size)
            : 1u;
    const std::size_t scale_count =
        (fmt == M3Format::SparseBlock16Group || fmt == M3Format::Int8Group)
            ? rows * groups
            : rows;
    const bool half_scales =
        (fmt == M3Format::SparseBlock16Group || fmt == M3Format::Int8Group);
    const std::size_t scale_bytes =
        scale_count * (half_scales ? 2u : 4u);
    const std::size_t meta_bytes =
        scale_bytes +
        (fmt == M3Format::SparseOutlierHybrid ? rows * 4u : 0u);
    const std::size_t idxb = index_bits(cols);

    std::vector<std::uint8_t> meta;
    meta.reserve(meta_bytes);
    std::vector<std::uint8_t> pay;
    pay.reserve(rows * cols / 2 + 1024);
    std::vector<float> row_scales(rows, 0.0f);
    std::vector<float> row_oscales(rows, 0.0f);
    std::vector<float> group_scales(rows * groups, 0.0f);
    std::size_t nnz_total = 0;
    double alpha_sum = 0.0;
    std::size_t alpha_cnt = 0;

    for (std::size_t r = 0; r < rows; ++r) {
        const float* w = W + r * cols;
        if (fmt == M3Format::DenseTernaryRow) {
            std::vector<std::int8_t> q(cols);
            double alpha = 0.0;
            ternary_row(w, cols, false, 0, q.data(), alpha);
            row_scales[r] = static_cast<float>(alpha);
            alpha_sum += alpha; ++alpha_cnt;
            append_packed_trits(pay, q.data(), cols);
            nnz_total += cols;
            std::uint8_t b[4]; put_f32(b, 0, static_cast<float>(alpha));
            meta.insert(meta.end(), b, b + 4);
        } else if (fmt == M3Format::SparseBitpacked) {
            std::vector<std::int8_t> q(cols);
            double alpha = 0.0;
            ternary_row(w, cols, true, k_row, q.data(), alpha);
            row_scales[r] = static_cast<float>(alpha);
            alpha_sum += alpha; ++alpha_cnt;
            BitWriter bw(pay);
            for (std::size_t c = 0; c < cols; ++c)
                if (q[c] != 0) bw.put(static_cast<std::uint32_t>(c),
                                      static_cast<unsigned>(idxb));
            bw.align_byte();
            std::vector<std::int8_t> supp;
            supp.reserve(k_row);
            for (std::size_t c = 0; c < cols; ++c)
                if (q[c] != 0) supp.push_back(q[c]);
            append_packed_trits(pay, supp.data(), supp.size());
            if (bw.bitpos % 8u != 0u) pay.push_back(0u); /* BitWriter aligns
                bitpos but no extra byte was consumed; payload already aligned */
            nnz_total += supp.size();
            std::uint8_t b[4]; put_f32(b, 0, static_cast<float>(alpha));
            meta.insert(meta.end(), b, b + 4);
        } else if (fmt == M3Format::SparseBlock16Group) {
            std::vector<std::int8_t> q(cols);
            double alpha = 0.0;
            ternary_row(w, cols, true, k_row, q.data(), alpha);
            row_scales[r] = static_cast<float>(alpha);
            alpha_sum += alpha; ++alpha_cnt;
            /* Group LS scales on selected support. */
            for (std::size_t g = 0; g < groups; ++g) {
                const std::size_t c0 = g * params.group_size;
                const std::size_t c1 = std::min(cols, c0 + params.group_size);
                double num = 0.0; std::size_t cnt = 0;
                for (std::size_t c = c0; c < c1; ++c)
                    if (q[c] != 0) {
                        num += std::fabs(static_cast<double>(w[c]));
                        ++cnt;
                    }
                const double gs = cnt ? num / static_cast<double>(cnt) : 0.0;
                group_scales[r * groups + g] = static_cast<float>(gs);
                const std::uint16_t h = f32_to_f16(static_cast<float>(gs));
                meta.push_back(static_cast<std::uint8_t>(h & 0xFFu));
                meta.push_back(static_cast<std::uint8_t>((h >> 8) & 0xFFu));
            }
            const std::size_t blocks = ceil_div(cols, 16u);
            std::vector<std::int8_t> supp;
            for (std::size_t b = 0; b < blocks; ++b) {
                std::uint16_t mask = 0;
                for (std::size_t j = 0; j < 16 && b * 16 + j < cols; ++j) {
                    if (q[b * 16 + j] != 0) {
                        mask |= static_cast<std::uint16_t>(1u << j);
                        supp.push_back(q[b * 16 + j]);
                    }
                }
                const std::size_t off = pay.size();
                pay.resize(off + 2);
                put_u16(pay.data(), off, mask);
            }
            append_packed_trits(pay, supp.data(), supp.size());
            nnz_total += supp.size();
        } else if (fmt == M3Format::SparseOutlierHybrid) {
            std::vector<std::int8_t> q(cols);
            double alpha = 0.0;
            ternary_row(w, cols, true, k_row, q.data(), alpha);
            row_scales[r] = static_cast<float>(alpha);
            alpha_sum += alpha; ++alpha_cnt;
            BitWriter bw(pay);
            std::vector<std::size_t> supp_idx;
            supp_idx.reserve(k_row);
            for (std::size_t c = 0; c < cols; ++c)
                if (q[c] != 0) {
                    bw.put(static_cast<std::uint32_t>(c),
                           static_cast<unsigned>(idxb));
                    supp_idx.push_back(c);
                }
            bw.align_byte();
            std::vector<std::int8_t> supp;
            supp.reserve(supp_idx.size());
            for (std::size_t c : supp_idx) supp.push_back(q[c]);
            append_packed_trits(pay, supp.data(), supp.size());
            nnz_total += supp.size();
            /* Residual outliers top-k by |w - q*alpha|. */
            std::vector<double> resid(cols);
            for (std::size_t c = 0; c < cols; ++c)
                resid[c] = static_cast<double>(w[c]) -
                           static_cast<double>(q[c]) * alpha;
            std::vector<std::size_t> oidx(cols);
            for (std::size_t c = 0; c < cols; ++c) oidx[c] = c;
            std::stable_sort(oidx.begin(), oidx.end(),
                             [&](std::size_t a, std::size_t b) {
                                 const double aa = std::fabs(resid[a]);
                                 const double bb = std::fabs(resid[b]);
                                 if (aa != bb) return aa > bb;
                                 return a < b;
                             });
            const std::size_t ok = std::min(params.outlier_k, cols);
            std::vector<std::size_t> chosen(oidx.begin(), oidx.begin() + ok);
            std::sort(chosen.begin(), chosen.end());
            std::vector<float> wsel(ok);
            for (std::size_t i = 0; i < ok; ++i) wsel[i] = w[chosen[i]];
            std::vector<std::int8_t> oq(ok);
            double oscale = 0.0;
            {
                /* Reuse int8_quantize_vals via synthetic array+index mapping. */
                double maxabs = 0.0;
                for (float v : wsel) maxabs = std::max(maxabs,
                    std::fabs(static_cast<double>(v)));
                if (maxabs > 0.0) {
                    double s = maxabs / 127.0;
                    std::vector<int> qi(ok);
                    for (int pass = 0; pass < 2; ++pass) {
                        double dot = 0.0, qq = 0.0;
                        for (std::size_t i = 0; i < ok; ++i) {
                            double v = std::max(-127.0, std::min(127.0,
                                std::round(static_cast<double>(wsel[i]) / s)));
                            qi[i] = static_cast<int>(v);
                            dot += static_cast<double>(wsel[i]) * v;
                            qq += v * v;
                        }
                        if (qq > 0.0) s = dot / qq;
                        if (s <= 0.0) s = maxabs / 127.0;
                    }
                    for (std::size_t i = 0; i < ok; ++i) {
                        double v = std::max(-127.0, std::min(127.0,
                            std::round(static_cast<double>(wsel[i]) / s)));
                        oq[i] = static_cast<std::int8_t>(v);
                    }
                    oscale = s;
                }
            }
            row_oscales[r] = static_cast<float>(oscale);
            BitWriter obw(pay);
            for (std::size_t c : chosen)
                obw.put(static_cast<std::uint32_t>(c),
                        static_cast<unsigned>(idxb));
            obw.align_byte();
            for (std::size_t i = 0; i < ok; ++i)
                pay.push_back(static_cast<std::uint8_t>(oq[i]));
            std::uint8_t b[4]; put_f32(b, 0, static_cast<float>(alpha));
            meta.insert(meta.end(), b, b + 4);
            put_f32(b, 0, static_cast<float>(oscale));
            meta.insert(meta.end(), b, b + 4);
        } else if (fmt == M3Format::Int8Dense) {
            std::vector<std::size_t> idx(cols);
            for (std::size_t c = 0; c < cols; ++c) idx[c] = c;
            std::vector<std::int8_t> q(cols);
            double s = 0.0;
            int8_quantize_vals(w, idx.data(), cols, q.data(), s);
            row_scales[r] = static_cast<float>(s);
            alpha_sum += s; ++alpha_cnt;
            for (std::size_t c = 0; c < cols; ++c)
                pay.push_back(static_cast<std::uint8_t>(q[c]));
            nnz_total += cols;
            std::uint8_t b[4]; put_f32(b, 0, static_cast<float>(s));
            meta.insert(meta.end(), b, b + 4);
        } else if (fmt == M3Format::Int8Group) {
            std::vector<std::int8_t> q(cols, 0);
            for (std::size_t g = 0; g < groups; ++g) {
                const std::size_t c0 = g * params.group_size;
                const std::size_t c1 = std::min(cols, c0 + params.group_size);
                std::vector<std::size_t> idx;
                for (std::size_t c = c0; c < c1; ++c) idx.push_back(c);
                std::vector<std::int8_t> qg(idx.size());
                double s = 0.0;
                int8_quantize_vals(w, idx.data(), idx.size(), qg.data(), s);
                group_scales[r * groups + g] = static_cast<float>(s);
                alpha_sum += s; ++alpha_cnt;
                for (std::size_t i = 0; i < idx.size(); ++i)
                    q[idx[i]] = qg[i];
                const std::uint16_t h = f32_to_f16(static_cast<float>(s));
                meta.push_back(static_cast<std::uint8_t>(h & 0xFFu));
                meta.push_back(static_cast<std::uint8_t>((h >> 8) & 0xFFu));
            }
            for (std::size_t c = 0; c < cols; ++c)
                pay.push_back(static_cast<std::uint8_t>(q[c]));
            nnz_total += cols;
        } else if (fmt == M3Format::Int8SparseBitpacked) {
            std::vector<std::size_t> idx(cols);
            for (std::size_t c = 0; c < cols; ++c) idx[c] = c;
            std::stable_sort(idx.begin(), idx.end(),
                             [&](std::size_t a, std::size_t b) {
                                 const double aa = std::fabs(
                                     static_cast<double>(w[a]));
                                 const double bb = std::fabs(
                                     static_cast<double>(w[b]));
                                 if (aa != bb) return aa > bb;
                                 return a < b;
                             });
            std::vector<std::size_t> supp_idx(idx.begin(), idx.begin() + k_row);
            std::sort(supp_idx.begin(), supp_idx.end());
            std::vector<float> wsel(k_row);
            for (std::size_t i = 0; i < k_row; ++i) wsel[i] = w[supp_idx[i]];
            std::vector<std::int8_t> qsel(k_row);
            double s = 0.0;
            {
                double maxabs = 0.0;
                for (float v : wsel) maxabs = std::max(maxabs,
                    std::fabs(static_cast<double>(v)));
                if (maxabs > 0.0) {
                    s = maxabs / 127.0;
                    std::vector<int> qi(k_row);
                    for (int pass = 0; pass < 2; ++pass) {
                        double dot = 0.0, qq = 0.0;
                        for (std::size_t i = 0; i < k_row; ++i) {
                            double v = std::max(-127.0, std::min(127.0,
                                std::round(static_cast<double>(wsel[i]) / s)));
                            qi[i] = static_cast<int>(v);
                            dot += static_cast<double>(wsel[i]) * v;
                            qq += v * v;
                        }
                        if (qq > 0.0) s = dot / qq;
                        if (s <= 0.0) s = maxabs / 127.0;
                    }
                    for (std::size_t i = 0; i < k_row; ++i) {
                        double v = std::max(-127.0, std::min(127.0,
                            std::round(static_cast<double>(wsel[i]) / s)));
                        qsel[i] = static_cast<std::int8_t>(v);
                    }
                }
            }
            row_scales[r] = static_cast<float>(s);
            alpha_sum += s; ++alpha_cnt;
            BitWriter bw(pay);
            for (std::size_t c : supp_idx)
                bw.put(static_cast<std::uint32_t>(c),
                       static_cast<unsigned>(idxb));
            bw.align_byte();
            for (std::size_t i = 0; i < k_row; ++i)
                pay.push_back(static_cast<std::uint8_t>(qsel[i]));
            nnz_total += k_row;
            std::uint8_t b[4]; put_f32(b, 0, static_cast<float>(s));
            meta.insert(meta.end(), b, b + 4);
        }
    }

    std::vector<std::uint8_t> bytes;
    const std::size_t pay_bytes = pay.size();
    const std::size_t pad = (4u - ((kHeaderBytes + meta.size() + pay_bytes) % 4u)) % 4u;
    bytes.resize(kHeaderBytes + meta.size() + pay_bytes + pad + 4u, 0u);
    put_u32(bytes.data(), 0, kMagic);
    bytes[4] = kVersion;
    bytes[5] = static_cast<std::uint8_t>(fmt);
    bytes[6] = 0;
    bytes[7] = 0;
    put_u32(bytes.data(), 8, static_cast<std::uint32_t>(rows));
    put_u32(bytes.data(), 12, static_cast<std::uint32_t>(cols));
    put_u32(bytes.data(), 16, static_cast<std::uint32_t>(
        fmt == M3Format::SparseBlock16Group ? 16u : 0u));
    put_u32(bytes.data(), 20, static_cast<std::uint32_t>(
        (fmt == M3Format::SparseBlock16Group || fmt == M3Format::Int8Group)
            ? params.group_size : 0u));
    put_u32(bytes.data(), 24, static_cast<std::uint32_t>(
        fmt == M3Format::SparseOutlierHybrid ? params.outlier_k : 0u));
    put_u32(bytes.data(), 28, static_cast<std::uint32_t>(
        sparse_fmt ? k_row : 0u));
    put_u32(bytes.data(), 32, static_cast<std::uint32_t>(
        std::llround(d * 65535.0)));
    put_u32(bytes.data(), 36, static_cast<std::uint32_t>(scale_count));
    put_u32(bytes.data(), 40, static_cast<std::uint32_t>(meta.size()));
    put_u32(bytes.data(), 44, static_cast<std::uint32_t>(pay_bytes));
    std::memcpy(bytes.data() + kHeaderBytes, meta.data(), meta.size());
    std::memcpy(bytes.data() + kHeaderBytes + meta.size(), pay.data(), pay_bytes);
    const std::uint32_t crc =
        fnv1a32(bytes.data(), bytes.size() - 4u);
    put_u32(bytes.data(), bytes.size() - 4u, crc);

    out.format = fmt;
    out.rows = rows;
    out.cols = cols;
    out.block_size = (fmt == M3Format::SparseBlock16Group) ? 16u : 0u;
    out.group_size = (fmt == M3Format::SparseBlock16Group ||
                      fmt == M3Format::Int8Group) ? params.group_size : 0u;
    out.outlier_k = (fmt == M3Format::SparseOutlierHybrid)
                        ? params.outlier_k : 0u;
    out.density = d;
    out.alpha_used = alpha_cnt ? alpha_sum / static_cast<double>(alpha_cnt)
                               : 0.0;
    out.header_bytes = kHeaderBytes;
    out.meta_bytes = meta.size();
    out.payload_bytes = pay_bytes;
    out.padding_bytes = pad;
    out.checksum_bytes = 4;
    out.nnz_total = nnz_total;
    out.bytes = std::move(bytes);
    return true;
}

bool m3_validate(const M3QuantMatrix& m) noexcept {
    const auto& b = m.bytes;
    if (b.size() < kHeaderBytes + 4u) return false;
    if (get_u32(b.data(), 0) != kMagic) return false;
    if (b[4] != kVersion) return false;
    const unsigned fmt = b[5];
    if (fmt > static_cast<unsigned>(M3Format::Int8SparseBitpacked)) return false;
    if (static_cast<M3Format>(fmt) != m.format) return false;
    const std::size_t rows = get_u32(b.data(), 8);
    const std::size_t cols = get_u32(b.data(), 12);
    if (rows == 0 || cols == 0 || cols > kM3MaxKernelCols) return false;
    if (rows != m.rows || cols != m.cols) return false;
    const std::size_t meta_bytes = get_u32(b.data(), 40);
    const std::size_t pay_bytes = get_u32(b.data(), 44);
    if (kHeaderBytes + meta_bytes + pay_bytes + 4u > b.size()) return false;
    const std::size_t pad =
        (4u - ((kHeaderBytes + meta_bytes + pay_bytes) % 4u)) % 4u;
    if (b.size() != kHeaderBytes + meta_bytes + pay_bytes + pad + 4u)
        return false;
    for (std::size_t i = 0; i < pad; ++i)
        if (b[kHeaderBytes + meta_bytes + pay_bytes + i] != 0u) return false;
    const std::uint32_t want =
        fnv1a32(b.data(), b.size() - 4u);
    if (get_u32(b.data(), b.size() - 4u) != want) return false;
    if (m.header_bytes != kHeaderBytes || m.meta_bytes != meta_bytes ||
        m.payload_bytes != pay_bytes || m.padding_bytes != pad ||
        m.checksum_bytes != 4u)
        return false;

    const std::uint8_t* meta = b.data() + kHeaderBytes;
    const std::uint8_t* pay = meta + meta_bytes;
    const M3Format f = static_cast<M3Format>(fmt);
    const std::size_t k_row = get_u32(b.data(), 28);
    const std::size_t group_size = get_u32(b.data(), 20);
    const std::size_t outlier_k = get_u32(b.data(), 24);
    const std::size_t scale_count = get_u32(b.data(), 36);
    const std::size_t idxb = index_bits(cols);
    if (f == M3Format::DenseTernaryRow) {
        if (scale_count != rows || meta_bytes != rows * 4u) return false;
        const std::size_t row_bytes = ceil_div(cols * 2u, 8u);
        if (pay_bytes != rows * row_bytes) return false;
        for (std::size_t r = 0; r < rows; ++r) {
            for (std::size_t c = 0; c < cols; ++c) {
                const std::size_t bp = c * 2u;
                const unsigned code =
                    (pay[r * row_bytes + bp / 8u] >> (bp % 8u)) & 3u;
                if (code == 3u) return false;
            }
        }
    } else if (f == M3Format::SparseBitpacked ||
               f == M3Format::Int8SparseBitpacked ||
               f == M3Format::SparseOutlierHybrid) {
        if (k_row == 0 || k_row > cols) return false;
        const bool hybrid = f == M3Format::SparseOutlierHybrid;
        const bool int8 = f == M3Format::Int8SparseBitpacked;
        if (hybrid) {
            if (outlier_k == 0 || outlier_k > cols) return false;
            if (scale_count != rows || meta_bytes != rows * 8u) return false;
        } else {
            if (scale_count != rows || meta_bytes != rows * 4u) return false;
        }
        const std::size_t sparse_row_bytes =
            ceil_div(k_row * idxb, 8u) +
            (int8 ? k_row : ceil_div(k_row * 2u, 8u));
        const std::size_t out_row_bytes =
            hybrid ? ceil_div(outlier_k * idxb, 8u) + outlier_k : 0u;
        if (pay_bytes != rows * (sparse_row_bytes + out_row_bytes)) return false;
        for (std::size_t r = 0; r < rows; ++r) {
            const std::uint8_t* rp = pay + r * (sparse_row_bytes + out_row_bytes);
            BitReader br(rp);
            std::size_t prev = 0;
            for (std::size_t i = 0; i < k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(idxb));
                if (idx >= cols) return false;
                if (i && idx <= prev) return false;
                prev = idx;
            }
            std::size_t trit_off = rp - pay +
                static_cast<std::size_t>(0); /* offset computed below */
            const std::size_t idx_bytes = ceil_div(k_row * idxb, 8u);
            const std::uint8_t* tp = rp + idx_bytes;
            (void)trit_off;
            if (!int8) {
                for (std::size_t i = 0; i < k_row; ++i) {
                    const std::size_t bp = i * 2u;
                    const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                    if (code == 3u) return false;
                }
                /* Unused trit slots canonical code 1. */
                for (std::size_t i = k_row; i < ceil_div(k_row * 2u, 8u) * 4u; ++i) {
                    const std::size_t bp = i * 2u;
                    if (bp / 8u < ceil_div(k_row * 2u, 8u)) {
                        const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                        if (code != 1u) return false;
                    }
                }
            }
            if (hybrid) {
                const std::uint8_t* op = rp + sparse_row_bytes;
                BitReader ob(op);
                std::size_t prev = 0;
                for (std::size_t i = 0; i < outlier_k; ++i) {
                    const std::size_t idx = ob.get(static_cast<unsigned>(idxb));
                    if (idx >= cols) return false;
                    if (i && idx <= prev) return false;
                    prev = idx;
                }
            }
        }
    } else if (f == M3Format::SparseBlock16Group) {
        if (group_size == 0 || group_size % 16 != 0 || group_size > cols)
            return false;
        const std::size_t groups = ceil_div(cols, group_size);
        if (scale_count != rows * groups ||
            meta_bytes != scale_count * 2u) return false;
        const std::size_t blocks = ceil_div(cols, 16u);
        const std::size_t block_bytes = blocks * 2u;
        std::size_t off = 0;
        for (std::size_t r = 0; r < rows; ++r) {
            if (off + block_bytes > pay_bytes) return false;
            std::size_t nnz = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                const std::uint16_t mask = get_u16(pay, off + blk * 2u);
                const std::size_t maxbits = std::min<std::size_t>(
                    16u, cols - blk * 16u);
                if (maxbits < 16 && (mask >> maxbits) != 0u) return false;
                nnz += static_cast<std::size_t>(__builtin_popcount(mask));
            }
            off += block_bytes;
            const std::size_t tbytes = ceil_div(nnz * 2u, 8u);
            if (off + tbytes > pay_bytes) return false;
            for (std::size_t i = 0; i < nnz; ++i) {
                const std::size_t bp = i * 2u;
                const unsigned code = (pay[off + bp / 8u] >> (bp % 8u)) & 3u;
                if (code == 3u) return false;
            }
            for (std::size_t i = nnz; i < tbytes * 4u; ++i) {
                const std::size_t bp = i * 2u;
                if (bp / 8u < tbytes) {
                    const unsigned code = (pay[off + bp / 8u] >> (bp % 8u)) & 3u;
                    if (code != 1u) return false;
                }
            }
            off += tbytes;
        }
        if (off != pay_bytes) return false;
    } else if (f == M3Format::Int8Dense) {
        if (scale_count != rows || meta_bytes != rows * 4u) return false;
        if (pay_bytes != rows * cols) return false;
    } else if (f == M3Format::Int8Group) {
        if (group_size == 0 || group_size > cols) return false;
        const std::size_t groups = ceil_div(cols, group_size);
        if (scale_count != rows * groups ||
            meta_bytes != scale_count * 2u) return false;
        if (pay_bytes != rows * cols) return false;
    } else {
        return false;
    }
    return m.nnz_total > 0 || m.nnz_total == 0;
}

namespace {
struct RowDecoded {
    const std::uint8_t* meta{nullptr};
    const std::uint8_t* pay{nullptr};
    std::size_t rows{0};
    std::size_t cols{0};
    std::size_t groups{1};
    std::size_t group_size{0};
    std::size_t k_row{0};
    std::size_t outlier_k{0};
    std::size_t idxb{0};
};

bool decode_header(const M3QuantMatrix& m, RowDecoded& d) noexcept {
    /* Cheap structural header decode for hot kernels; full structural/CRC
     * validation is m3_validate() and is not repeated per matvec. */
    const auto& b = m.bytes;
    if (b.size() < kHeaderBytes + 4u) return false;
    if (get_u32(b.data(), 0) != kMagic || b[4] != kVersion) return false;
    const unsigned fmt = b[5];
    if (fmt > static_cast<unsigned>(M3Format::Int8SparseBitpacked)) return false;
    if (static_cast<M3Format>(fmt) != m.format) return false;
    const std::size_t rows = get_u32(b.data(), 8);
    const std::size_t cols = get_u32(b.data(), 12);
    if (rows == 0 || cols == 0 || cols > kM3MaxKernelCols) return false;
    if (rows != m.rows || cols != m.cols) return false;
    const std::size_t meta_bytes = get_u32(b.data(), 40);
    const std::size_t pay_bytes = get_u32(b.data(), 44);
    if (kHeaderBytes + meta_bytes + pay_bytes + 4u > b.size()) return false;
    if (m.header_bytes != kHeaderBytes || m.meta_bytes != meta_bytes ||
        m.payload_bytes != pay_bytes) return false;
    d.meta = b.data() + kHeaderBytes;
    d.pay = d.meta + meta_bytes;
    d.rows = rows;
    d.cols = cols;
    d.group_size = get_u32(b.data(), 20);
    d.outlier_k = get_u32(b.data(), 24);
    d.k_row = get_u32(b.data(), 28);
    d.groups = (m.format == M3Format::SparseBlock16Group ||
                m.format == M3Format::Int8Group)
                   ? ceil_div(d.cols, d.group_size) : 1u;
    if (d.groups == 0 || d.groups > cols) return false;
    d.idxb = index_bits(d.cols);
    return true;
}
float group_scale_at(const RowDecoded& d, std::size_t r, std::size_t g) noexcept {
    return f16_to_f32(get_u16(d.meta, (r * d.groups + g) * 2u));
}
} // namespace

bool m3_dequantize(const M3QuantMatrix& m, std::vector<float>& out) {
    RowDecoded d;
    if (!decode_header(m, d)) return false;
    out.assign(d.rows * d.cols, 0.0f);
    for (std::size_t r = 0; r < d.rows; ++r) {
        float* w = out.data() + r * d.cols;
        if (m.format == M3Format::DenseTernaryRow) {
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t row_bytes = ceil_div(d.cols * 2u, 8u);
            const std::uint8_t* p = d.pay + r * row_bytes;
            for (std::size_t c = 0; c < d.cols; ++c) {
                const std::size_t bp = c * 2u;
                const unsigned code = (p[bp / 8u] >> (bp % 8u)) & 3u;
                w[c] = static_cast<float>(trit_from_code(code)) * s;
            }
        } else if (m.format == M3Format::SparseBitpacked ||
                   m.format == M3Format::Int8SparseBitpacked) {
            const bool int8 = m.format == M3Format::Int8SparseBitpacked;
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t val_bytes = int8 ? d.k_row
                                               : ceil_div(d.k_row * 2u, 8u);
            const std::uint8_t* rp = d.pay + r * (idx_bytes + val_bytes);
            BitReader br(rp);
            const std::uint8_t* vp = rp + idx_bytes;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                if (int8) {
                    const std::int8_t qv = static_cast<std::int8_t>(vp[i]);
                    w[idx] = static_cast<float>(qv) * s;
                } else {
                    const std::size_t bp = i * 2u;
                    const unsigned code = (vp[bp / 8u] >> (bp % 8u)) & 3u;
                    w[idx] = static_cast<float>(trit_from_code(code)) * s;
                }
            }
        } else if (m.format == M3Format::SparseBlock16Group) {
            const std::size_t blocks = ceil_div(d.cols, 16u);
            const std::size_t block_bytes = blocks * 2u;
            /* find row start sequentially */
            std::size_t off = 0;
            for (std::size_t rr = 0; rr < r; ++rr) {
                off += block_bytes;
                std::size_t nnz = 0;
                for (std::size_t blk = 0; blk < blocks; ++blk)
                    nnz += static_cast<std::size_t>(__builtin_popcount(
                        get_u16(d.pay, off - block_bytes + blk * 2u)));
                off += ceil_div(nnz * 2u, 8u);
            }
            const std::uint8_t* rp = d.pay + off;
            std::size_t tbytes_nnz = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk)
                tbytes_nnz += static_cast<std::size_t>(__builtin_popcount(
                    get_u16(d.pay, off + blk * 2u)));
            const std::uint8_t* tp = rp + block_bytes;
            std::size_t ti = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                const std::uint16_t mask = get_u16(rp, blk * 2u);
                for (std::size_t j = 0; j < 16 && blk * 16 + j < d.cols; ++j) {
                    if ((mask >> j) & 1u) {
                        const std::size_t c = blk * 16 + j;
                        const std::size_t g = c / d.group_size;
                        const float s = group_scale_at(d, r, g);
                        const std::size_t bp = ti * 2u;
                        const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                        w[c] = static_cast<float>(trit_from_code(code)) * s;
                        ++ti;
                    }
                }
            }
            (void)tbytes_nnz;
        } else if (m.format == M3Format::SparseOutlierHybrid) {
            const float s = get_f32(d.meta, r * 8u);
            const float os = get_f32(d.meta, r * 8u + 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t trit_bytes = ceil_div(d.k_row * 2u, 8u);
            const std::size_t out_idx_bytes =
                ceil_div(d.outlier_k * d.idxb, 8u);
            const std::size_t sparse_row = idx_bytes + trit_bytes;
            const std::size_t out_row = out_idx_bytes + d.outlier_k;
            const std::uint8_t* rp = d.pay + r * (sparse_row + out_row);
            BitReader br(rp);
            const std::uint8_t* tp = rp + idx_bytes;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                const std::size_t bp = i * 2u;
                const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                w[idx] += static_cast<float>(trit_from_code(code)) * s;
            }
            const std::uint8_t* op = rp + sparse_row;
            BitReader ob(op);
            const std::uint8_t* ov = op + out_idx_bytes;
            for (std::size_t i = 0; i < d.outlier_k; ++i) {
                const std::size_t idx = ob.get(static_cast<unsigned>(d.idxb));
                w[idx] += static_cast<float>(static_cast<std::int8_t>(ov[i])) * os;
            }
        } else if (m.format == M3Format::Int8Dense) {
            const float s = get_f32(d.meta, r * 4u);
            const std::uint8_t* p = d.pay + r * d.cols;
            for (std::size_t c = 0; c < d.cols; ++c)
                w[c] = static_cast<float>(static_cast<std::int8_t>(p[c])) * s;
        } else if (m.format == M3Format::Int8Group) {
            const std::uint8_t* p = d.pay + r * d.cols;
            for (std::size_t c = 0; c < d.cols; ++c) {
                const std::size_t g = c / d.group_size;
                w[c] = static_cast<float>(static_cast<std::int8_t>(p[c])) *
                       group_scale_at(d, r, g);
            }
        }
    }
    return true;
}

double m3_weight_rel_l2(const M3QuantMatrix& m, const float* W) noexcept {
    std::vector<float> dq;
    if (!m3_dequantize(m, dq) || !W) return std::numeric_limits<double>::infinity();
    double num = 0.0, den = 0.0;
    for (std::size_t i = 0; i < dq.size(); ++i) {
        const double e = static_cast<double>(dq[i]) - W[i];
        num += e * e;
        den += static_cast<double>(W[i]) * W[i];
    }
    return den > 0.0 ? std::sqrt(num / den) : 0.0;
}

void m3_matvec_fp32weights_scalar(const M3QuantMatrix& m, const float* x,
                                  float* y) noexcept {
    RowDecoded d;
    if (!x || !y) return;
    if (!decode_header(m, d)) {
        for (std::size_t r = 0; r < m.rows; ++r) y[r] = 0.0f;
        return;
    }
    for (std::size_t r = 0; r < d.rows; ++r) {
        float acc = 0.0f;
        if (m.format == M3Format::DenseTernaryRow) {
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t row_bytes = ceil_div(d.cols * 2u, 8u);
            const std::uint8_t* p = d.pay + r * row_bytes;
            for (std::size_t c = 0; c < d.cols; ++c) {
                const std::size_t bp = c * 2u;
                const unsigned code = (p[bp / 8u] >> (bp % 8u)) & 3u;
                acc += static_cast<float>(trit_from_code(code)) * s * x[c];
            }
        } else if (m.format == M3Format::SparseBitpacked ||
                   m.format == M3Format::Int8SparseBitpacked) {
            const bool int8 = m.format == M3Format::Int8SparseBitpacked;
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t val_bytes = int8 ? d.k_row
                                               : ceil_div(d.k_row * 2u, 8u);
            const std::uint8_t* rp = d.pay + r * (idx_bytes + val_bytes);
            BitReader br(rp);
            const std::uint8_t* vp = rp + idx_bytes;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                float qv;
                if (int8) {
                    qv = static_cast<float>(static_cast<std::int8_t>(vp[i]));
                } else {
                    const std::size_t bp = i * 2u;
                    const unsigned code = (vp[bp / 8u] >> (bp % 8u)) & 3u;
                    qv = static_cast<float>(trit_from_code(code));
                }
                acc += qv * s * x[idx];
            }
        } else if (m.format == M3Format::SparseBlock16Group) {
            const std::size_t blocks = ceil_div(d.cols, 16u);
            const std::size_t block_bytes = blocks * 2u;
            std::size_t off = 0;
            for (std::size_t rr = 0; rr < r; ++rr) {
                off += block_bytes;
                std::size_t nnz = 0;
                for (std::size_t blk = 0; blk < blocks; ++blk)
                    nnz += static_cast<std::size_t>(__builtin_popcount(
                        get_u16(d.pay, off - block_bytes + blk * 2u)));
                off += ceil_div(nnz * 2u, 8u);
            }
            const std::uint8_t* rp = d.pay + off;
            const std::uint8_t* tp = rp + block_bytes;
            std::size_t ti = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                const std::uint16_t mask = get_u16(rp, blk * 2u);
                for (std::size_t j = 0; j < 16 && blk * 16 + j < d.cols; ++j) {
                    if ((mask >> j) & 1u) {
                        const std::size_t c = blk * 16 + j;
                        const std::size_t g = c / d.group_size;
                        const float s = group_scale_at(d, r, g);
                        const std::size_t bp = ti * 2u;
                        const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                        acc += static_cast<float>(trit_from_code(code)) * s * x[c];
                        ++ti;
                    }
                }
            }
        } else if (m.format == M3Format::SparseOutlierHybrid) {
            const float s = get_f32(d.meta, r * 8u);
            const float os = get_f32(d.meta, r * 8u + 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t trit_bytes = ceil_div(d.k_row * 2u, 8u);
            const std::size_t out_idx_bytes =
                ceil_div(d.outlier_k * d.idxb, 8u);
            const std::size_t sparse_row = idx_bytes + trit_bytes;
            const std::size_t out_row = out_idx_bytes + d.outlier_k;
            const std::uint8_t* rp = d.pay + r * (sparse_row + out_row);
            BitReader br(rp);
            const std::uint8_t* tp = rp + idx_bytes;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                const std::size_t bp = i * 2u;
                const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                acc += static_cast<float>(trit_from_code(code)) * s * x[idx];
            }
            const std::uint8_t* op = rp + sparse_row;
            BitReader ob(op);
            const std::uint8_t* ov = op + out_idx_bytes;
            for (std::size_t i = 0; i < d.outlier_k; ++i) {
                const std::size_t idx = ob.get(static_cast<unsigned>(d.idxb));
                acc += static_cast<float>(static_cast<std::int8_t>(ov[i])) *
                       os * x[idx];
            }
        } else if (m.format == M3Format::Int8Dense) {
            const float s = get_f32(d.meta, r * 4u);
            const std::uint8_t* p = d.pay + r * d.cols;
            for (std::size_t c = 0; c < d.cols; ++c)
                acc += static_cast<float>(static_cast<std::int8_t>(p[c])) *
                       s * x[c];
        } else if (m.format == M3Format::Int8Group) {
            const std::uint8_t* p = d.pay + r * d.cols;
            for (std::size_t c = 0; c < d.cols; ++c) {
                const std::size_t g = c / d.group_size;
                acc += static_cast<float>(static_cast<std::int8_t>(p[c])) *
                       group_scale_at(d, r, g) * x[c];
            }
        }
        y[r] = acc;
    }
}

bool m3_matvec_int8act_scalar(const M3QuantMatrix& m, const float* x,
                              float* y) noexcept {
    RowDecoded d;
    if (!x || !y) return false;
    if (!decode_header(m, d)) return false;
    constexpr std::size_t kMaxLocal = kM3MaxKernelCols;
    if (d.cols > kMaxLocal) return false;
    std::int8_t xq[kMaxLocal];
    float maxabs = 0.0f;
    for (std::size_t c = 0; c < d.cols; ++c) {
        const float a = std::fabs(x[c]);
        if (a > maxabs) maxabs = a;
    }
    const float xscale = maxabs > 0.0f ? maxabs / 127.0f : 0.0f;
    if (xscale > 0.0f) {
        for (std::size_t c = 0; c < d.cols; ++c) {
            float v = std::round(x[c] / xscale);
            v = std::max(-127.0f, std::min(127.0f, v));
            xq[c] = static_cast<std::int8_t>(v);
        }
    } else {
        for (std::size_t c = 0; c < d.cols; ++c) xq[c] = 0;
    }
    for (std::size_t r = 0; r < d.rows; ++r) {
        if (m.format == M3Format::DenseTernaryRow) {
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t row_bytes = ceil_div(d.cols * 2u, 8u);
            const std::uint8_t* p = d.pay + r * row_bytes;
            std::int32_t sum = 0;
            for (std::size_t c = 0; c < d.cols; ++c) {
                const std::size_t bp = c * 2u;
                const unsigned code = (p[bp / 8u] >> (bp % 8u)) & 3u;
                sum += static_cast<std::int32_t>(trit_from_code(code)) * xq[c];
            }
            y[r] = static_cast<float>(sum) * s * xscale;
        } else if (m.format == M3Format::SparseBitpacked) {
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t val_bytes = ceil_div(d.k_row * 2u, 8u);
            const std::uint8_t* rp = d.pay + r * (idx_bytes + val_bytes);
            BitReader br(rp);
            const std::uint8_t* vp = rp + idx_bytes;
            std::int32_t sum = 0;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                const std::size_t bp = i * 2u;
                const unsigned code = (vp[bp / 8u] >> (bp % 8u)) & 3u;
                sum += static_cast<std::int32_t>(trit_from_code(code)) * xq[idx];
            }
            y[r] = static_cast<float>(sum) * s * xscale;
        } else if (m.format == M3Format::Int8SparseBitpacked) {
            const float s = get_f32(d.meta, r * 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::uint8_t* rp = d.pay + r * (idx_bytes + d.k_row);
            BitReader br(rp);
            const std::uint8_t* vp = rp + idx_bytes;
            std::int32_t sum = 0;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                sum += static_cast<std::int32_t>(
                           static_cast<std::int8_t>(vp[i])) * xq[idx];
            }
            y[r] = static_cast<float>(sum) * s * xscale;
        } else if (m.format == M3Format::SparseBlock16Group) {
            const std::size_t blocks = ceil_div(d.cols, 16u);
            const std::size_t block_bytes = blocks * 2u;
            std::size_t off = 0;
            for (std::size_t rr = 0; rr < r; ++rr) {
                off += block_bytes;
                std::size_t nnz = 0;
                for (std::size_t blk = 0; blk < blocks; ++blk)
                    nnz += static_cast<std::size_t>(__builtin_popcount(
                        get_u16(d.pay, off - block_bytes + blk * 2u)));
                off += ceil_div(nnz * 2u, 8u);
            }
            const std::uint8_t* rp = d.pay + off;
            const std::uint8_t* tp = rp + block_bytes;
            std::size_t ti = 0;
            std::int32_t gsum[kMaxLocal];
            for (std::size_t g = 0; g < d.groups; ++g) gsum[g] = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                const std::uint16_t mask = get_u16(rp, blk * 2u);
                for (std::size_t j = 0; j < 16 && blk * 16 + j < d.cols; ++j) {
                    if ((mask >> j) & 1u) {
                        const std::size_t c = blk * 16 + j;
                        const std::size_t bp = ti * 2u;
                        const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                        gsum[c / d.group_size] +=
                            static_cast<std::int32_t>(trit_from_code(code)) *
                            xq[c];
                        ++ti;
                    }
                }
            }
            float acc = 0.0f;
            for (std::size_t g = 0; g < d.groups; ++g)
                acc += static_cast<float>(gsum[g]) *
                       group_scale_at(d, r, g) * xscale;
            y[r] = acc;
        } else if (m.format == M3Format::SparseOutlierHybrid) {
            const float s = get_f32(d.meta, r * 8u);
            const float os = get_f32(d.meta, r * 8u + 4u);
            const std::size_t idx_bytes = ceil_div(d.k_row * d.idxb, 8u);
            const std::size_t trit_bytes = ceil_div(d.k_row * 2u, 8u);
            const std::size_t out_idx_bytes =
                ceil_div(d.outlier_k * d.idxb, 8u);
            const std::size_t sparse_row = idx_bytes + trit_bytes;
            const std::size_t out_row = out_idx_bytes + d.outlier_k;
            const std::uint8_t* rp = d.pay + r * (sparse_row + out_row);
            BitReader br(rp);
            const std::uint8_t* tp = rp + idx_bytes;
            std::int32_t sum_sparse = 0;
            for (std::size_t i = 0; i < d.k_row; ++i) {
                const std::size_t idx = br.get(static_cast<unsigned>(d.idxb));
                const std::size_t bp = i * 2u;
                const unsigned code = (tp[bp / 8u] >> (bp % 8u)) & 3u;
                sum_sparse +=
                    static_cast<std::int32_t>(trit_from_code(code)) * xq[idx];
            }
            const std::uint8_t* op = rp + sparse_row;
            BitReader ob(op);
            const std::uint8_t* ov = op + out_idx_bytes;
            std::int32_t sum_out = 0;
            for (std::size_t i = 0; i < d.outlier_k; ++i) {
                const std::size_t idx = ob.get(static_cast<unsigned>(d.idxb));
                sum_out += static_cast<std::int32_t>(
                               static_cast<std::int8_t>(ov[i])) * xq[idx];
            }
            y[r] = (static_cast<float>(sum_sparse) * s +
                    static_cast<float>(sum_out) * os) * xscale;
        } else if (m.format == M3Format::Int8Dense) {
            const float s = get_f32(d.meta, r * 4u);
            const std::uint8_t* p = d.pay + r * d.cols;
            std::int32_t sum = 0;
            for (std::size_t c = 0; c < d.cols; ++c)
                sum += static_cast<std::int32_t>(
                           static_cast<std::int8_t>(p[c])) * xq[c];
            y[r] = static_cast<float>(sum) * s * xscale;
        } else if (m.format == M3Format::Int8Group) {
            const std::uint8_t* p = d.pay + r * d.cols;
            std::int32_t gsum[kMaxLocal];
            for (std::size_t g = 0; g < d.groups; ++g) gsum[g] = 0;
            for (std::size_t c = 0; c < d.cols; ++c)
                gsum[c / d.group_size] +=
                    static_cast<std::int32_t>(
                        static_cast<std::int8_t>(p[c])) * xq[c];
            float acc = 0.0f;
            for (std::size_t g = 0; g < d.groups; ++g)
                acc += static_cast<float>(gsum[g]) *
                       group_scale_at(d, r, g) * xscale;
            y[r] = acc;
        } else {
            return false;
        }
    }
    return true;
}

const char* m3_qat_mode_name(M3QatMode mode) noexcept {
    switch (mode) {
        case M3QatMode::Fp32: return "fp32_sgd";
        case M3QatMode::Int8DenseRow: return "int8_dense_row_qat";
        case M3QatMode::Int8Group: return "int8_group16_qat";
        case M3QatMode::TernaryDenseRow: return "ternary_dense_row_qat";
        case M3QatMode::TernarySparseD25: return "ternary_sparse_d25_qat";
        case M3QatMode::TernarySparseD50: return "ternary_sparse_d50_qat";
        case M3QatMode::TernaryHybridOutlierD25:
            return "ternary_hybrid_outlier_d25_qat";
        case M3QatMode::TernaryHybridOutlierD50:
            return "ternary_hybrid_outlier_d50_qat";
    }
    return "unknown";
}

void m3_linear_logits(const float* W, std::size_t rows, std::size_t cols,
                      const float* X, std::size_t n, float* logits) noexcept {
    for (std::size_t t = 0; t < n; ++t)
        for (std::size_t r = 0; r < rows; ++r) {
            float acc = 0.0f;
            for (std::size_t c = 0; c < cols; ++c)
                acc += W[r * cols + c] * X[t * cols + c];
            logits[t * rows + r] = acc;
        }
}

namespace {

/* Forward quantized-dequantized weights for the given QAT mode. */
void qat_forward_weights(M3QatMode mode, const std::vector<float>& w,
                         std::size_t rows, std::size_t cols,
                         std::vector<float>& wq) {
    wq.assign(rows * cols, 0.0f);
    if (mode == M3QatMode::Fp32) {
        wq = w;
        return;
    }
    const std::size_t k_group = 16;
    for (std::size_t r = 0; r < rows; ++r) {
        const float* wr = w.data() + r * cols;
        float* wqr = wq.data() + r * cols;
        if (mode == M3QatMode::Int8DenseRow) {
            double maxabs = 0.0;
            for (std::size_t c = 0; c < cols; ++c)
                maxabs = std::max(maxabs, std::fabs(static_cast<double>(wr[c])));
            const double s = maxabs > 0.0 ? maxabs / 127.0 : 0.0;
            for (std::size_t c = 0; c < cols; ++c) {
                const double v = s > 0.0 ? std::round(
                    static_cast<double>(wr[c]) / s) : 0.0;
                const double q = std::max(-127.0, std::min(127.0, v));
                wqr[c] = static_cast<float>(q * s);
            }
        } else if (mode == M3QatMode::Int8Group) {
            for (std::size_t c0 = 0; c0 < cols; c0 += k_group) {
                const std::size_t c1 = std::min(cols, c0 + k_group);
                double maxabs = 0.0;
                for (std::size_t c = c0; c < c1; ++c)
                    maxabs = std::max(maxabs,
                                      std::fabs(static_cast<double>(wr[c])));
                const double s = maxabs > 0.0 ? maxabs / 127.0 : 0.0;
                for (std::size_t c = c0; c < c1; ++c) {
                    const double v = s > 0.0 ? std::round(
                        static_cast<double>(wr[c]) / s) : 0.0;
                    const double q = std::max(-127.0, std::min(127.0, v));
                    wqr[c] = static_cast<float>(q * s);
                }
            }
        } else {
            const bool sparse = mode != M3QatMode::TernaryDenseRow;
            const double dens =
                (mode == M3QatMode::TernarySparseD25 ||
                 mode == M3QatMode::TernaryHybridOutlierD25) ? 0.25
                : (mode == M3QatMode::TernarySparseD50 ||
                   mode == M3QatMode::TernaryHybridOutlierD50) ? 0.50 : 1.0;
            const std::size_t k = sparse
                ? std::max<std::size_t>(1, static_cast<std::size_t>(
                      std::llround(dens * static_cast<double>(cols))))
                : cols;
            std::vector<std::int8_t> q(cols);
            double alpha = 0.0;
            ternary_row(wr, cols, sparse, k, q.data(), alpha);
            for (std::size_t c = 0; c < cols; ++c)
                wqr[c] = static_cast<float>(q[c]) * static_cast<float>(alpha);
            if (mode == M3QatMode::TernaryHybridOutlierD25 ||
                mode == M3QatMode::TernaryHybridOutlierD50) {
                const std::size_t ok = std::max<std::size_t>(
                    1, static_cast<std::size_t>(
                           std::llround(0.10 * static_cast<double>(cols))));
                std::vector<std::size_t> oidx(cols);
                for (std::size_t c = 0; c < cols; ++c) oidx[c] = c;
                std::stable_sort(oidx.begin(), oidx.end(),
                                 [&](std::size_t a, std::size_t b) {
                    const double aa = std::fabs(static_cast<double>(wr[a]) - wqr[a]);
                    const double bb = std::fabs(static_cast<double>(wr[b]) - wqr[b]);
                    if (aa != bb) return aa > bb;
                    return a < b;
                });
                double maxabs = 0.0;
                for (std::size_t i = 0; i < ok && i < cols; ++i)
                    maxabs = std::max(maxabs,
                        std::fabs(static_cast<double>(wr[oidx[i]]) - wqr[oidx[i]]));
                const double os = maxabs > 0.0 ? maxabs / 127.0 : 0.0;
                for (std::size_t i = 0; i < ok && i < cols; ++i) {
                    const std::size_t c = oidx[i];
                    const double res = static_cast<double>(wr[c]) - wqr[c];
                    const double qo = os > 0.0 ? std::max(-127.0,
                        std::min(127.0, std::round(res / os))) : 0.0;
                    wqr[c] = static_cast<float>(static_cast<double>(wqr[c]) +
                                                qo * os);
                }
            }
        }
    }
}

void qat_make_serialized(const std::vector<float>& wq, std::size_t rows,
                         std::size_t cols, M3QatMode mode, M3QatResult& out) {
    if (mode == M3QatMode::Fp32) {
        out.has_serialized = false;
        out.serialized_bytes = rows * cols * sizeof(float);
        out.serialized = M3QuantMatrix{};
        return;
    }
    M3Format fmt = M3Format::DenseTernaryRow;
    M3QuantParams p;
    p.density = 1.0;
    switch (mode) {
        case M3QatMode::Int8DenseRow:
            fmt = M3Format::Int8Dense; break;
        case M3QatMode::Int8Group:
            fmt = M3Format::Int8Group; p.group_size = 16; break;
        case M3QatMode::TernaryDenseRow:
            fmt = M3Format::DenseTernaryRow; break;
        case M3QatMode::TernarySparseD25:
            fmt = M3Format::SparseBitpacked; p.density = 0.25; break;
        case M3QatMode::TernarySparseD50:
            fmt = M3Format::SparseBitpacked; p.density = 0.50; break;
        case M3QatMode::TernaryHybridOutlierD25:
            fmt = M3Format::SparseOutlierHybrid; p.density = 0.25;
            p.outlier_k = std::max<std::size_t>(
                1, static_cast<std::size_t>(
                       std::llround(0.10 * static_cast<double>(cols))));
            break;
        case M3QatMode::TernaryHybridOutlierD50:
            fmt = M3Format::SparseOutlierHybrid; p.density = 0.50;
            p.outlier_k = std::max<std::size_t>(
                1, static_cast<std::size_t>(
                       std::llround(0.10 * static_cast<double>(cols))));
            break;
        default: break;
    }
    if (m3_quantize_ptq(wq.data(), rows, cols, fmt, p, out.serialized)) {
        out.has_serialized = true;
        out.serialized_bytes = out.serialized.total_bytes();
    } else {
        out.has_serialized = false;
        out.serialized_bytes = 0;
    }
}

double accuracy_of(const std::vector<float>& wq, std::size_t rows,
                   std::size_t cols, const float* X, const int* y,
                   std::size_t n) {
    std::vector<float> logits(n * rows);
    m3_linear_logits(wq.data(), rows, cols, X, n, logits.data());
    std::size_t ok = 0;
    for (std::size_t t = 0; t < n; ++t) {
        std::size_t best = 0;
        for (std::size_t r = 1; r < rows; ++r)
            if (logits[t * rows + r] > logits[t * rows + best]) best = r;
        if (static_cast<int>(best) == y[t]) ++ok;
    }
    return n ? static_cast<double>(ok) / static_cast<double>(n) : 0.0;
}

} // namespace

bool m3_qat_train(const float* Xtrain, const int* ytrain, std::size_t ntrain,
                  const float* Xtest, const int* ytest, std::size_t ntest,
                  std::size_t rows, std::size_t cols, M3QatMode mode,
                  std::uint64_t seed, std::size_t epochs, double lr,
                  M3QatResult& out) {
    out = M3QatResult{};
    if (!Xtrain || !ytrain || !Xtest || !ytest) return false;
    if (rows == 0 || cols == 0 || ntrain == 0 || ntest == 0) return false;
    if (cols > kM3MaxKernelCols) return false;
    out.mode = mode;
    out.epochs = epochs;
    out.lr = lr;
    /* Deterministic init from SplitMix64 (small gaussian). */
    std::uint64_t st = seed ? seed : 0x9E3779B97F4A7C15ULL;
    auto rng_next = [&]() {
        std::uint64_t z = (st += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    auto rng_unit = [&]() {
        return static_cast<double>(rng_next() >> 11) /
               static_cast<double>(1ULL << 53);
    };
    auto rng_norm = [&]() {
        double u1 = rng_unit();
        if (u1 < 1e-15) u1 = 1e-15;
        return std::sqrt(-2.0 * std::log(u1)) *
               std::cos(6.2831853071795864769 * rng_unit());
    };
    std::vector<float> w(rows * cols);
    for (std::size_t i = 0; i < w.size(); ++i)
        w[i] = static_cast<float>(0.02 * rng_norm());
    std::vector<float> m1(w.size(), 0.0f), m2v(w.size(), 0.0f);
    const double beta1 = 0.9, beta2 = 0.999, eps = 1e-8;
    std::vector<float> wq, logits(ntrain * rows), grad_l(ntrain * rows),
        grad_w(rows * cols);
    for (std::size_t ep = 1; ep <= epochs; ++ep) {
        qat_forward_weights(mode, w, rows, cols, wq);
        m3_linear_logits(wq.data(), rows, cols, Xtrain, ntrain, logits.data());
        std::size_t correct = 0;
        for (std::size_t t = 0; t < ntrain; ++t) {
            double maxv = logits[t * rows];
            for (std::size_t r = 1; r < rows; ++r)
                maxv = std::max(maxv, static_cast<double>(logits[t * rows + r]));
            double sum = 0.0;
            for (std::size_t r = 0; r < rows; ++r) {
                const double e = std::exp(static_cast<double>(
                    logits[t * rows + r]) - maxv);
                grad_l[t * rows + r] = static_cast<float>(e);
                sum += e;
            }
            std::size_t best = 0;
            for (std::size_t r = 0; r < rows; ++r) {
                grad_l[t * rows + r] =
                    static_cast<float>(grad_l[t * rows + r] / sum);
                if (logits[t * rows + r] > logits[t * rows + best]) best = r;
            }
            grad_l[t * rows + ytrain[t]] -= 1.0f;
            if (static_cast<int>(best) == ytrain[t]) ++correct;
        }
        (void)correct;
        std::fill(grad_w.begin(), grad_w.end(), 0.0f);
        for (std::size_t t = 0; t < ntrain; ++t) {
            const float* x = Xtrain + t * cols;
            for (std::size_t r = 0; r < rows; ++r) {
                const float g = grad_l[t * rows + r] /
                                static_cast<float>(ntrain);
                float* gw = grad_w.data() + r * cols;
                for (std::size_t c = 0; c < cols; ++c)
                    gw[c] += g * x[c];
            }
        }
        const double bc1 = 1.0 - std::pow(beta1, static_cast<double>(ep));
        const double bc2 = 1.0 - std::pow(beta2, static_cast<double>(ep));
        for (std::size_t i = 0; i < w.size(); ++i) {
            const float g = grad_w[i] + 1e-4f * w[i];
            m1[i] = static_cast<float>(beta1 * m1[i] + (1.0 - beta1) * g);
            m2v[i] = static_cast<float>(beta2 * m2v[i] +
                                        (1.0 - beta2) * g * g);
            const double mh = m1[i] / bc1;
            const double vh = m2v[i] / bc2;
            w[i] -= static_cast<float>(lr * mh / (std::sqrt(vh) + eps));
        }
    }
    qat_forward_weights(mode, w, rows, cols, wq);
    out.test_accuracy = accuracy_of(wq, rows, cols, Xtest, ytest, ntest);
    out.train_accuracy = accuracy_of(wq, rows, cols, Xtrain, ytrain, ntrain);
    qat_make_serialized(wq, rows, cols, mode, out);
    if (out.has_serialized) {
        std::vector<float> dq;
        if (m3_dequantize(out.serialized, dq) &&
            dq.size() == rows * cols) {
            out.final_wq = std::move(dq);
            out.test_accuracy = accuracy_of(out.final_wq, rows, cols,
                                            Xtest, ytest, ntest);
            out.train_accuracy = accuracy_of(out.final_wq, rows, cols,
                                             Xtrain, ytrain, ntrain);
        } else {
            out.final_wq = wq;
        }
    } else {
        out.final_wq = wq;
    }
    return true;
}

} // namespace cyber::frontier::p2m3
