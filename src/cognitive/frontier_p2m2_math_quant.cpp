// P2-M2 deeper Phase-2 frontier math / quantization R&D module.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.
// See include/cyber/frontier_p2m2_math_quant.hpp for contracts.

#include "cyber/frontier_p2m2_math_quant.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>
#include <numeric>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_M2_X86 1
#else
#define CYBER_M2_X86 0
#endif

namespace cyber::frontier::p2m2 {

namespace {

constexpr double kPi = 3.1415926535897932384626433832795;

/* ==========================================================================
 * A) Watchdog helpers
 * ========================================================================== */
struct WatchFeat {
    double flip_rate{0.0};
    double slope{0.0};
    double ratio{0.0};
    double conc{0.0};
    double corr{0.0};
    std::uint32_t peak_k{0};
};

WatchFeat compute_feat(const double (*ring)[kM2WatchMaxDim], std::size_t head,
                       std::size_t cap, std::size_t start, std::size_t len,
                       std::size_t d) noexcept {
    WatchFeat f;
    if (len < 2 || d == 0) return f;
    auto at = [&](std::size_t i, std::size_t j) -> double {
        return ring[(head + start + i) % cap][j];
    };
    /* sign flip rate on coordinate 0, matching M1 static convention */
    std::size_t flips = 0;
    for (std::size_t i = 1; i < len; ++i) {
        if ((at(i, 0) >= 0.0) != (at(i - 1, 0) >= 0.0)) ++flips;
    }
    f.flip_rate = static_cast<double>(flips) /
                  static_cast<double>(len - 1);
    /* log-norm regression slope and end ratio */
    double mean_i = 0.0, mean_y = 0.0;
    double ylog[kM2WatchMaxWindow]{};
    double first_norm = 0.0, last_norm = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        double n2 = 0.0;
        for (std::size_t j = 0; j < d; ++j) {
            const double v = at(i, j);
            n2 += v * v;
        }
        const double nrm = std::sqrt(n2);
        if (i == 0) first_norm = nrm;
        if (i + 1 == len) last_norm = nrm;
        ylog[i] = std::log(nrm + 1e-12);
        mean_i += static_cast<double>(i);
        mean_y += ylog[i];
    }
    mean_i /= static_cast<double>(len);
    mean_y /= static_cast<double>(len);
    double num = 0.0, den = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        const double dx = static_cast<double>(i) - mean_i;
        num += dx * (ylog[i] - mean_y);
        den += dx * dx;
    }
    f.slope = den > 0.0 ? num / den : 0.0;
    f.ratio = first_norm > 1e-12 ? last_norm / first_norm : 0.0;
    /* centered per-dimension DFT concentration over non-DC bins */
    const std::size_t nbins = len / 2;
    if (nbins == 0) return f;
    double power[kM2WatchMaxWindow / 2]{};
    for (std::size_t j = 0; j < d; ++j) {
        double meanx = 0.0;
        for (std::size_t i = 0; i < len; ++i) meanx += at(i, j);
        meanx /= static_cast<double>(len);
        for (std::size_t k = 1; k <= nbins; ++k) {
            const double omega =
                2.0 * kPi * static_cast<double>(k) / static_cast<double>(len);
            const double cw = std::cos(omega);
            const double sw = std::sin(omega);
            double c = 1.0, s = 0.0;
            double re = 0.0, im = 0.0;
            for (std::size_t i = 0; i < len; ++i) {
                const double xc = at(i, j) - meanx;
                re += xc * c;
                im += xc * s;
                const double nc = c * cw - s * sw;
                const double ns = s * cw + c * sw;
                c = nc;
                s = ns;
            }
            power[k] += re * re + im * im;
        }
    }
    double total_contrib = 0.0, peak_contrib = 0.0;
    std::size_t peak_k = 0;
    for (std::size_t k = 1; k <= nbins; ++k) {
        const double contrib =
            (k == nbins && len % 2 == 0) ? power[k] : 2.0 * power[k];
        total_contrib += contrib;
        if (contrib > peak_contrib) {
            peak_contrib = contrib;
            peak_k = k;
        }
    }
    f.conc = total_contrib > 0.0 ? peak_contrib / total_contrib : 0.0;
    f.peak_k = static_cast<std::uint32_t>(peak_k);
    if (peak_k > 0) {
        std::size_t lag = static_cast<std::size_t>(
            std::llround(static_cast<double>(len) /
                         static_cast<double>(peak_k)));
        if (lag < 1) lag = 1;
        if (lag >= len) lag = len - 1;
        double best_corr = 0.0;
        for (std::size_t j = 0; j < d; ++j) {
            double meanx = 0.0;
            for (std::size_t i = 0; i < len; ++i) meanx += at(i, j);
            meanx /= static_cast<double>(len);
            double s1 = 0.0, s2 = 0.0, s12 = 0.0;
            for (std::size_t i = lag; i < len; ++i) {
                const double a = at(i, j) - meanx;
                const double b = at(i - lag, j) - meanx;
                s1 += a * a;
                s2 += b * b;
                s12 += a * b;
            }
            const double denom = std::sqrt(s1 * s2);
            if (denom > 0.0) {
                const double c = s12 / denom;
                if (std::fabs(c) > best_corr) best_corr = std::fabs(c);
            }
        }
        f.corr = best_corr;
    }
    return f;
}

bool watch_cfg_valid(const M2WatchConfig& c) noexcept {
    if (c.window < 6 || c.window > kM2WatchMaxWindow || c.window % 2 != 0)
        return false;
    if (c.consec_on < 1 || c.consec_on > c.window) return false;
    if (c.consec_off < 1 || c.consec_off > c.window) return false;
    if (!std::isfinite(c.conc) || c.conc <= 0.0 || c.conc > 1.0) return false;
    if (!std::isfinite(c.slope_floor) || c.slope_floor > 0.0) return false;
    if (!std::isfinite(c.slope_threshold)) return false;
    if (!std::isfinite(c.flip_thr) || c.flip_thr < 0.0 || c.flip_thr > 1.0)
        return false;
    if (!std::isfinite(c.min_ratio) || c.min_ratio < 0.0) return false;
    if (!std::isfinite(c.growth_ratio) || c.growth_ratio <= 1.0) return false;
    if (!std::isfinite(c.growth_min_ratio) || c.growth_min_ratio <= 1.0)
        return false;
    if (!std::isfinite(c.corr_thr) || c.corr_thr < 0.0 || c.corr_thr > 1.0)
        return false;
    switch (c.kind) {
        case M2WatchKind::Majority:
        case M2WatchKind::MajorityHyst:
        case M2WatchKind::Cascade:
        case M2WatchKind::CascadeHyst:
        case M2WatchKind::HybridTuned:
        case M2WatchKind::MultiWindow:
            return true;
    }
    return false;
}

} // namespace

const char* m2_watch_kind_name(M2WatchKind kind) noexcept {
    switch (kind) {
        case M2WatchKind::Majority: return "m2_majority";
        case M2WatchKind::MajorityHyst: return "m2_majority_hyst";
        case M2WatchKind::Cascade: return "m2_cascade";
        case M2WatchKind::CascadeHyst: return "m2_cascade_hyst";
        case M2WatchKind::HybridTuned: return "m2_hybrid_tuned";
        case M2WatchKind::MultiWindow: return "m2_multiwindow";
    }
    return "unknown";
}

M2Watchdog::M2Watchdog(M2WatchConfig cfg) noexcept : cfg_(cfg) {
    valid_ = watch_cfg_valid(cfg_);
    for (std::size_t i = 0; i < kM2WatchMaxWindow; ++i)
        for (std::size_t j = 0; j < kM2WatchMaxDim; ++j) ring_[i][j] = 0.0;
}

void M2Watchdog::reset() noexcept {
    head_ = 0;
    count_ = 0;
    consec_hits_ = 0;
    consec_clean_ = 0;
    tripped_ = false;
}

M2WatchVerdict M2Watchdog::push(const double* state, std::size_t dim) noexcept {
    M2WatchVerdict v;
    if (!valid_ || state == nullptr || dim != 2 ||
        dim > kM2WatchMaxDim) {
        v.invalid = true;
        v.reason = "NODATA:invalid-config";
        return v;
    }
    for (std::size_t j = 0; j < dim; ++j) {
        if (!std::isfinite(state[j])) {
            v.nan_rejected = true;
            v.reason = "NODATA:non-finite";
            return v;
        }
    }
    for (std::size_t j = 0; j < dim; ++j) ring_[head_][j] = state[j];
    head_ = (head_ + 1) % cfg_.window;
    if (count_ < cfg_.window) ++count_;
    if (count_ < cfg_.window) {
        v.insufficient = true;
        v.trip = tripped_;
        v.reason = "NODATA:watch-warmup";
        return v;
    }
    const std::size_t W = cfg_.window;
    const WatchFeat full = compute_feat(ring_, head_, W, 0, W, dim);
    v.flip_rate = full.flip_rate;
    v.slope = full.slope;
    v.growth_ratio = full.ratio;
    v.concentration = full.conc;
    v.correlation = full.corr;
    const std::size_t nbins = W / 2;
    const bool is_nyquist = (full.peak_k == nbins && W % 2 == 0);
    v.period = full.peak_k > 0
                   ? static_cast<std::uint32_t>(std::max<std::size_t>(
                         1, static_cast<std::size_t>(std::llround(
                                static_cast<double>(W) /
                                static_cast<double>(full.peak_k)))))
                   : 0;
    const bool grow =
        (full.slope > cfg_.slope_threshold &&
         full.ratio > cfg_.growth_min_ratio) ||
        full.ratio > cfg_.growth_ratio;
    bool raw = false;
    switch (cfg_.kind) {
        case M2WatchKind::Majority:
        case M2WatchKind::MajorityHyst: {
            const bool comp_flip =
                full.flip_rate > cfg_.flip_thr &&
                full.ratio > cfg_.min_ratio;
            const bool comp_periodic = full.conc >= cfg_.conc;
            const int votes = (comp_flip ? 1 : 0) +
                              (comp_periodic ? 1 : 0) + (grow ? 1 : 0);
            raw = votes >= 2;
            break;
        }
        case M2WatchKind::Cascade:
        case M2WatchKind::CascadeHyst: {
            const bool proposal =
                full.conc >= cfg_.conc && full.ratio >= cfg_.min_ratio;
            const std::size_t S = W / 2;
            const WatchFeat sh =
                compute_feat(ring_, head_, W, W - S, S, dim);
            v.short_concentration = sh.conc;
            const std::size_t expected = static_cast<std::size_t>(
                std::llround(static_cast<double>(full.peak_k) *
                             static_cast<double>(S) /
                             static_cast<double>(W)));
            const bool agree = sh.conc >= cfg_.conc &&
                               (sh.peak_k > expected
                                    ? sh.peak_k - expected
                                    : expected - sh.peak_k) <= 1;
            const bool corr_ok = full.corr >= cfg_.corr_thr;
            const bool confirm = agree || corr_ok;
            const bool gate_ok = is_nyquist || full.slope > cfg_.slope_floor;
            raw = grow || (proposal && confirm && gate_ok);
            break;
        }
        case M2WatchKind::HybridTuned: {
            const bool flip_ok = is_nyquist && full.conc >= cfg_.conc &&
                                 full.ratio >= cfg_.min_ratio &&
                                 (!cfg_.flip_decay_gate ||
                                  full.slope > cfg_.slope_floor);
            const bool osc_ok = !is_nyquist && full.conc >= cfg_.conc &&
                                full.slope > cfg_.slope_floor &&
                                full.ratio >= cfg_.min_ratio;
            raw = grow || flip_ok || osc_ok;
            break;
        }
        case M2WatchKind::MultiWindow: {
            const std::size_t S = W / 2;
            const WatchFeat sh =
                compute_feat(ring_, head_, W, W - S, S, dim);
            v.short_concentration = sh.conc;
            const std::size_t expected = static_cast<std::size_t>(
                std::llround(static_cast<double>(full.peak_k) *
                             static_cast<double>(S) /
                             static_cast<double>(W)));
            const bool peaking =
                full.conc >= cfg_.conc && sh.conc >= cfg_.conc &&
                (sh.peak_k > expected ? sh.peak_k - expected
                                      : expected - sh.peak_k) <= 1;
            const bool gate_ok = is_nyquist || full.slope > cfg_.slope_floor;
            raw = grow || (peaking && gate_ok &&
                           full.ratio >= cfg_.min_ratio);
            break;
        }
    }
    v.raw_hit = raw;
    if (raw) {
        ++consec_hits_;
        consec_clean_ = 0;
        if (consec_hits_ >= cfg_.consec_on) tripped_ = true;
    } else {
        consec_hits_ = 0;
        if (tripped_) {
            ++consec_clean_;
            if (consec_clean_ >= cfg_.consec_off) tripped_ = false;
        }
    }
    v.consec_hits = consec_hits_;
    v.consec_clean = consec_clean_;
    v.trip = tripped_;
    v.insufficient = false;
    if (raw) {
        if (v.period == 2 && is_nyquist)
            v.reason = "TRIP:flip-cycle";
        else if (full.ratio > cfg_.growth_ratio ||
                 (full.slope > cfg_.slope_threshold &&
                  full.ratio > cfg_.growth_min_ratio))
            v.reason = "TRIP:instability";
        else
            v.reason = "TRIP:oscillation";
    } else {
        v.reason = tripped_ ? "LATCH:clearing" : "OK:benign";
    }
    return v;
}

M2WatchVerdict M2Watchdog::push_pair(double x0, double x1) noexcept {
    const double s[2] = {x0, x1};
    return push(s, 2);
}

/* ==========================================================================
 * B) Sparse ternary bitstream formats / kernels
 * ========================================================================== */
namespace {

constexpr std::uint32_t kM2SparseMagic = 0x32545053u; /* "SPT2" LE */
constexpr std::size_t kM2SparseHeaderBytes = 32u;
constexpr std::size_t kM2MaxKernelCols = 8192u;

inline void put_u16(std::uint8_t* b, std::size_t o, std::uint16_t v) noexcept {
    b[o] = static_cast<std::uint8_t>(v & 0xFFu);
    b[o + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
}
inline std::uint16_t get_u16(const std::uint8_t* b, std::size_t o) noexcept {
    return static_cast<std::uint16_t>(b[o] | (b[o + 1] << 8));
}
inline void put_u32(std::uint8_t* b, std::size_t o, std::uint32_t v) noexcept {
    b[o] = static_cast<std::uint8_t>(v & 0xFFu);
    b[o + 1] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    b[o + 2] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    b[o + 3] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
}
inline std::uint32_t get_u32(const std::uint8_t* b, std::size_t o) noexcept {
    return static_cast<std::uint32_t>(b[o]) |
           (static_cast<std::uint32_t>(b[o + 1]) << 8) |
           (static_cast<std::uint32_t>(b[o + 2]) << 16) |
           (static_cast<std::uint32_t>(b[o + 3]) << 24);
}
inline void put_f32(std::uint8_t* b, std::size_t o, float v) noexcept {
    std::memcpy(b + o, &v, 4);
}
inline float get_f32(const std::uint8_t* b, std::size_t o) noexcept {
    float v = 0.0f;
    std::memcpy(&v, b + o, 4);
    return v;
}
std::uint32_t fnv1a32(const std::uint8_t* d, std::size_t n) noexcept {
    std::uint32_t h = 2166136261u;
    for (std::size_t i = 0; i < n; ++i) {
        h ^= static_cast<std::uint32_t>(d[i]);
        h *= 16777619u;
    }
    return h;
}
void append_varint(std::vector<std::uint8_t>& out, std::uint32_t v) {
    while (v >= 0x80u) {
        out.push_back(static_cast<std::uint8_t>((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    out.push_back(static_cast<std::uint8_t>(v));
}
bool read_varint(const std::uint8_t* p, std::size_t& pos, std::size_t end,
                 std::uint32_t& out) noexcept {
    std::uint32_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 5; ++i) {
        if (pos >= end) return false;
        const std::uint8_t b = p[pos++];
        v |= static_cast<std::uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) {
            out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}
constexpr std::int8_t trit_from_code(unsigned code) noexcept {
    return static_cast<std::int8_t>(static_cast<int>(code) - 1);
}
constexpr std::uint8_t code_from_trit(std::int8_t t) noexcept {
    return t < 0 ? 0u : (t > 0 ? 2u : 1u);
}
void append_packed_trits(std::vector<std::uint8_t>& out,
                         const std::int8_t* trits, std::size_t n) {
    const std::size_t nb = (n + 3) / 4;
    const std::size_t base = out.size();
    out.resize(base + nb, 0u);
    for (std::size_t i = 0; i < n; ++i) {
        const unsigned shift = 2u * static_cast<unsigned>(i % 4);
        out[base + i / 4] |= static_cast<std::uint8_t>(
            code_from_trit(trits[i]) << shift);
    }
}
inline std::int8_t read_packed_trit(const std::uint8_t* trit_bytes,
                                    std::size_t i) noexcept {
    const unsigned code =
        (trit_bytes[i / 4] >> (2u * (i % 4))) & 3u;
    return trit_from_code(code);
}

struct RowQuant {
    std::vector<std::int32_t> cols; /* sorted ascending support */
    std::vector<std::int8_t> trits;
    std::vector<std::int8_t> i8;
    float scale{0.0f};
    double alpha{0.0};
};

std::size_t support_count(double density, std::size_t cols) noexcept {
    if (density >= 1.0) return cols;
    long long k = std::llround(density * static_cast<double>(cols));
    if (k < 1) k = 1;
    if (k > static_cast<long long>(cols)) k = cols;
    return static_cast<std::size_t>(k);
}

void calibrate_ternary_row(const float* w, const std::vector<std::int32_t>& cols,
                           std::vector<std::int8_t>& trits, float& scale,
                           double& alpha_out) {
    const std::size_t n = cols.size();
    trits.assign(n, 0);
    double abs_sum = 0.0;
    for (std::int32_t c : cols)
        abs_sum += std::fabs(static_cast<double>(w[c]));
    const double mean_abs = n ? abs_sum / static_cast<double>(n) : 0.0;
    if (!(mean_abs > 0.0)) {
        scale = 0.0f;
        alpha_out = 0.0;
        return;
    }
    std::vector<std::int8_t> tmp(n, 0);
    double best_mse = std::numeric_limits<double>::infinity();
    double best_scale = 0.0;
    double best_alpha = 0.20;
    for (int ai = 20; ai <= 100; ai += 5) {
        const double a = static_cast<double>(ai) * 0.01;
        const double delta = a * mean_abs;
        double dot = 0.0;
        std::size_t nz = 0;
        for (std::size_t i = 0; i < n; ++i) {
            const double v = static_cast<double>(w[cols[i]]);
            std::int8_t t = 0;
            if (v > delta) t = 1;
            else if (v < -delta) t = -1;
            tmp[i] = t;
            if (t != 0) {
                dot += v * static_cast<double>(t);
                ++nz;
            }
        }
        const double sc = nz > 0 ? dot / static_cast<double>(nz) : 0.0;
        double mse = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double e = static_cast<double>(w[cols[i]]) -
                             sc * static_cast<double>(tmp[i]);
            mse += e * e;
        }
        if (mse < best_mse) {
            best_mse = mse;
            best_scale = sc;
            best_alpha = a;
            trits = tmp;
        }
    }
    scale = static_cast<float>(best_scale);
    alpha_out = best_alpha;
}

void select_support(const float* w, std::size_t cols, double density,
                    std::vector<std::int32_t>& cols_out) {
    const std::size_t k = support_count(density, cols);
    cols_out.resize(cols);
    std::iota(cols_out.begin(), cols_out.end(), 0);
    if (k < cols) {
        std::nth_element(cols_out.begin(), cols_out.begin() + k,
                         cols_out.end(),
                         [&](std::int32_t a, std::int32_t b) {
                             const double fa =
                                 std::fabs(static_cast<double>(w[a]));
                             const double fb =
                                 std::fabs(static_cast<double>(w[b]));
                             if (fa != fb) return fa > fb;
                             return a < b;
                         });
        cols_out.resize(k);
    }
    std::sort(cols_out.begin(), cols_out.end());
}

void quantize_row_int8(const float* w, const std::vector<std::int32_t>& cols,
                       float& scale, std::vector<std::int8_t>& vals) {
    vals.assign(cols.size(), 0);
    double maxabs = 0.0;
    for (std::int32_t c : cols)
        maxabs = std::max(maxabs, std::fabs(static_cast<double>(w[c])));
    if (!(maxabs > 0.0)) {
        scale = 0.0f;
        return;
    }
    scale = static_cast<float>(maxabs / 127.0);
    const double inv = 1.0 / static_cast<double>(scale);
    for (std::size_t i = 0; i < cols.size(); ++i) {
        long q = std::lround(static_cast<double>(w[cols[i]]) * inv);
        if (q > 127) q = 127;
        if (q < -127) q = -127;
        vals[i] = static_cast<std::int8_t>(q);
    }
}

struct RowView {
    const std::uint8_t* payload{nullptr};
    std::size_t plen{0};
    float scale{0.0f};
    std::uint32_t nnz{0};
    std::uint8_t mode{0};
};

bool meta_offsets(const M2QuantizedMatrix& m, std::size_t& off_meta,
                  std::size_t& off_scales, std::size_t& off_nnz,
                  std::size_t& off_mode, std::size_t& off_payload) noexcept {
    if (m.bytes.size() < kM2SparseHeaderBytes + 4u) return false;
    if (m.rows == 0 || m.cols == 0 || m.rows > 65536 || m.cols > 65536)
        return false;
    const std::size_t meta = 4u * (m.rows + 1u) + 4u * m.rows +
                             4u * m.rows +
                             (m.format == M2SparseFormat::HybridRow
                                  ? m.rows
                                  : 0u);
    off_meta = kM2SparseHeaderBytes;
    off_scales = off_meta + 4u * (m.rows + 1u);
    off_nnz = off_scales + 4u * m.rows;
    off_mode = off_nnz + 4u * m.rows;
    off_payload = off_meta + meta;
    return off_payload + 4u <= m.bytes.size();
}

bool row_view(const M2QuantizedMatrix& m, std::size_t r, RowView& v) noexcept {
    std::size_t om, os, on, omode, op;
    if (!meta_offsets(m, om, os, on, omode, op)) return false;
    if (r >= m.rows) return false;
    const std::size_t end_meta = op;
    if (end_meta > m.bytes.size()) return false;
    const std::uint32_t o0 = get_u32(m.bytes.data(), om + 4u * r);
    const std::uint32_t o1 = get_u32(m.bytes.data(), om + 4u * (r + 1u));
    if (o1 < o0) return false;
    const std::size_t payload_cap = m.bytes.size() - 4u - op;
    if (o1 > payload_cap) return false;
    v.payload = m.bytes.data() + op + o0;
    v.plen = static_cast<std::size_t>(o1 - o0);
    v.scale = get_f32(m.bytes.data(), os + 4u * r);
    v.nnz = get_u32(m.bytes.data(), on + 4u * r);
    v.mode = m.format == M2SparseFormat::HybridRow
                 ? m.bytes[omode + r]
                 : 0u;
    return true;
}

} // namespace

const char* m2_sparse_format_name(M2SparseFormat fmt) noexcept {
    switch (fmt) {
        case M2SparseFormat::DensePacked2: return "dense_packed2_rowcalib";
        case M2SparseFormat::SparseIndexed: return "sparse_indexed_v1";
        case M2SparseFormat::SparseBlock8: return "sparse_block8_v1";
        case M2SparseFormat::SparseBlock16: return "sparse_block16_v1";
        case M2SparseFormat::SparseBlock32: return "sparse_block32_v1";
        case M2SparseFormat::HybridRow: return "hybrid_rowencode_v1";
        case M2SparseFormat::Int8SparseIndexed: return "int8_sparse_indexed_v1";
        case M2SparseFormat::Int8Dense: return "int8_dense_row";
    }
    return "unknown";
}

bool m2_sparse_quantize(const float* W, std::size_t rows, std::size_t cols,
                        M2SparseFormat format, std::size_t block_size,
                        double density, M2QuantizedMatrix& out) {
    if (W == nullptr || rows == 0 || cols == 0 || rows > 65536 ||
        cols > 65536)
        return false;
    if (!(density > 0.0 && density <= 1.0) || !std::isfinite(density))
        return false;
    if (format > M2SparseFormat::Int8Dense) return false;
    if ((format == M2SparseFormat::SparseBlock8 && block_size != 8) ||
        (format == M2SparseFormat::SparseBlock16 && block_size != 16) ||
        (format == M2SparseFormat::SparseBlock32 && block_size != 32))
        return false;
    for (std::size_t i = 0; i < rows * cols; ++i)
        if (!std::isfinite(W[i])) return false;

    std::vector<std::uint8_t> payload;
    std::vector<std::uint8_t> row_mode(rows, 0u);
    std::vector<std::uint32_t> row_off(rows + 1u, 0u);
    std::vector<float> row_scale(rows, 0.0f);
    std::vector<std::uint32_t> row_nnz(rows, 0u);
    double alpha_sum = 0.0;
    std::uint64_t nnz_total = 0;
    std::vector<std::int32_t> support;
    RowQuant qdense, qsparse;

    for (std::size_t r = 0; r < rows; ++r) {
        const float* w = W + r * cols;
        row_off[r] = static_cast<std::uint32_t>(payload.size());
        if (format == M2SparseFormat::DensePacked2 ||
            format == M2SparseFormat::Int8Dense) {
            qdense.cols.resize(cols);
            std::iota(qdense.cols.begin(), qdense.cols.end(), 0);
            if (format == M2SparseFormat::DensePacked2) {
                calibrate_ternary_row(w, qdense.cols, qdense.trits,
                                      qdense.scale, qdense.alpha);
                append_packed_trits(payload, qdense.trits.data(), cols);
                row_scale[r] = qdense.scale;
                row_nnz[r] = static_cast<std::uint32_t>(cols);
                alpha_sum += qdense.alpha;
                nnz_total += cols;
            } else {
                quantize_row_int8(w, qdense.cols, qdense.scale, qdense.i8);
                payload.insert(payload.end(), qdense.i8.begin(), qdense.i8.end());
                row_scale[r] = qdense.scale;
                row_nnz[r] = static_cast<std::uint32_t>(cols);
                nnz_total += cols;
            }
        } else if (format == M2SparseFormat::SparseIndexed ||
                   format == M2SparseFormat::Int8SparseIndexed ||
                   format == M2SparseFormat::HybridRow) {
            select_support(w, cols, density, support);
            if (format == M2SparseFormat::Int8SparseIndexed) {
                quantize_row_int8(w, support, qsparse.scale, qsparse.i8);
                const std::size_t base = payload.size();
                std::uint32_t prev = 0xFFFFFFFFu;
                for (std::size_t i = 0; i < support.size(); ++i) {
                    const std::uint32_t c = support[i];
                    append_varint(payload,
                                  i == 0 ? c : (c - prev - 1u));
                    prev = c;
                }
                (void)base;
                payload.insert(payload.end(), qsparse.i8.begin(),
                               qsparse.i8.end());
                row_scale[r] = qsparse.scale;
                row_nnz[r] = static_cast<std::uint32_t>(support.size());
                nnz_total += support.size();
            } else if (format == M2SparseFormat::SparseIndexed) {
                calibrate_ternary_row(w, support, qsparse.trits,
                                      qsparse.scale, qsparse.alpha);
                std::uint32_t prev = 0xFFFFFFFFu;
                for (std::size_t i = 0; i < support.size(); ++i) {
                    const std::uint32_t c = support[i];
                    append_varint(payload,
                                  i == 0 ? c : (c - prev - 1u));
                    prev = c;
                }
                append_packed_trits(payload, qsparse.trits.data(),
                                    support.size());
                row_scale[r] = qsparse.scale;
                row_nnz[r] = static_cast<std::uint32_t>(support.size());
                alpha_sum += qsparse.alpha;
                nnz_total += support.size();
            } else { /* HybridRow */
                /* dense option over all columns */
                qdense.cols.resize(cols);
                std::iota(qdense.cols.begin(), qdense.cols.end(), 0);
                calibrate_ternary_row(w, qdense.cols, qdense.trits,
                                      qdense.scale, qdense.alpha);
                const std::size_t dense_bytes = (cols + 3u) / 4u;
                /* sparse option */
                calibrate_ternary_row(w, support, qsparse.trits,
                                      qsparse.scale, qsparse.alpha);
                std::uint32_t prev = 0xFFFFFFFFu;
                std::vector<std::uint8_t> tmp;
                for (std::size_t i = 0; i < support.size(); ++i) {
                    append_varint(tmp, i == 0 ? support[i]
                                              : (support[i] - prev - 1u));
                    prev = support[i];
                }
                const std::size_t sparse_bytes =
                    tmp.size() + (support.size() + 3u) / 4u;
                if (sparse_bytes < dense_bytes) {
                    row_mode[r] = 1u;
                    payload.insert(payload.end(), tmp.begin(), tmp.end());
                    append_packed_trits(payload, qsparse.trits.data(),
                                        support.size());
                    row_scale[r] = qsparse.scale;
                    row_nnz[r] = static_cast<std::uint32_t>(support.size());
                    alpha_sum += qsparse.alpha;
                    nnz_total += support.size();
                } else {
                    row_mode[r] = 0u;
                    append_packed_trits(payload, qdense.trits.data(), cols);
                    row_scale[r] = qdense.scale;
                    row_nnz[r] = static_cast<std::uint32_t>(cols);
                    alpha_sum += qdense.alpha;
                    nnz_total += cols;
                }
            }
        } else { /* SparseBlock8/16/32 */
            const std::size_t B = block_size;
            select_support(w, cols, density, support);
            calibrate_ternary_row(w, support, qsparse.trits,
                                  qsparse.scale, qsparse.alpha);
            const std::size_t blocks = (cols + B - 1u) / B;
            const std::size_t mask_bytes_per_block = B / 8u;
            const std::size_t masks_len = blocks * mask_bytes_per_block;
            const std::size_t base = payload.size();
            payload.resize(base + masks_len, 0u);
            for (std::size_t i = 0; i < support.size(); ++i) {
                const std::size_t c = static_cast<std::size_t>(support[i]);
                const std::size_t blk = c / B;
                const std::size_t bit = c % B;
                payload[base + blk * mask_bytes_per_block + bit / 8u] |=
                    static_cast<std::uint8_t>(1u << (bit % 8u));
            }
            append_packed_trits(payload, qsparse.trits.data(), support.size());
            row_scale[r] = qsparse.scale;
            row_nnz[r] = static_cast<std::uint32_t>(support.size());
            alpha_sum += qsparse.alpha;
            nnz_total += support.size();
        }
    }
    row_off[rows] = static_cast<std::uint32_t>(payload.size());
    const std::size_t meta_bytes =
        4u * (rows + 1u) + 4u * rows + 4u * rows +
        (format == M2SparseFormat::HybridRow ? rows : 0u);
    const std::size_t pad =
        (4u - ((kM2SparseHeaderBytes + meta_bytes + payload.size()) % 4u)) % 4u;
    std::vector<std::uint8_t> bytes(kM2SparseHeaderBytes + meta_bytes +
                                    payload.size() + pad + 4u, 0u);
    put_u32(bytes.data(), 0, kM2SparseMagic);
    put_u16(bytes.data(), 4, 1u);
    bytes[6] = static_cast<std::uint8_t>(format);
    bytes[7] = static_cast<std::uint8_t>(
        format == M2SparseFormat::SparseBlock8 ? 8u
        : format == M2SparseFormat::SparseBlock16 ? 16u
        : format == M2SparseFormat::SparseBlock32 ? 32u
                                                : 0u);
    put_u32(bytes.data(), 8, static_cast<std::uint32_t>(rows));
    put_u32(bytes.data(), 12, static_cast<std::uint32_t>(cols));
    put_f32(bytes.data(), 16, static_cast<float>(density));
    put_f32(bytes.data(), 20,
            static_cast<float>(alpha_sum / static_cast<double>(rows)));
    put_u32(bytes.data(), 24, static_cast<std::uint32_t>(meta_bytes));
    put_u32(bytes.data(), 28, static_cast<std::uint32_t>(nnz_total));
    std::size_t om = kM2SparseHeaderBytes;
    for (std::size_t r = 0; r <= rows; ++r)
        put_u32(bytes.data(), om + 4u * r, row_off[r]);
    std::size_t os = om + 4u * (rows + 1u);
    for (std::size_t r = 0; r < rows; ++r)
        put_f32(bytes.data(), os + 4u * r, row_scale[r]);
    std::size_t on = os + 4u * rows;
    for (std::size_t r = 0; r < rows; ++r)
        put_u32(bytes.data(), on + 4u * r, row_nnz[r]);
    if (format == M2SparseFormat::HybridRow) {
        const std::size_t omode = on + 4u * rows;
        for (std::size_t r = 0; r < rows; ++r) bytes[omode + r] = row_mode[r];
    }
    const std::size_t op = kM2SparseHeaderBytes + meta_bytes;
    if (!payload.empty())
        std::memcpy(bytes.data() + op, payload.data(), payload.size());
    const std::size_t checksum_off = op + payload.size() + pad;
    put_u32(bytes.data(), checksum_off,
            fnv1a32(bytes.data(), checksum_off));

    out = M2QuantizedMatrix{};
    out.format = format;
    out.rows = rows;
    out.cols = cols;
    out.block_size =
        bytes[7] == 8u ? 8u : (bytes[7] == 16u ? 16u : (bytes[7] == 32u ? 32u : 0u));
    out.density = density;
    out.alpha_used = alpha_sum / static_cast<double>(rows);
    out.header_bytes = kM2SparseHeaderBytes;
    out.meta_bytes = meta_bytes;
    out.payload_bytes = payload.size();
    out.padding_bytes = pad;
    out.checksum_bytes = 4u;
    out.nnz_total = static_cast<std::size_t>(nnz_total);
    out.bytes = std::move(bytes);
    return m2_sparse_validate(out);
}

bool m2_sparse_validate(const M2QuantizedMatrix& m) noexcept {
    if (m.bytes.size() < kM2SparseHeaderBytes + 4u) return false;
    const std::uint8_t* b = m.bytes.data();
    if (get_u32(b, 0) != kM2SparseMagic) return false;
    if (get_u16(b, 4) != 1u) return false;
    const std::uint8_t fmt = b[6];
    if (fmt > static_cast<std::uint8_t>(M2SparseFormat::Int8Dense)) return false;
    const std::uint32_t rows = get_u32(b, 8);
    const std::uint32_t cols = get_u32(b, 12);
    if (rows == 0 || cols == 0 || rows > 65536 || cols > 65536) return false;
    if (rows != m.rows || cols != m.cols) return false;
    if (b[7] != static_cast<std::uint8_t>(m.block_size)) return false;
    const std::size_t meta = get_u32(b, 24);
    const std::size_t expect_meta =
        4u * (rows + 1u) + 4u * rows + 4u * rows +
        (fmt == static_cast<std::uint8_t>(M2SparseFormat::HybridRow)
             ? rows
             : 0u);
    if (meta != expect_meta) return false;
    if (b[7] != 0u && b[7] != 8u && b[7] != 16u && b[7] != 32u) return false;
    if ((fmt == static_cast<std::uint8_t>(M2SparseFormat::SparseBlock8) &&
         b[7] != 8u) ||
        (fmt == static_cast<std::uint8_t>(M2SparseFormat::SparseBlock16) &&
         b[7] != 16u) ||
        (fmt == static_cast<std::uint8_t>(M2SparseFormat::SparseBlock32) &&
         b[7] != 32u))
        return false;
    if (m.format != static_cast<M2SparseFormat>(fmt)) return false;
    if (static_cast<std::size_t>(kM2SparseHeaderBytes) + meta + 4u >
        m.bytes.size())
        return false;
    const std::size_t payload_off = kM2SparseHeaderBytes + meta;
    const std::size_t payload_cap = m.bytes.size() - 4u - payload_off;
    const std::size_t om = kM2SparseHeaderBytes;
    const std::size_t os = om + 4u * (rows + 1u);
    const std::size_t on = os + 4u * rows;
    const std::size_t omode = on + 4u * rows;
    if (get_u32(b, om) != 0u) return false;
    std::uint32_t prev_off = 0;
    std::uint64_t nnz_sum = 0;
    for (std::size_t r = 0; r <= rows; ++r) {
        const std::uint32_t off = get_u32(b, om + 4u * r);
        if (off < prev_off || off > payload_cap) return false;
        prev_off = off;
    }
    for (std::size_t r = 0; r < rows; ++r) {
        const float sc = get_f32(b, os + 4u * r);
        if (!std::isfinite(sc)) return false;
        const std::uint32_t nnz = get_u32(b, on + 4u * r);
        nnz_sum += nnz;
        const std::uint8_t mode =
            fmt == static_cast<std::uint8_t>(M2SparseFormat::HybridRow)
                ? b[omode + r]
                : 0u;
        if (fmt == static_cast<std::uint8_t>(M2SparseFormat::HybridRow) &&
            mode > 1u)
            return false;
        const std::uint32_t o0 = get_u32(b, om + 4u * r);
        const std::uint32_t o1 = get_u32(b, om + 4u * (r + 1u));
        const std::size_t plen = o1 - o0;
        const std::uint8_t* p = b + payload_off + o0;
        const M2SparseFormat f = static_cast<M2SparseFormat>(fmt);
        auto check_trits = [&](const std::uint8_t* tp, std::size_t count) {
            for (std::size_t i = 0; i < count; ++i) {
                const unsigned code =
                    (tp[i / 4] >> (2u * (i % 4))) & 3u;
                if (code == 3u) return false;
            }
            return true;
        };
        if (f == M2SparseFormat::DensePacked2) {
            if (nnz != cols) return false;
            const std::size_t nb = (cols + 3u) / 4u;
            if (plen != nb) return false;
            if (!check_trits(p, cols)) return false;
        } else if (f == M2SparseFormat::SparseIndexed ||
                   f == M2SparseFormat::HybridRow) {
            bool sparse_mode = true;
            if (f == M2SparseFormat::HybridRow && mode == 0u) sparse_mode = false;
            if (!sparse_mode) {
                if (nnz != cols) return false;
                const std::size_t nb = (cols + 3u) / 4u;
                if (plen != nb) return false;
                if (!check_trits(p, cols)) return false;
            } else {
                if (nnz > cols) return false;
                const std::size_t trit_bytes = (nnz + 3u) / 4u;
                if (plen < trit_bytes) return false;
                const std::size_t var_end = plen - trit_bytes;
                std::size_t pos = 0;
                std::uint32_t prev = 0xFFFFFFFFu;
                for (std::uint32_t i = 0; i < nnz; ++i) {
                    std::uint32_t delta = 0;
                    if (!read_varint(p, pos, var_end, delta)) return false;
                    const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
                    if (col >= cols) return false;
                    prev = col;
                }
                if (pos != var_end) return false;
                if (!check_trits(p + var_end, nnz)) return false;
            }
        } else if (f == M2SparseFormat::Int8SparseIndexed) {
            if (nnz > cols) return false;
            if (plen < nnz) return false;
            const std::size_t var_end = plen - nnz;
            std::size_t pos = 0;
            std::uint32_t prev = 0xFFFFFFFFu;
            for (std::uint32_t i = 0; i < nnz; ++i) {
                std::uint32_t delta = 0;
                if (!read_varint(p, pos, var_end, delta)) return false;
                const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
                if (col >= cols) return false;
                prev = col;
            }
            if (pos != var_end) return false;
        } else if (f == M2SparseFormat::Int8Dense) {
            if (nnz != cols || plen != cols) return false;
        } else {
            const std::size_t B = b[7];
            if (B != 8 && B != 16 && B != 32) return false;
            const std::size_t blocks = (cols + B - 1u) / B;
            const std::size_t mb = B / 8u;
            const std::size_t masks_len = blocks * mb;
            const std::size_t trit_bytes = (nnz + 3u) / 4u;
            if (plen != masks_len + trit_bytes) return false;
            std::size_t bits = 0;
            for (std::size_t i = 0; i < masks_len; ++i)
                bits += static_cast<std::size_t>(__builtin_popcount(
                    static_cast<unsigned>(p[i])));
            if (bits != nnz) return false;
            if (!check_trits(p + masks_len, nnz)) return false;
        }
    }
    if (nnz_sum != static_cast<std::uint64_t>(get_u32(b, 28))) return false;
    if (static_cast<std::size_t>(get_u32(b, 28)) != m.nnz_total) return false;
    const std::size_t crc_off = m.bytes.size() - 4u;
    if (get_u32(b, crc_off) != fnv1a32(b, crc_off)) return false;
    return true;
}

bool m2_sparse_dequantize(const M2QuantizedMatrix& m, std::vector<float>& out) {
    if (!m2_sparse_validate(m)) return false;
    out.assign(m.rows * m.cols, 0.0f);
    for (std::size_t r = 0; r < m.rows; ++r) {
        RowView v;
        if (!row_view(m, r, v)) return false;
        float* y = out.data() + r * m.cols;
        const float sc = v.scale;
        if (m.format == M2SparseFormat::Int8Dense) {
            for (std::size_t c = 0; c < m.cols; ++c)
                y[c] = static_cast<float>(
                           static_cast<std::int8_t>(v.payload[c])) *
                       sc;
        } else if (m.format == M2SparseFormat::DensePacked2 ||
                   (m.format == M2SparseFormat::HybridRow && v.mode == 0u)) {
            for (std::size_t c = 0; c < m.cols; ++c) {
                const std::int8_t t = read_packed_trit(v.payload, c);
                y[c] = static_cast<float>(t) * sc;
            }
        } else if (m.format == M2SparseFormat::SparseIndexed ||
                   m.format == M2SparseFormat::Int8SparseIndexed ||
                   (m.format == M2SparseFormat::HybridRow && v.mode == 1u)) {
            const std::size_t k = v.nnz;
            const bool i8 = m.format == M2SparseFormat::Int8SparseIndexed;
            const std::size_t val_bytes = i8 ? k : (k + 3u) / 4u;
            if (v.plen < val_bytes) return false;
            const std::size_t var_end = v.plen - val_bytes;
            const std::uint8_t* vals = v.payload + var_end;
            std::size_t pos = 0;
            std::uint32_t prev = 0xFFFFFFFFu;
            for (std::size_t i = 0; i < k; ++i) {
                std::uint32_t delta = 0;
                if (!read_varint(v.payload, pos, var_end, delta))
                    return false;
                const std::uint32_t col =
                    i == 0 ? delta : delta + 1u + prev;
                if (col >= m.cols) return false;
                prev = col;
                const std::int8_t val =
                    i8 ? static_cast<std::int8_t>(vals[i])
                       : read_packed_trit(vals, i);
                y[col] = static_cast<float>(val) * sc;
            }
        } else { /* block */
            const std::size_t B = m.block_size;
            const std::size_t blocks = (m.cols + B - 1u) / B;
            const std::size_t mb = B / 8u;
            const std::size_t masks_len = blocks * mb;
            const std::uint8_t* tp = v.payload + masks_len;
            std::size_t ti = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                std::uint32_t mask = 0;
                for (std::size_t k = 0; k < mb; ++k)
                    mask |= static_cast<std::uint32_t>(
                                v.payload[blk * mb + k])
                            << (8u * k);
                for (std::size_t bit = 0; bit < B; ++bit) {
                    if ((mask >> bit) & 1u) {
                        const std::size_t c = blk * B + bit;
                        if (c >= m.cols) return false;
                        y[c] = static_cast<float>(
                                   read_packed_trit(tp, ti++)) *
                               sc;
                    }
                }
            }
        }
    }
    return true;
}

double m2_sparse_weight_rel_l2(const M2QuantizedMatrix& m,
                               const float* W) noexcept {
    if (W == nullptr || m.rows == 0 || m.cols == 0) return 0.0;
    std::vector<float> deq;
    if (!m2_sparse_dequantize(m, deq)) return 0.0;
    double num = 0.0, den = 0.0;
    const std::size_t n = m.rows * m.cols;
    for (std::size_t i = 0; i < n; ++i) {
        const double e = static_cast<double>(W[i]) -
                         static_cast<double>(deq[i]);
        num += e * e;
        den += static_cast<double>(W[i]) * static_cast<double>(W[i]);
    }
    if (!(den > 0.0)) return num > 0.0 ? std::numeric_limits<double>::infinity() : 0.0;
    return std::sqrt(num / den);
}

void m2_matvec_fp32_scalar(const float* W, std::size_t rows, std::size_t cols,
                           const float* x, float* y) noexcept {
    for (std::size_t r = 0; r < rows; ++r) {
        float acc = 0.0f;
        const float* wr = W + r * cols;
        for (std::size_t c = 0; c < cols; ++c) acc += wr[c] * x[c];
        y[r] = acc;
    }
}

bool m2_avx2_available() noexcept {
#if CYBER_M2_X86
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

#if CYBER_M2_X86
__attribute__((target("avx2")))
static void fp32_matvec_avx2_kernel(const float* W, std::size_t rows,
                                    std::size_t cols, const float* x,
                                    float* y) noexcept {
    for (std::size_t r = 0; r < rows; ++r) {
        const float* wr = W + r * cols;
        __m256 vac = _mm256_setzero_ps();
        std::size_t c = 0;
        for (; c + 8 <= cols; c += 8) {
            const __m256 vw = _mm256_loadu_ps(wr + c);
            const __m256 vx = _mm256_loadu_ps(x + c);
            vac = _mm256_add_ps(vac, _mm256_mul_ps(vw, vx));
        }
        alignas(32) float lanes[8];
        _mm256_store_ps(lanes, vac);
        float acc = 0.0f;
        for (int i = 0; i < 8; ++i) acc += lanes[i];
        for (; c < cols; ++c) acc += wr[c] * x[c];
        y[r] = acc;
    }
}
#endif

void m2_matvec_fp32_avx2(const float* W, std::size_t rows, std::size_t cols,
                         const float* x, float* y) noexcept {
#if CYBER_M2_X86
    if (m2_avx2_available()) {
        fp32_matvec_avx2_kernel(W, rows, cols, x, y);
        return;
    }
#endif
    m2_matvec_fp32_scalar(W, rows, cols, x, y);
}

namespace {

inline void decode_trit_row_indices(const std::uint8_t* p, std::size_t plen,
                                    std::uint32_t k, std::uint32_t cols,
                                    std::int32_t* idx,
                                    std::int8_t* trits) noexcept {
    const std::size_t trit_bytes = (k + 3u) / 4u;
    const std::size_t var_end = plen - trit_bytes;
    const std::uint8_t* tp = p + var_end;
    std::size_t pos = 0;
    std::uint32_t prev = 0xFFFFFFFFu;
    for (std::uint32_t i = 0; i < k; ++i) {
        std::uint32_t delta = 0;
        (void)read_varint(p, pos, var_end, delta);
        const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
        (void)cols;
        prev = col;
        idx[i] = static_cast<std::int32_t>(col);
        trits[i] = read_packed_trit(tp, i);
    }
}

inline void decode_int8_sparse_indices(const std::uint8_t* p, std::size_t plen,
                                       std::uint32_t k, std::int32_t* idx,
                                       std::int8_t* vals) noexcept {
    const std::size_t var_end = plen - k;
    const std::uint8_t* vp = p + var_end;
    std::size_t pos = 0;
    std::uint32_t prev = 0xFFFFFFFFu;
    for (std::uint32_t i = 0; i < k; ++i) {
        std::uint32_t delta = 0;
        (void)read_varint(p, pos, var_end, delta);
        const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
        prev = col;
        idx[i] = static_cast<std::int32_t>(col);
        vals[i] = static_cast<std::int8_t>(vp[i]);
    }
}

inline void decode_block_entries(const std::uint8_t* p, std::size_t plen,
                                 std::uint32_t cols, std::size_t B,
                                 std::int32_t* idx, std::int8_t* trits) noexcept {
    const std::size_t blocks = (cols + B - 1u) / B;
    const std::size_t mb = B / 8u;
    const std::size_t masks_len = blocks * mb;
    const std::uint8_t* tp = p + masks_len;
    std::size_t ti = 0;
    for (std::size_t blk = 0; blk < blocks; ++blk) {
        std::uint32_t mask = 0;
        for (std::size_t k = 0; k < mb; ++k)
            mask |= static_cast<std::uint32_t>(p[blk * mb + k]) << (8u * k);
        for (std::size_t bit = 0; bit < B; ++bit) {
            if ((mask >> bit) & 1u) {
                idx[ti] = static_cast<std::int32_t>(blk * B + bit);
                trits[ti] = read_packed_trit(tp, ti);
                ++ti;
            }
        }
    }
    (void)plen;
}

struct ExpandLut {
    std::int8_t e[256][4];
    ExpandLut() {
        for (int b = 0; b < 256; ++b) {
            for (int j = 0; j < 4; ++j) {
                const unsigned code =
                    (static_cast<unsigned>(b) >> (2 * j)) & 3u;
                e[b][j] = trit_from_code(code == 3u ? 1u : code);
            }
        }
    }
};
const ExpandLut& expand_lut() {
    static const ExpandLut lut;
    return lut;
}

thread_local std::int8_t tl_xq[kM2MaxKernelCols];
thread_local std::int32_t tl_xq32[kM2MaxKernelCols];
thread_local std::int8_t tl_wbuf[kM2MaxKernelCols];
thread_local std::int32_t tl_idx[kM2MaxKernelCols];
thread_local std::int32_t tl_w32[kM2MaxKernelCols];
thread_local std::int8_t tl_trits[kM2MaxKernelCols];

inline bool quantize_x_internal(const float* x, std::size_t cols,
                                float& xscale) noexcept {
    if (x == nullptr || cols == 0 || cols > kM2MaxKernelCols) return false;
    float absmax = 0.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        const float a = std::fabs(x[c]);
        if (!std::isfinite(a)) return false;
        if (a > absmax) absmax = a;
    }
    if (!(absmax > 0.0f)) {
        xscale = 0.0f;
        for (std::size_t c = 0; c < cols; ++c) {
            tl_xq[c] = 0;
            tl_xq32[c] = 0;
        }
        return true;
    }
    xscale = absmax / 127.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        long q = std::lround(static_cast<double>(x[c] / xscale));
        if (q > 127) q = 127;
        if (q < -127) q = -127;
        tl_xq[c] = static_cast<std::int8_t>(q);
        tl_xq32[c] = static_cast<std::int32_t>(q);
    }
    return true;
}

inline void store_y(float* y, std::size_t r, std::int32_t sum, float row_scale,
                    float xscale) noexcept {
    y[r] = static_cast<float>(sum) * (row_scale * xscale);
}

/* Scalar decoder/accumulator for every format; also used as parity twin. */
inline bool scalar_row_dot(const M2QuantizedMatrix& m, const RowView& v,
                           std::size_t r, std::size_t cols,
                           std::int32_t& sum) noexcept {
    sum = 0;
    const M2SparseFormat f = m.format;
    if (f == M2SparseFormat::Int8Dense) {
        if (v.plen != cols) return false;
        for (std::size_t c = 0; c < cols; ++c)
            sum += static_cast<std::int32_t>(
                       static_cast<std::int8_t>(v.payload[c])) *
                   tl_xq[c];
    } else if (f == M2SparseFormat::DensePacked2 ||
               (f == M2SparseFormat::HybridRow && v.mode == 0u)) {
        if (v.plen != (cols + 3u) / 4u) return false;
        for (std::size_t c = 0; c < cols; ++c)
            sum += static_cast<std::int32_t>(
                       read_packed_trit(v.payload, c)) *
                   tl_xq[c];
    } else if (f == M2SparseFormat::SparseIndexed ||
               (f == M2SparseFormat::HybridRow && v.mode == 1u)) {
        const std::uint32_t k = v.nnz;
        if (k > kM2MaxKernelCols || v.plen < (k + 3u) / 4u) return false;
        decode_trit_row_indices(v.payload, v.plen, k,
                                static_cast<std::uint32_t>(cols), tl_idx,
                                tl_trits);
        for (std::uint32_t i = 0; i < k; ++i)
            sum += static_cast<std::int32_t>(tl_trits[i]) *
                   tl_xq[tl_idx[i]];
    } else if (f == M2SparseFormat::Int8SparseIndexed) {
        const std::uint32_t k = v.nnz;
        if (k > kM2MaxKernelCols || v.plen < k) return false;
        decode_int8_sparse_indices(v.payload, v.plen, k, tl_idx, tl_trits);
        for (std::uint32_t i = 0; i < k; ++i)
            sum += static_cast<std::int32_t>(tl_trits[i]) *
                   tl_xq[tl_idx[i]];
    } else {
        const std::uint32_t k = v.nnz;
        if (k > kM2MaxKernelCols) return false;
        decode_block_entries(v.payload, v.plen,
                             static_cast<std::uint32_t>(cols), m.block_size,
                             tl_idx, tl_trits);
        for (std::uint32_t i = 0; i < k; ++i)
            sum += static_cast<std::int32_t>(tl_trits[i]) *
                   tl_xq[tl_idx[i]];
    }
    (void)r;
    return true;
}

} // namespace

bool m2_quantize_x_int8(const float* x, std::size_t cols,
                        std::vector<std::int8_t>& xq, float& xscale) noexcept {
    if (x == nullptr || cols == 0) return false;
    xq.assign(cols, 0);
    float absmax = 0.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        if (!std::isfinite(x[c])) return false;
        const float a = std::fabs(x[c]);
        if (a > absmax) absmax = a;
    }
    if (!(absmax > 0.0f)) {
        xscale = 0.0f;
        return true;
    }
    xscale = absmax / 127.0f;
    for (std::size_t c = 0; c < cols; ++c) {
        long q = std::lround(static_cast<double>(x[c] / xscale));
        if (q > 127) q = 127;
        if (q < -127) q = -127;
        xq[c] = static_cast<std::int8_t>(q);
    }
    return true;
}

void m2_matvec_fp32weights_scalar(const M2QuantizedMatrix& m, const float* x,
                                  float* y) noexcept {
    if (!m2_sparse_validate(m)) {
        for (std::size_t r = 0; r < m.rows; ++r) y[r] = 0.0f;
        return;
    }
    for (std::size_t r = 0; r < m.rows; ++r) {
        RowView v;
        if (!row_view(m, r, v)) {
            y[r] = 0.0f;
            continue;
        }
        float acc = 0.0f;
        const float sc = v.scale;
        const M2SparseFormat f = m.format;
        if (f == M2SparseFormat::Int8Dense) {
            for (std::size_t c = 0; c < m.cols; ++c)
                acc += (static_cast<float>(
                            static_cast<std::int8_t>(v.payload[c])) *
                        sc) *
                       x[c];
        } else if (f == M2SparseFormat::DensePacked2 ||
                   (f == M2SparseFormat::HybridRow && v.mode == 0u)) {
            for (std::size_t c = 0; c < m.cols; ++c)
                acc += (static_cast<float>(read_packed_trit(v.payload, c)) *
                        sc) *
                       x[c];
        } else if (f == M2SparseFormat::SparseIndexed ||
                   f == M2SparseFormat::Int8SparseIndexed ||
                   (f == M2SparseFormat::HybridRow && v.mode == 1u)) {
            const std::size_t k = v.nnz;
            const bool i8 = f == M2SparseFormat::Int8SparseIndexed;
            const std::size_t val_bytes = i8 ? k : (k + 3u) / 4u;
            const std::size_t var_end = v.plen - val_bytes;
            const std::uint8_t* vals = v.payload + var_end;
            std::size_t pos = 0;
            std::uint32_t prev = 0xFFFFFFFFu;
            for (std::size_t i = 0; i < k; ++i) {
                std::uint32_t delta = 0;
                read_varint(v.payload, pos, var_end, delta);
                const std::uint32_t col =
                    i == 0 ? delta : delta + 1u + prev;
                prev = col;
                const std::int8_t val =
                    i8 ? static_cast<std::int8_t>(vals[i])
                       : read_packed_trit(vals, i);
                acc += (static_cast<float>(val) * sc) * x[col];
            }
        } else {
            const std::size_t B = m.block_size;
            const std::size_t blocks = (m.cols + B - 1u) / B;
            const std::size_t mb = B / 8u;
            const std::size_t masks_len = blocks * mb;
            const std::uint8_t* tp = v.payload + masks_len;
            std::size_t ti = 0;
            for (std::size_t blk = 0; blk < blocks; ++blk) {
                std::uint32_t mask = 0;
                for (std::size_t k = 0; k < mb; ++k)
                    mask |= static_cast<std::uint32_t>(
                                v.payload[blk * mb + k])
                            << (8u * k);
                for (std::size_t bit = 0; bit < B; ++bit) {
                    if ((mask >> bit) & 1u) {
                        const std::size_t c = blk * B + bit;
                        acc += (static_cast<float>(
                                    read_packed_trit(tp, ti++)) *
                                sc) *
                               x[c];
                    }
                }
            }
        }
        y[r] = acc;
    }
}

bool m2_sparse_matvec_int8act_scalar(const M2QuantizedMatrix& m, const float* x,
                                     float* y) noexcept {
    if (x == nullptr || y == nullptr || m.cols > kM2MaxKernelCols ||
        m.cols == 0)
        return false;
    float xscale = 0.0f;
    if (!quantize_x_internal(x, m.cols, xscale)) return false;
    for (std::size_t r = 0; r < m.rows; ++r) {
        RowView v;
        if (!row_view(m, r, v)) return false;
        std::int32_t sum = 0;
        if (!scalar_row_dot(m, v, r, m.cols, sum)) return false;
        store_y(y, r, sum, v.scale, xscale);
    }
    return true;
}

#if CYBER_M2_X86
__attribute__((target("avx2")))
static std::int32_t dot16_int8_avx2(const std::int8_t* w, const std::int8_t* xq,
                                    std::size_t n) noexcept {
    std::int32_t total = 0;
    std::size_t i = 0;
    __m256i acc = _mm256_setzero_si256();
    for (; i + 16 <= n; i += 16) {
        const __m128i wb = _mm_loadu_si128(
            reinterpret_cast<const __m128i*>(w + i));
        const __m128i xb = _mm_loadu_si128(
            reinterpret_cast<const __m128i*>(xq + i));
        const __m256i w16 = _mm256_cvtepi8_epi16(wb);
        const __m256i x16 = _mm256_cvtepi8_epi16(xb);
        const __m256i prod = _mm256_madd_epi16(w16, x16);
        acc = _mm256_add_epi32(acc, prod);
    }
    alignas(32) std::int32_t lanes[8];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    for (int j = 0; j < 8; ++j) total += lanes[j];
    for (; i < n; ++i)
        total += static_cast<std::int32_t>(w[i]) *
                 static_cast<std::int32_t>(xq[i]);
    return total;
}

__attribute__((target("avx2")))
static std::int32_t dot_gather_avx2(const std::int32_t* idx,
                                    const std::int32_t* w32,
                                    const std::int32_t* xq32,
                                    std::uint32_t n) noexcept {
    std::int32_t total = 0;
    std::uint32_t i = 0;
    __m256i acc = _mm256_setzero_si256();
    for (; i + 8 <= n; i += 8) {
        const __m256i vi = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(idx + i));
        const __m256i vx = _mm256_i32gather_epi32(xq32, vi, 4);
        const __m256i vw = _mm256_loadu_si256(
            reinterpret_cast<const __m256i*>(w32 + i));
        acc = _mm256_add_epi32(acc, _mm256_mullo_epi32(vx, vw));
    }
    alignas(32) std::int32_t lanes[8];
    _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
    for (int j = 0; j < 8; ++j) total += lanes[j];
    for (; i < n; ++i) total += w32[i] * xq32[idx[i]];
    return total;
}

__attribute__((target("avx2")))
static void decode_trit_row_to_buffers_avx2(const std::uint8_t* p,
                                            std::size_t plen, std::uint32_t k,
                                            std::int32_t* idx,
                                            std::int32_t* w32) noexcept {
    const std::size_t var_end = plen - (k + 3u) / 4u;
    const std::uint8_t* tp = p + var_end;
    std::size_t pos = 0;
    std::uint32_t prev = 0xFFFFFFFFu;
    for (std::uint32_t i = 0; i < k; ++i) {
        std::uint32_t delta = 0;
        (void)read_varint(p, pos, var_end, delta);
        const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
        prev = col;
        idx[i] = static_cast<std::int32_t>(col);
        w32[i] = static_cast<std::int32_t>(read_packed_trit(tp, i));
    }
}

__attribute__((target("avx2")))
static void decode_int8_sparse_to_buffers_avx2(const std::uint8_t* p,
                                               std::size_t plen, std::uint32_t k,
                                               std::int32_t* idx,
                                               std::int32_t* w32) noexcept {
    const std::size_t var_end = plen - k;
    const std::uint8_t* vp = p + var_end;
    std::size_t pos = 0;
    std::uint32_t prev = 0xFFFFFFFFu;
    for (std::uint32_t i = 0; i < k; ++i) {
        std::uint32_t delta = 0;
        (void)read_varint(p, pos, var_end, delta);
        const std::uint32_t col = i == 0 ? delta : delta + 1u + prev;
        prev = col;
        idx[i] = static_cast<std::int32_t>(col);
        w32[i] = static_cast<std::int32_t>(
            static_cast<std::int8_t>(vp[i]));
    }
}

__attribute__((target("avx2")))
static void decode_block_to_buffers_avx2(const std::uint8_t* p,
                                         std::uint32_t cols, std::size_t B,
                                         std::int32_t* idx,
                                         std::int32_t* w32) noexcept {
    const std::size_t blocks = (cols + B - 1u) / B;
    const std::size_t mb = B / 8u;
    const std::uint8_t* tp = p + blocks * mb;
    std::size_t ti = 0;
    for (std::size_t blk = 0; blk < blocks; ++blk) {
        std::uint32_t mask = 0;
        for (std::size_t k = 0; k < mb; ++k)
            mask |= static_cast<std::uint32_t>(p[blk * mb + k]) << (8u * k);
        for (std::size_t bit = 0; bit < B; ++bit) {
            if ((mask >> bit) & 1u) {
                idx[ti] = static_cast<std::int32_t>(blk * B + bit);
                w32[ti] = static_cast<std::int32_t>(read_packed_trit(tp, ti));
                ++ti;
            }
        }
    }
}

__attribute__((target("avx2")))
static void decode_dense_packed2_buf_avx2(const std::uint8_t* p,
                                          std::size_t cols,
                                          std::int8_t* wbuf) noexcept {
    const ExpandLut& lut = expand_lut();
    const std::size_t nbytes = (cols + 3u) / 4u;
    std::size_t out = 0;
    for (std::size_t b = 0; b < nbytes; ++b) {
        const std::int8_t* e = lut.e[p[b]];
        for (int j = 0; j < 4 && out < cols; ++j) wbuf[out++] = e[j];
    }
}

__attribute__((target("avx2")))
static bool sparse_int8act_avx2_kernel(const M2QuantizedMatrix& m,
                                       std::size_t rows, std::size_t cols,
                                       float xscale, float* y) noexcept {
    for (std::size_t r = 0; r < rows; ++r) {
        RowView v;
        if (!row_view(m, r, v)) return false;
        std::int32_t sum = 0;
        const M2SparseFormat f = m.format;
        if (f == M2SparseFormat::Int8Dense) {
            if (v.plen != cols) return false;
            sum = dot16_int8_avx2(reinterpret_cast<const std::int8_t*>(v.payload),
                                  tl_xq, cols);
        } else if (f == M2SparseFormat::DensePacked2 ||
                   (f == M2SparseFormat::HybridRow && v.mode == 0u)) {
            if (v.plen != (cols + 3u) / 4u) return false;
            decode_dense_packed2_buf_avx2(v.payload, cols, tl_wbuf);
            sum = dot16_int8_avx2(tl_wbuf, tl_xq, cols);
        } else if (f == M2SparseFormat::SparseIndexed ||
                   (f == M2SparseFormat::HybridRow && v.mode == 1u)) {
            const std::uint32_t k = v.nnz;
            if (k > kM2MaxKernelCols || v.plen < (k + 3u) / 4u) return false;
            decode_trit_row_to_buffers_avx2(v.payload, v.plen, k, tl_idx,
                                            tl_w32);
            sum = dot_gather_avx2(tl_idx, tl_w32, tl_xq32, k);
        } else if (f == M2SparseFormat::Int8SparseIndexed) {
            const std::uint32_t k = v.nnz;
            if (k > kM2MaxKernelCols || v.plen < k) return false;
            decode_int8_sparse_to_buffers_avx2(v.payload, v.plen, k, tl_idx,
                                               tl_w32);
            sum = dot_gather_avx2(tl_idx, tl_w32, tl_xq32, k);
        } else {
            const std::uint32_t k = v.nnz;
            if (k > kM2MaxKernelCols) return false;
            decode_block_to_buffers_avx2(v.payload,
                                         static_cast<std::uint32_t>(cols),
                                         m.block_size, tl_idx, tl_w32);
            sum = dot_gather_avx2(tl_idx, tl_w32, tl_xq32, k);
        }
        store_y(y, r, sum, v.scale, xscale);
    }
    return true;
}
#endif

bool m2_sparse_matvec_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                   float* y) noexcept {
#if CYBER_M2_X86
    if (!m2_avx2_available()) return false;
    if (x == nullptr || y == nullptr || m.cols > kM2MaxKernelCols ||
        m.cols == 0)
        return false;
    float xscale = 0.0f;
    if (!quantize_x_internal(x, m.cols, xscale)) return false;
    return sparse_int8act_avx2_kernel(m, m.rows, m.cols, xscale, y);
#else
    (void)m; (void)x; (void)y;
    return false;
#endif
}

bool m2_dense_packed2_int8act_scalar(const M2QuantizedMatrix& m,
                                     const float* x, float* y) noexcept {
    if (m.format != M2SparseFormat::DensePacked2 &&
        !(m.format == M2SparseFormat::HybridRow))
        return false;
    return m2_sparse_matvec_int8act_scalar(m, x, y);
}

bool m2_dense_packed2_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                   float* y) noexcept {
    if (m.format != M2SparseFormat::DensePacked2 &&
        !(m.format == M2SparseFormat::HybridRow))
        return false;
    return m2_sparse_matvec_int8act_avx2(m, x, y);
}

bool m2_int8_dense_int8act_scalar(const M2QuantizedMatrix& m, const float* x,
                                  float* y) noexcept {
    if (m.format != M2SparseFormat::Int8Dense) return false;
    return m2_sparse_matvec_int8act_scalar(m, x, y);
}

bool m2_int8_dense_int8act_avx2(const M2QuantizedMatrix& m, const float* x,
                                float* y) noexcept {
    if (m.format != M2SparseFormat::Int8Dense) return false;
    return m2_sparse_matvec_int8act_avx2(m, x, y);
}

/* ==========================================================================
 * C) Concrete radix / crit-bit cache prototype
 * ========================================================================== */
namespace {

template <typename T>
struct AlignedArray {
    T* data{nullptr};
    std::size_t count{0};
    std::size_t alloc_bytes{0};
    AlignedArray() = default;
    ~AlignedArray() { release(); }
    AlignedArray(const AlignedArray&) = delete;
    AlignedArray& operator=(const AlignedArray&) = delete;
    AlignedArray(AlignedArray&& o) noexcept
        : data(o.data), count(o.count), alloc_bytes(o.alloc_bytes) {
        o.data = nullptr; o.count = 0; o.alloc_bytes = 0;
    }
    AlignedArray& operator=(AlignedArray&& o) noexcept {
        if (this != &o) {
            release();
            data = o.data; count = o.count; alloc_bytes = o.alloc_bytes;
            o.data = nullptr; o.count = 0; o.alloc_bytes = 0;
        }
        return *this;
    }
    void allocate(std::size_t n) {
        release();
        if (n == 0) return;
        count = n;
        const std::size_t raw = n * sizeof(T);
        alloc_bytes = (raw + 63u) & ~static_cast<std::size_t>(63u);
        void* p = ::operator new(alloc_bytes, std::align_val_t(64));
        data = static_cast<T*>(p);
    }
    void release() noexcept {
        if (data) {
            ::operator delete(static_cast<void*>(data), std::align_val_t(64));
        }
        data = nullptr; count = 0; alloc_bytes = 0;
    }
    std::size_t used_bytes() const noexcept { return count * sizeof(T); }
};

struct BinNode {
    std::uint32_t c0;
    std::uint32_t c1;
    std::uint32_t pad0;
    std::uint32_t pad1;
};
struct DenseRadix256Node {
    std::uint32_t child[256];
};
struct CompactRadixNode {
    std::uint64_t bitmap;
    std::uint32_t pool_off;
    std::uint32_t pad;
};
struct CompactRadix256Node {
    std::uint64_t bitmap[4];
    std::uint32_t pool_off;
    std::uint32_t pad;
};
struct CritNode {
    std::uint32_t tag;   /* high bit = leaf; else bit index 0..23 */
    std::uint32_t x;     /* internal: child0; leaf: key */
    std::uint32_t y;     /* internal: child1; leaf: payload */
    std::uint32_t pad;
};

constexpr std::uint32_t kMissing = 0xFFFFFFFFu;
constexpr std::uint32_t kLeafFlag = 0x80000000u;

} // namespace

struct M2Cache::Impl {
    M2CacheKind kind{M2CacheKind::BinaryDense};
    AlignedArray<std::uint8_t> arena;
    std::size_t nodes_count{0};
    std::size_t nodes_bytes{0};
    std::size_t pool_count{0};
    std::size_t pool_bytes{0};
    std::size_t leaves_bytes{0};
    std::size_t max_depth{0};
    std::uint32_t root{0};
    bool crit_prefetch{false};

    std::uint32_t* pool_ptr() noexcept {
        return reinterpret_cast<std::uint32_t*>(arena.data + nodes_bytes);
    }
    const std::uint32_t* pool_ptr() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(arena.data + nodes_bytes);
    }
    BinNode* bin_nodes() noexcept {
        return reinterpret_cast<BinNode*>(arena.data);
    }
    const BinNode* bin_nodes() const noexcept {
        return reinterpret_cast<const BinNode*>(arena.data);
    }
    DenseRadix256Node* r256dense_nodes() noexcept {
        return reinterpret_cast<DenseRadix256Node*>(arena.data);
    }
    const DenseRadix256Node* r256dense_nodes() const noexcept {
        return reinterpret_cast<const DenseRadix256Node*>(arena.data);
    }
    CompactRadixNode* r64_nodes() noexcept {
        return reinterpret_cast<CompactRadixNode*>(arena.data);
    }
    const CompactRadixNode* r64_nodes() const noexcept {
        return reinterpret_cast<const CompactRadixNode*>(arena.data);
    }
    CompactRadix256Node* r256c_nodes() noexcept {
        return reinterpret_cast<CompactRadix256Node*>(arena.data);
    }
    const CompactRadix256Node* r256c_nodes() const noexcept {
        return reinterpret_cast<const CompactRadix256Node*>(arena.data);
    }
    CritNode* crit_nodes() noexcept {
        return reinterpret_cast<CritNode*>(arena.data);
    }
    const CritNode* crit_nodes() const noexcept {
        return reinterpret_cast<const CritNode*>(arena.data);
    }
    std::uint32_t* leaf_ptr() noexcept {
        return reinterpret_cast<std::uint32_t*>(
            arena.data + nodes_bytes + pool_bytes);
    }
    const std::uint32_t* leaf_ptr() const noexcept {
        return reinterpret_cast<const std::uint32_t*>(
            arena.data + nodes_bytes + pool_bytes);
    }
};

inline std::uint64_t line_of(const void* p) noexcept {
    return reinterpret_cast<std::uint64_t>(p) &
           ~static_cast<std::uint64_t>(kM2LineBytes - 1u);
}
inline std::uint32_t popcount64(std::uint64_t v) noexcept {
    return static_cast<std::uint32_t>(__builtin_popcountll(v));
}

/* Compact bitmap radix build helper: temp node with children vector, then
 * flattened into arena node + child pool. */

const char* m2_cache_kind_name(M2CacheKind kind) noexcept {
    switch (kind) {
        case M2CacheKind::BinaryDense: return "m2_binary_dense";
        case M2CacheKind::Radix256Dense: return "m2_radix256_dense";
        case M2CacheKind::Radix256Compact: return "m2_radix256_compact";
        case M2CacheKind::Radix64Compact: return "m2_radix64_compact";
        case M2CacheKind::Radix60Compact: return "m2_radix60_compact";
        case M2CacheKind::CritBitCompact: return "m2_critbit_compact";
        case M2CacheKind::CritBitPrefetch: return "m2_critbit_prefetch";
    }
    return "unknown";
}

M2Cache::M2Cache() : impl_(new Impl()) {}
M2Cache::~M2Cache() { delete impl_; }
M2Cache::M2Cache(M2Cache&& o) noexcept : impl_(o.impl_), kind_(o.kind_),
                                         stats_(o.stats_) {
    o.impl_ = nullptr;
    o.kind_ = -1;
}
M2Cache& M2Cache::operator=(M2Cache&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_;
        kind_ = o.kind_;
        stats_ = o.stats_;
        o.impl_ = nullptr;
        o.kind_ = -1;
    }
    return *this;
}

void M2Cache::clear() {
    if (!impl_) impl_ = new Impl();
    *impl_ = Impl();
    kind_ = -1;
    stats_ = M2CacheStats{};
}

bool M2Cache::build(M2CacheKind kind, const std::vector<std::uint32_t>& keys) {
    if (!impl_) impl_ = new Impl();
    *impl_ = Impl();
    kind_ = -1;
    stats_ = M2CacheStats{};
    if (keys.empty()) return false;
    for (std::uint32_t k : keys)
        if (k >= kM2KeyLimit) return false;
    std::vector<std::uint32_t> sorted = keys;
    std::sort(sorted.begin(), sorted.end());
    if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end())
        return false;

    Impl& im = *impl_;
    im.kind = kind;
    stats_.kind = kind;
    stats_.keys = keys.size();
    std::size_t arena_bytes = 0;

    if (kind == M2CacheKind::BinaryDense) {
        std::vector<BinNode> nodes;
        nodes.reserve(keys.size() * 8 + 1);
        auto new_node = [&]() -> std::uint32_t {
            BinNode n{kMissing, kMissing, 0, 0};
            nodes.push_back(n);
            return static_cast<std::uint32_t>(nodes.size() - 1u);
        };
        const std::uint32_t root = new_node();
        std::size_t max_depth = 0;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            std::uint32_t cur = root;
            std::size_t depth = 0;
            for (int bitpos = 23; bitpos >= 0; --bitpos) {
                ++depth;
                const unsigned b = (keys[i] >> bitpos) & 1u;
                const std::uint32_t child =
                    b ? nodes[cur].c1 : nodes[cur].c0;
                if (child == kMissing) {
                    const std::uint32_t nn = new_node();
                    if (b) nodes[cur].c1 = nn;
                    else nodes[cur].c0 = nn;
                    cur = nn;
                } else {
                    cur = child;
                }
            }
            nodes[cur].c0 = 0xFFFFFFFEu;
            nodes[cur].c1 = static_cast<std::uint32_t>(i);
            if (depth > max_depth) max_depth = depth;
        }
        im.nodes_count = nodes.size();
        im.nodes_bytes = nodes.size() * sizeof(BinNode);
        im.max_depth = max_depth;
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = im.nodes_bytes;
        stats_.max_depth = im.max_depth;
        stats_.base_address = 0;
        arena_bytes = im.nodes_bytes;
        im.arena.allocate(arena_bytes);
        for (std::size_t i = 0; i < nodes.size(); ++i)
            im.bin_nodes()[i] = nodes[i];
        stats_.padding_bytes = im.arena.alloc_bytes - im.nodes_bytes;
        stats_.total_bytes = im.arena.alloc_bytes;
        stats_.base_address =
            reinterpret_cast<std::uint64_t>(im.arena.data);
        im.max_depth = max_depth;
    } else if (kind == M2CacheKind::Radix256Dense) {
        std::vector<DenseRadix256Node> nodes;
        auto new_node = [&]() -> std::uint32_t {
            DenseRadix256Node n;
            for (int i = 0; i < 256; ++i) n.child[i] = kMissing;
            nodes.push_back(n);
            return static_cast<std::uint32_t>(nodes.size() - 1u);
        };
        const std::uint32_t root = new_node();
        std::vector<std::uint32_t> leaves;
        std::size_t max_depth = 3;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const std::uint32_t k = keys[i];
            std::uint32_t cur = root;
            const std::uint32_t digits[3] = {(k >> 16) & 255u,
                                             (k >> 8) & 255u, k & 255u};
            for (int lvl = 0; lvl < 3; ++lvl) {
                if (lvl == 2) {
                    leaves.push_back(static_cast<std::uint32_t>(i));
                    nodes[cur].child[digits[lvl]] =
                        static_cast<std::uint32_t>(leaves.size() - 1u);
                } else {
                    const std::uint32_t ch = nodes[cur].child[digits[lvl]];
                    if (ch == kMissing) {
                        const std::uint32_t nn = new_node();
                        nodes[cur].child[digits[lvl]] = nn;
                        cur = nn;
                    } else {
                        cur = ch;
                    }
                }
            }
        }
        im.nodes_count = nodes.size();
        im.nodes_bytes = nodes.size() * sizeof(DenseRadix256Node);
        im.leaves_bytes = leaves.size() * sizeof(std::uint32_t);
        im.max_depth = max_depth;
        im.root = root;
        arena_bytes = im.nodes_bytes + im.leaves_bytes;
        im.arena.allocate(arena_bytes);
        for (std::size_t i = 0; i < nodes.size(); ++i)
            im.r256dense_nodes()[i] = nodes[i];
        for (std::size_t i = 0; i < leaves.size(); ++i)
            im.leaf_ptr()[i] = leaves[i];
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = im.nodes_bytes + im.leaves_bytes;
        stats_.max_depth = max_depth;
        stats_.base_address =
            reinterpret_cast<std::uint64_t>(im.arena.data);
        stats_.padding_bytes = im.arena.alloc_bytes - arena_bytes;
        stats_.total_bytes = im.arena.alloc_bytes;
    } else if (kind == M2CacheKind::CritBitCompact ||
               kind == M2CacheKind::CritBitPrefetch) {
        im.crit_prefetch = kind == M2CacheKind::CritBitPrefetch;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
        pairs.reserve(keys.size());
        for (std::size_t i = 0; i < keys.size(); ++i)
            pairs.push_back({keys[i], static_cast<std::uint32_t>(i)});
        std::sort(pairs.begin(), pairs.end());
        std::vector<CritNode> nodes;
        nodes.reserve(2 * keys.size());
        std::size_t max_depth = 0;
        struct Builder {
            const std::vector<std::pair<std::uint32_t, std::uint32_t>>& p;
            std::vector<CritNode>& n;
            std::size_t& md;
            std::uint32_t rec(std::size_t l, std::size_t r, std::size_t d) {
                if (d > md) md = d;
                if (r - l == 1) {
                    CritNode leaf{kLeafFlag, p[l].first, p[l].second, 0};
                    n.push_back(leaf);
                    return static_cast<std::uint32_t>(n.size() - 1u);
                }
                const std::uint32_t x = p[l].first ^ p[r - 1].first;
                const std::uint32_t bit =
                    31u - static_cast<std::uint32_t>(__builtin_clz(x));
                std::size_t lo = l, hi = r;
                while (lo < hi) {
                    const std::size_t mid = (lo + hi) / 2;
                    if (((p[mid].first >> bit) & 1u) == 0u) lo = mid + 1;
                    else hi = mid;
                }
                const std::size_t m = lo;
                const std::uint32_t c0 = rec(l, m, d + 1);
                const std::uint32_t c1 = rec(m, r, d + 1);
                CritNode node{bit, c0, c1, 0};
                n.push_back(node);
                return static_cast<std::uint32_t>(n.size() - 1u);
            }
        };
        Builder b{pairs, nodes, max_depth};
        const std::uint32_t root = b.rec(0, pairs.size(), 0);
        im.nodes_count = nodes.size();
        im.nodes_bytes = nodes.size() * sizeof(CritNode);
        im.max_depth = max_depth;
        im.root = root;
        arena_bytes = im.nodes_bytes;
        im.arena.allocate(arena_bytes);
        for (std::size_t i = 0; i < nodes.size(); ++i)
            im.crit_nodes()[i] = nodes[i];
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = im.nodes_bytes;
        stats_.max_depth = max_depth;
        stats_.base_address =
            reinterpret_cast<std::uint64_t>(im.arena.data);
        stats_.padding_bytes = im.arena.alloc_bytes - arena_bytes;
        stats_.total_bytes = im.arena.alloc_bytes;
    } else {
        /* Compact bitmap radices: 256 (3 levels), 64 (4 levels), 60 (5). */
        const bool is256 = kind == M2CacheKind::Radix256Compact;
        const bool is60 = kind == M2CacheKind::Radix60Compact;
        const int radix = is256 ? 256 : (is60 ? 60 : 64);
        const int levels = is256 ? 3 : (is60 ? 5 : 4);
        struct Tmp {
            std::uint64_t bm[4]{0, 0, 0, 0};
            std::uint32_t children[256]{};
            std::uint32_t count{0};
        };
        auto bm_set = [](Tmp& t, std::uint32_t d) {
            t.bm[d / 64u] |= (1ULL << (d % 64u));
        };
        auto bm_has = [](const Tmp& t, std::uint32_t d) -> bool {
            return ((t.bm[d / 64u] >> (d % 64u)) & 1ULL) != 0ULL;
        };
        std::vector<Tmp> nodes;
        auto new_node = [&]() -> std::uint32_t {
            nodes.emplace_back();
            return static_cast<std::uint32_t>(nodes.size() - 1u);
        };
        const std::uint32_t root = new_node();
        std::vector<std::uint32_t> leaves;
        std::size_t max_depth = static_cast<std::size_t>(levels);
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const std::uint32_t k = keys[i];
            std::uint32_t digits[5]{0, 0, 0, 0, 0};
            if (is60) {
                std::uint32_t v = k;
                for (int j = 4; j >= 0; --j) {
                    digits[j] = v % 60u;
                    v /= 60u;
                }
            } else if (is256) {
                digits[0] = (k >> 16) & 255u;
                digits[1] = (k >> 8) & 255u;
                digits[2] = k & 255u;
            } else {
                for (int j = 0; j < 4; ++j)
                    digits[j] = (k >> (18 - 6 * j)) & 63u;
            }
            std::uint32_t cur = root;
            for (int lvl = 0; lvl < levels; ++lvl) {
                const std::uint32_t d = digits[lvl];
                if (lvl == levels - 1) {
                    leaves.push_back(static_cast<std::uint32_t>(i));
                    bm_set(nodes[cur], d);
                    nodes[cur].children[d] =
                        static_cast<std::uint32_t>(leaves.size() - 1u) |
                        0x80000000u;
                    ++nodes[cur].count;
                } else if (!bm_has(nodes[cur], d)) {
                    const std::uint32_t nn = new_node();
                    bm_set(nodes[cur], d);
                    nodes[cur].children[d] = nn;
                    ++nodes[cur].count;
                    cur = nn;
                } else {
                    cur = nodes[cur].children[d];
                }
            }
        }
        /* Flatten: for each node, count bits -> pool children sorted by
         * digit; leaf flags stripped at runtime via level knowledge. */
        std::size_t pool_total = 0;
        for (const Tmp& t : nodes) pool_total += t.count;
        const std::size_t node_size = is256 ? sizeof(CompactRadix256Node)
                                            : sizeof(CompactRadixNode);
        im.nodes_count = nodes.size();
        im.nodes_bytes = nodes.size() * node_size;
        im.pool_count = pool_total;
        im.pool_bytes = pool_total * sizeof(std::uint32_t);
        im.leaves_bytes = leaves.size() * sizeof(std::uint32_t);
        im.max_depth = max_depth;
        im.root = root;
        arena_bytes = im.nodes_bytes + im.pool_bytes + im.leaves_bytes;
        im.arena.allocate(arena_bytes);
        std::uint32_t* pool = im.pool_ptr();
        std::size_t pool_at = 0;
        for (std::size_t ni = 0; ni < nodes.size(); ++ni) {
            const Tmp& t = nodes[ni];
            const std::uint32_t off = static_cast<std::uint32_t>(pool_at);
            std::uint32_t cnt = 0;
            for (int d = 0; d < radix; ++d) {
                if ((t.bm[d / 64] >> (d % 64)) & 1ULL) {
                    std::uint32_t ch = t.children[d];
                    if (ch & 0x80000000u) ch &= 0x7FFFFFFFu;
                    pool[pool_at++] = ch;
                    ++cnt;
                }
            }
            if (is256) {
                CompactRadix256Node n{};
                for (int w = 0; w < 4; ++w) {
                    std::uint64_t m = 0;
                    for (int d = 64 * w; d < radix && d < 64 * w + 64; ++d) {
                        if ((t.bm[d / 64] >> (d % 64)) & 1ULL)
                            m |= (1ULL << (d - 64 * w));
                    }
                    n.bitmap[w] = m;
                }
                n.pool_off = off;
                n.pad = cnt;
                im.r256c_nodes()[ni] = n;
            } else {
                CompactRadixNode n{};
                const std::uint64_t mask =
                    radix >= 64 ? ~0ULL : ((1ULL << radix) - 1ULL);
                n.bitmap = t.bm[0] & mask;
                n.pool_off = off;
                n.pad = cnt;
                im.r64_nodes()[ni] = n;
            }
        }
        for (std::size_t i = 0; i < leaves.size(); ++i)
            im.leaf_ptr()[i] = leaves[i];
        /* Fix leaf pool entries that currently store leaf indices: at levels
         * 2/3/4 the pool entry is a leaf index (no high bit preserved). */
        stats_.nodes = im.nodes_count;
        stats_.node_struct_bytes = im.nodes_bytes + im.leaves_bytes;
        stats_.pool_entries = im.pool_count;
        stats_.pool_bytes = im.pool_bytes;
        stats_.max_depth = max_depth;
        stats_.base_address =
            reinterpret_cast<std::uint64_t>(im.arena.data);
        stats_.padding_bytes = im.arena.alloc_bytes - arena_bytes;
        stats_.total_bytes = im.arena.alloc_bytes;
    }
    kind_ = static_cast<int>(kind);
    stats_.keys = keys.size();
    return true;
}

bool M2Cache::lookup(std::uint32_t key, std::uint32_t* payload,
                     std::vector<std::uint64_t>* line_addrs,
                     std::uint32_t* node_visits) const noexcept {
    if (!impl_ || kind_ < 0 || key >= kM2KeyLimit) return false;
    const Impl& im = *impl_;
    const M2CacheKind kind = static_cast<M2CacheKind>(kind_);
    std::uint32_t visits = 0;
    auto touch = [&](const void* p) {
        ++visits;
        if (line_addrs) line_addrs->push_back(line_of(p));
    };
    if (kind == M2CacheKind::BinaryDense) {
        const BinNode* nodes = im.bin_nodes();
        std::uint32_t cur = 0;
        for (int bitpos = 23; bitpos >= 0; --bitpos) {
            touch(&nodes[cur]);
            const BinNode& n = nodes[cur];
            const unsigned b = (key >> bitpos) & 1u;
            const std::uint32_t child = b ? n.c1 : n.c0;
            if (child == kMissing) return false;
            cur = child;
        }
        touch(&nodes[cur]);
        if (nodes[cur].c0 != 0xFFFFFFFEu) return false;
        if (payload) *payload = nodes[cur].c1;
        if (node_visits) *node_visits = visits;
        return true;
    }
    if (kind == M2CacheKind::Radix256Dense) {
        const DenseRadix256Node* nodes = im.r256dense_nodes();
        const std::uint32_t digits[3] = {(key >> 16) & 255u,
                                         (key >> 8) & 255u, key & 255u};
        std::uint32_t cur = im.root;
        for (int lvl = 0; lvl < 3; ++lvl) {
            touch(&nodes[cur]);
            const std::uint32_t ch = nodes[cur].child[digits[lvl]];
            if (ch == kMissing) return false;
            if (lvl == 2) {
                touch(&im.leaf_ptr()[ch]);
                if (payload) *payload = im.leaf_ptr()[ch];
                if (node_visits) *node_visits = visits;
                return true;
            }
            cur = ch;
        }
        return false;
    }
    if (kind == M2CacheKind::CritBitCompact ||
        kind == M2CacheKind::CritBitPrefetch) {
        const CritNode* nodes = im.crit_nodes();
        std::uint32_t cur = im.root;
        for (std::size_t guard = 0; guard < 2 * stats_.keys + 2; ++guard) {
            touch(&nodes[cur]);
            const CritNode& n = nodes[cur];
            if (im.crit_prefetch) {
                __builtin_prefetch(&nodes[n.x]);
                __builtin_prefetch(&nodes[n.y]);
            }
            if (n.tag & kLeafFlag) {
                if (n.x != key) return false;
                if (payload) *payload = n.y;
                if (node_visits) *node_visits = visits;
                return true;
            }
            const std::uint32_t bit = n.tag & 31u;
            cur = ((key >> bit) & 1u) ? n.y : n.x;
        }
        return false;
    }
    const bool is256 = kind == M2CacheKind::Radix256Compact;
    const bool is60 = kind == M2CacheKind::Radix60Compact;
    const int radix = is256 ? 256 : (is60 ? 60 : 64);
    const int levels = is256 ? 3 : (is60 ? 5 : 4);
    std::uint32_t digits[5]{0, 0, 0, 0, 0};
    if (is60) {
        std::uint32_t v = key;
        for (int j = 4; j >= 0; --j) {
            digits[j] = v % 60u;
            v /= 60u;
        }
    } else if (is256) {
        digits[0] = (key >> 16) & 255u;
        digits[1] = (key >> 8) & 255u;
        digits[2] = key & 255u;
    } else {
        for (int j = 0; j < 4; ++j)
            digits[j] = (key >> (18 - 6 * j)) & 63u;
    }
    std::uint32_t cur = im.root;
    const std::uint32_t* pool = im.pool_ptr();
    for (int lvl = 0; lvl < levels; ++lvl) {
        const std::uint32_t d = digits[lvl];
        std::uint64_t bitmap = 0;
        std::uint32_t pool_off = 0;
        const void* node_addr = nullptr;
        if (is256) {
            const CompactRadix256Node& n = im.r256c_nodes()[cur];
            node_addr = &n;
            const int w = static_cast<int>(d / 64u);
            const unsigned b = d % 64u;
            bitmap = n.bitmap[w];
            pool_off = n.pool_off;
            if (((bitmap >> b) & 1ULL) == 0ULL) {
                touch(&n);
                return false;
            }
            touch(&n);
            std::uint32_t rank = 0;
            for (int ww = 0; ww < w; ++ww)
                rank += popcount64(n.bitmap[ww]);
            const std::uint64_t below =
                b == 0 ? 0ULL : ((1ULL << b) - 1ULL);
            rank += popcount64(bitmap & below);
            const std::uint32_t ch = pool[pool_off + rank];
            touch(&pool[pool_off + rank]);
            (void)node_addr;
            if (lvl == levels - 1) {
                touch(&im.leaf_ptr()[ch]);
                if (payload) *payload = im.leaf_ptr()[ch];
                if (node_visits) *node_visits = visits;
                return true;
            }
            cur = ch;
        } else {
            const CompactRadixNode& n = im.r64_nodes()[cur];
            bitmap = n.bitmap;
            pool_off = n.pool_off;
            if (((bitmap >> d) & 1ULL) == 0ULL) {
                touch(&n);
                return false;
            }
            touch(&n);
            const std::uint64_t below = d == 0 ? 0ULL : ((1ULL << d) - 1ULL);
            const std::uint32_t rank = popcount64(bitmap & below);
            const std::uint32_t ch = pool[pool_off + rank];
            touch(&pool[pool_off + rank]);
            if (lvl == levels - 1) {
                touch(&im.leaf_ptr()[ch]);
                if (payload) *payload = im.leaf_ptr()[ch];
                if (node_visits) *node_visits = visits;
                return true;
            }
            cur = ch;
        }
        (void)radix;
    }
    return false;
}

} // namespace cyber::frontier::p2m2
