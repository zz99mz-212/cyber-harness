#include "cyber/embedding_bridge.hpp"

#include "cyber/core.hpp"
#include "cyber/frontier_sinkhorn_conformal.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/science.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <vector>

#if defined(__x86_64__) || defined(_M_X64)
#define CYBER_BRIDGE_X86_64 1
#include <immintrin.h>
#endif

namespace cyber::bridge {

namespace {

std::atomic<uint64_t> g_avx2_calls{0};
std::atomic<uint64_t> g_scalar_calls{0};

bool bridge_has_avx2_fma() noexcept {
#if defined(CYBER_BRIDGE_X86_64) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

inline bool all_finite(const double* data, size_t n) noexcept {
    if (n == 0) return true;
    if (data == nullptr) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(data[i])) return false;
    }
    return true;
}

inline bool all_finite(const float* data, size_t n) noexcept {
    if (n == 0) return true;
    if (data == nullptr) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(data[i])) return false;
    }
    return true;
}

inline bool all_finite(const std::vector<double>& v) noexcept {
    return all_finite(v.data(), v.size());
}

inline std::string fmt_double_exact(double v) {
    char buf[64]{};
    auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 17);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

inline std::string fmt_float_exact(float v) {
    char buf[32]{};
    auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 9);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

inline void json_escape_into(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

inline void append_u32_le(std::string& out, uint32_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
}

inline void append_u64_le(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
    }
}

inline void append_str_lp(std::string& out, std::string_view s) {
    append_u64_le(out, static_cast<uint64_t>(s.size()));
    out.append(s.data(), s.size());
}

inline void append_dvec(std::string& out, const std::vector<double>& v) {
    append_u64_le(out, static_cast<uint64_t>(v.size()));
    for (double x : v) {
        append_u64_le(out, std::bit_cast<uint64_t>(x));
    }
}

inline void append_fvec(std::string& out, const std::vector<float>& v) {
    append_u64_le(out, static_cast<uint64_t>(v.size()));
    for (float x : v) {
        append_u32_le(out, std::bit_cast<uint32_t>(x));
    }
}

inline void append_q8vec(std::string& out, const std::vector<Q8_0Block>& v) {
    append_u64_le(out, static_cast<uint64_t>(v.size()));
    for (const Q8_0Block& b : v) {
        append_u32_le(out, std::bit_cast<uint32_t>(b.scale));
        out.append(reinterpret_cast<const char*>(b.qs), kQ8BlockSize);
    }
}

inline BridgeTransform make_nodata_bridge(std::string reason) {
    BridgeTransform bt;
    bt.ok = false;
    bt.nodata_reason = std::move(reason);
    return bt;
}

inline double compute_mean_rms(const double* data, uint32_t n_rows, uint32_t cols) noexcept {
    if (n_rows == 0 || cols == 0 || data == nullptr) return 0.0;
    double total = 0.0;
    for (uint32_t i = 0; i < n_rows; ++i) {
        const double* row = data + static_cast<size_t>(i) * cols;
        double sq = 0.0;
        for (uint32_t j = 0; j < cols; ++j) {
            sq += row[j] * row[j];
        }
        total += std::sqrt(sq / static_cast<double>(cols));
    }
    return total / static_cast<double>(n_rows);
}

/* One-sided cyclic Jacobi thin SVD for A (m x n, m >= n).
 * Returns A = U * diag(sigma) * V^T with:
 *   U: m x n row-major (orthonormal columns)
 *   V: n x n row-major (orthogonal)
 *   sigma: n singular values (>= 0)
 */
bool jacobi_thin_svd_tall(const double* A, uint32_t m, uint32_t n,
                          std::vector<double>& U_out,
                          std::vector<double>& sigma_out,
                          std::vector<double>& V_out,
                          uint32_t max_sweeps = 100,
                          double tol = 1e-12) {
    if (m < n || n == 0) return false;
    U_out.assign(A, A + static_cast<size_t>(m) * n);
    V_out.assign(static_cast<size_t>(n) * n, 0.0);
    for (uint32_t i = 0; i < n; ++i) {
        V_out[static_cast<size_t>(i) * n + i] = 1.0;
    }

    for (uint32_t sweep = 0; sweep < max_sweeps; ++sweep) {
        double max_off = 0.0;
        for (uint32_t p = 0; p < n; ++p) {
            for (uint32_t q = p + 1; q < n; ++q) {
                double alpha = 0.0;
                double beta  = 0.0;
                double gamma = 0.0;
                for (uint32_t i = 0; i < m; ++i) {
                    const double up = U_out[static_cast<size_t>(i) * n + p];
                    const double uq = U_out[static_cast<size_t>(i) * n + q];
                    alpha += up * up;
                    beta  += uq * uq;
                    gamma += up * uq;
                }
                const double denom = std::sqrt(alpha * beta);
                if (denom <= 1e-30) continue;
                const double rel = std::abs(gamma) / denom;
                if (rel > max_off) max_off = rel;
                if (rel <= tol) continue;

                const double zeta = (beta - alpha) / (2.0 * gamma);
                const double sign = (zeta >= 0.0) ? 1.0 : -1.0;
                const double t    = sign / (std::abs(zeta) + std::sqrt(1.0 + zeta * zeta));
                const double c    = 1.0 / std::sqrt(1.0 + t * t);
                const double s    = c * t;

                for (uint32_t i = 0; i < m; ++i) {
                    double& up = U_out[static_cast<size_t>(i) * n + p];
                    double& uq = U_out[static_cast<size_t>(i) * n + q];
                    const double np = c * up - s * uq;
                    const double nq = s * up + c * uq;
                    up = np;
                    uq = nq;
                }
                for (uint32_t i = 0; i < n; ++i) {
                    double& vp = V_out[static_cast<size_t>(i) * n + p];
                    double& vq = V_out[static_cast<size_t>(i) * n + q];
                    const double np = c * vp - s * vq;
                    const double nq = s * vp + c * vq;
                    vp = np;
                    vq = nq;
                }
            }
        }
        if (max_off <= tol) break;
    }

    sigma_out.assign(n, 0.0);
    for (uint32_t j = 0; j < n; ++j) {
        double sq = 0.0;
        for (uint32_t i = 0; i < m; ++i) {
            const double v = U_out[static_cast<size_t>(i) * n + j];
            sq += v * v;
        }
        const double sig = std::sqrt(sq);
        sigma_out[j] = sig;
        if (sig > 1e-15) {
            const double inv = 1.0 / sig;
            for (uint32_t i = 0; i < m; ++i) {
                U_out[static_cast<size_t>(i) * n + j] *= inv;
            }
        } else {
            for (uint32_t i = 0; i < m; ++i) {
                U_out[static_cast<size_t>(i) * n + j] = 0.0;
            }
        }
    }
    return all_finite(U_out) && all_finite(sigma_out) && all_finite(V_out);
}

/* Cholesky triangular solves for L L^T x = b (L is lower-triangular n x n). */
bool cholesky_solve(const std::vector<double>& L, uint32_t n,
                    const std::vector<double>& b, std::vector<double>& x) {
    if (L.size() != static_cast<size_t>(n) * n || b.size() != n) return false;
    std::vector<double> y(n, 0.0);
    for (uint32_t i = 0; i < n; ++i) {
        double sum = b[i];
        const double* row = L.data() + static_cast<size_t>(i) * n;
        for (uint32_t j = 0; j < i; ++j) {
            sum -= row[j] * y[j];
        }
        const double diag = row[i];
        if (!std::isfinite(diag) || std::abs(diag) <= 1e-15) return false;
        y[i] = sum / diag;
    }
    x.assign(n, 0.0);
    for (uint32_t ii = n; ii-- > 0;) {
        double sum = y[ii];
        for (uint32_t j = ii + 1; j < n; ++j) {
            sum -= L[static_cast<size_t>(j) * n + ii] * x[j];
        }
        const double diag = L[static_cast<size_t>(ii) * n + ii];
        if (!std::isfinite(diag) || std::abs(diag) <= 1e-15) return false;
        x[ii] = sum / diag;
    }
    return all_finite(x);
}

/* Solve ridge regression: min_W ||Y - X W^T||_F^2 + lambda ||W||_F^2
 * X: n x d_src, Y: n x d_dst, returns W_out: d_dst x d_src. */
bool solve_ridge_matrix(const double* X, const double* Y,
                        uint32_t n, uint32_t d_src, uint32_t d_dst,
                        double lambda, std::vector<double>& W_out) {
    if (n == 0 || d_src == 0 || d_dst == 0 || !std::isfinite(lambda) || lambda <= 0.0) {
        return false;
    }
    std::vector<double> A(static_cast<size_t>(d_src) * d_src, 0.0);
    for (uint32_t r = 0; r < n; ++r) {
        const double* xr = X + static_cast<size_t>(r) * d_src;
        for (uint32_t i = 0; i < d_src; ++i) {
            const double xi = xr[i];
            double* ai = A.data() + static_cast<size_t>(i) * d_src;
            for (uint32_t j = i; j < d_src; ++j) {
                ai[j] += xi * xr[j];
            }
        }
    }
    for (uint32_t i = 0; i < d_src; ++i) {
        A[static_cast<size_t>(i) * d_src + i] += lambda;
        for (uint32_t j = i + 1; j < d_src; ++j) {
            A[static_cast<size_t>(j) * d_src + i] = A[static_cast<size_t>(i) * d_src + j];
        }
    }

    auto chol = cyber::science::cholesky(A, d_src);
    if (!chol.ok) return false;

    W_out.assign(static_cast<size_t>(d_dst) * d_src, 0.0);
    std::vector<double> rhs(d_src, 0.0);
    std::vector<double> sol;
    for (uint32_t k = 0; k < d_dst; ++k) {
        std::fill(rhs.begin(), rhs.end(), 0.0);
        for (uint32_t r = 0; r < n; ++r) {
            const double yrk = Y[static_cast<size_t>(r) * d_dst + k];
            const double* xr = X + static_cast<size_t>(r) * d_src;
            for (uint32_t i = 0; i < d_src; ++i) {
                rhs[i] += xr[i] * yrk;
            }
        }
        if (!cholesky_solve(chol.value, d_src, rhs, sol)) return false;
        std::copy(sol.begin(), sol.end(), W_out.data() + static_cast<size_t>(k) * d_src);
    }
    return all_finite(W_out);
}

#if defined(CYBER_BRIDGE_X86_64)
__attribute__((always_inline, target("avx2,fma")))
inline float hsum256_ps(__m256 v) noexcept {
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 hi = _mm256_extractf128_ps(v, 1);
    lo = _mm_add_ps(lo, hi);
    __m128 shuf = _mm_movehdup_ps(lo);
    __m128 sums = _mm_add_ps(lo, shuf);
    shuf = _mm_movehl_ps(shuf, sums);
    sums = _mm_add_ss(sums, shuf);
    return _mm_cvtss_f32(sums);
}
#endif

inline bool read_dvec(const cyber::json::Value& obj, std::string_view key,
                      std::vector<double>* out) {
    const cyber::json::Value* v = obj.find(key);
    if (v == nullptr || v->kind != cyber::json::Value::Kind::Array) return false;
    out->clear();
    out->reserve(v->items.size());
    for (const auto& it : v->items) {
        if (it.kind != cyber::json::Value::Kind::Number || !std::isfinite(it.number)) {
            return false;
        }
        out->push_back(it.number);
    }
    return true;
}

inline bool read_fvec(const cyber::json::Value& obj, std::string_view key,
                      std::vector<float>* out) {
    const cyber::json::Value* v = obj.find(key);
    if (v == nullptr || v->kind != cyber::json::Value::Kind::Array) return false;
    out->clear();
    out->reserve(v->items.size());
    for (const auto& it : v->items) {
        if (it.kind != cyber::json::Value::Kind::Number || !std::isfinite(it.number)) {
            return false;
        }
        out->push_back(static_cast<float>(it.number));
    }
    return true;
}

inline bool read_q8vec(const cyber::json::Value& obj, std::string_view key,
                       std::vector<Q8_0Block>* out) {
    const cyber::json::Value* v = obj.find(key);
    if (v == nullptr || v->kind != cyber::json::Value::Kind::Array) return false;
    out->clear();
    out->reserve(v->items.size());
    for (const auto& it : v->items) {
        if (it.kind != cyber::json::Value::Kind::Object) return false;
        double scale = 0.0;
        if (!cyber::json::read_number(it, "s", &scale) || !std::isfinite(scale)) return false;
        const cyber::json::Value* q = it.find("q");
        if (q == nullptr || q->kind != cyber::json::Value::Kind::Array ||
            q->items.size() != kQ8BlockSize) {
            return false;
        }
        Q8_0Block blk{};
        blk.scale = static_cast<float>(scale);
        for (size_t k = 0; k < kQ8BlockSize; ++k) {
            if (q->items[k].kind != cyber::json::Value::Kind::Number) return false;
            const double qv = q->items[k].number;
            if (!std::isfinite(qv) || qv < -128.0 || qv > 127.0) return false;
            blk.qs[k] = static_cast<int8_t>(std::lround(qv));
        }
        out->push_back(blk);
    }
    return true;
}

inline void append_json_dvec(std::string& out, const std::vector<double>& v) {
    out.push_back('[');
    for (size_t i = 0; i < v.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += fmt_double_exact(v[i]);
    }
    out.push_back(']');
}

inline void append_json_fvec(std::string& out, const std::vector<float>& v) {
    out.push_back('[');
    for (size_t i = 0; i < v.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += fmt_float_exact(v[i]);
    }
    out.push_back(']');
}

inline void append_json_q8vec(std::string& out, const std::vector<Q8_0Block>& v) {
    out.push_back('[');
    for (size_t i = 0; i < v.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "{\"q\":[";
        for (uint32_t k = 0; k < kQ8BlockSize; ++k) {
            if (k != 0) out.push_back(',');
            out += std::to_string(static_cast<int>(v[i].qs[k]));
        }
        out += "],\"s\":";
        out += fmt_float_exact(v[i].scale);
        out.push_back('}');
    }
    out.push_back(']');
}

inline float silu_scalar(float x) noexcept {
    return x / (1.0f + std::exp(-x));
}

} // namespace

/* ==========================================================================
 * Enums
 * ======================================================================== */

const char* to_string(BridgeTier tier) noexcept {
    switch (tier) {
        case BridgeTier::TierA_WhiteBox: return "TierA_WhiteBox";
        case BridgeTier::TierB_GrayBox:  return "TierB_GrayBox";
        case BridgeTier::TierC_BlackBox: return "TierC_BlackBox";
    }
    return "TierB_GrayBox";
}

const char* to_string(GeometryKind kind) noexcept {
    switch (kind) {
        case GeometryKind::EuclideanProcrustes: return "EuclideanProcrustes";
        case GeometryKind::RidgeLinearWa:       return "RidgeLinearWa";
        case GeometryKind::UnbalancedGW_OT:     return "UnbalancedGW_OT";
        case GeometryKind::PoincareTangent:     return "PoincareTangent";
        case GeometryKind::FisherWhitened:      return "FisherWhitened";
        case GeometryKind::BottleneckMlpQ8:     return "BottleneckMlpQ8";
    }
    return "EuclideanProcrustes";
}

bool parse_bridge_tier(std::string_view text, BridgeTier* out) noexcept {
    if (out == nullptr) return false;
    if (text == "TierA_WhiteBox") { *out = BridgeTier::TierA_WhiteBox; return true; }
    if (text == "TierB_GrayBox")  { *out = BridgeTier::TierB_GrayBox;  return true; }
    if (text == "TierC_BlackBox") { *out = BridgeTier::TierC_BlackBox; return true; }
    return false;
}

bool parse_geometry_kind(std::string_view text, GeometryKind* out) noexcept {
    if (out == nullptr) return false;
    if (text == "EuclideanProcrustes") { *out = GeometryKind::EuclideanProcrustes; return true; }
    if (text == "RidgeLinearWa")       { *out = GeometryKind::RidgeLinearWa;       return true; }
    if (text == "UnbalancedGW_OT")     { *out = GeometryKind::UnbalancedGW_OT;     return true; }
    if (text == "PoincareTangent")     { *out = GeometryKind::PoincareTangent;     return true; }
    if (text == "FisherWhitened")      { *out = GeometryKind::FisherWhitened;      return true; }
    if (text == "BottleneckMlpQ8")     { *out = GeometryKind::BottleneckMlpQ8;     return true; }
    return false;
}

/* ==========================================================================
 * Q8_0 quantization helpers
 * ======================================================================== */

std::vector<Q8_0Block> quantize_q8_0(const float* src, uint32_t rows, uint32_t cols) {
    if (src == nullptr || rows == 0 || cols == 0) return {};
    const uint32_t bpr = q8_blocks_per_row(cols);
    std::vector<Q8_0Block> out(static_cast<size_t>(rows) * bpr);
    for (uint32_t r = 0; r < rows; ++r) {
        const float* row = src + static_cast<size_t>(r) * cols;
        for (uint32_t b = 0; b < bpr; ++b) {
            const uint32_t base = b * kQ8BlockSize;
            const uint32_t count = std::min(kQ8BlockSize, cols - base);
            float amax = 0.0f;
            for (uint32_t k = 0; k < count; ++k) {
                amax = std::max(amax, std::abs(row[base + k]));
            }
            Q8_0Block& blk = out[static_cast<size_t>(r) * bpr + b];
            const float d = (amax > 0.0f) ? (amax / 127.0f) : 0.0f;
            const float inv_d = (d > 0.0f) ? (1.0f / d) : 0.0f;
            blk.scale = d;
            for (uint32_t k = 0; k < count; ++k) {
                const long q = std::lround(static_cast<double>(row[base + k] * inv_d));
                blk.qs[k] = static_cast<int8_t>(std::clamp<long>(q, -127, 127));
            }
            for (uint32_t k = count; k < kQ8BlockSize; ++k) {
                blk.qs[k] = 0;
            }
        }
    }
    return out;
}

std::vector<float> dequantize_q8_0(const std::vector<Q8_0Block>& blocks,
                                   uint32_t rows, uint32_t cols) {
    const uint32_t bpr = q8_blocks_per_row(cols);
    if (rows == 0 || cols == 0 || blocks.size() != static_cast<size_t>(rows) * bpr) {
        return {};
    }
    std::vector<float> out(static_cast<size_t>(rows) * cols, 0.0f);
    for (uint32_t r = 0; r < rows; ++r) {
        float* row = out.data() + static_cast<size_t>(r) * cols;
        for (uint32_t b = 0; b < bpr; ++b) {
            const Q8_0Block& blk = blocks[static_cast<size_t>(r) * bpr + b];
            const uint32_t base = b * kQ8BlockSize;
            const uint32_t count = std::min(kQ8BlockSize, cols - base);
            for (uint32_t k = 0; k < count; ++k) {
                row[base + k] = blk.scale * static_cast<float>(blk.qs[k]);
            }
        }
    }
    return out;
}

/* ==========================================================================
 * Seal & integrity
 * ======================================================================== */

std::string compute_bridge_calibration_sha256(const BridgeTransform& bt) {
    std::string buf;
    buf.reserve(512 + (bt.matrix.size() + bt.mu_src.size() + bt.mu_dst.size()) * 8);
    append_str_lp(buf, "cyber.bridge.v1");
    append_str_lp(buf, bt.bridge_id);
    append_str_lp(buf, bt.src_model_id);
    append_str_lp(buf, bt.dst_model_id);
    buf.push_back(static_cast<char>(bt.tier));
    buf.push_back(static_cast<char>(bt.geometry));
    append_u32_le(buf, bt.d_src);
    append_u32_le(buf, bt.d_dst);
    append_u32_le(buf, bt.anchor_count);
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.global_scale));
    append_dvec(buf, bt.mu_src);
    append_dvec(buf, bt.mu_dst);
    append_dvec(buf, bt.whiten_src);
    append_dvec(buf, bt.fisher_inv_sqrt);
    append_dvec(buf, bt.matrix);
    append_dvec(buf, bt.bias);
    append_dvec(buf, bt.vocab_anchors);
    append_u32_le(buf, bt.mlp_q8.d_src);
    append_u32_le(buf, bt.mlp_q8.hidden);
    append_u32_le(buf, bt.mlp_q8.d_dst);
    append_q8vec(buf, bt.mlp_q8.w1);
    append_fvec(buf, bt.mlp_q8.b1);
    append_q8vec(buf, bt.mlp_q8.w2);
    append_fvec(buf, bt.mlp_q8.b2);
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.envelope.target_rms));
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.envelope.rho_min));
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.envelope.rho_max));
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.envelope.max_outlier_sigma));
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.envelope.vocab_anchor_alpha));
    buf.push_back(bt.envelope.enable_rmsnorm_calibration ? 1 : 0);
    buf.push_back(bt.envelope.enable_outlier_check ? 1 : 0);
    buf.push_back(bt.envelope.fail_on_outlier ? 1 : 0);
    append_u64_le(buf, std::bit_cast<uint64_t>(bt.fit_residual));
    return cyber::core::sha256_hex(buf);
}

bool verify_bridge_seal(const BridgeTransform& bt, std::string* reason) {
    if (bt.calibration_sha256.size() != 64) {
        if (reason) *reason = "NODATA:seal-missing";
        return false;
    }
    const std::string expected = compute_bridge_calibration_sha256(bt);
    if (expected != bt.calibration_sha256) {
        if (reason) *reason = "NODATA:seal-tampered";
        return false;
    }
    return true;
}

/* ==========================================================================
 * Fitting routines
 * ======================================================================== */

BridgeTransform fit_procrustes_bridge(
    const double* src_anchors,
    const double* dst_anchors,
    uint32_t n_anchors,
    uint32_t d_src,
    uint32_t d_dst,
    double whiten_ridge,
    const std::string& bridge_id,
    const std::string& src_model_id,
    const std::string& dst_model_id) {
    if (src_anchors == nullptr || dst_anchors == nullptr) {
        return make_nodata_bridge("NODATA:null-input");
    }
    if (n_anchors < 16) {
        return make_nodata_bridge("NODATA:insufficient-anchors");
    }
    if (d_src == 0 || d_dst == 0) {
        return make_nodata_bridge("NODATA:invalid-dimensions");
    }
    if (!std::isfinite(whiten_ridge) || whiten_ridge < 0.0) {
        return make_nodata_bridge("NODATA:invalid-ridge");
    }
    if (!all_finite(src_anchors, static_cast<size_t>(n_anchors) * d_src) ||
        !all_finite(dst_anchors, static_cast<size_t>(n_anchors) * d_dst)) {
        return make_nodata_bridge("NODATA:non-finite");
    }

    BridgeTransform bt;
    bt.bridge_id    = bridge_id;
    bt.src_model_id = src_model_id;
    bt.dst_model_id = dst_model_id;
    bt.tier         = BridgeTier::TierB_GrayBox;
    bt.geometry     = GeometryKind::EuclideanProcrustes;
    bt.d_src        = d_src;
    bt.d_dst        = d_dst;
    bt.anchor_count = n_anchors;

    const double inv_n = 1.0 / static_cast<double>(n_anchors);
    bt.mu_src.assign(d_src, 0.0);
    bt.mu_dst.assign(d_dst, 0.0);
    for (uint32_t i = 0; i < n_anchors; ++i) {
        const double* sx = src_anchors + static_cast<size_t>(i) * d_src;
        const double* dy = dst_anchors + static_cast<size_t>(i) * d_dst;
        for (uint32_t j = 0; j < d_src; ++j) bt.mu_src[j] += sx[j];
        for (uint32_t j = 0; j < d_dst; ++j) bt.mu_dst[j] += dy[j];
    }
    for (double& v : bt.mu_src) v *= inv_n;
    for (double& v : bt.mu_dst) v *= inv_n;

    std::vector<double> Xc(static_cast<size_t>(n_anchors) * d_src, 0.0);
    std::vector<double> Yc(static_cast<size_t>(n_anchors) * d_dst, 0.0);
    for (uint32_t i = 0; i < n_anchors; ++i) {
        const double* sx = src_anchors + static_cast<size_t>(i) * d_src;
        const double* dy = dst_anchors + static_cast<size_t>(i) * d_dst;
        double* xci = Xc.data() + static_cast<size_t>(i) * d_src;
        double* yci = Yc.data() + static_cast<size_t>(i) * d_dst;
        for (uint32_t j = 0; j < d_src; ++j) xci[j] = sx[j] - bt.mu_src[j];
        for (uint32_t j = 0; j < d_dst; ++j) yci[j] = dy[j] - bt.mu_dst[j];
    }

    std::vector<double> Xw = Xc;
    if (whiten_ridge > 0.0) {
        std::vector<double> cov(static_cast<size_t>(d_src) * d_src, 0.0);
        for (uint32_t r = 0; r < n_anchors; ++r) {
            const double* xr = Xc.data() + static_cast<size_t>(r) * d_src;
            for (uint32_t i = 0; i < d_src; ++i) {
                for (uint32_t j = i; j < d_src; ++j) {
                    cov[static_cast<size_t>(i) * d_src + j] += xr[i] * xr[j];
                }
            }
        }
        for (uint32_t i = 0; i < d_src; ++i) {
            for (uint32_t j = i; j < d_src; ++j) {
                const double val = cov[static_cast<size_t>(i) * d_src + j] * inv_n +
                                   ((i == j) ? whiten_ridge : 0.0);
                cov[static_cast<size_t>(i) * d_src + j] = val;
                cov[static_cast<size_t>(j) * d_src + i] = val;
            }
        }
        auto eig = cyber::science::jacobi_eigen(cov, d_src);
        if (!eig.ok) {
            return make_nodata_bridge("NODATA:whiten-eigen-failed");
        }
        bt.whiten_src.assign(static_cast<size_t>(d_src) * d_src, 0.0);
        for (uint32_t k = 0; k < d_src; ++k) {
            const double lam = std::max(eig.values[k], whiten_ridge);
            const double inv_sqrt = 1.0 / std::sqrt(lam);
            for (uint32_t i = 0; i < d_src; ++i) {
                const double vik = eig.vectors[static_cast<size_t>(i) * d_src + k];
                for (uint32_t j = 0; j < d_src; ++j) {
                    const double vjk = eig.vectors[static_cast<size_t>(j) * d_src + k];
                    bt.whiten_src[static_cast<size_t>(i) * d_src + j] += inv_sqrt * vik * vjk;
                }
            }
        }
        for (uint32_t r = 0; r < n_anchors; ++r) {
            const double* xr = Xc.data() + static_cast<size_t>(r) * d_src;
            double* wr = Xw.data() + static_cast<size_t>(r) * d_src;
            for (uint32_t i = 0; i < d_src; ++i) {
                double sum = 0.0;
                const double* wrow = bt.whiten_src.data() + static_cast<size_t>(i) * d_src;
                for (uint32_t j = 0; j < d_src; ++j) sum += wrow[j] * xr[j];
                wr[i] = sum;
            }
        }
    }

    double xw_sq = 0.0;
    for (double v : Xw) xw_sq += v * v;
    if (xw_sq <= 1e-30 || !std::isfinite(xw_sq)) {
        return make_nodata_bridge("NODATA:degenerate-anchors");
    }

    /* Cross-covariance M = Yc^T Xw (d_dst x d_src). */
    std::vector<double> M(static_cast<size_t>(d_dst) * d_src, 0.0);
    for (uint32_t r = 0; r < n_anchors; ++r) {
        const double* yr = Yc.data() + static_cast<size_t>(r) * d_dst;
        const double* xr = Xw.data() + static_cast<size_t>(r) * d_src;
        for (uint32_t i = 0; i < d_dst; ++i) {
            double* mi = M.data() + static_cast<size_t>(i) * d_src;
            const double yri = yr[i];
            for (uint32_t j = 0; j < d_src; ++j) {
                mi[j] += yri * xr[j];
            }
        }
    }

    /* Thin SVD of M = U * diag(sigma) * V^T, then Q* = U * V^T (d_dst x d_src). */
    std::vector<double> U, sigma, V;
    bt.matrix.assign(static_cast<size_t>(d_dst) * d_src, 0.0);
    if (d_dst >= d_src) {
        if (!jacobi_thin_svd_tall(M.data(), d_dst, d_src, U, sigma, V)) {
            return make_nodata_bridge("NODATA:svd-failed");
        }
        for (uint32_t i = 0; i < d_dst; ++i) {
            for (uint32_t j = 0; j < d_src; ++j) {
                double sum = 0.0;
                for (uint32_t k = 0; k < d_src; ++k) {
                    sum += U[static_cast<size_t>(i) * d_src + k] *
                           V[static_cast<size_t>(j) * d_src + k];
                }
                bt.matrix[static_cast<size_t>(i) * d_src + j] = sum;
            }
        }
    } else {
        std::vector<double> Mt(static_cast<size_t>(d_src) * d_dst, 0.0);
        for (uint32_t i = 0; i < d_dst; ++i) {
            for (uint32_t j = 0; j < d_src; ++j) {
                Mt[static_cast<size_t>(j) * d_dst + i] = M[static_cast<size_t>(i) * d_src + j];
            }
        }
        /* Mt = Vt * diag(sigma) * Ut^T => M = Ut * diag(sigma) * Vt^T */
        if (!jacobi_thin_svd_tall(Mt.data(), d_src, d_dst, V, sigma, U)) {
            return make_nodata_bridge("NODATA:svd-failed");
        }
        for (uint32_t i = 0; i < d_dst; ++i) {
            for (uint32_t j = 0; j < d_src; ++j) {
                double sum = 0.0;
                for (uint32_t k = 0; k < d_dst; ++k) {
                    sum += U[static_cast<size_t>(i) * d_dst + k] *
                           V[static_cast<size_t>(j) * d_dst + k];
                }
                bt.matrix[static_cast<size_t>(i) * d_src + j] = sum;
            }
        }
    }

    double trace_sigma = 0.0;
    for (double s : sigma) trace_sigma += s;
    bt.global_scale = trace_sigma / xw_sq;
    if (!std::isfinite(bt.global_scale)) {
        return make_nodata_bridge("NODATA:non-finite-scale");
    }

    /* Relative Frobenius residual: ||Yc - s * Xw * Q^T||_F / max(||Yc||_F, 1e-12). */
    double err_sq = 0.0;
    double y_sq = 0.0;
    for (uint32_t r = 0; r < n_anchors; ++r) {
        const double* xr = Xw.data() + static_cast<size_t>(r) * d_src;
        const double* yr = Yc.data() + static_cast<size_t>(r) * d_dst;
        for (uint32_t i = 0; i < d_dst; ++i) {
            double pred = 0.0;
            const double* qrow = bt.matrix.data() + static_cast<size_t>(i) * d_src;
            for (uint32_t j = 0; j < d_src; ++j) pred += qrow[j] * xr[j];
            pred *= bt.global_scale;
            const double diff = yr[i] - pred;
            err_sq += diff * diff;
            y_sq += yr[i] * yr[i];
        }
    }
    bt.fit_residual = std::sqrt(err_sq) / std::max(std::sqrt(y_sq), 1e-12);
    bt.envelope.target_rms = compute_mean_rms(dst_anchors, n_anchors, d_dst);
    if (bt.envelope.target_rms <= 1e-12) bt.envelope.target_rms = 1.0;

    bt.calibration_sha256 = compute_bridge_calibration_sha256(bt);
    bt.ok = true;
    return bt;
}

BridgeTransform fit_ridge_wa_bridge(
    const double* H,
    const double* W_in,
    uint32_t n_anchors,
    uint32_t d_src,
    uint32_t d_dst,
    double lambda,
    const std::string& bridge_id,
    const std::string& src_model_id,
    const std::string& dst_model_id) {
    if (H == nullptr || W_in == nullptr) {
        return make_nodata_bridge("NODATA:null-input");
    }
    if (n_anchors == 0 || d_src == 0 || d_dst == 0) {
        return make_nodata_bridge("NODATA:invalid-dimensions");
    }
    if (!std::isfinite(lambda) || lambda <= 0.0) {
        return make_nodata_bridge("NODATA:invalid-ridge");
    }
    if (!all_finite(H, static_cast<size_t>(n_anchors) * d_src) ||
        !all_finite(W_in, static_cast<size_t>(n_anchors) * d_dst)) {
        return make_nodata_bridge("NODATA:non-finite");
    }

    BridgeTransform bt;
    bt.bridge_id    = bridge_id;
    bt.src_model_id = src_model_id;
    bt.dst_model_id = dst_model_id;
    bt.tier         = BridgeTier::TierA_WhiteBox;
    bt.geometry     = GeometryKind::RidgeLinearWa;
    bt.d_src        = d_src;
    bt.d_dst        = d_dst;
    bt.anchor_count = n_anchors;
    bt.global_scale = 1.0;

    if (!solve_ridge_matrix(H, W_in, n_anchors, d_src, d_dst, lambda, bt.matrix)) {
        return make_nodata_bridge("NODATA:ridge-solve-failed");
    }

    double err_sq = 0.0;
    double y_sq = 0.0;
    for (uint32_t r = 0; r < n_anchors; ++r) {
        const double* hr = H + static_cast<size_t>(r) * d_src;
        const double* wr = W_in + static_cast<size_t>(r) * d_dst;
        for (uint32_t i = 0; i < d_dst; ++i) {
            double pred = 0.0;
            const double* mrow = bt.matrix.data() + static_cast<size_t>(i) * d_src;
            for (uint32_t j = 0; j < d_src; ++j) pred += mrow[j] * hr[j];
            const double diff = wr[i] - pred;
            err_sq += diff * diff;
            y_sq += wr[i] * wr[i];
        }
    }
    bt.fit_residual = std::sqrt(err_sq) / std::max(std::sqrt(y_sq), 1e-12);
    bt.envelope.target_rms = compute_mean_rms(W_in, n_anchors, d_dst);
    if (bt.envelope.target_rms <= 1e-12) bt.envelope.target_rms = 1.0;

    bt.calibration_sha256 = compute_bridge_calibration_sha256(bt);
    bt.ok = true;
    return bt;
}

BridgeTransform fit_unbalanced_gw_bridge(
    const double* src_anchors,
    const double* dst_anchors,
    uint32_t n_src,
    uint32_t n_dst,
    uint32_t d_src,
    uint32_t d_dst,
    float eps,
    float tau,
    uint32_t gw_iters,
    const std::string& bridge_id,
    const std::string& src_model_id,
    const std::string& dst_model_id) {
    if (src_anchors == nullptr || dst_anchors == nullptr) {
        return make_nodata_bridge("NODATA:null-input");
    }
    if (n_src < 2 || n_dst < 2 || d_src == 0 || d_dst == 0) {
        return make_nodata_bridge("NODATA:invalid-dimensions");
    }
    if (n_src > cyber::frontier::kMaxSinkhornTasks ||
        n_dst > cyber::frontier::kMaxSinkhornSlots) {
        return make_nodata_bridge("NODATA:gw-size-exceeds-sinkhorn-cap");
    }
    if (!std::isfinite(eps) || eps <= 0.0f || !std::isfinite(tau) || tau <= 0.0f || gw_iters == 0) {
        return make_nodata_bridge("NODATA:invalid-gw-config");
    }
    if (!all_finite(src_anchors, static_cast<size_t>(n_src) * d_src) ||
        !all_finite(dst_anchors, static_cast<size_t>(n_dst) * d_dst)) {
        return make_nodata_bridge("NODATA:non-finite");
    }

    auto build_dist = [](const double* pts, uint32_t n, uint32_t d) {
        std::vector<double> C(static_cast<size_t>(n) * n, 0.0);
        double max_d = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            for (uint32_t j = i + 1; j < n; ++j) {
                double sq = 0.0;
                for (uint32_t k = 0; k < d; ++k) {
                    const double diff = pts[static_cast<size_t>(i) * d + k] -
                                        pts[static_cast<size_t>(j) * d + k];
                    sq += diff * diff;
                }
                const double dist = std::sqrt(sq);
                C[static_cast<size_t>(i) * n + j] = dist;
                C[static_cast<size_t>(j) * n + i] = dist;
                if (dist > max_d) max_d = dist;
            }
        }
        if (max_d > 1e-12) {
            for (double& v : C) v /= max_d;
        }
        return C;
    };

    const std::vector<double> Cs = build_dist(src_anchors, n_src, d_src);
    const std::vector<double> Ct = build_dist(dst_anchors, n_dst, d_dst);

    const std::vector<float> demand(n_src, 1.0f / static_cast<float>(n_src));
    const std::vector<float> supply(n_dst, 1.0f / static_cast<float>(n_dst));

    std::vector<double> f1_vec(n_src, 0.0);
    std::vector<double> f2_vec(n_dst, 0.0);
    for (uint32_t i = 0; i < n_src; ++i) {
        double s = 0.0;
        for (uint32_t k = 0; k < n_src; ++k) {
            const double c = Cs[static_cast<size_t>(i) * n_src + k];
            s += c * c * static_cast<double>(demand[k]);
        }
        f1_vec[i] = s;
    }
    for (uint32_t j = 0; j < n_dst; ++j) {
        double s = 0.0;
        for (uint32_t l = 0; l < n_dst; ++l) {
            const double c = Ct[static_cast<size_t>(j) * n_dst + l];
            s += c * c * static_cast<double>(supply[l]);
        }
        f2_vec[j] = s;
    }

    std::vector<double> T(static_cast<size_t>(n_src) * n_dst,
                          1.0 / (static_cast<double>(n_src) * static_cast<double>(n_dst)));
    std::vector<double> CsT(static_cast<size_t>(n_src) * n_dst, 0.0);
    std::vector<double> raw_cost(static_cast<size_t>(n_src) * n_dst, 0.0);

    for (uint32_t it = 0; it < gw_iters; ++it) {
        /* CsT = Cs * T (n_src x n_dst) */
        std::fill(CsT.begin(), CsT.end(), 0.0);
        for (uint32_t i = 0; i < n_src; ++i) {
            for (uint32_t k = 0; k < n_src; ++k) {
                const double cik = Cs[static_cast<size_t>(i) * n_src + k];
                for (uint32_t j = 0; j < n_dst; ++j) {
                    CsT[static_cast<size_t>(i) * n_dst + j] +=
                        cik * T[static_cast<size_t>(k) * n_dst + j];
                }
            }
        }
        /* M_ij = f1_i + f2_j - 2 * (CsT * Ct^T)_ij */
        double min_c = std::numeric_limits<double>::infinity();
        for (uint32_t i = 0; i < n_src; ++i) {
            for (uint32_t j = 0; j < n_dst; ++j) {
                double cross = 0.0;
                for (uint32_t l = 0; l < n_dst; ++l) {
                    cross += CsT[static_cast<size_t>(i) * n_dst + l] *
                             Ct[static_cast<size_t>(j) * n_dst + l];
                }
                const double val = f1_vec[i] + f2_vec[j] - 2.0 * cross;
                raw_cost[static_cast<size_t>(i) * n_dst + j] = val;
                if (val < min_c) min_c = val;
            }
        }

        cyber::frontier::SinkhornProblem prob;
        prob.n_tasks = n_src;
        prob.m_slots = n_dst;
        prob.demand  = demand;
        prob.supply  = supply;
        prob.cost.resize(static_cast<size_t>(n_src) * n_dst);
        for (size_t idx = 0; idx < prob.cost.size(); ++idx) {
            prob.cost[idx] = static_cast<float>(std::max(0.0, raw_cost[idx] - min_c));
        }
        prob.cfg.eps       = eps;
        prob.cfg.tau       = tau;
        prob.cfg.max_iters = 100;
        prob.cfg.tol       = 1e-6;
        prob.cfg.use_avx2  = true;

        cyber::frontier::SinkhornResult res = cyber::frontier::solve_unbalanced_sinkhorn(prob);
        if (!res.valid || !res.overflow_free || res.plan.size() != T.size()) {
            return make_nodata_bridge("NODATA:sinkhorn-failed");
        }
        double mass = 0.0;
        for (size_t idx = 0; idx < T.size(); ++idx) {
            const double p = std::max(0.0, static_cast<double>(res.plan[idx]));
            T[idx] = p;
            mass += p;
        }
        if (mass <= 1e-30 || !std::isfinite(mass)) {
            return make_nodata_bridge("NODATA:gw-empty-plan");
        }
        const double inv_mass = 1.0 / mass;
        for (double& v : T) v *= inv_mass;
    }

    /* Compute GW discrepancy proxy using final plan. */
    double gw_loss = 0.0;
    for (uint32_t i = 0; i < n_src; ++i) {
        for (uint32_t j = 0; j < n_dst; ++j) {
            const double tij = T[static_cast<size_t>(i) * n_dst + j];
            if (tij <= 0.0) continue;
            for (uint32_t k = 0; k < n_src; ++k) {
                const double cik = Cs[static_cast<size_t>(i) * n_src + k];
                for (uint32_t l = 0; l < n_dst; ++l) {
                    const double tkl = T[static_cast<size_t>(k) * n_dst + l];
                    if (tkl <= 0.0) continue;
                    const double diff = cik - Ct[static_cast<size_t>(j) * n_dst + l];
                    gw_loss += diff * diff * tij * tkl;
                }
            }
        }
    }

    /* Barycentric target projection: Y_bary[i] = sum_j T[i,j] * Y[j] / row_sum[i]. */
    std::vector<double> Y_bary(static_cast<size_t>(n_src) * d_dst, 0.0);
    for (uint32_t i = 0; i < n_src; ++i) {
        double rsum = 0.0;
        for (uint32_t j = 0; j < n_dst; ++j) {
            rsum += T[static_cast<size_t>(i) * n_dst + j];
        }
        const double inv_r = (rsum > 1e-12) ? (1.0 / rsum) : 0.0;
        for (uint32_t j = 0; j < n_dst; ++j) {
            const double w = T[static_cast<size_t>(i) * n_dst + j] * inv_r;
            const double* yj = dst_anchors + static_cast<size_t>(j) * d_dst;
            double* bi = Y_bary.data() + static_cast<size_t>(i) * d_dst;
            for (uint32_t d = 0; d < d_dst; ++d) {
                bi[d] += w * yj[d];
            }
        }
    }

    BridgeTransform bt;
    bt.bridge_id    = bridge_id;
    bt.src_model_id = src_model_id;
    bt.dst_model_id = dst_model_id;
    bt.tier         = BridgeTier::TierC_BlackBox;
    bt.geometry     = GeometryKind::UnbalancedGW_OT;
    bt.d_src        = d_src;
    bt.d_dst        = d_dst;
    bt.anchor_count = n_src;
    bt.global_scale = 1.0;

    if (!solve_ridge_matrix(src_anchors, Y_bary.data(), n_src, d_src, d_dst, 1e-3, bt.matrix)) {
        return make_nodata_bridge("NODATA:gw-barycentric-fit-failed");
    }

    bt.fit_residual = std::sqrt(std::max(0.0, gw_loss));
    bt.envelope.target_rms = compute_mean_rms(dst_anchors, n_dst, d_dst);
    if (bt.envelope.target_rms <= 1e-12) bt.envelope.target_rms = 1.0;

    bt.calibration_sha256 = compute_bridge_calibration_sha256(bt);
    bt.ok = true;
    return bt;
}

/* ==========================================================================
 * Tangent-space pre-transforms
 * ======================================================================== */

bool poincare_log_map_origin(const double* x, uint32_t d, double curvature,
                             double* out) noexcept {
    if (x == nullptr || out == nullptr || d == 0 || !std::isfinite(curvature) ||
        curvature <= 0.0) {
        return false;
    }
    double sq = 0.0;
    for (uint32_t i = 0; i < d; ++i) {
        if (!std::isfinite(x[i])) return false;
        sq += x[i] * x[i];
    }
    const double sqrt_c = std::sqrt(curvature);
    const double norm = std::sqrt(sq);
    const double arg = sqrt_c * norm;
    if (!std::isfinite(arg) || arg >= 1.0) {
        return false;
    }
    double scale = 2.0;
    if (arg > 1e-7) {
        scale = (2.0 / arg) * std::atanh(arg);
    } else {
        /* Taylor series: (2/u)*atanh(u) = 2 * (1 + u^2/3 + u^4/5) */
        const double u2 = arg * arg;
        scale = 2.0 * (1.0 + u2 / 3.0 + (u2 * u2) / 5.0);
    }
    for (uint32_t i = 0; i < d; ++i) {
        out[i] = scale * x[i];
        if (!std::isfinite(out[i])) return false;
    }
    return true;
}

bool fisher_prewhiten_apply(const double* x, const double* fisher_matrix,
                            uint32_t d, double ridge, double* out) {
    if (x == nullptr || fisher_matrix == nullptr || out == nullptr || d == 0 ||
        !std::isfinite(ridge) || ridge < 0.0) {
        return false;
    }
    if (!all_finite(x, d) || !all_finite(fisher_matrix, static_cast<size_t>(d) * d)) {
        return false;
    }
    std::vector<double> F(static_cast<size_t>(d) * d, 0.0);
    for (uint32_t i = 0; i < d; ++i) {
        for (uint32_t j = 0; j < d; ++j) {
            F[static_cast<size_t>(i) * d + j] =
                0.5 * (fisher_matrix[static_cast<size_t>(i) * d + j] +
                       fisher_matrix[static_cast<size_t>(j) * d + i]) +
                ((i == j) ? ridge : 0.0);
        }
    }
    auto eig = cyber::science::jacobi_eigen(F, d);
    if (!eig.ok) return false;
    for (uint32_t k = 0; k < d; ++k) {
        if (!std::isfinite(eig.values[k]) || eig.values[k] <= 1e-15) return false;
    }
    std::vector<double> proj(d, 0.0);
    for (uint32_t k = 0; k < d; ++k) {
        double dot = 0.0;
        for (uint32_t i = 0; i < d; ++i) {
            dot += eig.vectors[static_cast<size_t>(i) * d + k] * x[i];
        }
        proj[k] = dot / std::sqrt(eig.values[k]);
    }
    for (uint32_t i = 0; i < d; ++i) {
        double sum = 0.0;
        for (uint32_t k = 0; k < d; ++k) {
            sum += eig.vectors[static_cast<size_t>(i) * d + k] * proj[k];
        }
        if (!std::isfinite(sum)) return false;
        out[i] = sum;
    }
    return true;
}

bool fisher_prewhiten_apply_matrix(const double* x, const double* fisher_inv_sqrt,
                                   uint32_t d, double* out) noexcept {
    if (x == nullptr || fisher_inv_sqrt == nullptr || out == nullptr || d == 0) {
        return false;
    }
    for (uint32_t i = 0; i < d; ++i) {
        double sum = 0.0;
        const double* row = fisher_inv_sqrt + static_cast<size_t>(i) * d;
        for (uint32_t j = 0; j < d; ++j) {
            sum += row[j] * x[j];
        }
        if (!std::isfinite(sum)) return false;
        out[i] = sum;
    }
    return true;
}

/* ==========================================================================
 * Runtime-dispatched AVX2 + scalar kernels (zero heap allocation)
 * ======================================================================== */

KernelDispatchCounters get_dispatch_counters() noexcept {
    return KernelDispatchCounters{
        g_avx2_calls.load(std::memory_order_relaxed),
        g_scalar_calls.load(std::memory_order_relaxed),
        bridge_has_avx2_fma(),
    };
}

void reset_dispatch_counters() noexcept {
    g_avx2_calls.store(0, std::memory_order_relaxed);
    g_scalar_calls.store(0, std::memory_order_relaxed);
}

void matvec_fp32_scalar(const float* A, const float* x, float* y,
                        uint32_t rows, uint32_t cols) noexcept {
    for (uint32_t r = 0; r < rows; ++r) {
        const float* row = A + static_cast<size_t>(r) * cols;
        float acc = 0.0f;
        for (uint32_t c = 0; c < cols; ++c) {
            acc += row[c] * x[c];
        }
        y[r] = acc;
    }
}

#if defined(CYBER_BRIDGE_X86_64)
__attribute__((noinline, target("avx2,fma")))
void matvec_fp32_avx2(const float* A, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept {
    if (rows == 0 || cols == 0) return;

    uint32_t r = 0;
    for (; r + 4 <= rows; r += 4) {
        const float* row0 = A + static_cast<size_t>(r + 0) * cols;
        const float* row1 = A + static_cast<size_t>(r + 1) * cols;
        const float* row2 = A + static_cast<size_t>(r + 2) * cols;
        const float* row3 = A + static_cast<size_t>(r + 3) * cols;

        if (rows >= 8 && r + 4 < rows) {
            const uint32_t pf_limit = std::min(r + 8, rows);
            for (uint32_t pr = r + 4; pr < pf_limit; ++pr) {
                _mm_prefetch(reinterpret_cast<const char*>(A + static_cast<size_t>(pr) * cols),
                             _MM_HINT_T0);
            }
        }

        __m256 acc0 = _mm256_setzero_ps();
        __m256 acc1 = _mm256_setzero_ps();
        __m256 acc2 = _mm256_setzero_ps();
        __m256 acc3 = _mm256_setzero_ps();

        uint32_t c = 0;
        for (; c + 8 <= cols; c += 8) {
            if (rows >= 8 && c + 32 < cols) {
                _mm_prefetch(reinterpret_cast<const char*>(row0 + c + 32), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(row1 + c + 32), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(row2 + c + 32), _MM_HINT_T0);
                _mm_prefetch(reinterpret_cast<const char*>(row3 + c + 32), _MM_HINT_T0);
            }
            const __m256 vx = _mm256_loadu_ps(x + c);
            acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(row0 + c), vx, acc0);
            acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(row1 + c), vx, acc1);
            acc2 = _mm256_fmadd_ps(_mm256_loadu_ps(row2 + c), vx, acc2);
            acc3 = _mm256_fmadd_ps(_mm256_loadu_ps(row3 + c), vx, acc3);
        }

        float sum0 = hsum256_ps(acc0);
        float sum1 = hsum256_ps(acc1);
        float sum2 = hsum256_ps(acc2);
        float sum3 = hsum256_ps(acc3);

        for (; c < cols; ++c) {
            const float xv = x[c];
            sum0 += row0[c] * xv;
            sum1 += row1[c] * xv;
            sum2 += row2[c] * xv;
            sum3 += row3[c] * xv;
        }

        y[r + 0] = sum0;
        y[r + 1] = sum1;
        y[r + 2] = sum2;
        y[r + 3] = sum3;
    }

    for (; r < rows; ++r) {
        const float* row = A + static_cast<size_t>(r) * cols;
        __m256 acc = _mm256_setzero_ps();
        uint32_t c = 0;
        for (; c + 8 <= cols; c += 8) {
            const __m256 va = _mm256_loadu_ps(row + c);
            const __m256 vx = _mm256_loadu_ps(x + c);
            acc = _mm256_fmadd_ps(va, vx, acc);
        }
        float sum = hsum256_ps(acc);
        for (; c < cols; ++c) {
            sum += row[c] * x[c];
        }
        y[r] = sum;
    }
}
#else
void matvec_fp32_avx2(const float* A, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept {
    matvec_fp32_scalar(A, x, y, rows, cols);
}
#endif

void matvec_fp32(const float* A, const float* x, float* y,
                 uint32_t rows, uint32_t cols, bool force_scalar) noexcept {
    if (!force_scalar && bridge_has_avx2_fma()) {
        g_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        matvec_fp32_avx2(A, x, y, rows, cols);
    } else {
        g_scalar_calls.fetch_add(1, std::memory_order_relaxed);
        matvec_fp32_scalar(A, x, y, rows, cols);
    }
}

void matvec_q8_0_scalar(const Q8_0Block* W, const float* x, float* y,
                        uint32_t rows, uint32_t cols) noexcept {
    const uint32_t bpr = q8_blocks_per_row(cols);
    for (uint32_t r = 0; r < rows; ++r) {
        const Q8_0Block* row = W + static_cast<size_t>(r) * bpr;
        float sum = 0.0f;
        for (uint32_t b = 0; b < bpr; ++b) {
            const uint32_t base = b * kQ8BlockSize;
            const uint32_t count = std::min(kQ8BlockSize, cols - base);
            float bsum = 0.0f;
            for (uint32_t k = 0; k < count; ++k) {
                bsum += static_cast<float>(row[b].qs[k]) * x[base + k];
            }
            sum += row[b].scale * bsum;
        }
        y[r] = sum;
    }
}

#if defined(CYBER_BRIDGE_X86_64)
__attribute__((always_inline, target("avx2,fma")))
inline __m256 dot_q8_0_block_avx2_vec(const Q8_0Block& blk,
                                      __m256 vx0, __m256 vx1,
                                      __m256 vx2, __m256 vx3) noexcept {
    const __m128i q0 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(blk.qs + 0));
    const __m128i q1 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(blk.qs + 8));
    const __m128i q2 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(blk.qs + 16));
    const __m128i q3 = _mm_loadl_epi64(reinterpret_cast<const __m128i*>(blk.qs + 24));
    __m256 bacc = _mm256_mul_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q0)), vx0);
    bacc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q1)), vx1, bacc);
    bacc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q2)), vx2, bacc);
    bacc = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(q3)), vx3, bacc);
    return bacc;
}

__attribute__((noinline, target("avx2,fma")))
void matvec_q8_0_avx2(const Q8_0Block* W, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept {
    if (rows == 0 || cols == 0) return;
    const uint32_t bpr = q8_blocks_per_row(cols);

    uint32_t r = 0;
    for (; r + 4 <= rows; r += 4) {
        const Q8_0Block* row0 = W + static_cast<size_t>(r + 0) * bpr;
        const Q8_0Block* row1 = W + static_cast<size_t>(r + 1) * bpr;
        const Q8_0Block* row2 = W + static_cast<size_t>(r + 2) * bpr;
        const Q8_0Block* row3 = W + static_cast<size_t>(r + 3) * bpr;

        if (rows >= 8 && r + 4 < rows) {
            const uint32_t pf_limit = std::min(r + 8, rows);
            for (uint32_t pr = r + 4; pr < pf_limit; ++pr) {
                _mm_prefetch(reinterpret_cast<const char*>(W + static_cast<size_t>(pr) * bpr),
                             _MM_HINT_T0);
            }
        }

        __m256 acc0 = _mm256_setzero_ps();
        __m256 acc1 = _mm256_setzero_ps();
        __m256 acc2 = _mm256_setzero_ps();
        __m256 acc3 = _mm256_setzero_ps();
        float tail0 = 0.0f;
        float tail1 = 0.0f;
        float tail2 = 0.0f;
        float tail3 = 0.0f;

        for (uint32_t b = 0; b < bpr; ++b) {
            const uint32_t base = b * kQ8BlockSize;
            const uint32_t count = std::min(kQ8BlockSize, cols - base);
            if (count == kQ8BlockSize) {
                if (rows >= 8 && b + 2 < bpr) {
                    _mm_prefetch(reinterpret_cast<const char*>(row0 + b + 2), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(row1 + b + 2), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(row2 + b + 2), _MM_HINT_T0);
                    _mm_prefetch(reinterpret_cast<const char*>(row3 + b + 2), _MM_HINT_T0);
                }
                const __m256 vx0 = _mm256_loadu_ps(x + base + 0);
                const __m256 vx1 = _mm256_loadu_ps(x + base + 8);
                const __m256 vx2 = _mm256_loadu_ps(x + base + 16);
                const __m256 vx3 = _mm256_loadu_ps(x + base + 24);

                acc0 = _mm256_fmadd_ps(_mm256_set1_ps(row0[b].scale),
                                       dot_q8_0_block_avx2_vec(row0[b], vx0, vx1, vx2, vx3),
                                       acc0);
                acc1 = _mm256_fmadd_ps(_mm256_set1_ps(row1[b].scale),
                                       dot_q8_0_block_avx2_vec(row1[b], vx0, vx1, vx2, vx3),
                                       acc1);
                acc2 = _mm256_fmadd_ps(_mm256_set1_ps(row2[b].scale),
                                       dot_q8_0_block_avx2_vec(row2[b], vx0, vx1, vx2, vx3),
                                       acc2);
                acc3 = _mm256_fmadd_ps(_mm256_set1_ps(row3[b].scale),
                                       dot_q8_0_block_avx2_vec(row3[b], vx0, vx1, vx2, vx3),
                                       acc3);
            } else {
                float bsum0 = 0.0f;
                float bsum1 = 0.0f;
                float bsum2 = 0.0f;
                float bsum3 = 0.0f;
                for (uint32_t k = 0; k < count; ++k) {
                    const float xv = x[base + k];
                    bsum0 += static_cast<float>(row0[b].qs[k]) * xv;
                    bsum1 += static_cast<float>(row1[b].qs[k]) * xv;
                    bsum2 += static_cast<float>(row2[b].qs[k]) * xv;
                    bsum3 += static_cast<float>(row3[b].qs[k]) * xv;
                }
                tail0 += row0[b].scale * bsum0;
                tail1 += row1[b].scale * bsum1;
                tail2 += row2[b].scale * bsum2;
                tail3 += row3[b].scale * bsum3;
            }
        }

        y[r + 0] = hsum256_ps(acc0) + tail0;
        y[r + 1] = hsum256_ps(acc1) + tail1;
        y[r + 2] = hsum256_ps(acc2) + tail2;
        y[r + 3] = hsum256_ps(acc3) + tail3;
    }

    for (; r < rows; ++r) {
        const Q8_0Block* row = W + static_cast<size_t>(r) * bpr;
        __m256 acc = _mm256_setzero_ps();
        float tail = 0.0f;
        for (uint32_t b = 0; b < bpr; ++b) {
            const uint32_t base = b * kQ8BlockSize;
            const uint32_t count = std::min(kQ8BlockSize, cols - base);
            if (count == kQ8BlockSize) {
                const __m256 vx0 = _mm256_loadu_ps(x + base + 0);
                const __m256 vx1 = _mm256_loadu_ps(x + base + 8);
                const __m256 vx2 = _mm256_loadu_ps(x + base + 16);
                const __m256 vx3 = _mm256_loadu_ps(x + base + 24);
                acc = _mm256_fmadd_ps(_mm256_set1_ps(row[b].scale),
                                      dot_q8_0_block_avx2_vec(row[b], vx0, vx1, vx2, vx3),
                                      acc);
            } else {
                float bsum = 0.0f;
                for (uint32_t k = 0; k < count; ++k) {
                    bsum += static_cast<float>(row[b].qs[k]) * x[base + k];
                }
                tail += row[b].scale * bsum;
            }
        }
        y[r] = hsum256_ps(acc) + tail;
    }
}
#else
void matvec_q8_0_avx2(const Q8_0Block* W, const float* x, float* y,
                      uint32_t rows, uint32_t cols) noexcept {
    matvec_q8_0_scalar(W, x, y, rows, cols);
}
#endif

void matvec_q8_0(const Q8_0Block* W, const float* x, float* y,
                 uint32_t rows, uint32_t cols, bool force_scalar) noexcept {
    if (!force_scalar && bridge_has_avx2_fma()) {
        g_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        matvec_q8_0_avx2(W, x, y, rows, cols);
    } else {
        g_scalar_calls.fetch_add(1, std::memory_order_relaxed);
        matvec_q8_0_scalar(W, x, y, rows, cols);
    }
}

double rmsnorm_radius_calibrate_scalar(float* x, uint32_t d, double target_rms,
                                       double rho_min, double rho_max) noexcept {
    if (x == nullptr || d == 0 || !std::isfinite(target_rms) || target_rms <= 0.0 ||
        !std::isfinite(rho_min) || !std::isfinite(rho_max) || rho_min <= 0.0 ||
        rho_min > rho_max) {
        return 0.0;
    }
    double sq = 0.0;
    for (uint32_t i = 0; i < d; ++i) {
        if (!std::isfinite(x[i])) return 0.0;
        const double v = static_cast<double>(x[i]);
        sq += v * v;
    }
    const double rms = std::sqrt(sq / static_cast<double>(d));
    if (rms <= 1e-12 || !std::isfinite(rms)) return 0.0;

    const float scale = static_cast<float>(target_rms / rms);
    double sq_after = 0.0;
    for (uint32_t i = 0; i < d; ++i) {
        x[i] *= scale;
        const double v = static_cast<double>(x[i]);
        sq_after += v * v;
    }
    const double rms_after = std::sqrt(sq_after / static_cast<double>(d));
    return rms_after / target_rms;
}

#if defined(CYBER_BRIDGE_X86_64)
__attribute__((noinline, target("avx2,fma")))
double rmsnorm_radius_calibrate_avx2(float* x, uint32_t d, double target_rms,
                                     double rho_min, double rho_max) noexcept {
    if (x == nullptr || d == 0 || !std::isfinite(target_rms) || target_rms <= 0.0 ||
        !std::isfinite(rho_min) || !std::isfinite(rho_max) || rho_min <= 0.0 ||
        rho_min > rho_max) {
        return 0.0;
    }
    __m256 acc = _mm256_setzero_ps();
    uint32_t i = 0;
    for (; i + 8 <= d; i += 8) {
        const __m256 v = _mm256_loadu_ps(x + i);
        acc = _mm256_fmadd_ps(v, v, acc);
    }
    double sq = static_cast<double>(hsum256_ps(acc));
    for (; i < d; ++i) {
        const double v = static_cast<double>(x[i]);
        sq += v * v;
    }
    const double rms = std::sqrt(sq / static_cast<double>(d));
    if (rms <= 1e-12 || !std::isfinite(rms)) return 0.0;

    const float scale = static_cast<float>(target_rms / rms);
    const __m256 vscale = _mm256_set1_ps(scale);
    __m256 acc_after = _mm256_setzero_ps();
    i = 0;
    for (; i + 8 <= d; i += 8) {
        __m256 v = _mm256_loadu_ps(x + i);
        v = _mm256_mul_ps(v, vscale);
        _mm256_storeu_ps(x + i, v);
        acc_after = _mm256_fmadd_ps(v, v, acc_after);
    }
    double sq_after = static_cast<double>(hsum256_ps(acc_after));
    for (; i < d; ++i) {
        x[i] *= scale;
        const double v = static_cast<double>(x[i]);
        sq_after += v * v;
    }
    const double rms_after = std::sqrt(sq_after / static_cast<double>(d));
    return rms_after / target_rms;
}
#else
double rmsnorm_radius_calibrate_avx2(float* x, uint32_t d, double target_rms,
                                     double rho_min, double rho_max) noexcept {
    return rmsnorm_radius_calibrate_scalar(x, d, target_rms, rho_min, rho_max);
}
#endif

double rmsnorm_radius_calibrate(float* x, uint32_t d, double target_rms,
                                double rho_min, double rho_max,
                                bool force_scalar) noexcept {
    if (!force_scalar && bridge_has_avx2_fma()) {
        g_avx2_calls.fetch_add(1, std::memory_order_relaxed);
        return rmsnorm_radius_calibrate_avx2(x, d, target_rms, rho_min, rho_max);
    }
    g_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return rmsnorm_radius_calibrate_scalar(x, d, target_rms, rho_min, rho_max);
}

/* ==========================================================================
 * Hot projection
 * ======================================================================== */

BridgeProjectResult project_soft_tokens(const BridgeTransform& bt,
                                        const float* src_tokens,
                                        uint32_t n_tokens,
                                        bool force_scalar) {
    BridgeProjectResult res;
    if (!bt.ok) {
        res.nodata_reason = bt.nodata_reason.empty() ? "NODATA:bridge-not-ok" : bt.nodata_reason;
        return res;
    }
    std::string seal_err;
    if (!verify_bridge_seal(bt, &seal_err)) {
        res.nodata_reason = seal_err;
        return res;
    }
    if (src_tokens == nullptr || n_tokens == 0 || bt.d_src == 0 || bt.d_dst == 0) {
        res.nodata_reason = "NODATA:invalid-input";
        return res;
    }
    if (!all_finite(src_tokens, static_cast<size_t>(n_tokens) * bt.d_src)) {
        res.nodata_reason = "NODATA:non-finite-input";
        return res;
    }

    const uint32_t d_src = bt.d_src;
    const uint32_t d_dst = bt.d_dst;
    const bool use_mlp = (bt.geometry == GeometryKind::BottleneckMlpQ8);

    std::vector<float> mat_f32;
    std::vector<float> whiten_f32;
    std::vector<float> fisher_f32;

    if (!use_mlp) {
        if (bt.matrix.size() != static_cast<size_t>(d_dst) * d_src || !all_finite(bt.matrix)) {
            res.nodata_reason = "NODATA:invalid-matrix";
            return res;
        }
        mat_f32.resize(bt.matrix.size());
        for (size_t i = 0; i < bt.matrix.size(); ++i) {
            mat_f32[i] = static_cast<float>(bt.matrix[i] * bt.global_scale);
        }
    } else {
        if (bt.mlp_q8.d_src != d_src || bt.mlp_q8.d_dst != d_dst || bt.mlp_q8.hidden == 0 ||
            bt.mlp_q8.w1.size() != static_cast<size_t>(bt.mlp_q8.hidden) * q8_blocks_per_row(d_src) ||
            bt.mlp_q8.w2.size() != static_cast<size_t>(d_dst) * q8_blocks_per_row(bt.mlp_q8.hidden)) {
            res.nodata_reason = "NODATA:invalid-mlp-q8";
            return res;
        }
    }

    if (!bt.whiten_src.empty()) {
        if (bt.whiten_src.size() != static_cast<size_t>(d_src) * d_src) {
            res.nodata_reason = "NODATA:invalid-whiten-src";
            return res;
        }
        whiten_f32.resize(bt.whiten_src.size());
        for (size_t i = 0; i < bt.whiten_src.size(); ++i) {
            whiten_f32[i] = static_cast<float>(bt.whiten_src[i]);
        }
    }
    if (!bt.fisher_inv_sqrt.empty()) {
        if (bt.fisher_inv_sqrt.size() != static_cast<size_t>(d_src) * d_src) {
            res.nodata_reason = "NODATA:invalid-fisher";
            return res;
        }
        fisher_f32.resize(bt.fisher_inv_sqrt.size());
        for (size_t i = 0; i < bt.fisher_inv_sqrt.size(); ++i) {
            fisher_f32[i] = static_cast<float>(bt.fisher_inv_sqrt[i]);
        }
    }

    const uint64_t avx_before = g_avx2_calls.load(std::memory_order_relaxed);
    const uint64_t sca_before = g_scalar_calls.load(std::memory_order_relaxed);

    res.soft_tokens.assign(static_cast<size_t>(n_tokens) * d_dst, 0.0f);
    res.n_tokens = n_tokens;
    res.d_dst    = d_dst;

    /* Scratch buffers allocated once outside the hot token loop. */
    std::vector<float> x_buf(d_src, 0.0f);
    std::vector<float> x_tmp(d_src, 0.0f);
    std::vector<float> h_buf(use_mlp ? bt.mlp_q8.hidden : 1u, 0.0f);
    std::vector<float> anchor_w;
    const size_t n_vocab =
        (!bt.vocab_anchors.empty() && bt.vocab_anchors.size() % d_dst == 0)
            ? (bt.vocab_anchors.size() / d_dst)
            : 0;
    if (n_vocab > 0) anchor_w.resize(n_vocab, 0.0f);

    double raw_rms_sum = 0.0;
    double cal_rms_sum = 0.0;
    double max_z_global = 0.0;

    for (uint32_t t = 0; t < n_tokens; ++t) {
        const float* src = src_tokens + static_cast<size_t>(t) * d_src;
        float* dst = res.soft_tokens.data() + static_cast<size_t>(t) * d_dst;

        for (uint32_t j = 0; j < d_src; ++j) {
            x_buf[j] = src[j] - ((bt.mu_src.size() == d_src) ? static_cast<float>(bt.mu_src[j]) : 0.0f);
        }
        if (!fisher_f32.empty()) {
            matvec_fp32(fisher_f32.data(), x_buf.data(), x_tmp.data(), d_src, d_src, force_scalar);
            std::copy(x_tmp.begin(), x_tmp.end(), x_buf.begin());
        }
        if (!whiten_f32.empty()) {
            matvec_fp32(whiten_f32.data(), x_buf.data(), x_tmp.data(), d_src, d_src, force_scalar);
            std::copy(x_tmp.begin(), x_tmp.end(), x_buf.begin());
        }

        if (use_mlp) {
            const uint32_t hidden = bt.mlp_q8.hidden;
            matvec_q8_0(bt.mlp_q8.w1.data(), x_buf.data(), h_buf.data(), hidden, d_src, force_scalar);
            for (uint32_t h = 0; h < hidden; ++h) {
                float v = h_buf[h] + ((bt.mlp_q8.b1.size() == hidden) ? bt.mlp_q8.b1[h] : 0.0f);
                h_buf[h] = silu_scalar(v);
            }
            matvec_q8_0(bt.mlp_q8.w2.data(), h_buf.data(), dst, d_dst, hidden, force_scalar);
            for (uint32_t i = 0; i < d_dst; ++i) {
                float v = dst[i] + ((bt.mlp_q8.b2.size() == d_dst) ? bt.mlp_q8.b2[i] : 0.0f);
                dst[i] = v * static_cast<float>(bt.global_scale);
            }
        } else {
            matvec_fp32(mat_f32.data(), x_buf.data(), dst, d_dst, d_src, force_scalar);
        }

        if (bt.mu_dst.size() == d_dst) {
            for (uint32_t i = 0; i < d_dst; ++i) dst[i] += static_cast<float>(bt.mu_dst[i]);
        }
        if (bt.bias.size() == d_dst) {
            for (uint32_t i = 0; i < d_dst; ++i) dst[i] += static_cast<float>(bt.bias[i]);
        }

        if (!all_finite(dst, d_dst)) {
            res.nodata_reason = "NODATA:non-finite-output";
            return res;
        }

        double raw_sq = 0.0;
        for (uint32_t i = 0; i < d_dst; ++i) raw_sq += static_cast<double>(dst[i]) * dst[i];
        const double raw_rms = std::sqrt(raw_sq / static_cast<double>(d_dst));
        raw_rms_sum += raw_rms;

        if (bt.envelope.enable_rmsnorm_calibration && bt.envelope.target_rms > 0.0) {
            rmsnorm_radius_calibrate(dst, d_dst, bt.envelope.target_rms,
                                     bt.envelope.rho_min, bt.envelope.rho_max, force_scalar);
        }

        if (bt.envelope.vocab_anchor_alpha > 0.0 && n_vocab > 0) {
            const double alpha = std::clamp(bt.envelope.vocab_anchor_alpha, 0.0, 1.0);
            double max_logit = -std::numeric_limits<double>::infinity();
            for (size_t k = 0; k < n_vocab; ++k) {
                const double* ak = bt.vocab_anchors.data() + k * d_dst;
                double dot = 0.0;
                double anorm2 = 0.0;
                double ynorm2 = 0.0;
                for (uint32_t i = 0; i < d_dst; ++i) {
                    dot += ak[i] * static_cast<double>(dst[i]);
                    anorm2 += ak[i] * ak[i];
                    ynorm2 += static_cast<double>(dst[i]) * dst[i];
                }
                const double denom = std::sqrt(anorm2 * ynorm2);
                const double cos_sim = (denom > 1e-12) ? (dot / denom) : 0.0;
                anchor_w[k] = static_cast<float>(cos_sim * 4.0);
                if (anchor_w[k] > max_logit) max_logit = anchor_w[k];
            }
            double wsum = 0.0;
            for (size_t k = 0; k < n_vocab; ++k) {
                anchor_w[k] = static_cast<float>(std::exp(anchor_w[k] - max_logit));
                wsum += anchor_w[k];
            }
            const double inv_w = (wsum > 1e-12) ? (1.0 / wsum) : 0.0;
            for (uint32_t i = 0; i < d_dst; ++i) {
                double hull = 0.0;
                for (size_t k = 0; k < n_vocab; ++k) {
                    hull += (anchor_w[k] * inv_w) * bt.vocab_anchors[k * d_dst + i];
                }
                dst[i] = static_cast<float>((1.0 - alpha) * dst[i] + alpha * hull);
            }
        }

        if (!all_finite(dst, d_dst)) {
            res.nodata_reason = "NODATA:non-finite-output";
            return res;
        }

        double cal_sq = 0.0;
        double mean = 0.0;
        for (uint32_t i = 0; i < d_dst; ++i) {
            const double v = static_cast<double>(dst[i]);
            cal_sq += v * v;
            mean += v;
        }
        mean /= static_cast<double>(d_dst);
        cal_rms_sum += std::sqrt(cal_sq / static_cast<double>(d_dst));

        if (bt.envelope.enable_outlier_check && d_dst > 1) {
            double var = 0.0;
            for (uint32_t i = 0; i < d_dst; ++i) {
                const double diff = static_cast<double>(dst[i]) - mean;
                var += diff * diff;
            }
            const double sigma = std::sqrt(var / static_cast<double>(d_dst));
            if (sigma > 1e-12) {
                for (uint32_t i = 0; i < d_dst; ++i) {
                    const double z = std::abs(static_cast<double>(dst[i]) - mean) / sigma;
                    if (z > max_z_global) max_z_global = z;
                }
            }
        }
    }

    res.avx2_calls   = g_avx2_calls.load(std::memory_order_relaxed) - avx_before;
    res.scalar_calls = g_scalar_calls.load(std::memory_order_relaxed) - sca_before;
    res.used_avx2    = (res.avx2_calls > 0);
    res.raw_rms_mean        = raw_rms_sum / static_cast<double>(n_tokens);
    res.calibrated_rms_mean = cal_rms_sum / static_cast<double>(n_tokens);
    res.rms_ratio           = (bt.envelope.target_rms > 0.0)
                                  ? (res.calibrated_rms_mean / bt.envelope.target_rms)
                                  : 0.0;
    res.max_abs_zscore   = max_z_global;
    res.outlier_detected = bt.envelope.enable_outlier_check &&
                           (max_z_global > bt.envelope.max_outlier_sigma);

    if (bt.envelope.fail_on_outlier && res.outlier_detected) {
        res.ok = false;
        res.nodata_reason = "NODATA:mquant-outlier";
        return res;
    }

    res.ok = true;
    return res;
}

/* ==========================================================================
 * Canonical JSON serialization / deserialization
 * ======================================================================== */

std::string serialize_bridge_json(const BridgeTransform& bt) {
    std::string out;
    out.reserve(512 + bt.matrix.size() * 12);
    out += "{\"anchor_count\":";
    out += std::to_string(bt.anchor_count);
    out += ",\"bias\":";
    append_json_dvec(out, bt.bias);
    out += ",\"bridge_id\":";
    json_escape_into(out, bt.bridge_id);
    out += ",\"calibration_sha256\":";
    json_escape_into(out, bt.calibration_sha256);
    out += ",\"d_dst\":";
    out += std::to_string(bt.d_dst);
    out += ",\"d_src\":";
    out += std::to_string(bt.d_src);
    out += ",\"dst_model_id\":";
    json_escape_into(out, bt.dst_model_id);
    out += ",\"envelope\":{\"enable_outlier_check\":";
    out += (bt.envelope.enable_outlier_check ? "true" : "false");
    out += ",\"enable_rmsnorm_calibration\":";
    out += (bt.envelope.enable_rmsnorm_calibration ? "true" : "false");
    out += ",\"fail_on_outlier\":";
    out += (bt.envelope.fail_on_outlier ? "true" : "false");
    out += ",\"max_outlier_sigma\":";
    out += fmt_double_exact(bt.envelope.max_outlier_sigma);
    out += ",\"rho_max\":";
    out += fmt_double_exact(bt.envelope.rho_max);
    out += ",\"rho_min\":";
    out += fmt_double_exact(bt.envelope.rho_min);
    out += ",\"target_rms\":";
    out += fmt_double_exact(bt.envelope.target_rms);
    out += ",\"vocab_anchor_alpha\":";
    out += fmt_double_exact(bt.envelope.vocab_anchor_alpha);
    out += "}";
    out += ",\"fisher_inv_sqrt\":";
    append_json_dvec(out, bt.fisher_inv_sqrt);
    out += ",\"fit_residual\":";
    out += fmt_double_exact(bt.fit_residual);
    out += ",\"geometry\":";
    json_escape_into(out, to_string(bt.geometry));
    out += ",\"global_scale\":";
    out += fmt_double_exact(bt.global_scale);
    out += ",\"matrix\":";
    append_json_dvec(out, bt.matrix);
    out += ",\"mlp_q8\":{\"b1\":";
    append_json_fvec(out, bt.mlp_q8.b1);
    out += ",\"b2\":";
    append_json_fvec(out, bt.mlp_q8.b2);
    out += ",\"d_dst\":";
    out += std::to_string(bt.mlp_q8.d_dst);
    out += ",\"d_src\":";
    out += std::to_string(bt.mlp_q8.d_src);
    out += ",\"hidden\":";
    out += std::to_string(bt.mlp_q8.hidden);
    out += ",\"w1\":";
    append_json_q8vec(out, bt.mlp_q8.w1);
    out += ",\"w2\":";
    append_json_q8vec(out, bt.mlp_q8.w2);
    out += "}";
    out += ",\"mu_dst\":";
    append_json_dvec(out, bt.mu_dst);
    out += ",\"mu_src\":";
    append_json_dvec(out, bt.mu_src);
    out += ",\"src_model_id\":";
    json_escape_into(out, bt.src_model_id);
    out += ",\"tier\":";
    json_escape_into(out, to_string(bt.tier));
    out += ",\"vocab_anchors\":";
    append_json_dvec(out, bt.vocab_anchors);
    out += ",\"whiten_src\":";
    append_json_dvec(out, bt.whiten_src);
    out.push_back('}');
    return out;
}

BridgeTransform deserialize_bridge_json(std::string_view json_text) {
    cyber::json::ParseResult parsed = cyber::json::parse(json_text, 32);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        return make_nodata_bridge("NODATA:invalid-json");
    }
    const cyber::json::Value& root = parsed.value;

    BridgeTransform bt;
    std::string tier_str, geom_str;
    uint64_t anchor_u64 = 0, dsrc_u64 = 0, ddst_u64 = 0;
    if (!cyber::json::read_string(root, "bridge_id", &bt.bridge_id) ||
        !cyber::json::read_string(root, "src_model_id", &bt.src_model_id) ||
        !cyber::json::read_string(root, "dst_model_id", &bt.dst_model_id) ||
        !cyber::json::read_string(root, "calibration_sha256", &bt.calibration_sha256) ||
        !cyber::json::read_string(root, "tier", &tier_str) ||
        !cyber::json::read_string(root, "geometry", &geom_str) ||
        !cyber::json::read_uint64(root, "anchor_count", &anchor_u64) ||
        !cyber::json::read_uint64(root, "d_src", &dsrc_u64) ||
        !cyber::json::read_uint64(root, "d_dst", &ddst_u64) ||
        !cyber::json::read_number(root, "global_scale", &bt.global_scale) ||
        !cyber::json::read_number(root, "fit_residual", &bt.fit_residual)) {
        return make_nodata_bridge("NODATA:missing-field");
    }
    if (!parse_bridge_tier(tier_str, &bt.tier) ||
        !parse_geometry_kind(geom_str, &bt.geometry)) {
        return make_nodata_bridge("NODATA:invalid-enum");
    }
    bt.anchor_count = static_cast<uint32_t>(anchor_u64);
    bt.d_src        = static_cast<uint32_t>(dsrc_u64);
    bt.d_dst        = static_cast<uint32_t>(ddst_u64);

    if (!read_dvec(root, "mu_src", &bt.mu_src) ||
        !read_dvec(root, "mu_dst", &bt.mu_dst) ||
        !read_dvec(root, "whiten_src", &bt.whiten_src) ||
        !read_dvec(root, "fisher_inv_sqrt", &bt.fisher_inv_sqrt) ||
        !read_dvec(root, "matrix", &bt.matrix) ||
        !read_dvec(root, "bias", &bt.bias) ||
        !read_dvec(root, "vocab_anchors", &bt.vocab_anchors)) {
        return make_nodata_bridge("NODATA:invalid-vector");
    }

    const cyber::json::Value* env = root.find("envelope");
    if (env == nullptr || env->kind != cyber::json::Value::Kind::Object ||
        !cyber::json::read_number(*env, "target_rms", &bt.envelope.target_rms) ||
        !cyber::json::read_number(*env, "rho_min", &bt.envelope.rho_min) ||
        !cyber::json::read_number(*env, "rho_max", &bt.envelope.rho_max) ||
        !cyber::json::read_number(*env, "max_outlier_sigma", &bt.envelope.max_outlier_sigma) ||
        !cyber::json::read_number(*env, "vocab_anchor_alpha", &bt.envelope.vocab_anchor_alpha) ||
        !cyber::json::read_bool(*env, "enable_rmsnorm_calibration",
                                &bt.envelope.enable_rmsnorm_calibration) ||
        !cyber::json::read_bool(*env, "enable_outlier_check",
                                &bt.envelope.enable_outlier_check) ||
        !cyber::json::read_bool(*env, "fail_on_outlier", &bt.envelope.fail_on_outlier)) {
        return make_nodata_bridge("NODATA:invalid-envelope");
    }

    const cyber::json::Value* mlp = root.find("mlp_q8");
    uint64_t ms = 0, mh = 0, md = 0;
    if (mlp == nullptr || mlp->kind != cyber::json::Value::Kind::Object ||
        !cyber::json::read_uint64(*mlp, "d_src", &ms) ||
        !cyber::json::read_uint64(*mlp, "hidden", &mh) ||
        !cyber::json::read_uint64(*mlp, "d_dst", &md) ||
        !read_q8vec(*mlp, "w1", &bt.mlp_q8.w1) ||
        !read_fvec(*mlp, "b1", &bt.mlp_q8.b1) ||
        !read_q8vec(*mlp, "w2", &bt.mlp_q8.w2) ||
        !read_fvec(*mlp, "b2", &bt.mlp_q8.b2)) {
        return make_nodata_bridge("NODATA:invalid-mlp-q8");
    }
    bt.mlp_q8.d_src  = static_cast<uint32_t>(ms);
    bt.mlp_q8.hidden = static_cast<uint32_t>(mh);
    bt.mlp_q8.d_dst  = static_cast<uint32_t>(md);

    std::string seal_err;
    if (!verify_bridge_seal(bt, &seal_err)) {
        return make_nodata_bridge(seal_err);
    }

    bt.ok = true;
    return bt;
}

} // namespace cyber::bridge
