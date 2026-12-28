/* ============================================================================
 * B294 - Three-timescale homeostatic governor (Plan 35 / B285 section 9-10)
 *
 * Implements:
 *   - safe_clamp() / clamp_step_dual()
 *   - WelfordScaler (HSMN online scaler with warmup)
 *   - CbfQpShield (NaN-safe cyclic active-set CBF-QP, zero heap alloc)
 *   - FloquetMonodromyDetector (F1, arXiv:2611.34901, d<=16, W<=64, T in {2,3,4})
 *   - check_viability()
 *   - Legacy 4-item + full 9-point pre-tuning measurement gates
 *   - FastPiController (L1 fast loop, fixed-size zero-alloc internal state)
 *   - ConservativePresetBandit (L2 slow loop + export/restore WAL state)
 *   - QualityDiversityArchive (L3 offline MAP-Elites, Authority::None)
 *   - HomeostasisSnapshot JSON serialization (to_json / fail-closed from_json)
 *   - HomeostaticGovernor facade
 * ========================================================================== */

#include "cyber/homeostatic_governor.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {
namespace {

std::uint64_t bits_of(double value) noexcept {
    std::uint64_t bits = 0;
    static_assert(sizeof(bits) == sizeof(value));
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}

std::string hex_bits(double value) {
    char buf[16];
    const auto res = std::to_chars(buf, buf + sizeof(buf), bits_of(value), 16);
    std::string out(16, '0');
    const std::size_t len = static_cast<std::size_t>(res.ptr - buf);
    out.replace(out.size() - len, len, buf, len);
    return out;
}

double clamp_bounds_lo(const PiConfig& cfg) noexcept {
    const double a = std::isfinite(cfg.u_min) ? cfg.u_min : 0.0;
    const double b = std::isfinite(cfg.u_max) ? cfg.u_max : a;
    return std::min(a, b);
}

double clamp_bounds_hi(const PiConfig& cfg) noexcept {
    const double a = std::isfinite(cfg.u_min) ? cfg.u_min : 0.0;
    const double b = std::isfinite(cfg.u_max) ? cfg.u_max : a;
    return std::max(a, b);
}

double clamped_base(const PiConfig& cfg) noexcept {
    const double lo = clamp_bounds_lo(cfg);
    const double hi = clamp_bounds_hi(cfg);
    return safe_clamp(cfg.u_base, lo, hi, lo);
}

double sanitize_gain(double g) noexcept {
    if (!std::isfinite(g) || g < 0.0) return 0.0;
    return g;
}

double effective_slew(const PiConfig& cfg, double fallback_abs) noexcept {
    if (!std::isfinite(cfg.slew_max)) return std::isfinite(fallback_abs) ? std::max(0.0, fallback_abs) : 0.0;
    return std::max(0.0, cfg.slew_max);
}

DualClampResult slew_dual_toward(double current, double target, const PiConfig& cfg) noexcept {
    const double lo = clamp_bounds_lo(cfg);
    const double hi = clamp_bounds_hi(cfg);
    const double base = clamped_base(cfg);
    const double abs_slew = effective_slew(cfg, std::abs(hi - lo));
    const double frac_slew = (std::isfinite(cfg.slew_frac_max) && cfg.slew_frac_max > 0.0)
                                 ? cfg.slew_frac_max
                                 : 0.0;
    const double frac_ref = (std::isfinite(cfg.slew_frac_ref) && cfg.slew_frac_ref > 0.0)
                                ? cfg.slew_frac_ref
                                : 1.0;
    return clamp_step_dual(current, target, lo, hi, abs_slew, frac_slew, frac_ref, base);
}

double slew_toward(double current, double target, const PiConfig& cfg,
                   bool* slew_limited, bool* frac_limited = nullptr) noexcept {
    const DualClampResult r = slew_dual_toward(current, target, cfg);
    if (slew_limited != nullptr) *slew_limited = r.clamped_abs || r.clamped_frac;
    if (frac_limited != nullptr) *frac_limited = r.clamped_frac;
    return r.u_next;
}

std::string compute_pi_sha256(const PiReceipt& r) {
    std::string canon;
    canon.reserve(320);
    canon += "PI_RECEIPT_V1|tick=";
    canon += std::to_string(r.tick);
    canon += "|measured=";
    canon += hex_bits(r.measured);
    canon += "|setpoint=";
    canon += hex_bits(r.setpoint);
    canon += "|error=";
    canon += hex_bits(r.error);
    canon += "|integral=";
    canon += hex_bits(r.integral);
    canon += "|u_desired=";
    canon += hex_bits(r.u_desired);
    canon += "|u_applied=";
    canon += hex_bits(r.u_applied);
    canon += "|sat=";
    canon += r.saturated ? '1' : '0';
    canon += "|slew=";
    canon += r.slew_limited ? '1' : '0';
    canon += "|db=";
    canon += r.deadband_hold ? '1' : '0';
    canon += "|app=";
    canon += r.applied ? '1' : '0';
    canon += "|cw=";
    canon += r.cut_wire ? '1' : '0';
    canon += "|reason=";
    canon += r.reason;
    return cyber::core::sha256_hex(canon);
}

bool gate_item_missing(std::string_view digest) noexcept {
    return digest.empty() || digest.rfind("NODATA:", 0) == 0;
}

std::uint64_t splitmix64(std::uint64_t& state) noexcept {
    std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double next_signed_unit(std::uint64_t& state) noexcept {
    constexpr double kScale = 1.0 / static_cast<double>(1ULL << 53);
    const double u01 = static_cast<double>(splitmix64(state) >> 11) * kScale;
    return u01 * 2.0 - 1.0;
}

/* --------------------------------------------------------------------------
 * Stack-only linear algebra helpers for Floquet monodromy (d <= 16)
 * ------------------------------------------------------------------------ */
struct ComplexEig {
    double re{0.0};
    double im{0.0};
};

/* Solve G * X = B where G is symmetric positive definite (d x d), B is (d x d).
 * Uses Cholesky L L^T = G; returns false if non-finite or not SPD. */
bool cholesky_solve_spd(std::size_t d,
                        const std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim>& g,
                        const std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim>& b,
                        std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim>& x) noexcept {
    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> L{};
    for (std::size_t i = 0; i < d; ++i) {
        for (std::size_t j = 0; j <= i; ++j) {
            double sum = g[i][j];
            for (std::size_t k = 0; k < j; ++k) {
                sum -= L[i][k] * L[j][k];
            }
            if (!std::isfinite(sum)) return false;
            if (i == j) {
                if (sum <= 1e-18) return false;
                L[i][j] = std::sqrt(sum);
            } else {
                L[i][j] = sum / L[j][j];
            }
            if (!std::isfinite(L[i][j])) return false;
        }
    }

    for (std::size_t col = 0; col < d; ++col) {
        std::array<double, kFloquetMaxDim> y{};
        for (std::size_t i = 0; i < d; ++i) {
            double sum = b[i][col];
            for (std::size_t k = 0; k < i; ++k) sum -= L[i][k] * y[k];
            y[i] = sum / L[i][i];
            if (!std::isfinite(y[i])) return false;
        }
        for (std::size_t ii = d; ii > 0; --ii) {
            const std::size_t i = ii - 1;
            double sum = y[i];
            for (std::size_t k = i + 1; k < d; ++k) sum -= L[k][i] * x[k][col];
            x[i][col] = sum / L[i][i];
            if (!std::isfinite(x[i][col])) return false;
        }
    }
    return true;
}

/* Reduce real matrix A (d x d) in place to upper Hessenberg form using
 * stabilized elementary similarity transforms (Golub & Van Loan / EISPACK elmhes). */
void to_hessenberg(std::size_t d,
                   std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim>& a) noexcept {
    if (d <= 2) return;
    for (std::size_t m = 1; m + 1 < d; ++m) {
        double max_val = 0.0;
        std::size_t pivot = m;
        for (std::size_t j = m; j < d; ++j) {
            if (std::abs(a[j][m - 1]) > std::abs(max_val)) {
                max_val = a[j][m - 1];
                pivot = j;
            }
        }
        if (pivot != m) {
            for (std::size_t j = m - 1; j < d; ++j) std::swap(a[pivot][j], a[m][j]);
            for (std::size_t j = 0; j < d; ++j) std::swap(a[j][pivot], a[j][m]);
        }
        if (max_val != 0.0) {
            for (std::size_t i = m + 1; i < d; ++i) {
                double y = a[i][m - 1];
                if (y != 0.0) {
                    y /= max_val;
                    a[i][m - 1] = y;
                    for (std::size_t j = m; j < d; ++j) a[i][j] -= y * a[m][j];
                    for (std::size_t j = 0; j < d; ++j) a[j][m] += y * a[j][i];
                }
            }
        }
    }
    for (std::size_t i = 2; i < d; ++i) {
        for (std::size_t j = 0; j + 1 < i; ++j) {
            a[i][j] = 0.0;
        }
    }
}

/* Compute all eigenvalues of real d x d matrix via EISPACK hqr (Francis double
 * shift QR on upper Hessenberg form). Zero heap allocation. */
bool real_eigenvalues_exact(std::size_t d,
                            std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> h,
                            std::array<ComplexEig, kFloquetMaxDim>& out) noexcept {
    if (d == 0 || d > kFloquetMaxDim) return false;
    for (std::size_t i = 0; i < d; ++i) {
        for (std::size_t j = 0; j < d; ++j) {
            if (!std::isfinite(h[i][j])) return false;
        }
    }
    if (d == 1) {
        out[0] = {h[0][0], 0.0};
        return true;
    }
    if (d == 2) {
        const double tr = h[0][0] + h[1][1];
        const double det = h[0][0] * h[1][1] - h[0][1] * h[1][0];
        const double disc = tr * tr - 4.0 * det;
        if (!std::isfinite(disc)) return false;
        if (disc >= 0.0) {
            const double sq = std::sqrt(disc);
            out[0] = {0.5 * (tr + sq), 0.0};
            out[1] = {0.5 * (tr - sq), 0.0};
        } else {
            const double sq = std::sqrt(-disc);
            out[0] = {0.5 * tr, 0.5 * sq};
            out[1] = {0.5 * tr, -0.5 * sq};
        }
        return true;
    }

    to_hessenberg(d, h);

    double anorm = 0.0;
    for (std::size_t i = 0; i < d; ++i) {
        for (std::size_t j = (i > 0 ? i - 1 : 0); j < d; ++j) {
            anorm += std::abs(h[i][j]);
        }
    }
    if (!std::isfinite(anorm)) return false;
    if (anorm == 0.0) {
        for (std::size_t i = 0; i < d; ++i) out[i] = {0.0, 0.0};
        return true;
    }

    const double eps = std::numeric_limits<double>::epsilon();
    int nn = static_cast<int>(d) - 1;
    double t = 0.0;

    while (nn >= 0) {
        int its = 0;
        int l = 0;
        do {
            for (l = nn; l >= 1; --l) {
                double s = std::abs(h[l - 1][l - 1]) + std::abs(h[l][l]);
                if (s == 0.0) s = anorm;
                if (std::abs(h[l][l - 1]) <= eps * s) {
                    h[l][l - 1] = 0.0;
                    break;
                }
            }
            double x = h[nn][nn];
            if (l == nn) {
                out[static_cast<std::size_t>(nn)] = {x + t, 0.0};
                --nn;
                break;
            }
            double y = h[nn - 1][nn - 1];
            double w = h[nn][nn - 1] * h[nn - 1][nn];
            if (l == nn - 1) {
                const double p = 0.5 * (y - x);
                const double q = p * p + w;
                const double z = std::sqrt(std::abs(q));
                x += t;
                if (q >= 0.0) {
                    const double z2 = p + ((p >= 0.0) ? z : -z);
                    out[static_cast<std::size_t>(nn - 1)] = {x + z2, 0.0};
                    out[static_cast<std::size_t>(nn)] = {
                        (z2 != 0.0) ? (x - w / z2) : (x + z2), 0.0};
                } else {
                    out[static_cast<std::size_t>(nn - 1)] = {x + p, z};
                    out[static_cast<std::size_t>(nn)] = {x + p, -z};
                }
                nn -= 2;
                break;
            }
            if (its >= 50) return false;
            if (its == 10 || its == 20 || its == 30 || its == 40) {
                t += x;
                for (int i = 0; i <= nn; ++i) h[i][i] -= x;
                const double s = std::abs(h[nn][nn - 1]) + std::abs(h[nn - 1][nn - 2]);
                x = y = 0.75 * s;
                w = -0.4375 * s * s;
            }
            ++its;
            double p = 0.0, q = 0.0, r = 0.0;
            int m = nn - 2;
            for (; m >= l; --m) {
                const double z = h[m][m];
                r = x - z;
                const double s = y - z;
                if (h[m + 1][m] == 0.0) continue;
                p = (r * s - w) / h[m + 1][m] + h[m][m + 1];
                q = h[m + 1][m + 1] - z - r - s;
                r = h[m + 2][m + 1];
                const double scl = std::abs(p) + std::abs(q) + std::abs(r);
                if (scl == 0.0) continue;
                p /= scl; q /= scl; r /= scl;
                if (m == l) break;
                const double u = std::abs(h[m][m - 1]) * (std::abs(q) + std::abs(r));
                const double v = std::abs(p) * (std::abs(h[m - 1][m - 1]) + std::abs(z) +
                                                std::abs(h[m + 1][m + 1]));
                if (u <= eps * v) break;
            }
            for (int i = m; i <= nn - 2; ++i) {
                h[i + 2][i] = 0.0;
                if (i != m) h[i + 2][i - 1] = 0.0;
            }
            for (int k = m; k <= nn - 1; ++k) {
                if (k != m) {
                    p = h[k][k - 1];
                    q = h[k + 1][k - 1];
                    r = (k != nn - 1) ? h[k + 2][k - 1] : 0.0;
                    const double scl = std::abs(p) + std::abs(q) + std::abs(r);
                    if (scl == 0.0) continue;
                    p /= scl; q /= scl; r /= scl;
                    const double orig_norm = scl * std::sqrt(p * p + q * q + r * r);
                    const double s = (p >= 0.0) ? std::sqrt(p * p + q * q + r * r)
                                                : -std::sqrt(p * p + q * q + r * r);
                    if (s == 0.0) continue;
                    h[k][k - 1] = (p >= 0.0) ? -orig_norm : orig_norm;
                    p += s;
                    const double xk = p / s;
                    const double yk = q / s;
                    const double zk = r / s;
                    q /= p;
                    r /= p;
                    for (int j = k; j <= nn; ++j) {
                        double pp = h[k][j] + q * h[k + 1][j];
                        if (k != nn - 1) {
                            pp += r * h[k + 2][j];
                            h[k + 2][j] -= pp * zk;
                        }
                        h[k + 1][j] -= pp * yk;
                        h[k][j] -= pp * xk;
                    }
                    const int mmin = std::min(nn, k + 3);
                    for (int i = l; i <= mmin; ++i) {
                        double pp = xk * h[i][k] + yk * h[i][k + 1];
                        if (k != nn - 1) {
                            pp += zk * h[i][k + 2];
                            h[i][k + 2] -= pp * r;
                        }
                        h[i][k + 1] -= pp * q;
                        h[i][k] -= pp;
                    }
                } else {
                    const double s = (p >= 0.0) ? std::sqrt(p * p + q * q + r * r)
                                                : -std::sqrt(p * p + q * q + r * r);
                    if (s == 0.0) continue;
                    if (l != m) h[k][k - 1] = -h[k][k - 1];
                    p += s;
                    const double xk = p / s;
                    const double yk = q / s;
                    const double zk = r / s;
                    q /= p;
                    r /= p;
                    for (int j = k; j <= nn; ++j) {
                        double pp = h[k][j] + q * h[k + 1][j];
                        if (k != nn - 1) {
                            pp += r * h[k + 2][j];
                            h[k + 2][j] -= pp * zk;
                        }
                        h[k + 1][j] -= pp * yk;
                        h[k][j] -= pp * xk;
                    }
                    const int mmin = std::min(nn, k + 3);
                    for (int i = l; i <= mmin; ++i) {
                        double pp = xk * h[i][k] + yk * h[i][k + 1];
                        if (k != nn - 1) {
                            pp += zk * h[i][k + 2];
                            h[i][k + 2] -= pp * r;
                        }
                        h[i][k + 1] -= pp * q;
                        h[i][k] -= pp;
                    }
                }
                if (!std::isfinite(h[k][k])) return false;
            }
        } while (l < nn - 1);
    }

    for (std::size_t i = 0; i < d; ++i) {
        if (!std::isfinite(out[i].re) || !std::isfinite(out[i].im)) return false;
    }
    return true;
}

/* --------------------------------------------------------------------------
 * Minimal strict JSON writer & parser for HomeostasisSnapshot
 * ------------------------------------------------------------------------ */
void append_json_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void append_json_double(std::string& out, double v) {
    if (!std::isfinite(v)) {
        out += "null";
        return;
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    out += buf;
}

struct JsonValue {
    enum class Kind { Null, Bool, Number, String, Array, Object };
    Kind                                      kind{Kind::Null};
    bool                                      b{false};
    double                                    num{0.0};
    std::string                               str;
    std::vector<JsonValue>                    arr;
    std::vector<std::pair<std::string, JsonValue>> obj;

    const JsonValue* get(std::string_view key) const noexcept {
        if (kind != Kind::Object) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view s) noexcept : s_(s) {}

    bool parse(JsonValue& out, std::string* err) {
        skip_ws();
        if (!parse_value(out, err, 0)) return false;
        skip_ws();
        if (pos_ != s_.size()) {
            return fail(err, "trailing characters after JSON root");
        }
        return true;
    }

private:
    static bool fail(std::string* err, const char* msg) {
        if (err != nullptr) *err = msg;
        return false;
    }

    void skip_ws() noexcept {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    bool parse_value(JsonValue& out, std::string* err, int depth) {
        if (depth > 32) return fail(err, "JSON nesting too deep");
        skip_ws();
        if (pos_ >= s_.size()) return fail(err, "unexpected end of JSON");
        const char c = s_[pos_];
        if (c == '{') return parse_object(out, err, depth + 1);
        if (c == '[') return parse_array(out, err, depth + 1);
        if (c == '"') {
            out.kind = JsonValue::Kind::String;
            return parse_string(out.str, err);
        }
        if (c == 't' && s_.substr(pos_, 4) == "true") {
            pos_ += 4;
            out.kind = JsonValue::Kind::Bool;
            out.b = true;
            return true;
        }
        if (c == 'f' && s_.substr(pos_, 5) == "false") {
            pos_ += 5;
            out.kind = JsonValue::Kind::Bool;
            out.b = false;
            return true;
        }
        if (c == 'n' && s_.substr(pos_, 4) == "null") {
            pos_ += 4;
            out.kind = JsonValue::Kind::Null;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parse_number(out, err);
        }
        return fail(err, "unexpected token in JSON");
    }

    bool parse_string(std::string& out, std::string* err) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return fail(err, "expected '\"'");
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return fail(err, "unterminated escape");
                const char e = s_[pos_++];
                switch (e) {
                    case '"':  out.push_back('"');  break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/');  break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        if (pos_ + 4 > s_.size()) return fail(err, "truncated \\u escape");
                        unsigned code = 0;
                        for (int i = 0; i < 4; ++i) {
                            const char h = s_[pos_++];
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                            else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                            else return fail(err, "invalid hex in \\u escape");
                        }
                        if (code < 0x80) out.push_back(static_cast<char>(code));
                        else out.push_back('?');
                        break;
                    }
                    default: return fail(err, "invalid JSON escape");
                }
            } else {
                out.push_back(c);
            }
        }
        return fail(err, "unterminated string");
    }

    bool parse_number(JsonValue& out, std::string* err) {
        const std::size_t start = pos_;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
            return fail(err, "invalid JSON number");
        }
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                return fail(err, "invalid fractional number");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || !std::isdigit(static_cast<unsigned char>(s_[pos_]))) {
                return fail(err, "invalid exponent");
            }
            while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        }
        const std::string token(s_.substr(start, pos_ - start));
        char* endp = nullptr;
        const double val = std::strtod(token.c_str(), &endp);
        if (endp != token.c_str() + token.size() || !std::isfinite(val)) {
            return fail(err, "non-finite or unparseable number");
        }
        out.kind = JsonValue::Kind::Number;
        out.num = val;
        return true;
    }

    bool parse_array(JsonValue& out, std::string* err, int depth) {
        ++pos_;
        out.kind = JsonValue::Kind::Array;
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            JsonValue elem;
            if (!parse_value(elem, err, depth)) return false;
            out.arr.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= s_.size()) return fail(err, "unterminated array");
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return fail(err, "expected ',' or ']'");
            ++pos_;
        }
    }

    bool parse_object(JsonValue& out, std::string* err, int depth) {
        ++pos_;
        out.kind = JsonValue::Kind::Object;
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!parse_string(key, err)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return fail(err, "expected ':'");
            ++pos_;
            JsonValue val;
            if (!parse_value(val, err, depth)) return false;
            out.obj.emplace_back(std::move(key), std::move(val));
            skip_ws();
            if (pos_ >= s_.size()) return fail(err, "unterminated object");
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return fail(err, "expected ',' or '}'");
            ++pos_;
        }
    }

    std::string_view s_;
    std::size_t      pos_{0};
};

bool req_double(const JsonValue& obj, std::string_view key, double& dst, std::string* err) {
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->kind != JsonValue::Kind::Number || !std::isfinite(v->num)) {
        if (err != nullptr) *err = std::string("missing or non-finite numeric field: ") + std::string(key);
        return false;
    }
    dst = v->num;
    return true;
}

bool req_u64(const JsonValue& obj, std::string_view key, std::uint64_t& dst, std::string* err) {
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->kind != JsonValue::Kind::Number || !std::isfinite(v->num) || v->num < 0.0) {
        if (err != nullptr) *err = std::string("missing or invalid uint64 field: ") + std::string(key);
        return false;
    }
    dst = static_cast<std::uint64_t>(v->num);
    return true;
}

bool req_bool(const JsonValue& obj, std::string_view key, bool& dst, std::string* err) {
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->kind != JsonValue::Kind::Bool) {
        if (err != nullptr) *err = std::string("missing or invalid bool field: ") + std::string(key);
        return false;
    }
    dst = v->b;
    return true;
}

bool req_str(const JsonValue& obj, std::string_view key, std::string& dst, std::string* err) {
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->kind != JsonValue::Kind::String) {
        if (err != nullptr) *err = std::string("missing or invalid string field: ") + std::string(key);
        return false;
    }
    dst = v->str;
    return true;
}

} // namespace

/* --------------------------------------------------------------------------
 * NaN-safe clamp & dual absolute/fractional control-step clamping
 * ------------------------------------------------------------------------ */
double safe_clamp(double value, double lo, double hi, double fallback) noexcept {
    if (!std::isfinite(lo) || !std::isfinite(hi)) {
        return std::isfinite(fallback) ? fallback : 0.0;
    }
    if (lo > hi) std::swap(lo, hi);
    if (!std::isfinite(value)) {
        if (!std::isfinite(fallback)) return lo;
        return std::min(hi, std::max(lo, fallback));
    }
    return std::min(hi, std::max(lo, value));
}

DualClampResult clamp_step_dual(double current, double target,
                                double u_min, double u_max,
                                double abs_slew_max,
                                double frac_slew_max,
                                double frac_ref,
                                double fallback_anchor) noexcept {
    DualClampResult r;
    if (!std::isfinite(u_min) || !std::isfinite(u_max)) {
        r.nan_rejected = true;
        r.u_next = std::isfinite(fallback_anchor) ? fallback_anchor : 0.0;
        return r;
    }
    const double lo = std::min(u_min, u_max);
    const double hi = std::max(u_min, u_max);
    const double anchor = safe_clamp(fallback_anchor, lo, hi, lo);

    if (!std::isfinite(current) || !std::isfinite(target) ||
        !std::isfinite(abs_slew_max) || !std::isfinite(frac_slew_max) ||
        !std::isfinite(frac_ref)) {
        r.nan_rejected = true;
        r.u_next = anchor;
        r.du_applied = 0.0;
        return r;
    }

    const double cur = safe_clamp(current, lo, hi, anchor);
    const double tgt = safe_clamp(target, lo, hi, anchor);
    const double raw_du = tgt - cur;

    const double abs_cap = std::max(0.0, abs_slew_max);
    double eff_cap = abs_cap;
    bool using_frac_cap = false;
    if (frac_slew_max > 0.0) {
        const double ref_scale = std::max(std::abs(cur), std::max(0.0, frac_ref));
        const double frac_cap = frac_slew_max * ref_scale;
        if (frac_cap < eff_cap) {
            eff_cap = frac_cap;
            using_frac_cap = true;
        }
    }

    const double du = safe_clamp(raw_du, -eff_cap, eff_cap, 0.0);
    r.u_next = safe_clamp(cur + du, lo, hi, anchor);
    r.du_applied = r.u_next - cur;
    r.limit_used = eff_cap;
    if (std::abs(du) < std::abs(raw_du)) {
        if (using_frac_cap) r.clamped_frac = true;
        else r.clamped_abs = true;
    }
    return r;
}

/* --------------------------------------------------------------------------
 * HSMN WelfordScaler
 * ------------------------------------------------------------------------ */
WelfordScaler::WelfordScaler(std::size_t warmup_samples, double min_std, double max_std) noexcept
    : warmup_samples_(std::max<std::size_t>(1, warmup_samples)),
      min_std_((std::isfinite(min_std) && min_std > 0.0) ? min_std : 1e-6),
      max_std_((std::isfinite(max_std) && max_std >= min_std_) ? max_std : 1e6) {}

void WelfordScaler::reset(std::size_t warmup_samples) noexcept {
    warmup_samples_ = std::max<std::size_t>(1, warmup_samples);
    count_ = 0;
    mean_ = 0.0;
    m2_ = 0.0;
}

bool WelfordScaler::update(double x) noexcept {
    if (!std::isfinite(x)) return false;
    ++count_;
    const double delta = x - mean_;
    const double next_mean = mean_ + delta / static_cast<double>(count_);
    const double delta2 = x - next_mean;
    const double next_m2 = m2_ + delta * delta2;
    if (!std::isfinite(next_mean) || !std::isfinite(next_m2)) {
        --count_;
        return false;
    }
    mean_ = next_mean;
    m2_ = std::max(0.0, next_m2);
    return true;
}

double WelfordScaler::variance() const noexcept {
    if (count_ < 2) return 0.0;
    return m2_ / static_cast<double>(count_ - 1);
}

double WelfordScaler::stddev() const noexcept {
    return std::sqrt(std::max(0.0, variance()));
}

double WelfordScaler::normalize(double x) const noexcept {
    if (!warmed_up() || !std::isfinite(x)) return 0.0;
    const double sd = safe_clamp(stddev(), min_std_, max_std_, min_std_);
    return (x - mean_) / sd;
}

double WelfordScaler::adaptive_scale() const noexcept {
    if (!warmed_up()) return 1.0;
    const double sd = safe_clamp(stddev(), min_std_, max_std_, 1.0);
    return 1.0 / sd;
}

/* --------------------------------------------------------------------------
 * NaN-safe cyclic active-set CBF-QP shield (zero heap alloc)
 * ------------------------------------------------------------------------ */
CbfQpResult CbfQpShield::filter(const std::array<double, kCbfMaxDim>& u_nom,
                                std::size_t dim,
                                const std::array<double, kCbfMaxDim>& u_min,
                                const std::array<double, kCbfMaxDim>& u_max,
                                const std::array<double, kCbfMaxDim>& slew_max,
                                const std::array<double, kCbfMaxDim>& prev_u,
                                const std::array<double, kCbfMaxDim>& safe_anchor,
                                const CbfBarrierConstraint* barriers,
                                std::size_t num_barriers) const noexcept {
    CbfQpResult res;
    res.dim = std::min(dim, kCbfMaxDim);

    if (dim == 0 || dim > kCbfMaxDim || num_barriers > kCbfMaxBarriers ||
        (num_barriers > 0 && barriers == nullptr)) {
        res.hard_refusal = true;
        res.qp_converged = false;
        res.used_fallback = true;
        res.reason = "RED:cbf-qp-invalid-dims";
        return res;
    }

    auto l2_dist = [&](const std::array<double, kCbfMaxDim>& a,
                       const std::array<double, kCbfMaxDim>& b) noexcept -> double {
        double s = 0.0;
        for (std::size_t j = 0; j < dim; ++j) {
            const double d = a[j] - b[j];
            s += d * d;
        }
        return std::isfinite(s) ? std::sqrt(std::max(0.0, s)) : 0.0;
    };

    auto sanitized_anchor = [&]() noexcept {
        std::array<double, kCbfMaxDim> a{};
        for (std::size_t j = 0; j < dim; ++j) {
            const double lo = (std::isfinite(u_min[j]) && std::isfinite(u_max[j]))
                                  ? std::min(u_min[j], u_max[j])
                                  : 0.0;
            const double hi = (std::isfinite(u_min[j]) && std::isfinite(u_max[j]))
                                  ? std::max(u_min[j], u_max[j])
                                  : 0.0;
            double v = safe_clamp(safe_anchor[j], lo, hi, lo);
            if (std::isfinite(prev_u[j]) && std::isfinite(slew_max[j]) && slew_max[j] >= 0.0) {
                const double s_lo = std::max(lo, prev_u[j] - slew_max[j]);
                const double s_hi = std::min(hi, prev_u[j] + slew_max[j]);
                if (s_lo <= s_hi) v = safe_clamp(v, s_lo, s_hi, lo);
            }
            a[j] = v;
        }
        return a;
    };

    /* 1. Explicit NaN/Inf rejection on all control inputs (never rely on std::clamp). */
    for (std::size_t j = 0; j < dim; ++j) {
        if (!std::isfinite(u_nom[j]) || !std::isfinite(u_min[j]) ||
            !std::isfinite(u_max[j]) || !std::isfinite(slew_max[j]) ||
            !std::isfinite(prev_u[j]) || !std::isfinite(safe_anchor[j]) ||
            slew_max[j] < 0.0) {
            res.nan_rejected = true;
            res.hard_refusal = true;
            res.qp_converged = false;
            res.used_fallback = true;
            res.u_safe = sanitized_anchor();
            res.reason = "RED:cbf-qp-nan";
            return res;
        }
    }

    /* 2. Check barrier finiteness and margin h_k >= 0 (fail closed on NaN/Inf). */
    std::uint8_t breach_mask = 0;
    for (std::size_t k = 0; k < num_barriers; ++k) {
        const auto& b = barriers[k];
        if (!std::isfinite(b.h_value) || !std::isfinite(b.rhs)) {
            res.nan_rejected = true;
            res.hard_refusal = true;
            res.qp_converged = false;
            res.used_fallback = true;
            res.active_barrier_mask |= static_cast<std::uint8_t>(1u << k);
            res.u_safe = sanitized_anchor();
            res.reason = "RED:cbf-qp-nan";
            return res;
        }
        for (std::size_t j = 0; j < dim; ++j) {
            if (!std::isfinite(b.g[j])) {
                res.nan_rejected = true;
                res.hard_refusal = true;
                res.qp_converged = false;
                res.used_fallback = true;
                res.active_barrier_mask |= static_cast<std::uint8_t>(1u << k);
                res.u_safe = sanitized_anchor();
                res.reason = "RED:cbf-qp-nan";
                return res;
            }
        }
        if (b.h_value < 0.0) {
            breach_mask |= static_cast<std::uint8_t>(1u << k);
        }
    }

    if (breach_mask != 0) {
        res.hard_refusal = true;
        res.used_fallback = true;
        res.active_barrier_mask = breach_mask;
        res.u_safe = sanitized_anchor();
        res.intervention_norm = l2_dist(res.u_safe, u_nom);
        res.qp_converged = true;
        res.reason = "RED:cbf-qp-barrier-breach";
        return res;
    }

    auto apply_box_and_slew = [&](const std::array<double, kCbfMaxDim>& u) noexcept {
        std::array<double, kCbfMaxDim> out{};
        for (std::size_t j = 0; j < dim; ++j) {
            const double lo = std::min(u_min[j], u_max[j]);
            const double hi = std::max(u_min[j], u_max[j]);
            const double s_lo = std::max(lo, prev_u[j] - slew_max[j]);
            const double s_hi = std::min(hi, prev_u[j] + slew_max[j]);
            if (s_lo <= s_hi) {
                out[j] = safe_clamp(u[j], s_lo, s_hi, safe_anchor[j]);
            } else {
                out[j] = safe_clamp(safe_anchor[j], lo, hi, lo);
            }
        }
        return out;
    };

    auto is_feasible = [&](const std::array<double, kCbfMaxDim>& u) noexcept -> bool {
        for (std::size_t j = 0; j < dim; ++j) {
            if (!std::isfinite(u[j])) return false;
        }
        for (std::size_t k = 0; k < num_barriers; ++k) {
            double dot = 0.0;
            for (std::size_t j = 0; j < dim; ++j) dot += barriers[k].g[j] * u[j];
            if (!std::isfinite(dot) || dot > barriers[k].rhs + 1e-7) return false;
        }
        return true;
    };

    /* 3. Fixed-pass cyclic active-set halfspace projection onto g[k].u <= rhs[k]
     *    interleaved with box + slew projection. */
    std::array<double, kCbfMaxDim> u = apply_box_and_slew(u_nom);
    for (int pass = 0; pass < kCbfMaxPasses; ++pass) {
        bool any_projected = false;
        for (std::size_t k = 0; k < num_barriers; ++k) {
            double dot = 0.0;
            double norm_sq = 0.0;
            for (std::size_t j = 0; j < dim; ++j) {
                dot += barriers[k].g[j] * u[j];
                norm_sq += barriers[k].g[j] * barriers[k].g[j];
            }
            if (!std::isfinite(dot) || !std::isfinite(norm_sq)) {
                res.nan_rejected = true;
                res.hard_refusal = true;
                res.qp_converged = false;
                res.used_fallback = true;
                res.u_safe = sanitized_anchor();
                res.reason = "RED:cbf-qp-nan";
                return res;
            }
            if (dot > barriers[k].rhs && norm_sq > 1e-12) {
                const double alpha = (dot - barriers[k].rhs) / norm_sq;
                for (std::size_t j = 0; j < dim; ++j) {
                    u[j] -= alpha * barriers[k].g[j];
                }
                res.active_barrier_mask |= static_cast<std::uint8_t>(1u << k);
                any_projected = true;
            }
        }
        u = apply_box_and_slew(u);
        if (!any_projected) break;
    }

    const bool feasible = is_feasible(u);
    if (feasible) {
        res.u_safe = u;
        res.qp_converged = true;
        res.reason = (res.active_barrier_mask != 0) ? "ACCEPT:cbf-qp-projected" : "OK";
    } else {
        const auto anchor = sanitized_anchor();
        res.u_safe = anchor;
        res.used_fallback = true;
        res.hard_refusal = true;
        res.qp_converged = is_feasible(anchor);
        res.reason = "RED:cbf-qp-infeasible-fallback";
    }
    res.intervention_norm = l2_dist(res.u_safe, u_nom);
    return res;
}

CbfQpResult CbfQpShield::filter_scalar(double u_nom, double u_min, double u_max,
                                       double slew_max, double prev_u, double safe_anchor,
                                       const CbfBarrierConstraint* barriers,
                                       std::size_t num_barriers) const noexcept {
    std::array<double, kCbfMaxDim> nom{}, lo{}, hi{}, slew{}, prev{}, anc{};
    nom[0] = u_nom;
    lo[0] = u_min;
    hi[0] = u_max;
    slew[0] = slew_max;
    prev[0] = prev_u;
    anc[0] = safe_anchor;
    return filter(nom, 1, lo, hi, slew, prev, anc, barriers, num_barriers);
}

/* --------------------------------------------------------------------------
 * Stroboscopic Floquet Monodromy oscillation detector (F1, arXiv:2611.34901)
 * ------------------------------------------------------------------------ */
const char* floquet_mode_name(FloquetMode mode) noexcept {
    switch (mode) {
        case FloquetMode::Benign:           return "BENIGN";
        case FloquetMode::InsufficientData: return "INSUFFICIENT_DATA";
        case FloquetMode::FlipCycle:        return "FLIP_CYCLE";
        case FloquetMode::NeimarkSacker:    return "NEIMARK_SACKER";
        case FloquetMode::Instability:      return "INSTABILITY";
        case FloquetMode::InvalidConfig:    return "INVALID_CONFIG";
        case FloquetMode::NonFiniteInput:   return "NON_FINITE_INPUT";
    }
    return "INVALID_CONFIG";
}

FloquetMonodromyDetector::FloquetMonodromyDetector(FloquetConfig config) noexcept
    : config_(config) {
    valid_ = (config_.state_dim >= 1 && config_.state_dim <= kFloquetMaxDim &&
              config_.window >= 6 && config_.window <= kFloquetMaxWindow &&
              std::isfinite(config_.ridge_lambda) && config_.ridge_lambda > 0.0 &&
              std::isfinite(config_.delta) && config_.delta > 0.0 &&
              std::isfinite(config_.neimark_imag_eps) && config_.neimark_imag_eps >= 0.0 &&
              config_.consec_required >= 1 &&
              std::isfinite(config_.min_signal_range) && config_.min_signal_range >= 0.0);
}

void FloquetMonodromyDetector::reset() noexcept {
    head_ = 0;
    count_ = 0;
    consec_hits_ = 0;
    tripped_ = false;
}

FloquetVerdict FloquetMonodromyDetector::push_pair(double x0, double x1) noexcept {
    const double arr[2] = {x0, x1};
    return push(arr, 2);
}

FloquetVerdict FloquetMonodromyDetector::push(const double* state, std::size_t dim) noexcept {
    FloquetVerdict v;
    if (!valid_) {
        v.mode = FloquetMode::InvalidConfig;
        v.reason = "NODATA:floquet-out-of-bounds";
        return v;
    }
    if (state == nullptr || dim != config_.state_dim) {
        v.mode = FloquetMode::InvalidConfig;
        v.reason = "NODATA:floquet-dim-mismatch";
        return v;
    }
    for (std::size_t i = 0; i < dim; ++i) {
        if (!std::isfinite(state[i])) {
            v.mode = FloquetMode::NonFiniteInput;
            v.nan_rejected = true;
            v.reason = "REFUSE:floquet-non-finite";
            return v;
        }
    }

    /* Insert into circular buffer. */
    for (std::size_t i = 0; i < dim; ++i) {
        ring_[head_][i] = state[i];
    }
    head_ = (head_ + 1) % config_.window;
    if (count_ < config_.window) ++count_;

    const std::size_t min_pairs = std::max<std::size_t>(dim, 2);
    if (count_ < min_pairs + 2) {
        v.mode = FloquetMode::InsufficientData;
        v.reason = "NODATA:floquet-warmup";
        return v;
    }

    auto sample_at = [&](std::size_t chrono_idx, std::size_t d_idx) noexcept -> double {
        const std::size_t start = (count_ == config_.window) ? head_ : 0;
        const std::size_t slot = (start + chrono_idx) % config_.window;
        return ring_[slot][d_idx];
    };

    /* Flat/equilibrium check: if every coordinate barely moves, stay benign. */
    double max_range = 0.0;
    for (std::size_t i = 0; i < dim; ++i) {
        double lo = sample_at(0, i);
        double hi = lo;
        for (std::size_t t = 1; t < count_; ++t) {
            const double val = sample_at(t, i);
            lo = std::min(lo, val);
            hi = std::max(hi, val);
        }
        max_range = std::max(max_range, hi - lo);
    }
    if (max_range < config_.min_signal_range) {
        consec_hits_ = 0;
        v.mode = FloquetMode::Benign;
        v.reason = "OK:floquet-stationary";
        return v;
    }

    /* Evaluate stroboscopic monodromy matrix M_T for candidate periods T in {2, 3, 4}. */
    static constexpr std::array<std::size_t, 3> kPeriods{2, 3, 4};

    bool any_flip = false;
    bool any_neimark = false;
    bool any_instab = false;
    std::size_t trigger_period = 0;
    double best_rho = 0.0;
    double best_lyap = -std::numeric_limits<double>::infinity();
    double lead_re = 0.0;
    double lead_im = 0.0;
    std::size_t periods_evaluated = 0;

    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> G{};
    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> Ct{};
    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> Mt{};
    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxDim> M{};
    std::array<ComplexEig, kFloquetMaxDim> eigs{};

    for (std::size_t T : kPeriods) {
        if (count_ < min_pairs + T) continue;
        const std::size_t m = count_ - T;
        ++periods_evaluated;

        /* G = X0 X0^T + lambda I, Ct = (XT X0^T)^T = X0 XT^T so G * M_T^T = Ct. */
        for (std::size_t i = 0; i < dim; ++i) {
            for (std::size_t j = 0; j < dim; ++j) {
                G[i][j] = (i == j) ? config_.ridge_lambda : 0.0;
                Ct[i][j] = 0.0;
            }
        }
        for (std::size_t t = 0; t < m; ++t) {
            for (std::size_t i = 0; i < dim; ++i) {
                const double x0i = sample_at(t, i);
                for (std::size_t j = 0; j < dim; ++j) {
                    G[i][j] += x0i * sample_at(t, j);
                    Ct[i][j] += x0i * sample_at(t + T, j);
                }
            }
        }

        if (!cholesky_solve_spd(dim, G, Ct, Mt)) continue;
        for (std::size_t i = 0; i < dim; ++i) {
            for (std::size_t j = 0; j < dim; ++j) {
                M[i][j] = Mt[j][i];
            }
        }

        if (!real_eigenvalues_exact(dim, M, eigs)) continue;

        double rho = 0.0;
        double max_re = 0.0;
        double max_im = 0.0;
        for (std::size_t j = 0; j < dim; ++j) {
            const double mag = std::hypot(eigs[j].re, eigs[j].im);
            if (mag > rho) {
                rho = mag;
                max_re = eigs[j].re;
                max_im = eigs[j].im;
            }
            /* Flip cycle: |mu + 1| < delta. */
            if (std::hypot(eigs[j].re + 1.0, eigs[j].im) < config_.delta) {
                any_flip = true;
                if (trigger_period == 0) trigger_period = T;
            }
            /* Neimark-Sacker: complex pair on/outside unit circle. */
            if (std::abs(eigs[j].im) > config_.neimark_imag_eps &&
                mag >= 1.0 - config_.delta) {
                any_neimark = true;
                if (trigger_period == 0) trigger_period = T;
            }
        }

        const double lyap = std::log(std::max(rho, 1e-15)) / static_cast<double>(T);
        if (lyap > best_lyap) {
            best_lyap = lyap;
            best_rho = rho;
            lead_re = max_re;
            lead_im = max_im;
            if (trigger_period == 0) trigger_period = T;
        }
        if (rho > 1.0 + config_.delta) {
            any_instab = true;
            trigger_period = T;
        }
    }

    if (periods_evaluated == 0) {
        v.mode = FloquetMode::InsufficientData;
        v.reason = "NODATA:floquet-warmup";
        return v;
    }

    v.spectral_radius = best_rho;
    v.lyapunov_exponent = std::isfinite(best_lyap) ? best_lyap : 0.0;
    v.leading_real = lead_re;
    v.leading_imag = lead_im;
    v.period = trigger_period;
    v.flip_detected = any_flip;
    v.neimark_sacker = any_neimark;
    v.instability_detected = any_instab;

    const bool hit = any_flip || any_neimark || any_instab;
    if (hit) {
        ++consec_hits_;
        if (any_instab) v.mode = FloquetMode::Instability;
        else if (any_flip) v.mode = FloquetMode::FlipCycle;
        else v.mode = FloquetMode::NeimarkSacker;
    } else {
        consec_hits_ = 0;
        v.mode = FloquetMode::Benign;
    }

    v.consecutive_hits = consec_hits_;
    if (consec_hits_ >= config_.consec_required) {
        tripped_ = true;
        v.trip = true;
        v.flag = "FLOQUET_OSCILLATION_TRIP";
        v.reason = "CUTWIRE:FLOQUET_OSCILLATION_TRIP";
    } else if (hit) {
        v.flag = "";
        v.reason = "WARN:floquet-candidate";
    } else {
        v.flag = "";
        v.reason = "OK:floquet-benign";
    }
    return v;
}

/* --------------------------------------------------------------------------
 * Viability box
 * ------------------------------------------------------------------------ */
ViabilityVerdict check_viability(const ViabilityLimits& limits,
                                 const ViabilitySample& sample) noexcept {
    struct AxisCheck {
        const char* name;
        double      value;
        double      limit;
    };
    const std::array<AxisCheck, 6> axes{{
        {"queue_depth",  sample.queue_depth,  limits.queue_max},
        {"p95_latency",  sample.p95_latency,  limits.p95_latency_max},
        {"error_rate",   sample.error_rate,   limits.error_rate_max},
        {"cpu_fraction", sample.cpu_fraction, limits.cpu_fraction_max},
        {"wal_lag",      sample.wal_lag,      limits.wal_lag_max},
        {"cost_spent",   sample.cost_spent,   limits.cost_max},
    }};

    for (const AxisCheck& a : axes) {
        if (std::isnan(a.value) || std::isnan(a.limit) ||
            (std::isinf(a.value) && a.value < 0.0) ||
            (std::isinf(a.limit) && a.limit < 0.0)) {
            ViabilityVerdict v;
            v.status = ViabilityStatus::NoData;
            v.axis = a.name;
            v.value = a.value;
            v.limit = a.limit;
            v.reason = std::string("NODATA:viability-missing:") + a.name;
            return v;
        }
        if (a.value > a.limit) {
            ViabilityVerdict v;
            v.status = ViabilityStatus::Breach;
            v.axis = a.name;
            v.value = a.value;
            v.limit = a.limit;
            v.reason = std::string("RED:viability-breach:") + a.name;
            return v;
        }
    }
    return ViabilityVerdict{};
}

/* --------------------------------------------------------------------------
 * Measurement gates (legacy 4-item & full 9-point)
 * ------------------------------------------------------------------------ */
const std::array<std::string_view, 4> kMeasurementGateItems{
    "noise_floor",
    "loop_delay",
    "saturation_fraction",
    "baseline_trajectory",
};

const std::array<std::string_view, 9> kFullMeasurementGateItems{
    "sensor_calibration",
    "baseline_trajectory",
    "actuator_step_probe",
    "loop_delay",
    "saturation_fraction",
    "judge_independence",
    "signed_viability_box",
    "cut_wire_exercised",
    "deterministic_replay",
};

MeasurementReceiptSet FullMeasurementReceiptSet::to_legacy_4() const {
    return MeasurementReceiptSet{
        sensor_calibration,
        loop_delay,
        saturation_fraction,
        baseline_trajectory,
    };
}

MeasurementGateVerdict evaluate_measurement_gate(const MeasurementReceiptSet& receipts) {
    MeasurementGateVerdict verdict;
    const std::array<std::string_view, 4> values{
        receipts.noise_floor,
        receipts.loop_delay,
        receipts.saturation_fraction,
        receipts.baseline_trajectory,
    };

    for (std::size_t i = 0; i < kMeasurementGateItems.size(); ++i) {
        if (gate_item_missing(values[i])) {
            verdict.missing.emplace_back(kMeasurementGateItems[i]);
        }
    }

    if (!verdict.missing.empty()) {
        verdict.tuning_enabled = false;
        verdict.reason = "NODATA:measurement-gate-missing:";
        for (std::size_t i = 0; i < verdict.missing.size(); ++i) {
            if (i != 0) verdict.reason.push_back(',');
            verdict.reason += verdict.missing[i];
        }
        return verdict;
    }

    verdict.tuning_enabled = true;
    return verdict;
}

MeasurementGateVerdict evaluate_full_measurement_gate(
    const FullMeasurementReceiptSet& receipts) {
    MeasurementGateVerdict verdict;
    const std::array<std::string_view, 9> values{
        receipts.sensor_calibration,
        receipts.baseline_trajectory,
        receipts.actuator_step_probe,
        receipts.loop_delay,
        receipts.saturation_fraction,
        receipts.judge_independence,
        receipts.signed_viability_box,
        receipts.cut_wire_exercised,
        receipts.deterministic_replay,
    };

    for (std::size_t i = 0; i < kFullMeasurementGateItems.size(); ++i) {
        if (gate_item_missing(values[i])) {
            verdict.missing.emplace_back(kFullMeasurementGateItems[i]);
        }
    }

    if (!verdict.missing.empty()) {
        verdict.tuning_enabled = false;
        verdict.reason = "NODATA:measurement-gate-missing:";
        for (std::size_t i = 0; i < verdict.missing.size(); ++i) {
            if (i != 0) verdict.reason.push_back(',');
            verdict.reason += verdict.missing[i];
        }
        return verdict;
    }

    verdict.tuning_enabled = true;
    return verdict;
}

/* --------------------------------------------------------------------------
 * L1 fast loop: FastPiController
 * ------------------------------------------------------------------------ */
void FastPiController::SignRing::push(int s, std::size_t max_window) noexcept {
    if (s == 0 || max_window == 0) return;
    const std::size_t cap = std::min(max_window, kSignHistoryCap);
    if (count < cap) {
        data[(head + count) % kSignHistoryCap] = s;
        ++count;
    } else {
        data[head] = s;
        head = (head + 1) % kSignHistoryCap;
        count = cap;
    }
}

std::size_t FastPiController::SignRing::count_flips() const noexcept {
    std::size_t flips = 0;
    for (std::size_t i = 1; i < count; ++i) {
        const int prev = data[(head + i - 1) % kSignHistoryCap];
        const int cur = data[(head + i) % kSignHistoryCap];
        if (prev != 0 && cur != 0 && prev != cur) {
            ++flips;
        }
    }
    return flips;
}

FastPiController::FastPiController(PiConfig config)
    : config_(std::move(config)),
      scaler_(config_.welford_warmup_samples),
      floquet_(config_.floquet) {
    config_.kp = sanitize_gain(config_.kp);
    config_.ki = sanitize_gain(config_.ki);
    if (!std::isfinite(config_.u_min)) config_.u_min = 0.0;
    if (!std::isfinite(config_.u_max)) config_.u_max = config_.u_min;
    if (config_.u_min > config_.u_max) {
        std::swap(config_.u_min, config_.u_max);
    }
    if (!std::isfinite(config_.integral_min)) config_.integral_min = -64.0;
    if (!std::isfinite(config_.integral_max)) config_.integral_max = 64.0;
    if (config_.integral_min > config_.integral_max) {
        std::swap(config_.integral_min, config_.integral_max);
    }
    config_.u_base = clamped_base(config_);
    u_prev_ = config_.u_base;
}

void FastPiController::set_measurement_receipts(MeasurementReceiptSet receipts) {
    gate_receipts_ = std::move(receipts);
    full_gate_receipts_.reset();
}

void FastPiController::set_full_measurement_receipts(FullMeasurementReceiptSet receipts) {
    gate_receipts_ = receipts.to_legacy_4();
    full_gate_receipts_ = std::move(receipts);
}

MeasurementGateVerdict FastPiController::measurement_gate() const {
    if (full_gate_receipts_.has_value()) {
        return evaluate_full_measurement_gate(*full_gate_receipts_);
    }
    return evaluate_measurement_gate(gate_receipts_);
}

void FastPiController::set_gains(double kp, double ki) noexcept {
    config_.kp = sanitize_gain(kp);
    config_.ki = sanitize_gain(ki);
}

void FastPiController::trip_cut_wire(std::string reason) {
    cut_wire_ = true;
    cut_wire_reason_ = reason.empty() ? std::string("CUTWIRE:manual") : std::move(reason);
}

bool FastPiController::clear_cut_wire(const MeasurementReceiptSet& receipts) {
    const MeasurementGateVerdict gate = evaluate_measurement_gate(receipts);
    if (!gate.tuning_enabled) return false;
    gate_receipts_ = receipts;
    full_gate_receipts_.reset();
    cut_wire_ = false;
    cut_wire_reason_.clear();
    integral_ = 0.0;
    error_signs_.clear();
    du_signs_.clear();
    floquet_.reset();
    return true;
}

bool FastPiController::clear_cut_wire(const FullMeasurementReceiptSet& receipts) {
    const MeasurementGateVerdict gate = evaluate_full_measurement_gate(receipts);
    if (!gate.tuning_enabled) return false;
    gate_receipts_ = receipts.to_legacy_4();
    full_gate_receipts_ = receipts;
    cut_wire_ = false;
    cut_wire_reason_.clear();
    integral_ = 0.0;
    error_signs_.clear();
    du_signs_.clear();
    floquet_.reset();
    return true;
}

PiReceipt FastPiController::step(double measured, double setpoint,
                                 const ViabilitySample& sample) {
    ++tick_;
    PiReceipt rec;
    rec.tick = tick_;
    rec.measured = measured;
    rec.setpoint = setpoint;

    const double lo = clamp_bounds_lo(config_);
    const double hi = clamp_bounds_hi(config_);
    const double base = clamped_base(config_);

    if (!std::isfinite(u_prev_)) u_prev_ = base;

    auto finalize = [&](PiReceipt r) {
        last_energy_v_ = r.energy_v;
        r.receipt_sha256 = compute_pi_sha256(r);
        return r;
    };

    /* 1. Cut-wire freeze (config or env). */
    if (!config_.enabled || homeostasis_frozen_from_env()) {
        bool slewed = false;
        bool frac_slewed = false;
        const double next_u = slew_toward(u_prev_, base, config_, &slewed, &frac_slewed);
        u_prev_ = next_u;
        rec.error = (std::isfinite(measured) && std::isfinite(setpoint))
                        ? (setpoint - measured)
                        : std::numeric_limits<double>::quiet_NaN();
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = u_prev_;
        rec.slew_limited = slewed;
        rec.slew_frac_limited = frac_slewed;
        rec.cut_wire = true;
        rec.applied = false;
        rec.reason = "FROZEN:cutwire";
        return finalize(std::move(rec));
    }

    /* 2. Already tripped cut-wire (oscillation trip, Floquet trip, or manual). */
    if (cut_wire_) {
        bool slewed = false;
        bool frac_slewed = false;
        const double next_u = slew_toward(u_prev_, base, config_, &slewed, &frac_slewed);
        u_prev_ = next_u;
        rec.error = (std::isfinite(measured) && std::isfinite(setpoint))
                        ? (setpoint - measured)
                        : std::numeric_limits<double>::quiet_NaN();
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = u_prev_;
        rec.slew_limited = slewed;
        rec.slew_frac_limited = frac_slewed;
        rec.cut_wire = true;
        rec.applied = false;
        rec.reason = cut_wire_reason_.empty()
                         ? std::string("CUTWIRE:oscillation-trip")
                         : cut_wire_reason_;
        return finalize(std::move(rec));
    }

    /* 3. Non-finite signal refusal (fail closed to safe anchor, never pass NaN). */
    if (!std::isfinite(measured) || !std::isfinite(setpoint)) {
        rec.error = std::numeric_limits<double>::quiet_NaN();
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = safe_clamp(u_prev_, lo, hi, base);
        rec.cbf_braked = true;
        rec.applied = false;
        rec.reason = "REFUSE:non-finite-signal";
        return finalize(std::move(rec));
    }

    const double err = setpoint - measured;
    rec.error = err;

    /* 4. Pre-tuning measurement gate (full 9-point if supplied, else legacy 4-item). */
    const MeasurementGateVerdict gate = measurement_gate();
    if (!gate.tuning_enabled) {
        bool slewed = false;
        bool frac_slewed = false;
        const double next_u = slew_toward(u_prev_, base, config_, &slewed, &frac_slewed);
        u_prev_ = next_u;
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = u_prev_;
        rec.slew_limited = slewed;
        rec.slew_frac_limited = frac_slewed;
        rec.applied = false;
        rec.reason = "HOLD:measurement-gate:" + gate.reason;
        return finalize(std::move(rec));
    }

    /* 5. Viability box check: breach or NaN axis brakes toward u_base. */
    const ViabilityVerdict vv = check_viability(config_.box, sample);
    if (!vv.inside()) {
        bool slewed = false;
        bool frac_slewed = false;
        const double next_u = slew_toward(u_prev_, base, config_, &slewed, &frac_slewed);
        u_prev_ = next_u;
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = u_prev_;
        rec.slew_limited = slewed;
        rec.slew_frac_limited = frac_slewed;
        rec.cbf_braked = true;
        rec.applied = false;
        if (vv.status == ViabilityStatus::Breach) {
            rec.reason = "REFUSE:viability-breach:" + vv.axis;
        } else {
            rec.reason = vv.reason;
        }
        return finalize(std::move(rec));
    }

    /* Update HSMN Welford online scaler with finite tracking error. */
    scaler_.update(err);

    /* 6. Deadband hold: no integration, no actuation. */
    const double db = (std::isfinite(config_.deadband) && config_.deadband >= 0.0)
                          ? config_.deadband
                          : 0.0;
    if (std::abs(err) <= db) {
        rec.integral = integral_;
        rec.u_desired = u_prev_;
        rec.u_applied = u_prev_;
        rec.deadband_hold = true;
        rec.applied = false;
        rec.energy_v = (u_prev_ - base) * (u_prev_ - base) + integral_ * integral_;
        rec.reason = "HOLD:deadband";
        return finalize(std::move(rec));
    }

    /* 7. PI law with optional HSMN Welford warmup-gated scaling + anti-windup. */
    const double dt = (std::isfinite(config_.dt) && config_.dt > 0.0) ? config_.dt : 1.0;
    double err_scaled = err;
    if (config_.enable_welford_scaling) {
        /* Freeze adaptive scaling to identity until warmup finishes. */
        err_scaled = scaler_.warmed_up() ? (err * scaler_.adaptive_scale()) : err;
    }

    const double i_candidate = integral_ + config_.ki * err_scaled * dt;
    const double u_desired = base + config_.kp * err_scaled + i_candidate;
    if (!std::isfinite(u_desired)) {
        rec.integral = integral_;
        rec.u_desired = base;
        rec.u_applied = safe_clamp(u_prev_, lo, hi, base);
        rec.cbf_braked = true;
        rec.applied = false;
        rec.reason = "REFUSE:non-finite-signal";
        return finalize(std::move(rec));
    }

    const double u_sat = safe_clamp(u_desired, lo, hi, base);
    const bool saturated = (u_desired < lo || u_desired > hi);

    /* Dual absolute/fractional slew clamp. */
    const DualClampResult clamped = slew_dual_toward(u_prev_, u_sat, config_);
    if (clamped.nan_rejected) {
        rec.integral = integral_;
        rec.u_desired = u_desired;
        rec.u_applied = base;
        rec.cbf_braked = true;
        rec.applied = false;
        rec.reason = "REFUSE:non-finite-signal";
        return finalize(std::move(rec));
    }

    /* Pass through NaN-safe cyclic active-set CBF-QP shield. */
    const double eff_slew_limit = clamped.limit_used > 0.0
                                      ? std::max(clamped.limit_used, std::abs(clamped.u_next - u_prev_))
                                      : effective_slew(config_, std::abs(hi - lo));
    std::array<CbfBarrierConstraint, 6> barriers{};
    const std::array<double, 6> margins{
        config_.box.queue_max - sample.queue_depth,
        config_.box.p95_latency_max - sample.p95_latency,
        config_.box.error_rate_max - sample.error_rate,
        config_.box.cpu_fraction_max - sample.cpu_fraction,
        config_.box.wal_lag_max - sample.wal_lag,
        config_.box.cost_max - sample.cost_spent,
    };
    for (std::size_t k = 0; k < 6; ++k) {
        barriers[k].g[0] = 0.0;
        barriers[k].rhs = 0.0;
        barriers[k].h_value = margins[k];
    }
    const CbfQpResult shield = cbf_shield_.filter_scalar(
        clamped.u_next, lo, hi, eff_slew_limit, u_prev_, base, barriers.data(), barriers.size());
    if (shield.nan_rejected || shield.hard_refusal) {
        u_prev_ = safe_clamp(shield.u_safe[0], lo, hi, base);
        rec.integral = integral_;
        rec.u_desired = u_desired;
        rec.u_applied = u_prev_;
        rec.cbf_braked = true;
        rec.applied = false;
        rec.reason = shield.reason;
        return finalize(std::move(rec));
    }

    const double next_u = shield.u_safe[0];
    const double du_actual = next_u - u_prev_;

    /* 8. Oscillation sign-flip check (fixed zero-alloc ring buffers). */
    const int err_sign = (err > 0.0) ? 1 : -1;
    const int du_sign = (du_actual > 0.0) ? 1 : ((du_actual < 0.0) ? -1 : 0);
    const std::size_t window = std::max<std::size_t>(2, config_.oscillation_window);
    error_signs_.push(err_sign, window);
    du_signs_.push(du_sign, window);

    if (config_.oscillation_trip_threshold > 0 &&
        error_signs_.count_flips() >= config_.oscillation_trip_threshold &&
        du_signs_.count_flips() >= config_.oscillation_trip_threshold) {
        cut_wire_ = true;
        cut_wire_reason_ = "CUTWIRE:oscillation-trip";
        bool brake_slewed = false;
        u_prev_ = slew_toward(u_prev_, base, config_, &brake_slewed);
        rec.integral = integral_;
        rec.u_desired = u_desired;
        rec.u_applied = u_prev_;
        rec.saturated = saturated;
        rec.slew_limited = brake_slewed;
        rec.cbf_braked = true;
        rec.cut_wire = true;
        rec.applied = false;
        rec.reason = cut_wire_reason_;
        return finalize(std::move(rec));
    }

    /* 9. Stroboscopic Floquet Monodromy watchdog (F1, arXiv:2611.34901). */
    if (config_.enable_floquet_watchdog && floquet_.config_valid()) {
        FloquetVerdict fv{};
        if (floquet_.config().state_dim == 1) {
            fv = floquet_.push(&err, 1);
        } else {
            fv = floquet_.push_pair(err, du_actual);
        }
        rec.floquet_lyapunov = fv.lyapunov_exponent;
        rec.floquet_spectral_radius = fv.spectral_radius;
        rec.floquet_period = fv.period;
        if (fv.trip) {
            cut_wire_ = true;
            cut_wire_reason_ = "CUTWIRE:FLOQUET_OSCILLATION_TRIP";
            bool brake_slewed = false;
            u_prev_ = slew_toward(u_prev_, base, config_, &brake_slewed);
            rec.integral = integral_;
            rec.u_desired = u_desired;
            rec.u_applied = u_prev_;
            rec.saturated = saturated;
            rec.slew_limited = brake_slewed;
            rec.cbf_braked = true;
            rec.cut_wire = true;
            rec.floquet_trip = true;
            rec.applied = false;
            rec.reason = cut_wire_reason_;
            return finalize(std::move(rec));
        }
    }

    /* 10. Anti-windup integrator update. */
    double i_next = integral_;
    if (std::isfinite(config_.tracking_time_constant) &&
        config_.tracking_time_constant > 0.0) {
        const double aw_err = u_sat - u_desired;
        i_next = i_candidate + (dt / config_.tracking_time_constant) * aw_err;
    } else {
        const bool pushing_high = (u_desired > hi) && (err > 0.0);
        const bool pushing_low = (u_desired < lo) && (err < 0.0);
        if (!pushing_high && !pushing_low) {
            i_next = i_candidate;
        }
    }
    if (!std::isfinite(i_next)) i_next = integral_;
    integral_ = safe_clamp(i_next, config_.integral_min, config_.integral_max, 0.0);

    u_prev_ = next_u;
    const double du_base = u_prev_ - base;
    rec.energy_v = err * err + du_base * du_base + integral_ * integral_;
    allostatic_load_ += (saturated ? 1.0 : 0.0) + std::abs(du_base) + std::abs(err);

    rec.integral = integral_;
    rec.u_desired = u_desired;
    rec.u_applied = u_prev_;
    rec.saturated = saturated;
    rec.slew_limited = clamped.clamped_abs || clamped.clamped_frac;
    rec.slew_frac_limited = clamped.clamped_frac;
    rec.cbf_braked = (shield.active_barrier_mask != 0) || shield.used_fallback;
    if (du_actual == 0.0) {
        rec.applied = false;
        rec.reason = "HOLD:at-bound";
    } else {
        rec.applied = true;
        rec.reason = "ACCEPT:pi";
    }
    return finalize(std::move(rec));
}

/* --------------------------------------------------------------------------
 * L2 slow loop: ConservativePresetBandit
 * ------------------------------------------------------------------------ */
ConservativePresetBandit::ConservativePresetBandit(std::vector<Preset> presets,
                                                   BanditConfig config)
    : config_(std::move(config)) {
    arms_.reserve(presets.size());
    for (Preset& p : presets) {
        p.kp = sanitize_gain(p.kp);
        p.ki = sanitize_gain(p.ki);
        arms_.push_back(Arm{std::move(p), 0, 0.0});
    }
}

BanditSelection ConservativePresetBandit::select() const {
    const Arm* baseline_arm = nullptr;
    const Arm* first_validated = nullptr;
    for (const Arm& arm : arms_) {
        if (!arm.preset.validated) continue;
        if (first_validated == nullptr) first_validated = &arm;
        if (!config_.baseline_id.empty() && arm.preset.id == config_.baseline_id) {
            baseline_arm = &arm;
        }
    }
    if (first_validated == nullptr) {
        return {false, "", 0.0, "NODATA:no-validated-preset"};
    }
    if (baseline_arm == nullptr) {
        if (config_.baseline_id.empty() && !arms_.empty() && arms_.front().preset.validated) {
            baseline_arm = &arms_.front();
        } else {
            baseline_arm = first_validated;
        }
    }

    if (baseline_arm != nullptr && baseline_arm->pulls > 0 && total_pulls_ > 0) {
        const double baseline_mean =
            baseline_arm->reward_sum / static_cast<double>(baseline_arm->pulls);
        const double eps = std::isfinite(config_.safety_epsilon)
                               ? safe_clamp(config_.safety_epsilon, 0.0, 1.0, 0.05)
                               : 0.05;
        const double factor = (baseline_mean >= 0.0) ? (1.0 - eps) : (1.0 + eps);
        const double safety_floor =
            factor * baseline_mean * static_cast<double>(total_pulls_);
        if (cumulative_reward_ < safety_floor) {
            return {true, baseline_arm->preset.id, baseline_mean,
                    "CONSERVATIVE:baseline-floor"};
        }
    }

    for (const Arm& arm : arms_) {
        if (!arm.preset.validated) continue;
        if (arm.pulls == 0) {
            return {true, arm.preset.id, std::numeric_limits<double>::infinity(), ""};
        }
    }

    const double c = (std::isfinite(config_.exploration_c) && config_.exploration_c >= 0.0)
                         ? config_.exploration_c
                         : 1.4142135623730951;
    const double log_total = std::log(static_cast<double>(std::max<std::size_t>(1, total_pulls_)));
    const Arm* best = nullptr;
    double best_score = -std::numeric_limits<double>::infinity();
    for (const Arm& arm : arms_) {
        if (!arm.preset.validated) continue;
        const double mean = arm.reward_sum / static_cast<double>(arm.pulls);
        const double bonus = c * std::sqrt(log_total / static_cast<double>(arm.pulls));
        const double score = mean + bonus;
        if (best == nullptr || score > best_score) {
            best = &arm;
            best_score = score;
        }
    }
    if (best == nullptr) {
        return {false, "", 0.0, "NODATA:no-validated-preset"};
    }
    return {true, best->preset.id, best_score, ""};
}

BanditSelection ConservativePresetBandit::select_preset(std::string_view id) const {
    for (const Arm& arm : arms_) {
        if (arm.preset.id != id) continue;
        if (!arm.preset.validated) {
            return {false, "", 0.0, "REFUSE:unvalidated-preset:" + std::string(id)};
        }
        const double mean = arm.pulls > 0
                                ? (arm.reward_sum / static_cast<double>(arm.pulls))
                                : 0.0;
        return {true, arm.preset.id, mean, ""};
    }
    return {false, "", 0.0, "REFUSE:unknown-preset:" + std::string(id)};
}

bool ConservativePresetBandit::record_reward(std::string_view id, double reward,
                                             std::string* refusal) {
    if (!std::isfinite(reward)) {
        last_refusal_ = "REFUSE:non-finite-reward:" + std::string(id);
        if (refusal != nullptr) *refusal = last_refusal_;
        return false;
    }
    for (Arm& arm : arms_) {
        if (arm.preset.id != id) continue;
        if (!arm.preset.validated) {
            last_refusal_ = "REFUSE:unvalidated-preset:" + std::string(id);
            if (refusal != nullptr) *refusal = last_refusal_;
            return false;
        }
        ++arm.pulls;
        arm.reward_sum += reward;
        ++total_pulls_;
        cumulative_reward_ += reward;
        last_refusal_.clear();
        return true;
    }
    last_refusal_ = "REFUSE:unknown-preset:" + std::string(id);
    if (refusal != nullptr) *refusal = last_refusal_;
    return false;
}

std::size_t ConservativePresetBandit::pulls(std::string_view id) const {
    for (const Arm& arm : arms_) {
        if (arm.preset.id == id) return arm.pulls;
    }
    return 0;
}

double ConservativePresetBandit::mean_reward(std::string_view id) const {
    for (const Arm& arm : arms_) {
        if (arm.preset.id == id) {
            if (arm.pulls == 0) return std::numeric_limits<double>::quiet_NaN();
            return arm.reward_sum / static_cast<double>(arm.pulls);
        }
    }
    return std::numeric_limits<double>::quiet_NaN();
}

const Preset* ConservativePresetBandit::find(std::string_view id) const noexcept {
    for (const Arm& arm : arms_) {
        if (arm.preset.id == id) return &arm.preset;
    }
    return nullptr;
}

std::vector<BanditArmSnapshot> ConservativePresetBandit::export_state() const {
    std::vector<BanditArmSnapshot> out;
    out.reserve(arms_.size());
    for (const Arm& arm : arms_) {
        BanditArmSnapshot s;
        s.preset_id = arm.preset.id;
        s.kp = arm.preset.kp;
        s.ki = arm.preset.ki;
        s.validated = arm.preset.validated;
        s.pulls = arm.pulls;
        s.cum_reward = arm.reward_sum;
        s.active = arm.preset.validated;
        out.push_back(std::move(s));
    }
    return out;
}

bool ConservativePresetBandit::restore_state(const std::vector<BanditArmSnapshot>& snapshot) {
    /* Only restore stats for declared arms; never allow an unvalidated or
     * unknown snapshot row to promote itself. */
    for (const auto& s : snapshot) {
        if (!std::isfinite(s.cum_reward)) return false;
    }
    std::size_t new_total = 0;
    double new_cum = 0.0;
    for (Arm& arm : arms_) {
        arm.pulls = 0;
        arm.reward_sum = 0.0;
    }
    for (const auto& s : snapshot) {
        for (Arm& arm : arms_) {
            if (arm.preset.id != s.preset_id) continue;
            if (!arm.preset.validated) break;
            arm.pulls = s.pulls;
            arm.reward_sum = s.cum_reward;
            new_total += s.pulls;
            new_cum += s.cum_reward;
            break;
        }
    }
    total_pulls_ = new_total;
    cumulative_reward_ = new_cum;
    return true;
}

/* --------------------------------------------------------------------------
 * L3 offline archive: QualityDiversityArchive
 * ------------------------------------------------------------------------ */
QualityDiversityArchive::QualityDiversityArchive(std::size_t cells_per_axis)
    : cells_(std::max<std::size_t>(1, cells_per_axis)),
      elites_(cells_ * cells_),
      occupied_flags_(cells_ * cells_, 0) {}

std::size_t QualityDiversityArchive::cell_index(const QdProposal& p) const noexcept {
    const double dx = safe_clamp(p.behavior_descriptor[0], 0.0, 1.0, 0.0);
    const double dy = safe_clamp(p.behavior_descriptor[1], 0.0, 1.0, 0.0);
    const std::size_t x = std::min<std::size_t>(
        cells_ - 1, static_cast<std::size_t>(dx * static_cast<double>(cells_)));
    const std::size_t y = std::min<std::size_t>(
        cells_ - 1, static_cast<std::size_t>(dy * static_cast<double>(cells_)));
    return y * cells_ + x;
}

bool QualityDiversityArchive::add_candidate(const QdProposal& proposal) {
    if (!std::isfinite(proposal.fitness) ||
        !std::isfinite(proposal.behavior_descriptor[0]) ||
        !std::isfinite(proposal.behavior_descriptor[1]) ||
        !std::isfinite(proposal.kp) ||
        !std::isfinite(proposal.ki)) {
        return false;
    }
    const std::size_t idx = cell_index(proposal);
    if (!occupied_flags_[idx] || proposal.fitness > elites_[idx].fitness) {
        QdProposal copy = proposal;
        copy.authority = ProposalAuthority::None;
        if (!occupied_flags_[idx]) {
            occupied_flags_[idx] = 1;
            ++occupied_;
        }
        elites_[idx] = std::move(copy);
        return true;
    }
    return false;
}

QdProposal QualityDiversityArchive::mutate(const QdProposal& elite,
                                           std::uint64_t seed,
                                           std::string_view child_id) const {
    std::uint64_t st = seed;
    QdProposal child = elite;
    child.id = std::string(child_id);
    child.candidate.exploration =
        safe_clamp(elite.candidate.exploration + 0.15 * next_signed_unit(st), 0.0, 4.0, 1.0);
    child.candidate.width =
        safe_clamp(elite.candidate.width + 8.0 * next_signed_unit(st), 1.0, 512.0, 64.0);
    child.candidate.depth =
        safe_clamp(elite.candidate.depth + 2.0 * next_signed_unit(st), 1.0, 64.0, 8.0);
    child.candidate.temperature =
        safe_clamp(elite.candidate.temperature + 0.1 * next_signed_unit(st), 0.0, 2.0, 0.2);
    child.kp = std::max(0.0, (std::isfinite(elite.kp) ? elite.kp : 0.0) +
                                 0.1 * next_signed_unit(st));
    child.ki = std::max(0.0, (std::isfinite(elite.ki) ? elite.ki : 0.0) +
                                 0.02 * next_signed_unit(st));
    child.behavior_descriptor[0] = safe_clamp(
        (std::isfinite(elite.behavior_descriptor[0]) ? elite.behavior_descriptor[0] : 0.0) +
            0.2 * next_signed_unit(st),
        0.0, 1.0, 0.0);
    child.behavior_descriptor[1] = safe_clamp(
        (std::isfinite(elite.behavior_descriptor[1]) ? elite.behavior_descriptor[1] : 0.0) +
            0.2 * next_signed_unit(st),
        0.0, 1.0, 0.0);
    child.fitness = std::isfinite(elite.fitness) ? elite.fitness : 0.0;
    child.authority = ProposalAuthority::None;
    return child;
}

std::optional<QdProposal> QualityDiversityArchive::best_proposal() const {
    std::optional<QdProposal> best;
    for (std::size_t i = 0; i < elites_.size(); ++i) {
        if (!occupied_flags_[i]) continue;
        if (!best.has_value() || elites_[i].fitness > best->fitness) {
            best = elites_[i];
        }
    }
    return best;
}

std::optional<QdProposal> QualityDiversityArchive::elite_at(std::size_t cell_x,
                                                            std::size_t cell_y) const {
    if (cell_x >= cells_ || cell_y >= cells_) return std::nullopt;
    const std::size_t idx = cell_y * cells_ + cell_x;
    if (!occupied_flags_[idx]) return std::nullopt;
    return elites_[idx];
}

Preset preset_from_qd_proposal(const QdProposal& proposal, bool independently_validated) {
    Preset p;
    p.id = proposal.id;
    p.kp = sanitize_gain(proposal.kp);
    p.ki = sanitize_gain(proposal.ki);
    p.validated = independently_validated;
    return p;
}

/* --------------------------------------------------------------------------
 * HomeostasisSnapshot JSON serialization (WAL frontier.db format)
 * ------------------------------------------------------------------------ */
std::string HomeostasisSnapshot::to_json() const {
    std::string out;
    out.reserve(512 + bandit_arms.size() * 128);
    out += "{\"tick_id\":";
    out += std::to_string(tick_id);
    out += ",\"cycle_id\":";
    out += std::to_string(cycle_id);
    out += ",\"head_sha\":";
    append_json_string(out, head_sha);
    out += ",\"measured\":";
    append_json_double(out, measured);
    out += ",\"setpoint\":";
    append_json_double(out, setpoint);
    out += ",\"error\":";
    append_json_double(out, error);
    out += ",\"integral\":";
    append_json_double(out, integral);
    out += ",\"u_desired\":";
    append_json_double(out, u_desired);
    out += ",\"u_applied\":";
    append_json_double(out, u_applied);
    out += ",\"kp\":";
    append_json_double(out, kp);
    out += ",\"ki\":";
    append_json_double(out, ki);
    out += ",\"preset_id\":";
    append_json_string(out, preset_id);
    out += ",\"cbf_braked\":";
    out += cbf_braked ? "true" : "false";
    out += ",\"cut_wire\":";
    out += cut_wire ? "true" : "false";
    out += ",\"floquet_trip\":";
    out += floquet_trip ? "true" : "false";
    out += ",\"floquet_lyapunov\":";
    append_json_double(out, floquet_lyapunov);
    out += ",\"floquet_spectral_radius\":";
    append_json_double(out, floquet_spectral_radius);
    out += ",\"energy_v\":";
    append_json_double(out, energy_v);
    out += ",\"energy_v_prev\":";
    append_json_double(out, energy_v_prev);
    out += ",\"allostatic_load\":";
    append_json_double(out, allostatic_load);
    out += ",\"guard_status\":";
    append_json_string(out, guard_status);
    out += ",\"receipt_sha256\":";
    append_json_string(out, receipt_sha256);
    out += ",\"ts_utc\":";
    append_json_string(out, ts_utc);
    out += ",\"gate_9point_complete\":";
    out += gate_9point_complete ? "true" : "false";
    out += ",\"welford_mean\":";
    append_json_double(out, welford_mean);
    out += ",\"welford_stddev\":";
    append_json_double(out, welford_stddev);
    out += ",\"welford_count\":";
    out += std::to_string(welford_count);
    out += ",\"bandit_arms\":[";
    for (std::size_t i = 0; i < bandit_arms.size(); ++i) {
        if (i != 0) out.push_back(',');
        const auto& a = bandit_arms[i];
        out += "{\"preset_id\":";
        append_json_string(out, a.preset_id);
        out += ",\"kp\":";
        append_json_double(out, a.kp);
        out += ",\"ki\":";
        append_json_double(out, a.ki);
        out += ",\"validated\":";
        out += a.validated ? "true" : "false";
        out += ",\"pulls\":";
        out += std::to_string(a.pulls);
        out += ",\"cum_reward\":";
        append_json_double(out, a.cum_reward);
        out += ",\"validated_sha256\":";
        append_json_string(out, a.validated_sha256);
        out += ",\"active\":";
        out += a.active ? "true" : "false";
        out.push_back('}');
    }
    out += "]}";
    return out;
}

bool HomeostasisSnapshot::from_json(std::string_view json, HomeostasisSnapshot& out,
                                    std::string* err) {
    JsonValue root;
    JsonParser parser(json);
    if (!parser.parse(root, err)) return false;
    if (root.kind != JsonValue::Kind::Object) {
        if (err != nullptr) *err = "JSON root must be an object";
        return false;
    }

    HomeostasisSnapshot tmp;
    std::uint64_t wc = 0;
    if (!req_u64(root, "tick_id", tmp.tick_id, err) ||
        !req_u64(root, "cycle_id", tmp.cycle_id, err) ||
        !req_str(root, "head_sha", tmp.head_sha, err) ||
        !req_double(root, "measured", tmp.measured, err) ||
        !req_double(root, "setpoint", tmp.setpoint, err) ||
        !req_double(root, "error", tmp.error, err) ||
        !req_double(root, "integral", tmp.integral, err) ||
        !req_double(root, "u_desired", tmp.u_desired, err) ||
        !req_double(root, "u_applied", tmp.u_applied, err) ||
        !req_double(root, "kp", tmp.kp, err) ||
        !req_double(root, "ki", tmp.ki, err) ||
        !req_str(root, "preset_id", tmp.preset_id, err) ||
        !req_bool(root, "cbf_braked", tmp.cbf_braked, err) ||
        !req_bool(root, "cut_wire", tmp.cut_wire, err) ||
        !req_bool(root, "floquet_trip", tmp.floquet_trip, err) ||
        !req_double(root, "floquet_lyapunov", tmp.floquet_lyapunov, err) ||
        !req_double(root, "floquet_spectral_radius", tmp.floquet_spectral_radius, err) ||
        !req_double(root, "energy_v", tmp.energy_v, err) ||
        !req_double(root, "energy_v_prev", tmp.energy_v_prev, err) ||
        !req_double(root, "allostatic_load", tmp.allostatic_load, err) ||
        !req_str(root, "guard_status", tmp.guard_status, err) ||
        !req_str(root, "receipt_sha256", tmp.receipt_sha256, err) ||
        !req_str(root, "ts_utc", tmp.ts_utc, err) ||
        !req_bool(root, "gate_9point_complete", tmp.gate_9point_complete, err) ||
        !req_double(root, "welford_mean", tmp.welford_mean, err) ||
        !req_double(root, "welford_stddev", tmp.welford_stddev, err) ||
        !req_u64(root, "welford_count", wc, err)) {
        return false;
    }
    tmp.welford_count = static_cast<std::size_t>(wc);

    const JsonValue* arms = root.get("bandit_arms");
    if (arms == nullptr || arms->kind != JsonValue::Kind::Array) {
        if (err != nullptr) *err = "missing or invalid bandit_arms array";
        return false;
    }
    tmp.bandit_arms.reserve(arms->arr.size());
    for (const auto& elem : arms->arr) {
        if (elem.kind != JsonValue::Kind::Object) {
            if (err != nullptr) *err = "bandit_arms entry must be an object";
            return false;
        }
        BanditArmSnapshot a;
        std::uint64_t pulls = 0;
        if (!req_str(elem, "preset_id", a.preset_id, err) ||
            !req_double(elem, "kp", a.kp, err) ||
            !req_double(elem, "ki", a.ki, err) ||
            !req_bool(elem, "validated", a.validated, err) ||
            !req_u64(elem, "pulls", pulls, err) ||
            !req_double(elem, "cum_reward", a.cum_reward, err) ||
            !req_str(elem, "validated_sha256", a.validated_sha256, err) ||
            !req_bool(elem, "active", a.active, err)) {
            return false;
        }
        a.pulls = static_cast<std::size_t>(pulls);
        tmp.bandit_arms.push_back(std::move(a));
    }

    out = std::move(tmp);
    return true;
}

/* --------------------------------------------------------------------------
 * Facade: HomeostaticGovernor
 * ------------------------------------------------------------------------ */
HomeostaticGovernor::HomeostaticGovernor(FastPiController fast,
                                         ConservativePresetBandit bandit,
                                         QualityDiversityArchive archive)
    : fast_(std::move(fast)),
      bandit_(std::move(bandit)),
      archive_(std::move(archive)) {}

PiReceipt HomeostaticGovernor::tick(double measured, double setpoint,
                                    const ViabilitySample& sample) {
    prev_energy_v_ = last_receipt_.energy_v;
    last_receipt_ = fast_.step(measured, setpoint, sample);
    return last_receipt_;
}

BanditSelection HomeostaticGovernor::choose_preset() const {
    return bandit_.select();
}

bool HomeostaticGovernor::apply_selected_preset(const BanditSelection& selection) {
    if (!selection.ok || selection.preset_id.empty()) return false;
    const BanditSelection verified = bandit_.select_preset(selection.preset_id);
    if (!verified.ok) return false;
    const Preset* p = bandit_.find(selection.preset_id);
    if (p == nullptr || !p->validated) return false;
    fast_.set_gains(p->kp, p->ki);
    active_preset_id_ = p->id;
    return true;
}

std::optional<QdProposal> HomeostaticGovernor::qd_best() const {
    return archive_.best_proposal();
}

HomeostasisSnapshot HomeostaticGovernor::snapshot(std::uint64_t cycle_id,
                                                  std::string_view head_sha,
                                                  std::string_view ts_utc) const {
    HomeostasisSnapshot s;
    s.tick_id = static_cast<std::uint64_t>(last_receipt_.tick);
    s.cycle_id = cycle_id;
    s.head_sha = std::string(head_sha);
    s.measured = last_receipt_.measured;
    s.setpoint = last_receipt_.setpoint;
    s.error = last_receipt_.error;
    s.integral = last_receipt_.integral;
    s.u_desired = last_receipt_.u_desired;
    s.u_applied = last_receipt_.u_applied;
    s.kp = fast_.config().kp;
    s.ki = fast_.config().ki;
    s.preset_id = active_preset_id_;
    s.cbf_braked = last_receipt_.cbf_braked;
    s.cut_wire = last_receipt_.cut_wire;
    s.floquet_trip = last_receipt_.floquet_trip;
    s.floquet_lyapunov = last_receipt_.floquet_lyapunov;
    s.floquet_spectral_radius = last_receipt_.floquet_spectral_radius;
    s.energy_v = last_receipt_.energy_v;
    s.energy_v_prev = prev_energy_v_;
    s.allostatic_load = fast_.allostatic_load();
    s.guard_status = last_receipt_.reason;
    s.receipt_sha256 = last_receipt_.receipt_sha256;
    s.ts_utc = std::string(ts_utc);
    s.gate_9point_complete =
        fast_.using_full_9point_gate() && fast_.measurement_gate().tuning_enabled;
    s.welford_mean = fast_.scaler().mean();
    s.welford_stddev = fast_.scaler().stddev();
    s.welford_count = fast_.scaler().count();
    s.bandit_arms = bandit_.export_state();
    return s;
}

} // namespace cyber::control
