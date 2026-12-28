#include "cyber/specialist_bridge.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/science.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::bridge {

namespace {

inline std::string fmt_double_exact(double v) {
    char buf[64]{};
    auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 17);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

inline std::string build_anchor_block(std::string_view domain,
                                      const std::vector<LexicalAnchor>& anchors) {
    std::string out = "[XBRIDGE_ANCHORS domain=";
    out.append(domain.data(), domain.size());
    out += "]\n";
    for (const LexicalAnchor& a : anchors) {
        out += a.name;
        out += "=";
        out += a.value_literal;
        if (!a.unit.empty()) {
            out += " [";
            out += a.unit;
            out += "]";
        }
        out += "\n";
    }
    out += "[/XBRIDGE_ANCHORS]";
    return out;
}

inline std::string seal_encoding(const SpecialistEncoding& enc) {
    std::string buf;
    buf += enc.domain;
    buf += "|";
    buf += enc.lexical_anchor_block;
    for (double d : enc.descriptor) {
        buf += "|";
        buf += fmt_double_exact(d);
    }
    return cyber::core::sha256_hex(buf);
}

inline std::string fmt_rational(const cyber::science::Rational& r) {
    if (r.den == 1) return std::to_string(r.num);
    return std::to_string(r.num) + "/" + std::to_string(r.den);
}

inline bool eval_invariant(const InvariantSpec& spec, const std::vector<double>& x,
                           double* out_val) noexcept {
    if (out_val == nullptr || spec.weights.size() != x.size()) return false;
    double acc = 0.0;
    if (spec.kind == InvariantSpec::Kind::Linear) {
        for (size_t i = 0; i < x.size(); ++i) acc += spec.weights[i] * x[i];
    } else {
        for (size_t i = 0; i < x.size(); ++i) acc += spec.weights[i] * x[i] * x[i];
    }
    if (!std::isfinite(acc)) return false;
    *out_val = acc;
    return true;
}

inline double compute_max_rel_drift(const std::vector<InvariantSpec>& specs,
                                    const std::vector<double>& x,
                                    bool* all_ok) noexcept {
    double max_drift = 0.0;
    bool ok = true;
    for (const InvariantSpec& s : specs) {
        double v = 0.0;
        if (!eval_invariant(s, x, &v) || !std::isfinite(s.target_value)) {
            if (all_ok) *all_ok = false;
            return std::numeric_limits<double>::infinity();
        }
        const double denom = std::max(std::abs(s.target_value), 1.0);
        const double drift = std::abs(v - s.target_value) / denom;
        if (drift > max_drift) max_drift = drift;
        if (drift > s.tolerance) ok = false;
    }
    if (all_ok) *all_ok = ok;
    return max_drift;
}

/* Exact rational recursive-descent expression parser (no floating-point rounding). */
class RationalExprParser {
public:
    explicit RationalExprParser(std::string_view input) : s_(input) {}

    cyber::science::Result<cyber::science::Rational> parse() {
        skip_ws();
        auto val = parse_expr();
        if (!val.ok) return val;
        skip_ws();
        if (pos_ != s_.size()) {
            return cyber::science::make_nodata<cyber::science::Rational>(
                cyber::science::NoData::InvalidInput, "trailing-tokens");
        }
        return val;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[pos_]))) {
            ++pos_;
        }
    }

    bool consume(char ch) noexcept {
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ch) {
            ++pos_;
            return true;
        }
        return false;
    }

    cyber::science::Result<cyber::science::Rational> parse_expr() {
        auto lhs = parse_term();
        if (!lhs.ok) return lhs;
        for (;;) {
            if (consume('+')) {
                auto rhs = parse_term();
                if (!rhs.ok) return rhs;
                lhs = cyber::science::rational_add(lhs.value, rhs.value);
                if (!lhs.ok) return lhs;
            } else if (consume('-')) {
                auto rhs = parse_term();
                if (!rhs.ok) return rhs;
                lhs = cyber::science::rational_sub(lhs.value, rhs.value);
                if (!lhs.ok) return lhs;
            } else {
                break;
            }
        }
        return lhs;
    }

    cyber::science::Result<cyber::science::Rational> parse_term() {
        auto lhs = parse_power();
        if (!lhs.ok) return lhs;
        for (;;) {
            if (consume('*')) {
                auto rhs = parse_power();
                if (!rhs.ok) return rhs;
                lhs = cyber::science::rational_mul(lhs.value, rhs.value);
                if (!lhs.ok) return lhs;
            } else if (consume('/')) {
                auto rhs = parse_power();
                if (!rhs.ok) return rhs;
                lhs = cyber::science::rational_div(lhs.value, rhs.value);
                if (!lhs.ok) return lhs;
            } else {
                break;
            }
        }
        return lhs;
    }

    cyber::science::Result<cyber::science::Rational> parse_power() {
        auto base = parse_unary();
        if (!base.ok) return base;
        if (consume('^')) {
            auto exp_r = parse_unary();
            if (!exp_r.ok) return exp_r;
            if (exp_r.value.den != 1) {
                return cyber::science::make_nodata<cyber::science::Rational>(
                    cyber::science::NoData::Unsupported, "non-integer-exponent");
            }
            int64_t e = exp_r.value.num;
            if (e < -32 || e > 32) {
                return cyber::science::make_nodata<cyber::science::Rational>(
                    cyber::science::NoData::Overflow, "exponent-out-of-range");
            }
            auto acc = cyber::science::rational(1, 1);
            auto b = base.value;
            if (e < 0) {
                auto one = cyber::science::rational(1, 1);
                auto inv = cyber::science::rational_div(one.value, b);
                if (!inv.ok) return inv;
                b = inv.value;
                e = -e;
            }
            for (int64_t i = 0; i < e; ++i) {
                acc = cyber::science::rational_mul(acc.value, b);
                if (!acc.ok) return acc;
            }
            return acc;
        }
        return base;
    }

    cyber::science::Result<cyber::science::Rational> parse_unary() {
        if (consume('+')) return parse_unary();
        if (consume('-')) {
            auto inner = parse_unary();
            if (!inner.ok) return inner;
            auto zero = cyber::science::rational(0, 1);
            return cyber::science::rational_sub(zero.value, inner.value);
        }
        return parse_primary();
    }

    cyber::science::Result<cyber::science::Rational> parse_primary() {
        skip_ws();
        if (pos_ >= s_.size()) {
            return cyber::science::make_nodata<cyber::science::Rational>(
                cyber::science::NoData::InvalidInput, "unexpected-eof");
        }
        if (s_[pos_] == '(') {
            ++pos_;
            auto v = parse_expr();
            if (!v.ok) return v;
            if (!consume(')')) {
                return cyber::science::make_nodata<cyber::science::Rational>(
                    cyber::science::NoData::InvalidInput, "missing-rparen");
            }
            return v;
        }
        if (!std::isdigit(static_cast<unsigned char>(s_[pos_])) && s_[pos_] != '.') {
            return cyber::science::make_nodata<cyber::science::Rational>(
                cyber::science::NoData::InvalidInput, "expected-number");
        }
        const size_t start = pos_;
        bool seen_dot = false;
        int64_t num = 0;
        int64_t den = 1;
        while (pos_ < s_.size()) {
            const char ch = s_[pos_];
            if (std::isdigit(static_cast<unsigned char>(ch))) {
                const int digit = ch - '0';
                if (num > (std::numeric_limits<int64_t>::max() - digit) / 10) {
                    return cyber::science::make_nodata<cyber::science::Rational>(
                        cyber::science::NoData::Overflow, "integer-overflow");
                }
                num = num * 10 + digit;
                if (seen_dot) {
                    if (den > std::numeric_limits<int64_t>::max() / 10) {
                        return cyber::science::make_nodata<cyber::science::Rational>(
                            cyber::science::NoData::Overflow, "decimal-overflow");
                    }
                    den *= 10;
                }
                ++pos_;
            } else if (ch == '.' && !seen_dot) {
                seen_dot = true;
                ++pos_;
            } else {
                break;
            }
        }
        if (pos_ == start || (pos_ == start + 1 && seen_dot)) {
            return cyber::science::make_nodata<cyber::science::Rational>(
                cyber::science::NoData::InvalidInput, "bad-number");
        }
        return cyber::science::rational(num, den);
    }

    std::string_view s_;
    size_t pos_ = 0;
};

bool split_equality(std::string_view text, std::string* lhs, std::string* rhs) {
    const size_t eq2 = text.find("==");
    if (eq2 != std::string_view::npos) {
        *lhs = std::string(text.substr(0, eq2));
        *rhs = std::string(text.substr(eq2 + 2));
        return true;
    }
    const size_t eq1 = text.find('=');
    if (eq1 != std::string_view::npos) {
        if (text.find('=', eq1 + 1) != std::string_view::npos) return false;
        *lhs = std::string(text.substr(0, eq1));
        *rhs = std::string(text.substr(eq1 + 1));
        return true;
    }
    return false;
}

std::string seal_physics_verdict(const PhysicsWritebackVerdict& v) {
    std::string buf = v.verdict + "|" + v.reason + "|" +
                      fmt_double_exact(v.pre_projection_max_drift) + "|" +
                      fmt_double_exact(v.post_projection_max_drift) + "|" +
                      fmt_double_exact(v.projection_l2_shift) + "|" +
                      std::to_string(v.projection_iters) + "|" + v.dim_receipt_code;
    for (double x : v.certified_state) {
        buf += "|";
        buf += fmt_double_exact(x);
    }
    return cyber::core::sha256_hex(buf);
}

std::string seal_math_verdict(const MathWritebackVerdict& v) {
    return cyber::core::sha256_hex(
        v.verdict + "|" + v.reason + "|" + v.lhs_exact + "|" + v.rhs_exact + "|" +
        v.counterexample_witness + "|" + v.proof_cert.sha256);
}

} // namespace

/* ==========================================================================
 * Read side
 * ======================================================================== */

SpecialistEncoding encode_physics_state(
    const cyber::physics::TheoryModel& model,
    const std::vector<double>& state,
    const std::string& unit_override) {
    SpecialistEncoding enc;
    enc.domain = "physics";

    const auto fields = model.fields();
    size_t expected_dim = 0;
    for (const auto& f : fields) {
        if (f.components <= 0) {
            enc.nodata_reason = "NODATA:invalid-field-spec";
            return enc;
        }
        expected_dim += static_cast<size_t>(f.components);
    }
    if (state.size() != expected_dim) {
        enc.nodata_reason = "NODATA:state-dim-mismatch";
        return enc;
    }
    for (double x : state) {
        if (!std::isfinite(x)) {
            enc.nodata_reason = "NODATA:non-finite-state";
            return enc;
        }
    }

    /* Discrete anchors for fields. */
    size_t offset = 0;
    double state_sq = 0.0;
    for (const auto& f : fields) {
        const std::string unit = unit_override.empty() ? f.dim.to_string() : unit_override;
        for (int c = 0; c < f.components; ++c) {
            const double val = state[offset + static_cast<size_t>(c)];
            state_sq += val * val;
            enc.descriptor.push_back(val);
            const std::string label =
                (f.components == 1) ? f.name : (f.name + "[" + std::to_string(c) + "]");
            enc.anchors.push_back(LexicalAnchor{label, fmt_double_exact(val), val, unit});
        }
        offset += static_cast<size_t>(f.components);
    }
    enc.descriptor.push_back(std::sqrt(state_sq));

    /* Derivative L2 norm at t=0. */
    const auto deriv = model.derivative(0.0, state);
    double deriv_sq = 0.0;
    for (double dv : deriv) {
        if (std::isfinite(dv)) deriv_sq += dv * dv;
    }
    enc.descriptor.push_back(std::sqrt(deriv_sq));

    /* Parameters. */
    for (const auto& p : model.parameters()) {
        if (!std::isfinite(p.value)) continue;
        enc.descriptor.push_back(p.value);
        enc.anchors.push_back(LexicalAnchor{
            "param." + p.name, fmt_double_exact(p.value), p.value,
            unit_override.empty() ? p.dim.to_string() : unit_override});
    }

    /* Invariants (sorted std::map order). */
    for (const auto& [name, val] : model.invariants(state)) {
        if (!std::isfinite(val)) continue;
        enc.descriptor.push_back(val);
        enc.anchors.push_back(LexicalAnchor{
            "inv." + name, fmt_double_exact(val), val,
            unit_override.empty() ? "invariant" : unit_override});
    }

    /* Observables. */
    const auto obs = model.observables(state);
    for (size_t i = 0; i < obs.size(); ++i) {
        if (!std::isfinite(obs[i].value)) continue;
        enc.descriptor.push_back(obs[i].value);
        enc.anchors.push_back(LexicalAnchor{
            "obs[" + std::to_string(i) + "]", fmt_double_exact(obs[i].value),
            obs[i].value, unit_override.empty() ? obs[i].dim.to_string() : unit_override});
    }

    enc.lexical_anchor_block = build_anchor_block("physics", enc.anchors);
    enc.encoding_sha256 = seal_encoding(enc);
    enc.ok = true;
    return enc;
}

SpecialistEncoding encode_sheaf_state(
    const cyber::kg::SheafCohomologyReport& report,
    std::span<const double> coboundary_residuals) {
    SpecialistEncoding enc;
    enc.domain = "sheaf";

    if (!report.nodata_reason.empty()) {
        enc.nodata_reason = report.nodata_reason;
        return enc;
    }
    if (!std::isfinite(report.gap0) || !std::isfinite(report.gap1) ||
        !std::isfinite(report.complex_error)) {
        enc.nodata_reason = "NODATA:non-finite-sheaf-report";
        return enc;
    }

    double res_mean = 0.0;
    double res_max  = 0.0;
    double res_sq   = 0.0;
    for (double r : coboundary_residuals) {
        if (!std::isfinite(r)) {
            enc.nodata_reason = "NODATA:non-finite-coboundary";
            return enc;
        }
        const double ar = std::abs(r);
        res_mean += ar;
        if (ar > res_max) res_max = ar;
        res_sq += r * r;
    }
    if (!coboundary_residuals.empty()) {
        res_mean /= static_cast<double>(coboundary_residuals.size());
    }
    const double res_l2 = std::sqrt(res_sq);

    enc.descriptor = {
        static_cast<double>(report.dim_h0),
        static_cast<double>(report.dim_h1),
        report.rank_tol,
        report.gap0,
        report.gap1,
        report.complex_error,
        report.h1_clamped ? 1.0 : 0.0,
        static_cast<double>(report.obstruction_witnesses.size()),
        res_mean,
        res_max,
        res_l2,
    };

    enc.anchors.push_back({"dim_h0", std::to_string(report.dim_h0),
                           static_cast<double>(report.dim_h0), "rank"});
    enc.anchors.push_back({"dim_h1", std::to_string(report.dim_h1),
                           static_cast<double>(report.dim_h1), "rank"});
    enc.anchors.push_back({"gap0", fmt_double_exact(report.gap0), report.gap0, "spectral_gap"});
    enc.anchors.push_back({"gap1", fmt_double_exact(report.gap1), report.gap1, "spectral_gap"});
    enc.anchors.push_back({"complex_error", fmt_double_exact(report.complex_error),
                           report.complex_error, "max_norm"});
    enc.anchors.push_back({"coboundary_l2", fmt_double_exact(res_l2), res_l2, "l2_norm"});
    enc.anchors.push_back({"coboundary_max", fmt_double_exact(res_max), res_max, "max_norm"});
    enc.anchors.push_back({"witness_count",
                           std::to_string(report.obstruction_witnesses.size()),
                           static_cast<double>(report.obstruction_witnesses.size()), "count"});
    if (!report.receipt_sha256.empty()) {
        enc.anchors.push_back({"receipt_sha256", report.receipt_sha256, 0.0, "sha256"});
    }

    enc.lexical_anchor_block = build_anchor_block("sheaf", enc.anchors);
    enc.encoding_sha256 = seal_encoding(enc);
    enc.ok = true;
    return enc;
}

/* ==========================================================================
 * Write side: Physics firewall
 * ======================================================================== */

PhysicsWritebackVerdict verify_physics_writeback(const PhysicsWritebackRequest& req) {
    PhysicsWritebackVerdict v;

    if (req.producer_plane.empty() || req.judge_plane.empty()) {
        v.verdict = "REJECTED";
        v.reason  = "NODATA:missing-plane-identity";
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }
    if (req.producer_plane == req.judge_plane) {
        v.verdict = "REJECTED";
        v.reason  = "RED:PRODUCER_IS_JUDGE";
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }
    if (req.proposed_state.empty()) {
        v.verdict = "REJECTED";
        v.reason  = "NODATA:empty-state";
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }
    for (double x : req.proposed_state) {
        if (!std::isfinite(x)) {
            v.verdict = "REJECTED";
            v.reason  = "REJECTED:non-finite";
            v.verdict_sha256 = seal_physics_verdict(v);
            return v;
        }
    }

    /* Optional dimensional check using cyber::physics::check_dimensions. */
    if (req.check_dimensions) {
        const auto dim_rec = cyber::physics::check_dimensions(req.dim_lhs, req.dim_rhs, req.dim_env);
        v.dim_receipt_code = dim_rec.refusal_code;
        if (!dim_rec.dimensionally_consistent || !dim_rec.identity_independently_recomputed) {
            v.verdict = "REJECTED";
            v.reason = dim_rec.refusal_code.empty() ? "NODATA:dim-mismatch" : dim_rec.refusal_code;
            v.verdict_sha256 = seal_physics_verdict(v);
            return v;
        }
    }

    const size_t n = req.proposed_state.size();
    for (const auto& s : req.invariants) {
        if (s.weights.size() != n || !std::isfinite(s.target_value) ||
            !std::isfinite(s.tolerance) || s.tolerance < 0.0) {
            v.verdict = "REJECTED";
            v.reason  = "NODATA:invalid-invariant-spec";
            v.verdict_sha256 = seal_physics_verdict(v);
            return v;
        }
        for (double w : s.weights) {
            if (!std::isfinite(w)) {
                v.verdict = "REJECTED";
                v.reason  = "NODATA:non-finite-invariant-weight";
                v.verdict_sha256 = seal_physics_verdict(v);
                return v;
            }
        }
    }

    bool all_ok = false;
    v.pre_projection_max_drift = compute_max_rel_drift(req.invariants, req.proposed_state, &all_ok);
    if (all_ok && v.pre_projection_max_drift <= 1e-12) {
        v.accepted                  = true;
        v.verdict                   = "ACCEPTED";
        v.reason                    = "OK";
        v.certified_state           = req.proposed_state;
        v.post_projection_max_drift = v.pre_projection_max_drift;
        v.verdict_sha256            = seal_physics_verdict(v);
        return v;
    }

    if (!req.enable_adaptive_projection || req.invariants.empty()) {
        v.verdict = "REJECTED";
        v.reason  = "REJECTED:invariant-drift";
        v.post_projection_max_drift = v.pre_projection_max_drift;
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }

    /* Learnable adaptive conservation projection: damped minimum-norm Gauss-Newton
     * dx = -J^T (J J^T + reg I)^{-1} r(x) onto the exact invariant manifold. */
    const size_t m = req.invariants.size();
    std::vector<double> x = req.proposed_state;
    std::vector<double> r(m, 0.0);
    std::vector<double> J(m * n, 0.0);
    std::vector<double> JJt(m * m, 0.0);
    double reg = 1e-15;

    uint32_t iters = 0;
    for (; iters < req.max_newton_iters; ++iters) {
        double r_norm2 = 0.0;
        for (size_t k = 0; k < m; ++k) {
            double val = 0.0;
            if (!eval_invariant(req.invariants[k], x, &val)) {
                v.verdict = "REJECTED";
                v.reason  = "REJECTED:projection-non-finite";
                v.verdict_sha256 = seal_physics_verdict(v);
                return v;
            }
            r[k] = val - req.invariants[k].target_value;
            r_norm2 += r[k] * r[k];
            for (size_t j = 0; j < n; ++j) {
                if (req.invariants[k].kind == InvariantSpec::Kind::Linear) {
                    J[k * n + j] = req.invariants[k].weights[j];
                } else {
                    J[k * n + j] = 2.0 * req.invariants[k].weights[j] * x[j];
                }
            }
        }

        bool cur_ok = false;
        const double cur_drift = compute_max_rel_drift(req.invariants, x, &cur_ok);
        if (cur_ok && cur_drift <= 1e-12) {
            break;
        }

        /* Form J J^T + reg I */
        std::fill(JJt.begin(), JJt.end(), 0.0);
        for (size_t a = 0; a < m; ++a) {
            for (size_t b = a; b < m; ++b) {
                double dot = 0.0;
                for (size_t j = 0; j < n; ++j) dot += J[a * n + j] * J[b * n + j];
                JJt[a * m + b] = dot;
                JJt[b * m + a] = dot;
            }
            JJt[a * m + a] += reg;
        }

        auto lam = cyber::science::lu_solve(JJt, r, m);
        if (!lam.ok) {
            reg *= 1e2;
            if (reg > 1e-2) break;
            continue;
        }

        std::vector<double> dx(n, 0.0);
        for (size_t j = 0; j < n; ++j) {
            double s = 0.0;
            for (size_t k = 0; k < m; ++k) s -= J[k * n + j] * lam.value[k];
            dx[j] = s;
        }

        /* Backtracking line search to guarantee monotone residual reduction. */
        double alpha = 1.0;
        bool improved = false;
        std::vector<double> x_try(n, 0.0);
        for (int ls = 0; ls < 16; ++ls) {
            bool finite_try = true;
            for (size_t j = 0; j < n; ++j) {
                x_try[j] = x[j] + alpha * dx[j];
                if (!std::isfinite(x_try[j])) { finite_try = false; break; }
            }
            if (finite_try) {
                double try_norm2 = 0.0;
                bool eval_ok = true;
                for (size_t k = 0; k < m; ++k) {
                    double val = 0.0;
                    if (!eval_invariant(req.invariants[k], x_try, &val)) { eval_ok = false; break; }
                    const double rk = val - req.invariants[k].target_value;
                    try_norm2 += rk * rk;
                }
                if (eval_ok && try_norm2 < r_norm2) {
                    x = std::move(x_try);
                    x_try.resize(n);
                    improved = true;
                    reg = std::max(1e-15, reg * 0.5);
                    break;
                }
            }
            alpha *= 0.5;
        }
        if (!improved) {
            reg *= 10.0;
            if (reg > 1e-1) break;
        }
    }

    v.projection_iters = iters;
    bool post_ok = false;
    v.post_projection_max_drift = compute_max_rel_drift(req.invariants, x, &post_ok);
    double shift_sq = 0.0;
    for (size_t j = 0; j < n; ++j) {
        const double d = x[j] - req.proposed_state[j];
        shift_sq += d * d;
    }
    v.projection_l2_shift = std::sqrt(shift_sq);

    if (!post_ok || v.post_projection_max_drift > 1e-12 ||
        !std::isfinite(v.post_projection_max_drift) ||
        !std::isfinite(v.projection_l2_shift)) {
        v.verdict = "REJECTED";
        v.reason  = "REJECTED:projection-failed-drift";
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }
    if (req.max_projection_shift > 0.0 && v.projection_l2_shift > req.max_projection_shift) {
        v.verdict = "REJECTED";
        v.reason  = "REJECTED:projection-shift-exceeded";
        v.verdict_sha256 = seal_physics_verdict(v);
        return v;
    }

    v.accepted        = true;
    v.verdict         = "PROJECTED_ACCEPTED";
    v.reason          = "OK:adaptive-projection";
    v.certified_state = std::move(x);
    v.verdict_sha256  = seal_physics_verdict(v);
    return v;
}

/* ==========================================================================
 * Write side: Math firewall
 * ======================================================================== */

MathWritebackVerdict verify_math_writeback(const MathWritebackRequest& req) {
    MathWritebackVerdict v;

    if (req.producer_plane.empty() || req.judge_plane.empty()) {
        v.verdict = "NODATA";
        v.reason  = "NODATA:missing-plane-identity";
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }
    if (req.producer_plane == req.judge_plane) {
        v.verdict = "REJECTED";
        v.reason  = "RED:PRODUCER_IS_JUDGE";
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }
    if (req.claim_json.empty()) {
        v.verdict = "NODATA";
        v.reason  = "NODATA:empty-claim";
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }

    std::string lhs_text, rhs_text;
    size_t first_nb = 0;
    while (first_nb < req.claim_json.size() &&
           std::isspace(static_cast<unsigned char>(req.claim_json[first_nb]))) {
        ++first_nb;
    }
    if (first_nb < req.claim_json.size() && req.claim_json[first_nb] == '{') {
        auto parsed = cyber::json::parse(req.claim_json, 16);
        if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
            v.verdict = "NODATA";
            v.reason  = "NODATA:invalid-claim-json";
            v.verdict_sha256 = seal_math_verdict(v);
            return v;
        }
        std::string expr_text;
        if (cyber::json::read_string(parsed.value, "lhs", &lhs_text) &&
            cyber::json::read_string(parsed.value, "rhs", &rhs_text)) {
            /* OK */
        } else if (cyber::json::read_string(parsed.value, "expr", &expr_text)) {
            if (!split_equality(expr_text, &lhs_text, &rhs_text)) {
                v.verdict = "NODATA";
                v.reason  = "NODATA:missing-equality";
                v.verdict_sha256 = seal_math_verdict(v);
                return v;
            }
        } else {
            v.verdict = "NODATA";
            v.reason  = "NODATA:missing-lhs-rhs";
            v.verdict_sha256 = seal_math_verdict(v);
            return v;
        }
    } else if (!split_equality(req.claim_json, &lhs_text, &rhs_text)) {
        v.verdict = "NODATA";
        v.reason  = "NODATA:missing-equality";
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }

    auto lhs_r = RationalExprParser(lhs_text).parse();
    if (!lhs_r.ok) {
        v.verdict = "NODATA";
        v.reason  = lhs_r.nodata_reason.empty() ? "NODATA:lhs-parse-failed" : lhs_r.nodata_reason;
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }
    auto rhs_r = RationalExprParser(rhs_text).parse();
    if (!rhs_r.ok) {
        v.verdict = "NODATA";
        v.reason  = rhs_r.nodata_reason.empty() ? "NODATA:rhs-parse-failed" : rhs_r.nodata_reason;
        v.verdict_sha256 = seal_math_verdict(v);
        return v;
    }

    v.lhs_exact = fmt_rational(lhs_r.value);
    v.rhs_exact = fmt_rational(rhs_r.value);

    const bool exact_eq = cyber::science::rational_equal(lhs_r.value, rhs_r.value);
    cyber::proof::Claim claim;
    claim.id        = req.claim_id;
    claim.statement = lhs_text + " == " + rhs_text;
    claim.lo        = 0;
    claim.hi        = 0;
    claim.predicate = [exact_eq](int64_t /*n*/) { return exact_eq; };

    v.proof_cert = cyber::proof::prove_claim(
        claim, cyber::proof::ProofClass::FiniteExhaustion, 16, req.allow_z3);

    if (exact_eq && v.proof_cert.verdict == "PROVED_RESTRICTED") {
        v.accepted = true;
        v.verdict  = "PROOF_CERTIFIED";
        v.reason   = "OK:exact-rational-and-proof-cert";
    } else if (!exact_eq) {
        const auto diff = cyber::science::rational_sub(lhs_r.value, rhs_r.value);
        v.accepted = false;
        v.verdict  = "REJECTED";
        v.reason   = "REJECTED:arithmetic-mismatch";
        v.counterexample_witness =
            "lhs=" + v.lhs_exact + " != rhs=" + v.rhs_exact +
            (diff.ok ? (" (diff=" + fmt_rational(diff.value) + ")") : "");
    } else {
        v.accepted = false;
        v.verdict  = "NODATA";
        v.reason   = v.proof_cert.reason.empty() ? "NODATA:proof-not-certified" : v.proof_cert.reason;
    }

    v.verdict_sha256 = seal_math_verdict(v);
    return v;
}

} // namespace cyber::bridge
