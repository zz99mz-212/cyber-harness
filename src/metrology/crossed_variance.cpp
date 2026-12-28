#include "cyber/crossed_variance.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::crossed {

namespace {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();
constexpr double kPi = 3.141592653589793238462643383279502884;

enum TermIndex : int {
    kModel = 0,
    kHarness = 1,
    kTask = 2,
    kModelXHarness = 3,
    kModelXTask = 4,
    kHarnessXTask = 5,
    kModelXHarnessXTask = 6,
    kResidual = 7,
    kNumTerms = 8,
};

constexpr const char* kTermNames[kNumTerms] = {
    "model", "harness", "task", "model_x_harness", "model_x_task",
    "harness_x_task", "model_x_harness_x_task", "residual"};

bool is_hex_digit(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

std::string canonical_double(double value) {
    if (std::isnan(value)) return "nan";
    if (std::isinf(value)) return value > 0.0 ? "inf" : "-inf";
    if (value == 0.0) value = 0.0;
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), value);
    if (res.ec != std::errc{}) return "nan";
    return std::string(buf, res.ptr);
}

void framed(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += ';';
}

bool checked_mul(std::size_t a, std::size_t b, std::size_t* out) noexcept {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) return false;
    *out = a * b;
    return true;
}

/* Internal ANOVA core over a balanced grid in canonical order:
 * index(m,h,t,r) = (((m*H + h)*T + t)*R + r). */
struct AnovaCore {
    bool ok = false;
    std::string reason;
    std::size_t M = 0;
    std::size_t H = 0;
    std::size_t T = 0;
    std::size_t R = 0;
    std::size_t N = 0;
    double grand = kNaN;
    double total_ss = kNaN;
    double total_variance = kNaN;
    std::array<double, kNumTerms> ss{};
    std::array<std::uint64_t, kNumTerms> df{};
    std::array<double, kNumTerms> ms{};
    std::array<double, kNumTerms> vc_raw{};
    std::array<double, kNumTerms> vc{};
    std::array<double, kNumTerms> share{};
    std::vector<double> model_means;
    std::vector<double> harness_means;
    std::vector<double> task_means;
};

AnovaCore fail_core(const std::string& reason) {
    AnovaCore c;
    c.ok = false;
    c.reason = reason;
    return c;
}

AnovaCore compute_anova_core(const std::vector<double>& grid,
                             std::size_t M, std::size_t H, std::size_t T,
                             std::size_t R) {
    if (M < 2 || H < 2 || T < 2 || R < 2) {
        return fail_core("NODATA:insufficient-df");
    }
    std::size_t cells = 0;
    std::size_t total = 0;
    if (!checked_mul(M, H, &cells) || !checked_mul(cells, T, &cells) ||
        !checked_mul(cells, R, &total) || total != grid.size() || total == 0) {
        return fail_core("RED:anova-grid-size-mismatch");
    }

    std::vector<double> cell_sum(cells, 0.0);
    std::vector<double> model_sum(M, 0.0);
    std::vector<double> harness_sum(H, 0.0);
    std::vector<double> task_sum(T, 0.0);
    double grand_sum = 0.0;

    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t h = 0; h < H; ++h) {
            for (std::size_t t = 0; t < T; ++t) {
                const std::size_t c = (m * H + h) * T + t;
                for (std::size_t r = 0; r < R; ++r) {
                    const double y = grid[c * R + r];
                    if (!std::isfinite(y)) return fail_core("RED:non-finite-observation");
                    cell_sum[c] += y;
                    model_sum[m] += y;
                    harness_sum[h] += y;
                    task_sum[t] += y;
                    grand_sum += y;
                }
            }
        }
    }

    const double nd = static_cast<double>(total);
    const double grand = grand_sum / nd;
    if (!std::isfinite(grand)) return fail_core("RED:non-finite-statistic");

    std::vector<double> cell_mean(cells, 0.0);
    for (std::size_t c = 0; c < cells; ++c) {
        cell_mean[c] = cell_sum[c] / static_cast<double>(R);
        if (!std::isfinite(cell_mean[c])) return fail_core("RED:non-finite-statistic");
    }

    std::vector<double> model_mean(M, 0.0);
    std::vector<double> harness_mean(H, 0.0);
    std::vector<double> task_mean(T, 0.0);
    for (std::size_t m = 0; m < M; ++m)
        model_mean[m] = model_sum[m] / static_cast<double>(H * T * R);
    for (std::size_t h = 0; h < H; ++h)
        harness_mean[h] = harness_sum[h] / static_cast<double>(M * T * R);
    for (std::size_t t = 0; t < T; ++t)
        task_mean[t] = task_sum[t] / static_cast<double>(M * H * R);

    std::vector<double> mu_mh(M * H, 0.0);
    std::vector<double> mu_mt(M * T, 0.0);
    std::vector<double> mu_ht(H * T, 0.0);
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t h = 0; h < H; ++h) {
            double sum = 0.0;
            for (std::size_t t = 0; t < T; ++t) sum += cell_mean[(m * H + h) * T + t];
            mu_mh[m * H + h] = sum / static_cast<double>(T);
        }
    }
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t t = 0; t < T; ++t) {
            double sum = 0.0;
            for (std::size_t h = 0; h < H; ++h) sum += cell_mean[(m * H + h) * T + t];
            mu_mt[m * T + t] = sum / static_cast<double>(H);
        }
    }
    for (std::size_t h = 0; h < H; ++h) {
        for (std::size_t t = 0; t < T; ++t) {
            double sum = 0.0;
            for (std::size_t m = 0; m < M; ++m) sum += cell_mean[(m * H + h) * T + t];
            mu_ht[h * T + t] = sum / static_cast<double>(M);
        }
    }

    const double Md = static_cast<double>(M);
    const double Hd = static_cast<double>(H);
    const double Td = static_cast<double>(T);
    const double Rd = static_cast<double>(R);

    std::array<double, kNumTerms> ss{};
    double ss_m = 0.0, ss_h = 0.0, ss_t = 0.0;
    for (std::size_t m = 0; m < M; ++m) {
        const double d = model_mean[m] - grand;
        ss_m += d * d;
    }
    for (std::size_t h = 0; h < H; ++h) {
        const double d = harness_mean[h] - grand;
        ss_h += d * d;
    }
    for (std::size_t t = 0; t < T; ++t) {
        const double d = task_mean[t] - grand;
        ss_t += d * d;
    }
    ss[kModel] = Hd * Td * Rd * ss_m;
    ss[kHarness] = Md * Td * Rd * ss_h;
    ss[kTask] = Md * Hd * Rd * ss_t;

    double ss_mh = 0.0, ss_mt = 0.0, ss_ht = 0.0, ss_mht = 0.0;
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t h = 0; h < H; ++h) {
            const double d = mu_mh[m * H + h] - model_mean[m] - harness_mean[h] + grand;
            ss_mh += d * d;
        }
    }
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t t = 0; t < T; ++t) {
            const double d = mu_mt[m * T + t] - model_mean[m] - task_mean[t] + grand;
            ss_mt += d * d;
        }
    }
    for (std::size_t h = 0; h < H; ++h) {
        for (std::size_t t = 0; t < T; ++t) {
            const double d = mu_ht[h * T + t] - harness_mean[h] - task_mean[t] + grand;
            ss_ht += d * d;
        }
    }
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t h = 0; h < H; ++h) {
            for (std::size_t t = 0; t < T; ++t) {
                const double cm = cell_mean[(m * H + h) * T + t];
                const double d = cm - mu_mh[m * H + h] - mu_mt[m * T + t] -
                                 mu_ht[h * T + t] + model_mean[m] + harness_mean[h] +
                                 task_mean[t] - grand;
                ss_mht += d * d;
            }
        }
    }
    ss[kModelXHarness] = Td * Rd * ss_mh;
    ss[kModelXTask] = Hd * Rd * ss_mt;
    ss[kHarnessXTask] = Md * Rd * ss_ht;
    ss[kModelXHarnessXTask] = Rd * ss_mht;

    double ss_e = 0.0;
    double total_ss = 0.0;
    for (std::size_t m = 0; m < M; ++m) {
        for (std::size_t h = 0; h < H; ++h) {
            for (std::size_t t = 0; t < T; ++t) {
                const std::size_t c = (m * H + h) * T + t;
                for (std::size_t r = 0; r < R; ++r) {
                    const double y = grid[c * R + r];
                    const double de = y - cell_mean[c];
                    const double dt = y - grand;
                    ss_e += de * de;
                    total_ss += dt * dt;
                }
            }
        }
    }
    ss[kResidual] = ss_e;

    double sum_ss = 0.0;
    for (double v : ss) {
        if (!std::isfinite(v)) return fail_core("RED:non-finite-statistic");
        sum_ss += v;
    }
    if (!std::isfinite(total_ss)) return fail_core("RED:non-finite-statistic");
    const double tol = 1e-9 * std::max(1.0, total_ss);
    if (std::fabs(sum_ss - total_ss) > tol) {
        return fail_core("RED:anova-identity-violated");
    }

    AnovaCore out;
    out.M = M;
    out.H = H;
    out.T = T;
    out.R = R;
    out.N = total;
    out.grand = grand;
    out.total_ss = total_ss;
    out.ss = ss;
    out.model_means = model_mean;
    out.harness_means = harness_mean;
    out.task_means = task_mean;

    out.df[kModel] = M - 1;
    out.df[kHarness] = H - 1;
    out.df[kTask] = T - 1;
    out.df[kModelXHarness] = (M - 1) * (H - 1);
    out.df[kModelXTask] = (M - 1) * (T - 1);
    out.df[kHarnessXTask] = (H - 1) * (T - 1);
    out.df[kModelXHarnessXTask] = (M - 1) * (H - 1) * (T - 1);
    out.df[kResidual] = M * H * T * (R - 1);
    for (int i = 0; i < kNumTerms; ++i) {
        if (out.df[i] == 0) return fail_core("NODATA:insufficient-df");
        out.ms[i] = out.ss[i] / static_cast<double>(out.df[i]);
        if (!std::isfinite(out.ms[i])) return fail_core("RED:non-finite-statistic");
    }

    out.vc_raw[kResidual] = out.ms[kResidual];
    out.vc_raw[kModelXHarnessXTask] =
        (out.ms[kModelXHarnessXTask] - out.ms[kResidual]) / Rd;
    out.vc_raw[kModelXHarness] =
        (out.ms[kModelXHarness] - out.ms[kModelXHarnessXTask]) / (Td * Rd);
    out.vc_raw[kModelXTask] =
        (out.ms[kModelXTask] - out.ms[kModelXHarnessXTask]) / (Hd * Rd);
    out.vc_raw[kHarnessXTask] =
        (out.ms[kHarnessXTask] - out.ms[kModelXHarnessXTask]) / (Md * Rd);
    out.vc_raw[kModel] =
        (out.ms[kModel] - out.ms[kModelXHarness] - out.ms[kModelXTask] +
         out.ms[kModelXHarnessXTask]) /
        (Hd * Td * Rd);
    out.vc_raw[kHarness] =
        (out.ms[kHarness] - out.ms[kModelXHarness] - out.ms[kHarnessXTask] +
         out.ms[kModelXHarnessXTask]) /
        (Md * Td * Rd);
    out.vc_raw[kTask] =
        (out.ms[kTask] - out.ms[kModelXTask] - out.ms[kHarnessXTask] +
         out.ms[kModelXHarnessXTask]) /
        (Md * Hd * Rd);

    double total_var = 0.0;
    for (int i = 0; i < kNumTerms; ++i) {
        if (!std::isfinite(out.vc_raw[i])) return fail_core("RED:non-finite-statistic");
        out.vc[i] = std::max(0.0, out.vc_raw[i]);
        total_var += out.vc[i];
    }
    if (!std::isfinite(total_var)) return fail_core("RED:non-finite-statistic");
    out.total_variance = total_var;
    for (int i = 0; i < kNumTerms; ++i) {
        out.share[i] = total_var > 0.0 ? out.vc[i] / total_var : 0.0;
        if (!std::isfinite(out.share[i])) return fail_core("RED:non-finite-statistic");
    }
    out.ok = true;
    return out;
}

struct SplitMix64 {
    std::uint64_t state;
    explicit SplitMix64(std::uint64_t seed) : state(seed) {}
    std::uint64_t next() noexcept {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return (static_cast<double>(next() >> 11) + 0.5) *
               (1.0 / 9007199254740992.0);
    }
    double normal(double sigma) noexcept {
        if (!(sigma > 0.0)) return 0.0;
        const double u1 = uniform();
        const double u2 = uniform();
        return sigma * std::sqrt(-2.0 * std::log(u1)) * std::cos(2.0 * kPi * u2);
    }
};

double percentile_sorted(const std::vector<double>& sorted, double p) {
    if (sorted.empty()) return kNaN;
    double idx = std::ceil(p * static_cast<double>(sorted.size())) - 1.0;
    if (idx < 0.0) idx = 0.0;
    if (idx >= static_cast<double>(sorted.size()))
        idx = static_cast<double>(sorted.size() - 1);
    return sorted[static_cast<std::size_t>(idx)];
}

bool mean_and_ci(const std::vector<double>& values, double confidence,
                 double* mean_out, double* lo_out, double* hi_out) {
    if (values.size() < 2 || !cyber::stats::detail::valid_confidence(confidence))
        return false;
    double mean = 0.0;
    double m2 = 0.0;
    for (std::size_t i = 0; i < values.size(); ++i) {
        const double x = values[i];
        if (!std::isfinite(x)) return false;
        const double delta = x - mean;
        mean += delta / static_cast<double>(i + 1);
        m2 += delta * (x - mean);
    }
    const double df = static_cast<double>(values.size() - 1);
    const double sd = std::sqrt(std::max(0.0, m2) / df);
    const double tcrit = cyber::stats::detail::student_t_quantile(
        1.0 - 0.5 * (1.0 - confidence), df);
    if (!std::isfinite(tcrit)) return false;
    const double half = tcrit * sd / std::sqrt(static_cast<double>(values.size()));
    if (!std::isfinite(mean) || !std::isfinite(half)) return false;
    *mean_out = mean;
    *lo_out = mean - half;
    *hi_out = mean + half;
    return true;
}

CrossedVarianceResult fail_result(const std::string& status,
                                  const DecompositionOptions& options) {
    CrossedVarianceResult r;
    r.ok = false;
    r.status = status;
    r.reason = status;
    r.label = kCrossedVarianceLabel;
    r.synthetic = true;
    r.dataset_label = options.bindings.dataset_label.empty()
                          ? "MODEL:synthetic-balanced-fixture"
                          : options.bindings.dataset_label;
    r.confidence = options.confidence;
    return r;
}

bool valid_sha_field(const std::string& text) noexcept {
    return is_sha256_hex(text);
}

/* JSON emission matching cyber::json canonical serialization. */
std::string json_escape(std::string_view text) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(text.size() + 8);
    for (const char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xf]);
                    out.push_back(kHex[c & 0xf]);
                } else {
                    out.push_back(raw);
                }
                break;
        }
    }
    return out;
}

std::string jstr(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string jnum(double v) {
    if (!std::isfinite(v)) return "null";
    if (v == 0.0) v = 0.0;
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "null";
    return std::string(buf, res.ptr);
}

std::string jcount(std::uint64_t v) { return std::to_string(v); }

std::string jbool(bool v) { return v ? "true" : "false"; }

std::string term_json(const TermEstimate& t) {
    std::string out = "{";
    auto add = [&](const char* key, const std::string& val) {
        if (out.size() > 1) out += ',';
        out += jstr(key);
        out += ':';
        out += val;
    };
    add("term", jstr(t.term));
    add("ss", jnum(t.ss));
    add("df", jcount(t.df));
    add("ms", jnum(t.ms));
    add("variance_component_raw", jnum(t.variance_component_raw));
    add("variance_component", jnum(t.variance_component));
    add("variance_share", jnum(t.variance_share));
    add("variance_share_ci_lo", jnum(t.variance_share_ci_lo));
    add("variance_share_ci_hi", jnum(t.variance_share_ci_hi));
    add("eta_squared", jnum(t.eta_squared));
    add("partial_eta_squared", jnum(t.partial_eta_squared));
    add("valid", jbool(t.valid));
    out += '}';
    return out;
}

std::string bindings_json(const std::vector<FactorBinding>& bindings) {
    std::string out = "[";
    for (std::size_t i = 0; i < bindings.size(); ++i) {
        if (i != 0) out += ',';
        out += "{\"id\":";
        out += jstr(bindings[i].id);
        out += ",\"sha256\":";
        out += jstr(bindings[i].sha256);
        out += '}';
    }
    out += ']';
    return out;
}

std::string receipt_payload_json(const CrossedVarianceReceipt& r) {
    std::string out = "{";
    auto add = [&](const char* key, const std::string& val) {
        if (out.size() > 1) out += ',';
        out += jstr(key);
        out += ':';
        out += val;
    };
    add("schema", jstr(r.schema));
    add("experiment_id", jstr(r.experiment_id));
    add("label", jstr(r.label));
    add("synthetic", jbool(r.synthetic));
    add("dataset_label", jstr(r.dataset_label));
    add("status", jstr(r.status));
    add("reason", jstr(r.reason));
    add("verdict", jstr(r.verdict));
    add("interval_method", jstr(r.interval_method));
    add("n_observations", jcount(r.n_observations));
    add("n_models", jcount(r.n_models));
    add("n_harnesses", jcount(r.n_harnesses));
    add("n_tasks", jcount(r.n_tasks));
    add("n_replicates", jcount(r.n_replicates));
    add("confidence", jnum(r.confidence));
    add("grand_mean", jnum(r.grand_mean));
    add("grand_ci_lo", jnum(r.grand_ci_lo));
    add("grand_ci_hi", jnum(r.grand_ci_hi));
    add("dominant_term", jstr(r.dominant_term));
    add("dominant_variance_share", jnum(r.dominant_variance_share));
    add("model_share", jnum(r.model_share));
    add("harness_share", jnum(r.harness_share));
    add("task_share", jnum(r.task_share));
    add("model_x_harness_share", jnum(r.model_x_harness_share));
    add("residual_share", jnum(r.residual_share));
    std::string terms = "[";
    for (std::size_t i = 0; i < r.terms.size(); ++i) {
        if (i != 0) terms += ',';
        terms += term_json(r.terms[i]);
    }
    terms += ']';
    add("terms", terms);
    add("model_bindings", bindings_json(r.model_bindings));
    add("harness_bindings", bindings_json(r.harness_bindings));
    add("fixture_sha256", jstr(r.fixture_sha256));
    add("producer_plane", jstr(r.producer_plane));
    add("judge_plane", jstr(r.judge_plane));
    add("producer_agent_sha256", jstr(r.producer_agent_sha256));
    add("judge_agent_sha256", jstr(r.judge_agent_sha256));
    add("judge_identity_status", jstr(r.judge_identity_status));
    out += '}';
    return out;
}

std::string canonicalize_json(std::string_view text, bool* ok) {
    auto parsed = cyber::json::parse(text, 64);
    if (!parsed.ok) {
        if (ok != nullptr) *ok = false;
        return {};
    }
    std::string canon;
    if (!cyber::json::serialize(parsed.value, &canon)) {
        if (ok != nullptr) *ok = false;
        return {};
    }
    if (ok != nullptr) *ok = true;
    return canon;
}

} // namespace

bool is_sha256_hex(std::string_view text) noexcept {
    if (text.size() != 64) return false;
    for (const char c : text) {
        if (!is_hex_digit(c)) return false;
    }
    return true;
}

std::string observation_digest(const Observation& observation) {
    std::string payload = "CROSSED_OBS|v1|";
    framed(payload, "model_id", observation.model_id);
    framed(payload, "harness_id", observation.harness_id);
    framed(payload, "task_id", observation.task_id);
    framed(payload, "model_sha256", observation.model_sha256);
    framed(payload, "harness_sha256", observation.harness_sha256);
    framed(payload, "score", canonical_double(observation.score));
    return cyber::core::sha256_hex(payload);
}

IdentityCheck check_judge_independence(std::string_view producer_plane,
                                       std::string_view judge_plane,
                                       std::string_view producer_agent_sha256,
                                       std::string_view judge_agent_sha256) {
    IdentityCheck out;
    const bool pp = !producer_plane.empty();
    const bool jp = !judge_plane.empty();
    if (!pp && !jp) {
        out.ok = true;
        out.status = "NODATA:producer-judge-absent";
        out.reason = out.status;
        return out;
    }
    if (!pp) {
        out.ok = false;
        out.status = "NODATA:producer-plane-absent";
        out.reason = out.status;
        return out;
    }
    if (!jp) {
        out.ok = false;
        out.status = "NODATA:judge-plane-absent";
        out.reason = out.status;
        return out;
    }
    if (producer_plane == judge_plane) {
        out.ok = false;
        out.status = "RED:producer-is-judge";
        out.reason = std::string(out.status) + ":" + std::string(producer_plane);
        return out;
    }
    const bool pa = !producer_agent_sha256.empty();
    const bool ja = !judge_agent_sha256.empty();
    if (pa || ja) {
        if (!pa || !ja) {
            out.ok = false;
            out.status = "NODATA:judge-identity-incomplete";
            out.reason = out.status;
            return out;
        }
        if (!is_sha256_hex(producer_agent_sha256) ||
            !is_sha256_hex(judge_agent_sha256)) {
            out.ok = false;
            out.status = "RED:judge-identity-malformed";
            out.reason = out.status;
            return out;
        }
        if (producer_agent_sha256 == judge_agent_sha256) {
            out.ok = false;
            out.status = "RED:judge-producer-collision";
            out.reason = out.status;
            return out;
        }
    }
    out.ok = true;
    out.status = "VERIFIED:independent-planes";
    return out;
}

bool validate_sample_requirements(std::size_t models, std::size_t harnesses,
                                  std::size_t tasks, std::size_t replicates,
                                  std::size_t observations,
                                  const SampleRequirements& requirements,
                                  std::string* reason) {
    auto fail = [&](const char* why) {
        if (reason != nullptr) *reason = why;
        return false;
    };
    if (requirements.min_models < 2 || requirements.min_harnesses < 2 ||
        requirements.min_tasks < 2 || requirements.min_replicates < 2 ||
        requirements.min_observations < 1) {
        return fail("RED:sample-requirements-invalid");
    }
    if (models < requirements.min_models)
        return fail("NODATA:insufficient-model-levels");
    if (harnesses < requirements.min_harnesses)
        return fail("NODATA:insufficient-harness-levels");
    if (tasks < requirements.min_tasks)
        return fail("NODATA:insufficient-task-levels");
    if (replicates < requirements.min_replicates)
        return fail("NODATA:insufficient-replicates");
    if (observations < requirements.min_observations)
        return fail("NODATA:insufficient-observations");
    if (reason != nullptr) reason->clear();
    return true;
}

std::size_t required_replicates_for_mean_margin(double sd, double margin,
                                                double confidence) {
    if (!std::isfinite(sd) || sd < 0.0 || !std::isfinite(margin) ||
        !(margin > 0.0) ||
        !cyber::stats::detail::valid_confidence(confidence)) {
        return 0;
    }
    if (sd == 0.0) return 2;
    constexpr std::size_t kMinReplicates = 2;
    std::size_t n = kMinReplicates;
    for (int iter = 0; iter < 200; ++iter) {
        const double tcrit = cyber::stats::detail::student_t_quantile(
            1.0 - 0.5 * (1.0 - confidence),
            static_cast<double>(n - 1));
        if (!std::isfinite(tcrit)) return 0;
        const double half = tcrit * sd / std::sqrt(static_cast<double>(n));
        if (half <= margin) return n;
        if (n >= 1'000'000) return 0;
        ++n;
    }
    return 0;
}

ReplacementCheck check_model_replacement(const SlotClaim& prior,
                                         const RunEvidence& run,
                                         bool rerun_completed,
                                         const std::string& rerun_receipt_sha256) {
    ReplacementCheck out;
    auto fail = [&](const std::string& status) {
        out.ok = false;
        out.status = status;
        out.reason = status;
        return out;
    };
    if (prior.binding.provider_id.empty() ||
        prior.binding.model_id.empty() ||
        prior.binding.model_digest.empty() ||
        prior.binding.harness_binary_sha256.empty() ||
        prior.binding.config_sha256.empty()) {
        return fail("NODATA:model-binding-incomplete");
    }
    if (!valid_sha_field(prior.binding.harness_binary_sha256) ||
        !valid_sha_field(prior.binding.config_sha256)) {
        return fail("RED:binding-sha-malformed");
    }
    if (!prior.evidence_receipt_sha256.empty() &&
        !valid_sha_field(prior.evidence_receipt_sha256)) {
        return fail("RED:claim-receipt-malformed");
    }
    if (run.provider_id.empty() || run.model_id.empty() ||
        run.model_digest.empty() || run.harness_binary_sha256.empty() ||
        run.config_sha256.empty() || run.run_receipt_sha256.empty()) {
        return fail("NODATA:run-evidence-incomplete");
    }
    if (!valid_sha_field(run.harness_binary_sha256) ||
        !valid_sha_field(run.config_sha256) ||
        !valid_sha_field(run.run_receipt_sha256)) {
        return fail("RED:run-evidence-malformed");
    }

    const bool provider_diff = prior.binding.provider_id != run.provider_id;
    const bool model_diff = prior.binding.model_id != run.model_id;
    const bool digest_diff = prior.binding.model_digest != run.model_digest;
    const bool harness_diff =
        prior.binding.harness_binary_sha256 != run.harness_binary_sha256;
    const bool config_diff = prior.binding.config_sha256 != run.config_sha256;
    const bool matched =
        !provider_diff && !model_diff && !digest_diff && !harness_diff && !config_diff;
    out.model_swapped = provider_diff || model_diff || digest_diff;
    out.binding_matched = matched;
    if (matched) {
        out.ok = true;
        out.status = "VERIFIED:binding-match";
        out.reason.clear();
        out.effective_receipt_sha256 = !prior.evidence_receipt_sha256.empty()
                                           ? prior.evidence_receipt_sha256
                                           : run.run_receipt_sha256;
        return out;
    }

    if (!rerun_completed) {
        out.ok = false;
        out.status = "NODATA:model-replaced-unverified";
        out.reason = "recorded model/harness binding differs from run evidence";
        return out;
    }
    if (rerun_receipt_sha256.empty()) {
        return fail("NODATA:model-replaced-unverified");
    }
    if (!valid_sha_field(rerun_receipt_sha256)) {
        return fail("RED:rerun-receipt-malformed");
    }
    if (rerun_receipt_sha256 != run.run_receipt_sha256) {
        return fail("RED:rerun-receipt-mismatch");
    }
    out.ok = true;
    out.rerun_verified = true;
    out.status = "VERIFIED:rerun";
    out.reason.clear();
    out.effective_receipt_sha256 = rerun_receipt_sha256;
    return out;
}

CrossedVarianceResult decompose_crossed_variance(
    const std::vector<Observation>& observations,
    const DecompositionOptions& options) {
    if (!cyber::stats::detail::valid_confidence(options.confidence)) {
        return fail_result("RED:invalid-confidence", options);
    }
    if (options.bootstrap_samples == 0 || options.bootstrap_samples > 100000) {
        return fail_result("RED:invalid-bootstrap-samples", options);
    }

    const IdentityCheck jc = check_judge_independence(
        options.bindings.producer_plane, options.bindings.judge_plane,
        options.bindings.producer_agent_sha256,
        options.bindings.judge_agent_sha256);
    if (!jc.ok) {
        CrossedVarianceResult r = fail_result(jc.status, options);
        r.judge_identity_status = jc.status;
        return r;
    }

    if (observations.empty()) {
        return fail_result("NODATA:no-observations", options);
    }

    std::map<std::string, std::string> model_shas;
    std::map<std::string, std::string> harness_shas;
    std::set<std::string> task_ids;
    bool any_harness_sha = false;
    bool all_harness_sha = true;

    for (const Observation& obs : observations) {
        if (obs.model_id.empty() || obs.harness_id.empty() || obs.task_id.empty()) {
            return fail_result("NODATA:missing-factor-id", options);
        }
        if (!std::isfinite(obs.score)) {
            return fail_result("RED:non-finite-observation", options);
        }
        if (obs.model_sha256.empty()) {
            return fail_result("NODATA:model-digest-absent", options);
        }
        if (!is_sha256_hex(obs.model_sha256)) {
            return fail_result("RED:model-sha-malformed", options);
        }
        auto mit = model_shas.find(obs.model_id);
        if (mit == model_shas.end()) {
            model_shas.emplace(obs.model_id, obs.model_sha256);
        } else if (mit->second != obs.model_sha256) {
            return fail_result("RED:model-mapping-tampered", options);
        }
        if (!obs.harness_sha256.empty()) {
            if (!is_sha256_hex(obs.harness_sha256)) {
                return fail_result("RED:harness-sha-malformed", options);
            }
            any_harness_sha = true;
            auto hit = harness_shas.find(obs.harness_id);
            if (hit == harness_shas.end()) {
                harness_shas.emplace(obs.harness_id, obs.harness_sha256);
            } else if (hit->second != obs.harness_sha256) {
                return fail_result("RED:harness-mapping-tampered", options);
            }
        } else {
            all_harness_sha = false;
            harness_shas.emplace(obs.harness_id, "");
        }
        if (!obs.observation_sha256.empty()) {
            if (!is_sha256_hex(obs.observation_sha256)) {
                return fail_result("RED:observation-digest-malformed", options);
            }
            if (obs.observation_sha256 != observation_digest(obs)) {
                return fail_result("RED:observation-tampered", options);
            }
        }
        task_ids.insert(obs.task_id);
    }

    if (any_harness_sha && !all_harness_sha) {
        return fail_result("NODATA:harness-digest-absent", options);
    }
    if (!options.bindings.harnesses.empty()) {
        for (const FactorBinding& b : options.bindings.harnesses) {
            if (b.id.empty() || !is_sha256_hex(b.sha256)) {
                return fail_result("RED:binding-sha-malformed", options);
            }
        }
        if (harness_shas.size() != options.bindings.harnesses.size()) {
            return fail_result("RED:harness-mapping-tampered", options);
        }
        for (const FactorBinding& b : options.bindings.harnesses) {
            auto it = harness_shas.find(b.id);
            if (it == harness_shas.end() || it->second != b.sha256) {
                return fail_result("RED:harness-mapping-tampered", options);
            }
        }
    }
    if (!options.bindings.models.empty()) {
        for (const FactorBinding& b : options.bindings.models) {
            if (b.id.empty() || !is_sha256_hex(b.sha256)) {
                return fail_result("RED:binding-sha-malformed", options);
            }
        }
        if (model_shas.size() != options.bindings.models.size()) {
            return fail_result("RED:model-mapping-tampered", options);
        }
        for (const FactorBinding& b : options.bindings.models) {
            auto it = model_shas.find(b.id);
            if (it == model_shas.end() || it->second != b.sha256) {
                return fail_result("RED:model-mapping-tampered", options);
            }
        }
    }

    std::vector<Observation> sorted = observations;
    std::sort(sorted.begin(), sorted.end(),
              [](const Observation& a, const Observation& b) {
                  if (a.model_id != b.model_id) return a.model_id < b.model_id;
                  if (a.harness_id != b.harness_id) return a.harness_id < b.harness_id;
                  if (a.task_id != b.task_id) return a.task_id < b.task_id;
                  if (a.score != b.score) return a.score < b.score;
                  if (a.model_sha256 != b.model_sha256)
                      return a.model_sha256 < b.model_sha256;
                  if (a.harness_sha256 != b.harness_sha256)
                      return a.harness_sha256 < b.harness_sha256;
                  return a.observation_sha256 < b.observation_sha256;
              });

    std::vector<std::string> model_ids;
    std::vector<std::string> harness_ids;
    std::vector<std::string> tasks;
    model_ids.reserve(model_shas.size());
    for (const auto& kv : model_shas) model_ids.push_back(kv.first);
    harness_ids.reserve(harness_shas.size());
    for (const auto& kv : harness_shas) harness_ids.push_back(kv.first);
    tasks.assign(task_ids.begin(), task_ids.end());
    const std::size_t M = model_ids.size();
    const std::size_t H = harness_ids.size();
    const std::size_t T = tasks.size();
    const std::size_t N = sorted.size();

    auto idx_of = [](const std::vector<std::string>& v, const std::string& id) {
        return static_cast<std::size_t>(
            std::lower_bound(v.begin(), v.end(), id) - v.begin());
    };

    const SampleRequirements& req = options.requirements;
    if (req.min_models < 2 || req.min_harnesses < 2 || req.min_tasks < 2 ||
        req.min_replicates < 2 || req.min_observations < 1) {
        return fail_result("RED:sample-requirements-invalid", options);
    }
    if (M < req.min_models)
        return fail_result("NODATA:insufficient-model-levels", options);
    if (H < req.min_harnesses)
        return fail_result("NODATA:insufficient-harness-levels", options);
    if (T < req.min_tasks)
        return fail_result("NODATA:insufficient-task-levels", options);

    std::size_t cells = 0;
    if (!checked_mul(M, H, &cells) || !checked_mul(cells, T, &cells)) {
        return fail_result("RED:design-size-overflow", options);
    }
    std::vector<std::size_t> cell_count(cells, 0);
    for (const Observation& obs : sorted) {
        const std::size_t m = idx_of(model_ids, obs.model_id);
        const std::size_t h = idx_of(harness_ids, obs.harness_id);
        const std::size_t t = idx_of(tasks, obs.task_id);
        ++cell_count[(m * H + h) * T + t];
    }
    for (const std::size_t count : cell_count) {
        if (count == 0) return fail_result("NODATA:missing-cells", options);
    }
    const std::size_t R = cell_count.front();
    for (const std::size_t count : cell_count) {
        if (count != R) return fail_result("NODATA:unbalanced-design", options);
    }
    std::string req_reason;
    if (!validate_sample_requirements(M, H, T, R, N, req, &req_reason)) {
        return fail_result(req_reason, options);
    }

    std::string fixture_payload = "CROSSED_DESIGN|v1|";
    framed(fixture_payload, "models", std::to_string(M));
    framed(fixture_payload, "harnesses", std::to_string(H));
    framed(fixture_payload, "tasks", std::to_string(T));
    framed(fixture_payload, "replicates", std::to_string(R));
    for (const Observation& obs : sorted) {
        framed(fixture_payload, "model_id", obs.model_id);
        framed(fixture_payload, "harness_id", obs.harness_id);
        framed(fixture_payload, "task_id", obs.task_id);
        framed(fixture_payload, "model_sha256", obs.model_sha256);
        framed(fixture_payload, "harness_sha256", obs.harness_sha256);
        framed(fixture_payload, "score", canonical_double(obs.score));
    }
    const std::string fixture_sha = cyber::core::sha256_hex(fixture_payload);

    std::vector<double> grid(N, 0.0);
    std::vector<std::size_t> cell_used(cells, 0);
    for (const Observation& obs : sorted) {
        const std::size_t m = idx_of(model_ids, obs.model_id);
        const std::size_t h = idx_of(harness_ids, obs.harness_id);
        const std::size_t t = idx_of(tasks, obs.task_id);
        const std::size_t c = (m * H + h) * T + t;
        const std::size_t r = cell_used[c]++;
        grid[c * R + r] = obs.score;
    }

    const AnovaCore core = compute_anova_core(grid, M, H, T, R);
    if (!core.ok) {
        CrossedVarianceResult r = fail_result(core.reason, options);
        r.fixture_sha256 = fixture_sha;
        return r;
    }
    if (!(core.total_ss > 0.0) || !(core.total_variance > 0.0)) {
        CrossedVarianceResult r = fail_result("NODATA:zero-variance", options);
        r.fixture_sha256 = fixture_sha;
        r.judge_identity_status = jc.status;
        return r;
    }

    /* Parametric bootstrap over the clamped variance components. */
    std::array<std::vector<double>, kNumTerms> boot_shares;
    for (int i = 0; i < kNumTerms; ++i)
        boot_shares[i].reserve(options.bootstrap_samples);
    SplitMix64 rng(options.bootstrap_seed);
    std::array<double, kNumTerms> sigma{};
    for (int i = 0; i < kNumTerms; ++i) sigma[i] = std::sqrt(core.vc[i]);
    std::vector<double> sim(N, 0.0);
    for (std::uint32_t b = 0; b < options.bootstrap_samples; ++b) {
        std::vector<double> a(M, 0.0);
        std::vector<double> bb(H, 0.0);
        std::vector<double> c(T, 0.0);
        std::vector<double> d(M * H, 0.0);
        std::vector<double> e(M * T, 0.0);
        std::vector<double> f(H * T, 0.0);
        std::vector<double> g(M * H * T, 0.0);
        for (std::size_t m = 0; m < M; ++m) a[m] = rng.normal(sigma[kModel]);
        for (std::size_t h = 0; h < H; ++h) bb[h] = rng.normal(sigma[kHarness]);
        for (std::size_t t = 0; t < T; ++t) c[t] = rng.normal(sigma[kTask]);
        for (std::size_t m = 0; m < M; ++m)
            for (std::size_t h = 0; h < H; ++h)
                d[m * H + h] = rng.normal(sigma[kModelXHarness]);
        for (std::size_t m = 0; m < M; ++m)
            for (std::size_t t = 0; t < T; ++t)
                e[m * T + t] = rng.normal(sigma[kModelXTask]);
        for (std::size_t h = 0; h < H; ++h)
            for (std::size_t t = 0; t < T; ++t)
                f[h * T + t] = rng.normal(sigma[kHarnessXTask]);
        for (std::size_t m = 0; m < M; ++m)
            for (std::size_t h = 0; h < H; ++h)
                for (std::size_t t = 0; t < T; ++t)
                    g[(m * H + h) * T + t] =
                        rng.normal(sigma[kModelXHarnessXTask]);
        for (std::size_t m = 0; m < M; ++m) {
            for (std::size_t h = 0; h < H; ++h) {
                for (std::size_t t = 0; t < T; ++t) {
                    const std::size_t cell = (m * H + h) * T + t;
                    for (std::size_t r = 0; r < R; ++r) {
                        const double eps = rng.normal(sigma[kResidual]);
                        sim[cell * R + r] =
                            core.grand + a[m] + bb[h] + c[t] + d[m * H + h] +
                            e[m * T + t] + f[h * T + t] + g[cell] + eps;
                    }
                }
            }
        }
        const AnovaCore sim_core = compute_anova_core(sim, M, H, T, R);
        if (!sim_core.ok) {
            CrossedVarianceResult r = fail_result(sim_core.reason, options);
            r.fixture_sha256 = fixture_sha;
            return r;
        }
        for (int i = 0; i < kNumTerms; ++i)
            boot_shares[i].push_back(sim_core.share[i]);
    }
    const double alpha = 1.0 - options.confidence;
    const double p_lo = 0.5 * alpha;
    const double p_hi = 1.0 - 0.5 * alpha;

    CrossedVarianceResult result;
    result.ok = true;
    result.status = "MODEL:decomposition-computed";
    result.reason.clear();
    result.label = kCrossedVarianceLabel;
    result.synthetic = true;
    result.dataset_label = options.bindings.dataset_label.empty()
                               ? "MODEL:synthetic-balanced-fixture"
                               : options.bindings.dataset_label;
    result.fixture_sha256 = fixture_sha;
    result.interval_method = "MODEL:student_t_means+parametric_bootstrap_shares";
    result.n_observations = N;
    result.n_models = M;
    result.n_harnesses = H;
    result.n_tasks = T;
    result.n_replicates = R;
    result.residual_df = core.df[kResidual];
    result.confidence = options.confidence;
    result.grand_mean = core.grand;
    {
        std::vector<double> all = grid;
        double lo = kNaN, hi = kNaN;
        if (mean_and_ci(all, options.confidence, &result.grand_mean, &lo, &hi)) {
            result.grand_ci_lo = lo;
            result.grand_ci_hi = hi;
        } else {
            result.grand_mean = core.grand;
            result.grand_ci_lo = kNaN;
            result.grand_ci_hi = kNaN;
        }
    }
    result.judge_identity_checked =
        !options.bindings.producer_plane.empty() &&
        !options.bindings.judge_plane.empty();
    result.judge_identity_status = jc.status;

    for (const auto& kv : model_shas) {
        result.model_bindings.push_back(FactorBinding{kv.first, kv.second});
    }
    for (const auto& kv : harness_shas) {
        result.harness_bindings.push_back(FactorBinding{kv.first, kv.second});
    }

    result.terms.reserve(kNumTerms);
    for (int i = 0; i < kNumTerms; ++i) {
        TermEstimate t;
        t.term = kTermNames[i];
        t.ss = core.ss[i];
        t.df = core.df[i];
        t.ms = core.ms[i];
        t.variance_component_raw = core.vc_raw[i];
        t.variance_component = core.vc[i];
        t.variance_share = core.share[i];
        std::sort(boot_shares[i].begin(), boot_shares[i].end());
        t.variance_share_ci_lo = percentile_sorted(boot_shares[i], p_lo);
        t.variance_share_ci_hi = percentile_sorted(boot_shares[i], p_hi);
        t.eta_squared = core.total_ss > 0.0 ? core.ss[i] / core.total_ss : kNaN;
        if (i == kResidual) {
            t.partial_eta_squared = kNaN;
        } else {
            const double denom = core.ss[i] + core.ss[kResidual];
            t.partial_eta_squared = denom > 0.0 ? core.ss[i] / denom : kNaN;
        }
        t.valid = std::isfinite(t.ss) && std::isfinite(t.ms) &&
                  std::isfinite(t.variance_component) &&
                  std::isfinite(t.variance_share) &&
                  std::isfinite(t.variance_share_ci_lo) &&
                  std::isfinite(t.variance_share_ci_hi);
        result.terms.push_back(std::move(t));
    }

    int best = 0;
    for (int i = 1; i < kNumTerms; ++i) {
        if (result.terms[static_cast<std::size_t>(i)].variance_share >
            result.terms[static_cast<std::size_t>(best)].variance_share) {
            best = i;
        }
    }
    result.dominant_term = result.terms[static_cast<std::size_t>(best)].term;
    result.dominant_variance_share =
        result.terms[static_cast<std::size_t>(best)].variance_share;
    result.variance_total = core.total_variance;
    result.model_share = result.terms[kModel].variance_share;
    result.harness_share = result.terms[kHarness].variance_share;
    result.task_share = result.terms[kTask].variance_share;
    result.model_x_harness_share = result.terms[kModelXHarness].variance_share;
    result.residual_share = result.terms[kResidual].variance_share;

    auto fill_means = [&](std::vector<FactorMean>& out,
                          const std::vector<std::string>& ids,
                          const std::vector<std::string>& shas, int axis) {
        out.reserve(ids.size());
        for (std::size_t level = 0; level < ids.size(); ++level) {
            std::vector<double> vals;
            vals.reserve((axis == 0 ? H * T : (axis == 1 ? M * T : M * H)) * R);
            for (std::size_t m = 0; m < M; ++m) {
                for (std::size_t h = 0; h < H; ++h) {
                    for (std::size_t t = 0; t < T; ++t) {
                        const bool take =
                            (axis == 0 && m == level) ||
                            (axis == 1 && h == level) ||
                            (axis == 2 && t == level);
                        if (!take) continue;
                        const std::size_t c = (m * H + h) * T + t;
                        for (std::size_t r = 0; r < R; ++r)
                            vals.push_back(grid[c * R + r]);
                    }
                }
            }
            FactorMean fm;
            fm.id = ids[level];
            if (axis < 2 && level < shas.size()) fm.sha256 = shas[level];
            fm.n = vals.size();
            double lo = kNaN, hi = kNaN;
            if (mean_and_ci(vals, options.confidence, &fm.mean, &lo, &hi)) {
                fm.ci_lo = lo;
                fm.ci_hi = hi;
                fm.valid = true;
            }
            out.push_back(std::move(fm));
        }
    };
    std::vector<std::string> model_sha_vec;
    model_sha_vec.reserve(model_ids.size());
    for (const std::string& id : model_ids) model_sha_vec.push_back(model_shas[id]);
    std::vector<std::string> harness_sha_vec;
    harness_sha_vec.reserve(harness_ids.size());
    for (const std::string& id : harness_ids)
        harness_sha_vec.push_back(harness_shas[id]);
    fill_means(result.model_means, model_ids, model_sha_vec, 0);
    fill_means(result.harness_means, harness_ids, harness_sha_vec, 1);
    fill_means(result.task_means, tasks, {}, 2);
    return result;
}

CrossedVarianceReceipt make_crossed_variance_receipt(
    const CrossedVarianceResult& result,
    const DecompositionOptions& options,
    std::string experiment_id) {
    CrossedVarianceReceipt r;
    r.schema = kCrossedVarianceSchema;
    r.experiment_id = std::move(experiment_id);
    r.label = kCrossedVarianceLabel;
    r.synthetic = true;
    r.dataset_label = result.dataset_label;
    r.status = result.status;
    r.reason = result.reason;
    r.verdict = result.ok ? std::string("MODEL") : result.status;
    r.interval_method = result.interval_method;
    r.n_observations = result.n_observations;
    r.n_models = result.n_models;
    r.n_harnesses = result.n_harnesses;
    r.n_tasks = result.n_tasks;
    r.n_replicates = result.n_replicates;
    r.confidence = result.confidence;
    r.grand_mean = result.grand_mean;
    r.grand_ci_lo = result.grand_ci_lo;
    r.grand_ci_hi = result.grand_ci_hi;
    r.dominant_term = result.dominant_term;
    r.dominant_variance_share = result.dominant_variance_share;
    r.model_share = result.model_share;
    r.harness_share = result.harness_share;
    r.task_share = result.task_share;
    r.model_x_harness_share = result.model_x_harness_share;
    r.residual_share = result.residual_share;
    r.terms = result.terms;
    r.model_bindings = result.model_bindings;
    r.harness_bindings = result.harness_bindings;
    r.fixture_sha256 = result.fixture_sha256;
    r.producer_plane = options.bindings.producer_plane;
    r.judge_plane = options.bindings.judge_plane;
    r.producer_agent_sha256 = options.bindings.producer_agent_sha256;
    r.judge_agent_sha256 = options.bindings.judge_agent_sha256;
    r.judge_identity_status = result.judge_identity_status;
    seal_crossed_variance_receipt(r);
    return r;
}

void seal_crossed_variance_receipt(CrossedVarianceReceipt& receipt) {
    std::string payload = receipt_payload_json(receipt);
    bool canon_ok = false;
    std::string canon = canonicalize_json(payload, &canon_ok);
    if (canon_ok) payload = std::move(canon);
    receipt.payload_sha256 = cyber::core::sha256_hex(payload);
    receipt.receipt_sha256 = cyber::core::sha256_hex(
        std::string(kCrossedVarianceSchema) + "|" + receipt.payload_sha256 +
        "|" + payload);
}

std::string serialize_crossed_variance_receipt_json(
    const CrossedVarianceReceipt& receipt) {
    std::string payload = receipt_payload_json(receipt);
    if (payload.empty() || payload.back() != '}') return payload;
    std::string out = payload.substr(0, payload.size() - 1);
    out += ",\"payload_sha256\":";
    out += jstr(receipt.payload_sha256);
    out += ",\"receipt_sha256\":";
    out += jstr(receipt.receipt_sha256);
    out += '}';
    return out;
}

CrossedVarianceCheck verify_crossed_variance_receipt_json(
    std::string_view json) {
    auto fail = [](std::string reason) {
        return CrossedVarianceCheck{false, std::move(reason)};
    };
    const auto parsed = cyber::json::parse(json, 64);
    if (!parsed.ok) {
        return fail(std::string("RED:receipt-json-parse-error:") +
                    cyber::json::parse_error_name(parsed.error));
    }
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        return fail("RED:receipt-not-object");
    }
    std::string payload_sha;
    std::string receipt_sha;
    if (!cyber::json::read_string(root, "payload_sha256", &payload_sha) ||
        payload_sha.empty()) {
        return fail("NODATA:payload-sha-absent");
    }
    if (!cyber::json::read_string(root, "receipt_sha256", &receipt_sha) ||
        receipt_sha.empty()) {
        return fail("NODATA:receipt-sha-absent");
    }
    if (!is_sha256_hex(payload_sha)) return fail("RED:payload-sha-malformed");
    if (!is_sha256_hex(receipt_sha)) return fail("RED:receipt-sha-malformed");
    std::string schema;
    std::string label;
    std::string verdict;
    if (!cyber::json::read_string(root, "schema", &schema) || schema.empty())
        return fail("NODATA:schema-absent");
    if (schema != kCrossedVarianceSchema)
        return fail("RED:receipt-schema-unknown:" + schema);
    if (!cyber::json::read_string(root, "label", &label) || label.empty())
        return fail("NODATA:label-absent");
    if (label != kCrossedVarianceLabel)
        return fail("RED:receipt-label-not-model:" + label);
    if (!cyber::json::read_string(root, "verdict", &verdict) || verdict.empty())
        return fail("NODATA:verdict-absent");
    if (verdict == "GREEN" || verdict.rfind("GREEN:", 0) == 0)
        return fail("RED:green-verdict-forbidden");

    cyber::json::Value payload = root;
    std::vector<std::pair<std::string, cyber::json::Value>> kept;
    kept.reserve(payload.fields.size());
    for (auto& kv : payload.fields) {
        if (kv.first == "payload_sha256" || kv.first == "receipt_sha256")
            continue;
        kept.push_back(std::move(kv));
    }
    payload.fields = std::move(kept);
    std::string canon;
    if (!cyber::json::serialize(payload, &canon)) {
        return fail("RED:receipt-canonicalization-failed");
    }
    const std::string expect_payload = cyber::core::sha256_hex(canon);
    if (payload_sha != expect_payload) {
        return fail("RED:payload-sha-mismatch");
    }
    const std::string expect_receipt = cyber::core::sha256_hex(
        std::string(kCrossedVarianceSchema) + "|" + payload_sha + "|" + canon);
    if (receipt_sha != expect_receipt) {
        return fail("RED:receipt-sha-mismatch");
    }
    return CrossedVarianceCheck{true, {}};
}

} // namespace cyber::crossed
