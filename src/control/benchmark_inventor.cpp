// W22 - conjecture-to-benchmark invention loop.
// See include/cyber/benchmark_inventor.hpp for the contract.

#include "cyber/benchmark_inventor.hpp"

#include "cyber/core.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace cyber::cognitive {
namespace detail {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

double mean_of(const std::vector<double>& values) noexcept {
    if (values.empty()) return kNaN;
    double sum = 0.0;
    for (const double v : values) sum += v;
    return sum / static_cast<double>(values.size());
}

double sample_sd(const std::vector<double>& values) noexcept {
    if (values.size() < 2) return kNaN;
    const double mean = mean_of(values);
    double m2 = 0.0;
    for (const double v : values) {
        const double d = v - mean;
        m2 += d * d;
    }
    return std::sqrt(m2 / static_cast<double>(values.size() - 1));
}

std::string canonical_double(double value) {
    if (std::isnan(value)) return "nan";
    if (std::isinf(value)) return value > 0.0 ? "inf" : "-inf";
    char buffer[40];
    std::snprintf(buffer, sizeof buffer, "%.17g", value);
    return std::string(buffer);
}

// Negative absolute error: higher is better, 0 is a perfect prediction.
double score_of(PredictFn fn, const BenchmarkTrial& trial) noexcept {
    if (fn == nullptr) return kNaN;
    const double prediction = fn(trial);
    if (!std::isfinite(prediction)) return kNaN;
    return -std::abs(prediction - trial.label);
}

// Deterministic Fisher-Yates with a fixed SplitMix64 stream.  A rotation
// would preserve the monotone correlation of an ordered dataset and let a
// genuine candidate "win" on the null control; a shuffled permutation does
// not.
std::vector<std::size_t> permutation(std::size_t n, std::uint64_t seed) {
    std::vector<std::size_t> order(n);
    for (std::size_t i = 0; i < n; ++i) order[i] = i;
    std::uint64_t state = seed;
    auto next = [&state]() noexcept {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    };
    for (std::size_t i = n; i > 1; --i) {
        const std::size_t j = static_cast<std::size_t>(next() % i);
        std::swap(order[i - 1], order[j]);
    }
    return order;
}

std::vector<BenchmarkTrial> with_permuted_labels(
    const std::vector<BenchmarkTrial>& trials, std::uint64_t seed) {
    const std::vector<std::size_t> order = permutation(trials.size(), seed);
    std::vector<BenchmarkTrial> out = trials;
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i].label = trials[order[i]].label;
    }
    return out;
}

std::vector<BenchmarkTrial> with_permuted_distractors(
    const std::vector<BenchmarkTrial>& trials, std::uint64_t seed) {
    const std::vector<std::size_t> order = permutation(trials.size(), seed);
    std::vector<BenchmarkTrial> out = trials;
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i].distractor = trials[order[i]].distractor;
    }
    return out;
}

bool predictions_invariant(PredictFn fn,
                           const std::vector<BenchmarkTrial>& original,
                           const std::vector<BenchmarkTrial>& counterfactual,
                           double tolerance) noexcept {
    if (fn == nullptr || original.size() != counterfactual.size()) return false;
    for (std::size_t i = 0; i < original.size(); ++i) {
        const double a = fn(original[i]);
        const double b = fn(counterfactual[i]);
        if (!std::isfinite(a) || !std::isfinite(b)) return false;
        if (std::abs(a - b) > tolerance) return false;
    }
    return true;
}

double mean_score(PredictFn fn, const std::vector<BenchmarkTrial>& trials) noexcept {
    if (fn == nullptr || trials.empty()) return kNaN;
    double sum = 0.0;
    for (const BenchmarkTrial& trial : trials) sum += score_of(fn, trial);
    return sum / static_cast<double>(trials.size());
}

void populate_experiment(BenchmarkInventionReceipt& receipt,
                         const InventedBenchmarkSpec& spec);

void seal(BenchmarkInventionReceipt& receipt, const InventedBenchmarkSpec& spec) {
    std::string claim;
    claim.reserve(320);
    claim += "W22|";
    claim += spec.discovery_id;
    claim += '|';
    claim += spec.claim_class;
    claim += "|mde=";
    claim += canonical_double(spec.preregistered_mde);
    claim += "|power=";
    claim += canonical_double(spec.preregistered_power);
    claim += "|n=";
    claim += std::to_string(spec.preregistered_n);
    claim += "|kill=";
    claim += spec.kill_line_expr;
    claim += "|prereg=";
    claim += receipt.preregistration_sha256;
    claim += "|null=";
    claim += canonical_double(receipt.null_effect.mean);
    claim += ',';
    claim += canonical_double(receipt.null_effect.upper);
    claim += ',';
    claim += std::to_string(receipt.null_effect.n);
    claim += "|effect=";
    claim += canonical_double(receipt.observed_effect);
    claim += "|e=";
    claim += canonical_double(receipt.e_value);
    claim += "|controls=";
    claim += receipt.negative_controls_passed ? '1' : '0';
    claim += receipt.distractor_resistance_ok ? '1' : '0';
    claim += receipt.beats_control_by_mde ? '1' : '0';
    claim += "|ablations=";
    for (const AblationResult& ablation : receipt.ablations) {
        claim += ablation.id;
        claim += ':';
        claim += canonical_double(ablation.effect);
        claim += ':';
        claim += canonical_double(ablation.interval.lower);
        claim += ',';
        claim += canonical_double(ablation.interval.upper);
        claim += ',';
        claim += std::to_string(ablation.interval.n);
        claim += ':';
        claim += ablation.verdict;
        claim += ';';
    }
    claim += "|stability=";
    claim += receipt.stability_gate_preregistered ? '1' : '0';
    claim += receipt.stability_gate_passed ? '1' : '0';
    claim += '|';
    claim += receipt.post_hoc_observation;
    claim += '|';
    claim += receipt.verdict;
    claim += '|';
    claim += receipt.rejection_reason;
    receipt.receipt_sha256 = cyber::core::sha256_hex(claim);
    populate_experiment(receipt, spec);
}

void reject(BenchmarkInventionReceipt& receipt, const InventedBenchmarkSpec& spec,
            std::string verdict, std::string reason) {
    receipt.verdict          = std::move(verdict);
    receipt.rejection_reason = std::move(reason);
    seal(receipt, spec);
}

// Canonical, delimiter-safe serialization of a pre-registration.  Strings are
// length-prefixed so a value containing '|' cannot alias a different design.
std::string canonical_preregistration(const Preregistration& p) {
    auto field = [](std::string& out, std::string_view key, std::string_view value) {
        out += key;
        out += '=';
        out += std::to_string(value.size());
        out += ':';
        out += value;
        out += ';';
    };
    std::string out = "PREREG|";
    field(out, "hypothesis", p.hypothesis);
    field(out, "metric", p.metric);
    field(out, "rule", p.decision_rule);
    out += "mde=";
    out += canonical_double(p.mde);
    out += ";power=";
    out += canonical_double(p.power);
    out += ";n=";
    out += std::to_string(p.n);
    out += ";seeds=";
    for (std::size_t i = 0; i < p.seeds.size(); ++i) {
        if (i != 0) out += ',';
        out += std::to_string(p.seeds[i]);
    }
    out += ';';
    field(out, "baseline", p.baseline);
    out += "ablations=";
    for (std::size_t i = 0; i < p.ablations.size(); ++i) {
        if (i != 0) out += ',';
        out += std::to_string(p.ablations[i].size());
        out += ':';
        out += p.ablations[i];
    }
    out += ';';
    field(out, "kill", p.kill_line);
    field(out, "retire", p.retire_condition);
    return out;
}

bool same_kill_line(const KillLine& a, const KillLine& b) noexcept {
    return a.metric == b.metric && a.op == b.op && a.threshold == b.threshold;
}

// The implicit design behind a legacy spec that carries no typed
// Preregistration.  It is still binding: the numeric design and the kill line
// are hashed, and the counterfactual seeds are the ones the harness uses.
Preregistration implicit_preregistration(const InventedBenchmarkSpec& spec) {
    Preregistration p;
    p.hypothesis      = spec.discovery_id;
    p.metric          = "paired score difference (candidate - matched control)";
    p.decision_rule   = "seal iff effect >= MDE, kill line not triggered and e >= 1/alpha";
    p.mde             = spec.preregistered_mde;
    p.power           = spec.preregistered_power;
    p.n               = spec.preregistered_n;
    p.seeds           = {0x5EED'22ULL, 0xD157'22ULL};
    p.baseline        = spec.matched_control_desc;
    p.kill_line       = spec.kill_line_expr;
    p.retire_condition = "retire when the kill line triggers on two independent holdouts";
    return p;
}

void populate_experiment(BenchmarkInventionReceipt& receipt,
                         const InventedBenchmarkSpec& spec) {
    using cyber::experiment::ExperimentAblation;
    using cyber::experiment::ExperimentReceipt;
    using cyber::experiment::ExperimentVerdict;

    ExperimentReceipt& e = receipt.experiment;
    const Preregistration p = spec.preregistration.has_value()
                                  ? *spec.preregistration
                                  : implicit_preregistration(spec);
    e.experiment_id = spec.discovery_id.empty() ? "benchmark-inventor"
                                                : "benchmark:" + spec.discovery_id;
    e.hypothesis = p.hypothesis.empty() ? "NODATA:hypothesis-absent" : p.hypothesis;
    e.metric = p.metric.empty() ? "NODATA:metric-absent" : p.metric;
    e.direction = "maximize";
    e.decision_rule =
        p.decision_rule.empty() ? "NODATA:decision-rule-absent" : p.decision_rule;
    e.baseline_id =
        p.baseline.empty() ? "NODATA:matched-control-absent" : p.baseline;
    e.seeds = p.seeds;
    if (e.seeds.empty()) e.seeds_nodata = "NODATA:no-seeds-registered";
    e.kill_line = p.kill_line.empty() ? "NODATA:no-kill-line-registered" : p.kill_line;
    e.retire_condition = p.retire_condition.empty()
                             ? "NODATA:no-retire-condition-registered"
                             : p.retire_condition;

    e.ablations.clear();
    for (const std::string& id : p.ablations) {
        ExperimentAblation a;
        a.id = id;
        bool found = false;
        for (const AblationResult& measured : receipt.ablations) {
            if (measured.id != id) continue;
            a.effect = measured.effect;
            a.verdict = measured.verdict;
            found = true;
            break;
        }
        if (!found) {
            a.verdict = "NODATA:ablation-not-run";
        }
        e.ablations.push_back(std::move(a));
    }
    if (p.ablations.empty()) {
        e.ablations_nodata = "NODATA:no-ablations-preregistered";
    }

    if (receipt.verdict == "BENCHMARK_SEALED") {
        e.verdict = ExperimentVerdict::Held;
    } else if (receipt.verdict.rfind("KILLED", 0) == 0) {
        e.verdict = ExperimentVerdict::Killed;
    } else if (receipt.verdict.rfind("RED:", 0) == 0 ||
               receipt.verdict.rfind("HELD:", 0) == 0) {
        e.verdict = ExperimentVerdict::Rejected;
    } else {
        e.verdict = ExperimentVerdict::NoData;
    }
    e.verdict_reason =
        receipt.rejection_reason.empty() ? receipt.verdict : receipt.rejection_reason;

    e.evidence_refs.clear();
    if (!receipt.receipt_sha256.empty()) {
        e.evidence_refs.push_back("w22_receipt_sha256:" + receipt.receipt_sha256);
    }
    if (!receipt.preregistration_sha256.empty()) {
        e.evidence_refs.push_back(
            "preregistration_sha256:" + receipt.preregistration_sha256);
    }
    e.evidence_refs.push_back("observed_effect:" + canonical_double(receipt.observed_effect));
    e.evidence_refs.push_back("e_value:" + canonical_double(receipt.e_value));

    cyber::experiment::seal_experiment_receipt(e);
}

// The typed vocabulary of executable ablations.  A name outside it is not
// guessed at: it becomes a NODATA record in the receipt.
enum class AblationKind : std::uint8_t {
    Unknown = 0,
    DistractorZeroed,
    FeaturesZeroed,
    LabelsPermuted,
    CandidateAsControl,
};

AblationKind ablation_kind(std::string_view id) noexcept {
    if (id == "no-distractor-channel" || id == "distractor-zeroed" ||
        id == "distractor-removed" || id == "features-only") {
        return AblationKind::DistractorZeroed;
    }
    if (id == "no-features" || id == "features-zeroed" || id == "features-removed") {
        return AblationKind::FeaturesZeroed;
    }
    if (id == "label-permuted" || id == "null-labels" || id == "label-shuffled") {
        return AblationKind::LabelsPermuted;
    }
    if (id == "control-only" || id == "candidate-as-control" || id == "candidate-control") {
        return AblationKind::CandidateAsControl;
    }
    return AblationKind::Unknown;
}

std::vector<BenchmarkTrial> with_zeroed_distractors(
    const std::vector<BenchmarkTrial>& trials) {
    std::vector<BenchmarkTrial> out = trials;
    for (BenchmarkTrial& trial : out) trial.distractor = 0.0;
    return out;
}

std::vector<BenchmarkTrial> with_zeroed_features(
    const std::vector<BenchmarkTrial>& trials) {
    std::vector<BenchmarkTrial> out = trials;
    for (BenchmarkTrial& trial : out) {
        for (double& feature : trial.features) feature = 0.0;
    }
    return out;
}

std::string cpp_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            default:   out += c; break;
        }
    }
    return out;
}

} // namespace detail

const char* claim_class_name(ClaimClass claim_class) noexcept {
    switch (claim_class) {
        case ClaimClass::ProvedRestricted:  return "PROVED_RESTRICTED";
        case ClaimClass::MeasuredCandidate: return "MEASURED_CANDIDATE";
        case ClaimClass::Model:             return "MODEL";
    }
    return "MODEL";
}

std::optional<ClaimClass> parse_claim_class(std::string_view text) noexcept {
    if (text == "PROVED_RESTRICTED") return ClaimClass::ProvedRestricted;
    if (text == "MEASURED_CANDIDATE") return ClaimClass::MeasuredCandidate;
    if (text == "MODEL") return ClaimClass::Model;
    return std::nullopt;
}

SeedSummary summarize_seeds(const std::vector<double>& effects) noexcept {
    SeedSummary out;
    out.n = effects.size();
    if (effects.empty()) return out;
    for (const double v : effects) {
        if (!std::isfinite(v)) return out; // one bad seed poisons the summary
    }
    out.mean = detail::mean_of(effects);
    if (effects.size() < 2) return out; // mean only; no interval from one seed
    out.sd = detail::sample_sd(effects);
    const double half = 1.96 * out.sd / std::sqrt(static_cast<double>(effects.size()));
    out.lower = out.mean - half;
    out.upper = out.mean + half;
    out.valid = std::isfinite(out.lower) && std::isfinite(out.upper);
    return out;
}

bool interval_excludes_zero(const SeedSummary& summary) noexcept {
    if (!summary.valid) return false;
    return summary.lower > 0.0 || summary.upper < 0.0;
}

StabilityRule parse_stability_rule(std::string_view decision_rule) noexcept {
    std::string lower;
    lower.reserve(decision_rule.size());
    for (const char c : decision_rule) {
        lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    // Negated forms first: "does not include zero" contains "include zero".
    if (lower.find("interval excludes zero") != std::string::npos ||
        lower.find("interval must exclude zero") != std::string::npos ||
        lower.find("interval does not include zero") != std::string::npos ||
        lower.find("interval must not include zero") != std::string::npos) {
        return StabilityRule::ExcludesZero;
    }
    if (lower.find("interval includes zero") != std::string::npos ||
        lower.find("interval must include zero") != std::string::npos) {
        return StabilityRule::IncludesZero;
    }
    return StabilityRule::None;
}

std::optional<KillLine> parse_kill_line(std::string_view expr) {
    // Trim ASCII whitespace.
    std::size_t begin = 0;
    std::size_t end   = expr.size();
    while (begin < end && (expr[begin] == ' ' || expr[begin] == '\t')) ++begin;
    while (end > begin && (expr[end - 1] == ' ' || expr[end - 1] == '\t')) --end;
    expr = expr.substr(begin, end - begin);
    if (expr.empty()) return std::nullopt;

    std::size_t pos = 0;
    while (pos < expr.size() && expr[pos] != '<' && expr[pos] != '>' &&
           expr[pos] != ' ') {
        ++pos;
    }
    const std::string metric_text(expr.substr(0, pos));
    while (pos < expr.size() && expr[pos] == ' ') ++pos;

    KillLine line;
    if (metric_text == "effect") {
        line.metric = KillMetric::Effect;
    } else if (metric_text == "e_value" || metric_text == "evalue" ||
               metric_text == "e-value") {
        line.metric = KillMetric::EValue;
    } else {
        return std::nullopt;
    }

    if (pos + 1 < expr.size() && expr[pos] == '<' && expr[pos + 1] == '=') {
        line.op = KillOp::Le;
        pos += 2;
    } else if (pos + 1 < expr.size() && expr[pos] == '>' && expr[pos + 1] == '=') {
        line.op = KillOp::Ge;
        pos += 2;
    } else if (pos < expr.size() && expr[pos] == '<') {
        line.op = KillOp::Lt;
        pos += 1;
    } else if (pos < expr.size() && expr[pos] == '>') {
        line.op = KillOp::Gt;
        pos += 1;
    } else {
        return std::nullopt;
    }

    while (pos < expr.size() && expr[pos] == ' ') ++pos;
    if (pos >= expr.size()) return std::nullopt;
    const std::string number_text(expr.substr(pos));
    char* parse_end = nullptr;
    const double threshold = std::strtod(number_text.c_str(), &parse_end);
    if (parse_end == nullptr || *parse_end != '\0' || !std::isfinite(threshold)) {
        return std::nullopt;
    }
    line.threshold = threshold;
    return line;
}

bool kill_line_triggered(const KillLine& line, double effect, double e_value) noexcept {
    const double value = line.metric == KillMetric::Effect ? effect : e_value;
    if (!std::isfinite(value)) return false; // typed absence is not a kill
    switch (line.op) {
        case KillOp::Lt: return value < line.threshold;
        case KillOp::Le: return value <= line.threshold;
        case KillOp::Gt: return value > line.threshold;
        case KillOp::Ge: return value >= line.threshold;
    }
    return false;
}

std::string preregistration_digest(const Preregistration& prereg) {
    return cyber::core::sha256_hex(detail::canonical_preregistration(prereg));
}

bool preregistration_matches(const Preregistration& prereg,
                             const BenchmarkInventionReceipt& receipt) {
    if (receipt.preregistration_sha256.empty()) return false;
    return receipt.preregistration_sha256 ==
           cyber::core::sha256_hex(detail::canonical_preregistration(prereg));
}

BenchmarkInventionReceipt invent_and_seal(const InventedBenchmarkSpec& spec,
                                          const BenchmarkDataset& data,
                                          const BenchmarkCandidate& candidate,
                                          const BenchmarkInventionPolicy& policy) {
    BenchmarkInventionReceipt receipt;
    if (candidate.predict == nullptr || candidate.matched_control == nullptr) {
        detail::reject(receipt, spec, "NODATA:missing-predictor",
                       "NODATA:missing-predictor");
        return receipt;
    }
    if (!parse_claim_class(spec.claim_class)) {
        detail::reject(receipt, spec, "NODATA:claim-class", "NODATA:claim-class");
        return receipt;
    }
    if (!std::isfinite(spec.preregistered_mde) || spec.preregistered_mde <= 0.0) {
        detail::reject(receipt, spec, "NODATA:invalid-mde", "NODATA:invalid-mde");
        return receipt;
    }
    if (!(spec.preregistered_power > 0.0 && spec.preregistered_power < 1.0)) {
        detail::reject(receipt, spec, "NODATA:invalid-power", "NODATA:invalid-power");
        return receipt;
    }
    if (spec.preregistered_n < 2) {
        detail::reject(receipt, spec, "NODATA:invalid-n", "NODATA:invalid-n");
        return receipt;
    }
    if (!(policy.alpha > 0.0 && policy.alpha < 0.5)) {
        detail::reject(receipt, spec, "NODATA:invalid-alpha", "NODATA:invalid-alpha");
        return receipt;
    }
    const std::optional<KillLine> kill_line = parse_kill_line(spec.kill_line_expr);
    if (!kill_line) {
        detail::reject(receipt, spec, "NODATA:kill-line-unparsed",
                       "NODATA:kill-line-unparsed");
        return receipt;
    }

    // --- pre-registration: validated and hashed BEFORE any result --------
    const Preregistration prereg = spec.preregistration.has_value()
                                       ? *spec.preregistration
                                       : detail::implicit_preregistration(spec);
    if (spec.preregistration.has_value()) {
        if (prereg.hypothesis.empty() || prereg.metric.empty() ||
            prereg.decision_rule.empty() || prereg.baseline.empty() ||
            prereg.retire_condition.empty() || prereg.seeds.size() < 2) {
            detail::reject(receipt, spec, "RED:preregistration-incomplete",
                           "RED:preregistration-incomplete");
            return receipt;
        }
        const std::optional<KillLine> prereg_kill = parse_kill_line(prereg.kill_line);
        const bool numeric_agrees =
            prereg.mde == spec.preregistered_mde && prereg.power == spec.preregistered_power &&
            prereg.n == spec.preregistered_n;
        if (!prereg_kill || !numeric_agrees ||
            !detail::same_kill_line(*prereg_kill, *kill_line) ||
            prereg.kill_line != spec.kill_line_expr) {
            // The typed design and the executable card disagree: someone edited
            // one of them after the other was fixed.  Never silently pick one.
            detail::reject(receipt, spec, "RED:preregistration-drift",
                           "RED:preregistration-drift");
            return receipt;
        }
    }
    receipt.preregistration_sha256 =
        cyber::core::sha256_hex(detail::canonical_preregistration(prereg));

    if (data.calibration.empty()) {
        detail::reject(receipt, spec, "NODATA:no-calibration", "NODATA:no-calibration");
        return receipt;
    }
    const std::size_t n = spec.preregistered_n;
    if (data.holdout.size() < n) {
        detail::reject(receipt, spec, "NODATA:insufficient-n", "NODATA:insufficient-n");
        return receipt;
    }
    const std::vector<BenchmarkTrial> holdout(data.holdout.begin(),
                                             data.holdout.begin() +
                                                 static_cast<std::ptrdiff_t>(n));

    // --- holdout effect, power and evidence ------------------------------
    std::vector<double> diffs(n, kNoBenchmarkMeasurement);
    double effect_sum = 0.0;
    bool   effect_finite = true;
    for (std::size_t i = 0; i < n; ++i) {
        const double c = detail::score_of(candidate.predict, holdout[i]);
        const double b = detail::score_of(candidate.matched_control, holdout[i]);
        if (!std::isfinite(c) || !std::isfinite(b)) {
            effect_finite = false;
            break;
        }
        diffs[i] = c - b;
        effect_sum += diffs[i];
    }
    if (!effect_finite) {
        detail::reject(receipt, spec, "NODATA:non-finite-prediction",
                       "NODATA:non-finite-prediction");
        return receipt;
    }
    receipt.observed_effect = effect_sum / static_cast<double>(n);
    receipt.beats_control_by_mde =
        receipt.observed_effect >= spec.preregistered_mde;

    // --- counterfactual controls ---------------------------------------
    const std::uint64_t label_seed      = prereg.seeds[0];
    const std::uint64_t distractor_seed = prereg.seeds[1];
    const std::vector<BenchmarkTrial> rotated_labels =
        detail::with_permuted_labels(holdout, label_seed);
    const std::vector<BenchmarkTrial> swapped_distractors =
        detail::with_permuted_distractors(holdout, distractor_seed);

    const bool label_ignored = detail::predictions_invariant(
        candidate.predict, holdout, rotated_labels, policy.invariance_tolerance);
    receipt.distractor_resistance_ok = detail::predictions_invariant(
        candidate.predict, holdout, swapped_distractors, policy.invariance_tolerance);

    // Null dataset: the effect on permuted labels.  A benchmark is unsound
    // when the null reproduces the win.  Two admissible ways to pass:
    //   - the candidate does not beat the control on the null at all
    //     (null_effect < MDE), or
    //   - the real win exceeds the null win by the pre-registered MDE, i.e.
    //     the effect is attributable to the signal rather than to the
    //     candidate merely being better centred/scaled than the control.
    // The second clause is needed because a well-calibrated candidate can
    // legitimately beat a mis-scaled control on random labels; the first
    // alone would reject every honest benchmark with a weak control.
    // Same design, several seeds: seeds[0] is the primary label rotation and
    // every seed after seeds[1] repeats it.  The summary's mean decides the
    // control; its interval is reported in the receipt, not used as a gate.
    auto null_effect_for = [&](std::uint64_t seed) -> double {
        const std::vector<BenchmarkTrial> permuted =
            detail::with_permuted_labels(holdout, seed);
        double sum = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double c = detail::score_of(candidate.predict, permuted[i]);
            const double b = detail::score_of(candidate.matched_control, permuted[i]);
            if (!std::isfinite(c) || !std::isfinite(b)) return kNoBenchmarkMeasurement;
            sum += c - b;
        }
        return sum / static_cast<double>(n);
    };
    std::vector<double> null_effects{null_effect_for(label_seed)};
    for (std::size_t i = 2; i < prereg.seeds.size(); ++i) {
        null_effects.push_back(null_effect_for(prereg.seeds[i]));
    }
    receipt.null_effect = summarize_seeds(null_effects);
    const double null_effect = receipt.null_effect.mean;
    const bool null_control_passed =
        std::isfinite(null_effect) &&
        (null_effect < spec.preregistered_mde ||
         (receipt.observed_effect - null_effect) >= spec.preregistered_mde);
    receipt.negative_controls_passed = label_ignored && null_control_passed;

    // --- pre-registered ablations ---------------------------------------
    // Each named ablation removes one channel or component and is scored on
    // the same holdout, one delta per pre-registered seed.  The verdict uses
    // the pre-registered MDE.  A name we cannot execute, or an ablation whose
    // predictions are non-finite, is a NODATA record - never an omission.
    for (const std::string& id : prereg.ablations) {
        AblationResult result;
        result.id = id;
        const detail::AblationKind kind = detail::ablation_kind(id);
        if (kind == detail::AblationKind::Unknown) {
            result.verdict = "NODATA:ablation-unknown";
            receipt.ablations.push_back(std::move(result));
            continue;
        }
        std::vector<double> deltas;
        deltas.reserve(prereg.seeds.size());
        bool finite = true;
        for (const std::uint64_t seed : prereg.seeds) {
            std::vector<BenchmarkTrial> ablated;
            PredictFn ablated_predict = candidate.predict;
            switch (kind) {
                case detail::AblationKind::DistractorZeroed:
                    ablated = detail::with_zeroed_distractors(holdout);
                    break;
                case detail::AblationKind::FeaturesZeroed:
                    ablated = detail::with_zeroed_features(holdout);
                    break;
                case detail::AblationKind::LabelsPermuted:
                    ablated = detail::with_permuted_labels(holdout, seed);
                    break;
                case detail::AblationKind::CandidateAsControl:
                    ablated = holdout;
                    ablated_predict = candidate.matched_control;
                    break;
                case detail::AblationKind::Unknown:
                    break;
            }
            double sum = 0.0;
            for (std::size_t i = 0; i < n; ++i) {
                const double c = detail::score_of(ablated_predict, ablated[i]);
                const double b = detail::score_of(candidate.matched_control, ablated[i]);
                if (!std::isfinite(c) || !std::isfinite(b)) {
                    finite = false;
                    break;
                }
                sum += c - b;
            }
            if (!finite) break;
            deltas.push_back(sum / static_cast<double>(n) - receipt.observed_effect);
        }
        if (!finite) {
            result.verdict = "NODATA:non-finite-prediction";
        } else {
            result.effect = detail::mean_of(deltas);
            result.interval = summarize_seeds(deltas);
            if (result.effect >= spec.preregistered_mde) {
                result.verdict = "DROPPED";
            } else if (result.effect <= -spec.preregistered_mde) {
                result.verdict = "KEPT";
            } else {
                result.verdict = "REJECTED";
            }
        }
        receipt.ablations.push_back(std::move(result));
    }

    // --- multi-seed stability: a gate only when pre-registered ----------
    // The interval is always reported.  It becomes binding only if the sealed
    // decision rule asks for it; otherwise an excluding interval is proposed
    // in the receipt, never silently enforced.
    const StabilityRule stability_rule = parse_stability_rule(prereg.decision_rule);
    const bool excludes_zero = interval_excludes_zero(receipt.null_effect);
    const bool includes_zero =
        receipt.null_effect.valid && receipt.null_effect.lower <= 0.0 &&
        receipt.null_effect.upper >= 0.0;
    receipt.stability_gate_passed = true;
    if (stability_rule == StabilityRule::ExcludesZero) {
        receipt.stability_gate_preregistered = true;
        receipt.stability_gate_passed = excludes_zero;
    } else if (stability_rule == StabilityRule::IncludesZero) {
        receipt.stability_gate_preregistered = true;
        receipt.stability_gate_passed = includes_zero;
    } else if (excludes_zero) {
        receipt.post_hoc_observation =
            "multi-seed interval excludes zero; a stability gate was not "
            "pre-registered, so it is proposed here and not applied";
    }

    // E-value: sigma is calibrated on the calibration split only.
    {
        std::vector<double> calibration_diffs;
        calibration_diffs.reserve(data.calibration.size());
        bool finite = true;
        for (const BenchmarkTrial& trial : data.calibration) {
            const double c = detail::score_of(candidate.predict, trial);
            const double b = detail::score_of(candidate.matched_control, trial);
            if (!std::isfinite(c) || !std::isfinite(b)) {
                finite = false;
                break;
            }
            calibration_diffs.push_back(c - b);
        }
        const double sigma = finite ? detail::sample_sd(calibration_diffs) : kNoBenchmarkMeasurement;
        if (std::isfinite(sigma) && sigma > 0.0) {
            receipt.e_value =
                cyber::stats::e_value_mean(diffs.data(), n, 0.0, sigma).value;
        } else {
            receipt.e_value = kNoBenchmarkMeasurement;
        }
    }

    // --- control calibration (optional strawman check) -------------------
    bool control_calibrated = true;
    if (policy.require_control_beats_null) {
        double null_constant = 0.0;
        for (const BenchmarkTrial& trial : data.calibration) null_constant += trial.label;
        null_constant /= static_cast<double>(data.calibration.size());
        const double control_score = detail::mean_score(candidate.matched_control,
                                                       data.calibration);
        double null_score = 0.0;
        for (const BenchmarkTrial& trial : data.calibration) {
            null_score += -std::abs(null_constant - trial.label);
        }
        null_score /= static_cast<double>(data.calibration.size());
        control_calibrated = control_score > null_score;
    }

    // --- post-hoc pre-registration check --------------------------------
    // Re-derive the design from the spec now that the result is known.  A
    // mismatch means the design was mutated between the hash and the verdict.
    const std::string rederived =
        cyber::core::sha256_hex(detail::canonical_preregistration(prereg));
    if (rederived != receipt.preregistration_sha256) {
        detail::reject(receipt, spec, "RED:preregistration-drift",
                       "RED:preregistration-drift");
        return receipt;
    }
    receipt.preregistration_checked = true;

    // --- verdict --------------------------------------------------------
    if (!receipt.distractor_resistance_ok) {
        detail::reject(receipt, spec, "RED:distractor-leak", "RED:distractor-leak");
        return receipt;
    }
    if (!control_calibrated) {
        detail::reject(receipt, spec, "RED:control-failed", "RED:control-failed");
        return receipt;
    }
    if (!receipt.negative_controls_passed) {
        detail::reject(receipt, spec, "HELD:GOODHART_OVERFIT", "HELD:GOODHART_OVERFIT");
        return receipt;
    }
    if (kill_line_triggered(*kill_line, receipt.observed_effect, receipt.e_value) ||
        !receipt.beats_control_by_mde) {
        detail::reject(receipt, spec, "KILLED_AT_LINE", "KILLED_AT_LINE");
        return receipt;
    }
    if (receipt.stability_gate_preregistered && !receipt.stability_gate_passed) {
        // Pre-registered but not met: a kill, never a quiet pass.
        detail::reject(receipt, spec, "KILLED_AT_LINE", "KILLED_AT_LINE:stability-gate");
        return receipt;
    }
    const double achieved_mde = cyber::stats::mde_paired(
        n, detail::sample_sd(diffs), policy.alpha, spec.preregistered_power);
    if (!std::isfinite(achieved_mde)) {
        detail::reject(receipt, spec, "NODATA:power-undefined", "NODATA:power-undefined");
        return receipt;
    }
    if (achieved_mde > spec.preregistered_mde) {
        detail::reject(receipt, spec, "NODATA:underpowered", "NODATA:underpowered");
        return receipt;
    }
    if (!(receipt.e_value >= 1.0 / policy.alpha)) {
        detail::reject(receipt, spec, "KILLED_AT_LINE", "KILLED_AT_LINE:e-value-insufficient");
        return receipt;
    }
    receipt.verdict = "BENCHMARK_SEALED";
    detail::seal(receipt, spec);
    const cyber::experiment::ExperimentValidation exp_check =
        cyber::experiment::validate_experiment_receipt(receipt.experiment);
    if (!exp_check.ok) {
        detail::reject(receipt, spec, "RED:experiment-receipt-invalid",
                       "RED:experiment-receipt-invalid:" + exp_check.reason);
        return receipt;
    }
    return receipt;
}

std::string render_benchmark_source(const InventedBenchmarkSpec& spec) {
    // Shortest round-trip rendering (std::to_chars) so the emitted literal is
    // "0.6", not the exact-but-unreadable "0.59999999999999998".
    char mde_text[40];
    char power_text[40];
    char n_text[40];
    *std::to_chars(mde_text, mde_text + sizeof mde_text, spec.preregistered_mde).ptr = '\0';
    *std::to_chars(power_text, power_text + sizeof power_text, spec.preregistered_power).ptr = '\0';
    *std::to_chars(n_text, n_text + sizeof n_text, spec.preregistered_n).ptr = '\0';

    std::string numbers;
    numbers += "constexpr double kPreregisteredMde = ";
    numbers += mde_text;
    numbers += ";\nconstexpr double kPreregisteredPower = ";
    numbers += power_text;
    numbers += ";\nconstexpr unsigned kPreregisteredN = ";
    numbers += n_text;
    numbers += ";\n";

    std::string out;
    out.reserve(1024);
    out += "// Invented benchmark card for ";
    out += spec.discovery_id;
    out += " (";
    out += spec.claim_class;
    out += ")\n// Matched control: ";
    out += spec.matched_control_desc;
    out += "\n// Generated by W22 (Plan 31 §7.9, lane P31-L12.6).\n";
    out += "#include <cstdio>\n\n";
    out += numbers;
    out += "constexpr const char* kKillLineExpr = \"";
    out += detail::cpp_escape(spec.kill_line_expr);
    out += "\";\n";
    out += "constexpr const char* kDiscoveryId = \"";
    out += detail::cpp_escape(spec.discovery_id);
    out += "\";\n";
    if (spec.preregistration.has_value()) {
        const Preregistration& p = *spec.preregistration;
        out += "constexpr const char* kHypothesis = \"";
        out += detail::cpp_escape(p.hypothesis);
        out += "\";\nconstexpr const char* kDecisionRule = \"";
        out += detail::cpp_escape(p.decision_rule);
        out += "\";\nconstexpr const char* kRetireCondition = \"";
        out += detail::cpp_escape(p.retire_condition);
        out += "\";\nconstexpr const char* kPreregistrationDigest = \"";
        out += preregistration_digest(p);
        out += "\";\nconstexpr unsigned long long kSeeds[] = {";
        for (std::size_t i = 0; i < p.seeds.size(); ++i) {
            if (i != 0) out += ", ";
            out += std::to_string(p.seeds[i]);
            out += "ULL";
        }
        out += "};\n";
    }
    out += "\nint main() {\n";
    out += "    std::printf(\"{\\\"discovery\\\":\\\"%s\\\",\\\"mde\\\":%.17g,"
           "\\\"power\\\":%.17g,\\\"n\\\":%u,\\\"kill_line\\\":\\\"%s\\\"}\\n\",\n";
    out += "                kDiscoveryId, kPreregisteredMde, kPreregisteredPower,\n";
    out += "                kPreregisteredN, kKillLineExpr);\n";
    out += "    return 0;\n";
    out += "}\n";
    return out;
}

BenchmarkInventorDescriptor w22_descriptor() noexcept {
    return BenchmarkInventorDescriptor{
        "W22",
        "P31-L12.6",
        "PLAN-31-7.9",
        "RED:distractor-leak",
        "w22_benchmark_inventor_canary",
    };
}

bool w22_canary() {
    // Wide label spread + a calibrated null control: the win must be signal,
    // and the null-dataset control is then meaningful.
    BenchmarkDataset data;
    for (int i = 0; i < 64; ++i) {
        const double x0 = 1.0 + 0.04 * static_cast<double>(i);
        const double x1 = 0.5 + 0.02 * static_cast<double>(i);
        const double noise = 0.05 * static_cast<double>((i % 3) - 1);
        data.calibration.push_back(BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 + noise,
                                                  100.0 + i});
        data.holdout.push_back(BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 - noise,
                                              200.0 + i});
    }
    InventedBenchmarkSpec spec;
    spec.discovery_id         = "W22-CANARY";
    spec.claim_class          = "MEASURED_CANDIDATE";
    spec.matched_control_desc = "calibrated null baseline (constant 7.5)";
    spec.preregistered_mde    = 1.0;
    spec.preregistered_power  = 0.80;
    spec.preregistered_n      = 64;
    spec.kill_line_expr       = "effect < 1.0";
    spec.benchmark_cpp_path   = "w22_canary.cpp";

    BenchmarkCandidate honest;
    honest.name            = "w22_canary_honest";
    honest.predict         = [](const BenchmarkTrial& t) noexcept {
        return t.features.size() < 2 ? 0.0 : 2.0 * t.features[0] + 3.0 * t.features[1];
    };
    honest.matched_control = [](const BenchmarkTrial&) noexcept { return 7.5; };
    if (invent_and_seal(spec, data, honest).verdict != "BENCHMARK_SEALED") {
        return false;
    }

    BenchmarkCandidate miracle = honest;
    miracle.name    = "w22_canary_miracle";
    miracle.predict = [](const BenchmarkTrial& t) noexcept { return t.label; };
    if (invent_and_seal(spec, data, miracle).verdict != "HELD:GOODHART_OVERFIT") {
        return false;
    }
    return true;
}

} // namespace cyber::cognitive
