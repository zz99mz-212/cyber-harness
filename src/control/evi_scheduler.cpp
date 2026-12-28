#include "cyber/evi_scheduler.hpp"

#include "cyber/coverage_stop.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace cyber::belief {
namespace {

constexpr double kLogECap = 700.0; /* exp(700) is finite; never produce inf */

/* Percent-escaping keeps a work id (arbitrary bytes except NUL) on one field
 * and round-trips exactly. */
std::string escape_id(std::string_view id) {
    std::string out;
    out.reserve(id.size());
    for (const char c : id) {
        switch (c) {
            case '%': out += "%25"; break;
            case ' ': out += "%20"; break;
            case '\t': out += "%09"; break;
            case '\n': out += "%0A"; break;
            case '\r': out += "%0D"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::string unescape_id(std::string_view id) {
    std::string out;
    out.reserve(id.size());
    for (std::size_t i = 0; i < id.size(); ++i) {
        if (id[i] != '%' || i + 2 >= id.size()) {
            out.push_back(id[i]);
            continue;
        }
        const std::string hex(id.substr(i + 1, 2));
        const char c = static_cast<char>(std::strtol(hex.c_str(), nullptr, 16));
        out.push_back(c);
        i += 2;
    }
    return out;
}

bool parse_double(const std::string& s, double* out) {
    if (s.empty()) return false;
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == nullptr || *end != '\0') return false;
    *out = v;
    return true;
}

bool parse_u32(const std::string& s, uint32_t* out) {
    if (s.empty()) return false;
    char* end = nullptr;
    const unsigned long v = std::strtoul(s.c_str(), &end, 10);
    if (end == nullptr || *end != '\0') return false;
    *out = static_cast<uint32_t>(v);
    return true;
}

std::string encode_record(std::string_view work_id, const BetaBelief& b) {
    char buf[256];
    std::snprintf(buf, sizeof(buf), "v1 %s %.17g %.17g %.17g %u %u %u %u",
                  escape_id(work_id).c_str(), b.alpha, b.beta, b.log_e_value,
                  b.observations, b.successes, b.failures, b.consecutive_failures);
    return std::string(buf);
}

bool decode_record(const std::string& line, std::string* work_id, BetaBelief* b) {
    std::istringstream in(line);
    std::string tag, id, alpha, beta, log_e, obs, succ, fail, cfail;
    if (!(in >> tag >> id >> alpha >> beta >> log_e >> obs >> succ >> fail >> cfail)) {
        return false;
    }
    if (tag != "v1") return false;
    BetaBelief parsed;
    if (!parse_double(alpha, &parsed.alpha) || !parse_double(beta, &parsed.beta) ||
        !parse_double(log_e, &parsed.log_e_value) || !parse_u32(obs, &parsed.observations) ||
        !parse_u32(succ, &parsed.successes) || !parse_u32(fail, &parsed.failures) ||
        !parse_u32(cfail, &parsed.consecutive_failures)) {
        return false;
    }
    if (!(parsed.alpha > 0.0) || !(parsed.beta > 0.0)) return false;
    *work_id = unescape_id(id);
    *b = parsed;
    return true;
}

} // namespace

double BetaBelief::e_value() const noexcept { return std::exp(log_e_value); }

void BetaBelief::observe(bool success) noexcept {
    /* Jeffreys predictive under the alternative vs the p0 null. */
    const double s = static_cast<double>(successes);
    const double f = static_cast<double>(failures);
    const double denom = s + f + 1.0;
    const double p1 = success ? (s + 0.5) / denom : (f + 0.5) / denom;
    log_e_value += std::log(p1 / kNullSuccessRate);
    log_e_value = std::clamp(log_e_value, -kLogECap, kLogECap);

    if (success) {
        alpha += 1.0;
        ++successes;
        consecutive_failures = 0;
    } else {
        beta += 1.0;
        ++failures;
        ++consecutive_failures;
    }
    ++observations;
}

BetaBelief BeliefLedger::prior(std::string_view work_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    const auto it = beliefs_.find(std::string(work_id));
    return it == beliefs_.end() ? BetaBelief{} : it->second;
}

bool BeliefLedger::append_locked(std::string_view work_id, const BetaBelief& b,
                                 std::string* err) const {
    if (path_.empty()) return true;
    std::ofstream out(path_, std::ios::app);
    if (!out) {
        if (err != nullptr) *err = "NODATA:belief-ledger-open:" + path_;
        return false;
    }
    out << encode_record(work_id, b) << '\n';
    if (!out) {
        if (err != nullptr) *err = "NODATA:belief-ledger-write:" + path_;
        return false;
    }
    return true;
}

BetaBelief BeliefLedger::observe(std::string_view work_id, bool success) {
    std::lock_guard<std::mutex> lk(mu_);
    BetaBelief& b = beliefs_[std::string(work_id)];
    b.observe(success);
    std::string ignored;
    (void)append_locked(work_id, b, &ignored);
    return b;
}

BetaBelief BeliefLedger::observe_batch(std::string_view work_id, uint32_t failures,
                                       uint32_t successes) {
    std::lock_guard<std::mutex> lk(mu_);
    BetaBelief& b = beliefs_[std::string(work_id)];
    for (uint32_t i = 0; i < failures; ++i) b.observe(false);
    for (uint32_t i = 0; i < successes; ++i) b.observe(true);
    std::string ignored;
    (void)append_locked(work_id, b, &ignored);
    return b;
}

bool BeliefLedger::stopped(std::string_view work_id) const {
    return prior(work_id).e_process_stopped();
}

std::vector<std::pair<std::string, BetaBelief>> BeliefLedger::snapshot() const {
    std::lock_guard<std::mutex> lk(mu_);
    return {beliefs_.begin(), beliefs_.end()};
}

std::size_t BeliefLedger::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return beliefs_.size();
}

bool BeliefLedger::load(std::string* err) {
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty()) return true;
    std::ifstream in(path_);
    if (!in) return true; /* no ledger yet: the prior is the honest state */
    std::string line;
    std::size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (line.empty()) continue;
        std::string id;
        BetaBelief b;
        if (!decode_record(line, &id, &b)) {
            if (err != nullptr) {
                *err = "NODATA:belief-ledger-line:" + std::to_string(lineno);
            }
            return false;
        }
        beliefs_[id] = b; /* the last record for an id is the current belief */
    }
    return true;
}

bool BeliefLedger::save(std::string* err) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (path_.empty()) return true;
    const std::string tmp = path_ + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            if (err != nullptr) *err = "NODATA:belief-ledger-open:" + tmp;
            return false;
        }
        for (const auto& [id, b] : beliefs_) out << encode_record(id, b) << '\n';
        if (!out) {
            if (err != nullptr) *err = "NODATA:belief-ledger-write:" + tmp;
            return false;
        }
    }
    if (std::rename(tmp.c_str(), path_.c_str()) != 0) {
        if (err != nullptr) *err = "NODATA:belief-ledger-rename:" + path_;
        return false;
    }
    return true;
}

} // namespace cyber::belief

namespace cyber::control {

double evi_for(const BeliefPrior& prior, double sla_urgency_weight) {
    if (prior.e_value >= belief::kEProcessStopThreshold) {
        /* The e-process has stopped (on successes or failures): the arm has
         * made its decision, so its expected value of further information is
         * zero - never a promoted score. */
        return 0.0;
    }
    const double a = std::max(prior.alpha, 1e-12);
    const double b = std::max(prior.beta, 1e-12);
    const double p = a / (a + b);
    const double uncertainty = p * (1.0 - p);
    const double leverage = 1.0 + static_cast<double>(prior.unblocks_count);
    const double cost_sec =
        std::max(0.0, prior.est_cost_sec) + std::max(0.0, prior.est_cost_tokens) / belief::kTokensPerSecond;
    const double cost_minutes = std::max(cost_sec / 60.0, 1e-9);
    const double urgency = 1.0 + std::max(0.0, sla_urgency_weight);
    return uncertainty * leverage * urgency / cost_minutes;
}

namespace {

/* One implementation for both public overloads. The id stays a view into the
 * caller's storage: scoring allocates exactly one buffer (the result vector)
 * and nothing per candidate. */
template <typename Candidates>
std::vector<EviScore> rank_impl(Candidates candidates, double sla_urgency_weight) {
    std::vector<EviScore> scored;
    scored.reserve(candidates.size());
    for (const auto& candidate : candidates) {
        const std::string_view id    = candidate.first;
        const BeliefPrior&     prior = candidate.second;
        if (prior.e_value >= belief::kEProcessStopThreshold) {
            continue; /* stopped arm: excluded from the ranking */
        }
        EviScore s;
        s.work_id           = WorkId(id);
        s.evi_per_cost      = evi_for(prior, sla_urgency_weight);
        s.e_process_stopped = false;
        scored.push_back(s);
    }
    std::sort(scored.begin(), scored.end(), [](const EviScore& x, const EviScore& y) {
        if (x.evi_per_cost != y.evi_per_cost) return x.evi_per_cost > y.evi_per_cost;
        return x.work_id < y.work_id;
    });
    return scored;
}

} // namespace

std::vector<EviScore> rank_by_evi(
    std::span<const std::pair<std::string, BeliefPrior>> candidates,
    double sla_urgency_weight) {
    return rank_impl(candidates, sla_urgency_weight);
}

std::vector<EviScore> rank_by_evi(
    const belief::BeliefLedger& ledger,
    std::span<const std::pair<std::string, BeliefPrior>> candidates,
    double sla_urgency_weight) {
    /* Only the priors are copied; the ids stay views into `candidates`. */
    std::vector<std::pair<std::string_view, BeliefPrior>> effective;
    effective.reserve(candidates.size());
    for (const auto& [id, prior] : candidates) {
        BeliefPrior p = prior;
        const belief::BetaBelief b = ledger.prior(id);
        if (b.observations > 0) {
            p.alpha = b.alpha;
            p.beta = b.beta;
            p.e_value = b.e_value();
        }
        effective.emplace_back(std::string_view(id), p);
    }
    return rank_impl(std::span<const std::pair<std::string_view, BeliefPrior>>(effective),
                     sla_urgency_weight);
}

/* Honest 5-state coverage-stop verdict over the live BeliefLedger posteriors
 * (SEARCHED|UNSEARCHED|PARTIAL|OPEN-BY-SAFETY|UNRESOLVED). */
cyber::metrology::CoverageDecision evaluate_belief_coverage_stop(
    const belief::BeliefLedger& ledger,
    double epsilon_cat,
    std::size_t expected_classes,
    bool u_class_failures_open) {
    cyber::metrology::CoverageInputs in;
    in.prereg.category = "belief-scheduler";
    in.prereg.epsilon_cat = epsilon_cat;
    in.prereg.data_seen_at_declaration = 0;
    in.prereg.declared = std::isfinite(epsilon_cat) && epsilon_cat >= 0.0;
    in.expected_classes = expected_classes;
    in.u_class_failures_open = u_class_failures_open;

    const auto snap = ledger.snapshot();
    std::size_t n_succ_arms = 0;
    std::size_t n_fail_arms = 0;
    std::size_t n_overlap   = 0;
    in.classes.reserve(snap.size());
    for (const auto& [id, b] : snap) {
        cyber::metrology::ClassProbeStats cs;
        cs.id     = id;
        cs.probes = b.observations;
        cs.hits   = b.failures;
        cs.seeds  = b.observations;
        cs.has_probe_design      = b.observations > 0;
        cs.has_matched_null      = true;
        cs.has_must_fail_control = b.failures > 0 || b.e_process_stopped();
        cs.has_predicate_hash    = !id.empty();
        in.classes.push_back(std::move(cs));
        if (b.successes > 0) ++n_succ_arms;
        if (b.failures > 0) ++n_fail_arms;
        if (b.successes > 0 && b.failures > 0) ++n_overlap;
    }
    in.capture = cyber::metrology::CaptureRecapture{n_succ_arms, n_fail_arms, n_overlap};
    return cyber::metrology::decide(in);
}

} // namespace cyber::control
