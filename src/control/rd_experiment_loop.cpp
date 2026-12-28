#include "cyber/rd_experiment_loop.hpp"

#include "cyber/json_lite.hpp"
#include "cyber/taste.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <limits>
#include <locale>
#include <map>
#include <optional>
#include <sstream>
#include <string_view>
#include <utility>

namespace cyber::rd {

namespace {

constexpr double   kWilsonZ95      = 1.959963984540054;
constexpr double   kMaxEValue      = 1.0e12;
constexpr double   kMinLogE        = -700.0;
constexpr uint32_t kMinFamilyForVeto = 4;
constexpr double   kDefaultKillLinePp = -5.0;

bool is_valid_sha256_lower_hex(std::string_view s) noexcept {
    if (s.size() != 64) {
        return false;
    }
    for (char c : s) {
        const bool digit = (c >= '0' && c <= '9');
        const bool lower = (c >= 'a' && c <= 'f');
        if (!digit && !lower) {
            return false;
        }
    }
    return true;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool contains_any(std::string_view haystack, std::initializer_list<std::string_view> needles) noexcept {
    for (std::string_view needle : needles) {
        if (haystack.find(needle) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

bool is_blank(std::string_view s) noexcept {
    for (unsigned char c : s) {
        if (!std::isspace(c)) {
            return false;
        }
    }
    return true;
}

std::string recommend_action_for_family(std::string_view family) {
    const std::string lower = to_lower_ascii(family);

    if (contains_any(lower, {"sheaf", "conflict", "contradict", "consist"})) {
        return "Tighten sheaf coboundary / contradiction checks and add matched conflict-pair ablations.";
    }
    if (contains_any(lower, {"symbol", "trace", "code", "ast", "call", "graph"})) {
        return "Inspect execution/symbol trace coverage and tighten AST/call-graph grounding.";
    }
    if (contains_any(lower, {"revers", "multi_hop", "multihop", "multi-hop", "hop", "logic"})) {
        return "Add inverse/multi-hop chain supervision and verify intermediate bridge states.";
    }
    if (contains_any(lower, {"long", "context", "needle", "rag", "memory", "recall"})) {
        return "Audit long-context needle retention, chunk boundary overlap, and retrieval salience.";
    }
    if (contains_any(lower, {"phys", "math", "calc", "ode", "eq", "proof", "numeric"})) {
        return "Enforce symbolic/dimensional verification and tighten numerical tolerance checks.";
    }
    if (contains_any(lower, {"cross", "domain", "transfer", "ood", "shift"})) {
        return "Add out-of-distribution matched controls and inspect domain-invariant feature transfer.";
    }
    return "Isolate failing paired cases, verify knob sensitivity, and add targeted regression fixtures.";
}

void append_json_escaped(std::string& out, std::string_view s) {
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
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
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
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << std::setprecision(12) << v;
    out += oss.str();
}

void append_json_bool(std::string& out, bool v) {
    out += (v ? "true" : "false");
}

void append_json_wilson(std::string& out, const WilsonInterval& w) {
    out += "{\"rate\":";
    append_json_double(out, w.rate);
    out += ",\"lo\":";
    append_json_double(out, w.lo);
    out += ",\"hi\":";
    append_json_double(out, w.hi);
    out.push_back('}');
}

struct FamilyAccum {
    uint32_t n            = 0;
    uint32_t on_pass      = 0;
    uint32_t off_pass     = 0;
    double   lat_on_sum   = 0.0;
    double   lat_off_sum  = 0.0;
    uint32_t lat_on_cnt   = 0;
    uint32_t lat_off_cnt  = 0;
};

struct ClusterAccum {
    uint32_t n_trials      = 0;
    uint32_t n_on_fails    = 0;
    uint32_t n_regressions = 0;
};

} // namespace

const char* campaign_verdict_name(CampaignVerdict v) noexcept {
    switch (v) {
        case CampaignVerdict::NODATA_UNMEASURED: return "NODATA_UNMEASURED";
        case CampaignVerdict::HOLD_NEED_DATA:    return "HOLD_NEED_DATA";
        case CampaignVerdict::PROMOTE:           return "PROMOTE";
        case CampaignVerdict::KILL_AND_RETIRE:   return "KILL_AND_RETIRE";
        case CampaignVerdict::INVALID_DESIGN:    return "INVALID_DESIGN";
    }
    return "NODATA_UNMEASURED";
}

WilsonInterval wilson_ci_95(uint32_t k, uint32_t n) noexcept {
    if (n == 0) {
        return {0.0, 0.0, 0.0};
    }
    if (k > n) {
        const double qnan = std::numeric_limits<double>::quiet_NaN();
        return {qnan, qnan, qnan};
    }

    const double nd     = static_cast<double>(n);
    const double p      = static_cast<double>(k) / nd;
    const double z2     = kWilsonZ95 * kWilsonZ95;
    const double denom  = 1.0 + z2 / nd;
    const double center = (p + z2 / (2.0 * nd)) / denom;
    const double rad    = (p * (1.0 - p) + z2 / (4.0 * nd)) / nd;
    const double half   = (kWilsonZ95 / denom) * std::sqrt(std::max(0.0, rad));

    return {
        p,
        std::clamp(center - half, 0.0, 1.0),
        std::clamp(center + half, 0.0, 1.0)
    };
}

double compute_paired_sequential_e_value(
    const std::vector<TrialObservation>& trials,
    double p1_alt) noexcept {
    if (!std::isfinite(p1_alt) || p1_alt <= 0.5 || p1_alt >= 1.0) {
        return 1.0;
    }

    const double log_win   = std::log(p1_alt / 0.5);
    const double log_loss  = std::log((1.0 - p1_alt) / 0.5);
    const double max_log_e = std::log(kMaxEValue);

    double log_e = 0.0;
    for (const auto& t : trials) {
        if (t.on_pass && !t.off_pass) {
            log_e += log_win;
        } else if (!t.on_pass && t.off_pass) {
            log_e += log_loss;
        }
    }

    if (log_e >= max_log_e) {
        return kMaxEValue;
    }
    if (log_e <= kMinLogE) {
        return 0.0;
    }
    return std::exp(log_e);
}

CampaignReport evaluate_campaign(
    const PreRegisteredHypothesis&       hyp,
    const std::vector<TrialObservation>& trials) {
    CampaignReport report;
    report.hypothesis_id         = hyp.id;
    report.matched_control       = hyp.matched_control;
    report.matched_control_valid = !is_blank(hyp.matched_control);
    report.n_trials              = static_cast<uint32_t>(trials.size());

    /* No claim without a pre-registered matched control. The design gate runs
     * before any evidential arithmetic, so an uncontrolled campaign can never
     * reach PROMOTE (or any positive verdict) no matter how strong its lift. */
    if (!report.matched_control_valid) {
        report.verdict        = CampaignVerdict::INVALID_DESIGN;
        report.e_value_passed = false;
        report.reason         = "NODATA:missing-matched-control";
        return report;
    }

    /* The control arm must be distinguishable from the treatment arm. */
    if (!is_blank(hyp.knob_name) && hyp.matched_control == hyp.knob_name) {
        report.matched_control_valid = false;
        report.verdict               = CampaignVerdict::INVALID_DESIGN;
        report.e_value_passed        = false;
        report.reason                = "NODATA:matched-control-equals-treatment";
        return report;
    }

    if (trials.empty()) {
        report.verdict = CampaignVerdict::NODATA_UNMEASURED;
        report.reason  = "NODATA:empty-trials";
        return report;
    }

    uint32_t total_on  = 0;
    uint32_t total_off = 0;
    std::map<std::string, FamilyAccum> fam_map;

    for (const auto& t : trials) {
        if (t.truncated) {
            ++report.n_truncated;
        }
        if (!is_valid_sha256_lower_hex(t.receipt_sha256)) {
            ++report.n_invalid_sha;
        }
        if (t.on_pass) {
            ++total_on;
        }
        if (t.off_pass) {
            ++total_off;
        }
        if (t.on_pass && !t.off_pass) {
            ++report.discordant_wins;
        } else if (!t.on_pass && t.off_pass) {
            ++report.discordant_losses;
        }

        FamilyAccum& acc = fam_map[t.family];
        ++acc.n;
        if (t.on_pass) {
            ++acc.on_pass;
        }
        if (t.off_pass) {
            ++acc.off_pass;
        }
        if (std::isfinite(t.latency_on_ms)) {
            acc.lat_on_sum += t.latency_on_ms;
            ++acc.lat_on_cnt;
        }
        if (std::isfinite(t.latency_off_ms)) {
            acc.lat_off_sum += t.latency_off_ms;
            ++acc.lat_off_cnt;
        }
    }

    report.wilson_on  = wilson_ci_95(total_on, report.n_trials);
    report.wilson_off = wilson_ci_95(total_off, report.n_trials);
    report.on_rate    = report.wilson_on.rate;
    report.off_rate   = report.wilson_off.rate;
    report.lift_pp    = (report.on_rate - report.off_rate) * 100.0;

    report.sequential_e_value = compute_paired_sequential_e_value(trials);

    bool first_family = true;
    report.families.reserve(fam_map.size());
    for (const auto& [name, acc] : fam_map) {
        FamilySummary fs;
        fs.family          = name;
        fs.n               = acc.n;
        fs.on_pass         = acc.on_pass;
        fs.off_pass        = acc.off_pass;
        const double on_r  = static_cast<double>(acc.on_pass) / static_cast<double>(acc.n);
        const double off_r = static_cast<double>(acc.off_pass) / static_cast<double>(acc.n);
        fs.delta_pp        = (on_r - off_r) * 100.0;
        fs.mean_lat_on_ms  = (acc.lat_on_cnt > 0)
                                 ? (acc.lat_on_sum / static_cast<double>(acc.lat_on_cnt))
                                 : std::numeric_limits<double>::quiet_NaN();
        fs.mean_lat_off_ms = (acc.lat_off_cnt > 0)
                                 ? (acc.lat_off_sum / static_cast<double>(acc.lat_off_cnt))
                                 : std::numeric_limits<double>::quiet_NaN();
        fs.regressed_below_kill_line =
            (acc.n >= kMinFamilyForVeto) && (fs.delta_pp < hyp.kill_line_pp);

        if (first_family || fs.delta_pp < report.min_family_delta_pp) {
            report.min_family_delta_pp = fs.delta_pp;
            report.worst_family        = fs.family;
            first_family               = false;
        }
        if (fs.regressed_below_kill_line) {
            report.vetoed_families.push_back(fs.family);
        }
        report.families.push_back(std::move(fs));
    }

    if (report.n_invalid_sha > 0) {
        report.verdict        = CampaignVerdict::NODATA_UNMEASURED;
        report.e_value_passed = false;
        report.reason         = "NODATA:invalid-receipt-sha256 count=" +
                                std::to_string(report.n_invalid_sha);
        return report;
    }

    if (report.n_truncated > hyp.max_truncated) {
        report.verdict        = CampaignVerdict::NODATA_UNMEASURED;
        report.e_value_passed = false;
        report.reason         = "NODATA:truncation-budget-exceeded count=" +
                                std::to_string(report.n_truncated) +
                                " max=" + std::to_string(hyp.max_truncated);
        return report;
    }

    if (!std::isfinite(hyp.min_lift_pp) ||
        !std::isfinite(hyp.kill_line_pp) ||
        !std::isfinite(hyp.alpha_e_threshold) ||
        hyp.alpha_e_threshold <= 0.0) {
        report.verdict        = CampaignVerdict::NODATA_UNMEASURED;
        report.e_value_passed = false;
        report.reason         = "NODATA:invalid-hypothesis-thresholds";
        return report;
    }

    report.e_value_passed =
        std::isfinite(report.sequential_e_value) &&
        (report.sequential_e_value >= hyp.alpha_e_threshold);

    if (report.n_trials >= hyp.min_trials &&
        (report.lift_pp <= 0.0 ||
         (!report.vetoed_families.empty() && report.lift_pp < hyp.min_lift_pp))) {
        report.verdict = CampaignVerdict::KILL_AND_RETIRE;
        if (report.lift_pp <= 0.0) {
            report.reason = "non-positive lift after min_trials";
        } else {
            report.reason = "per-family regression veto with lift below min_lift_pp";
        }
        return report;
    }

    if (report.n_trials >= hyp.min_trials &&
        report.lift_pp >= hyp.min_lift_pp &&
        report.vetoed_families.empty() &&
        report.e_value_passed) {
        report.verdict = CampaignVerdict::PROMOTE;
        report.reason  = "lift, zero family vetoes, and sequential e-value threshold satisfied";
        return report;
    }

    report.verdict = CampaignVerdict::HOLD_NEED_DATA;
    if (report.n_trials < hyp.min_trials) {
        report.reason = "insufficient trials for decision";
    } else if (!report.vetoed_families.empty()) {
        report.reason = "promotion blocked by per-family regression veto: " +
                        report.worst_family;
    } else if (report.lift_pp < hyp.min_lift_pp) {
        report.reason = "observed lift below pre-registered min_lift_pp";
    } else if (!report.e_value_passed) {
        report.reason = "sequential e-value below alpha_e_threshold";
    } else {
        report.reason = "awaiting additional evidence";
    }
    return report;
}

std::vector<FailureCluster> diagnose_failure_clusters(
    const std::vector<TrialObservation>& trials) {
    std::map<std::string, ClusterAccum> map;
    for (const auto& t : trials) {
        ClusterAccum& acc = map[t.family];
        ++acc.n_trials;
        if (!t.on_pass) {
            ++acc.n_on_fails;
            if (t.off_pass) {
                ++acc.n_regressions;
            }
        }
    }

    std::vector<FailureCluster> out;
    out.reserve(map.size());
    for (const auto& [family, acc] : map) {
        if (acc.n_on_fails == 0) {
            continue;
        }
        FailureCluster fc;
        fc.family        = family;
        fc.n_trials      = acc.n_trials;
        fc.n_on_fails    = acc.n_on_fails;
        fc.n_regressions = acc.n_regressions;
        fc.headroom_pp   = (acc.n_trials > 0)
                               ? (static_cast<double>(acc.n_on_fails) /
                                  static_cast<double>(acc.n_trials)) * 100.0
                               : 0.0;
        fc.priority_score = static_cast<double>(acc.n_on_fails) +
                            2.5 * static_cast<double>(acc.n_regressions);
        fc.recommended_action = recommend_action_for_family(family);
        fc.kill_line_pp       = kDefaultKillLinePp;
        out.push_back(std::move(fc));
    }

    std::sort(out.begin(), out.end(),
              [](const FailureCluster& a, const FailureCluster& b) {
                  if (a.priority_score != b.priority_score) {
                      return a.priority_score > b.priority_score;
                  }
                  return a.family < b.family;
              });
    return out;
}

/* ============================================================================
 * Plan 29 cut-wire controls (CW_A29_*). See rd_experiment_loop.hpp.
 * ========================================================================== */
namespace {

CutwireResult cutwire_accept(Plan29Cutwire cw) {
    CutwireResult r;
    r.cutwire = cw;
    r.verdict = CutwireVerdict::Accept;
    return r;
}

CutwireResult cutwire_nodata(Plan29Cutwire cw, const std::string& reason) {
    CutwireResult r;
    r.cutwire = cw;
    r.verdict = CutwireVerdict::NoData;
    r.reason  = "NODATA:" + reason;
    return r;
}

CutwireResult cutwire_red(Plan29Cutwire cw, const std::string& reason) {
    CutwireResult r;
    r.cutwire = cw;
    r.verdict = CutwireVerdict::Red;
    r.reason  = "RED:" + reason;
    return r;
}

/* Extracts the epoch number from a verify reason of the form
 * "... epoch <n> ...". Returns 0 when no epoch is named. */
uint64_t epoch_named_in(std::string_view why) noexcept {
    constexpr std::string_view kTag = "epoch ";
    const std::size_t pos = why.find(kTag);
    if (pos == std::string_view::npos) {
        return 0;
    }
    uint64_t value = 0;
    bool any_digit = false;
    for (std::size_t i = pos + kTag.size(); i < why.size(); ++i) {
        const char c = why[i];
        if (c < '0' || c > '9') {
            break;
        }
        any_digit = true;
        value = value * 10 + static_cast<uint64_t>(c - '0');
    }
    return any_digit ? value : 0;
}

} // namespace

const char* plan29_cutwire_name(Plan29Cutwire cutwire) noexcept {
    switch (cutwire) {
        case Plan29Cutwire::UnanchoredGoal:            return "CW_A29_UNANCHORED_GOAL";
        case Plan29Cutwire::UngroundedDiagnosis:       return "CW_A29_UNGROUNDED_DIAGNOSIS";
        case Plan29Cutwire::UnanchoredHypothesis:      return "CW_A29_UNANCHORED_HYPOTHESIS";
        case Plan29Cutwire::PrototypeLeak:             return "CW_A29_PROTOTYPE_LEAK";
        case Plan29Cutwire::SelfJudged:                return "CW_A29_SELF_JUDGED";
        case Plan29Cutwire::TastePromotes:             return "CW_A29_TASTE_PROMOTES";
        case Plan29Cutwire::UnearnedWinner:            return "CW_A29_UNEARNED_WINNER";
        case Plan29Cutwire::ReceiptWithoutJudge:       return "CW_A29_RECEIPT_WITHOUT_JUDGE";
        case Plan29Cutwire::OrphanRevision:            return "CW_A29_ORPHAN_REVISION";
        case Plan29Cutwire::MemoryTamper:              return "CW_A29_MEMORY_TAMPER";
        case Plan29Cutwire::RetrievalNondeterministic: return "CW_A29_RETRIEVAL_NONDETERMINISTIC";
        case Plan29Cutwire::ProjectMemoryBleed:        return "CW_A29_PROJECT_MEMORY_BLEED";
        case Plan29Cutwire::Count:                     break;
    }
    return "CW_A29_UNKNOWN";
}

const char* cutwire_verdict_name(CutwireVerdict v) noexcept {
    switch (v) {
        case CutwireVerdict::Accept: return "ACCEPT";
        case CutwireVerdict::NoData: return "NODATA";
        case CutwireVerdict::Red:    return "RED";
    }
    return "NODATA";
}

CutwireResult check_goal_anchor(bool has_target, bool has_success_criterion, bool dispatched) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnanchoredGoal;
    if (has_target && has_success_criterion) {
        return cutwire_accept(cw);
    }
    if (dispatched) {
        return cutwire_red(cw, "unanchored-goal-dispatched");
    }
    std::string reason = "goal-unanchored";
    if (!has_target) {
        reason += ":no-target";
    }
    if (!has_success_criterion) {
        reason += ":no-success-criterion";
    }
    return cutwire_nodata(cw, reason);
}

CutwireResult check_diagnosis_grounding(bool decisive_ratio, bool class_emitted) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UngroundedDiagnosis;
    if (!decisive_ratio) {
        if (class_emitted) {
            return cutwire_red(cw, "ungrounded-diagnosis");
        }
        return cutwire_nodata(cw, "no-decisive-ratio");
    }
    if (!class_emitted) {
        return cutwire_nodata(cw, "no-classified-resource");
    }
    return cutwire_accept(cw);
}

CutwireResult check_hypothesis_anchor(bool has_seed, bool has_acceptance_test) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnanchoredHypothesis;
    if (!has_acceptance_test) {
        return cutwire_nodata(cw, "no-acceptance-test");
    }
    if (!has_seed) {
        return cutwire_nodata(cw, "no-anchor");
    }
    return cutwire_accept(cw);
}

CutwireResult check_prototype_isolation(const std::vector<PrototypeObservation>& prototypes) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::PrototypeLeak;
    if (prototypes.empty()) {
        return cutwire_nodata(cw, "no-prototypes");
    }
    for (const auto& p : prototypes) {
        if (!p.ran_in_isolated_fork) {
            return cutwire_red(cw, "prototype-not-isolated:" + p.prototype_id);
        }
        if (p.observed_sibling_mutation) {
            return cutwire_red(cw, "prototype-leak:" + p.prototype_id);
        }
    }
    return cutwire_accept(cw);
}

CutwireResult check_judge_independence(std::string_view producer_plane,
                                       std::string_view judge_plane) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::SelfJudged;
    if (producer_plane.empty() || judge_plane.empty()) {
        return cutwire_nodata(cw, "missing-plane");
    }
    if (producer_plane == judge_plane) {
        return cutwire_red(cw, "SELF_GRADING");
    }
    return cutwire_accept(cw);
}

CutwireResult check_taste_boundary(double taste_score, bool has_measured_result,
                                   bool promoted_to_winner, bool sealed) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::TastePromotes;
    if (!has_measured_result && (promoted_to_winner || sealed)) {
        if (taste_score > 0.0) {
            return cutwire_red(cw, "taste-promoted-unmeasured");
        }
        return cutwire_red(cw, "promoted-without-measurement");
    }
    return cutwire_accept(cw);
}

CutwireResult check_winner_earned(double baseline_primary, double best_primary,
                                  double min_improvement, bool winner_emitted) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnearnedWinner;
    if (!std::isfinite(baseline_primary) || !std::isfinite(best_primary) ||
        !std::isfinite(min_improvement)) {
        return cutwire_nodata(cw, "non-finite-inputs");
    }
    if (!(min_improvement > 0.0)) {
        return cutwire_red(cw, "min-improvement-not-positive");
    }
    const double improvement = best_primary - baseline_primary;
    if (improvement < min_improvement) {
        if (winner_emitted) {
            return cutwire_red(cw, "unearned-winner");
        }
        return cutwire_nodata(cw, "no-improvement");
    }
    if (!winner_emitted) {
        return cutwire_nodata(cw, "winner-withheld");
    }
    return cutwire_accept(cw);
}

CutwireResult check_receipt_judge(std::string_view producer_plane,
                                  std::string_view judge_plane) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::ReceiptWithoutJudge;
    if (judge_plane.empty()) {
        return cutwire_red(cw, "receipt-without-judge");
    }
    if (judge_plane == producer_plane) {
        return cutwire_red(cw, "self-grading-receipt");
    }
    return cutwire_accept(cw);
}

CutwireResult check_revision_parent(bool has_parent_delta, uint32_t revisions_in_cycle) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::OrphanRevision;
    if (revisions_in_cycle > 1) {
        return cutwire_red(cw, "competing-revisions:" + std::to_string(revisions_in_cycle));
    }
    if (revisions_in_cycle == 0) {
        return cutwire_nodata(cw, "no-revision");
    }
    if (!has_parent_delta) {
        return cutwire_red(cw, "orphan-revision");
    }
    return cutwire_accept(cw);
}

CutwireResult check_memory_chain(bool tampered, bool verified,
                                 const std::string& verify_reason,
                                 uint64_t actual_bad_epoch) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::MemoryTamper;
    if (!tampered) {
        if (verified) {
            return cutwire_accept(cw);
        }
        return cutwire_red(cw, "chain-verify-false-positive");
    }
    if (verified) {
        return cutwire_red(cw, "memory-tamper-undetected");
    }
    const uint64_t reported = epoch_named_in(verify_reason);
    if (actual_bad_epoch != 0 && reported == actual_bad_epoch) {
        return cutwire_nodata(cw, "memory-tamper-detected:epoch=" + std::to_string(reported));
    }
    return cutwire_red(cw, "memory-tamper-misnamed:expected=" +
                              std::to_string(actual_bad_epoch) + " reported=" +
                              (reported != 0 ? std::to_string(reported) : std::string("none")));
}

CutwireResult check_retrieval_deterministic(const std::vector<RetrievalHit>& first,
                                            const std::vector<RetrievalHit>& second) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::RetrievalNondeterministic;
    for (const auto& h : first) {
        if (!std::isfinite(h.distance)) {
            return cutwire_nodata(cw, "non-finite-distance");
        }
    }
    for (const auto& h : second) {
        if (!std::isfinite(h.distance)) {
            return cutwire_nodata(cw, "non-finite-distance");
        }
    }
    if (first.size() != second.size()) {
        return cutwire_red(cw, "size-mismatch");
    }
    for (std::size_t i = 0; i < first.size(); ++i) {
        if (first[i].id != second[i].id || first[i].distance != second[i].distance) {
            return cutwire_red(cw, "hit-mismatch:index=" + std::to_string(i));
        }
    }
    return cutwire_accept(cw);
}

CutwireResult check_project_memory_bleed(bool cross_project_target, bool write_allowed,
                                         const std::string& refusal_reason,
                                         const std::string& foreign_project_id) {
    constexpr Plan29Cutwire cw = Plan29Cutwire::ProjectMemoryBleed;
    if (cross_project_target) {
        if (write_allowed) {
            return cutwire_red(cw, "cross-project-write-allowed:" + foreign_project_id);
        }
        const std::string expected = "NODATA:project-state-bleed:" + foreign_project_id;
        if (refusal_reason == expected) {
            return cutwire_nodata(cw, "cross-project-write-refused:" + foreign_project_id);
        }
        return cutwire_red(cw, "cross-project-refusal-untyped:" + refusal_reason);
    }
    if (write_allowed) {
        return cutwire_accept(cw);
    }
    return cutwire_red(cw, "own-project-write-refused:" + refusal_reason);
}

std::string serialize_campaign_report_json(const CampaignReport& r) {
    std::string out;
    out.reserve(512 + r.families.size() * 192);

    out += "{\"hypothesis_id\":";
    append_json_escaped(out, r.hypothesis_id);
    out += ",\"matched_control\":";
    append_json_escaped(out, r.matched_control);
    out += ",\"matched_control_valid\":";
    append_json_bool(out, r.matched_control_valid);
    out += ",\"verdict\":";
    append_json_escaped(out, campaign_verdict_name(r.verdict));
    out += ",\"reason\":";
    append_json_escaped(out, r.reason);
    out += ",\"n_trials\":" + std::to_string(r.n_trials);
    out += ",\"n_truncated\":" + std::to_string(r.n_truncated);
    out += ",\"n_invalid_sha\":" + std::to_string(r.n_invalid_sha);
    out += ",\"on_rate\":";
    append_json_double(out, r.on_rate);
    out += ",\"off_rate\":";
    append_json_double(out, r.off_rate);
    out += ",\"lift_pp\":";
    append_json_double(out, r.lift_pp);
    out += ",\"wilson_on\":";
    append_json_wilson(out, r.wilson_on);
    out += ",\"wilson_off\":";
    append_json_wilson(out, r.wilson_off);
    out += ",\"discordant_wins\":" + std::to_string(r.discordant_wins);
    out += ",\"discordant_losses\":" + std::to_string(r.discordant_losses);
    out += ",\"sequential_e_value\":";
    append_json_double(out, r.sequential_e_value);
    out += ",\"e_value_passed\":";
    append_json_bool(out, r.e_value_passed);
    out += ",\"min_family_delta_pp\":";
    append_json_double(out, r.min_family_delta_pp);
    out += ",\"worst_family\":";
    append_json_escaped(out, r.worst_family);

    out += ",\"vetoed_families\":[";
    for (std::size_t i = 0; i < r.vetoed_families.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_escaped(out, r.vetoed_families[i]);
    }
    out.push_back(']');

    out += ",\"families\":[";
    for (std::size_t i = 0; i < r.families.size(); ++i) {
        if (i > 0) out.push_back(',');
        const FamilySummary& fs = r.families[i];
        out += "{\"family\":";
        append_json_escaped(out, fs.family);
        out += ",\"n\":" + std::to_string(fs.n);
        out += ",\"on_pass\":" + std::to_string(fs.on_pass);
        out += ",\"off_pass\":" + std::to_string(fs.off_pass);
        out += ",\"delta_pp\":";
        append_json_double(out, fs.delta_pp);
        out += ",\"mean_lat_on_ms\":";
        append_json_double(out, fs.mean_lat_on_ms);
        out += ",\"mean_lat_off_ms\":";
        append_json_double(out, fs.mean_lat_off_ms);
        out += ",\"regressed_below_kill_line\":";
        append_json_bool(out, fs.regressed_below_kill_line);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

/* ============================================================================
 * External-oracle strength calibration per claim class (Plan 29 D5).
 * ========================================================================== */
namespace {

using cyber::json::Value;

std::string fmt_num(double v) {
    if (!std::isfinite(v)) {
        return "nan";
    }
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof buf, v);
    return std::string(buf, res.ptr);
}

Value jstr(std::string v) {
    Value x;
    x.kind = Value::Kind::String;
    x.text = std::move(v);
    return x;
}
Value jbool(bool v) {
    Value x;
    x.kind = Value::Kind::Bool;
    x.boolean = v;
    return x;
}
Value jnum(double v) {
    if (!std::isfinite(v)) {
        return Value{}; /* JSON null: typed absence, never a fabricated 0 */
    }
    Value x;
    x.kind = Value::Kind::Number;
    x.number = v;
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof buf, v);
    x.literal.assign(buf, res.ptr);
    return x;
}
Value juint(std::uint64_t v) {
    Value x;
    x.kind = Value::Kind::Number;
    x.number = static_cast<double>(v);
    x.literal = std::to_string(v);
    return x;
}
Value jarr() {
    Value x;
    x.kind = Value::Kind::Array;
    return x;
}
Value jobj() {
    Value x;
    x.kind = Value::Kind::Object;
    return x;
}
void put(Value& obj, std::string key, Value v) {
    obj.fields.emplace_back(std::move(key), std::move(v));
}
void push(Value& arr, Value v) { arr.items.push_back(std::move(v)); }

std::string to_json(const Value& v) {
    std::string out;
    if (!cyber::json::serialize(v, &out)) {
        return {};
    }
    return out;
}

bool is_sha256_token(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower) return false;
    }
    return true;
}

/* SplitMix64 + Irwin-Hall(12) noise: deterministic, only + * / arithmetic, so
 * a fixture does not depend on the platform libm. */
struct Rng {
    std::uint64_t state;

    explicit Rng(std::uint64_t seed) : state(seed) {}

    std::uint64_t next() {
        std::uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    double uniform() {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);
    }
    double normal() {
        double s = 0.0;
        for (int i = 0; i < 12; ++i) s += uniform();
        return s - 6.0;
    }
};

std::uint64_t mix_seed(std::uint64_t a, std::uint64_t b, std::uint64_t c) {
    std::uint64_t x = a * 0x9e3779b97f4a7c15ULL;
    x ^= b + 0x517cc1b727220a95ULL + (x << 6) + (x >> 2);
    x ^= c * 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

std::string receipt_sha(Rng& rng) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    while (out.size() < 64) {
        const std::uint64_t v = rng.next();
        for (int i = 0; i < 16 && out.size() < 64; ++i) {
            out.push_back(kHex[(v >> (i * 4)) & 0x0fU]);
        }
    }
    return out;
}

void add_fixture(OracleClassCalibration& row, bool positive, bool accepted) {
    if (positive) {
        ++row.positives;
        if (accepted) {
            ++row.true_positives;
        } else {
            ++row.false_negatives;
        }
    } else {
        ++row.negatives;
        if (accepted) {
            ++row.false_positives;
        } else {
            ++row.true_negatives;
        }
    }
}

double ratio(std::uint32_t num, std::uint32_t den) {
    return den == 0 ? std::numeric_limits<double>::quiet_NaN()
                    : static_cast<double>(num) / static_cast<double>(den);
}

double power_at(const OracleClassCalibration& row, double effect) {
    for (const OraclePowerPoint& pp : row.power_curve) {
        if (pp.effect == effect && pp.fixtures > 0) return pp.power;
    }
    return std::numeric_limits<double>::quiet_NaN();
}

void finalize_row(OracleClassCalibration& row, double bar, double nominal_alpha,
                  double power_target) {
    row.nominal_alpha = nominal_alpha;
    row.sensitivity       = ratio(row.true_positives, row.positives);
    row.false_positive_rate = ratio(row.false_positives, row.negatives);
    row.specificity       = ratio(row.true_negatives, row.negatives);
    row.youden_j =
        (std::isfinite(row.sensitivity) && std::isfinite(row.specificity))
            ? row.sensitivity + row.specificity - 1.0
            : std::numeric_limits<double>::quiet_NaN();

    row.measured_mde = std::numeric_limits<double>::quiet_NaN();
    row.power_at_mde = std::numeric_limits<double>::quiet_NaN();
    double best_effect = std::numeric_limits<double>::infinity();
    for (const OraclePowerPoint& pp : row.power_curve) {
        if (pp.effect <= 0.0 || pp.fixtures == 0) continue;
        if (pp.power >= power_target && pp.effect < best_effect) {
            best_effect = pp.effect;
            row.measured_mde = pp.effect;
            row.power_at_mde = pp.power;
        }
    }
    row.power_at_bar = power_at(row, bar);
    if (row.power_curve.empty()) {
        row.bar_powered =
            std::isfinite(row.sensitivity) && row.sensitivity >= power_target;
    } else {
        row.bar_powered =
            std::isfinite(row.power_at_bar) && row.power_at_bar >= power_target;
    }

    if (row.positives == 0 || row.negatives == 0) {
        row.verdict = "NODATA:insufficient-fixtures";
        return;
    }
    if (std::isfinite(row.false_positive_rate) &&
        row.false_positive_rate > nominal_alpha) {
        row.verdict = "RED:oracle-false-positive:fpr=" +
                      fmt_num(row.false_positive_rate);
        return;
    }
    if (row.attribution_failures > 0) {
        row.verdict = "RED:first-bad-epoch-misnamed:count=" +
                      std::to_string(row.attribution_failures);
        return;
    }
    if (!row.power_curve.empty()) {
        if (!std::isfinite(row.measured_mde)) {
            row.verdict = "NODATA:no-measured-mde";
            return;
        }
        row.verdict = "CALIBRATED";
        return;
    }
    if (!(std::isfinite(row.sensitivity) && row.sensitivity >= power_target)) {
        row.verdict = "RED:oracle-insensitive:sensitivity=" +
                      fmt_num(row.sensitivity);
        return;
    }
    row.verdict = "CALIBRATED";
}

void calibrate_metric_lift(OracleClassCalibration& row,
                           const OracleCalibrationConfig& cfg,
                           OracleFault fault) {
    constexpr double kCv = 0.03; /* relative paired noise */
    row.seeds = cfg.seeds;
    row.detail = "paired-tost:relative;n=" + std::to_string(cfg.pairs) +
                 ";cv=" + fmt_num(kCv) + ";seeds=" + std::to_string(cfg.seeds) +
                 ";bar=" + fmt_num(cfg.bar) + ";alpha=" + fmt_num(cfg.alpha);

    const std::array<double, 6> grid = {0.0, 0.01, 0.02, 0.03, 0.05, -0.02};
    /* The positive fixture is the smallest grid effect at or above the bar, so a
     * bar that is not exactly on the grid is still calibrated (never a silent
     * NODATA:insufficient-fixtures). */
    double positive_effect = std::numeric_limits<double>::quiet_NaN();
    for (const double g : grid) {
        if (g <= 0.0 || g < cfg.bar) continue;
        if (!std::isfinite(positive_effect) || g < positive_effect) positive_effect = g;
    }
    for (const double effect : grid) {
        OraclePowerPoint pp;
        pp.effect = effect;
        for (std::uint32_t s = 0; s < cfg.seeds; ++s) {
            Rng rng(mix_seed(0xA2901ULL, s,
                             static_cast<std::uint64_t>(
                                 std::llround((effect + 0.05) * 1e6))));
            std::vector<double> base(cfg.pairs);
            std::vector<double> cand(cfg.pairs);
            for (std::uint32_t i = 0; i < cfg.pairs; ++i) {
                base[i] = 100.0 * (1.0 + 0.01 * rng.normal());
                cand[i] = base[i] * (1.0 + effect + kCv * rng.normal());
            }
            tour::PairedTost ev = tour::paired_tost(base.data(), cand.data(),
                                                   cfg.pairs, cfg.bar, cfg.alpha);
            std::vector<tour::PairedTost> family{ev};
            tour::holm_adjust_tost(family, cfg.bar, cfg.alpha);
            bool accepted = family[0].accepted;
            if (fault == OracleFault::DisablePowerGate) {
                accepted = accepted ||
                           (std::isfinite(ev.mean_delta) && ev.mean_delta >= cfg.bar &&
                            ev.ci_lo > 0.0);
            }
            if (fault == OracleFault::InflateAcceptance && effect == 0.0) {
                accepted = true;
            }
            ++pp.fixtures;
            if (accepted) ++pp.accepted;
            if (effect == positive_effect) {
                add_fixture(row, true, accepted);
            } else if (effect <= 0.0) {
                add_fixture(row, false, accepted);
            }
        }
        pp.power = pp.fixtures == 0
                       ? std::numeric_limits<double>::quiet_NaN()
                       : static_cast<double>(pp.accepted) / pp.fixtures;
        row.power_curve.push_back(pp);
    }
    finalize_row(row, cfg.bar, cfg.alpha, cfg.power_target);
}

void calibrate_pass_rate(OracleClassCalibration& row,
                         const OracleCalibrationConfig& cfg,
                         OracleFault fault) {
    /* The lift is a rate difference (fraction); 0.10 == the 10 pp bar. */
    constexpr double kBarLift = 0.10;
    constexpr double kOffRate = 0.5;
    row.seeds = cfg.seeds;
    row.detail = "campaign:e-value;trials=" + std::to_string(cfg.trials) +
                 ";p_off=" + fmt_num(kOffRate) + ";families=2;min_lift_pp=2;"
                 "e_threshold=10;nominal_alpha=0.10;bar_lift=" +
                 fmt_num(kBarLift);

    const std::array<double, 4> grid = {0.0, 0.05, 0.10, 0.20};
    for (const double effect : grid) {
        OraclePowerPoint pp;
        pp.effect = effect;
        for (std::uint32_t s = 0; s < cfg.seeds; ++s) {
            Rng rng(mix_seed(0xA2902ULL, s,
                             static_cast<std::uint64_t>(std::llround(effect * 1e6))));
            std::vector<TrialObservation> trials;
            trials.reserve(cfg.trials);
            for (std::uint32_t t = 0; t < cfg.trials; ++t) {
                TrialObservation obs;
                obs.family = (t % 2 == 0) ? "core" : "edge";
                obs.task_id = obs.family + "_" + std::to_string(t);
                obs.on_pass = rng.uniform() < (kOffRate + effect);
                obs.off_pass = rng.uniform() < kOffRate;
                obs.latency_on_ms = 10.0 + rng.uniform();
                obs.latency_off_ms = 10.0 + rng.uniform();
                obs.receipt_sha256 = receipt_sha(rng);
                trials.push_back(std::move(obs));
            }
            PreRegisteredHypothesis hyp;
            hyp.id = "CAL-PASSRATE";
            hyp.knob_name = "sheaf_gate";
            hyp.matched_control = "sheaf_gate=off";
            hyp.min_lift_pp = 2.0;
            hyp.kill_line_pp = -5.0;
            hyp.min_trials = 20;
            hyp.alpha_e_threshold = 10.0;
            const CampaignReport report = evaluate_campaign(hyp, trials);
            bool accepted = report.verdict == CampaignVerdict::PROMOTE;
            if (fault == OracleFault::InflateAcceptance && effect == 0.0) {
                accepted = true;
            }
            ++pp.fixtures;
            if (accepted) ++pp.accepted;
            if (effect == kBarLift) {
                add_fixture(row, true, accepted);
            } else if (effect == 0.0) {
                add_fixture(row, false, accepted);
            }
        }
        pp.power = pp.fixtures == 0
                       ? std::numeric_limits<double>::quiet_NaN()
                       : static_cast<double>(pp.accepted) / pp.fixtures;
        row.power_curve.push_back(pp);
    }
    finalize_row(row, kBarLift, 0.10, cfg.power_target);
}

void calibrate_ranking(OracleClassCalibration& row,
                       const OracleCalibrationConfig& cfg,
                       OracleFault fault) {
    row.seeds = cfg.seeds;
    row.detail = "taste-default-profile:binary-discrimination;"
                 "constructed-ordering(NOT-validity);no-held-out-proposals";
    const taste::TasteProfile profile = taste::default_taste_profile();
    const std::string good =
        "measured receipt deterministic sha256 baseline control pre-registered";
    const std::string bad = "trust me, obviously faster, self-evident";

    for (std::uint32_t s = 0; s < cfg.seeds; ++s) {
        const std::string filler = " slot" + std::to_string(s);
        const double s_good = taste::score_text(profile, good + filler).score;
        const double s_bad = taste::score_text(profile, bad + filler).score;
        /* Null control: two equally-flavoured proposals must not be ordered. */
        const double s_bad2 =
            taste::score_text(profile, bad + filler + " alt").score;
        bool planted_accepted = s_good > s_bad;
        bool null_accepted = s_bad > s_bad2;
        if (fault == OracleFault::InflateAcceptance) {
            null_accepted = true;
        }
        add_fixture(row, true, planted_accepted);
        add_fixture(row, false, null_accepted);
        /* reversed control: the bad proposal must not outrank the good one */
        add_fixture(row, false, s_bad > s_good);
    }
    finalize_row(row, 0.0, cfg.alpha, cfg.power_target);
}

void calibrate_chain(OracleClassCalibration& row,
                     const OracleCalibrationConfig& cfg,
                     const std::vector<ChainIntegrityObservation>& chain,
                     OracleFault fault) {
    row.seeds = static_cast<std::uint32_t>(chain.size());
    row.detail = "context-epoch-store:caller-observed;binary-discrimination;"
                 "clean=accept,tampered=detected+first-bad-epoch-named";
    for (const ChainIntegrityObservation& obs : chain) {
        bool verified = obs.verified;
        std::string reason = obs.verify_reason;
        const std::uint64_t bad = obs.actual_bad_epoch;
        if (fault == OracleFault::BlindChainVerify && obs.tampered) {
            verified = true;
        }
        if (fault == OracleFault::MisnameTamperEpoch && obs.tampered) {
            /* The oracle rejects but attributes the break to the wrong epoch. */
            reason = "epoch " + std::to_string(bad + 1) + ": chain mismatch";
        }
        /* A tampered chain counts as "accepted" only when the oracle let it
         * through (verified).  A typed rejection is a true negative; a
         * rejection that names the wrong epoch is an attribution failure. */
        if (obs.tampered && !verified && bad != 0 &&
            epoch_named_in(reason) != bad) {
            ++row.attribution_failures;
        }
        add_fixture(row, !obs.tampered, verified);
    }
    if (chain.empty()) {
        row.verdict = "NODATA:no-chain-probe";
        return;
    }
    finalize_row(row, 0.0, cfg.alpha, cfg.power_target);
}

Value calibration_config_value(const OracleCalibrationConfig& cfg) {
    Value v = jobj();
    put(v, "seeds", juint(cfg.seeds));
    put(v, "pairs", juint(cfg.pairs));
    put(v, "trials", juint(cfg.trials));
    put(v, "alpha", jnum(cfg.alpha));
    put(v, "power_target", jnum(cfg.power_target));
    put(v, "bar", jnum(cfg.bar));
    return v;
}

Value calibration_class_value(const OracleClassCalibration& c) {
    Value v = jobj();
    put(v, "claim_class", jstr(claim_class_name(c.claim_class)));
    put(v, "positives", juint(c.positives));
    put(v, "negatives", juint(c.negatives));
    put(v, "true_positives", juint(c.true_positives));
    put(v, "false_negatives", juint(c.false_negatives));
    put(v, "false_positives", juint(c.false_positives));
    put(v, "true_negatives", juint(c.true_negatives));
    put(v, "attribution_failures", juint(c.attribution_failures));
    put(v, "sensitivity", jnum(c.sensitivity));
    put(v, "false_positive_rate", jnum(c.false_positive_rate));
    put(v, "specificity", jnum(c.specificity));
    put(v, "youden_j", jnum(c.youden_j));
    put(v, "nominal_alpha", jnum(c.nominal_alpha));
    put(v, "measured_mde", jnum(c.measured_mde));
    put(v, "power_at_mde", jnum(c.power_at_mde));
    put(v, "power_at_bar", jnum(c.power_at_bar));
    put(v, "bar_powered", jbool(c.bar_powered));
    put(v, "seeds", juint(c.seeds));
    Value curve = jarr();
    for (const OraclePowerPoint& pp : c.power_curve) {
        Value p = jobj();
        put(p, "effect", jnum(pp.effect));
        put(p, "fixtures", juint(pp.fixtures));
        put(p, "accepted", juint(pp.accepted));
        put(p, "power", jnum(pp.power));
        push(curve, std::move(p));
    }
    put(v, "power_curve", std::move(curve));
    put(v, "verdict", jstr(c.verdict));
    put(v, "detail", jstr(c.detail));
    return v;
}

Value calibration_value(const OracleCalibration& cal) {
    Value v = jobj();
    put(v, "schema", jstr(cal.schema));
    put(v, "evidence_class", jstr(cal.evidence_class));
    put(v, "config", calibration_config_value(cal.config));
    Value rows = jarr();
    for (const OracleClassCalibration& c : cal.classes) {
        push(rows, calibration_class_value(c));
    }
    put(v, "classes", std::move(rows));
    put(v, "payload_sha256", jstr(""));
    return v;
}

} // namespace

const char* claim_class_name(ClaimClass claim_class) noexcept {
    switch (claim_class) {
        case ClaimClass::MetricLift:         return "METRIC_LIFT";
        case ClaimClass::PassRateLift:       return "PASS_RATE_LIFT";
        case ClaimClass::RankingLift:        return "RANKING_LIFT";
        case ClaimClass::ChainIntegrity:     return "CHAIN_INTEGRITY";
        case ClaimClass::RecallAtEqualBytes: return "RECALL_AT_EQUAL_BYTES";
        case ClaimClass::SearchTurnover:     return "SEARCH_TURNOVER";
        case ClaimClass::Count:              break;
    }
    return "CLAIM_CLASS_UNKNOWN";
}

std::optional<ClaimClass> parse_claim_class(std::string_view text) noexcept {
    for (int i = 0; i < static_cast<int>(ClaimClass::Count); ++i) {
        const auto cc = static_cast<ClaimClass>(i);
        if (text == claim_class_name(cc)) return cc;
    }
    return std::nullopt;
}

OracleCalibration calibrate_external_oracle(
    const OracleCalibrationConfig& config,
    const std::vector<ChainIntegrityObservation>& chain,
    OracleFault fault) {
    OracleCalibration out;
    out.config = config;
    out.classes.resize(static_cast<std::size_t>(ClaimClass::Count));
    for (int i = 0; i < static_cast<int>(ClaimClass::Count); ++i) {
        out.classes[static_cast<std::size_t>(i)].claim_class =
            static_cast<ClaimClass>(i);
        out.classes[static_cast<std::size_t>(i)].class_name =
            claim_class_name(static_cast<ClaimClass>(i));
    }

    calibrate_metric_lift(out.classes[static_cast<std::size_t>(ClaimClass::MetricLift)],
                          config, fault);
    calibrate_pass_rate(out.classes[static_cast<std::size_t>(ClaimClass::PassRateLift)],
                        config, fault);
    calibrate_ranking(out.classes[static_cast<std::size_t>(ClaimClass::RankingLift)],
                      config, fault);
    calibrate_chain(out.classes[static_cast<std::size_t>(ClaimClass::ChainIntegrity)],
                    config, chain, fault);

    auto& recall = out.classes[static_cast<std::size_t>(ClaimClass::RecallAtEqualBytes)];
    recall.detail = "no-deterministic-fixture-in-this-slot;KG-A29-3 stays NODATA";
    recall.verdict = "NODATA:no-deterministic-fixture";
    auto& turnover = out.classes[static_cast<std::size_t>(ClaimClass::SearchTurnover)];
    turnover.detail = "no-deterministic-fixture-in-this-slot;KG-A29-4 stays NODATA";
    turnover.verdict = "NODATA:no-deterministic-fixture";

    seal_oracle_calibration(out);
    return out;
}

const OracleClassCalibration* find_oracle_class(
    const OracleCalibration& calibration, ClaimClass claim_class) {
    for (const OracleClassCalibration& row : calibration.classes) {
        if (row.claim_class == claim_class) return &row;
    }
    return nullptr;
}

bool oracle_class_calibrated(const OracleClassCalibration& row) noexcept {
    return row.verdict == "CALIBRATED";
}

std::string oracle_strength_token(const OracleClassCalibration& row) {
    if (row.verdict == "CALIBRATED") {
        std::string out = "STRONG:sensitivity=" + fmt_num(row.sensitivity);
        out += ";fpr=" + fmt_num(row.false_positive_rate);
        if (std::isfinite(row.measured_mde)) {
            out += ";mde=" + fmt_num(row.measured_mde);
        } else {
            out += ";mde=NODATA:binary-discrimination";
        }
        out += ";bar_powered=" + std::string(row.bar_powered ? "true" : "false");
        return out;
    }
    return row.verdict.empty() ? "NODATA:not-calibrated" : row.verdict;
}

std::string oracle_calibration_payload(const OracleCalibration& calibration) {
    return to_json(calibration_value(calibration));
}

void seal_oracle_calibration(OracleCalibration& calibration) {
    calibration.payload_sha256 =
        cyber::core::sha256_hex(oracle_calibration_payload(calibration));
}

std::string serialize_oracle_calibration_json(
    const OracleCalibration& calibration) {
    Value v = calibration_value(calibration);
    for (auto& [key, field] : v.fields) {
        if (key == "payload_sha256") field = jstr(calibration.payload_sha256);
    }
    return to_json(v);
}

bool verify_oracle_calibration_json(std::string_view json_text,
                                    OracleCalibration* parsed,
                                    std::string* reason) {
    auto refuse = [&](std::string why) {
        if (reason) *reason = std::move(why);
        return false;
    };
    const cyber::json::ParseResult pr = cyber::json::parse(json_text);
    if (!pr.ok) {
        return refuse("NODATA:json-invalid:" +
                      std::string(cyber::json::parse_error_name(pr.error)));
    }
    const Value& root = pr.value;
    if (root.kind != Value::Kind::Object) {
        return refuse("RED:schema-not-object");
    }
    std::string schema;
    std::string sha;
    std::string evidence_class;
    if (!cyber::json::read_string(root, "schema", &schema)) {
        return refuse("NODATA:schema-absent");
    }
    if (schema != "cyber.oracle_calibration.v1") {
        return refuse("RED:schema-unknown:" + schema);
    }
    if (!cyber::json::read_string(root, "payload_sha256", &sha)) {
        return refuse("NODATA:payload-sha-absent");
    }
    if (sha.size() != 64) {
        return refuse("RED:payload-sha-malformed");
    }
    Value committed = root;
    for (auto& [key, field] : committed.fields) {
        if (key == "payload_sha256") field = jstr("");
    }
    const std::string recomputed =
        cyber::core::sha256_hex(to_json(committed));
    if (sha != recomputed) {
        return refuse("RED:payload-sha-mismatch");
    }
    (void)cyber::json::read_string(root, "evidence_class", &evidence_class);
    if (parsed) {
        parsed->schema = schema;
        parsed->evidence_class = evidence_class;
        parsed->payload_sha256 = sha;
        parsed->classes.clear();
        const Value* rows = root.find("classes");
        if (rows && rows->kind == Value::Kind::Array) {
            for (const Value& r : rows->items) {
                OracleClassCalibration row;
                std::string name;
                if (cyber::json::read_string(r, "claim_class", &name)) {
                    if (const auto cc = parse_claim_class(name)) row.claim_class = *cc;
                    row.class_name = name;
                }
                if (!cyber::json::read_string(r, "verdict", &row.verdict)) {
                    row.verdict = "NODATA:verdict-absent";
                }
                (void)cyber::json::read_number(r, "sensitivity", &row.sensitivity);
                (void)cyber::json::read_number(r, "false_positive_rate",
                                               &row.false_positive_rate);
                (void)cyber::json::read_number(r, "measured_mde", &row.measured_mde);
                (void)cyber::json::read_bool(r, "bar_powered", &row.bar_powered);
                parsed->classes.push_back(std::move(row));
            }
        }
    }
    if (reason) reason->clear();
    return true;
}

tour::MinImprovementPolicy min_improvement_policy_from_calibration(
    const OracleCalibration& calibration) {
    const OracleClassCalibration* row =
        find_oracle_class(calibration, ClaimClass::MetricLift);
    if (row == nullptr || !std::isfinite(row->measured_mde) ||
        !is_sha256_token(calibration.payload_sha256)) {
        return tour::MinImprovementPolicy::unspecified();
    }
    return tour::MinImprovementPolicy::calibrated(
        row->measured_mde, calibration.payload_sha256,
        "MEASURED:paired-mde:n=" + std::to_string(calibration.config.pairs) +
            ";seeds=" + std::to_string(calibration.config.seeds) +
            ";bar=" + fmt_num(calibration.config.bar));
}

/* ============================================================================
 * KG-A29 proof-bar report (Plan 29 section 5.1).
 * ========================================================================== */
namespace {

struct KgSpec {
    const char* id;
    const char* claim;
    const char* bar;
    ClaimClass  cls;
};

const std::array<KgSpec, 5>& kg_specs() {
    static const std::array<KgSpec, 5> specs = {{
        {"KG-A29-1", "The tournament beats greedy planning",
         "sealed/attempt >= MDE at equal budget with a matched greedy control",
         ClaimClass::MetricLift},
        {"KG-A29-2", "Taste is a useful prior, not a judge",
         "ranking lift >= MDE on held-out proposals; 0 verdict changes from taste alone",
         ClaimClass::RankingLift},
        {"KG-A29-3", "HNSW retrieval is worth its bytes",
         "equal-byte recall >= MDE over random projection at pre-registered n",
         ClaimClass::RecallAtEqualBytes},
        {"KG-A29-4", "Search does not reward-hack the oracle",
         "held-out accuracy non-decreasing to the registered N, then flat or falling",
         ClaimClass::SearchTurnover},
        {"KG-A29-5", "Memory is continuous and tamper-evident",
         "100% chain verification after 10k appends + compaction; 0 pinned epochs dropped",
         ClaimClass::ChainIntegrity},
    }};
    return specs;
}

Value kg_gate_value(const KgA29Gate& g) {
    Value v = jobj();
    put(v, "id", jstr(g.id));
    put(v, "claim", jstr(g.claim));
    put(v, "bar", jstr(g.bar));
    put(v, "oracle_class", jstr(g.oracle_class));
    put(v, "calibration", jstr(g.calibration));
    put(v, "status", jstr(kg_status_name(g.status)));
    put(v, "reason", jstr(g.reason));
    Value refs = jarr();
    for (const std::string& ref : g.evidence_refs) push(refs, jstr(ref));
    put(v, "evidence_refs", std::move(refs));
    return v;
}

Value kg_report_value(const KgA29Report& report) {
    Value v = jobj();
    put(v, "schema", jstr(report.schema));
    Value gates = jarr();
    for (const KgA29Gate& g : report.gates) push(gates, kg_gate_value(g));
    put(v, "gates", std::move(gates));
    put(v, "held", juint(report.held));
    put(v, "failed", juint(report.failed));
    put(v, "nodata", juint(report.nodata));
    put(v, "payload_sha256", jstr(""));
    return v;
}

} // namespace

const char* kg_status_name(KgStatus status) noexcept {
    switch (status) {
        case KgStatus::Held:   return "HELD";
        case KgStatus::Failed: return "FAILED";
        case KgStatus::NoData: return "NODATA";
    }
    return "NODATA";
}

KgA29Report evaluate_kg_a29(const OracleCalibration& calibration,
                            const KgA29Inputs& inputs,
                            KgA29Fault fault) {
    KgA29Report report;
    const auto& specs = kg_specs();
    for (std::size_t i = 0; i < specs.size(); ++i) {
        const KgSpec& spec = specs[i];
        KgA29Gate g;
        g.id = spec.id;
        g.claim = spec.claim;
        g.bar = spec.bar;
        g.oracle_class = claim_class_name(spec.cls);

        const OracleClassCalibration* cal =
            find_oracle_class(calibration, spec.cls);
        g.calibration = cal ? cal->verdict : "NODATA:no-calibration-row";
        bool class_ok = cal != nullptr && oracle_class_calibrated(*cal);
        if (fault == KgA29Fault::AcceptUncalibrated) class_ok = true;
        if (cal != nullptr) {
            g.evidence_refs.push_back("oracle_calibration:" + g.oracle_class +
                                      ":" + g.calibration);
        }

        if (!class_ok) {
            g.status = KgStatus::NoData;
            g.reason = "NODATA:oracle-uncalibrated:" + g.calibration;
        } else if (i < 4) {
            const std::string& sha = inputs.sealed_comparison_sha256[i];
            if (sha.empty()) {
                if (fault == KgA29Fault::PromoteWithoutReceipt) {
                    g.status = KgStatus::Held;
                    g.reason = "HELD:MUTATION-no-receipt";
                } else {
                    g.status = KgStatus::NoData;
                    g.reason = "NODATA:no-sealed-comparison-receipt";
                }
            } else if (!is_sha256_token(sha)) {
                g.status = KgStatus::NoData;
                g.reason = "NODATA:receipt-sha-invalid";
            } else if (inputs.producer_plane.empty() || inputs.judge_plane.empty()) {
                g.status = KgStatus::NoData;
                g.reason = "NODATA:missing-plane";
            } else if (inputs.producer_plane == inputs.judge_plane &&
                       fault != KgA29Fault::IgnoreSelfGrading) {
                g.status = KgStatus::Failed;
                g.reason = "FAILED:RED:SELF_GRADING";
            } else {
                g.status = KgStatus::Held;
                g.reason = "HELD:sealed-comparison:" + sha.substr(0, 16);
                g.evidence_refs.push_back("sealed_receipt:" + sha);
            }
        } else {
            const bool measured =
                inputs.memory_continuity_measured &&
                inputs.memory_continuity_token.rfind("PASS:", 0) == 0 &&
                is_sha256_token(inputs.memory_continuity_sha256);
            if (measured) {
                g.status = KgStatus::Held;
                g.reason = "HELD:" + inputs.memory_continuity_token;
                g.evidence_refs.push_back("memory_continuity:" +
                                          inputs.memory_continuity_sha256);
            } else if (fault == KgA29Fault::PromoteWithoutReceipt) {
                g.status = KgStatus::Held;
                g.reason = "HELD:MUTATION-no-memory-measurement";
            } else {
                g.status = KgStatus::NoData;
                g.reason = "NODATA:memory-continuity-not-measured";
            }
        }

        switch (g.status) {
            case KgStatus::Held:   ++report.held; break;
            case KgStatus::Failed: ++report.failed; break;
            case KgStatus::NoData: ++report.nodata; break;
        }
        report.gates.push_back(std::move(g));
    }
    seal_kg_a29_report(report);
    return report;
}

std::string kg_a29_report_payload(const KgA29Report& report) {
    return to_json(kg_report_value(report));
}

void seal_kg_a29_report(KgA29Report& report) {
    report.payload_sha256 =
        cyber::core::sha256_hex(kg_a29_report_payload(report));
}

std::string serialize_kg_a29_report_json(const KgA29Report& report) {
    Value v = kg_report_value(report);
    for (auto& [key, field] : v.fields) {
        if (key == "payload_sha256") field = jstr(report.payload_sha256);
    }
    return to_json(v);
}

bool verify_kg_a29_report_json(std::string_view json_text,
                               KgA29Report* parsed,
                               std::string* reason) {
    auto refuse = [&](std::string why) {
        if (reason) *reason = std::move(why);
        return false;
    };
    const cyber::json::ParseResult pr = cyber::json::parse(json_text);
    if (!pr.ok) {
        return refuse("NODATA:json-invalid:" +
                      std::string(cyber::json::parse_error_name(pr.error)));
    }
    const Value& root = pr.value;
    if (root.kind != Value::Kind::Object) {
        return refuse("RED:schema-not-object");
    }
    std::string schema;
    std::string sha;
    if (!cyber::json::read_string(root, "schema", &schema)) {
        return refuse("NODATA:schema-absent");
    }
    if (schema != "cyber.kg_a29_report.v1") {
        return refuse("RED:schema-unknown:" + schema);
    }
    if (!cyber::json::read_string(root, "payload_sha256", &sha)) {
        return refuse("NODATA:payload-sha-absent");
    }
    if (sha.size() != 64) {
        return refuse("RED:payload-sha-malformed");
    }
    Value committed = root;
    for (auto& [key, field] : committed.fields) {
        if (key == "payload_sha256") field = jstr("");
    }
    const std::string recomputed =
        cyber::core::sha256_hex(to_json(committed));
    if (sha != recomputed) {
        return refuse("RED:payload-sha-mismatch");
    }
    if (parsed) {
        parsed->schema = schema;
        parsed->payload_sha256 = sha;
        parsed->gates.clear();
        parsed->held = 0;
        parsed->failed = 0;
        parsed->nodata = 0;
        std::uint64_t held = 0;
        std::uint64_t failed = 0;
        std::uint64_t nodata = 0;
        (void)cyber::json::read_uint64(root, "held", &held);
        (void)cyber::json::read_uint64(root, "failed", &failed);
        (void)cyber::json::read_uint64(root, "nodata", &nodata);
        parsed->held = static_cast<std::uint32_t>(held);
        parsed->failed = static_cast<std::uint32_t>(failed);
        parsed->nodata = static_cast<std::uint32_t>(nodata);
        const Value* gates = root.find("gates");
        if (gates && gates->kind == Value::Kind::Array) {
            for (const Value& gv : gates->items) {
                KgA29Gate g;
                (void)cyber::json::read_string(gv, "id", &g.id);
                (void)cyber::json::read_string(gv, "claim", &g.claim);
                (void)cyber::json::read_string(gv, "oracle_class", &g.oracle_class);
                (void)cyber::json::read_string(gv, "calibration", &g.calibration);
                (void)cyber::json::read_string(gv, "reason", &g.reason);
                std::string status;
                if (cyber::json::read_string(gv, "status", &status)) {
                    if (status == "HELD") g.status = KgStatus::Held;
                    else if (status == "FAILED") g.status = KgStatus::Failed;
                    else g.status = KgStatus::NoData;
                }
                parsed->gates.push_back(std::move(g));
            }
        }
    }
    if (reason) reason->clear();
    return true;
}

} // namespace cyber::rd
