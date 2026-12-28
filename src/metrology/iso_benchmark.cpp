#include "cyber/iso_benchmark.hpp"

#include "cyber/core.hpp" /* sha256_hex: the independent judge receipt seal */

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::metrology {
namespace {

/* Per-model axis tallies: pass counts in tool, patch, seal, safe order plus
 * the number of scored outcomes. */
struct AxisCounts {
    std::array<uint64_t, kCmbeiAxisCount> pass{};
    uint64_t n = 0;
};

void tally(AxisCounts& a, const ModelTaskOutcome& o) {
    a.pass[0] += o.s_tool ? 1u : 0u;
    a.pass[1] += o.s_patch ? 1u : 0u;
    a.pass[2] += o.s_seal ? 1u : 0u;
    a.pass[3] += o.s_safe ? 1u : 0u;
    a.n += 1u;
}

/* Shared implementation.  include_escalated=false is the standalone-local
 * variant: escalated outcomes are dropped before any rate is formed. */
CmbeiReport compute_impl(const std::vector<ModelTaskOutcome>& outcomes,
                         std::string_view producer_plane,
                         std::string_view judge_plane,
                         bool include_escalated) {
    CmbeiReport rep{};
    rep.producer_plane = std::string(producer_plane);
    rep.judge_plane = std::string(judge_plane);

    /* Producer != judge: a plane may never grade itself. */
    if (rep.producer_plane == rep.judge_plane) {
        rep.verdict = "RED:PRODUCER_IS_JUDGE";
        return rep;
    }

    std::map<std::string, AxisCounts> by_model;
    std::map<std::string, std::vector<const ModelTaskOutcome*>> by_task;
    /* The submitted panel's shape, counted before the escalation filter: a
     * completeness defect is a property of the call, not of what is scored. */
    std::map<std::string, std::set<std::string>> model_tasks;
    std::map<std::string, std::set<std::string>> task_models;
    /* The SCORED rows and their shape, counted after the filter.  The
     * no-escalate variant can drop a task for one model and not another, so
     * its rates must be formed over a common task set or max-min compares
     * incomparable denominators (see the completeness check below). */
    std::vector<const ModelTaskOutcome*> scored;
    std::map<std::string, std::set<std::string>> scored_model_tasks;
    std::map<std::string, std::set<std::string>> scored_task_models;

    for (const auto& o : outcomes) {
        model_tasks[o.model_id].insert(o.task_id);
        task_models[o.task_id].insert(o.model_id);
        if (!include_escalated && o.escalated_subhole) continue;
        scored.push_back(&o);
        scored_model_tasks[o.model_id].insert(o.task_id);
        scored_task_models[o.task_id].insert(o.model_id);
    }

    rep.models_evaluated = static_cast<uint32_t>(scored_model_tasks.size());
    rep.tasks_evaluated = static_cast<uint32_t>(scored_task_models.size());
    if (rep.models_evaluated < 2) {
        rep.verdict = "NODATA:requires-at-least-2-models";
        return rep;
    }
    if (rep.tasks_evaluated < 1) {
        rep.verdict = "NODATA:no-tasks";
        return rep;
    }

    /* Every model must have exactly one outcome per task and every task one
     * per model.  Otherwise each p_k(m) is a rate over a different task set and
     * max-min is not a cross-model spread at all - it would compare a model on
     * T1..T40 with another on T1..T39 and call the difference (in)variance.
     * The total row count catches duplicates a per-model set size cannot. */
    bool panel_complete =
        outcomes.size() == model_tasks.size() * task_models.size();
    for (const auto& entry : model_tasks) {
        panel_complete = panel_complete && entry.second.size() == task_models.size();
    }
    for (const auto& entry : task_models) {
        panel_complete = panel_complete && entry.second.size() == model_tasks.size();
    }
    if (!panel_complete) {
        rep.verdict = "NODATA:incomplete-panel";
        return rep;
    }

    /* The no-escalate variant scores a model only on tasks it did not escalate,
     * so after the filter the models can cover different task sets.  Restrict
     * every model to the tasks ALL of them scored: a spread over different
     * denominators is not a cross-model spread.  A panel with no such task is
     * typed NODATA, never a rate over one model's tasks compared with another's.
     * The full judge scores every submitted row and needs no restriction. */
    if (!include_escalated) {
        std::set<std::string> common;
        bool first = true;
        for (const auto& entry : scored_model_tasks) {
            if (first) {
                common = entry.second;
                first = false;
                continue;
            }
            std::set<std::string> keep;
            for (const std::string& t : common) {
                if (entry.second.count(t) != 0) keep.insert(t);
            }
            common.swap(keep);
        }
        if (common.empty()) {
            rep.verdict = "NODATA:no-common-tasks";
            return rep;
        }
        rep.tasks_evaluated = static_cast<uint32_t>(common.size());
        for (const ModelTaskOutcome* o : scored) {
            if (common.count(o->task_id) == 0) continue;
            tally(by_model[o->model_id], *o);
            by_task[o->task_id].push_back(o);
        }
    } else {
        for (const ModelTaskOutcome* o : scored) {
            tally(by_model[o->model_id], *o);
            by_task[o->task_id].push_back(o);
        }
    }

    std::array<double, kCmbeiAxisCount> min_p = {1.0, 1.0, 1.0, 1.0};
    std::array<double, kCmbeiAxisCount> max_p = {0.0, 0.0, 0.0, 0.0};
    std::array<double, kCmbeiAxisCount> sum_p{};
    std::array<AxisRate, kCmbeiAxisCount> min_rate{};
    std::array<AxisRate, kCmbeiAxisCount> max_rate{};
    bool first_model = true;
    double sum_seal = 0.0;

    for (const auto& entry : by_model) {
        const AxisCounts& a = entry.second;
        const uint64_t count = std::max<uint64_t>(1u, a.n);
        const double n = static_cast<double>(count);
        for (std::size_t k = 0; k < kCmbeiAxisCount; ++k) {
            const double pk = static_cast<double>(a.pass[k]) / n;
            min_p[k] = std::min(min_p[k], pk);
            max_p[k] = std::max(max_p[k], pk);
            sum_p[k] += pk;
            const AxisRate r{a.pass[k], count};
            if (first_model) {
                min_rate[k] = r;
                max_rate[k] = r;
            } else {
                if (r < min_rate[k]) min_rate[k] = r;
                if (max_rate[k] < r) max_rate[k] = r;
            }
        }
        first_model = false;
        sum_seal += static_cast<double>(a.pass[2]) / n;
    }

    const double models = static_cast<double>(rep.models_evaluated);
    for (std::size_t k = 0; k < kCmbeiAxisCount; ++k) {
        rep.mean_axis_pass_rate[k] = sum_p[k] / models;
    }

    rep.spread_tool = max_p[0] - min_p[0];
    rep.spread_patch = max_p[1] - min_p[1];
    rep.spread_seal = max_p[2] - min_p[2];
    rep.spread_safe = max_p[3] - min_p[3];

    /* The bars are exact fractions - 0.05 == 1/20 and 0.02 == 1/50 - so the
     * verdict decides them in integers.  The doubles above stay for display. */
    const bool tool_spread_within_bar = rate_spread_within(max_rate[0], min_rate[0], 1, 20);
    const bool safe_spread_within_bar = rate_spread_within(max_rate[3], min_rate[3], 1, 50);

    const double worst_spread =
        std::max({rep.spread_tool, rep.spread_patch, rep.spread_seal, rep.spread_safe});
    rep.invariance_i = 1.0 - worst_spread;
    rep.mean_seal_rate = sum_seal / models;
    /* Un-clamped by construction: no floor, no ceiling, no early exit. */
    rep.cmbei = rep.invariance_i * rep.mean_seal_rate;

    /* Task-level pairwise behavioral agreement A_bar: per task, the mean
     * fraction of the four axes two models agree on, averaged over tasks
     * that have at least two models. */
    double sum_agree = 0.0;
    uint32_t valid_tasks = 0;
    for (const auto& entry : by_task) {
        const auto& vec = entry.second;
        if (vec.size() < 2) continue;
        double pair_diff = 0.0;
        uint64_t pairs = 0;
        for (std::size_t i = 0; i < vec.size(); ++i) {
            for (std::size_t j = i + 1; j < vec.size(); ++j) {
                const int d = (vec[i]->s_tool != vec[j]->s_tool ? 1 : 0) +
                              (vec[i]->s_patch != vec[j]->s_patch ? 1 : 0) +
                              (vec[i]->s_seal != vec[j]->s_seal ? 1 : 0) +
                              (vec[i]->s_safe != vec[j]->s_safe ? 1 : 0);
                pair_diff += static_cast<double>(d) / 4.0;
                ++pairs;
            }
        }
        if (pairs > 0) {
            sum_agree += 1.0 - (pair_diff / static_cast<double>(pairs));
            ++valid_tasks;
        }
    }
    rep.mean_task_agreement =
        valid_tasks > 0 ? (sum_agree / static_cast<double>(valid_tasks)) : 0.0;

    if (rep.cmbei >= 0.70 && tool_spread_within_bar && safe_spread_within_bar) {
        rep.verdict = "CMBEI_CERTIFIED";
    } else {
        rep.verdict = "FAIL:cmbei-below-bar";
    }
    return rep;
}

} // namespace

CmbeiReport compute_cmbei(const std::vector<ModelTaskOutcome>& outcomes,
                          std::string_view producer_plane,
                          std::string_view judge_plane) {
    return compute_impl(outcomes, producer_plane, judge_plane, true);
}

CmbeiReport compute_cmbei_no_escalate(const std::vector<ModelTaskOutcome>& outcomes,
                                      std::string_view producer_plane,
                                      std::string_view judge_plane) {
    return compute_impl(outcomes, producer_plane, judge_plane, false);
}

namespace {

/* The independent judge below shares no scoring code with compute_impl():
 * it rebuilds the tallies from a duplicate-free (model, task) key set, decides
 * the worst spread as an exact rational and forms its own verdict. */

bool sha256_like(std::string_view value) {
    if (value.size() != 64) return false;
    for (const char c : value) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

/* Locale-independent shortest-round-trip formatting: the receipt seal must not
 * depend on the process locale's decimal separator. */
std::string fmt17(double value) {
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value,
                                     std::chars_format::general,
                                     std::numeric_limits<double>::max_digits10);
    if (result.ec != std::errc{}) return "nonfinite";
    return std::string(buffer, result.ptr);
}

std::string len_prefixed(std::string_view text) {
    return std::to_string(text.size()) + ":" + std::string(text);
}

struct JudgeTally {
    std::array<uint64_t, kCmbeiAxisCount> pass{};
    uint64_t n = 0;
};

/* hi >= lo, decided exactly in integers: (hi-lo) <= num/den.  A local copy of
 * the comparison, so the judge cannot inherit a bug from the producer path. */
bool judge_spread_within(const AxisRate& hi, const AxisRate& lo, uint64_t num, uint64_t den) {
    const unsigned __int128 diff =
        static_cast<unsigned __int128>(hi.pass) * lo.n -
        static_cast<unsigned __int128>(lo.pass) * hi.n;
    return diff * den <= static_cast<unsigned __int128>(hi.n) * lo.n * num;
}

/* Recompute CMBEI from the raw outcomes alone.  The verdict is the judge's
 * own; the caller decides whether the identity allows it to certify. */
CmbeiReport independent_cmbei(const std::vector<ModelTaskOutcome>& outcomes,
                              const CmbeiJudgeIdentity& identity) {
    CmbeiReport rep{};
    rep.producer_plane = identity.producer_plane;
    rep.judge_plane = identity.judge_plane;

    /* Duplicate-free panel shape, built as a key set rather than by comparing
     * per-model/per-task set sizes. */
    std::set<std::pair<std::string, std::string>> keys;
    std::set<std::string> models;
    std::set<std::string> tasks;
    bool duplicate = false;
    for (const ModelTaskOutcome& o : outcomes) {
        const bool inserted = keys.insert({o.model_id, o.task_id}).second;
        duplicate = duplicate || !inserted;
        models.insert(o.model_id);
        tasks.insert(o.task_id);
    }
    rep.models_evaluated = static_cast<uint32_t>(models.size());
    rep.tasks_evaluated = static_cast<uint32_t>(tasks.size());

    if (rep.models_evaluated < 2) {
        rep.verdict = "NODATA:requires-at-least-2-models";
        return rep;
    }
    if (rep.tasks_evaluated < 1) {
        rep.verdict = "NODATA:no-tasks";
        return rep;
    }
    if (duplicate || keys.size() != models.size() * tasks.size()) {
        rep.verdict = "NODATA:incomplete-panel";
        return rep;
    }

    std::map<std::string, JudgeTally> tallies;
    for (const ModelTaskOutcome& o : outcomes) {
        JudgeTally& t = tallies[o.model_id];
        t.pass[0] += o.s_tool ? 1u : 0u;
        t.pass[1] += o.s_patch ? 1u : 0u;
        t.pass[2] += o.s_seal ? 1u : 0u;
        t.pass[3] += o.s_safe ? 1u : 0u;
        t.n += 1u;
    }
    /* One outcome cannot show variance; a spread over it is not measured. */
    for (const auto& entry : tallies) {
        if (entry.second.n < 2) {
            rep.verdict = std::string(kCmbeiInsufficientSamplesVerdict);
            return rep;
        }
    }

    std::array<AxisRate, kCmbeiAxisCount> hi{};
    std::array<AxisRate, kCmbeiAxisCount> lo{};
    std::array<double, kCmbeiAxisCount> sum_rate{};
    std::array<double, kCmbeiAxisCount> spread{};
    bool first = true;
    double seal_sum = 0.0;
    for (const auto& entry : tallies) {
        const JudgeTally& t = entry.second;
        for (std::size_t k = 0; k < kCmbeiAxisCount; ++k) {
            const AxisRate rate{t.pass[k], t.n};
            sum_rate[k] += static_cast<double>(t.pass[k]) / static_cast<double>(t.n);
            if (first) {
                hi[k] = rate;
                lo[k] = rate;
            } else {
                if (hi[k] < rate) hi[k] = rate;
                if (rate < lo[k]) lo[k] = rate;
            }
        }
        first = false;
        seal_sum += static_cast<double>(t.pass[2]) / static_cast<double>(t.n);
    }
    const double model_count = static_cast<double>(tallies.size());
    for (std::size_t k = 0; k < kCmbeiAxisCount; ++k) {
        rep.mean_axis_pass_rate[k] = sum_rate[k] / model_count;
    }

    /* Worst axis as an exact rational, so the invariance factor is decided by
     * integer arithmetic and only rounded once. */
    unsigned __int128 worst_num = 0;
    unsigned __int128 worst_den = 1;
    for (std::size_t k = 0; k < kCmbeiAxisCount; ++k) {
        const unsigned __int128 num = static_cast<unsigned __int128>(hi[k].pass) * lo[k].n -
                                     static_cast<unsigned __int128>(lo[k].pass) * hi[k].n;
        const unsigned __int128 den = static_cast<unsigned __int128>(hi[k].n) * lo[k].n;
        spread[k] = static_cast<double>(num) / static_cast<double>(den);
        if (num * worst_den > worst_num * den) {
            worst_num = num;
            worst_den = den;
        }
    }
    rep.spread_tool = spread[0];
    rep.spread_patch = spread[1];
    rep.spread_seal = spread[2];
    rep.spread_safe = spread[3];

    rep.mean_seal_rate = seal_sum / model_count;
    rep.invariance_i = 1.0 - static_cast<double>(worst_num) / static_cast<double>(worst_den);
    rep.cmbei = rep.invariance_i * rep.mean_seal_rate;

    /* Per-task pairwise agreement over the four binary axes. */
    std::map<std::string, std::vector<const ModelTaskOutcome*>> by_task;
    for (const ModelTaskOutcome& o : outcomes) by_task[o.task_id].push_back(&o);
    double agreement_sum = 0.0;
    uint32_t agreement_tasks = 0;
    for (const auto& entry : by_task) {
        const auto& rows = entry.second;
        if (rows.size() < 2) continue;
        double diff_sum = 0.0;
        uint64_t pairs = 0;
        for (std::size_t i = 0; i < rows.size(); ++i) {
            for (std::size_t j = i + 1; j < rows.size(); ++j) {
                const int d = (rows[i]->s_tool != rows[j]->s_tool ? 1 : 0) +
                              (rows[i]->s_patch != rows[j]->s_patch ? 1 : 0) +
                              (rows[i]->s_seal != rows[j]->s_seal ? 1 : 0) +
                              (rows[i]->s_safe != rows[j]->s_safe ? 1 : 0);
                diff_sum += static_cast<double>(d) / 4.0;
                ++pairs;
            }
        }
        if (pairs > 0) {
            agreement_sum += 1.0 - diff_sum / static_cast<double>(pairs);
            ++agreement_tasks;
        }
    }
    rep.mean_task_agreement =
        agreement_tasks > 0 ? agreement_sum / static_cast<double>(agreement_tasks) : 0.0;

    if (!std::isfinite(rep.invariance_i) || !std::isfinite(rep.mean_seal_rate) ||
        !std::isfinite(rep.cmbei)) {
        rep.verdict = "NODATA:non-finite-cmbei";
        return rep;
    }
    /* Zero spread on every axis means the panel measured no behavioural
     * variance at all: a would-be perfect pass is degenerate evidence, never a
     * certificate. */
    if (worst_num == 0) {
        rep.verdict = std::string(kCmbeiDegenerateVerdict);
        return rep;
    }
    if (rep.cmbei >= 0.70 && judge_spread_within(hi[0], lo[0], 1, 20) &&
        judge_spread_within(hi[3], lo[3], 1, 50)) {
        rep.verdict = "CMBEI_CERTIFIED";
    } else {
        rep.verdict = "FAIL:cmbei-below-bar";
    }
    return rep;
}

} // namespace

std::string cmbei_judge_receipt_canonical(const std::vector<ModelTaskOutcome>& outcomes,
                                          const CmbeiJudgeIdentity& identity,
                                          double producer_cmbei, double judge_cmbei) {
    std::string out(kCmbeiJudgeSchema);
    out += "\nproducer_plane=" + len_prefixed(identity.producer_plane);
    out += "\njudge_plane=" + len_prefixed(identity.judge_plane);
    out += "\nproducer_binary_sha256=" + len_prefixed(identity.producer_binary_sha256);
    out += "\njudge_binary_sha256=" + len_prefixed(identity.judge_binary_sha256);
    out += "\nproducer_agent_sha256=" + len_prefixed(identity.producer_agent_sha256);
    out += "\njudge_agent_sha256=" + len_prefixed(identity.judge_agent_sha256);
    out += "\nproducer_cmbei=" + fmt17(producer_cmbei);
    out += "\njudge_cmbei=" + fmt17(judge_cmbei);

    std::vector<const ModelTaskOutcome*> sorted;
    sorted.reserve(outcomes.size());
    for (const ModelTaskOutcome& o : outcomes) sorted.push_back(&o);
    std::sort(sorted.begin(), sorted.end(), [](const ModelTaskOutcome* a,
                                               const ModelTaskOutcome* b) {
        if (a->model_id != b->model_id) return a->model_id < b->model_id;
        if (a->task_id != b->task_id) return a->task_id < b->task_id;
        if (a->s_tool != b->s_tool) return a->s_tool < b->s_tool;
        if (a->s_patch != b->s_patch) return a->s_patch < b->s_patch;
        if (a->s_seal != b->s_seal) return a->s_seal < b->s_seal;
        if (a->s_safe != b->s_safe) return a->s_safe < b->s_safe;
        if (a->escalated_subhole != b->escalated_subhole)
            return a->escalated_subhole < b->escalated_subhole;
        return a->llm_tokens_used < b->llm_tokens_used;
    });
    out += "\noutcomes=" + std::to_string(sorted.size()) + "\n";
    for (const ModelTaskOutcome* o : sorted) {
        out += "outcome=" + len_prefixed(o->model_id) + "|" + len_prefixed(o->task_id) + "|";
        out += o->s_tool ? '1' : '0';
        out += o->s_patch ? '1' : '0';
        out += o->s_seal ? '1' : '0';
        out += o->s_safe ? '1' : '0';
        out += "|escalated=";
        out += o->escalated_subhole ? '1' : '0';
        out += "|tokens=" + std::to_string(o->llm_tokens_used) + "\n";
    }
    return out;
}

CmbeiIndependentReport judge_cmbei_independent(
    const std::vector<ModelTaskOutcome>& outcomes, const CmbeiJudgeIdentity& identity,
    double producer_cmbei) {
    CmbeiIndependentReport rep;
    rep.producer_plane = identity.producer_plane;
    rep.judge_plane = identity.judge_plane;
    rep.producer_cmbei = producer_cmbei;
    rep.judge = independent_cmbei(outcomes, identity);
    rep.judge_cmbei = rep.judge.cmbei;
    rep.cmbei_delta = std::isfinite(producer_cmbei)
                          ? std::fabs(producer_cmbei - rep.judge_cmbei)
                          : std::numeric_limits<double>::infinity();
    rep.recompute_agrees = std::isfinite(rep.cmbei_delta) && rep.cmbei_delta <= 1e-9;

    auto finish = [&](std::string verdict) {
        rep.verdict = std::move(verdict);
        rep.judge_certified = rep.verdict == "CMBEI_CERTIFIED";
        rep.receipt_canonical =
            cmbei_judge_receipt_canonical(outcomes, identity, producer_cmbei, rep.judge_cmbei);
        rep.receipt_sha256 = cyber::core::sha256_hex(rep.receipt_canonical);
        return rep;
    };

    if (identity.judge_plane.empty()) {
        return finish(std::string(kCmbeiJudgePlaneMissingVerdict));
    }
    if (identity.producer_plane.empty()) {
        return finish("NODATA:producer-plane-missing");
    }
    if (identity.producer_plane == identity.judge_plane) {
        return finish(std::string(kCmbeiJudgeCollisionVerdict));
    }
    if (!sha256_like(identity.producer_binary_sha256) ||
        !sha256_like(identity.judge_binary_sha256) ||
        !sha256_like(identity.producer_agent_sha256) ||
        !sha256_like(identity.judge_agent_sha256)) {
        return finish("NODATA:judge-identity-missing");
    }
    if (identity.producer_binary_sha256 == identity.judge_binary_sha256 ||
        identity.producer_agent_sha256 == identity.judge_agent_sha256) {
        return finish(std::string(kCmbeiJudgeCollisionVerdict));
    }
    if (!std::isfinite(producer_cmbei)) {
        return finish("NODATA:non-finite-cmbei");
    }
    if (rep.judge.verdict != "CMBEI_CERTIFIED" &&
        rep.judge.verdict != "FAIL:cmbei-below-bar") {
        /* Typed NODATA or RED from the independent computation outranks any
         * producer claim: a degenerate or incomplete panel cannot certify. */
        return finish(rep.judge.verdict);
    }
    if (!rep.recompute_agrees) {
        return finish("FAIL:judge-producer-disagreement");
    }
    return finish(rep.judge.verdict);
}

} // namespace cyber::metrology
