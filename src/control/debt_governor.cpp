/* Plan 31 §8 U36 · Preventive Technical-Debt & Complexity-Collapse Governor.
 * Lane P31-L13.2 · CW_31_14. See include/cyber/debt_governor.hpp. */

#include "cyber/debt_governor.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace cyber::arch {
namespace {

constexpr char kFieldSep = '\x1f';

/* A missing / non-finite / negative metric is not a measurement: it
 * contributes nothing to the score instead of poisoning it with NaN. */
double non_negative(double v) noexcept {
    return (std::isfinite(v) && v > 0.0) ? v : 0.0;
}

std::string fixed3(double v) {
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof buf, v, std::chars_format::fixed, 3);
    if (res.ec != std::errc{}) return "NODATA:format";
    return std::string(buf, res.ptr);
}

std::string hex_prefix(std::string_view hex, std::size_t n) {
    return std::string(hex.substr(0, std::min(n, hex.size())));
}

std::string field_join(std::initializer_list<std::string_view> fields) {
    std::string out;
    bool first = true;
    for (const std::string_view f : fields) {
        if (!first) out.push_back(kFieldSep);
        first = false;
        out.append(f);
    }
    return out;
}

/* Pick the behavior-preserving refactor shape from the dominant metric. The
 * order is fixed so the choice is deterministic and explainable. */
std::string hotspot_kind(const DebtHotspot& h) {
    if (h.cyclomatic_complexity >= 60) return "extract-function";
    if (h.header_fan_in >= 24) return "split-header";
    if (non_negative(h.compile_time_ms) >= 500.0) return "split-template-instantiation";
    if (non_negative(h.sheaf_edge_energy) >= 1.0) return "sheaf-decouple";
    return "extract-function";
}

bool eligible(const DebtHotspot& h) noexcept {
    return h.cyclomatic_complexity >= kDebtComplexityFloor || h.debt_score >= kDebtScoreFloor;
}

bool ranks_before(const DebtHotspot& a, const DebtHotspot& b) noexcept {
    if (a.debt_score != b.debt_score) return a.debt_score > b.debt_score;
    if (a.file_path != b.file_path) return a.file_path < b.file_path;
    return a.symbol_uid < b.symbol_uid;
}

} // namespace

double compute_debt_score(const DebtGraphNode& node) noexcept {
    const double cc = static_cast<double>(node.cyclomatic_complexity);
    const double fan_in = static_cast<double>(node.header_fan_in);
    return cc + 2.0 * std::log2(1.0 + fan_in) + non_negative(node.compile_time_ms) / 50.0 +
           10.0 * non_negative(node.sheaf_edge_energy);
}

std::vector<DebtHotspot> PreventiveDebtGovernor::scan_hotspots(const DebtGraphView& graph) const {
    std::vector<DebtHotspot> ranked;
    ranked.reserve(std::min<std::size_t>(graph.nodes.size(), kDebtMaxHotspots));
    for (const DebtGraphNode& node : graph.nodes) {
        DebtHotspot h;
        h.file_path = node.file_path;
        h.symbol_uid = node.symbol_uid;
        h.cyclomatic_complexity = node.cyclomatic_complexity;
        h.header_fan_in = node.header_fan_in;
        h.compile_time_ms = node.compile_time_ms;
        h.sheaf_edge_energy = node.sheaf_edge_energy;
        h.debt_score = compute_debt_score(node);
        h.master_plane = node.master_plane;
        h.owning_plan = node.owning_plan;
        ranked.push_back(std::move(h));
    }
    std::stable_sort(ranked.begin(), ranked.end(), ranks_before);
    if (ranked.size() > kDebtMaxHotspots) ranked.resize(kDebtMaxHotspots);
    return ranked;
}

std::vector<PreventiveRefactorPlan> PreventiveDebtGovernor::enqueue_preventive_refactors(
    std::span<const DebtHotspot> hotspots, uint32_t max_tasks) const {
    std::vector<PreventiveRefactorPlan> plans;
    const uint32_t budget = std::min(max_tasks, kDebtMaxTasksPerScan);
    if (budget == 0) return plans;

    /* Defensive re-rank: the caller may hand us an unranked span. */
    std::vector<const DebtHotspot*> ordered;
    ordered.reserve(hotspots.size());
    for (const DebtHotspot& h : hotspots) ordered.push_back(&h);
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const DebtHotspot* a, const DebtHotspot* b) { return ranks_before(*a, *b); });

    for (const DebtHotspot* h : ordered) {
        if (plans.size() >= budget) break;
        if (!eligible(*h)) continue;

        PreventiveRefactorPlan plan;
        plan.kind = hotspot_kind(*h);
        plan.file_path = h->file_path;
        plan.symbol_uid = h->symbol_uid;
        plan.master_plane = h->master_plane.empty() ? "L2" : h->master_plane;
        plan.owning_plan = h->owning_plan.empty() ? "31" : h->owning_plan;
        plan.behavioral_equivalence = "W2+W15+accounting:zero-orphan";
        plan.debt_score = h->debt_score;

        const std::string identity = field_join({plan.kind, plan.file_path, plan.symbol_uid});
        plan.task_id = "U36-" + hex_prefix(cyber::core::sha256_hex(identity), 12);

        const std::string score = fixed3(plan.debt_score);
        const std::string material = field_join({plan.task_id, plan.kind, plan.file_path,
                                                plan.symbol_uid, plan.master_plane,
                                                plan.owning_plan, plan.behavioral_equivalence,
                                                score});
        plan.plan_sha256 = cyber::core::sha256_hex(material);
        plans.push_back(std::move(plan));
    }
    return plans;
}

std::string preventive_refactor_text(const PreventiveRefactorPlan& plan) {
    std::string out = "W2/W18 behavior-preserving ";
    out += plan.kind;
    out += ' ';
    out += plan.file_path;
    out += '#';
    out += plan.symbol_uid;
    out += " master_plane=";
    out += plan.master_plane;
    out += " owning_plan=";
    out += plan.owning_plan;
    out += " equivalence=";
    out += plan.behavioral_equivalence;
    out += " debt=";
    out += fixed3(plan.debt_score);
    out += " task=";
    out += plan.task_id;
    out += " sha256=";
    out += plan.plan_sha256;
    return out;
}

} // namespace cyber::arch
