#include "cyber/live_kg.hpp"
#include "cyber/multihop_synthesis.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <functional>
#include <limits>
#include <numeric>
#include <queue>
#include <set>
#include <sstream>
#include <unordered_set>

namespace cyber::cognitive {

namespace {

inline int32_t clamp_q16_i128(__int128 v) noexcept {
    constexpr __int128 kMax = static_cast<__int128>(16LL * kOneQ16);
    constexpr __int128 kMin = -kMax;
    if (v > kMax) return static_cast<int32_t>(kMax);
    if (v < kMin) return static_cast<int32_t>(kMin);
    return static_cast<int32_t>(v);
}

inline int32_t q16_mul_i128(int32_t a, int32_t b) noexcept {
    __int128 prod = static_cast<__int128>(a) * static_cast<__int128>(b);
    return clamp_q16_i128(prod >> 16);
}

} // namespace

/* ============================================================================
 * Classical multi-branch interference scoring
 * ========================================================================== */

namespace {

constexpr double kPi = 3.14159265358979323846;

double sanitize_score(double r) {
    if (std::isnan(r)) return 0.0;
    return std::clamp(r, 0.0, 1.0);
}

double sanitize_agreement(double a) {
    if (std::isnan(a)) return 0.0;
    return std::clamp(a, -1.0, 1.0);
}

} // namespace

bool mcts_interference_enabled() {
    const char* value = std::getenv("CYBER_MCTS_INTERFERENCE");
    if (value == nullptr || value[0] == '\0') return false;
    std::string flag(value);
    for (char& c : flag) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return flag == "1" || flag == "true" || flag == "on" || flag == "yes";
}

std::vector<BranchInterferenceScore> rank_branches_by_interference(
    const std::vector<BranchCandidate>& branches,
    const std::vector<std::vector<double>>& agreement) {
    std::vector<BranchInterferenceScore> out;
    const size_t n = branches.size();
    out.reserve(n);
    if (n == 0) return out;

    /* Reference branch: highest verifier score, then smallest id. Its phase is
     * 0 by construction, which makes the phase assignment order-independent. */
    size_t leader = 0;
    for (size_t b = 1; b < n; ++b) {
        const double rb = sanitize_score(branches[b].verifier_score);
        const double rl = sanitize_score(branches[leader].verifier_score);
        if (rb > rl || (rb == rl && branches[b].id < branches[leader].id)) leader = b;
    }

    std::vector<double> zr(n, 0.0);
    std::vector<double> zi(n, 0.0);
    for (size_t b = 0; b < n; ++b) {
        const double r = sanitize_score(branches[b].verifier_score);
        double a = 1.0;
        if (b != leader && b < agreement.size() && leader < agreement[b].size()) {
            a = sanitize_agreement(agreement[b][leader]);
        }
        const double theta = (kPi / 2.0) * (1.0 - a);
        zr[b] = r * std::cos(theta);
        zi[b] = r * std::sin(theta);

        BranchInterferenceScore score;
        score.id              = branches[b].id;
        score.verifier_score  = r;
        score.phase_radians   = theta;
        score.amplitude       = r;
        out.push_back(std::move(score));
    }

    double sum_r = 0.0;
    double sum_i = 0.0;
    for (size_t b = 0; b < n; ++b) {
        sum_r += zr[b];
        sum_i += zi[b];
    }

    std::vector<size_t> order(n);
    for (size_t b = 0; b < n; ++b) {
        /* Branch-aligned consensus power: Re(z_b * conj(Z)) = z_b . Z.
         * For one branch this is r^2 (unchanged); a branch in phase with the
         * consensus gains (constructive); an opposite branch goes negative
         * (destructive); a contradictory pair cancels to 0. */
        double power = zr[b] * sum_r + zi[b] * sum_i;
        /* cos(pi) is not exactly -1 in binary floating point; a contradictory
         * pair must read as exactly zero, not 3.7e-33. */
        if (std::fabs(power) < 1e-12) power = 0.0;
        out[b].interference_power = power;
        order[b] = b;
    }
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (out[a].interference_power != out[b].interference_power) {
            return out[a].interference_power > out[b].interference_power;
        }
        if (out[a].verifier_score != out[b].verifier_score) {
            return out[a].verifier_score > out[b].verifier_score;
        }
        return out[a].id < out[b].id;
    });
    std::vector<BranchInterferenceScore> ranked;
    ranked.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        BranchInterferenceScore s = out[order[i]];
        s.rank = static_cast<int>(i + 1);
        ranked.push_back(std::move(s));
    }
    return ranked;
}

MctsSearchResult apply_interference_to_mcts(
    MctsSearchResult result,
    const std::vector<std::vector<double>>& agreement) {
    const size_t n = result.action_stats.size();
    if (n < 2) return result;

    std::vector<BranchCandidate> branches;
    branches.reserve(n);
    for (const auto& stat : result.action_stats) {
        branches.push_back(BranchCandidate{std::to_string(stat.action_id), stat.q_value});
    }
    const auto ranked = rank_branches_by_interference(branches, agreement);

    std::vector<MctsActionStats> reordered;
    reordered.reserve(n);
    for (const auto& score : ranked) {
        for (const auto& stat : result.action_stats) {
            if (std::to_string(stat.action_id) == score.id) {
                reordered.push_back(stat);
                break;
            }
        }
    }
    if (reordered.size() != n) return result;  /* defensive: keep PUCT order */
    result.action_stats = std::move(reordered);
    result.best_action_id = result.action_stats.front().action_id;
    result.best_q_value   = result.action_stats.front().q_value;
    return result;
}

MctsSearchResult apply_interference_to_mcts_auto(MctsSearchResult result) {
    const size_t n = result.action_stats.size();
    std::vector<std::vector<double>> agreement(n, std::vector<double>(n, 1.0));
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            if (i == j) {
                agreement[i][j] = 1.0;
                continue;
            }
            const double qi = result.action_stats[i].q_value;
            const double qj = result.action_stats[j].q_value;
            agreement[i][j] = sanitize_agreement(1.0 - 2.0 * std::abs(qi - qj));
        }
    }
    return apply_interference_to_mcts(std::move(result), agreement);
}

/* ----------------------------------------------------------------------------
 * Measured agreement from branch content
 * -------------------------------------------------------------------------- */

namespace {

/* State set of a branch: expanded states plus every evaluated leaf state. */
std::vector<uint64_t> trace_state_set(const BranchTrace& t) {
    std::vector<uint64_t> states = t.expanded_states;
    states.reserve(states.size() + t.leaf_evaluations.size());
    for (const auto& leaf : t.leaf_evaluations) states.push_back(leaf.first);
    std::sort(states.begin(), states.end());
    states.erase(std::unique(states.begin(), states.end()), states.end());
    return states;
}

/* One mean value per distinct leaf state, sorted by state. */
std::vector<std::pair<uint64_t, double>> canonical_leaves(const BranchTrace& t) {
    std::vector<std::pair<uint64_t, double>> leaves = t.leaf_evaluations;
    std::sort(leaves.begin(), leaves.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second < b.second;
    });
    std::vector<std::pair<uint64_t, double>> out;
    out.reserve(leaves.size());
    for (size_t i = 0; i < leaves.size();) {
        size_t j = i;
        double sum = 0.0;
        while (j < leaves.size() && leaves[j].first == leaves[i].first) {
            sum += leaves[j].second;
            ++j;
        }
        out.push_back({leaves[i].first, sum / static_cast<double>(j - i)});
        i = j;
    }
    return out;
}

size_t intersection_size(const std::vector<uint64_t>& a, const std::vector<uint64_t>& b) {
    size_t i = 0, j = 0, count = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] < b[j]) ++i;
        else if (b[j] < a[i]) ++j;
        else { ++count; ++i; ++j; }
    }
    return count;
}

} // namespace

double branch_trace_agreement(const BranchTrace& a, const BranchTrace& b,
                              const AgreementMetricConfig& config) {
    const auto set_a = trace_state_set(a);
    const auto set_b = trace_state_set(b);
    const size_t shared_states = intersection_size(set_a, set_b);
    const size_t union_states  = set_a.size() + set_b.size() - shared_states;
    const double jaccard = (union_states == 0)
                               ? 0.0
                               : static_cast<double>(shared_states) / static_cast<double>(union_states);

    /* Below the configured evidence floor a pair is typed orthogonal rather
     * than scored from one coincidental shared state. */
    if (jaccard < config.min_shared_evidence) {
        return 0.0;  /* NODATA:insufficient-shared-evidence -> orthogonal */
    }

    const auto leaves_a = canonical_leaves(a);
    const auto leaves_b = canonical_leaves(b);
    size_t shared_leaves = 0;
    double value_distance_sum = 0.0;
    for (size_t i = 0, j = 0; i < leaves_a.size() && j < leaves_b.size();) {
        if (leaves_a[i].first < leaves_b[j].first) {
            ++i;
        } else if (leaves_b[j].first < leaves_a[i].first) {
            ++j;
        } else {
            /* Values are scores; the distance is clamped to [0, 1] so a_ij
             * stays in [-1, 1]. */
            value_distance_sum += std::clamp(std::fabs(leaves_a[i].second - leaves_b[j].second), 0.0, 1.0);
            ++shared_leaves;
            ++i;
            ++j;
        }
    }

    const bool has_value = shared_leaves > 0;
    const bool has_path  = shared_states > 0;
    if (!has_value && !has_path) {
        return 0.0;  /* NODATA:no-shared-content -> orthogonal, no interference */
    }

    const double value_agreement =
        has_value ? sanitize_agreement(
                        1.0 - 2.0 * (value_distance_sum / static_cast<double>(shared_leaves)))
                  : 0.0;
    const double path_agreement =
        has_path ? sanitize_agreement(2.0 * jaccard - 1.0) : 0.0;

    if (has_value && has_path) {
        const double wv = std::max(0.0, config.value_weight);
        const double wp = std::max(0.0, config.path_weight);
        if (wv + wp <= 0.0) return 0.0;  /* NODATA:no-weighted-evidence */
        return sanitize_agreement((wv * value_agreement + wp * path_agreement) / (wv + wp));
    }
    return has_value ? value_agreement : path_agreement;
}

std::vector<std::vector<double>> branch_agreement_matrix(
    const std::vector<BranchTrace>& traces,
    const AgreementMetricConfig& config) {
    const size_t n = traces.size();
    std::vector<std::vector<double>> agreement(n, std::vector<double>(n, 0.0));
    for (size_t i = 0; i < n; ++i) {
        agreement[i][i] = 1.0;
        for (size_t j = 0; j < i; ++j) {
            const double a = branch_trace_agreement(traces[i], traces[j], config);
            agreement[i][j] = a;
            agreement[j][i] = a;
        }
    }
    return agreement;
}

uint64_t agreement_matrix_digest(const std::vector<std::vector<double>>& agreement) noexcept {
    /* FNV-1a 64 over dimensions and values quantized to 1e-9. */
    uint64_t hash = 1469598103934665603ULL;
    const auto mix = [&hash](uint64_t word) {
        for (int byte = 0; byte < 8; ++byte) {
            hash ^= (word >> (8 * byte)) & 0xFFULL;
            hash *= 1099511628211ULL;
        }
    };
    mix(static_cast<uint64_t>(agreement.size()));
    for (const auto& row : agreement) {
        mix(static_cast<uint64_t>(row.size()));
        for (const double value : row) {
            const double clamped = sanitize_agreement(value);
            const int64_t quantized = static_cast<int64_t>(std::llround(clamped * 1e9));
            mix(static_cast<uint64_t>(quantized));
        }
    }
    return hash;
}

bool branch_agreement_measured(const std::vector<BranchTrace>& traces) {
    size_t non_empty = 0;
    for (const auto& t : traces) {
        if (!t.expanded_states.empty() || !t.leaf_evaluations.empty()) ++non_empty;
    }
    if (non_empty < 2) return false;
    std::vector<std::vector<uint64_t>> sets;
    sets.reserve(traces.size());
    for (const auto& t : traces) sets.push_back(trace_state_set(t));
    for (size_t i = 0; i < sets.size(); ++i) {
        if (sets[i].empty()) continue;
        for (size_t j = 0; j < i; ++j) {
            if (intersection_size(sets[i], sets[j]) > 0) return true;
        }
    }
    return false;
}

bool mcts_puct_only() {
    const char* value = std::getenv("CYBER_MCTS_PUCT_ONLY");
    if (value == nullptr || value[0] == '\0') return false;
    std::string flag(value);
    for (char& c : flag) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return flag == "1" || flag == "true" || flag == "on" || flag == "yes";
}

const char* agreement_source_label(AgreementSource source) noexcept {
    switch (source) {
        case AgreementSource::MeasuredBranchContent: return "measured:branch-content";
        case AgreementSource::HeuristicQValues:      return "heuristic:q-values";
        case AgreementSource::NotApplied:            break;
    }
    return "not-applied";
}

MctsInterferenceOutcome select_root_with_interference(
    MctsSearchResult result,
    const std::vector<BranchTrace>& traces,
    bool cut_wire_puct_only,
    const AgreementMetricConfig& config) {
    MctsInterferenceOutcome out;
    out.receipt.cut_wire_puct_only = cut_wire_puct_only;
    const size_t n = result.action_stats.size();
    if (n < 2) {
        out.result = std::move(result);
        out.result.receipt = out.receipt;
        return out;
    }

    /* Align traces with the action_stats order by action id. */
    std::vector<BranchTrace> ordered(n);
    for (size_t i = 0; i < n; ++i) {
        ordered[i].action_id = result.action_stats[i].action_id;
        for (const auto& trace : traces) {
            if (trace.action_id == ordered[i].action_id) {
                ordered[i] = trace;
                break;
            }
        }
    }

    out.receipt.agreement          = branch_agreement_matrix(ordered, config);
    out.receipt.agreement_digest   = agreement_matrix_digest(out.receipt.agreement);
    out.receipt.agreement_measured = branch_agreement_measured(ordered);
    if (cut_wire_puct_only || !out.receipt.agreement_measured) {
        out.result = std::move(result);
        out.result.receipt = out.receipt;
        return out;
    }

    std::vector<BranchCandidate> branches;
    branches.reserve(n);
    for (const auto& stat : result.action_stats) {
        branches.push_back(BranchCandidate{std::to_string(stat.action_id), stat.q_value});
    }
    out.receipt.ranked = rank_branches_by_interference(branches, out.receipt.agreement);
    out.result        = apply_interference_to_mcts(std::move(result), out.receipt.agreement);
    out.receipt.ranked_action_ids.reserve(out.result.action_stats.size());
    for (const auto& stat : out.result.action_stats) {
        out.receipt.ranked_action_ids.push_back(stat.action_id);
    }
    out.receipt.source = AgreementSource::MeasuredBranchContent;
    out.result.receipt = out.receipt;
    return out;
}

/* ============================================================================
 * Bounded multi-hop path discovery (Plan 30 P8 / REQ-30-27)
 *
 * Simple-path DFS: a node can appear at most once in a path, so a cycle is
 * pruned instead of expanded forever, and max_hops is a hard depth bound on
 * top of that. Parallel edges are deduplicated by node sequence, so one
 * A->B->C->D path is reported exactly once. A missing edge yields nothing.
 * ========================================================================== */
MultiHopPathResult discover_paths_bounded(const CsrGraphView& graph,
                                          uint32_t src,
                                          uint32_t dst,
                                          uint32_t min_hops,
                                          uint32_t max_hops,
                                          uint32_t max_paths) {
    MultiHopPathResult res;
    res.bounded = true;
    const uint32_t n = graph.num_nodes;
    if (max_paths == 0) {
        res.truncated = true;
        return res;
    }
    if (max_hops == 0 || min_hops > max_hops || src >= n || dst >= n ||
        graph.row_offsets.size() < static_cast<size_t>(n) + 1) {
        return res;
    }

    // Canonical neighbour order: independent of CSR storage order.
    std::vector<std::vector<uint32_t>> adj(n);
    for (uint32_t u = 0; u < n; ++u) {
        const uint32_t beg = graph.row_offsets[u];
        const uint32_t end = graph.row_offsets[u + 1];
        adj[u].reserve(end - beg);
        for (uint32_t e = beg; e < end; ++e) {
            const uint32_t v = graph.col_indices[e];
            if (v < n) adj[u].push_back(v);
        }
        std::sort(adj[u].begin(), adj[u].end());
    }

    std::vector<uint8_t> on_path(n, 0);
    std::vector<uint32_t> path;
    path.push_back(src);
    on_path[src] = 1;
    std::set<std::vector<uint32_t>> seen;

    std::function<void(uint32_t)> dfs = [&](uint32_t u) {
        const uint32_t hops = static_cast<uint32_t>(path.size()) - 1;
        if (u == dst && hops >= min_hops) {
            if (seen.insert(path).second) {
                res.paths.push_back(MultiHopPath{path});
                if (res.paths.size() >= max_paths) res.truncated = true;
            }
            return; // extending past dst would need a repeated node
        }
        if (hops >= max_hops || res.truncated) return;
        for (uint32_t v : adj[u]) {
            if (res.truncated) return;
            ++res.expansions;
            if (on_path[v]) continue; // cycle guard
            on_path[v] = 1;
            path.push_back(v);
            dfs(v);
            path.pop_back();
            on_path[v] = 0;
        }
    };
    dfs(src);
    return res;
}

/* ============================================================================
 * 5. MultiHopCognitiveEngine (5-Hop, 6-Plane + Kahn DAG + MULTIHOP#v1 Folding)
 * ========================================================================== */

HopDagResult MultiHopCognitiveEngine::execute_hop_dag(const std::vector<HopDagNode>& dag) const {
    HopDagResult res;
    if (dag.empty()) {
        res.ok = true;
        return res;
    }

    std::unordered_map<uint32_t, size_t> id_to_idx;
    for (size_t i = 0; i < dag.size(); ++i) {
        id_to_idx[dag[i].id] = i;
    }

    std::vector<uint32_t> indeg(dag.size(), 0);
    std::vector<std::vector<size_t>> adj(dag.size());
    for (size_t i = 0; i < dag.size(); ++i) {
        for (uint32_t dep_id : dag[i].deps) {
            auto it = id_to_idx.find(dep_id);
            if (it != id_to_idx.end()) {
                adj[it->second].push_back(i);
                ++indeg[i];
            }
        }
    }

    // Min-heap by node ID for deterministic Kahn topological execution
    std::priority_queue<std::pair<uint32_t, size_t>,
                        std::vector<std::pair<uint32_t, size_t>>,
                        std::greater<>> pq;
    for (size_t i = 0; i < dag.size(); ++i) {
        if (indeg[i] == 0) {
            pq.push({dag[i].id, i});
        }
    }

    while (!pq.empty()) {
        auto [nid, idx] = pq.top();
        pq.pop();
        res.execution_order.push_back(nid);
        if (dag[idx].task) {
            res.outputs[nid] = dag[idx].task(res.outputs);
        } else {
            res.outputs[nid] = dag[idx].label;
        }
        for (size_t nxt : adj[idx]) {
            if (--indeg[nxt] == 0) {
                pq.push({dag[nxt].id, nxt});
            }
        }
    }

    res.has_cycle = (res.execution_order.size() != dag.size());
    res.ok        = !res.has_cycle;
    return res;
}

std::string MultiHopCognitiveEngine::fold_context_multihop_v1(const kg::HyperKG& kg,
                                                              const MultiHopResult& result,
                                                              uint32_t token_budget,
                                                              uint32_t& out_tokens_used) {
    std::ostringstream oss;
    uint32_t used = 8; // Header cost
    oss << "MULTIHOP#v1|target=" << result.target_cid
        << "|hops=" << result.max_hops
        << "|planes=" << result.planes_active
        << "|v49=" << (result.planes.blast_radius.v49_ok ? "ok" : "fail");

    // Plane 1: KG nodes (budgeted)
    oss << "|kg=[";
    bool first = true;
    for (uint32_t nid : result.planes.kg_nodes) {
        if (nid >= kg.total_node_count() || kg.node(nid).tombstoned) continue;
        const auto& node = kg.node(nid);
        uint32_t cost = std::max<uint32_t>(2u, node.token_cost / 2u);
        if (!first && used + cost > token_budget) break;
        if (!first) oss << ",";
        oss << node.cid << ":" << node.qname;
        used += cost;
        first = false;
    }
    oss << "]";

    // Plane 2: Relation family summary
    oss << "|fams=[";
    first = true;
    for (uint32_t f = 0; f < kNumFamilies; ++f) {
        if (result.planes.relation_family_counts[f] > 0 && used + 2 <= token_budget) {
            if (!first) oss << ",";
            oss << kg::relation_family_name(static_cast<kg::RelationFamily>(f))
                << ":" << result.planes.relation_family_counts[f];
            used += 2;
            first = false;
        }
    }
    oss << "]";

    // Plane 3: Crash antibodies
    if (!result.planes.crash_antibodies.empty() && used + 4 <= token_budget) {
        oss << "|ab=[";
        first = true;
        for (const auto& ab : result.planes.crash_antibodies) {
            if (!first && used + 4 > token_budget) break;
            if (!first) oss << ",";
            oss << ab.antibody_id << ":" << ab.failure_kind;
            used += 4;
            first = false;
        }
        oss << "]";
    }

    // Plane 4: External contract bridges
    if (!result.planes.external_bridges.empty() && used + 4 <= token_budget) {
        oss << "|bridges=" << result.planes.external_bridges.size();
        used += 2;
    }

    // Plane 5: Blast radius count
    if (used + 2 <= token_budget) {
        oss << "|blast=" << result.planes.blast_radius.impacted_nodes.size();
        used += 2;
    }

    // Plane 6: Certified proof pins
    if (!result.planes.proof_pack.empty() && used + 4 <= token_budget) {
        oss << "|proofs=[";
        first = true;
        for (const auto& p : result.planes.proof_pack) {
            if (!first && used + 3 > token_budget) break;
            if (!first) oss << ",";
            oss << p.sha256_pin;
            used += 3;
            first = false;
        }
        oss << "]";
    }

    out_tokens_used = std::min(used, std::max(token_budget, 8u));
    std::string folded = oss.str();

    // Enforce non-CoT wire contract
    if (!validate_non_cot_payload(folded)) {
        return "MULTIHOP#v1|target=" + result.target_cid + "|sanitized=1";
    }
    return folded;
}

MultiHopResult MultiHopCognitiveEngine::retrieve(kg::HyperKG& kg,
                                                 std::string_view target_cid,
                                                 uint32_t token_budget,
                                                 uint32_t max_hops) const {
    MultiHopResult out;
    out.target_cid    = std::string(target_cid);
    out.max_hops      = max_hops;
    out.planes_active = kNumPlanes;
    out.token_budget  = token_budget;

    kg.rebuild_csr();
    auto root_opt = kg.find_by_cid(target_cid);
    if (!root_opt.has_value()) {
        out.folded_context = "MULTIHOP#v1|target=" + out.target_cid + "|status=not_found";
        out.sha256_pin     = cyber::core::sha256_hex(out.folded_context);
        return out;
    }
    const uint32_t root_id = *root_opt;

    // Plane 5: Blast radius up to max_hops (default 5)
    out.planes.blast_radius = kg.counterfactual_blast_radius_avx2(root_id, max_hops);

    // Plane 1: KG nodes visited up to max_hops
    out.planes.kg_nodes = out.planes.blast_radius.impacted_nodes;
    std::unordered_set<uint32_t> visited(out.planes.kg_nodes.begin(), out.planes.kg_nodes.end());

    // Plane 2: Relation family counts & algebraic bitboard composition along traversed edges
    Bitboard139 rel_acc{};
    Bitboard139 step_acc{};
    for (const auto& e : kg.edges()) {
        if (visited.count(e.src) && visited.count(e.dst)) {
            uint8_t fidx = static_cast<uint8_t>(e.family);
            if (fidx < kNumFamilies) {
                ++out.planes.relation_family_counts[fidx];
            }
            uint16_t rid = e.relation_id;
            if (auto found = algebra_.find_relation(e.relation_name)) {
                rid = *found;
            }
            if (rel_acc.empty()) rel_acc.set(rid);
            else step_acc.set(rid);
        }
    }

    // Plane 3: Crash antibodies across all visited nodes
    for (uint32_t nid : out.planes.kg_nodes) {
        if (nid < kg.total_node_count() && !kg.node(nid).tombstoned) {
            auto abs = kg.get_antibodies_for_cid(kg.node(nid).cid);
            out.planes.crash_antibodies.insert(out.planes.crash_antibodies.end(), abs.begin(), abs.end());
        }
    }

    // Plane 4: External / cross-language contract bridges
    const auto& all_he = kg.hyperedges();
    for (uint32_t hid : out.planes.blast_radius.impacted_hyperedges) {
        if (hid < all_he.size()) {
            out.planes.external_bridges.push_back(all_he[hid]);
        }
    }

    // Plane 6: Certified algebraic proof pack
    if (!rel_acc.empty()) {
        Bitboard139 rhs = step_acc.empty() ? rel_acc : step_acc;
        out.planes.proof_pack.push_back(algebra_.reason_deduce(rel_acc, rhs));
    }

    // Execute 6-plane synthesis via Kahn Hop DAG to guarantee topological ordering
    std::vector<HopDagNode> dag = {
        {0, "plane_kg",         {},     [&](const auto&) { return std::to_string(out.planes.kg_nodes.size()); }},
        {1, "plane_relations",  {0},    [&](const auto&) { return std::to_string(rel_acc.popcount()); }},
        {2, "plane_antibodies", {0},    [&](const auto&) { return std::to_string(out.planes.crash_antibodies.size()); }},
        {3, "plane_bridges",    {0},    [&](const auto&) { return std::to_string(out.planes.external_bridges.size()); }},
        {4, "plane_blast",      {0, 3}, [&](const auto&) { return std::to_string(out.planes.blast_radius.impacted_nodes.size()); }},
        {5, "plane_proof_pack", {1, 2, 4}, [&](const auto&) { return std::to_string(out.planes.proof_pack.size()); }}
    };
    (void)execute_hop_dag(dag);

    out.folded_context = fold_context_multihop_v1(kg, out, token_budget, out.tokens_used);
    out.sha256_pin     = cyber::core::sha256_hex(out.folded_context);
    return out;
}

/* ============================================================================
 * 6. BivectorHolonomy (12D / 66-Component Wedge Product)
 * ========================================================================== */

BivectorHolonomy::Bivector66 BivectorHolonomy::wedge(const Vec12& x, const Vec12& y) noexcept {
    Bivector66 out{};
    size_t idx = 0;
    for (size_t i = 0; i < kDim; ++i) {
        for (size_t j = i + 1; j < kDim; ++j) {
            out[idx++] = x[i] * y[j] - x[j] * y[i];
        }
    }
    return out;
}

double BivectorHolonomy::norm(const Bivector66& b) noexcept {
    double sum_sq = 0.0;
    for (double v : b) {
        sum_sq += v * v;
    }
    return std::sqrt(sum_sq);
}

BivectorHolonomy::Bivector66 BivectorHolonomy::accumulate_loop(const std::vector<Vec12>& loop_frames) noexcept {
    Bivector66 total{};
    if (loop_frames.size() < 2) return total;
    for (size_t t = 0; t + 1 < loop_frames.size(); ++t) {
        Bivector66 w = wedge(loop_frames[t], loop_frames[t + 1]);
        for (size_t k = 0; k < kComponents; ++k) {
            total[k] += 0.5 * w[k];
        }
    }
    return total;
}

double BivectorHolonomy::orientational_mismatch(const std::vector<Vec12>& loop_frames) noexcept {
    return norm(accumulate_loop(loop_frames));
}

/* ============================================================================
 * 7. RlsCognitiveController (128-bit / Q16 Multi-Head RLS for 16 Failure Modes)
 * ========================================================================== */

RlsCognitiveController::RlsCognitiveController(int32_t lambda_q16, int32_t init_cov_q16)
    : lambda_q16_(std::clamp(lambda_q16, 32768, kOneQ16)) {
    for (uint32_t h = 0; h < kNumFailureModes; ++h) {
        w_[h].fill(0);
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            p_[h][i].fill(0);
            p_[h][i][i] = init_cov_q16;
        }
    }
}

RlsCognitiveController::PredictionVec RlsCognitiveController::predict(const FeatureVecQ16& x_q16) const noexcept {
    PredictionVec out{};
    for (uint32_t h = 0; h < kNumFailureModes; ++h) {
        __int128 acc = 0;
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            acc += (static_cast<__int128>(w_[h][i]) * static_cast<__int128>(x_q16[i])) >> 16;
        }
        out[h] = clamp_q16_i128(acc);
    }
    return out;
}

void RlsCognitiveController::update(const FeatureVecQ16& x_q16, const PredictionVec& y_q16) noexcept {
    for (uint32_t h = 0; h < kNumFailureModes; ++h) {
        // px = P * x in Q16 (using 128-bit intermediates)
        std::array<__int128, kFeatureDim> px{};
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            __int128 sum = 0;
            for (uint32_t j = 0; j < kFeatureDim; ++j) {
                sum += (static_cast<__int128>(p_[h][i][j]) * static_cast<__int128>(x_q16[j])) >> 16;
            }
            px[i] = sum;
        }

        // denom = lambda + x^T * P * x (in Q16)
        __int128 xpx = 0;
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            xpx += (static_cast<__int128>(x_q16[i]) * px[i]) >> 16;
        }
        __int128 denom = static_cast<__int128>(lambda_q16_) + xpx;
        if (denom < 1024) denom = 1024;

        // gain k = (P * x) / denom in Q16
        std::array<int32_t, kFeatureDim> gain{};
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            gain[i] = clamp_q16_i128((px[i] << 16) / denom);
        }

        // prediction error e = y - w^T * x
        __int128 yhat = 0;
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            yhat += (static_cast<__int128>(w_[h][i]) * static_cast<__int128>(x_q16[i])) >> 16;
        }
        int32_t err = clamp_q16_i128(static_cast<__int128>(y_q16[h]) - yhat);

        // w <- w + k * e
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            w_[h][i] = clamp_q16_i128(static_cast<__int128>(w_[h][i]) + q16_mul_i128(gain[i], err));
        }

        // P <- (P - k * (x^T * P)) / lambda
        // Since P is symmetric, (x^T * P)_j = px[j]
        for (uint32_t i = 0; i < kFeatureDim; ++i) {
            for (uint32_t j = 0; j < kFeatureDim; ++j) {
                __int128 sub_term = (static_cast<__int128>(gain[i]) * px[j]) >> 16;
                __int128 num      = (static_cast<__int128>(p_[h][i][j]) - sub_term) << 16;
                p_[h][i][j]       = clamp_q16_i128(num / static_cast<__int128>(lambda_q16_));
            }
        }
    }
}

std::string_view RlsCognitiveController::failure_mode_name(uint8_t mode_id) noexcept {
    static constexpr std::array<std::string_view, kNumFailureModes> kNames = {
        "compile_regression",      "linker_symbol_drift",    "abi_layout_break",     "v49_layer_inversion",
        "zero_clamping_v37",       "stale_kg_snapshot",      "nodata_facade_leak",   "scalar_avx2_drift",
        "deadlock_lease_contention","memory_rss_spike",      "timeout_budget_burn",  "sql_schema_mismatch",
        "xaml_binding_orphan",     "test_oracle_bypass",     "sabotage_injection",   "holonomy_orientation_drift"
    };
    return (mode_id < kNumFailureModes) ? kNames[mode_id] : "unknown_failure_mode";
}

std::string_view RlsCognitiveController::preventive_action_for(uint8_t mode_id) noexcept {
    static constexpr std::array<std::string_view, kNumFailureModes> kActions = {
        "run_incremental_build_check",    "verify_exported_abi_symbols",  "check_struct_sizeof_alignof",
        "enforce_v49_lower_triangular",   "lock_monotonic_risk_floor",    "trigger_sync_delta_rescan",
        "enable_qualifier_guarded_mpnn",  "run_avx2_scalar_parity_fuzz",  "repartition_qhd_leases",
        "bound_working_set_arena",        "reduce_mcts_rollout_budget",   "revalidate_sql_contract_hyperedge",
        "revalidate_xaml_vm_binding",     "require_hostile_board_audit",  "quarantine_and_run_fortress",
        "realign_bivector_frame_loop"
    };
    return (mode_id < kNumFailureModes) ? kActions[mode_id] : "inspect_telemetry";
}

std::vector<PreventiveHint> RlsCognitiveController::emit_preventive_hints(
    const PredictionVec& preds_q16, int32_t threshold_q16) const {
    std::vector<PreventiveHint> hints;
    for (uint8_t m = 0; m < kNumFailureModes; ++m) {
        if (preds_q16[m] >= threshold_q16) {
            hints.push_back(PreventiveHint{
                m,
                std::string(failure_mode_name(m)),
                preds_q16[m],
                std::string(preventive_action_for(m))
            });
        }
    }
    std::sort(hints.begin(), hints.end(), [](const PreventiveHint& a, const PreventiveHint& b) {
        if (a.predicted_risk_q16 != b.predicted_risk_q16) {
            return a.predicted_risk_q16 > b.predicted_risk_q16;
        }
        return a.failure_mode_id < b.failure_mode_id;
    });
    return hints;
}

/* ============================================================================
 * 8. GNNPUCTMCTS (MetaGNN Seal-Probability Prior + Transposition Table)
 * ========================================================================== */

GNNPUCTMCTS::GNNPUCTMCTS(double c_puct) : c_puct_(c_puct) {}

std::vector<MctsAction> GNNPUCTMCTS::priors_from_metagnn(
    const MetaGnnOutput& gnn_out, const std::vector<uint32_t>& candidate_nodes) {
    std::vector<MctsAction> actions;
    if (candidate_nodes.empty()) return actions;

    std::vector<double> logits;
    logits.reserve(candidate_nodes.size());
    double max_logit = -std::numeric_limits<double>::infinity();
    for (uint32_t nid : candidate_nodes) {
        double l = 0.0;
        if (nid < gnn_out.heads.size()) {
            l = static_cast<double>(gnn_out.heads[nid].p_seal_q16) / static_cast<double>(kOneQ16);
        }
        logits.push_back(l);
        if (l > max_logit) max_logit = l;
    }

    double sum_exp = 0.0;
    std::vector<double> exps(logits.size(), 0.0);
    for (size_t i = 0; i < logits.size(); ++i) {
        exps[i] = std::exp(std::clamp(logits[i] - max_logit, -20.0, 20.0));
        sum_exp += exps[i];
    }

    actions.reserve(candidate_nodes.size());
    for (size_t i = 0; i < candidate_nodes.size(); ++i) {
        double p = (sum_exp > 0.0) ? (exps[i] / sum_exp) : (1.0 / static_cast<double>(candidate_nodes.size()));
        actions.push_back(MctsAction{static_cast<uint32_t>(i), candidate_nodes[i], p});
    }
    return actions;
}

MctsSearchResult GNNPUCTMCTS::search(uint64_t root_state_hash,
                                     uint32_t simulations,
                                     uint32_t max_depth,
                                     const ExpandFn& expand_fn,
                                     const StepFn& step_fn,
                                     const EvaluateFn& eval_fn) {
    MctsSearchResult res;
    res.total_simulations = simulations;

    /* Per-simulation content under each root edge, used to measure pairwise
     * branch agreement after the search. The TT is shared, so this record is
     * the only place where a path is attributed to the root branch that
     * produced it. */
    struct SimTrace {
        size_t                root_edge = 0;
        std::vector<uint64_t> states;     /* states visited below the root */
        uint64_t              leaf_state = 0;
        double                leaf_value = 0.0;
    };
    std::vector<SimTrace> sim_traces;
    sim_traces.reserve(simulations);

    for (uint32_t sim = 0; sim < simulations; ++sim) {
        uint64_t state = root_state_hash;
        std::vector<std::pair<uint64_t, size_t>> path;
        double leaf_value = 0.0;

        for (uint32_t depth = 0; depth <= max_depth; ++depth) {
            auto [it, inserted] = tt_.try_emplace(state);
            TtEntry& entry = it->second;
            if (!inserted && depth > 0) {
                ++res.transposition_hits;
            }

            if (!entry.expanded) {
                entry.expanded = true;
                if (depth < max_depth) {
                    auto acts = expand_fn(state, depth);
                    entry.edges.reserve(acts.size());
                    for (const auto& a : acts) {
                        entry.edges.push_back(MctsActionStats{a.action_id, 0, 0.0, a.prior_prob});
                    }
                }
                leaf_value = eval_fn(state, depth);
                ++entry.visits;
                entry.value_sum += leaf_value;
                break;
            }

            if (entry.edges.empty() || depth == max_depth) {
                leaf_value = eval_fn(state, depth);
                ++entry.visits;
                entry.value_sum += leaf_value;
                break;
            }

            // PUCT selection: Q(s,a) + c_puct * P(s,a) * sqrt(N(s)) / (1 + N(s,a))
            double sqrt_n = std::sqrt(static_cast<double>(std::max<uint32_t>(1u, entry.visits)));
            size_t best_idx = 0;
            double best_score = -std::numeric_limits<double>::infinity();
            for (size_t i = 0; i < entry.edges.size(); ++i) {
                const auto& edge = entry.edges[i];
                double u = c_puct_ * edge.prior * sqrt_n / (1.0 + static_cast<double>(edge.visits));
                double score = edge.q_value + u;
                if (score > best_score) {
                    best_score = score;
                    best_idx   = i;
                }
            }

            path.push_back({state, best_idx});
            state = step_fn(state, entry.edges[best_idx].action_id);
        }

        // Backpropagate leaf_value along path
        for (auto it = path.rbegin(); it != path.rend(); ++it) {
            auto& entry = tt_[it->first];
            ++entry.visits;
            entry.value_sum += leaf_value;
            auto& edge = entry.edges[it->second];
            double prev_sum = edge.q_value * static_cast<double>(edge.visits);
            ++edge.visits;
            edge.q_value = (prev_sum + leaf_value) / static_cast<double>(edge.visits);
        }

        if (!path.empty()) {
            SimTrace trace;
            trace.root_edge = path.front().second;
            trace.states.reserve(path.size());
            for (size_t k = 1; k < path.size(); ++k) trace.states.push_back(path[k].first);
            trace.leaf_state = state;
            trace.leaf_value = leaf_value;
            sim_traces.push_back(std::move(trace));
        }
    }

    auto root_it = tt_.find(root_state_hash);
    if (root_it != tt_.end() && !root_it->second.edges.empty()) {
        res.action_stats = root_it->second.edges;
        auto best_it = std::max_element(res.action_stats.begin(), res.action_stats.end(),
                                        [](const MctsActionStats& a, const MctsActionStats& b) {
                                            if (a.visits != b.visits) return a.visits < b.visits;
                                            return a.q_value < b.q_value;
                                        });
        res.best_action_id = best_it->action_id;
        res.best_q_value   = best_it->q_value;
    }

    /* Attribute the recorded paths to root branches and measure agreement
     * from their content (state sets + leaf evaluations). */
    std::vector<BranchTrace> traces;
    if (!res.action_stats.empty()) {
        traces.resize(res.action_stats.size());
        for (size_t i = 0; i < res.action_stats.size(); ++i) {
            traces[i].action_id = res.action_stats[i].action_id;
        }
        for (const auto& sim_trace : sim_traces) {
            if (sim_trace.root_edge >= traces.size()) continue;
            BranchTrace& trace = traces[sim_trace.root_edge];
            trace.expanded_states.insert(trace.expanded_states.end(),
                                         sim_trace.states.begin(), sim_trace.states.end());
            trace.expanded_states.push_back(sim_trace.leaf_state);
            trace.leaf_evaluations.push_back({sim_trace.leaf_state, sim_trace.leaf_value});
        }
        for (auto& trace : traces) {
            std::sort(trace.expanded_states.begin(), trace.expanded_states.end());
            trace.expanded_states.erase(
                std::unique(trace.expanded_states.begin(), trace.expanded_states.end()),
                trace.expanded_states.end());
            trace.leaf_evaluations = canonical_leaves(trace);
        }
    }

    /* Measured content agreement is applied by default; CYBER_MCTS_PUCT_ONLY
     * is the cut-wire back to plain PUCT. The old q-value agreement remains
     * available as an explicit opt-in (CYBER_MCTS_INTERFERENCE) when no
     * content agreement was measured. The receipt records which path ran. */
    if (!res.action_stats.empty()) {
        const bool cut_wire = mcts_puct_only();
        auto outcome = select_root_with_interference(std::move(res), traces, cut_wire,
                                                     agreement_config_);
        res = std::move(outcome.result);
        if (cut_wire) {
            if (mcts_interference_enabled()) {
                res = apply_interference_to_mcts_auto(std::move(res));
                res.receipt.source = AgreementSource::HeuristicQValues;
            }
        } else if (!res.receipt.agreement_measured && mcts_interference_enabled()) {
            res = apply_interference_to_mcts_auto(std::move(res));
            res.receipt.source = AgreementSource::HeuristicQValues;
        }
        if (bsvgd_mcts_enabled()) {
            res = apply_bsvgd_to_mcts(std::move(res));
        }
    }
    return res;
}

/* ============================================================================
 * Symplectic BAOAB + Non-Local Branching IMQ-SVGD (Wave 4A / K1, Plan 37 A6)
 * ========================================================================== */

namespace {

uint64_t bsvgd_splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

double bsvgd_uniform(uint64_t& state) noexcept {
    return static_cast<double>(bsvgd_splitmix64(state) >> 11) * (1.0 / 9007199254740992.0);
}

float bsvgd_box_muller(uint64_t& state, bool& has_spare, float& spare) noexcept {
    if (has_spare) {
        has_spare = false;
        return spare;
    }
    double u1 = bsvgd_uniform(state);
    if (u1 < 1e-12) u1 = 1e-12;
    const double u2 = bsvgd_uniform(state);
    const double r = std::sqrt(-2.0 * std::log(u1));
    const double theta = 2.0 * kPi * u2;
    spare = static_cast<float>(r * std::sin(theta));
    has_spare = true;
    return static_cast<float>(r * std::cos(theta));
}

} // namespace

bool bsvgd_mcts_enabled() {
    const char* value = std::getenv("CYBER_MCTS_BSVGD");
    if (value == nullptr || value[0] == '\0') return false;
    std::string flag(value);
    for (char& c : flag) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return flag == "1" || flag == "true" || flag == "on" || flag == "yes";
}

BsvgdResult bsvgd_explore(const BsvgdConfig& cfg,
                          const BsvgdPotentialFn& potential_fn,
                          const std::vector<float>& init_particles) {
    BsvgdResult res;
    if (!potential_fn) {
        res.reason = "NODATA:null-potential";
        return res;
    }
    if (cfg.num_particles == 0u || cfg.num_particles > kBsvgdMaxParticles) {
        res.reason = "NODATA:particles-out-of-range";
        return res;
    }
    if (cfg.dim == 0u || cfg.dim > kBsvgdMaxDim) {
        res.reason = "NODATA:dim-out-of-range";
        return res;
    }
    if (!(cfg.dt > 0.0f) || !std::isfinite(cfg.dt) ||
        !(cfg.bandwidth > 0.0f) || !std::isfinite(cfg.bandwidth) ||
        !std::isfinite(cfg.gamma) || cfg.gamma < 0.0f ||
        !std::isfinite(cfg.temperature) || cfg.temperature < 0.0f ||
        !std::isfinite(cfg.eta) || cfg.eta < 0.0f) {
        res.reason = "NODATA:invalid-config";
        return res;
    }

    const uint32_t B = cfg.num_particles;
    const uint32_t d = cfg.dim;
    const size_t total = static_cast<size_t>(B) * d;
    if (!init_particles.empty() && init_particles.size() != total) {
        res.reason = "NODATA:init-shape-mismatch";
        return res;
    }

    BsvgdEnsemble ens{};
    uint64_t rng = cfg.seed ^ 0xD1B54A32D192ED03ULL;
    bool has_spare = false;
    float spare = 0.0f;

    for (size_t i = 0; i < total; ++i) {
        ens.x[i] = init_particles.empty()
                       ? 0.25f * bsvgd_box_muller(rng, has_spare, spare)
                       : init_particles[i];
        ens.p[i] = 0.0f;
    }

    const float half_dt = 0.5f * cfg.dt;
    const float c1 = std::exp(-cfg.gamma * cfg.dt);
    const float c2 = std::sqrt(std::max(0.0f, (1.0f - c1 * c1) * cfg.temperature));
    const float inv_h2 = 1.0f / (cfg.bandwidth * cfg.bandwidth);
    const float inv_B = 1.0f / static_cast<float>(B);
    const float beta = cfg.temperature > 1e-6f ? (1.0f / cfg.temperature) : 10.0f;

    auto eval_all = [&]() {
        for (uint32_t i = 0; i < B; ++i) {
            const double e = potential_fn(
                ens.x.data() + static_cast<size_t>(i) * d,
                ens.grad.data() + static_cast<size_t>(i) * d,
                d);
            ens.energy[i] = static_cast<float>(e);
        }
    };

    eval_all();
    std::array<float, kBsvgdMaxDim> phi_buf{};

    for (uint32_t step = 1u; step <= cfg.steps; ++step) {
        /* Symplectic BAOAB step. */
        /* B: half momentum kick. */
        for (size_t i = 0; i < total; ++i) {
            ens.p[i] -= half_dt * ens.grad[i];
        }
        /* A: half position drift. */
        for (size_t i = 0; i < total; ++i) {
            ens.x[i] += half_dt * ens.p[i];
        }
        /* O: Ornstein-Uhlenbeck thermostat with deterministic splitmix64 Box-Muller. */
        for (size_t i = 0; i < total; ++i) {
            const float z = c2 > 0.0f ? bsvgd_box_muller(rng, has_spare, spare) : 0.0f;
            ens.p[i] = c1 * ens.p[i] + c2 * z;
        }
        /* A: half position drift. */
        for (size_t i = 0; i < total; ++i) {
            ens.x[i] += half_dt * ens.p[i];
        }
        /* Re-evaluate energy and gradient at updated positions. */
        eval_all();
        /* B: half momentum kick. */
        for (size_t i = 0; i < total; ++i) {
            ens.p[i] -= half_dt * ens.grad[i];
        }

        /* IMQ-kernel SVGD repulsive/consensus step (active iff eta > 0). */
        if (cfg.eta > 0.0f) {
            for (uint32_t i = 0; i < B; ++i) {
                const float* xi = ens.x.data() + static_cast<size_t>(i) * d;
                ens.kernel[static_cast<size_t>(i) * kBsvgdMaxParticles + i] = 1.0f;
                for (uint32_t j = i + 1u; j < B; ++j) {
                    const float* xj = ens.x.data() + static_cast<size_t>(j) * d;
                    float dist2 = 0.0f;
                    for (uint32_t k = 0; k < d; ++k) {
                        const float diff = xi[k] - xj[k];
                        dist2 += diff * diff;
                    }
                    const float kij = 1.0f / std::sqrt(1.0f + dist2 * inv_h2);
                    ens.kernel[static_cast<size_t>(i) * kBsvgdMaxParticles + j] = kij;
                    ens.kernel[static_cast<size_t>(j) * kBsvgdMaxParticles + i] = kij;
                }
            }

            std::array<float, kBsvgdMaxParticles * kBsvgdMaxDim> delta_x{};
            for (uint32_t i = 0; i < B; ++i) {
                const float* xi = ens.x.data() + static_cast<size_t>(i) * d;
                for (uint32_t k = 0; k < d; ++k) phi_buf[k] = 0.0f;
                for (uint32_t j = 0; j < B; ++j) {
                    const float* xj = ens.x.data() + static_cast<size_t>(j) * d;
                    const float* gj = ens.grad.data() + static_cast<size_t>(j) * d;
                    const float kij = ens.kernel[static_cast<size_t>(i) * kBsvgdMaxParticles + j];
                    const float grad_coeff = kij * kij * kij * inv_h2;
                    for (uint32_t k = 0; k < d; ++k) {
                        const float diff = xi[k] - xj[k];
                        /* phi(x_i) = (1/B) sum_j [ k(x_i,x_j)*(-grad U(x_j)) + grad_{x_j} k(x_i,x_j) ] */
                        phi_buf[k] += kij * (-gj[k]) + grad_coeff * diff;
                    }
                }
                for (uint32_t k = 0; k < d; ++k) {
                    delta_x[static_cast<size_t>(i) * d + k] = cfg.eta * inv_B * phi_buf[k];
                }
            }
            for (size_t i = 0; i < total; ++i) {
                const float step_val = std::clamp(delta_x[i], -1.0f, 1.0f);
                ens.x[i] += step_val;
            }
            eval_all();

            /* Non-local birth-death branching every m_b steps. */
            if (cfg.enable_branching && cfg.branch_interval > 0u &&
                B >= 2u && (step % cfg.branch_interval == 0u)) {
                double e_sum = 0.0;
                uint32_t best_i = 0u;
                uint32_t worst_i = 0u;
                for (uint32_t i = 0; i < B; ++i) {
                    e_sum += static_cast<double>(ens.energy[i]);
                    if (ens.energy[i] < ens.energy[best_i]) best_i = i;
                    if (ens.energy[i] > ens.energy[worst_i]) worst_i = i;
                }
                const double e_mean = e_sum * static_cast<double>(inv_B);
                double max_logw = -std::numeric_limits<double>::infinity();
                for (uint32_t i = 0; i < B; ++i) {
                    const double lw = std::clamp(
                        -static_cast<double>(beta) * (static_cast<double>(ens.energy[i]) - e_mean),
                        -20.0, 20.0);
                    ens.weight[i] = static_cast<float>(lw);
                    if (lw > max_logw) max_logw = lw;
                }
                double w_sum = 0.0;
                for (uint32_t i = 0; i < B; ++i) {
                    ens.weight[i] = std::exp(ens.weight[i] - static_cast<float>(max_logw));
                    w_sum += static_cast<double>(ens.weight[i]);
                }
                if (w_sum > 0.0) {
                    for (uint32_t i = 0; i < B; ++i) {
                        ens.weight[i] /= static_cast<float>(w_sum);
                    }
                    const float kill_gap = ens.energy[worst_i] - ens.energy[best_i];
                    if (kill_gap > 1e-3f && ens.weight[worst_i] < 0.5f * inv_B) {
                        /* Clone surviving low-energy particle onto dying high-energy slot. */
                        const size_t dst = static_cast<size_t>(worst_i) * d;
                        const size_t src = static_cast<size_t>(best_i) * d;
                        for (uint32_t k = 0; k < d; ++k) {
                            ens.x[dst + k] = ens.x[src + k] +
                                             cfg.branch_jitter * bsvgd_box_muller(rng, has_spare, spare);
                            ens.p[dst + k] = 0.0f;
                        }
                        ++res.branch_events;
                        eval_all();
                    }
                }
            }
        }
    }

    res.particles_x.assign(ens.x.begin(), ens.x.begin() + static_cast<std::ptrdiff_t>(total));
    res.energies.resize(B);
    double e_sum = 0.0;
    double best_e = std::numeric_limits<double>::infinity();
    uint32_t best_idx = 0u;
    std::array<double, kBsvgdMaxDim> centroid{};
    for (uint32_t i = 0; i < B; ++i) {
        const double ei = static_cast<double>(ens.energy[i]);
        res.energies[i] = ens.energy[i];
        e_sum += ei;
        if (ei < best_e) {
            best_e = ei;
            best_idx = i;
        }
        for (uint32_t k = 0; k < d; ++k) {
            centroid[k] += static_cast<double>(ens.x[static_cast<size_t>(i) * d + k]);
        }
    }
    for (uint32_t k = 0; k < d; ++k) centroid[k] *= static_cast<double>(inv_B);
    double spread2 = 0.0;
    for (uint32_t i = 0; i < B; ++i) {
        for (uint32_t k = 0; k < d; ++k) {
            const double diff = static_cast<double>(ens.x[static_cast<size_t>(i) * d + k]) - centroid[k];
            spread2 += diff * diff;
        }
    }
    res.best_particle = best_idx;
    res.best_energy = best_e;
    res.mean_energy = e_sum * static_cast<double>(inv_B);
    res.spread_l2 = std::sqrt(spread2 * static_cast<double>(inv_B));
    res.best_x.assign(ens.x.begin() + static_cast<std::ptrdiff_t>(best_idx * d),
                      ens.x.begin() + static_cast<std::ptrdiff_t>((best_idx + 1u) * d));
    res.steps_run = cfg.steps;
    res.ok = std::isfinite(res.best_energy);
    res.reason = res.ok ? "OK" : "NODATA:non-finite-energy";
    return res;
}

MctsSearchResult apply_bsvgd_to_mcts(MctsSearchResult result,
                                     const BsvgdConfig& cfg_in) {
    const size_t n = result.action_stats.size();
    if (n < 2u) return result;
    BsvgdConfig cfg = cfg_in;
    cfg.dim = static_cast<uint32_t>(std::min<size_t>(n, kBsvgdMaxDim));
    cfg.num_particles = std::min<uint32_t>(std::max<uint32_t>(cfg.num_particles, 4u),
                                           kBsvgdMaxParticles);
    const std::vector<MctsActionStats> stats = result.action_stats;
    auto pot = [&stats](const float* x, float* grad, uint32_t dim) -> double {
        double u = 0.0;
        for (uint32_t k = 0; k < dim; ++k) {
            const double target = stats[k].q_value + 0.1 * stats[k].prior;
            const double diff = static_cast<double>(x[k]) - target;
            u += 0.5 * diff * diff;
            grad[k] = static_cast<float>(diff);
        }
        return u;
    };
    const BsvgdResult br = bsvgd_explore(cfg, pot);
    if (!br.ok || br.best_x.size() != cfg.dim) return result;

    std::vector<size_t> order(n);
    std::iota(order.begin(), order.end(), 0u);
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        const double sa = (a < br.best_x.size()) ? static_cast<double>(br.best_x[a]) : stats[a].q_value;
        const double sb = (b < br.best_x.size()) ? static_cast<double>(br.best_x[b]) : stats[b].q_value;
        return sa > sb;
    });
    std::vector<MctsActionStats> reordered;
    reordered.reserve(n);
    for (size_t idx : order) reordered.push_back(stats[idx]);
    result.action_stats = std::move(reordered);
    result.best_action_id = result.action_stats.front().action_id;
    result.best_q_value = result.action_stats.front().q_value;
    return result;
}

/* ============================================================================
 * 9. CegisSketchSolver (Interval Arithmetic + Counterexample-Guided Synthesis)
 * ========================================================================== */

Interval Interval::add(const Interval& a, const Interval& b) noexcept {
    return {a.lo + b.lo, a.hi + b.hi};
}

Interval Interval::sub(const Interval& a, const Interval& b) noexcept {
    return {a.lo - b.hi, a.hi - b.lo};
}

Interval Interval::mul(const Interval& a, const Interval& b) noexcept {
    int64_t p1 = a.lo * b.lo;
    int64_t p2 = a.lo * b.hi;
    int64_t p3 = a.hi * b.lo;
    int64_t p4 = a.hi * b.hi;
    return {std::min({p1, p2, p3, p4}), std::max({p1, p2, p3, p4})};
}

CegisResult CegisSketchSolver::solve(const std::vector<SketchHole>& holes,
                                     const VerifyFn& verify_fn,
                                     const CheckCexFn& check_cex_fn,
                                     const IntervalOkFn& interval_ok_fn,
                                     uint32_t max_iterations) const {
    CegisResult res;
    if (holes.empty() || !verify_fn) return res;

    // Build initial interval box
    std::vector<Interval> box;
    box.reserve(holes.size());
    for (const auto& h : holes) {
        if (h.domain.empty()) return res;
        box.push_back(h.domain);
    }

    std::vector<CegisCounterexample> cex_bank;

    // Recursive interval-pruned candidate finder respecting all accumulated counterexamples
    auto find_candidate = [&](auto&& self,
                              size_t dim,
                              std::vector<Interval>& cur_box,
                              std::vector<int64_t>& assign) -> bool {
        if (interval_ok_fn && !interval_ok_fn(cur_box)) {
            ++res.candidates_pruned;
            return false;
        }
        if (dim == holes.size()) {
            for (const auto& cex : cex_bank) {
                if (check_cex_fn && !check_cex_fn(assign, cex)) {
                    ++res.candidates_pruned;
                    return false;
                }
            }
            return true;
        }

        // Branch-and-bound split on wide intervals before enumerating leaves
        Interval iv = cur_box[dim];
        if (iv.width() > 4) {
            int64_t mid = iv.lo + (iv.hi - iv.lo) / 2;
            cur_box[dim] = {iv.lo, mid};
            if (self(self, dim, cur_box, assign)) return true;
            cur_box[dim] = {mid + 1, iv.hi};
            if (self(self, dim, cur_box, assign)) return true;
            cur_box[dim] = iv;
            return false;
        }

        for (int64_t v = iv.lo; v <= iv.hi; ++v) {
            assign[dim]  = v;
            cur_box[dim] = {v, v};
            if (self(self, dim + 1, cur_box, assign)) {
                return true;
            }
        }
        cur_box[dim] = iv;
        return false;
    };

    for (uint32_t iter = 0; iter < max_iterations; ++iter) {
        ++res.iterations;
        std::vector<Interval> cur_box = box;
        std::vector<int64_t> candidate(holes.size(), 0);
        if (!find_candidate(find_candidate, 0, cur_box, candidate)) {
            return res; // Unsatisfiable within bounded domains
        }

        auto cex = verify_fn(candidate);
        if (!cex.has_value()) {
            res.solved     = true;
            res.assignment = std::move(candidate);
            return res;
        }

        cex_bank.push_back(std::move(*cex));
        ++res.counterexamples_learned;
    }

    return res;
}

/* ============================================================================
 * 10. CurvatureCalibratedQHDPartitioner, Hostile3PersonaBoard, ArgonPlus12AxisScoreboard
 * ========================================================================== */

QhdPartitionResult CurvatureCalibratedQHDPartitioner::partition(
    const std::vector<std::vector<double>>& coedit_matrix,
    const std::vector<double>& node_curvatures,
    uint32_t max_shards,
    double lease_penalty_weight) const {
    QhdPartitionResult res;
    const size_t n = coedit_matrix.size();
    if (n == 0 || max_shards == 0) return res;

    const uint32_t k = std::min<uint32_t>(max_shards, static_cast<uint32_t>(n));
    res.assignments.resize(n, 0);
    for (size_t i = 0; i < n; ++i) {
        res.assignments[i] = static_cast<uint32_t>(i % k);
    }

    std::vector<double> deg(n, 0.0);
    double two_m = 0.0;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n && j < coedit_matrix[i].size(); ++j) {
            deg[i] += coedit_matrix[i][j];
            two_m  += coedit_matrix[i][j];
        }
    }

    auto evaluate_obj = [&](const std::vector<uint32_t>& assign, double& out_q, double& out_lp) -> double {
        if (two_m <= 1e-12) {
            out_q  = 0.0;
            out_lp = 0.0;
            return 0.0;
        }
        double q_sum = 0.0;
        double cross = 0.0;
        for (size_t i = 0; i < n; ++i) {
            double ci = (i < node_curvatures.size()) ? (1.0 + std::max(0.0, node_curvatures[i])) : 1.0;
            for (size_t j = 0; j < n && j < coedit_matrix[i].size(); ++j) {
                double w = coedit_matrix[i][j];
                if (assign[i] == assign[j]) {
                    q_sum += (w - (deg[i] * deg[j]) / two_m);
                } else {
                    cross += w * ci;
                }
            }
        }
        out_q  = q_sum / two_m;
        out_lp = lease_penalty_weight * (cross / two_m);
        return out_q - out_lp;
    };

    double best_q = 0.0, best_lp = 0.0;
    double best_obj = evaluate_obj(res.assignments, best_q, best_lp);

    // Greedy coordinate ascent over shard assignments until local optimum
    for (int pass = 0; pass < 16; ++pass) {
        bool improved = false;
        for (size_t i = 0; i < n; ++i) {
            uint32_t orig_shard = res.assignments[i];
            uint32_t best_shard = orig_shard;
            for (uint32_t s = 0; s < k; ++s) {
                if (s == orig_shard) continue;
                res.assignments[i] = s;
                double q = 0.0, lp = 0.0;
                double obj = evaluate_obj(res.assignments, q, lp);
                if (obj > best_obj + 1e-9) {
                    best_obj   = obj;
                    best_q     = q;
                    best_lp    = lp;
                    best_shard = s;
                    improved   = true;
                }
            }
            res.assignments[i] = best_shard;
        }
        if (!improved) break;
    }

    std::unordered_set<uint32_t> used_shards(res.assignments.begin(), res.assignments.end());
    res.num_shards    = static_cast<uint32_t>(used_shards.size());
    res.modularity    = best_q;
    res.lease_penalty = best_lp;
    res.objective     = best_obj;
    return res;
}

BoardVerdict Hostile3PersonaBoard::evaluate(const PatchProposal& proposal) const {
    BoardVerdict verdict;

    // Persona 1: FormalVerifier
    PersonaVote v1;
    v1.persona_name = "FormalVerifier";
    if (!proposal.v49_axiomatic_ok) {
        v1.approved       = false;
        v1.severity_score = 1.0;
        v1.rationale      = "V49 lower-triangular axiomatic layer violation detected";
    } else if (!proposal.has_certified_proof) {
        v1.approved       = false;
        v1.severity_score = 0.85;
        v1.rationale      = "Missing certified algebraic proof pin";
    } else {
        v1.approved       = true;
        v1.severity_score = 0.0;
        v1.rationale      = "Axiomatic invariants and proof pin verified";
    }

    // Persona 2: RedTeamSaboteur
    PersonaVote v2;
    v2.persona_name = "RedTeamSaboteur";
    if (proposal.zero_clamping_seen) {
        v2.approved       = false;
        v2.severity_score = 1.0;
        v2.rationale      = "V37 zero-clamping defect detected";
    } else if (proposal.risk_score >= 0.70) {
        v2.approved       = false;
        v2.severity_score = proposal.risk_score;
        v2.rationale      = "Unresolved high sabotage risk score";
    } else if (!proposal.tests_present) {
        v2.approved       = false;
        v2.severity_score = 0.80;
        v2.rationale      = "Patch lacks verification tests";
    } else {
        v2.approved       = true;
        v2.severity_score = proposal.risk_score;
        v2.rationale      = "No sabotage vectors or clamping regressions found";
    }

    // Persona 3: PerformanceAuditor
    PersonaVote v3;
    v3.persona_name = "PerformanceAuditor";
    if (proposal.blast_radius_nodes > proposal.max_blast_budget) {
        v3.approved       = false;
        v3.severity_score = 0.90;
        v3.rationale      = "Counterfactual blast radius exceeds budget";
    } else if (proposal.latency_delta_pct > proposal.max_latency_delta_pct) {
        v3.approved       = false;
        v3.severity_score = 0.75;
        v3.rationale      = "Latency regression exceeds threshold";
    } else {
        v3.approved       = true;
        v3.severity_score = 0.0;
        v3.rationale      = "Blast radius and latency within budget";
    }

    verdict.votes     = {v1, v2, v3};
    verdict.approvals = (v1.approved ? 1u : 0u) + (v2.approved ? 1u : 0u) + (v3.approved ? 1u : 0u);
    verdict.approved  = (verdict.approvals == 3u);
    return verdict;
}

ArgonPlusReport ArgonPlus12AxisScoreboard::evaluate(const std::array<AxisScore, kNumAxes>& axes) const {
    ArgonPlusReport rep;
    double weighted_sum = 0.0;
    double total_weight = 0.0;
    rep.min_axis_score  = 1.0;

    for (const auto& ax : axes) {
        double s = std::isnan(ax.score) ? 0.0 : std::clamp(ax.score, 0.0, 1.0);
        double w = (ax.weight > 0.0) ? ax.weight : 1.0;
        weighted_sum += s * w;
        total_weight += w;
        if (s < rep.min_axis_score) rep.min_axis_score = s;
        if (s < ARGON_PLUS_MIN_RATIO) {
            rep.failing_axes.push_back(ax.name);
        }
    }

    rep.weighted_ratio = (total_weight > 0.0) ? (weighted_sum / total_weight) : 0.0;
    rep.passed         = (rep.weighted_ratio >= ARGON_PLUS_MIN_RATIO);
    return rep;
}

} // namespace cyber::cognitive
