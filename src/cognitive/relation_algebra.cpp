#include "cyber/cognitive.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <numeric>
#include <queue>
#include <sstream>
#include <unordered_set>

namespace cyber::cognitive {

namespace {

std::string pin_proof(ReasoningMode mode, const std::vector<std::string>& steps, const Bitboard139& bb) {
    std::ostringstream oss;
    oss << static_cast<int>(mode) << "|" << bb.w[0] << ":" << bb.w[1] << ":" << bb.w[2];
    for (const auto& s : steps) {
        oss << "|" << s;
    }
    return cyber::core::sha256_hex(oss.str()).substr(0, 16);
}

// Exact 13x13 Allen Interval Algebra base composition table
// Indices: 0:Before, 1:After, 2:Meets, 3:MetBy, 4:Overlaps, 5:OverlappedBy,
//          6:Starts, 7:StartedBy, 8:During, 9:Contains, 10:Finishes, 11:FinishedBy, 12:Equals
constexpr uint16_t kAllenComp[13][13] = {
    // 0: Before
    {ALLEN_BEFORE, ALLEN_ALL, ALLEN_BEFORE,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE, ALLEN_BEFORE,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE, ALLEN_BEFORE},
    // 1: After
    {ALLEN_ALL, ALLEN_AFTER,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER, ALLEN_AFTER, ALLEN_AFTER, ALLEN_AFTER},
    // 2: Meets
    {ALLEN_BEFORE,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_BEFORE,
     ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_BEFORE,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_MEETS, ALLEN_MEETS,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE, ALLEN_MEETS},
    // 3: MetBy
    {ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_AFTER,
     ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_EQUALS,
     ALLEN_AFTER,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER, ALLEN_MET_BY, ALLEN_MET_BY, ALLEN_MET_BY},
    // 4: Overlaps
    {ALLEN_BEFORE,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_BEFORE,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS,
     ALLEN_OVERLAPS | ALLEN_OVERLAPPED_BY | ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_DURING | ALLEN_CONTAINS | ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_OVERLAPS,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS,
     ALLEN_OVERLAPS},
    // 5: OverlappedBy
    {ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_AFTER,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_AFTER,
     ALLEN_OVERLAPS | ALLEN_OVERLAPPED_BY | ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_DURING | ALLEN_CONTAINS | ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPPED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPPED_BY},
    // 6: Starts
    {ALLEN_BEFORE, ALLEN_AFTER, ALLEN_BEFORE, ALLEN_MET_BY,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_STARTS,
     ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_EQUALS,
     ALLEN_DURING,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_DURING,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS,
     ALLEN_STARTS},
    // 7: StartedBy
    {ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_AFTER,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_MET_BY,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_OVERLAPPED_BY,
     ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_EQUALS,
     ALLEN_STARTED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_CONTAINS,
     ALLEN_OVERLAPPED_BY,
     ALLEN_CONTAINS,
     ALLEN_STARTED_BY},
    // 8: During
    {ALLEN_BEFORE, ALLEN_AFTER, ALLEN_BEFORE, ALLEN_AFTER,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_DURING,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_DURING | ALLEN_FINISHES,
     ALLEN_DURING, ALLEN_ALL, ALLEN_DURING,
     ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_DURING},
    // 9: Contains
    {ALLEN_BEFORE | ALLEN_MEETS | ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPS | ALLEN_CONTAINS | ALLEN_FINISHED_BY,
     ALLEN_CONTAINS,
     ALLEN_OVERLAPS | ALLEN_OVERLAPPED_BY | ALLEN_STARTS | ALLEN_STARTED_BY | ALLEN_DURING | ALLEN_CONTAINS | ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_CONTAINS,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_CONTAINS,
     ALLEN_CONTAINS},
    // 10: Finishes
    {ALLEN_BEFORE, ALLEN_AFTER, ALLEN_MEETS, ALLEN_AFTER,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY,
     ALLEN_DURING,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY,
     ALLEN_DURING,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_FINISHES,
     ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_FINISHES},
    // 11: FinishedBy
    {ALLEN_BEFORE,
     ALLEN_AFTER | ALLEN_MET_BY | ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_MEETS,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPS,
     ALLEN_OVERLAPPED_BY | ALLEN_CONTAINS | ALLEN_STARTED_BY,
     ALLEN_OVERLAPS,
     ALLEN_CONTAINS,
     ALLEN_OVERLAPS | ALLEN_DURING | ALLEN_STARTS,
     ALLEN_CONTAINS,
     ALLEN_FINISHES | ALLEN_FINISHED_BY | ALLEN_EQUALS,
     ALLEN_FINISHED_BY,
     ALLEN_FINISHED_BY},
    // 12: Equals
    {ALLEN_BEFORE, ALLEN_AFTER, ALLEN_MEETS, ALLEN_MET_BY, ALLEN_OVERLAPS, ALLEN_OVERLAPPED_BY,
     ALLEN_STARTS, ALLEN_STARTED_BY, ALLEN_DURING, ALLEN_CONTAINS, ALLEN_FINISHES, ALLEN_FINISHED_BY,
     ALLEN_EQUALS}
};

constexpr uint16_t kAllenInv[13] = {
    ALLEN_AFTER, ALLEN_BEFORE, ALLEN_MET_BY, ALLEN_MEETS,
    ALLEN_OVERLAPPED_BY, ALLEN_OVERLAPS, ALLEN_STARTED_BY, ALLEN_STARTS,
    ALLEN_CONTAINS, ALLEN_DURING, ALLEN_FINISHED_BY, ALLEN_FINISHES, ALLEN_EQUALS
};

} // namespace

uint32_t Bitboard139::popcount() const noexcept {
    return static_cast<uint32_t>(std::popcount(w[0]) + std::popcount(w[1]) + std::popcount(w[2]));
}

bool validate_non_cot_payload(std::string_view payload, std::string* offending_key) {
    static constexpr std::array<std::string_view, 3> kForbidden = {
        "chain_of_thought",
        "tokens",
        "completion"
    };
    for (std::string_view key : kForbidden) {
        if (payload.find(key) != std::string_view::npos) {
            if (offending_key) *offending_key = std::string(key);
            return false;
        }
    }
    return true;
}

RelationAlgebra139::RelationAlgebra139() {
    // Three family counts coexist and must not be conflated:
    //   * this algebra: 15 kg::RelationFamily values over 139 relations
    //     (129 base + 10 HPC-control);
    //   * cyber::reason vocabulary: 40 named families (+ none) over 129
    //     relations (include/cyber/reason/relation_vocab.hpp), satisfying
    //     Plan 04 section 3's "40-Family" requirement;
    //   * Plan 04 section 2's 15 "canonical lowercase families" describe the
    //     KG edge taxonomy used here, not the reason vocabulary.
    // 129 base relations distributed across the first 14 canonical families (9-10 each)
    // + 10 HPC-control relations in family 14 (hpc_control)
    static constexpr std::array<std::string_view, 10> kHpcControlNames = {
        "steers", "admits", "vetoes", "amplify_of", "voids",
        "ratchets", "contends_for", "streams_from", "attests", "bounds"
    };

    // Named core base relations (0..19)
    static constexpr std::array<std::pair<std::string_view, kg::RelationFamily>, 20> kCoreBase = {{
        {"depends_on",       kg::RelationFamily::Structural},
        {"includes",         kg::RelationFamily::Structural},
        {"imports",          kg::RelationFamily::Structural},
        {"calls",            kg::RelationFamily::Functional},
        {"reads_table",      kg::RelationFamily::Functional},
        {"writes_table",     kg::RelationFamily::Functional},
        {"causes",           kg::RelationFamily::Causal},
        {"enables",          kg::RelationFamily::Causal},
        {"inhibits",         kg::RelationFamily::Causal},
        {"precedes",         kg::RelationFamily::Temporal},
        {"derived_from",     kg::RelationFamily::Provenance},
        {"equivalent_to",    kg::RelationFamily::Identity},
        {"requires",         kg::RelationFamily::Conditional},
        {"scales_with",      kg::RelationFamily::Quantitative},
        {"colocated_with",   kg::RelationFamily::Spatial},
        {"is_a",             kg::RelationFamily::Taxonomic},
        {"verifies",         kg::RelationFamily::Epistemic},
        {"must_satisfy",     kg::RelationFamily::Modal},
        {"part_of",          kg::RelationFamily::Mereological},
        {"contract_binds",   kg::RelationFamily::Operational}
    }};

    for (uint16_t i = 0; i < 20; ++i) {
        relations_[i] = RelationMeta{
            i, std::string(kCoreBase[i].first), kCoreBase[i].second, false,
            (kCoreBase[i].second == kg::RelationFamily::Structural ||
             kCoreBase[i].second == kg::RelationFamily::Causal ||
             kCoreBase[i].second == kg::RelationFamily::Temporal ||
             kCoreBase[i].second == kg::RelationFamily::Taxonomic ||
             kCoreBase[i].second == kg::RelationFamily::Mereological ||
             kCoreBase[i].second == kg::RelationFamily::Identity),
            i
        };
        name_to_id_[relations_[i].name] = i;
    }

    // Remaining 109 base relations (20..128) across the 14 base canonical families
    for (uint16_t i = 20; i < 129; ++i) {
        kg::RelationFamily fam = static_cast<kg::RelationFamily>(i % 14u);
        std::string rname = std::string(kg::relation_family_name(fam)) + "_rel_" + std::to_string(i);
        bool trans = (fam == kg::RelationFamily::Structural || fam == kg::RelationFamily::Causal ||
                      fam == kg::RelationFamily::Taxonomic || fam == kg::RelationFamily::Temporal ||
                      fam == kg::RelationFamily::Mereological);
        relations_[i] = RelationMeta{i, rname, fam, false, trans, i};
        name_to_id_[rname] = i;
    }

    // 10 HPC-control relations (129..138)
    for (uint16_t k = 0; k < 10; ++k) {
        uint16_t id = static_cast<uint16_t>(129u + k);
        relations_[id] = RelationMeta{
            id, std::string(kHpcControlNames[k]), kg::RelationFamily::HpcControl, true,
            (k == 0 || k == 3 || k == 5 || k == 7), id
        };
        name_to_id_[relations_[id].name] = id;
    }

    // Populate the flat 139 x 139 bitboard composition table.
    //
    // Semantics: Identity-family relations act as a two-sided unit, and a
    // composition of two non-identity relations is the whole family of the
    // left operand (a left-zero band). Left-zero bands with an adjoined unit
    // are associative, so the table is associative by construction; the test
    // suite spot-checks (r1 o r2) o r3 == r1 o (r2 o r3). The result is never
    // empty, and a deduction never invents a relation outside the family that
    // produced it.
    for (uint16_t r1 = 0; r1 < kNumRelations; ++r1) {
        for (uint16_t r2 = 0; r2 < kNumRelations; ++r2) {
            Bitboard139 out{};
            const bool id1 = relations_[r1].family == kg::RelationFamily::Identity;
            const bool id2 = relations_[r2].family == kg::RelationFamily::Identity;
            if (id1 && id2) {
                // The identity family is one equivalence class: its composition
                // stays inside it (so every identity relation is still a unit
                // for every member of the class).
                for (uint16_t r = 0; r < kNumRelations; ++r) {
                    if (relations_[r].family == kg::RelationFamily::Identity) out.set(r);
                }
            } else if (id1) {
                out.set(r2);
            } else if (id2) {
                out.set(r1);
            } else {
                const kg::RelationFamily fam = relations_[r1].family;
                for (uint16_t r = 0; r < kNumRelations; ++r) {
                    if (relations_[r].family == fam) out.set(r);
                }
            }
            comp_table_[r1][r2] = out;
        }
    }
}

std::optional<uint16_t> RelationAlgebra139::find_relation(std::string_view name) const {
    auto it = name_to_id_.find(std::string(name));
    if (it == name_to_id_.end()) return std::nullopt;
    return it->second;
}

size_t RelationAlgebra139::hpc_control_count() const noexcept {
    size_t c = 0;
    for (const auto& r : relations_) {
        if (r.is_hpc_control) ++c;
    }
    return c;
}

Bitboard139 RelationAlgebra139::compose_pair(uint16_t r1, uint16_t r2) const noexcept {
    if (r1 >= kNumRelations || r2 >= kNumRelations) return {};
    return comp_table_[r1][r2];
}

Bitboard139 RelationAlgebra139::compose_sets(const Bitboard139& a, const Bitboard139& b) const noexcept {
    Bitboard139 out{};
    for (uint32_t wi = 0; wi < 3; ++wi) {
        uint64_t ma = a.w[wi];
        while (ma != 0ULL) {
            uint16_t r1 = static_cast<uint16_t>((wi << 6) + std::countr_zero(ma));
            ma &= (ma - 1ULL);
            if (r1 >= kNumRelations) break;
            for (uint32_t wj = 0; wj < 3; ++wj) {
                uint64_t mb = b.w[wj];
                while (mb != 0ULL) {
                    uint16_t r2 = static_cast<uint16_t>((wj << 6) + std::countr_zero(mb));
                    mb &= (mb - 1ULL);
                    if (r2 >= kNumRelations) break;
                    out = out | comp_table_[r1][r2];
                }
            }
        }
    }
    return out;
}

CertifiedProof RelationAlgebra139::reason_intervene(
    uint32_t intervened_node, uint32_t target_node,
    const std::vector<std::tuple<uint32_t, uint32_t, uint16_t>>& edges) const {
    // Pearl do(X): sever all incoming edges (* -> intervened_node), then test reachability to target_node
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint16_t>>> adj;
    size_t severed = 0;
    for (const auto& [u, v, r] : edges) {
        if (v == intervened_node) {
            ++severed;
            continue; // severed by do-operator
        }
        adj[u].push_back({v, r});
    }

    std::queue<std::pair<uint32_t, Bitboard139>> q;
    std::unordered_set<uint32_t> visited;
    Bitboard139 init{};
    init.set(11); // equivalent_to (identity)
    q.push({intervened_node, init});
    visited.insert(intervened_node);

    CertifiedProof proof;
    proof.mode = ReasoningMode::INTERVENE;
    proof.proof_steps.push_back("do(" + std::to_string(intervened_node) + ") severed " + std::to_string(severed) + " incoming parent edges");

    while (!q.empty()) {
        auto [u, acc] = q.front();
        q.pop();
        if (u == target_node && u != intervened_node) {
            proof.valid = true;
            proof.derived_relations = acc;
            proof.proof_steps.push_back("causal_path_verified(" + std::to_string(intervened_node) + "->" + std::to_string(target_node) + ")");
            break;
        }
        for (const auto& [v, rel] : adj[u]) {
            if (!visited.count(v)) {
                visited.insert(v);
                Bitboard139 step_bb{};
                step_bb.set(rel);
                q.push({v, compose_sets(acc, step_bb)});
            }
        }
    }
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_counterfactual(int64_t factual_x, int64_t factual_y,
                                                         int64_t intervened_x, int64_t slope) const {
    // Abduction: U = Y - slope * X; Action: X <- intervened_x; Prediction: Y_cf = slope * X' + U
    int64_t u_exogenous = factual_y - slope * factual_x;
    int64_t y_cf        = slope * intervened_x + u_exogenous;

    CertifiedProof proof;
    proof.mode  = ReasoningMode::COUNTERFACTUAL;
    proof.valid = true;
    proof.derived_relations.set(6); // causes
    proof.proof_steps.push_back("abducted_exogenous_u=" + std::to_string(u_exogenous));
    proof.proof_steps.push_back("counterfactual_y=" + std::to_string(y_cf));
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_abduct(const std::vector<std::vector<uint32_t>>& conflict_sets) const {
    // Greedy minimum hitting set over minimal unsatisfiable conflict sets (QuickXplain-style)
    std::vector<uint32_t> hitting_set;
    std::vector<bool> covered(conflict_sets.size(), false);
    size_t remaining = conflict_sets.size();

    while (remaining > 0) {
        std::unordered_map<uint32_t, uint32_t> freq;
        for (size_t i = 0; i < conflict_sets.size(); ++i) {
            if (covered[i]) continue;
            for (uint32_t elem : conflict_sets[i]) ++freq[elem];
        }
        if (freq.empty()) break;
        uint32_t best_elem = 0;
        uint32_t best_cnt  = 0;
        for (const auto& [el, cnt] : freq) {
            if (cnt > best_cnt || (cnt == best_cnt && el < best_elem)) {
                best_cnt = cnt;
                best_elem = el;
            }
        }
        hitting_set.push_back(best_elem);
        for (size_t i = 0; i < conflict_sets.size(); ++i) {
            if (!covered[i] &&
                std::find(conflict_sets[i].begin(), conflict_sets[i].end(), best_elem) != conflict_sets[i].end()) {
                covered[i] = true;
                --remaining;
            }
        }
    }

    CertifiedProof proof;
    proof.mode  = ReasoningMode::ABDUCT;
    proof.valid = (remaining == 0 && !hitting_set.empty());
    proof.derived_relations.set(6); // causes
    std::ostringstream oss;
    oss << "min_hitting_set=[";
    for (size_t i = 0; i < hitting_set.size(); ++i) {
        if (i) oss << ",";
        oss << hitting_set[i];
    }
    oss << "]";
    proof.proof_steps.push_back(oss.str());
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_analogy(uint16_t src_rel, uint16_t target_rel, uint32_t hop_depth) const {
    // Non-transitivity drift guard: analogy allowed only for hop_depth <= 2 and matching family
    CertifiedProof proof;
    proof.mode = ReasoningMode::ANALOGY;
    if (src_rel < kNumRelations && target_rel < kNumRelations &&
        hop_depth <= 2 && relations_[src_rel].family == relations_[target_rel].family) {
        proof.valid = true;
        proof.derived_relations.set(target_rel);
        proof.proof_steps.push_back("analogy_family_match_hop=" + std::to_string(hop_depth));
    } else {
        proof.valid = false;
        proof.proof_steps.push_back("analogy_rejected_drift_guard");
    }
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_inherit(
    const std::vector<std::string>& class_chain,
    const std::unordered_map<std::string, std::string>& props,
    const std::string& query_key) const {
    CertifiedProof proof;
    proof.mode = ReasoningMode::INHERIT;
    for (const auto& cls : class_chain) {
        std::string lookup = cls + "." + query_key;
        auto it = props.find(lookup);
        if (it != props.end()) {
            proof.valid = true;
            proof.derived_relations.set(15); // is_a
            proof.proof_steps.push_back("inherited_from=" + cls + ":" + it->second);
            break;
        }
    }
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_cross_family(uint16_t rel_a, uint16_t rel_b) const {
    CertifiedProof proof;
    proof.mode = ReasoningMode::CROSS_FAMILY;
    if (rel_a < kNumRelations && rel_b < kNumRelations &&
        relations_[rel_a].family != relations_[rel_b].family) {
        proof.derived_relations = compose_pair(rel_a, rel_b);
        proof.valid = !proof.derived_relations.empty();
        proof.proof_steps.push_back("cross_family_compose(" + relations_[rel_a].name + "," + relations_[rel_b].name + ")");
    }
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_deduce(const Bitboard139& ab, const Bitboard139& bc) const {
    CertifiedProof proof;
    proof.mode = ReasoningMode::DEDUCE;
    proof.derived_relations = compose_sets(ab, bc);
    proof.valid = !proof.derived_relations.empty();
    proof.proof_steps.push_back("deduced_bitboard_popcount=" + std::to_string(proof.derived_relations.popcount()));
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

CertifiedProof RelationAlgebra139::reason_temporal(uint16_t allen_ab, uint16_t allen_bc) const {
    uint16_t ac = AllenIntervalAlgebra::compose(allen_ab, allen_bc);
    CertifiedProof proof;
    proof.mode  = ReasoningMode::TEMPORAL;
    proof.valid = (ac != 0);
    if (ac & (ALLEN_BEFORE | ALLEN_MEETS)) {
        proof.derived_relations.set(9); // precedes
    } else if (ac != 0) {
        proof.derived_relations.set(11); // equivalent_to / overlapping temporal relation
    }
    proof.proof_steps.push_back("allen_composed_mask=" + std::to_string(ac));
    proof.sha256_pin = pin_proof(proof.mode, proof.proof_steps, proof.derived_relations);
    return proof;
}

/* ============================================================================
 * Deterministic Engine 1: Allen Interval Algebra
 * ========================================================================== */

uint16_t AllenIntervalAlgebra::inverse(uint16_t mask) noexcept {
    uint16_t out = 0;
    for (int i = 0; i < 13; ++i) {
        if (mask & (1u << i)) out |= kAllenInv[i];
    }
    return out;
}

uint16_t AllenIntervalAlgebra::compose(uint16_t ab, uint16_t bc) noexcept {
    uint16_t out = 0;
    for (int i = 0; i < 13; ++i) {
        if (!(ab & (1u << i))) continue;
        for (int j = 0; j < 13; ++j) {
            if (bc & (1u << j)) {
                out |= kAllenComp[i][j];
            }
        }
    }
    return out;
}

uint16_t AllenIntervalAlgebra::classify(int64_t a_s, int64_t a_e, int64_t b_s, int64_t b_e) noexcept {
    if (a_e < b_s) return ALLEN_BEFORE;
    if (b_e < a_s) return ALLEN_AFTER;
    if (a_e == b_s) return ALLEN_MEETS;
    if (b_e == a_s) return ALLEN_MET_BY;
    if (a_s == b_s && a_e == b_e) return ALLEN_EQUALS;
    if (a_s == b_s && a_e < b_e) return ALLEN_STARTS;
    if (a_s == b_s && a_e > b_e) return ALLEN_STARTED_BY;
    if (a_e == b_e && a_s > b_s) return ALLEN_FINISHES;
    if (a_e == b_e && a_s < b_s) return ALLEN_FINISHED_BY;
    if (a_s > b_s && a_e < b_e) return ALLEN_DURING;
    if (a_s < b_s && a_e > b_e) return ALLEN_CONTAINS;
    if (a_s < b_s && a_e < b_e) return ALLEN_OVERLAPS;
    return ALLEN_OVERLAPPED_BY;
}

/* ============================================================================
 * Deterministic Engine 2: Exact Rational Unit Algebra
 * ========================================================================== */

RationalQuantity::RationalQuantity(int64_t num, int64_t den, SiDimension dim)
    : num_(num), den_(den == 0 ? 1 : den), dim_(dim) {
    normalize();
}

void RationalQuantity::normalize() noexcept {
    if (den_ < 0) {
        num_ = -num_;
        den_ = -den_;
    }
    int64_t g = std::gcd(num_ < 0 ? -num_ : num_, den_);
    if (g > 1) {
        num_ /= g;
        den_ /= g;
    }
}

std::optional<RationalQuantity> RationalQuantity::add(const RationalQuantity& o) const noexcept {
    if (!(dim_ == o.dim_)) return std::nullopt;
    int64_t n = num_ * o.den_ + o.num_ * den_;
    int64_t d = den_ * o.den_;
    return RationalQuantity(n, d, dim_);
}

std::optional<RationalQuantity> RationalQuantity::sub(const RationalQuantity& o) const noexcept {
    if (!(dim_ == o.dim_)) return std::nullopt;
    int64_t n = num_ * o.den_ - o.num_ * den_;
    int64_t d = den_ * o.den_;
    return RationalQuantity(n, d, dim_);
}

RationalQuantity RationalQuantity::mul(const RationalQuantity& o) const noexcept {
    return RationalQuantity(num_ * o.num_, den_ * o.den_, dim_ + o.dim_);
}

std::optional<RationalQuantity> RationalQuantity::div(const RationalQuantity& o) const noexcept {
    if (o.num_ == 0) return std::nullopt;
    return RationalQuantity(num_ * o.den_, den_ * o.num_, dim_ - o.dim_);
}

/* ============================================================================
 * Deterministic Engine 3: Truth Maintenance System (JTMS)
 * ========================================================================== */

uint32_t TruthMaintenanceSystem::add_node(std::string name, bool is_premise) {
    uint32_t id = static_cast<uint32_t>(nodes_.size());
    nodes_.push_back({std::move(name), is_premise, is_premise});
    return id;
}

void TruthMaintenanceSystem::set_premise(uint32_t id, bool active) {
    if (id < nodes_.size()) {
        nodes_[id].is_premise = active;
    }
}

void TruthMaintenanceSystem::add_justification(uint32_t consequent, std::vector<uint32_t> in_list,
                                               std::vector<uint32_t> out_list) {
    justifications_.push_back({consequent, std::move(in_list), std::move(out_list)});
}

void TruthMaintenanceSystem::add_nogood(std::vector<uint32_t> conflicting_nodes) {
    nogoods_.push_back(std::move(conflicting_nodes));
}

void TruthMaintenanceSystem::propagate() {
    for (auto& n : nodes_) {
        n.in_label = n.is_premise;
    }

    // Least-fixpoint propagation over monotonic & non-monotonic justifications
    bool changed = true;
    uint32_t max_iters = static_cast<uint32_t>(nodes_.size() + justifications_.size() + 4);
    for (uint32_t iter = 0; iter < max_iters && changed; ++iter) {
        changed = false;
        for (const auto& j : justifications_) {
            if (j.consequent >= nodes_.size()) continue;
            bool valid = true;
            for (uint32_t req : j.in_list) {
                if (req >= nodes_.size() || !nodes_[req].in_label) {
                    valid = false;
                    break;
                }
            }
            if (valid) {
                for (uint32_t out_n : j.out_list) {
                    if (out_n < nodes_.size() && nodes_[out_n].in_label) {
                        valid = false;
                        break;
                    }
                }
            }
            if (valid && !nodes_[j.consequent].in_label) {
                nodes_[j.consequent].in_label = true;
                changed = true;
            }
        }
    }

    contradiction_ = false;
    for (const auto& ng : nogoods_) {
        bool all_in = !ng.empty();
        for (uint32_t id : ng) {
            if (id >= nodes_.size() || !nodes_[id].in_label) {
                all_in = false;
                break;
            }
        }
        if (all_in) {
            contradiction_ = true;
            break;
        }
    }
}

bool TruthMaintenanceSystem::is_in(uint32_t id) const noexcept {
    return id < nodes_.size() && nodes_[id].in_label;
}

/* ============================================================================
 * Deterministic Engine 4: Conformal Calibration
 * ========================================================================== */

ConformalCalibrator::ConformalCalibrator(double alpha)
    : alpha_(std::clamp(alpha, 1e-6, 0.999999)) {}

void ConformalCalibrator::calibrate(const std::vector<double>& nonconformity_scores) {
    if (nonconformity_scores.empty()) {
        q_hat_ = 0.0;
        return;
    }
    std::vector<double> sorted = nonconformity_scores;
    std::sort(sorted.begin(), sorted.end());
    const size_t n = sorted.size();
    // Exact finite-sample split-conformal quantile: ceil((n + 1) * (1 - alpha))
    size_t k = static_cast<size_t>(std::ceil(static_cast<double>(n + 1) * (1.0 - alpha_)));
    if (k == 0) k = 1;
    if (k > n) k = n;
    q_hat_ = sorted[k - 1];
}

ConformalInterval ConformalCalibrator::predict(double point_estimate) const noexcept {
    return {point_estimate - q_hat_, point_estimate + q_hat_, q_hat_};
}

double ConformalCalibrator::empirical_coverage(const std::vector<double>& y_true,
                                               const std::vector<double>& y_pred) const noexcept {
    size_t n = std::min(y_true.size(), y_pred.size());
    if (n == 0) return 0.0;
    size_t covered = 0;
    for (size_t i = 0; i < n; ++i) {
        auto iv = predict(y_pred[i]);
        if (y_true[i] >= iv.lower && y_true[i] <= iv.upper) {
            ++covered;
        }
    }
    return static_cast<double>(covered) / static_cast<double>(n);
}

} // namespace cyber::cognitive
