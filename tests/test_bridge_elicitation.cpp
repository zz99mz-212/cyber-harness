#include "cyber/bridge_elicitation.hpp"

#include "cyber/core.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

bool check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    return cond;
}

using cyber::control::BridgeCandidate;
using cyber::control::BridgeKg;
using cyber::control::BridgeSearch;
using cyber::control::EntitySource;
using cyber::control::KgNeighbor;

/* A deterministic fixture KG. Nodes are explicit; edges are undirected views
 * of a typed relation. Insertion order never leaks into the output. */
class FixtureKg final : public BridgeKg {
public:
    void add_node(std::string name) { nodes_.insert(std::move(name)); }

    void add_edge(const std::string& a, const std::string& b, std::string relation,
                  std::string evidence = {}) {
        nodes_.insert(a);
        nodes_.insert(b);
        adj_[a].push_back(KgNeighbor{b, relation, evidence});
        adj_[b].push_back(KgNeighbor{a, relation, evidence});
    }

    bool has_node(std::string_view name) const override {
        return nodes_.find(std::string(name)) != nodes_.end();
    }

    std::vector<KgNeighbor> neighbors(std::string_view name) const override {
        auto it = adj_.find(std::string(name));
        if (it == adj_.end()) return {};
        std::vector<KgNeighbor> out = it->second;
        std::sort(out.begin(), out.end(), [](const KgNeighbor& x, const KgNeighbor& y) {
            if (x.name != y.name) return x.name < y.name;
            return x.relation < y.relation;
        });
        return out;
    }

    std::uint32_t degree(std::string_view name) const override {
        auto it = adj_.find(std::string(name));
        if (it == adj_.end()) return 0;
        std::set<std::pair<std::string, std::string>> unique;
        for (const KgNeighbor& n : it->second) unique.insert({n.name, n.relation});
        return static_cast<std::uint32_t>(unique.size());
    }

    std::vector<std::string> node_names() const override {
        return std::vector<std::string>(nodes_.begin(), nodes_.end());
    }

private:
    std::set<std::string> nodes_;
    std::map<std::string, std::vector<KgNeighbor>> adj_;
};

/* A -> X -> B, A -> W -> B, plus X -> C (so X outranks W on degree) and an
 * isolated-but-real Z that is never on a path. */
FixtureKg make_main_fixture() {
    FixtureKg kg;
    kg.add_edge("A", "X", "uses", "receipt:ax");
    kg.add_edge("X", "B", "evidences", "receipt:xb");
    kg.add_edge("A", "W", "uses");
    kg.add_edge("W", "B", "evidences");
    kg.add_edge("X", "C", "depends_on");
    kg.add_node("Z");
    return kg;
}

EntitySource main_source() {
    EntitySource src;
    src.kg_nodes = {"A", "X", "B", "W", "C", "Z"};
    src.workspace_symbols = {"AX"};
    return src;
}

const BridgeCandidate* find_cand(const std::vector<BridgeCandidate>& cands,
                                 std::string_view name) {
    for (const BridgeCandidate& c : cands) {
        if (c.entity == name) return &c;
    }
    return nullptr;
}

/* ============================================================================
 * Tests
 * ========================================================================== */

void extraction_longest_match_is_deterministic() {
    const std::string text = "A -> X -> B; AX is the symbol.";
    const auto mentions = cyber::control::extract_entity_mentions(text, main_source());
    check(mentions.size() == 4, "A, X, B and the longer AX match (no stray A from AX)");
    if (mentions.size() == 4) {
        check(mentions[0].name == "A" && mentions[0].begin == 0, "first mention is A at 0");
        check(mentions[1].name == "X" && mentions[1].begin == 5, "second mention is X at 5");
        check(mentions[2].name == "B" && mentions[2].begin == 10, "third mention is B at 10");
        check(mentions[3].name == "AX" && mentions[3].begin == 13,
              "longest match wins: AX at 13, not A at 13");
    }

    /* Repeated runs and a shuffled source order agree byte for byte. */
    EntitySource shuffled = main_source();
    std::reverse(shuffled.kg_nodes.begin(), shuffled.kg_nodes.end());
    const auto again = cyber::control::extract_entity_mentions(text, shuffled);
    check(again.size() == mentions.size(), "source order does not change the mention count");
    for (std::size_t i = 0; i < std::min(again.size(), mentions.size()); ++i) {
        check(again[i].name == mentions[i].name && again[i].begin == mentions[i].begin,
              "source order does not change mention identity");
    }

    /* Boundary discipline: a name inside a longer identifier is not a mention. */
    const auto embedded = cyber::control::extract_entity_mentions("concatenate B", main_source());
    check(embedded.size() == 1 && embedded[0].name == "B",
          "B matches but the A inside concatenate does not");
}

void candidates_rank_by_hops_degree_evidence() {
    const FixtureKg kg = make_main_fixture();
    const BridgeSearch search = cyber::control::find_bridge_candidates(kg, "A", "B", 3, 8);
    check(search.ok(), "a 2-hop path yields bridge candidates");
    check(find_cand(search.candidates, "X") != nullptr, "X (A -> X -> B) is a candidate");
    check(find_cand(search.candidates, "W") != nullptr, "W (A -> W -> B) is a candidate");
    check(search.candidates.size() >= 2, "both bridges are kept");
    if (search.candidates.size() >= 2) {
        check(search.candidates[0].entity == "X",
              "X ranks first: same hops, higher degree, more evidence");
        check(search.candidates[0].hops == 2, "X is 2 hops from A to B");
        check(search.candidates[0].path == std::vector<std::string>({"A", "X", "B"}),
              "X's path is A -> X -> B");
    }
    check(find_cand(search.candidates, "Z") == nullptr, "isolated Z is never a candidate");

    /* max_hops 1 has no interior node, so the absence is typed. */
    const BridgeSearch one_hop = cyber::control::find_bridge_candidates(kg, "A", "B", 1, 8);
    check(!one_hop.ok(), "one hop cannot carry a bridge");
    check(one_hop.nodata == "NODATA:no-bridge-within-hops:1", "typed no-bridge reason");

    const BridgeSearch absent = cyber::control::find_bridge_candidates(kg, "A", "Q", 3, 8);
    check(!absent.ok() && absent.nodata == "NODATA:endpoint-absent:Q",
          "unknown endpoint is typed, never silently empty");

    const BridgeSearch same = cyber::control::find_bridge_candidates(kg, "A", "A", 3, 8);
    check(!same.ok() && same.nodata == "NODATA:same-entity:A", "same entity is typed");
}

void deterministic_ordering() {
    FixtureKg forward;
    forward.add_edge("A", "X", "uses", "e");
    forward.add_edge("X", "B", "evidences", "e");
    forward.add_edge("A", "W", "uses");
    forward.add_edge("W", "B", "evidences");
    forward.add_edge("X", "C", "depends_on");

    FixtureKg reverse;
    reverse.add_edge("X", "C", "depends_on");
    reverse.add_edge("W", "B", "evidences");
    reverse.add_edge("A", "W", "uses");
    reverse.add_edge("X", "B", "evidences", "e");
    reverse.add_edge("A", "X", "uses", "e");

    const auto a = cyber::control::find_bridge_candidates(forward, "A", "B", 3, 8);
    const auto b = cyber::control::find_bridge_candidates(reverse, "A", "B", 3, 8);
    check(a.candidates.size() == b.candidates.size(), "same candidate count regardless of insertion order");
    bool same = a.candidates.size() == b.candidates.size();
    for (std::size_t i = 0; same && i < a.candidates.size(); ++i) {
        same = a.candidates[i].entity == b.candidates[i].entity &&
               a.candidates[i].path == b.candidates[i].path &&
               a.candidates[i].degree == b.candidates[i].degree;
    }
    check(same, "candidate ranking is insertion-order independent");
}

void answer_verifies_and_is_injected() {
    const FixtureKg kg = make_main_fixture();
    const auto search = cyber::control::find_bridge_candidates(kg, "A", "B", 3, 8);
    const std::string prompt =
        cyber::control::build_elicitation_prompt("how does A reach B?", "A", "B", search.candidates);
    check(prompt.find("Reply with exactly one candidate bridge entity on one line") != std::string::npos,
          "prompt asks only for one bridge entity");
    check(prompt.find("X") != std::string::npos, "candidate X is surfaced in the prompt");

    const auto parsed = cyber::control::parse_bridge_answer("  `X`.\n", search.candidates);
    check(parsed.ok(), "a candidate answer verifies");
    check(parsed.verified.has_value() && *parsed.verified == "X", "verified entity is canonical X");

    const std::string original = "Answer the operator's question.";
    const std::string augmented = cyber::control::compose_augmented_prompt(
        original, "X", {"A -> X -> B", "uses,evidences", "abc123"});
    check(augmented.rfind("[BRIDGE:v1] entity=X", 0) == 0, "bridge line carries provenance");
    check(augmented.find(original) != std::string::npos, "original prompt is preserved verbatim");
    check(cyber::control::compose_augmented_prompt(original, "", {}) == original,
          "no verified bridge -> the original prompt is returned byte-for-byte");
}

void wrong_answer_is_refused_typed() {
    const FixtureKg kg = make_main_fixture();
    const auto search = cyber::control::find_bridge_candidates(kg, "A", "B", 3, 8);
    check(kg.has_node("Z"), "Z is a real entity in the KG");
    const auto parsed = cyber::control::parse_bridge_answer("Z", search.candidates);
    check(!parsed.ok(), "a real entity that is not on a path is rejected");
    check(parsed.nodata == "NODATA:bridge-not-in-candidates:Z", "typed refusal names the answer");

    const auto empty = cyber::control::parse_bridge_answer("   ", search.candidates);
    check(!empty.ok() && empty.nodata == "NODATA:bridge-empty-answer", "empty answer is typed");

    const auto declined = cyber::control::parse_bridge_answer("NODATA", search.candidates);
    check(!declined.ok() && declined.nodata == "NODATA:bridge-declined", "explicit decline is typed");
}

void no_candidates_makes_no_second_call() {
    FixtureKg kg;
    kg.add_node("A");
    kg.add_node("B");
    int ask_calls = 0;
    int answer_calls = 0;
    auto ask = [&](std::string_view) {
        ++ask_calls;
        return std::string("A");
    };
    auto answer = [&](std::string_view) {
        ++answer_calls;
        return std::string("should not run");
    };

    cyber::control::BridgeElicitationOptions opts;
    opts.enabled  = true;
    opts.anchor_a = "A";
    opts.anchor_b = "B";

    const std::string original = "original prompt";
    const auto res = cyber::control::elicit_bridge(kg, main_source(), "q", original, ask, answer, opts);
    check(ask_calls == 0 && answer_calls == 0, "no candidates -> no model call at all");
    check(res.model_calls == 0, "model_calls is 0");
    check(res.augmented_prompt == original, "prompt is unchanged");
    check(res.nodata.rfind("NODATA:no-bridge-within-hops:", 0) == 0, "typed no-bridge result");
}

void cut_wire_reproduces_original() {
    const FixtureKg kg = make_main_fixture();
    int calls = 0;
    auto model = [&](std::string_view) {
        ++calls;
        return std::string("X");
    };

    cyber::control::BridgeElicitationOptions opts;
    opts.enabled  = true;
    opts.cut_wire = true;
    opts.anchor_a = "A";
    opts.anchor_b = "B";

    const std::string original = "  keep\tthis\nprompt exactly  ";
    const auto res = cyber::control::elicit_bridge(kg, main_source(), "q", original, model, model, opts);
    check(calls == 0, "cut-wire makes no model call");
    check(res.augmented_prompt == original, "cut-wire reproduces the original prompt exactly");
    check(res.nodata == "NODATA:cut-wire", "cut-wire is typed");
}

void two_call_path_on_the_fixture() {
    const FixtureKg kg = make_main_fixture();
    int ask_calls = 0;
    int answer_calls = 0;
    std::string seen_elicitation;
    std::string seen_answer;

    auto ask = [&](std::string_view prompt) {
        ++ask_calls;
        seen_elicitation = std::string(prompt);
        return std::string("X");
    };
    auto answer = [&](std::string_view prompt) {
        ++answer_calls;
        seen_answer = std::string(prompt);
        return std::string("composed answer");
    };

    cyber::control::BridgeElicitationOptions opts;
    opts.enabled  = true;
    opts.anchor_a = "A";
    opts.anchor_b = "B";

    const std::string original = "What links A and B?";
    const auto res = cyber::control::elicit_bridge(kg, main_source(), "What links A and B?",
                                                   original, ask, answer, opts);

    check(ask_calls == 1 && answer_calls == 1, "the two-call path calls each model once");
    check(res.model_calls == 2, "model_calls reports 2");
    check(res.augmented, "the prompt was augmented");
    check(res.final_answer == "composed answer", "the second call's answer is returned");
    check(seen_answer.find("[BRIDGE:v1] entity=X") != std::string::npos,
          "the second call received the provenance-marked bridge");
    check(seen_elicitation.find("Entity A: A") != std::string::npos &&
              seen_elicitation.find("Entity B: B") != std::string::npos,
          "the first call asked about A and B");
    check(res.receipt.verified && res.receipt.bridge == "X", "receipt records the verified bridge");
    check(res.receipt.path == std::vector<std::string>({"A", "X", "B"}),
          "receipt records the verified path");
    check(res.receipt.sha256.size() == 64, "receipt carries a SHA-256");

    /* A wrong answer costs one call, never two. */
    int wrong_answer_calls = 0;
    auto wrong = [&](std::string_view) {
        ++wrong_answer_calls;
        return std::string("Z");
    };
    const auto refused = cyber::control::elicit_bridge(kg, main_source(), "q", original,
                                                       wrong, answer, opts);
    check(refused.model_calls == 1 && wrong_answer_calls == 1 && answer_calls == 1,
          "a refused answer makes no second call");
    check(refused.augmented_prompt == original, "a refused answer leaves the prompt unchanged");
    check(refused.receipt.nodata == "NODATA:bridge-not-in-candidates:Z",
          "the refusal is typed in the receipt");
}

void receipt_is_canonical() {
    const FixtureKg kg = make_main_fixture();
    auto ask = [](std::string_view) { return std::string("X"); };
    cyber::control::BridgeElicitationOptions opts;
    opts.enabled  = true;
    opts.anchor_a = "A";
    opts.anchor_b = "B";

    const auto res = cyber::control::elicit_bridge(kg, main_source(), "q", "p", ask, {}, opts);
    const std::string a = cyber::control::serialize_bridge_receipt(res.receipt);
    const std::string b = cyber::control::serialize_bridge_receipt(res.receipt);
    check(a == b, "receipt serialization is stable");
    check(a.find("verified=1") != std::string::npos, "receipt marks verification");
    check(a.find("bridge=X") != std::string::npos, "receipt names the bridge");
    check(a.find("nodata=\n") != std::string::npos, "a verified receipt carries no absence");
}

void mag_adapter_traverses_the_real_graph() {
    cyber::arch::MacroArchGraph graph;
    for (const char* name : {"A", "X", "B"}) {
        cyber::arch::Node node;
        node.id   = std::string("n_") + name;
        node.name = name;
        node.kind = cyber::arch::NodeKind::Symbol;
        node.evidence = cyber::arch::EvidenceState::Observed;
        check(graph.add_node(std::move(node)), "MAG node added");
    }
    cyber::arch::Edge e1;
    e1.from = "n_A";
    e1.to   = "n_X";
    e1.kind = cyber::arch::EdgeKind::DependsOn;
    e1.attrs["evidence"] = "receipt:ax";
    check(graph.add_edge(std::move(e1)), "MAG edge A-X added");
    cyber::arch::Edge e2;
    e2.from = "n_X";
    e2.to   = "n_B";
    e2.kind = cyber::arch::EdgeKind::Evidences;
    check(graph.add_edge(std::move(e2)), "MAG edge X-B added");

    const auto kg = cyber::control::make_mag_bridge_kg(graph);
    check(kg->has_node("A") && kg->has_node("X") && kg->has_node("B"), "adapter exposes node names");
    check(kg->degree("X") == 2, "X has degree 2 in the MAG");
    const auto search = cyber::control::find_bridge_candidates(*kg, "A", "B", 3, 8);
    check(search.ok(), "MAG path A-X-B yields a candidate");
    check(find_cand(search.candidates, "X") != nullptr, "MAG bridge is X");
    if (!search.candidates.empty()) {
        check(search.candidates[0].evidence == 1, "the evidenced edge is counted");
    }

    EntitySource src;
    src.kg_nodes = kg->node_names();
    const auto mentions = cyber::control::extract_entity_mentions("A and B meet at X", src);
    check(mentions.size() == 3, "MAG names feed entity extraction");
}

void measures_two_call_cost() {
    const FixtureKg kg = make_main_fixture();
    auto ask = [](std::string_view) { return std::string("X"); };
    auto answer = [](std::string_view) { return std::string("answer"); };

    cyber::control::BridgeElicitationOptions opts;
    opts.enabled  = true;
    opts.anchor_a = "A";
    opts.anchor_b = "B";

    const std::string original = "Explain how A relates to B in the harness.";
    const auto base_tokens = cyber::context::estimate_tokens(original);

    const auto once = cyber::control::elicit_bridge(kg, main_source(), original, original,
                                                    ask, answer, opts);
    check(once.model_calls == 2, "measured path is the two-call path");
    const auto elicit_tokens = cyber::context::estimate_tokens(once.elicitation_prompt);
    const auto augmented_tokens = cyber::context::estimate_tokens(once.augmented_prompt);
    const auto added_tokens = elicit_tokens + (augmented_tokens - base_tokens);

    constexpr int kIters = 2000;
    const auto start = std::chrono::steady_clock::now();
    std::uint64_t calls = 0;
    for (int i = 0; i < kIters; ++i) {
        const auto r = cyber::control::elicit_bridge(kg, main_source(), original, original,
                                                     ask, answer, opts);
        calls += static_cast<std::uint64_t>(r.model_calls);
    }
    const auto stop = std::chrono::steady_clock::now();
    const double total_us =
        std::chrono::duration<double, std::micro>(stop - start).count();
    const double per_iter_us = total_us / static_cast<double>(kIters);

    check(calls == static_cast<std::uint64_t>(kIters) * 2, "every measured iteration made 2 calls");

    std::cout << "measure: base_prompt_tokens=" << base_tokens
              << " elicitation_tokens=" << elicit_tokens
              << " augmented_tokens=" << augmented_tokens
              << " added_tokens=" << added_tokens << "\n";
    std::cout << "measure: two_call_fixture_us_per_iter=" << per_iter_us
              << " over " << kIters << " iterations (local callbacks; no provider latency)\n";
}

} // namespace

int main() {
    extraction_longest_match_is_deterministic();
    candidates_rank_by_hops_degree_evidence();
    deterministic_ordering();
    answer_verifies_and_is_injected();
    wrong_answer_is_refused_typed();
    no_candidates_makes_no_second_call();
    cut_wire_reproduces_original();
    two_call_path_on_the_fixture();
    receipt_is_canonical();
    mag_adapter_traverses_the_real_graph();
    measures_two_call_cost();

    std::cout << "bridge_elicitation: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
