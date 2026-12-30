#include "cyber/meta_orchestrator.hpp"

#include "cyber/bottleneck.hpp"
#include "cyber/cellular_sheaf.hpp"
#include "cyber/fog_context.hpp"
#include "cyber/architecture_plan.hpp"
#include "cyber/core.hpp"
#include "cyber/decompose.hpp"
#include "cyber/engineering_design.hpp"
#include "cyber/flow_graph.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/native_gaps.hpp"
#include "cyber/operator_inbox.hpp"
#include "cyber/plan_gaps.hpp"
#include "cyber/plan_router.hpp"
#include "cyber/seal_repair.hpp"
#include "cyber/self_ideation.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/taste.hpp"
#include "cyber/tournament.hpp"
#include "cyber/universal_memory.hpp"
#include "cyber/workspace_index.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::meta {

namespace {

using cyber::arch::Edge;
using cyber::arch::EdgeKind;
using cyber::arch::EvidenceState;
using cyber::arch::GraphProjector;
using cyber::arch::MacroArchGraph;
using cyber::arch::Node;
using cyber::arch::NodeKind;
using cyber::arch::Projection;
using cyber::arch::ProjectionOptions;

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

/* Deterministic JSON number: fixed precision, no locale, no platform drift. */
std::string json_number(double v) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.6f", v);
    return std::string(buf);
}

bool target_file_is_regular_under(const std::string& root, const std::string& rel);
bool target_file_size_at_most(const std::string& root, const std::string& rel,
                              std::uintmax_t cap);
bool validation_target_exists(const std::string& validation_root,
                              const std::string& fallback_root,
                              const std::string& rel);

/* --- MAG -> FCE context -------------------------------------------------- */

std::string attr_value(const Node& n, const char* key) {
    const auto it = n.attrs.find(key);
    return it == n.attrs.end() ? std::string{} : it->second;
}

/* Resolve the WorkItem to a MAG node without inventing one: exact id first,
 * then the node's name/symbol/file attributes, then any node on the goal's
 * master plane. Returns null when nothing matches. */
const Node* resolve_focus(const MacroArchGraph& g, const WorkItem& w, const Goal* goal) {
    if (!w.target_symbol.empty()) {
        if (const Node* n = g.node(w.target_symbol)) return n;
    }
    if (!w.target_file.empty()) {
        if (const Node* n = g.node(w.target_file)) return n;
    }
    if (!w.target_symbol.empty()) {
        for (const Node* n : g.nodes()) {
            if (n->name == w.target_symbol || attr_value(*n, "symbol") == w.target_symbol) {
                return n;
            }
        }
    }
    if (!w.target_file.empty()) {
        for (const Node* n : g.nodes()) {
            if (n->name == w.target_file || attr_value(*n, "file") == w.target_file ||
                attr_value(*n, "path") == w.target_file) {
                return n;
            }
        }
    }
    if (goal != nullptr && !goal->master_plane.empty()) {
        for (const Node* n : g.nodes()) {
            if (n->master_plane == goal->master_plane) return n;
        }
    }
    return nullptr;
}

double uncertainty_for(EvidenceState s) {
    switch (s) {
        case EvidenceState::NoData:    return 1.0;
        case EvidenceState::Target:    return 0.7;
        case EvidenceState::Reachable: return 0.4;
        case EvidenceState::Observed:  return 0.1;
    }
    return 1.0;
}

double info_gain_for(const Node& n, bool contradicts) {
    if (contradicts) return 1.0;
    switch (n.kind) {
        case NodeKind::Requirement:
        case NodeKind::Invariant:   return 1.0;
        case NodeKind::Capability:  return 0.8;
        case NodeKind::Test:
        case NodeKind::Receipt:     return 0.6;
        default:                    return 0.3;
    }
}

/* Deterministic, content-only token estimate. No clock, no address. */
uint64_t estimate_tokens(const Node& n) {
    std::size_t chars = n.id.size() + n.name.size() + n.evidence_reason.size();
    for (const auto& [k, v] : n.attrs) chars += k.size() + v.size() + 2;
    return static_cast<uint64_t>(4 + (chars + 3) / 4);
}

/* --- World-state queries shared by policy, expansion and parking --------- */

const Goal* find_goal(const WorldState& state, const std::string& id) {
    for (const Goal& g : state.goals) {
        if (g.id == id) return &g;
    }
    return nullptr;
}

Goal* find_goal(WorldState& state, const std::string& id) {
    for (Goal& g : state.goals) {
        if (g.id == id) return &g;
    }
    return nullptr;
}

bool goal_is_parked(const WorldState& state, const std::string& goal_id) {
    const Goal* g = find_goal(state, goal_id);
    /* A retired goal is terminal: it must never dispatch again, whether or not
     * its exhausted flag was set. */
    return g != nullptr && (g->parked || g->state == GoalState::Retired);
}

/* Tooling rule: a goal is dispatchable only when it carries at least one
 * verification command (compile, test or bench). A goal with no tooling cannot
 * produce evidence, so it is parked as NODATA:no-tooling instead of burning a
 * cycle that would end in "no-test-command"/"no-tost-samples". The commands are
 * inherited by every WorkItem the goal creates (expansion, mining, store load). */
bool goal_has_tooling(const Goal& g) {
    /* A typed NODATA string is a recorded absence, not a command: it must
     * never count as tooling (it would be executed as a shell command). */
    const auto usable = [](const std::string& cmd) {
        return !cmd.empty() && cmd.rfind("NODATA:", 0) != 0;
    };
    return usable(g.compile_cmd) || usable(g.test_cmd) || usable(g.bench_cmd);
}

bool is_terminal_state(WorkState s) {
    switch (s) {
        case WorkState::Sealed:
        case WorkState::FailedNodata:
        case WorkState::Abandoned:
        case WorkState::Escalated:
            return true;
        case WorkState::Pending:
        case WorkState::Running:
            return false;
    }
    return false;
}

/* Two items share a signature when both the file and the symbol match. An
 * empty/empty signature is not a signature: it must not collapse unrelated
 * work items into one. */
bool same_signature(const WorkItem& w, const std::string& file, const std::string& symbol) {
    if (file.empty() && symbol.empty()) return false;
    return w.target_file == file && w.target_symbol == symbol;
}

/* Deterministic priority for the queue head, replayed from EVERY persisted
 * outcome in the queue (not just counters):
 *   + a sealed receipt on the same symbol/file is the strongest signal that
 *     this exact target can produce evidence, then same file, then same plane;
 *   - unsealed failures on the same file/plane pull the target down, and a
 *     failure family already seen N>=3 times is deprioritized hardest.
 * Ties are broken by id (see select_head). */
int selection_score(const WorldState& state, const WorkItem& w) {
    int score = 0;
    const Goal* goal = find_goal(state, w.goal_id);
    int sealed_same_file = 0;
    int sealed_same_plane = 0;
    int failed_same_file = 0;
    int failed_same_plane = 0;
    for (const WorkItem& s : state.queue) {
        const Goal* sg = find_goal(state, s.goal_id);
        const bool same_file =
            !w.target_file.empty() && s.target_file == w.target_file;
        const bool same_symbol =
            !w.target_symbol.empty() && s.target_symbol == w.target_symbol;
        const bool same_plane =
            goal != nullptr && sg != nullptr && !goal->master_plane.empty() &&
            sg->master_plane == goal->master_plane;
        if (s.state == WorkState::Sealed) {
            if (same_symbol) score += 8;
            if (same_file) ++sealed_same_file;
            if (same_plane) ++sealed_same_plane;
        } else if (s.state == WorkState::FailedNodata ||
                   s.state == WorkState::Escalated) {
            if (same_file) ++failed_same_file;
            if (same_plane) ++failed_same_plane;
        }
    }
    score += 4 * sealed_same_file + 2 * sealed_same_plane;
    score -= 2 * failed_same_file + failed_same_plane;
    if (!w.last_reason.empty()) {
        const auto it =
            state.failure_counts.find(MetaOrchestrator::failure_class(w.last_reason));
        if (it != state.failure_counts.end() && it->second >= 3) score -= 4;
    }
    return score;
}

/* --- Architecture-derived targets --------------------------------------- */

struct Target {
    std::string file;
    std::string symbol;
};

Target target_of_node(const Node& n) {
    Target t;
    for (const char* key : {"rel_path", "file", "path"}) {
        if (!t.file.empty()) break;
        t.file = attr_value(n, key);
    }
    for (const char* key : {"qname", "symbol"}) {
        if (!t.symbol.empty()) break;
        t.symbol = attr_value(n, key);
    }
    if (t.symbol.empty()) t.symbol = n.name;
    return t;
}

/* Commits a receipt to the architecture: every node that names the work's
 * target file or symbol becomes Observed with the receipt as its evidence
 * reason. Only exact id/name/known-attribute matches count - unlike
 * resolve_focus there is no plane fallback, so an unrelated node can never be
 * credited.
 *
 * The graph is owned mutably by the caller (cyberd's mag_graph, a test
 * fixture) but handed in as const so planning stays pure. node() is a const
 * accessor onto a non-const map element, so writing through const_cast here is
 * well-defined; this is the single place evidence is committed. */
void mark_targets_observed(const MacroArchGraph* mag, const WorkItem& w,
                           const std::string& receipt) {
    if (mag == nullptr || receipt.empty()) return;
    std::set<std::string> ids;
    const auto collect = [&](const std::string& value,
                             std::initializer_list<const char*> attr_keys) {
        if (value.empty()) return;
        for (const Node* n : mag->nodes()) {
            bool hit = n->id == value || n->name == value;
            for (const char* key : attr_keys) {
                if (!hit && attr_value(*n, key) == value) hit = true;
            }
            if (hit) ids.insert(n->id);
        }
    };
    collect(w.target_symbol, {"symbol", "qname"});
    collect(w.target_file, {"file", "rel_path", "path"});

    auto* mutable_mag = const_cast<MacroArchGraph*>(mag);
    for (const std::string& id : ids) {
        const Node* cn = mutable_mag->node(id);
        if (cn == nullptr) continue;
        Node* n = const_cast<Node*>(cn);
        n->evidence = EvidenceState::Observed;
        n->evidence_reason = "receipt:" + receipt;
    }
}

bool has_edge_kind(const MacroArchGraph& g, const std::string& id, EdgeKind kind) {
    for (bool outgoing : {true, false}) {
        for (const Edge* e : g.edges_of(id, outgoing)) {
            if (e->kind == kind) return true;
        }
    }
    return false;
}

bool signature_used(const WorldState& state, const std::string& goal_id,
                    const Target& t) {
    if (t.file.empty() && t.symbol.empty()) return true;
    for (const WorkItem& w : state.queue) {
        if (w.goal_id != goal_id) continue;
        if (same_signature(w, t.file, t.symbol)) return true;
    }
    return false;
}

/* Rank MAG nodes for a goal revision: a need-bearing node with unmet evidence
 * on the goal's own plane/plan is the best new target. Deterministic id
 * tie-break; nothing is ever invented outside the graph. */
int revision_priority(const Node& n) {
    int score = 0;
    switch (n.kind) {
        case NodeKind::Requirement:
        case NodeKind::Invariant:   score = 6; break;
        case NodeKind::Capability:  score = 5; break;
        case NodeKind::Test:        score = 4; break;
        case NodeKind::Symbol:      score = 3; break;
        case NodeKind::SourceUnit:
        case NodeKind::Component:   score = 2; break;
        default:                    score = 1; break;
    }
    if (n.evidence != EvidenceState::Observed) score += 4;
    if (n.evidence == EvidenceState::NoData) score += 1;
    return score;
}

std::optional<GoalRevision> derive_revision(const WorldState& state,
                                            const MacroArchGraph& mag,
                                            const Goal& goal) {
    if (goal.revisions >= goal.revision_budget) return std::nullopt;
    const Node* best = nullptr;
    Target best_target;
    int best_score = -1;
    for (const Node* n : mag.nodes()) {
        if (n->kind == NodeKind::Plane || n->kind == NodeKind::Plan ||
            n->kind == NodeKind::Goal || n->kind == NodeKind::WorkItem) {
            continue;
        }
        const Target t = target_of_node(*n);
        if (t.file.empty() && t.symbol.empty()) continue;
        if (signature_used(state, goal.id, t)) continue;
        int score = revision_priority(*n);
        if (!goal.master_plane.empty() && n->master_plane == goal.master_plane) {
            score += 5;
        }
        if (!goal.owning_plan.empty() && n->owning_plan == goal.owning_plan) {
            score += 3;
        }
        if (best == nullptr || score > best_score ||
            (score == best_score && n->id < best->id)) {
            best = n;
            best_target = t;
            best_score = score;
        }
    }
    if (best == nullptr) return std::nullopt;

    GoalRevision rev;
    rev.goal_id = goal.id;
    const std::string where = best_target.file.empty()
                                  ? best_target.symbol
                                  : (best_target.symbol.empty()
                                         ? best_target.file
                                         : best_target.file + ":" + best_target.symbol);
    rev.statement = "Restructure " + goal.id + ": ground " +
                    std::string(cyber::arch::to_string(best->kind)) + " " +
                    best->id + " (" + where + ") as the next evidenced target";
    if (rev.statement.size() > 2000) rev.statement.resize(2000);
    rev.target_file = best_target.file;
    rev.target_symbol = best_target.symbol;
    rev.evidence = "mag:" + best->id + ":kind=" +
                   cyber::arch::to_string(best->kind) + ":evidence=" +
                   cyber::arch::to_string(best->evidence);
    return rev;
}

/* A revision is justified by a real failed attempt, not by manual
 * abandonment: at least one item under the goal must be FailedNodata or
 * Escalated. */
bool has_failure_evidence(const WorldState& state, const std::string& goal_id) {
    for (const WorkItem& w : state.queue) {
        if (w.goal_id != goal_id) continue;
        if (w.state == WorkState::FailedNodata || w.state == WorkState::Escalated) {
            return true;
        }
    }
    return false;
}

/* Every goal a revision could be derived for, in the exact order the legacy
 * greedy selector (formerly choose_exhausted_goal) preferred them: parked
 * stalled goals with revision budget left, then expansion-exhausted stalled
 * goals with budget left, then (as a recorded fallback) goals whose revision
 * budget is already spent so the cap itself can be reported. Deterministic: a
 * pure scan of state.goals. The first admissible candidate IS the legacy pick,
 * which is what makes exploration == 0 a true cut-wire. */
struct RevisionCandidate {
    const Goal* goal = nullptr;
    bool        capped = false; /* revision budget spent: only a fallback */
};

std::vector<RevisionCandidate> revision_candidates(const WorldState& state) {
    std::vector<RevisionCandidate> out;
    std::vector<const Goal*> capped;
    const auto push = [&out, &capped](const Goal& g) {
        if (g.revisions < g.revision_budget) {
            out.push_back(RevisionCandidate{&g, false});
        } else {
            capped.push_back(&g);
        }
    };
    for (const Goal& g : state.goals) {
        if (g.state == GoalState::Retired) continue;
        if (!g.parked || !has_failure_evidence(state, g.id)) continue;
        push(g);
    }
    for (const Goal& g : state.goals) {
        if (g.state == GoalState::Retired) continue;
        if (g.expansions < g.expansion_cap || !has_failure_evidence(state, g.id)) {
            continue;
        }
        push(g);
    }
    /* A goal can match both passes and both capped fallbacks: keep the first
     * occurrence only, so one goal is one candidate. */
    std::set<std::string> seen;
    std::vector<RevisionCandidate> ordered;
    for (const RevisionCandidate& c : out) {
        if (!seen.insert(c.goal->id).second) continue;
        ordered.push_back(c);
    }
    for (const Goal* g : capped) {
        if (!seen.insert(g->id).second) continue;
        ordered.push_back(RevisionCandidate{g, true});
    }
    return ordered;
}

/* --- Failure-family routing --------------------------------------------- */

enum class FailureFamily { Other, Compile, NoDiff };

/* Synthesis-quality failures are model/repair failures, not evidence that the
 * goal itself is infeasible. They may park a work item, but must never retire
 * the goal. */
bool is_synthesis_quality_reason(const std::string& reason) {
    std::string s;
    s.reserve(reason.size());
    for (char c : reason) {
        s.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
    }
    const auto has = [&s](const char* key) { return s.find(key) != std::string::npos; };
    return has("t4_claim_synth_rejected") || has("invalid_ast_hole_splice") ||
           has("no-code-shape") || has("provider-unavailable") ||
           has("compile_error") || has("compile error") ||
           has("target-definition-not-found");
}

/* A path is never a valid symbol: prerequisite goal creation must never copy
 * target_file into target_symbol. */
bool is_file_like_target(const std::string& text) {
    if (text.empty()) return true;
    if (text.find('/') != std::string::npos || text.find('\\') != std::string::npos) return true;
    for (const char* ext : {".cpp", ".cc", ".cxx", ".c", ".hpp", ".hh", ".hxx", ".h"}) {
        const std::string suffix(ext);
        if (text.size() >= suffix.size() &&
            text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return true;
        }
    }
    return false;
}

FailureFamily failure_family(const std::string& reason) {
    std::string s;
    s.reserve(reason.size());
    for (char c : reason) {
        s.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
    }
    const auto has = [&s](const char* key) { return s.find(key) != std::string::npos; };
    if (has("no-op") || has("noop") || has("no diff") || has("no-diff") ||
        has("nodiff") || has("unchanged") || has("empty diff") ||
        has("zero diff")) {
        return FailureFamily::NoDiff;
    }
    if (has("compile") || has("type error") || has("undefined reference") ||
        has("link error") || has("ld returned") || has("syntax error") ||
        has("invalid_ast") || has("invalid ast")) {
        return FailureFamily::Compile;
    }
    return FailureFamily::Other;
}

/* The prerequisite statement for a cause, chosen by the blocker family. */
std::string prerequisite_statement(const std::string& cause, const std::string& symbol,
                                   const std::string& reason) {
    if (cause == "no-oracle") {
        return "extend oracle for " + (symbol.empty() ? std::string("<unknown>") : symbol);
    }
    if (cause == "unmeasurable-axis") {
        std::string s = reason;
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        const std::string axis = s.find("rss") != std::string::npos
                                     ? "rss"
                                     : (s.find("abi") != std::string::npos ? "abi" : "axis");
        return "make " + axis + " measurable";
    }
    if (cause == "synthesis") {
        return "repair synthesis for " + MetaOrchestrator::failure_class(reason);
    }
    if (cause == "tost") {
        return "reclassify goal or pick an axis with headroom";
    }
    return "prerequisite for " + reason;
}

std::optional<Target> resolve_oracle(const MacroArchGraph& mag, const WorkItem& w,
                                     const Goal* goal, const WorldState& state) {
    const Node* focus = resolve_focus(mag, w, goal);
    if (focus == nullptr) return std::nullopt;

    /* Tests edges are the oracle relation; both directions are legal (a Test
     * Tests a Requirement, or a Symbol is Tested by a Test). */
    std::set<std::string> ids;
    for (bool outgoing : {true, false}) {
        for (const Edge* e : mag.edges_of(focus->id, outgoing)) {
            if (e->kind != EdgeKind::Tests) continue;
            ids.insert(outgoing ? e->to : e->from);
        }
    }
    if (ids.empty() && !focus->name.empty()) {
        /* Deterministic fallback: a Test node naming the focus. */
        for (const Node* n : mag.nodes()) {
            if (n->kind == NodeKind::Test && n->id.find(focus->name) != std::string::npos) {
                ids.insert(n->id);
            }
        }
    }

    const Node* best = nullptr;
    Target best_target;
    int best_score = -1;
    for (const std::string& id : ids) {
        const Node* n = mag.node(id);
        if (n == nullptr) continue;
        const Target t = target_of_node(*n);
        if (t.file.empty() && t.symbol.empty()) continue;
        if (signature_used(state, w.goal_id, t)) continue;
        /* Prefer a Test when the failure is in source, and the tested symbol
         * when the failure is already in a Test. */
        int score = n->kind == NodeKind::Test ? 2 : 1;
        if (focus->kind == NodeKind::Test) score = n->kind == NodeKind::Test ? 1 : 2;
        if (best == nullptr || score > best_score ||
            (score == best_score && n->id < best->id)) {
            best = n;
            best_target = t;
            best_score = score;
        }
    }
    if (best == nullptr) return std::nullopt;
    return best_target;
}

std::optional<Target> resolve_narrowing(const MacroArchGraph& mag,
                                        const WorkItem& w, const Goal* goal,
                                        const WorldState& state) {
    const Node* focus = resolve_focus(mag, w, goal);
    if (focus == nullptr) return std::nullopt;
    std::set<std::string> ids;
    for (const Edge* e : mag.edges_of(focus->id, true)) ids.insert(e->to);
    for (const Edge* e : mag.edges_of(focus->id, false)) ids.insert(e->from);
    for (const std::string& id : ids) {
        const Node* n = mag.node(id);
        if (n == nullptr) continue;
        const Target t = target_of_node(*n);
        if (t.file.empty() && t.symbol.empty()) continue;
        if (signature_used(state, w.goal_id, t)) continue;
        return t;
    }
    return std::nullopt;
}

WorkItem make_follow_up(const WorldState& state, const WorkItem& w,
                        const Target& t, const char* route) {
    WorkItem fu;
    const std::string prefix = std::string("w:") + route + ":" + w.id + ":";
    uint32_t n = 1;
    for (const WorkItem& q : state.queue) {
        if (q.id.rfind(prefix, 0) == 0) ++n;
    }
    fu.id = prefix + std::to_string(n);
    fu.goal_id = w.goal_id;
    fu.target_file = t.file;
    fu.target_symbol = t.symbol;
    fu.statement = w.statement;
    fu.owning_plan = w.owning_plan;
    fu.master_plane = w.master_plane;
    return fu;
}

/* --- Exploration allocator (UCB1 over dispatch arms) --------------------- */

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

/* Seeded tie-break. The seed is recorded with every choice, so a replay with
 * the same seed resolves equal UCB values identically. */
uint64_t bandit_tiebreak(uint64_t seed, const std::string& key) {
    uint64_t h = 1469598103934665603ull; /* FNV-1a */
    for (unsigned char c : key) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return splitmix64(h ^ seed);
}

/* Stable arm feature: the target module (directory of the target file) is the
 * primary key, so exploration spreads across R&D areas instead of per work id.
 * A target-less item falls back to its goal's master plane, then to the goal. */
std::string bandit_arm_key(const Goal* goal, const WorkItem& w) {
    if (!w.target_file.empty()) {
        const std::size_t slash = w.target_file.find_last_of('/');
        if (slash == std::string::npos) return "module:.";
        return "module:" + w.target_file.substr(0, slash);
    }
    if (goal != nullptr && !goal->master_plane.empty()) {
        return "plane:" + goal->master_plane;
    }
    return "goal:" + w.goal_id;
}

/* UCB1 exploration bonus. A never-pulled arm (n == 0) gets the largest bonus,
 * so every admissible arm is tried before any arm is trusted twice. */
double bandit_bonus(uint64_t total_pulls, uint32_t pulls) {
    const double n = static_cast<double>(total_pulls) + 2.0;
    const double ni = static_cast<double>(pulls) + 1.0;
    return std::sqrt(std::log(n) / ni);
}

/* Records one applied outcome for an arm. Memory is bounded: past max_arms the
 * arm with the fewest pulls (then lowest reward, then largest key) is evicted.
 * Deterministic, so the same sequence of outcomes yields the same ledger. */
void bandit_observe(WorldState& state, const std::string& arm, double reward,
                    std::size_t max_arms) {
    if (arm.empty()) return;
    auto& arms = state.bandit.arms;
    auto it = arms.find(arm);
    if (it == arms.end()) {
        if (max_arms != 0 && arms.size() >= max_arms) {
            auto victim = arms.begin();
            for (auto cur = arms.begin(); cur != arms.end(); ++cur) {
                const BanditArm& c = cur->second;
                const BanditArm& v = victim->second;
                if (c.pulls < v.pulls ||
                    (c.pulls == v.pulls && c.reward_sum < v.reward_sum) ||
                    (c.pulls == v.pulls && c.reward_sum == v.reward_sum &&
                     cur->first > victim->first)) {
                    victim = cur;
                }
            }
            arms.erase(victim);
        }
        it = arms.emplace(arm, BanditArm{}).first;
    }
    it->second.pulls += 1;
    it->second.reward_sum += reward;
    state.bandit.total_pulls += 1;
}

/* A goal waiting on an open prerequisite is never dispatchable, parked or not:
 * the gate is checked before any ranking, so exploration cannot bypass it. */
bool goal_waiting_on_prerequisite(const Goal* g) {
    return g != nullptr && !g->prerequisite_goal_id.empty() && !g->prerequisite_done;
}

/* --- Exploration allocator over goal-revision arms ------------------------
 *
 * The revision choice was greedy in two places: which stalled goal to restructure
 * (choose_exhausted_goal) and which MAG node to restructure it toward
 * (revision_priority). This allocator covers the goal choice with the SAME
 * bounded UCB1 ledger as dispatch:
 *
 *   ucb(goal) = revision_base_score(goal) + reward_mean(arm)
 *               + exploration * sqrt(ln(N + 2) / (n + 1))
 *
 * An arm is the goal's stable feature: its master plane, else its owning plan,
 * else the goal id, namespaced "rev:". A revision-derived work item
 * ("w:rev:<goal>:<n>") is one pull for that arm when its outcome is applied:
 * reward 1 for a receipted seal, 0 otherwise. So the arm learns which
 * plane/plan actually turns revisions into sealed work, not merely which one
 * proposes the most revisions. */

/* Stable arm feature. Namespaced so revision statistics never mix with the
 * dispatch arms ("module:...", "plane:...", "goal:...") in the shared ledger. */
std::string revision_arm_key(const Goal& g) {
    if (!g.master_plane.empty()) return "rev:plane:" + g.master_plane;
    if (!g.owning_plan.empty()) return "rev:plan:" + g.owning_plan;
    return "rev:goal:" + g.id;
}

/* Exploitation term: the legacy structural preference as a small integer
 * (budget left, parked, expansion-exhausted). Exploration is added on top, so
 * it can reorder candidates but never redefines the preference. */
int revision_base_score(const Goal& g) {
    int score = 0;
    if (g.revisions < g.revision_budget) score += 2;
    if (g.parked) score += 2;
    if (g.expansions >= g.expansion_cap) score += 1;
    return score;
}

/* Best goal to derive a revision for. The admissibility gates are applied
 * BEFORE any ranking: a retired goal, a goal waiting on an open prerequisite
 * and a goal without verification tooling are never candidates, however large
 * the exploration coefficient is.
 *
 * exploration == 0 keeps the legacy order exactly: the first admissible
 * candidate of revision_candidates(). exploration > 0 ranks that SAME set with
 * UCB1; ties break on the same seeded arm hash, then on goal id. The rationale
 * is written to `choice` when non-null. */
const Goal* select_revision_goal(const WorldState& state, const BanditConfig& bandit,
                                 BanditChoice* choice) {
    std::vector<const Goal*> admissible;
    bool has_budget = false;
    for (const RevisionCandidate& c : revision_candidates(state)) {
        const Goal& g = *c.goal;
        if (g.state == GoalState::Retired) continue;
        if (!goal_has_tooling(g)) continue;
        if (goal_waiting_on_prerequisite(&g)) continue;
        admissible.push_back(&g);
        if (!c.capped) has_budget = true;
    }
    /* A capped goal is only a recorded fallback: while any admissible goal
     * still has revision budget, exploration must not spend the cycle on one
     * that can only be rejected for the cap. */
    if (has_budget) {
        admissible.erase(
            std::remove_if(admissible.begin(), admissible.end(),
                           [](const Goal* g) {
                               return g->revisions >= g->revision_budget;
                           }),
            admissible.end());
    }
    if (choice != nullptr) *choice = BanditChoice{};
    if (admissible.empty()) return nullptr;

    const auto record_choice = [&](const Goal& g, bool explored) {
        if (choice == nullptr) return;
        const std::string arm = revision_arm_key(g);
        const auto it = state.bandit.arms.find(arm);
        const uint32_t pulls = it == state.bandit.arms.end() ? 0 : it->second.pulls;
        const double mean = it == state.bandit.arms.end() ? 0.0 : it->second.reward_mean();
        const double bonus =
            bandit.exploration <= 0.0 ? 0.0 : bandit_bonus(state.bandit.total_pulls, pulls);
        const int base = revision_base_score(g);
        choice->arm = arm;
        choice->pulls = pulls;
        choice->reward_mean = mean;
        choice->exploration_bonus = bonus;
        choice->ucb = static_cast<double>(base) + mean + bandit.exploration * bonus;
        choice->base_score = base;
        choice->exploration = bandit.exploration;
        choice->seed = bandit.seed;
        choice->total_pulls = state.bandit.total_pulls;
        choice->admissible = admissible.size();
        choice->explored = explored;
    };

    const Goal* best = admissible.front(); /* the legacy pick */
    if (bandit.exploration <= 0.0) {
        record_choice(*best, false);
        return best;
    }

    const Goal* pick = nullptr;
    double pick_ucb = 0.0;
    uint64_t pick_tie = 0;
    for (const Goal* g : admissible) {
        const std::string arm = revision_arm_key(*g);
        const auto it = state.bandit.arms.find(arm);
        const uint32_t pulls = it == state.bandit.arms.end() ? 0 : it->second.pulls;
        const double mean = it == state.bandit.arms.end() ? 0.0 : it->second.reward_mean();
        const double bonus = bandit_bonus(state.bandit.total_pulls, pulls);
        const double ucb =
            static_cast<double>(revision_base_score(*g)) + mean + bandit.exploration * bonus;
        const uint64_t tie = bandit_tiebreak(bandit.seed, arm);
        const bool better =
            pick == nullptr || ucb > pick_ucb ||
            (ucb == pick_ucb &&
             (tie < pick_tie || (tie == pick_tie && g->id < pick->id)));
        if (!better) continue;
        pick = g;
        pick_ucb = ucb;
        pick_tie = tie;
    }
    record_choice(*pick, pick != best);
    return pick;
}

/* Dependency gate for the dispatch head.
 *
 * A WorkItem is admissible only when every id in depends_on names a queue item
 * in a terminal-success state (WorkState::Sealed). The conductor DAG already
 * orders plan dependencies; this is the same rule at the head selector, so a
 * work item can never be handed out ahead of the item it declares it needs.
 *
 * The classification is typed and deterministic:
 *   - cycle   -> NODATA:depends-on-cycle:<ids>   (a back edge; never a hang)
 *   - unknown -> NODATA:depends-on-unknown:<ids> (id absent from the queue)
 *   - open    -> NODATA:depends-on-open:<ids>    (present, not Sealed)
 *
 * Unknown ids are EXCLUDED, not admitted. Absence is not evidence of success
 * (typed absence is never a pass), and a sealed item is retained in the queue,
 * so a completed dependency is always resolvable. A terminal failure
 * (FailedNodata/Abandoned/Escalated) counts as open: only a receipted seal
 * satisfies a dependency. The walk is bounded by `done`, so a cycle is
 * reported instead of followed forever. */
std::string dependency_block_reason(const WorldState& state, const WorkItem& w) {
    if (w.depends_on.empty()) return {};
    std::map<std::string, const WorkItem*> by_id;
    for (const WorkItem& q : state.queue) by_id.emplace(q.id, &q);

    std::set<std::string> on_stack{w.id};
    std::set<std::string> done;
    std::function<bool(const std::string&)> reaches_self =
        [&](const std::string& id) -> bool {
        if (on_stack.contains(id)) return true;
        if (done.contains(id)) return false;
        const auto found = by_id.find(id);
        if (found == by_id.end()) return false;
        on_stack.insert(id);
        for (const std::string& dep : found->second->depends_on) {
            if (reaches_self(dep)) {
                on_stack.erase(id);
                return true;
            }
        }
        on_stack.erase(id);
        done.insert(id);
        return false;
    };

    std::vector<std::string> cycle;
    std::vector<std::string> unknown;
    std::vector<std::string> open;
    const auto push_unique = [](std::vector<std::string>& v, const std::string& id) {
        if (std::find(v.begin(), v.end(), id) == v.end()) v.push_back(id);
    };
    for (const std::string& dep : w.depends_on) {
        if (dep == w.id || reaches_self(dep)) {
            push_unique(cycle, dep);
            continue;
        }
        const auto found = by_id.find(dep);
        if (found == by_id.end()) {
            push_unique(unknown, dep);
        } else if (found->second->state != WorkState::Sealed) {
            push_unique(open, dep);
        }
    }

    std::string reason;
    const auto append = [&reason](const char* tag,
                                  const std::vector<std::string>& ids) {
        if (ids.empty()) return;
        if (!reason.empty()) reason.push_back(' ');
        reason += tag;
        for (std::size_t i = 0; i < ids.size(); ++i) {
            if (i != 0) reason.push_back(',');
            reason += ids[i];
        }
    };
    append("NODATA:depends-on-cycle:", cycle);
    append("NODATA:depends-on-unknown:", unknown);
    append("NODATA:depends-on-open:", open);
    return reason;
}

/* Best actionable item: Pending or FailedNodata, never under a parked goal,
 * never the excluded id, never blocked by an open prerequisite or by an
 * unsatisfied dependency (see dependency_block_reason).
 *
 * exploration == 0 keeps the legacy comparator exactly (score desc, id asc).
 * exploration > 0 ranks the SAME admissible set with UCB1; ties break on a
 * seeded hash of the arm, then on id. The rationale is written to `choice`
 * when non-null. `blocked` (when non-null) receives "<work-id>-><typed reason>"
 * for every item the dependency gate removed, so the caller can refuse with a
 * reason instead of an arbitrary pick. */
const WorkItem* select_head(const WorldState& state, const std::string& exclude_id,
                            const BanditConfig& bandit, BanditChoice* choice,
                            std::vector<std::string>* blocked = nullptr) {
    std::vector<const WorkItem*> admissible;
    for (const WorkItem& w : state.queue) {
        if (w.state != WorkState::Pending && w.state != WorkState::FailedNodata) continue;
        if (w.id == exclude_id) continue;
        if (goal_is_parked(state, w.goal_id)) continue;
        /* A goal with no tooling is never dispatched: it is parked by
         * park_exhausted_goals as NODATA:no-tooling, and even a direct step()
         * on an un-parked one must not select it. */
        const Goal* g = find_goal(state, w.goal_id);
        if (g != nullptr && !goal_has_tooling(*g)) continue;
        if (goal_waiting_on_prerequisite(g)) continue;
        /* One gate for both selectors below: the bandit and the exploration=0
         * path only ever rank this already-filtered set. */
        const std::string dep_reason = dependency_block_reason(state, w);
        if (!dep_reason.empty()) {
            if (blocked != nullptr) blocked->push_back(w.id + "->" + dep_reason);
            continue;
        }
        admissible.push_back(&w);
    }
    if (choice != nullptr) *choice = BanditChoice{};
    if (admissible.empty()) return nullptr;

    /* The greedy pick is both the exploration == 0 answer and the reference
     * for BanditChoice::explored. */
    const WorkItem* best = nullptr;
    int best_score = 0;
    for (const WorkItem* w : admissible) {
        const int score = selection_score(state, *w);
        if (best == nullptr || score > best_score ||
            (score == best_score && w->id < best->id)) {
            best = w;
            best_score = score;
        }
    }

    if (bandit.exploration <= 0.0) {
        if (choice != nullptr) {
            const Goal* g = find_goal(state, best->goal_id);
            choice->arm = bandit_arm_key(g, *best);
            const auto it = state.bandit.arms.find(choice->arm);
            if (it != state.bandit.arms.end()) {
                choice->pulls = it->second.pulls;
                choice->reward_mean = it->second.reward_mean();
            }
            choice->ucb = static_cast<double>(best_score);
            choice->base_score = best_score;
            choice->seed = bandit.seed;
            choice->total_pulls = state.bandit.total_pulls;
            choice->admissible = admissible.size();
        }
        return best;
    }

    const WorkItem* pick = nullptr;
    BanditChoice pick_choice;
    uint64_t pick_tie = 0;
    double pick_ucb = 0.0;
    for (const WorkItem* w : admissible) {
        const Goal* g = find_goal(state, w->goal_id);
        const std::string arm = bandit_arm_key(g, *w);
        const auto it = state.bandit.arms.find(arm);
        const uint32_t pulls = it == state.bandit.arms.end() ? 0 : it->second.pulls;
        const double mean = it == state.bandit.arms.end() ? 0.0 : it->second.reward_mean();
        const int base = selection_score(state, *w);
        const double bonus = bandit_bonus(state.bandit.total_pulls, pulls);
        const double ucb =
            static_cast<double>(base) + mean + bandit.exploration * bonus;
        const uint64_t tie = bandit_tiebreak(bandit.seed, arm);
        const bool better =
            pick == nullptr || ucb > pick_ucb ||
            (ucb == pick_ucb &&
             (tie < pick_tie || (tie == pick_tie && w->id < pick->id)));
        if (!better) continue;
        pick = w;
        pick_ucb = ucb;
        pick_tie = tie;
        pick_choice.arm = arm;
        pick_choice.pulls = pulls;
        pick_choice.reward_mean = mean;
        pick_choice.exploration_bonus = bonus;
        pick_choice.ucb = ucb;
        pick_choice.base_score = base;
        pick_choice.exploration = bandit.exploration;
        pick_choice.seed = bandit.seed;
        pick_choice.total_pulls = state.bandit.total_pulls;
        pick_choice.admissible = admissible.size();
    }
    pick_choice.explored = pick != best;
    if (choice != nullptr) *choice = pick_choice;
    return pick;
}

uint64_t total_skipped_expansions(const WorldState& state) {
    uint64_t n = 0;
    for (const Goal& g : state.goals) n += g.skipped_expansions;
    return n;
}

void attach_context(const WorldState& state, const WorkItem* work, MetaDecision& d,
                    const MacroArchGraph* mag, uint64_t token_budget,
                    std::size_t max_items) {
    d.context_token_budget = token_budget;
    if (mag == nullptr || mag->empty()) {
        d.graph_self = GraphSelfModel{};
        d.graph_self.nodata = "NODATA:graph-self-model:graph-unavailable";
        return;
    }

    const WorkItem* w = work;
    if (w == nullptr) {
        for (const WorkItem& q : state.queue) {
            if (q.state == WorkState::Pending && !goal_is_parked(state, q.goal_id)) {
                w = &q;
                break;
            }
        }
    }
    if (w == nullptr) {
        d.graph_self = GraphSelfModel{};
        d.graph_self.nodata = "NODATA:graph-self-model:no-target";
        return;
    }

    const Goal* goal = nullptr;
    for (const Goal& g : state.goals) {
        if (g.id == w->goal_id) { goal = &g; break; }
    }

    const Node* root = resolve_focus(*mag, *w, goal);
    if (root == nullptr) {
        d.graph_self = GraphSelfModel{};
        d.graph_self.nodata = "NODATA:graph-self-model:focus-unresolved";
        return;
    }

    /* Graph-driven self-model: what the target is, who calls it and what they
     * rely on. Every consulted node id is carried into the receipt. */
    d.graph_self = derive_graph_self_model(*mag,
                                           w->target_file.empty() ? std::string{}
                                                                  : w->target_file,
                                           w->target_symbol);

    /* 1-2 hop neighbourhood, both edge directions, shortest hop wins. */
    std::map<std::string, uint32_t> hop;
    hop.emplace(root->id, 0);
    std::vector<std::string> frontier{root->id};
    constexpr uint32_t kMaxHops = 2;
    for (uint32_t h = 1; h <= kMaxHops && !frontier.empty(); ++h) {
        std::vector<std::string> next;
        for (const std::string& u : frontier) {
            for (bool outgoing : {true, false}) {
                for (const Edge* e : mag->edges_of(u, outgoing)) {
                    const std::string& v = outgoing ? e->to : e->from;
                    if (hop.emplace(v, h).second) next.push_back(v);
                }
            }
        }
        frontier = std::move(next);
    }

    /* Hard cap: a hub node in a real call graph has thousands of neighbours
     * and MMR selection is super-linear in items. Nearest hops win, then id
     * for determinism; the rest are simply not shown to the model. The cap is
     * the resolved --context-max-items value. */
    const size_t kMaxContextItems = max_items == 0 ? 64 : max_items;
    if (hop.size() > kMaxContextItems) {
        std::vector<std::pair<uint32_t, std::string>> ranked;
        ranked.reserve(hop.size());
        for (const auto& [id, h] : hop) ranked.emplace_back(h, id);
        std::sort(ranked.begin(), ranked.end());
        std::map<std::string, uint32_t> bounded;
        for (size_t i = 0; i < kMaxContextItems; ++i) {
            bounded.emplace(ranked[i].second, ranked[i].first);
        }
        hop = std::move(bounded);
    }

    std::set<std::string> contradicts_endpoints;
    for (const Edge* e : mag->edges()) {
        if (e->kind == EdgeKind::Contradicts) {
            contradicts_endpoints.insert(e->from);
            contradicts_endpoints.insert(e->to);
        }
    }

    std::vector<cyber::context::ContextItem> items;
    items.reserve(hop.size());
    for (const auto& [id, h] : hop) {
        const Node* n = mag->node(id);
        if (n == nullptr) continue;
        const bool contradicts = contradicts_endpoints.contains(id);
        cyber::context::ContextItem item;
        item.id = id;
        item.tokens = estimate_tokens(*n);
        item.ppr = 1.0 / (1.0 + static_cast<double>(h));
        item.uncertainty = uncertainty_for(n->evidence);
        item.info_gain = info_gain_for(*n, contradicts);
        item.risk = contradicts ? 1.0 : 0.0;
        item.tags.push_back(std::string("kind:") + cyber::arch::to_string(n->kind));
        if (!n->master_plane.empty()) item.tags.push_back("plane:" + n->master_plane);
        if (!n->owning_plan.empty()) item.tags.push_back("plan:" + n->owning_plan);
        items.push_back(std::move(item));
    }

    if (items.empty()) return;
    const cyber::context::Selection selection =
        cyber::context::select_working_set(std::move(items), token_budget);
    d.context_ids = selection.ids;

    if (d.action == MetaAction::Dispatch || d.action == MetaAction::Retry) {
        ProjectionOptions opts;
        opts.max_lines = 40;
        opts.focus_hops = kMaxHops;
        opts.focus_node = root->id;
        d.mag_projection = GraphProjector{}.render(*mag, Projection::Focus, opts);
    }
}

/* --- planning-context sources ------------------------------------------- */

uint64_t estimate_text_tokens(const std::string& s) {
    return static_cast<uint64_t>(4 + (s.size() + 3) / 4);
}

/* Bounded, single-line, whitespace-collapsed text. Never used on raw prompt
 * history: only on already-summarized fields. */
std::string clip_text(std::string_view in, std::size_t max) {
    std::string out;
    out.reserve(std::min(in.size(), max));
    bool prev_space = false;
    for (char c : in) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';
        if (c == ' ') {
            if (prev_space) continue;
            prev_space = true;
        } else {
            prev_space = false;
        }
        out.push_back(c);
        if (out.size() >= max) break;
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string lower_ascii(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
    }
    return out;
}

struct ThemeMarker {
    const char* theme;
    const char* marker;
};

/* Fixed, documented taxonomy. A theme is a COUNT, never a quotation. */
constexpr ThemeMarker kThemeMarkers[] = {
    {"blocked", "cannot"},        {"blocked", "could not"},
    {"blocked", "unsupported"},   {"blocked", "not supported"},
    {"blocked", "missing"},       {"blocked", "failed"},
    {"manual", "manually"},       {"manual", "by hand"},
    {"manual", "hand built"},     {"manual", "had to"},
    {"correction", "wrong"},      {"correction", "instead"},
    {"correction", "must"},       {"correction", "again"},
    {"build", "build"},           {"test", " test"},
    {"memory", "memory"},         {"session", "session"},
    {"oracle", "oracle"},         {"receipt", "receipt"},
};

/* Counts marker-bearing lines per theme and returns "theme:count" pairs sorted
 * by theme name. The lines themselves are discarded. */
std::string theme_summary(const std::string& transcript, uint64_t* lines_out) {
    std::map<std::string, uint64_t> counts;
    uint64_t lines = 0;
    std::istringstream in(transcript);
    std::string line;
    while (std::getline(in, line)) {
        ++lines;
        const std::string low = lower_ascii(line);
        std::set<std::string> hit;
        for (const ThemeMarker& m : kThemeMarkers) {
            if (low.find(m.marker) != std::string::npos) hit.insert(m.theme);
        }
        for (const std::string& theme : hit) ++counts[theme];
    }
    if (lines_out != nullptr) *lines_out = lines;
    std::string out;
    for (const auto& [theme, count] : counts) {
        if (!out.empty()) out.push_back(',');
        out += theme + ":" + std::to_string(count);
    }
    return out.empty() ? std::string("none") : out;
}

std::string read_bounded_text(const std::filesystem::path& path, std::size_t max_bytes) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string data;
    data.resize(max_bytes);
    in.read(data.data(), static_cast<std::streamsize>(max_bytes));
    data.resize(static_cast<std::size_t>(in.gcount()));
    return data;
}

std::string short_sha(const std::string& sha, std::size_t n = 12) {
    return sha.size() > n ? sha.substr(0, n) : sha;
}

std::string context_digest(const std::vector<ContextEntry>& entries,
                           const std::vector<std::string>& nodata) {
    std::string canon = "context/v1\n";
    for (const ContextEntry& e : entries) {
        canon += "E|" + e.id + "|" + e.provenance + "|" + std::to_string(e.tokens) + "|" +
                 e.summary + "\n";
    }
    for (const std::string& n : nodata) canon += "N|" + n + "\n";
    return cyber::core::sha256_hex(canon);
}

} // namespace

std::vector<std::string> ContextAssembly::ids() const {
    std::vector<std::string> out;
    out.reserve(entries.size());
    for (const ContextEntry& e : entries) out.push_back(e.id);
    return out;
}

/* ===================== Dynamic context budget ===================== */

ContextBudget resolve_context_budget(const cyber::ctxm::LimitRegistry& limits,
                                     const std::string& provider,
                                     const std::string& model,
                                     uint64_t override_tokens,
                                     std::size_t max_items) {
    const cyber::ctxm::ProviderLimit row = limits.limit(provider, model);
    const uint64_t usable = cyber::ctxm::usable_budget(row);
    ContextBudget b;
    b.high_water_tokens = row.high_water_tokens;
    b.max_items = max_items == 0 ? 64 : max_items;
    if (override_tokens != 0) {
        /* A flag can tune down but never past the physical window. When the
         * window is unknown the explicit value stands (and the NODATA is kept
         * in the provenance). */
        b.usable_tokens = usable != 0 ? std::min(override_tokens, usable) : override_tokens;
        b.source = "flag:--context-token-budget";
    } else {
        b.usable_tokens = row.high_water_tokens != 0 ? row.high_water_tokens : usable;
        b.source = "provider-window:" + provider + "/" + model;
    }
    if (!row.nodata_reason.empty()) b.source += ":" + row.nodata_reason;
    return b;
}

/* ===================== Dynamic ideation-seed budget =====================
 *
 * The seed harvest (cyberd) and the Conductor's invent() call share one
 * policy: the number of ideation seeds admitted per cycle is derived from the
 * resolved context budget (ContextBudget::usable_tokens - the selected
 * provider/model window at the configured high-water fraction), never from a
 * literal cap. A seed is one bounded prompt-theme/corpus line (title <= 120
 * chars + domain + evidence), so kSeedTokensPerItem is a conservative
 * per-seed token charge, not a ceiling: a larger model window admits more
 * seeds, and a smaller one admits fewer.
 *
 * 0 means "unbounded": the caller has already bounded the work downstream.
 * Whenever a finite budget actually drops seeds, cap_ideation_seeds() returns
 * an explicit receipt naming the dropped count, so nothing is silently lost.
 */
constexpr std::size_t kSeedTokensPerItem = 64;

std::size_t ideation_seed_budget(std::uint64_t context_token_budget) noexcept {
    if (context_token_budget == 0) return 0;
    return static_cast<std::size_t>(
        std::max<std::uint64_t>(context_token_budget / kSeedTokensPerItem, 1));
}

std::string cap_ideation_seeds(std::vector<cyber::invent::Seed>* seeds,
                               std::size_t budget) {
    if (seeds == nullptr || budget == 0 || seeds->size() <= budget) return {};
    const std::size_t dropped = seeds->size() - budget;
    seeds->resize(budget);
    return "NODATA:seed-budget-dropped:" + std::to_string(dropped) +
           "@max:" + std::to_string(budget);
}

uint64_t BudgetAllocation::allocated() const {
    uint64_t n = 0;
    for (const BudgetSection& s : sections) n += s.allocated;
    return n;
}

BudgetAllocation allocate_budget(uint64_t usable_tokens,
                                 std::vector<BudgetSection> sections) {
    BudgetAllocation out;
    out.total = usable_tokens;
    uint64_t remaining = usable_tokens;

    /* 1. Minimums, in section order. */
    for (BudgetSection& s : sections) {
        if (s.requested == 0) {
            s.allocated = 0;
            continue;
        }
        const uint64_t want = std::min<uint64_t>(s.minimum, s.requested);
        const uint64_t give = std::min(want, remaining);
        s.allocated = give;
        remaining -= give;
    }

    /* 2. Proportional share of the remainder over unmet demand. */
    while (remaining > 0) {
        uint64_t total_weight = 0;
        for (const BudgetSection& s : sections) {
            if (s.requested > s.allocated) total_weight += std::max<uint64_t>(1, s.weight);
        }
        if (total_weight == 0) break;
        const uint64_t pool = remaining;
        uint64_t distributed = 0;
        for (BudgetSection& s : sections) {
            if (s.requested <= s.allocated) continue;
            const uint64_t avail = pool - distributed;
            if (avail == 0) break;
            const uint64_t demand = s.requested - s.allocated;
            const uint64_t weight = std::max<uint64_t>(1, s.weight);
            uint64_t share = static_cast<uint64_t>(
                (static_cast<unsigned __int128>(pool) * weight) / total_weight);
            if (share == 0) share = 1;
            share = std::min({share, demand, avail});
            s.allocated += share;
            distributed += share;
        }
        if (distributed == 0) break;
        remaining -= distributed;
    }

    for (BudgetSection& s : sections) {
        s.truncated = s.allocated < s.requested;
    }
    out.sections = std::move(sections);
    return out;
}

std::string truncate_typed(std::string_view text, std::size_t cap,
                           const std::string& label) {
    if (text.size() <= cap) return std::string(text);
    const std::string marker = "\n[NODATA:truncated:" + label + ":kept=" +
                              std::to_string(cap) + "/" +
                              std::to_string(text.size()) + "-bytes]";
    return std::string(text.substr(0, cap)) + marker;
}

namespace {
struct ContextGroupSpec {
    const char* name;
    const char* prefix;
    uint64_t    weight;
};

constexpr ContextGroupSpec kContextGroups[] = {
    {"project-memory", "pm:", 1},
    {"session-bus", "bus:", 1},
    {"universal-memory", "um:", 2},
    {"workspace-symbols", "ws:", 2},
    {"workspace-symbols", "hnsw:", 2},
};
} // namespace

std::vector<BudgetedSection> budget_context_sections(
    const ContextAssembly& ctx, const std::string& mag_projection,
    const ContextBudget& budget) {
    /* Stable group order: the four planning sources, then the MAG projection,
     * then anything a future source adds under "other". */
    std::vector<std::string> names;
    std::vector<std::string> bodies;
    std::vector<uint64_t>    weights;
    const auto add_group = [&](const std::string& name, uint64_t weight,
                               std::string body) {
        if (body.empty()) return;
        names.push_back(name);
        bodies.push_back(std::move(body));
        weights.push_back(weight);
    };

    for (std::size_t gi = 0; gi < std::size(kContextGroups); ++gi) {
        const ContextGroupSpec& spec = kContextGroups[gi];
        std::string body;
        for (const ContextEntry& e : ctx.entries) {
            if (e.id.rfind(spec.prefix, 0) != 0) continue;
            if (!body.empty()) body += "\n";
            body += "- " + e.id + ": " + e.summary;
        }
        /* ws: and hnsw: share one label; append instead of replacing. */
        bool merged = false;
        for (std::size_t k = 0; k < names.size(); ++k) {
            if (names[k] == spec.name) {
                if (!body.empty()) {
                    if (!bodies[k].empty()) bodies[k] += "\n";
                    bodies[k] += body;
                }
                merged = true;
                break;
            }
        }
        if (!merged) add_group(spec.name, spec.weight, std::move(body));
    }
    std::string other;
    for (const ContextEntry& e : ctx.entries) {
        bool known = false;
        for (const ContextGroupSpec& spec : kContextGroups) {
            if (e.id.rfind(spec.prefix, 0) == 0) { known = true; break; }
        }
        if (known) continue;
        if (!other.empty()) other += "\n";
        other += "- " + e.id + ": " + e.summary;
    }
    add_group("other", 1, std::move(other));
    add_group("architecture-projection", 3, mag_projection);

    std::vector<BudgetSection> sections;
    sections.reserve(names.size());
    for (std::size_t i = 0; i < names.size(); ++i) {
        BudgetSection s;
        s.name = names[i];
        s.weight = weights[i];
        s.minimum = 32;
        s.requested = cyber::ctxm::default_token_estimate(bodies[i]);
        sections.push_back(std::move(s));
    }
    const BudgetAllocation alloc =
        allocate_budget(budget.usable_tokens, std::move(sections));

    std::vector<BudgetedSection> out;
    out.reserve(alloc.sections.size());
    for (std::size_t i = 0; i < alloc.sections.size(); ++i) {
        const BudgetSection& s = alloc.sections[i];
        if (s.requested == 0) continue;
        BudgetedSection rendered;
        rendered.name = s.name;
        rendered.tokens = s.allocated;
        rendered.truncated = s.truncated;
        if (s.allocated == 0) {
            rendered.text = "[NODATA:truncated:" + s.name + ":budget=0/" +
                            std::to_string(s.requested) + "-tokens]";
        } else {
            const uint64_t max_bytes = static_cast<uint64_t>(1) << 30;
            const uint64_t bytes =
                s.allocated > (max_bytes / kPromptBytesPerToken)
                    ? max_bytes
                    : s.allocated * kPromptBytesPerToken;
            const std::size_t cap = static_cast<std::size_t>(bytes);
            rendered.text = truncate_typed(bodies[i], cap, s.name);
            if (rendered.text.size() > cap) rendered.truncated = true;
        }
        out.push_back(std::move(rendered));
    }
    return out;
}

std::string render_budgeted_context(const std::vector<BudgetedSection>& sections) {
    std::string out;
    for (const BudgetedSection& s : sections) {
        if (s.text.empty()) continue;
        out += "## " + s.name + " (tokens=" + std::to_string(s.tokens) +
               (s.truncated ? ",truncated" : "") + ")\n" + s.text + "\n\n";
    }
    return out;
}

/* ===================== Graph-driven self-model ===================== */

namespace {

bool node_matches_target(const Node& n, const std::string& file,
                         const std::string& symbol) {
    if (!symbol.empty()) {
        if (n.id == symbol || n.name == symbol) return true;
        const auto sym = n.attrs.find("symbol");
        if (sym != n.attrs.end() && sym->second == symbol) return true;
        /* Deterministic suffix form: "sym:sha256" matches "file.cpp::sha256". */
        if (n.id.size() > symbol.size() &&
            n.id.compare(n.id.size() - symbol.size(), symbol.size(), symbol) == 0 &&
            n.id[n.id.size() - symbol.size() - 1] == ':') {
            return true;
        }
    }
    if (!file.empty()) {
        for (const char* key : {"file", "path"}) {
            const auto it = n.attrs.find(key);
            if (it != n.attrs.end() && it->second == file) {
                return symbol.empty() || n.name == symbol || n.id.find(symbol) != std::string::npos;
            }
        }
    }
    return false;
}

void push_unique(std::vector<std::string>& v, const std::string& s) {
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

} // namespace

std::string GraphSelfModel::to_text() const {
    std::ostringstream o;
    o << "target=" << (target_node.empty() ? std::string("NODATA") : target_node);
    if (!enclosing_class.empty()) o << " class=" << enclosing_class;
    o << " callers=" << caller_ids.size() << " callees=" << callee_ids.size()
      << " related=" << related_ids.size();
    for (const std::string& m : must_preserve) o << "\n  must-preserve: " << m;
    for (const std::string& g : graph_node_ids) o << "\n  " << g;
    if (!nodata.empty()) o << "\n  " << nodata;
    return o.str();
}

GraphSelfModel derive_graph_self_model(const cyber::arch::MacroArchGraph& mag,
                                       const std::string& target_file,
                                       const std::string& target_symbol) {
    GraphSelfModel out;
    const Node* target = nullptr;
    for (const Node* n : mag.nodes()) {
        if (node_matches_target(*n, target_file, target_symbol)) { target = n; break; }
    }
    if (target == nullptr) {
        out.nodata = "NODATA:graph-self-model:target-not-found:" +
                     (target_file.empty() ? std::string("-") : target_file) + ":" +
                     (target_symbol.empty() ? std::string("-") : target_symbol);
        return out;
    }
    out.target_node = target->id;
    std::vector<std::string> used{target->id};

    /* Enclosing class: a Contains parent of kind Class, else a class attr. */
    for (const Edge* e : mag.edges_of(target->id, false)) {
        if (e->kind != EdgeKind::Contains) continue;
        const Node* parent = mag.node(e->from);
        if (parent != nullptr && parent->kind == NodeKind::Class) {
            out.enclosing_class = parent->id;
            push_unique(used, parent->id);
            break;
        }
    }
    if (out.enclosing_class.empty()) {
        const auto it = target->attrs.find("class");
        if (it != target->attrs.end()) out.enclosing_class = it->second;
    }

    const auto is_callable = [](NodeKind k) {
        return k == NodeKind::Function || k == NodeKind::Symbol ||
               k == NodeKind::Component || k == NodeKind::Class ||
               k == NodeKind::Trait;
    };
    const auto is_relation = [](EdgeKind k) {
        switch (k) {
            case EdgeKind::DependsOn:
            case EdgeKind::WiredTo:
            case EdgeKind::Resolves:
            case EdgeKind::Mentions:
            case EdgeKind::Implements:
            case EdgeKind::Tests:
            case EdgeKind::Evidences:
            case EdgeKind::DerivedFrom:
            case EdgeKind::Contradicts:
                return true;
            default:
                return false;
        }
    };
    for (const Edge* e : mag.edges_of(target->id, false)) {
        const Node* from = mag.node(e->from);
        if (from == nullptr) continue;
        if (e->kind == EdgeKind::HasInvariant || e->kind == EdgeKind::HasRequirement) {
            push_unique(out.related_ids, from->id);
            push_unique(used, from->id);
            out.must_preserve.push_back(
                std::string(e->kind == EdgeKind::HasInvariant ? "invariant:" : "requirement:") +
                from->name + " (" + from->id + ")");
            continue;
        }
        if (!is_relation(e->kind) || !is_callable(from->kind)) continue;
        push_unique(out.caller_ids, from->id);
        push_unique(used, from->id);
        out.must_preserve.push_back("caller-contract:" + from->id + ":" +
                                    cyber::arch::edge_kind_name(e->kind));
    }
    for (const Edge* e : mag.edges_of(target->id, true)) {
        const Node* to = mag.node(e->to);
        if (to == nullptr) continue;
        if (e->kind == EdgeKind::HasInvariant || e->kind == EdgeKind::HasRequirement) {
            push_unique(out.related_ids, to->id);
            push_unique(used, to->id);
            out.must_preserve.push_back(
                std::string(e->kind == EdgeKind::HasInvariant ? "invariant:" : "requirement:") +
                to->name + " (" + to->id + ")");
            continue;
        }
        if (e->kind == EdgeKind::Contains) {
            if (to->kind == NodeKind::Class && out.enclosing_class.empty()) {
                out.enclosing_class = to->id;
                push_unique(used, to->id);
            }
            continue;
        }
        if (!is_relation(e->kind) || !is_callable(to->kind)) continue;
        push_unique(out.callee_ids, to->id);
        push_unique(used, to->id);
    }

    /* Related symbols: neighbours of any kind through the semantic edges. */
    for (const Edge* e : mag.edges()) {
        if (e->from != target->id && e->to != target->id) continue;
        if (!is_relation(e->kind)) continue;
        const std::string& other = e->from == target->id ? e->to : e->from;
        push_unique(out.related_ids, other);
        push_unique(used, other);
    }

    /* A target's own recorded signature is a behaviour too. */
    const auto sig = target->attrs.find("signature");
    if (sig != target->attrs.end() && !sig->second.empty()) {
        out.must_preserve.push_back("signature:" + sig->second);
    }

    std::sort(out.caller_ids.begin(), out.caller_ids.end());
    std::sort(out.callee_ids.begin(), out.callee_ids.end());
    std::sort(out.related_ids.begin(), out.related_ids.end());
    std::sort(out.must_preserve.begin(), out.must_preserve.end());
    out.must_preserve.erase(
        std::unique(out.must_preserve.begin(), out.must_preserve.end()),
        out.must_preserve.end());
    std::sort(used.begin(), used.end());
    used.erase(std::unique(used.begin(), used.end()), used.end());
    for (const std::string& id : used) out.graph_node_ids.push_back("graph:node:" + id);
    return out;
}

/* ===================== Phase handoff audit ===================== */

std::string PhaseHandoffReceipt::to_text() const {
    std::ostringstream o;
    o << "phase_handoff complete=" << (complete ? 1 : 0)
      << " produced=" << produced.size() << " consumed=" << consumed.size()
      << " lost=" << lost.size() << " unrecorded=" << unrecorded.size()
      << " sha=" << sha256.substr(0, 16) << "\n";
    for (const PhaseArtifact& a : produced) {
        o << "  P|" << a.phase << "|" << a.field << "|" << a.value << "|" << a.source
          << "\n";
    }
    for (const PhaseArtifact& a : consumed) {
        o << "  C|" << a.phase << "|" << a.field << "|" << a.value << "|" << a.source
          << "\n";
    }
    for (const std::string& l : lost) o << "  LOST:" << l << "\n";
    for (const std::string& u : unrecorded) o << "  UNRECORDED:" << u << "\n";
    return o.str();
}

namespace {
/* The phase a consumer's `source` names as its producer, e.g. "P4<--P0"
 * yields "P0". An empty result means the source does not declare an edge
 * (a free-form label such as "P4 prompt"), so the edge is not checked. */
std::string declared_producer_phase(const std::string& source) {
    const size_t arrow = source.find("<--");
    if (arrow == std::string::npos) return {};
    size_t b = arrow + 3;
    while (b < source.size() && std::isspace(static_cast<unsigned char>(source[b]))) ++b;
    size_t e = b;
    while (e < source.size() &&
           !std::isspace(static_cast<unsigned char>(source[e])) &&
           source[e] != ':' && source[e] != ',') {
        ++e;
    }
    return source.substr(b, e - b);
}
} // namespace

PhaseHandoffReceipt audit_phase_handoff(std::vector<PhaseArtifact> produced,
                                       std::vector<PhaseArtifact> consumed) {
    PhaseHandoffReceipt out;
    out.produced = std::move(produced);
    out.consumed = std::move(consumed);

    /* Artifact identity is the artifact id (`field`) plus its typed value.
     * The phase is NOT part of the key: a handoff is precisely the case where
     * one phase produces an artifact and a DIFFERENT phase consumes it
     * (P0 -> P4, P4 -> P5, ...). Keying by phase.field made every real edge a
     * double miss. The producing and consuming phases stay recorded on the
     * artifact (and in the receipt text) and a consumer whose `source`
     * declares "<consumer><--<producer>" must name the actual producer. */
    std::multimap<std::string, size_t> produced_by_field;
    for (size_t i = 0; i < out.produced.size(); ++i) {
        produced_by_field.emplace(out.produced[i].field, i);
    }
    std::vector<bool> produced_matched(out.produced.size(), false);
    std::vector<bool> consumed_matched(out.consumed.size(), false);
    for (size_t c = 0; c < out.consumed.size(); ++c) {
        const PhaseArtifact& want = out.consumed[c];
        const std::string declared = declared_producer_phase(want.source);
        const auto [first, last] = produced_by_field.equal_range(want.field);
        for (auto it = first; it != last; ++it) {
            const size_t p = it->second;
            if (produced_matched[p]) continue;
            const PhaseArtifact& have = out.produced[p];
            /* Same artifact id, same typed value, and (when declared) the
             * producer the consumer names is the phase that recorded it. */
            if (have.value != want.value) continue;
            if (!declared.empty() && declared != have.phase) continue;
            produced_matched[p] = true;
            consumed_matched[c] = true;
            break;
        }
    }
    /* A produced artifact with no consumer is LOST; a consumed artifact with
     * no producer is UNRECORDED (recomputed or invented). The label keeps the
     * owning phase so an operator can find it: producer phase for LOST,
     * consumer phase for UNRECORDED. */
    for (size_t i = 0; i < out.produced.size(); ++i) {
        if (!produced_matched[i]) {
            out.lost.push_back(out.produced[i].phase + "." + out.produced[i].field);
        }
    }
    for (size_t i = 0; i < out.consumed.size(); ++i) {
        if (!consumed_matched[i]) {
            out.unrecorded.push_back(out.consumed[i].phase + "." + out.consumed[i].field);
        }
    }
    out.complete = out.lost.empty() && out.unrecorded.empty();

    std::string canon = "phase-handoff/v1\n";
    for (const PhaseArtifact& a : out.produced) {
        canon += "P|" + a.phase + "|" + a.field + "|" + a.value + "|" + a.source + "\n";
    }
    for (const PhaseArtifact& a : out.consumed) {
        canon += "C|" + a.phase + "|" + a.field + "|" + a.value + "|" + a.source + "\n";
    }
    for (const std::string& l : out.lost) canon += "L|" + l + "\n";
    for (const std::string& u : out.unrecorded) canon += "U|" + u + "\n";
    out.sha256 = cyber::core::sha256_hex(canon);
    return out;
}

/* ===================== Prompt caps from the budget ===================== */

namespace {
/* One section competing for the window, by relative weight. */
struct CapShare {
    std::size_t* out;
    double       weight;
};

/* Purely proportional allocation: each cap is
 *   floor(usable_tokens * weight / total_weight) * kPromptBytesPerToken
 * in bytes. The floors of a normalized partition sum to at most the whole,
 * so the sum of every section cap never exceeds usable_tokens - for an 8k
 * window and a 4M window alike. No absolute ceiling or floor is applied, so
 * a large window yields large caps and a tiny window yields tiny caps. A
 * saturated conversion is a documented clamp, never an overflow.
 */
template <std::size_t N>
void allocate_caps(uint64_t usable_tokens, const CapShare (&shares)[N]) {
    double total = 0.0;
    for (const CapShare& s : shares) total += s.weight;
    for (const CapShare& s : shares) {
        if (usable_tokens == 0 || total <= 0.0) {
            *s.out = 0;
            continue;
        }
        const long double tokens = static_cast<long double>(usable_tokens) *
                                   static_cast<long double>(s.weight) /
                                   static_cast<long double>(total);
        constexpr long double kTokenCeiling = static_cast<long double>(
            std::numeric_limits<std::size_t>::max() / kPromptBytesPerToken / 2);
        if (tokens >= kTokenCeiling) {
            *s.out = std::numeric_limits<std::size_t>::max() / 2;
            continue;
        }
        *s.out = static_cast<std::size_t>(
            static_cast<uint64_t>(tokens) * kPromptBytesPerToken);
    }
}

bool cloud_fallback_entry(const EscalationEntry& e, const std::string& cloud_model) {
    if (!cloud_model.empty() && e.requested_model == cloud_model) return true;
    return e.reason.rfind("cloud-fallback:", 0) == 0;
}

bool cloud_fallback_allowed(const EscalationConfig& cfg,
                            const std::vector<EscalationEntry>& entries,
                            const std::string& current_model) {
    if (!cfg.enabled || !cfg.cloud_fallback_enabled ||
        !cfg.cloud_fallback_credentials_available) {
        return false;
    }
    if (cfg.cloud_fallback_provider.empty() || cfg.cloud_fallback_model.empty()) {
        return false;
    }
    if (current_model == cfg.cloud_fallback_model) return false;
    uint32_t active = 0;
    uint32_t total = 0;
    for (const EscalationEntry& e : entries) {
        if (!cloud_fallback_entry(e, cfg.cloud_fallback_model)) continue;
        ++total;
        if (e.status == "pending" || e.status == "claimed") ++active;
    }
    return active < cfg.cloud_max_active && total < cfg.cloud_max_total;
}

std::string cloud_prefixed_reason(std::string reason) {
    constexpr const char* kPrefix = "cloud-fallback:";
    if (reason.rfind(kPrefix, 0) == 0) return reason;
    return std::string(kPrefix) + reason;
}

std::string strip_cloud_prefix(std::string reason) {
    constexpr const char* kPrefix = "cloud-fallback:";
    if (reason.rfind(kPrefix, 0) == 0) {
        return reason.substr(std::char_traits<char>::length(kPrefix));
    }
    return reason;
}
} // namespace

PromptCaps synthesis_prompt_caps(const ContextBudget& budget) {
    PromptCaps c;
    c.usable_tokens = budget.usable_tokens;
    const CapShare shares[] = {
        {&c.includes, 6.0},   {&c.signature, 3.0},  {&c.definition, 18.0},
        {&c.file, 40.0},      {&c.brief, 10.0},     {&c.helpers, 4.0},
        {&c.diagnostics, 12.0}, {&c.previous, 24.0},
    };
    allocate_caps(budget.usable_tokens, shares);
    return c;
}

PromptCaps repair_prompt_caps(const ContextBudget& budget) {
    PromptCaps c;
    c.usable_tokens = budget.usable_tokens;
    const CapShare shares[] = {
        {&c.includes, 6.0},    {&c.signature, 3.0},  {&c.definition, 18.0},
        {&c.previous, 24.0},   {&c.diagnostics, 12.0}, {&c.brief, 10.0},
        {&c.file, 20.0},       {&c.helpers, 4.0},
    };
    allocate_caps(budget.usable_tokens, shares);
    return c;
}

void MetaOrchestrator::set_context_sources(ContextSourceConfig sources) {
    context_sources_ = std::move(sources);
    context_sources_set_ = true;
}

void MetaOrchestrator::set_context_max_items(std::size_t items) {
    context_max_items_ = items == 0 ? 64 : items;
}

bool MetaOrchestrator::set_escalation_config(EscalationConfig config, std::string* err) {
    if (err) err->clear();
    escalation_config_ = std::move(config);
    escalation_catalog_.clear();
    escalation_entries_.clear();
    escalation_io_ok_ = false;
    escalation_io_nodata_.clear();
    if (!escalation_config_.enabled) return true;

    std::vector<CatalogModel> catalog;
    std::string cat_err;
    if (!load_model_catalog(escalation_config_.catalog_path, &catalog, &cat_err)) {
        escalation_io_nodata_ = cat_err;
        escalation_config_.enabled = false;
        if (err) *err = cat_err;
        return false;
    }
    std::vector<EscalationEntry> entries;
    std::string queue_err;
    if (!load_escalation_queue(escalation_config_.queue_path, &entries, &queue_err)) {
        escalation_io_nodata_ = queue_err;
        escalation_config_.enabled = false;
        if (err) *err = queue_err;
        return false;
    }
    escalation_catalog_ = std::move(catalog);
    escalation_entries_ = std::move(entries);
    escalation_io_ok_ = true;
    return true;
}

bool MetaOrchestrator::persist_escalations() {
    if (!escalation_config_.enabled || !escalation_io_ok_) return false;
    std::string err;
    if (!save_escalation_queue(escalation_config_.queue_path, escalation_entries_, &err)) {
        escalation_io_nodata_ = err;
        append_ledger_line("\"model_escalation\":\"NODATA:persist:" +
                           json_escape(err) + "\"");
        return false;
    }
    return true;
}

std::vector<std::string> MetaOrchestrator::apply_model_escalations(WorldState& state) {
    std::vector<std::string> notes;
    if (!escalation_config_.enabled || !escalation_io_ok_) return notes;
    bool changed = false;
    const uint64_t now = cyber::core::now_ns();
    for (EscalationEntry& e : escalation_entries_) {
        WorkItem* w = nullptr;
        for (auto& q : state.queue) {
            if (!e.work_id.empty() && q.id == e.work_id) {
                w = &q;
                break;
            }
            if (e.work_id.empty() && !e.goal_id.empty() && q.goal_id == e.goal_id) {
                w = &q;
                break;
            }
        }
        if (w == nullptr) continue;
        Goal* g = find_goal(state, w->goal_id);
        if (w->state == WorkState::Sealed) {
            if (e.status != "sealed") {
                e.status = "sealed";
                e.updated_ns = now;
                if (g != nullptr && !g->receipt_sha.empty()) e.receipt_sha = g->receipt_sha;
                changed = true;
                const std::string note = "sealed:" + e.work_id + ":model=" +
                                         e.requested_model + ":receipt=" + e.receipt_sha;
                notes.push_back(note);
                append_ledger_line("\"model_escalation\":\"" + json_escape(note) + "\"");
            }
            continue;
        }
        if (e.status == "sealed") continue;
        if (e.status == "exhausted") {
            std::string nodata;
            const std::string current = !e.current_model.empty()
                                            ? e.current_model
                                            : escalation_config_.current_model;
            std::string next = select_next_catalog_model(
                escalation_catalog_, current, escalation_config_.min_context_tokens, &nodata);
            bool cloud = false;
            if (next.empty() && w != nullptr &&
                w->model_override != escalation_config_.cloud_fallback_model &&
                cloud_fallback_allowed(escalation_config_, escalation_entries_, current)) {
                next = escalation_config_.cloud_fallback_model;
                cloud = true;
                e.reason = cloud_prefixed_reason(e.reason);
            }
            if (next.empty()) continue;
            e.requested_model = next;
            e.status = "pending";
            e.updated_ns = now;
            changed = true;
            const std::string note =
                cloud ? ("promote-exhausted-cloud:" + e.work_id + ":provider=" +
                         escalation_config_.cloud_fallback_provider + ":model=" + next +
                         ":from=" + current)
                      : ("promote-exhausted:" + e.work_id + ":from=" + current + ":to=" + next);
            notes.push_back(note);
            append_ledger_line("\"model_escalation\":\"" + json_escape(note) + "\"");
        }
        if (e.status == "pending") {
            if (e.requested_model.empty()) continue;
            w->model_override = e.requested_model;
            w->state = WorkState::Pending;
            w->attempts = 0;
            w->repeated_failures = 0;
            w->last_failure_class.clear();
            if (!e.reason.empty()) {
                state.failure_counts.erase(
                    MetaOrchestrator::failure_class(strip_cloud_prefix(e.reason)));
            }
            if (g != nullptr) {
                if (g->state == GoalState::Retired && g->receipt_sha.empty()) {
                    g->state = GoalState::Active;
                }
                if (g->state != GoalState::Retired) {
                    g->parked = false;
                    g->park_reason.clear();
                }
            }
            e.status = "claimed";
            e.updated_ns = now;
            changed = true;
            const std::string note =
                "claimed:" + e.work_id + ":model=" + e.requested_model;
            notes.push_back(note);
            append_ledger_line("\"model_escalation\":\"" + json_escape(note) + "\"");
        } else if (e.status == "claimed") {
            if (!e.requested_model.empty() && w->model_override != e.requested_model) {
                w->model_override = e.requested_model;
                if (w->state == WorkState::Escalated || w->state == WorkState::Abandoned) {
                    w->state = WorkState::Pending;
                }
                if (g != nullptr && g->state != GoalState::Retired && g->parked) {
                    g->parked = false;
                    g->park_reason.clear();
                }
                changed = true;
                const std::string note =
                    "restored:" + e.work_id + ":model=" + e.requested_model;
                notes.push_back(note);
                append_ledger_line("\"model_escalation\":\"" + json_escape(note) + "\"");
            }
        }
    }
    if (changed) (void)persist_escalations();
    return notes;
}

bool MetaOrchestrator::try_escalate_decision(WorldState& state, MetaDecision& d,
                                             std::string* goal_id_out) {
    if (!escalation_config_.enabled || !escalation_io_ok_) return false;
    bool trigger = false;
    if (d.action == MetaAction::Escalate &&
        d.reason.rfind("repeated-failure:", 0) == 0) {
        trigger = true;
    } else if (d.action == MetaAction::Abandon) {
        if (d.reason.rfind("attempts-exhausted", 0) == 0 ||
            d.reason.rfind("synthesis-quality-blocked:", 0) == 0 ||
            d.reason.rfind("repeated-failure:no-alternative:retire:", 0) == 0) {
            trigger = true;
        }
    }
    if (!trigger) return false;

    WorkItem* w = nullptr;
    for (auto& q : state.queue) {
        if (q.id == d.work_id) {
            w = &q;
            break;
        }
    }
    if (w == nullptr) return false;
    if (w->state != WorkState::FailedNodata && w->state != WorkState::Escalated) {
        return false;
    }
    Goal* g = find_goal(state, w->goal_id);
    const std::string orig_reason = d.reason;
    const std::string fc = MetaOrchestrator::failure_class(orig_reason);
    const std::string current = !w->model_override.empty()
                                    ? w->model_override
                                    : escalation_config_.current_model;
    if (current.empty()) {
        append_ledger_line("\"model_escalation\":\"NODATA:current-model-unset:work=" +
                           json_escape(w->id) + "\"");
        return false;
    }
    const uint64_t now = cyber::core::now_ns();
    EscalationEntry* e = find_escalation_for_work(escalation_entries_, w->id, w->goal_id);
    if (e == nullptr) {
        EscalationEntry fresh;
        fresh.id = w->goal_id + "|" + w->id;
        fresh.created_ns = now;
        escalation_entries_.push_back(std::move(fresh));
        e = &escalation_entries_.back();
    }
    if (e->created_ns == 0) e->created_ns = now;
    e->id = w->goal_id + "|" + w->id;
    e->goal_id = w->goal_id;
    e->work_id = w->id;
    e->target_file = w->target_file;
    e->target_symbol = w->target_symbol;
    e->statement = w->statement;
    e->owning_plan = w->owning_plan;
    e->master_plane = w->master_plane;
    e->compile_cmd = w->compile_cmd;
    e->test_cmd = w->test_cmd;
    e->bench_cmd = w->bench_cmd;
    e->current_model = current;
    e->reason = orig_reason;
    e->attempts = w->attempts;
    e->updated_ns = now;
    e->receipt_sha.clear();

    std::string nodata;
    std::string next = select_next_catalog_model(
        escalation_catalog_, current, escalation_config_.min_context_tokens, &nodata);
    bool cloud = false;
    if (next.empty() &&
        cloud_fallback_allowed(escalation_config_, escalation_entries_, current)) {
        next = escalation_config_.cloud_fallback_model;
        cloud = true;
    }
    const std::string goal_id = w->goal_id;
    if (!next.empty()) {
        e->requested_model = next;
        e->status = "claimed";
        if (cloud) e->reason = cloud_prefixed_reason(orig_reason);
        w->model_override = next;
        w->state = WorkState::Pending;
        w->attempts = 0;
        w->repeated_failures = 0;
        w->last_failure_class.clear();
        w->last_reason = cloud
                             ? ("escalated-cloud:provider=" +
                                escalation_config_.cloud_fallback_provider + ":from=" +
                                current + ":to=" + next)
                             : ("escalated-model:from=" + current + ":to=" + next);
        if (g != nullptr && g->state != GoalState::Retired) {
            g->parked = false;
            g->park_reason.clear();
        }
        state.failure_counts.erase(fc);
        d.action = MetaAction::Escalate;
        d.retire_goal_id.clear();
        d.retire_reason.clear();
        d.park_goal_id.clear();
        d.park_goal_reason.clear();
        d.follow_up.reset();
        if (cloud) {
            d.reason = "escalated-cloud:" + escalation_config_.cloud_fallback_provider + "/" +
                       next + ":from=" + current + ":" + orig_reason;
            d.hypothesis = "local catalog exhausted under " + current +
                           "; invoking OpenCode Go sparingly via " +
                           escalation_config_.cloud_fallback_provider + "/" + next;
            append_ledger_line(
                "\"model_escalation\":\"queued-cloud:work=" + json_escape(w->id) +
                ":goal=" + json_escape(goal_id) + ":provider=" +
                json_escape(escalation_config_.cloud_fallback_provider) +
                ":model=" + json_escape(next) + ":from=" + json_escape(current) +
                ":attempts=" + std::to_string(e->attempts) +
                ":reason=" + json_escape(orig_reason) + "\"");
        } else {
            d.reason = "escalated-model:" + next + ":from=" + current + ":" + orig_reason;
            d.hypothesis = "local attempt/repair budget exhausted under " + current +
                           "; queued work for better catalog model " + next;
            append_ledger_line(
                "\"model_escalation\":\"queued:work=" + json_escape(w->id) +
                ":goal=" + json_escape(goal_id) + ":from=" + json_escape(current) +
                ":to=" + json_escape(next) + ":attempts=" + std::to_string(e->attempts) +
                ":reason=" + json_escape(orig_reason) + "\"");
        }
    } else {
        e->requested_model.clear();
        e->status = "exhausted";
        w->state = WorkState::Escalated;
        if (g != nullptr) {
            g->parked = true;
            g->park_reason = "escalation-queued:" + nodata + ":" + fc;
        }
        d.action = MetaAction::Escalate;
        d.reason = "escalation-queued:" + nodata + ":from=" + current + ":" + orig_reason;
        d.hypothesis = "no strictly-better catalog model for " + current +
                       "; work kept queued with diagnostics";
        d.retire_goal_id.clear();
        d.retire_reason.clear();
        d.park_goal_id.clear();
        d.park_goal_reason.clear();
        d.follow_up.reset();
        append_ledger_line(
            "\"model_escalation\":\"exhausted:work=" + json_escape(w->id) +
            ":goal=" + json_escape(goal_id) + ":from=" + json_escape(current) +
            ":nodata=" + json_escape(nodata) + ":reason=" +
            json_escape(orig_reason) + "\"");
    }
    (void)persist_escalations();
    if (goal_id_out != nullptr) *goal_id_out = goal_id;
    return true;
}

ContextAssembly MetaOrchestrator::assemble_context(const Goal& goal) const {
    ContextAssembly out;
    const ContextSourceConfig& cfg = context_sources_;
    const std::string goal_text = goal.statement + " " + goal.target_symbol + " " +
                                  goal.target_file;
    const std::size_t per_source = cfg.max_items == 0 ? 1 : cfg.max_items;

    /* 1. Project memory: folded markdown transcripts -> counts/themes only. */
    if (cfg.project_memory_dir.empty()) {
        out.nodata.push_back("NODATA:project-memory:not-supplied");
    } else {
        std::error_code ec;
        const std::filesystem::path dir(cfg.project_memory_dir);
        if (!std::filesystem::is_directory(dir, ec)) {
            out.nodata.push_back("NODATA:project-memory:unreadable:" + cfg.project_memory_dir);
        } else {
            std::vector<std::filesystem::path> files;
            for (const auto& ent : std::filesystem::directory_iterator(dir, ec)) {
                if (!ent.is_regular_file(ec)) continue;
                files.push_back(ent.path());
            }
            std::sort(files.begin(), files.end());
            if (files.size() > cfg.max_transcripts) files.resize(cfg.max_transcripts);
            std::size_t taken = 0;
            for (const auto& path : files) {
                if (taken >= per_source) break;
                const std::string text = read_bounded_text(path, 1u << 20);
                uint64_t lines = 0;
                const std::string themes = theme_summary(text, &lines);
                ContextEntry e;
                e.id = "pm:theme:" + path.stem().string();
                e.provenance = "project-memory:" + cfg.project_memory_dir;
                e.summary = "lines=" + std::to_string(lines) + " themes=" + themes;
                e.tokens = estimate_text_tokens(e.summary);
                out.entries.push_back(std::move(e));
                ++taken;
            }
            if (taken == 0) out.nodata.push_back("NODATA:project-memory:no-transcripts");
        }
    }

    /* 2. Session bus: recent findings for the project (metadata only). */
    if (cfg.session_bus_db.empty()) {
        out.nodata.push_back("NODATA:session-bus:not-supplied");
    } else if (!std::filesystem::exists(cfg.session_bus_db)) {
        out.nodata.push_back("NODATA:session-bus:unreadable:" + cfg.session_bus_db);
    } else {
        cyber::bus::SessionBus bus;
        std::string err;
        if (!bus.open(cfg.session_bus_db, err)) {
            out.nodata.push_back("NODATA:session-bus:open:" + clip_text(err, 120));
        } else {
            const std::vector<cyber::bus::Finding> findings =
                bus.subscribe(cfg.project, 0, per_source);
            for (const cyber::bus::Finding& f : findings) {
                ContextEntry e;
                e.id = "bus:finding:" + short_sha(f.id);
                e.provenance = "session-bus:" + cfg.project;
                e.summary = "kind=" + std::string(cyber::bus::to_string(f.kind)) +
                            " topic=" + clip_text(f.topic, 60) +
                            " tags=" + std::to_string(f.tags.size());
                e.tokens = estimate_text_tokens(e.summary);
                out.entries.push_back(std::move(e));
            }
            if (findings.empty()) {
                out.nodata.push_back("NODATA:session-bus:no-findings:" +
                                     (cfg.project.empty() ? std::string("all") : cfg.project));
            }
        }
    }

    /* 3. Universal memory: recalled solved units for the goal. */
    if (cfg.universal_memory_db.empty()) {
        out.nodata.push_back("NODATA:universal-memory:not-supplied");
    } else if (!std::filesystem::exists(cfg.universal_memory_db)) {
        out.nodata.push_back("NODATA:universal-memory:unreadable:" +
                             cfg.universal_memory_db);
    } else {
        cyber::umem::UniversalMemory memory;
        std::string err;
        if (!memory.open(cfg.universal_memory_db, err)) {
            out.nodata.push_back("NODATA:universal-memory:open:" + clip_text(err, 120));
        } else {
            const std::vector<cyber::umem::SolvedUnit> units =
                memory.recall(goal_text, per_source);
            for (const cyber::umem::SolvedUnit& u : units) {
                ContextEntry e;
                e.id = "um:unit:" + short_sha(u.id);
                e.provenance = "universal-memory:" +
                               (u.project.empty() ? std::string("all") : u.project);
                e.summary = "state=" + std::string(cyber::umem::to_string(u.state)) +
                            " problem=" + clip_text(u.problem, 96) +
                            " approach=" + clip_text(u.approach, 96);
                e.tokens = estimate_text_tokens(e.summary);
                out.entries.push_back(std::move(e));
            }
            if (units.empty()) {
                out.nodata.push_back("NODATA:universal-memory:no-recall");
            }
        }
    }

    /* 4. Semantic retrieval over the workspace index, lexical fallback. */
    if (cfg.workspace_db.empty()) {
        out.nodata.push_back("NODATA:workspace-index:not-supplied");
    } else if (!std::filesystem::exists(cfg.workspace_db)) {
        out.nodata.push_back("NODATA:workspace-index:unreadable:" + cfg.workspace_db);
    } else {
        cyber::workspace::WorkspaceIndexer indexer(cfg.workspace_db);
        const std::size_t ann = indexer.semantic_index_size();
        const std::string query = !goal.target_symbol.empty()
                                      ? goal.target_symbol
                                      : clip_text(goal.statement, 128);
        if (ann == 0) {
            out.nodata.push_back("NODATA:semantic-index-unavailable:exact-scan");
            const std::vector<cyber::workspace::QueryHit> hits =
                indexer.query_name(query, per_source);
            for (const cyber::workspace::QueryHit& h : hits) {
                ContextEntry e;
                e.id = "ws:symbol:" + short_sha(h.symbol_uid);
                e.provenance = "workspace-lexical:" + h.file;
                e.summary = h.qname + " kind=" + h.kind + " file=" + clip_text(h.file, 80) +
                            " line=" + std::to_string(h.line);
                e.tokens = estimate_text_tokens(e.summary);
                out.entries.push_back(std::move(e));
            }
            if (hits.empty()) out.nodata.push_back("NODATA:workspace-lexical:no-hits");
        } else {
            const std::vector<cyber::workspace::SearchHit> hits =
                indexer.semantic_search(goal_text, per_source, cfg.semantic_ef);
            for (const cyber::workspace::SearchHit& h : hits) {
                ContextEntry e;
                e.id = std::string(h.approximate ? "hnsw:symbol:" : "ws:symbol:") +
                       short_sha(h.symbol_uid);
                e.provenance = std::string(h.approximate ? "hnsw:" : "workspace-exact:") +
                               h.file;
                char dist[32];
                std::snprintf(dist, sizeof(dist), "%.4f", static_cast<double>(h.distance));
                e.summary = h.qname + " kind=" + h.kind + " file=" + clip_text(h.file, 80) +
                            " line=" + std::to_string(h.line) + " distance=" + dist;
                e.tokens = estimate_text_tokens(e.summary);
                out.entries.push_back(std::move(e));
            }
            if (hits.empty()) out.nodata.push_back("NODATA:semantic:no-hits");
        }
    }

    /* Token budget: a deterministic prefix is kept, the rest is typed. */
    if (cfg.token_budget != 0) {
        std::vector<ContextEntry> kept;
        std::size_t dropped = 0;
        uint64_t used = 0;
        for (ContextEntry& e : out.entries) {
            if (used + e.tokens > cfg.token_budget) {
                ++dropped;
                continue;
            }
            used += e.tokens;
            kept.push_back(std::move(e));
        }
        out.entries = std::move(kept);
        out.tokens_used = used;
        if (dropped != 0) {
            out.nodata.push_back("NODATA:context-token-budget:" + std::to_string(dropped) +
                                 "@max:" + std::to_string(cfg.token_budget));
        }
    } else {
        for (const ContextEntry& e : out.entries) out.tokens_used += e.tokens;
    }
    out.sha256 = context_digest(out.entries, out.nodata);
    return out;
}

const char* goal_state_name(GoalState state) noexcept {
    switch (state) {
        case GoalState::Active:  return "Active";
        case GoalState::Retired: return "Retired";
    }
    return "Unknown";
}

const char* work_state_name(WorkState state) noexcept {
    switch (state) {
        case WorkState::Pending:    return "Pending";
        case WorkState::Running:    return "Running";
        case WorkState::Sealed:     return "Sealed";
        case WorkState::FailedNodata: return "FailedNodata";
        case WorkState::Abandoned:  return "Abandoned";
        case WorkState::Escalated:  return "Escalated";
    }
    return "Unknown";
}

const char* meta_action_name(MetaAction action) noexcept {
    switch (action) {
        case MetaAction::Dispatch:       return "Dispatch";
        case MetaAction::Retry:          return "Retry";
        case MetaAction::Escalate:       return "Escalate";
        case MetaAction::Abandon:        return "Abandon";
        case MetaAction::Replan:         return "Replan";
        case MetaAction::ProposeUpgrade: return "ProposeUpgrade";
        case MetaAction::Stop:           return "Stop";
        case MetaAction::NoData:         return "NoData";
    }
    return "Unknown";
}

const char* oracle_tier_name(cyber::oracle::OracleTier tier) noexcept {
    switch (tier) {
        case cyber::oracle::OracleTier::Resolvable:  return "Resolvable";
        case cyber::oracle::OracleTier::Generatable: return "Generatable";
        case cyber::oracle::OracleTier::NoOracle:    return "NoOracle";
    }
    return "NoOracle";
}

std::string prerequisite_cause_for(const std::string& reason) {
    const std::string s = lower_ascii(reason);
    const auto has = [&s](const char* key) { return s.find(key) != std::string::npos; };
    /* Order matters: an oracle refusal is fixed by an oracle, not by a bench. */
    if (has("no-oracle") || has("oracle-unresolvable") || has("unresolved oracle")) {
        return "no-oracle";
    }
    if (has("rss") || has("abi-unmeasurable") || has("unmeasurable")) {
        return "unmeasurable-axis";
    }
    if (has("tost") && (has("not-adopted") || has("no-tost") || has("tost-not") ||
                       has("tost_unresolved") || has("tost-unresolved"))) {
        return "tost";
    }
    if (has("t4_") || has("splice") || has("compile")) {
        return "synthesis";
    }
    return {};
}

std::string prerequisite_goal_id(const std::string& parent_goal_id,
                                 const std::string& cause) {
    return "goal:prereq:" + cause + ":" +
           cyber::core::sha256_hex("prereq|" + parent_goal_id + "|" + cause).substr(0, 12);
}

namespace {

/* Read the target source with the same repo-root resolution the oracle uses.
 * nullopt means the file could not be opened (an empty file is still a value). */
std::optional<std::string> read_target_source(
    const std::string& file, const cyber::oracle::OracleOptions& options) {
    std::filesystem::path path(file);
    if (!path.is_absolute()) path = std::filesystem::path(options.repo_root) / path;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

/* Full-file digest of the target source. An unreadable file yields an empty
 * digest: the cache is then bypassed rather than keyed on a made-up value. */
std::string source_file_sha(const std::string& file,
                            const cyber::oracle::OracleOptions& options) {
    const std::optional<std::string> source = read_target_source(file, options);
    return source ? cyber::core::sha256_hex(*source) : std::string();
}

/* Same ranking as suggest_target(), but each symbol is resolved through the
 * cache first. The tier mapping is identical to the oracle's, so a cache hit
 * and a fresh resolution produce the same OracleScore. */
std::vector<cyber::oracle::OracleScore> rank_symbols_cached(
    const std::vector<std::string>& symbols, const std::string& source_file,
    const cyber::oracle::OracleOptions& options, OracleResolutionCache* cache,
    const std::string& source_sha) {
    std::vector<cyber::oracle::OracleScore> scores;
    std::vector<std::string> seen;
    const bool cacheable = cache != nullptr && !source_sha.empty();
    for (const std::string& symbol : symbols) {
        if (std::find(seen.begin(), seen.end(), symbol) != seen.end()) continue;
        seen.push_back(symbol);
        if (cacheable) {
            if (auto hit = cache->lookup(source_file, symbol, source_sha)) {
                const bool stop = options.stop_at_first_resolvable &&
                                  hit->tier == cyber::oracle::OracleTier::Resolvable;
                scores.push_back(std::move(*hit));
                if (stop) break;
                continue;
            }
        }
        std::string detail;
        const cyber::oracle::Oracle o =
            cyber::oracle::resolve_oracle(source_file, symbol, options, &detail);
        cyber::oracle::OracleScore s;
        s.symbol = symbol;
        s.ok = o.ok;
        s.sha256 = o.sha256;
        if (o.ok) {
            const bool generated = !o.covering_tests.empty() &&
                                   o.covering_tests[0].rfind("<generated:", 0) == 0;
            s.tier = generated ? cyber::oracle::OracleTier::Generatable
                               : cyber::oracle::OracleTier::Resolvable;
            s.reason = generated ? "generatable:differential" : "resolvable:existing-test";
        } else {
            s.tier = cyber::oracle::OracleTier::NoOracle;
            s.reason = o.reason;
            if (!detail.empty()) s.reason += ":" + detail;
        }
        const bool stop = options.stop_at_first_resolvable &&
                          s.tier == cyber::oracle::OracleTier::Resolvable;
        if (cacheable) cache->store(source_file, symbol, source_sha, s);
        scores.push_back(std::move(s));
        if (stop) break;
    }
    std::stable_sort(scores.begin(), scores.end(),
                     [](const cyber::oracle::OracleScore& a,
                        const cyber::oracle::OracleScore& b) {
                         if (a.tier != b.tier) return a.tier < b.tier;
                         return a.symbol < b.symbol;
                     });
    return scores;
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

/* Label of the scope opened by the `{` at `brace`: "namespace a::b",
 * "class C", ... Only the keyword and its name matter here: they are what
 * separates a namespace body from a function body. */
std::string definition_scope_label(const std::string& code, std::size_t brace) {
    std::size_t j = brace;
    while (j > 0) {
        const char c = code[j - 1];
        if (c == ';' || c == '}' || c == '{') break;
        --j;
    }
    const std::string decl = code.substr(j, brace - j);
    for (const char* kw : {"namespace", "class", "struct", "union"}) {
        const std::string_view keyword(kw);
        const std::size_t pos = decl.rfind(keyword);
        if (pos == std::string::npos) continue;
        std::size_t p = pos + keyword.size();
        while (p < decl.size() && std::isspace(static_cast<unsigned char>(decl[p]))) ++p;
        std::size_t e = p;
        while (e < decl.size() && is_ident_char(decl[e])) ++e;
        if (e > p) return std::string(keyword) + " " + decl.substr(p, e - p);
    }
    return {};
}

/* True only when `symbol` names its own function definition in `code`:
 * identifier, parameter list, optional qualifiers, then a brace-delimited
 * body that is not a namespace. This is the exact predicate
 * cyber::pipeline::find_function_body applies before it splices a body
 * (autonomous_pipeline.cpp): a call site, a declaration ending in ';', a
 * macro token that happens to precede a namespace, a type or a variable never
 * matches. It is mirrored here because that helper has internal linkage in
 * the pipeline TU; ranking must use the same notion of "definable function"
 * as the splice that will consume the target. */
bool resolves_to_function_definition(const std::string& code,
                                     const std::string& symbol) {
    if (symbol.empty()) return false;
    std::size_t pos = 0;
    while ((pos = code.find(symbol, pos)) != std::string::npos) {
        const bool left_ok = pos == 0 || !is_ident_char(code[pos - 1]);
        const std::size_t after = pos + symbol.size();
        const bool right_ok = after >= code.size() || !is_ident_char(code[after]);
        if (!left_ok || !right_ok) {
            pos = after;
            continue;
        }
        std::size_t p = after;
        while (p < code.size() && std::isspace(static_cast<unsigned char>(code[p]))) ++p;
        if (p >= code.size() || code[p] != '(') {
            pos = after;
            continue;
        }
        int paren_depth = 0;
        std::size_t q = p;
        for (; q < code.size(); ++q) {
            if (code[q] == '(') {
                ++paren_depth;
            } else if (code[q] == ')') {
                --paren_depth;
                if (paren_depth == 0) {
                    ++q;
                    break;
                }
            }
        }
        if (paren_depth != 0) return false;
        std::size_t b = q;
        bool candidate_ok = true;
        while (b < code.size() && code[b] != '{' && code[b] != ';') {
            const char c = code[b];
            if (c == ')' || c == ',' || c == '=' || c == '}' || c == ']') {
                candidate_ok = false;
                break;
            }
            if (b - q > 200) {
                candidate_ok = false;
                break;
            }
            ++b;
        }
        if (!candidate_ok || b >= code.size() || code[b] != '{') {
            pos = after;
            continue;
        }
        if (definition_scope_label(code, b).rfind("namespace ", 0) == 0) {
            pos = after;
            continue;
        }
        return true;
    }
    return false;
}

} // namespace

/* Keep only candidates that name a real definable function in `source`.
 * Every dropped symbol is recorded as NODATA:candidate-not-a-function:<sym>
 * so the ranking ledger says why a candidate disappeared instead of silently
 * shrinking the list. */
std::vector<std::string> filter_definable_candidates(
    const std::string& source, const std::vector<std::string>& symbols,
    std::vector<std::string>* dropped) {
    std::vector<std::string> out;
    out.reserve(symbols.size());
    for (const std::string& symbol : symbols) {
        if (resolves_to_function_definition(source, symbol)) {
            out.push_back(symbol);
        } else if (dropped != nullptr) {
            dropped->push_back("NODATA:candidate-not-a-function:" + symbol);
        }
    }
    return out;
}

OracleResolutionCache::OracleResolutionCache(std::size_t capacity)
    : capacity_(capacity) {
    stats_.capacity = capacity_;
}

std::string OracleResolutionCache::key(const std::string& file,
                                       const std::string& symbol) {
    return file + '\x1f' + symbol;
}

std::optional<cyber::oracle::OracleScore> OracleResolutionCache::lookup(
    const std::string& file, const std::string& symbol, const std::string& source_sha) {
    const auto it = entries_.find(key(file, symbol));
    if (it == entries_.end()) {
        ++stats_.misses;
        return std::nullopt;
    }
    if (it->second.source_sha != source_sha) {
        /* The source changed: the old tier/reason is no longer evidence. */
        entries_.erase(it);
        ++stats_.invalidations;
        ++stats_.misses;
        stats_.entries = entries_.size();
        return std::nullopt;
    }
    it->second.tick = ++tick_;
    ++stats_.hits;
    return it->second.score;
}

void OracleResolutionCache::store(const std::string& file, const std::string& symbol,
                                  const std::string& source_sha,
                                  const cyber::oracle::OracleScore& score) {
    if (capacity_ == 0) return;
    const std::string k = key(file, symbol);
    const auto it = entries_.find(k);
    if (it != entries_.end()) {
        it->second = Entry{source_sha, score, ++tick_};
        return;
    }
    if (entries_.size() >= capacity_) {
        /* LRU eviction: drop the entry with the smallest last-use tick. */
        auto victim = entries_.begin();
        for (auto e = entries_.begin(); e != entries_.end(); ++e) {
            if (e->second.tick < victim->second.tick) victim = e;
        }
        entries_.erase(victim);
    }
    entries_.emplace(k, Entry{source_sha, score, ++tick_});
    stats_.entries = entries_.size();
}

OracleResolutionCacheStats OracleResolutionCache::stats() const {
    OracleResolutionCacheStats out = stats_;
    out.entries = entries_.size();
    out.capacity = capacity_;
    return out;
}

void OracleResolutionCache::clear() {
    entries_.clear();
    tick_ = 0;
    stats_ = OracleResolutionCacheStats{};
    stats_.capacity = capacity_;
}

namespace {

bool ident_char(char c) {
    return c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

/* The text before a `::` reference names a source when it carries a directory
 * separator or a C/C++ source extension. This is what separates
 * `src/core/core.cpp::generate_ulid` (a file::symbol reference) from a
 * namespace/class qualifier such as `Closed::get`. */
bool looks_like_source_path(const std::string& text) {
    if (text.find('/') != std::string::npos || text.find('\\') != std::string::npos) {
        return true;
    }
    for (const char* ext : {".cpp", ".cc", ".cxx", ".c", ".hpp", ".hh", ".hxx", ".h"}) {
        const std::string suffix(ext);
        if (text.size() >= suffix.size() &&
            text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return true;
        }
    }
    return false;
}

std::string trim_to_identifier(const std::string& token) {
    std::size_t begin = 0;
    std::size_t end = token.size();
    while (begin < end && !ident_char(token[begin])) ++begin;
    while (end > begin && !ident_char(token[end - 1])) --end;
    return token.substr(begin, end - begin);
}

/* The symbol a goal statement names, or "" when it names none. The statement
 * is the operator's intent, so its symbol is authoritative:
 *   - an explicit `file::symbol` reference (the prefix looks like a source
 *     path) yields the symbol after the path;
 *   - otherwise a whole token that exactly matches the goal's current target
 *     or one of its candidate symbols yields that symbol (longest wins).
 * Nothing is guessed from prose: an unrecognised token is not a symbol. */
std::string statement_target_symbol(const Goal& goal) {
    if (goal.statement.empty()) return {};
    const std::string& text = goal.statement;
    std::size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() &&
               std::isspace(static_cast<unsigned char>(text[pos]))) {
            ++pos;
        }
        const std::size_t begin = pos;
        while (pos < text.size() &&
               !std::isspace(static_cast<unsigned char>(text[pos]))) {
            ++pos;
        }
        const std::string token = trim_to_identifier(text.substr(begin, pos - begin));
        for (std::size_t sep = token.find("::"); sep != std::string::npos;
             sep = token.find("::", sep + 2)) {
            if (!looks_like_source_path(token.substr(0, sep))) continue;
            std::string symbol = token.substr(sep + 2);
            while (!symbol.empty() && !ident_char(symbol.back())) symbol.pop_back();
            if (!symbol.empty()) return symbol;
        }
    }
    /* No explicit reference: accept only a token that is already a known
     * symbol of this goal. Longest match first so `foo` never shadows `foo_bar`. */
    std::vector<std::string> known = goal.candidate_symbols;
    if (!goal.target_symbol.empty()) known.push_back(goal.target_symbol);
    std::sort(known.begin(), known.end(),
              [](const std::string& a, const std::string& b) {
                  if (a.size() != b.size()) return a.size() > b.size();
                  return a < b;
              });
    pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() &&
               std::isspace(static_cast<unsigned char>(text[pos]))) {
            ++pos;
        }
        const std::size_t begin = pos;
        while (pos < text.size() &&
               !std::isspace(static_cast<unsigned char>(text[pos]))) {
            ++pos;
        }
        const std::string token = trim_to_identifier(text.substr(begin, pos - begin));
        if (token.empty()) continue;
        for (const std::string& symbol : known) {
            if (symbol == token) return symbol;
        }
    }
    return {};
}

} // namespace

TargetChoice rank_goal_targets(const Goal& goal,
                               const cyber::oracle::OracleOptions& options,
                               OracleResolutionCache* cache) {
    TargetChoice out;
    out.file = goal.target_file;
    /* The symbol the statement names is authoritative. Ranking may still order
     * additional candidate work, but it must never substitute a different
     * function for the one the operator asked for. */
    const std::string statement_symbol = statement_target_symbol(goal);
    /* Probe the goal's current target first, then its candidates; stop at the
     * first Resolvable one and cap the total probes. Without this a single
     * goal can spend minutes compiling 64 candidates before the conductor
     * dispatches anything. */
    std::vector<std::string> symbols;
    if (!statement_symbol.empty()) symbols.push_back(statement_symbol);
    if (!goal.target_symbol.empty() &&
        std::find(symbols.begin(), symbols.end(), goal.target_symbol) == symbols.end()) {
        symbols.push_back(goal.target_symbol);
    }
    for (const std::string& s : goal.candidate_symbols) {
        if (std::find(symbols.begin(), symbols.end(), s) == symbols.end()) symbols.push_back(s);
    }
    if (symbols.empty()) {
        out.reason = "NODATA:no-candidate-symbols";
        return out;
    }
    /* Definability gate: the oracle calls a symbol Resolvable when any test
     * mentions it, so a preprocessor token (`__attribute__`) or a namespace
     * name can outrank a real function. Only a candidate that resolves to its
     * own function definition survives; the rest are recorded with a typed
     * reason instead of silently disappearing. The current target is filtered
     * too: a bad persisted target must not be re-probed or kept. */
    std::vector<std::string> dropped;
    if (const std::optional<std::string> source =
            read_target_source(goal.target_file, options)) {
        symbols = filter_definable_candidates(*source, symbols, &dropped);
    } else {
        dropped.push_back("NODATA:candidate-filter:source-unreadable:" + goal.target_file);
    }
    if (symbols.empty()) {
        if (!statement_symbol.empty()) {
            /* The statement's symbol is the intent: keep it and refuse, never
             * fall back to a candidate that merely survived the filter. */
            out.symbol = statement_symbol;
            out.reason = "NODATA:statement-target-unresolvable:" + statement_symbol +
                         ":no-definable-candidates";
            for (const std::string& d : dropped) out.reason += ":" + d;
            return out;
        }
        out.reason = "NODATA:no-definable-candidates";
        for (const std::string& d : dropped) out.reason += ":" + d;
        return out;
    }
    cyber::oracle::OracleOptions rank_options = options;
    rank_options.stop_at_first_resolvable = true;
    /* Bound the probe count for wide candidate lists. Small lists (and tests
     * that inspect a full ranking) still see every candidate; a large target
     * TU must not compile dozens of generated differential oracles in one
     * ranking pass. */
    rank_options.max_probes = symbols.size() > 8 ? 8 : 0;
    /* When the statement names an authoritative symbol and the candidate
     * set is large, that named symbol is the only one whose tier can change
     * the outcome: resolve it alone. Probing every unrelated candidate in a
     * 1,000-line target file before dispatching was an hours-long stall. Small
     * candidate sets keep the full ranking for diagnostics/tests. */
    std::vector<std::string> rank_symbols = symbols;
    if (!statement_symbol.empty() && symbols.size() > 4 &&
        std::find(symbols.begin(), symbols.end(), statement_symbol) != symbols.end()) {
        rank_symbols = {statement_symbol};
    }
    if (cache == nullptr) {
        out.ranking =
            cyber::oracle::suggest_target(rank_symbols, goal.target_file, rank_options);
    } else {
        out.ranking = rank_symbols_cached(rank_symbols, goal.target_file, rank_options,
                                          cache,
                                          source_file_sha(goal.target_file, options));
    }
    out.ranking_prefix = out.ranking.size() < symbols.size();
    if (out.ranking.empty()) {
        if (!statement_symbol.empty()) {
            out.symbol = statement_symbol;
            out.reason = "NODATA:statement-target-unresolvable:" + statement_symbol +
                         ":no-oracle-ranking";
            for (const std::string& d : dropped) out.reason += ":" + d;
            return out;
        }
        out.reason = "NODATA:no-oracle-ranking";
        for (const std::string& d : dropped) out.reason += ":" + d;
        return out;
    }
    if (!statement_symbol.empty()) {
        /* Statement authority: the ranking may order extra work, but the
         * selected symbol is always the one the statement names. When it
         * cannot resolve, `chosen` is false and the caller keeps/park it
         * instead of substituting the ranked winner. */
        const cyber::oracle::OracleScore* named = nullptr;
        for (const cyber::oracle::OracleScore& score : out.ranking) {
            if (score.symbol == statement_symbol) {
                named = &score;
                break;
            }
        }
        /* Generatable is a real oracle (a differential gate can be built),
         * so only NoOracle counts as unresolvable. */
        const bool resolvable =
            named != nullptr && named->tier != cyber::oracle::OracleTier::NoOracle;
        out.chosen = resolvable;
        out.symbol = statement_symbol;
        if (resolvable) {
            out.reason = std::string(oracle_tier_name(named->tier)) + ":" + named->reason;
        } else {
            out.reason = "NODATA:statement-target-unresolvable:" + statement_symbol + ":" +
                         (named != nullptr
                              ? std::string(oracle_tier_name(named->tier)) + ":" + named->reason
                              : std::string("not-ranked"));
        }
        if (!dropped.empty()) {
            out.reason += ":dropped=";
            for (std::size_t i = 0; i < dropped.size(); ++i) {
                if (i != 0) out.reason += ",";
                out.reason += dropped[i];
            }
        }
        return out;
    }
    const cyber::oracle::OracleScore& best = out.ranking.front();
    out.chosen = best.tier != cyber::oracle::OracleTier::NoOracle;
    const bool target_kept =
        std::find(symbols.begin(), symbols.end(), goal.target_symbol) != symbols.end();
    out.symbol = out.chosen ? best.symbol : (target_kept ? goal.target_symbol : std::string());
    out.reason = std::string(oracle_tier_name(best.tier)) + ":" + best.reason;
    if (!dropped.empty()) {
        out.reason += ":dropped=";
        for (std::size_t i = 0; i < dropped.size(); ++i) {
            if (i != 0) out.reason += ",";
            out.reason += dropped[i];
        }
    }
    return out;
}

std::string MetaOrchestrator::failure_class(const std::string& reason) {
    std::string s = reason;
    const auto bracket = s.find('[');
    if (bracket != std::string::npos) s = s.substr(0, bracket);
    /* Varying measured diagnostics (`:rate=0.42`, `:n=7`, `:attempt=2`) are
     * not different refusal families: strip trailing `key=value` tail segments
     * so repeat counting and escalation see the stable family prefix. */
    for (;;) {
        while (!s.empty() && (s.back() == ' ' || s.back() == ':')) s.pop_back();
        const std::size_t colon = s.rfind(':');
        if (colon == std::string::npos) break;
        const std::string tail = s.substr(colon + 1);
        if (tail.find('=') == std::string::npos) break;
        s.resize(colon);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == ':')) s.pop_back();
    return s.empty() ? std::string("NODATA:unclassified") : s;
}

bool MetaOrchestrator::is_retryable_reason(const std::string& reason) {
    if (reason.empty()) return true;
    /* Non-retryable: the environment forbids the work, or a judge caught
     * self-grading/integrity violation. Retrying cannot change those outcomes.
     * Use the shared refusal classifier so case variants and nested wrappers
     * cannot bypass the hard stop. */
    const cyber::seal::SealRepairDirective refusal =
        cyber::seal::directive_for_reason(reason, /*real_definition=*/true);
    if (refusal.failure_class == "rights" ||
        refusal.failure_class == "authority") {
        return false;
    }
    if (refusal.failure_class == "integrity") {
        std::string lower;
        lower.reserve(reason.size());
        for (char c : reason) {
            lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
        }
        if (lower.find("replay") == std::string::npos) return false;
    }
    return true;
}

std::string MetaOrchestrator::requirement_from_work_id(const std::string& work_id) {
    constexpr std::string_view kKey = "REQ-";
    const std::size_t pos = work_id.find(kKey);
    if (pos == std::string::npos) return {};
    std::size_t end = pos;
    while (end < work_id.size()) {
        const char c = work_id[end];
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) break;
        ++end;
    }
    if (end == pos) return {};
    return work_id.substr(pos, end - pos);
}

namespace {

cyber::control::HomeostaticGovernor make_default_homeostatic_governor() {
    cyber::control::PiConfig pi_cfg{};
    pi_cfg.enable_welford_scaling = true;
    pi_cfg.enable_floquet_watchdog = true;
    cyber::control::FastPiController fast(pi_cfg);

    std::vector<cyber::control::Preset> presets = {
        {"conservative", 0.25, 0.02, true},
        {"nominal", 0.50, 0.05, true},
    };
    cyber::control::BanditConfig b_cfg{};
    b_cfg.baseline_id = "conservative";
    cyber::control::ConservativePresetBandit bandit(std::move(presets), b_cfg);
    cyber::control::QualityDiversityArchive archive(8);
    return cyber::control::HomeostaticGovernor(std::move(fast), std::move(bandit),
                                               std::move(archive));
}

} // namespace

MetaOrchestrator::MetaOrchestrator(std::string ledger_path, UpgradeHandoff upgrade_handoff)
    : ledger_path_(std::move(ledger_path)),
      upgrade_handoff_(std::move(upgrade_handoff)),
      governor_(make_default_homeostatic_governor()) {
    /* Rebase the homeostat on the live knobs so its first step is relative to
     * today's behaviour, not an invented static baseline. The pipeline depth /
     * temperature baselines are the declared orchestrator values. */
    homeostasis_config_.base = cyber::control::HomeostasisParams{
        bandit_config_.exploration, 64.0, 8.0, 0.2};
    homeostasis_ = cyber::control::HomeostasisController(homeostasis_config_);
    homeostasis_knobs_ = HomeostasisKnobs{bandit_config_.exploration, 64.0, 8.0, 0.2};
    if (!ledger_path_.empty()) {
        homeostasis_ledger_path_ = ledger_path_ + ".homeostasis.jsonl";
        /* Replay the meta-decision ledger only (`ledger_path_`); never open the
         * homeostasis sidecar here. The sidecar is a legacy export, NOT meta
         * history: it is imported once into the frontier WAL
         * (import_legacy_homeostasis_jsonl) and must never be read back as an
         * authority (Plan 35 REQ-35-20, one writer per fact). */
        std::ifstream in(ledger_path_);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty()) ledger_.push_back(line);
        }
        seq_ = ledger_.size();
    }
}

void MetaOrchestrator::set_upgrade_handoff(UpgradeHandoff handoff) {
    upgrade_handoff_ = std::move(handoff);
}

void MetaOrchestrator::set_deliberator(Deliberator deliberator) {
    deliberator_ = std::move(deliberator);
}

void MetaOrchestrator::set_actuator(cyber::free::FreedomEnvelope* actuator) {
    actuator_ = actuator;
}

void MetaOrchestrator::set_engineering_pool(cyber::control::EngineeringPool* pool) {
    engineering_pool_ = pool;
}

void MetaOrchestrator::set_conductor_dag(bool enabled, std::string state_db,
                                         ConductorDagLimits limits) {
    conductor_enabled_ = enabled;
    conductor_state_db_ = std::move(state_db);
    conductor_limits_ = limits;
}

void MetaOrchestrator::set_target_validation_root(std::string root) {
    target_validation_root_ = std::move(root);
}

void MetaOrchestrator::enqueue_conductor_node(ConductorNodeSpec node) {
    if (node.id.empty()) {
        node.id = std::string("cn:") + conductor_node_kind_name(node.kind) +
                  ":queued:" + std::to_string(conductor_extra_nodes_.size());
    }
    conductor_extra_nodes_.push_back(std::move(node));
}

void MetaOrchestrator::enqueue_conductor_action(std::string action_kind,
                                                std::string target,
                                                std::string payload,
                                                std::string cwd) {
    ConductorNodeSpec node;
    node.kind = ConductorNodeKind::Act;
    node.action_kind = std::move(action_kind);
    node.action_target = std::move(target);
    node.action_payload = std::move(payload);
    node.action_cwd = std::move(cwd);
    enqueue_conductor_node(std::move(node));
}

namespace {

/* One EngineeringContext compiled into conductor artifacts. The digest is the
 * receipt; the resolved hop-1/hop-2 symbols and edges are the content a
 * synthesizer works from. Keeping only the digest discarded the 2-hop MAG
 * (S04), so every resolved node and edge is carried, bounded by the pool. */
void append_graph_context(const cyber::control::EngineeringContext& ctx,
                          std::vector<std::string>* out) {
    if (!ctx.digest.empty()) out->push_back("graph:" + ctx.digest);
    for (const std::string& symbol : ctx.symbols) out->push_back("ctx:symbol:" + symbol);
    for (const std::string& edge : ctx.edges) out->push_back("ctx:edge:" + edge);
    if (ctx.symbols.empty() && ctx.edges.empty()) {
        out->push_back("NODATA:graph-context-empty");
    }
}

} // namespace

ConductorNodeOutcome MetaOrchestrator::execute_conductor_act(const ConductorNodeSpec& node) {
    ConductorNodeOutcome out;
    if (actuator_ == nullptr) {
        out.nodata = "NODATA:no-actuator";
        return out;
    }
    /* Data flow across the DAG: artifacts tagged "data:" are file payload and
     * "ctx:" artifacts are compiled model context (the resolved MAG symbols and
     * edges). Summaries and receipts ("graph:<digest>", "action=...") are
     * metadata and never become a file's bytes. */
    std::string deps;
    constexpr std::size_t kMaxDepBytes = 256u * 1024u;
    for (const std::string& text : node.input_texts) {
        std::size_t prefix = 0;
        if (text.rfind("data:", 0) == 0) {
            prefix = 5;
        } else if (text.rfind("ctx:", 0) == 0) {
            prefix = 4;
        } else {
            continue;
        }
        if (deps.size() >= kMaxDepBytes) {
            deps += "\nNODATA:input-truncated";
            break;
        }
        deps += text.substr(prefix);
        if (!deps.empty() && deps.back() != '\n') deps.push_back('\n');
    }
    const auto subst = [&deps](std::string s) {
        size_t at = 0;
        while ((at = s.find("{DEPS}", at)) != std::string::npos) {
            s.replace(at, 6, deps);
            at += deps.size();
        }
        return s;
    };
    cyber::free::ActionRequest req;
    if (!cyber::free::action_kind_from_string(node.action_kind, &req.kind)) {
        out.nodata = "NODATA:unknown-action-kind:" + node.action_kind;
        return out;
    }
    req.target = subst(node.action_target);
    req.payload = subst(node.action_payload);
    /* A write/edit with no explicit payload consumes its upstream data. */
    if (req.payload.empty() && !deps.empty() &&
        (req.kind == cyber::free::ActionRequest::Kind::WriteFile ||
         req.kind == cyber::free::ActionRequest::Kind::EditFile)) {
        req.payload = deps;
    }
    req.cwd = node.action_cwd;
    const cyber::free::ActionResult result = actuator_->act(req);
    const std::string kind = cyber::free::action_kind_name(req.kind);
    const std::string status = cyber::free::action_status_name(result.status);
    out.artifacts.push_back("action=" + kind + " status=" + status +
                            " exit=" + std::to_string(result.exit_code) +
                            " sandbox=" + (result.sandbox.empty() ? "n/a" : result.sandbox) +
                            " sha=" + result.sha256 +
                            (result.truncated ? " truncated=1" : ""));
    if ((result.status == cyber::free::ActionResult::Status::Ok ||
         result.status == cyber::free::ActionResult::Status::Failed) &&
        !result.output.empty()) {
        /* Bounded data artifact for downstream nodes. */
        constexpr std::size_t kMaxData = 64u * 1024u;
        std::string data = result.output.substr(0, kMaxData);
        if (result.output.size() > kMaxData) {
            data += "\nNODATA:output-truncated:" + std::to_string(result.output.size());
        }
        out.artifacts.push_back("data:" + data);
    }
    if (result.status == cyber::free::ActionResult::Status::Ok) {
        out.ok = true;
        out.receipt = result.sha256;
    } else {
        out.nodata = "NODATA:action-" + status +
                     (result.reason.empty() ? std::string() : ":" + result.reason);
    }
    return out;
}

ConductorDagResult MetaOrchestrator::run_conductor_actions(
    const std::vector<ConductorNodeSpec>& nodes, ConductorDagLimits limits) {
    ConductorNodeExecutor exec =
        [this](const ConductorNodeSpec& node,
               const ConductorSteer&) -> ConductorNodeOutcome {
        if (node.kind == ConductorNodeKind::Act) return execute_conductor_act(node);
        ConductorNodeOutcome out;
        out.nodata = std::string("NODATA:node-kind-not-runnable-here:") +
                     conductor_node_kind_name(node.kind);
        return out;
    };
    return run_conductor_dag(nodes, limits, exec, conductor_state_db_, false);
}

void MetaOrchestrator::set_oracle_options(cyber::oracle::OracleOptions options) {
    oracle_options_ = std::move(options);
}

void MetaOrchestrator::set_bandit_config(BanditConfig config) {
    bandit_config_ = config;
    /* An explicit bandit setting re-bases the homeostat's exploration knob so
     * a later cycle cannot silently overwrite the operator's choice. The
     * controller's other knobs and its configured bounds are preserved. */
    cyber::control::HomeostasisParams live = homeostasis_.current();
    live.exploration = config.exploration;
    homeostasis_.reset(live);
    homeostasis_knobs_.exploration = config.exploration;
}

void MetaOrchestrator::set_homeostasis_config(cyber::control::HomeostasisConfig config) {
    homeostasis_config_ = std::move(config);
    homeostasis_ = cyber::control::HomeostasisController(homeostasis_config_);
    homeostasis_knobs_ = HomeostasisKnobs{
        homeostasis_config_.base.exploration, homeostasis_config_.base.width,
        homeostasis_config_.base.depth, homeostasis_config_.base.temperature};
    /* Keep the UCB coefficient and the controller baseline in agreement. */
    bandit_config_.exploration = homeostasis_knobs_.exploration;
}

void MetaOrchestrator::set_homeostasis_ledger_path(std::string path) {
    homeostasis_ledger_path_ = std::move(path);
}

void MetaOrchestrator::set_goal_planning_limits(GoalPlanningLimits limits) {
    goal_planning_limits_ = limits;
}

cyber::free::ActionResult MetaOrchestrator::act(cyber::free::ActionRequest request) {
    if (actuator_ == nullptr) {
        cyber::free::ActionResult result;
        result.status = cyber::free::ActionResult::Status::NoData;
        result.reason = "NODATA:no-actuator";
        return result;
    }
    return actuator_->act(request);
}

size_t MetaOrchestrator::expand_from_architecture(WorldState& state,
                                                  const cyber::arch::MacroArchGraph& mag) {
    size_t added = 0;
    for (Goal& goal : state.goals) {
        /* A parked or retired goal is exhausted: expanding it again would only
         * recreate the same failed decomposition. */
        if (goal.parked || goal.state == GoalState::Retired) continue;
        if (goal.expansions >= goal.expansion_cap) continue;
        cyber::arch::ArchitecturePlanner planner;
        const cyber::arch::PlanProposal proposal =
            planner.propose(mag, goal.id, goal.statement);
        std::string invalid;
        if (!planner.validate(mag, proposal, &invalid)) continue;

        for (const cyber::arch::PlanPatch& patch : proposal.patches) {
            if (patch.op != cyber::arch::PatchOp::AddWorkItem) continue;

            /* Resolve the target before the duplicate check so the signature
             * (file, symbol) can be compared against every item under this
             * goal in ANY state - Sealed, FailedNodata, Abandoned, Escalated. */
            std::string file;
            std::string symbol;
            if (!patch.edge.to.empty()) {
                if (const cyber::arch::Node* target = mag.node(patch.edge.to)) {
                    const auto rel = target->attrs.find("rel_path");
                    if (rel != target->attrs.end()) file = rel->second;
                    const auto qn = target->attrs.find("qname");
                    symbol = qn != target->attrs.end() ? qn->second : target->name;
                }
            }

            bool duplicate = false;
            for (const WorkItem& w : state.queue) {
                if (w.id == patch.node.id) { duplicate = true; break; }
                if (w.goal_id == goal.id && same_signature(w, file, symbol)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                ++goal.skipped_expansions;
                continue;
            }

            WorkItem wi;
            wi.id = patch.node.id;
            wi.goal_id = goal.id;
            wi.target_file = std::move(file);
            wi.target_symbol = std::move(symbol);
            wi.statement = goal.statement;
            wi.owning_plan = goal.owning_plan;
            wi.master_plane = goal.master_plane;
            /* Tooling inheritance: expanded work verifies with the same
             * commands as the goal that owns it. */
            wi.compile_cmd = goal.compile_cmd;
            wi.test_cmd = goal.test_cmd;
            wi.bench_cmd = goal.bench_cmd;
            state.queue.push_back(std::move(wi));
            ++added;
        }
        ++goal.expansions;
    }
    return added;
}

/* --- Plan-router / decomposer integration --------------------------------- */

namespace {

/* A plan child's scope is a path prefix or a documented planned scope. It is
 * file-like only when its last segment carries an extension (a concrete file),
 * so "src/control" stays a directory and "src/control/x.cpp" is a file. */
bool plan_scope_is_file(const std::string& scope) {
    const std::size_t slash = scope.find_last_of("/\\");
    const std::string last = slash == std::string::npos ? scope : scope.substr(slash + 1);
    return !last.empty() && last != "." && last != ".." &&
           last.find('.') != std::string::npos;
}

bool plan_scope_is_path(const std::string& scope) {
    return !scope.empty() &&
           (scope.find('/') != std::string::npos || plan_scope_is_file(scope));
}

/* Decomposition units carry "title @ scope"; the scope is the routable part. */
std::string unit_title(const std::string& text) {
    const std::size_t at = text.rfind(" @ ");
    return at == std::string::npos ? text : text.substr(0, at);
}

std::string unit_scope(const std::string& text) {
    const std::size_t at = text.rfind(" @ ");
    return at == std::string::npos ? std::string() : text.substr(at + 3);
}

std::string json_string_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out.push_back(',');
        out += "\"" + json_escape(values[i]) + "\"";
    }
    out.push_back(']');
    return out;
}

std::string join_lines(const std::vector<std::string>& values) {
    std::string out;
    for (const std::string& value : values) {
        if (value.empty()) continue;
        if (!out.empty()) out.push_back('\n');
        out += value;
    }
    return out;
}

/* Stable child-goal id: the parent plus a content hash of the concern, so a
 * repeat routing of the same goal never duplicates its children. */
std::string plan_child_goal_id(const std::string& parent, const std::string& title,
                               const std::string& scope) {
    return "goal:plan:" + parent + ":" +
           cyber::core::sha256_hex(std::string_view(title + '\x1f' + scope)).substr(0, 12);
}

bool queue_has_id(const std::vector<WorkItem>& queue, const std::string& id) {
    for (const WorkItem& w : queue) {
        if (w.id == id) return true;
    }
    return false;
}

} // namespace

std::size_t MetaOrchestrator::synthesize_goal_design_plans(WorldState& state) {
    if (!context_sources_set_) return 0;
    const GoalPlanningLimits limits = goal_planning_limits_;
    std::string repo_root;
    if (!limits.repo_root.empty()) {
        repo_root = limits.repo_root;
    } else if (!oracle_options_.repo_root.empty()) {
        repo_root = oracle_options_.repo_root;
    }
    if (repo_root.empty() || repo_root == ".") return 0;
    const std::vector<std::string> source_roots =
        limits.source_roots.empty() ? std::vector<std::string>{"include/cyber", "src"}
                                    : limits.source_roots;
    std::size_t wrote = 0;
    for (const Goal& g : state.goals) {
        if (g.state == GoalState::Retired || g.parked) continue;
        /* Signature: identity + contract + target-file metadata. Unchanged
         * goals keep their existing design plan; changed/new goals re-synthesize. */
        std::string sig_material = g.id + "\x1f" + g.statement + "\x1f" + g.target_file +
                                   "\x1f" + g.target_symbol + "\x1f" + g.master_plane +
                                   "\x1f" + g.owning_plan + "\x1f" + g.compile_cmd +
                                   "\x1f" + g.test_cmd + "\x1f" + g.bench_cmd;
        for (const std::string& c : g.success_criteria) {
            sig_material += "\x1f" + c;
        }
        if (!g.target_file.empty()) {
            std::filesystem::path tp(g.target_file);
            if (tp.is_relative()) tp = std::filesystem::path(repo_root) / tp;
            std::error_code fec;
            const auto sz = std::filesystem::file_size(tp, fec);
            if (!fec) sig_material += "\x1f" + std::to_string(sz);
            fec.clear();
            const auto mt = std::filesystem::last_write_time(tp, fec);
            if (!fec) {
                sig_material += "\x1f" + std::to_string(mt.time_since_epoch().count());
            }
        }
        const std::string sig = cyber::core::sha256_hex(sig_material);
        const auto cached = design_plan_signatures_.find(g.id);
        if (cached != design_plan_signatures_.end() && cached->second == sig) continue;

        design::DesignGoal dg;
        dg.id = g.id;
        dg.title = g.statement.empty() ? g.id : g.statement;
        const std::size_t nl = dg.title.find('\n');
        if (nl != std::string::npos) dg.title.resize(nl);
        if (dg.title.size() > 120) dg.title.resize(120);
        if (dg.title.empty()) dg.title = g.id;
        dg.statement = g.statement;
        dg.target_file = g.target_file;
        dg.target_symbol = g.target_symbol;
        dg.master_plane = g.master_plane;
        dg.owning_plan = g.owning_plan;
        dg.compile_cmd = g.compile_cmd;
        dg.test_cmd = g.test_cmd;
        dg.bench_cmd = g.bench_cmd;
        dg.success_criteria = g.success_criteria;
        design::DesignOptions dopts;
        dopts.source_roots = source_roots;
        const design::DesignEvidence dev = design::gather_evidence(dg, repo_root, dopts);
        const design::DesignPlan dp = design::synthesize_design_plan(dg, dev);
        std::string path;
        std::string err;
        design_plan_signatures_[g.id] = sig;
        if (!design::write_design_plan(repo_root, dp, &path, &err)) {
            append_ledger_line(
                "\"design_plan\":{\"goal_id\":\"" + json_escape(g.id) +
                "\",\"status\":\"NODATA:design-plan-write-failed\",\"error\":\"" +
                json_escape(err.empty() ? std::string("write-failed") : err) + "\"}");
            continue;
        }
        ++wrote;
        append_ledger_line(
            "\"design_plan\":{\"goal_id\":\"" + json_escape(g.id) +
            "\",\"id\":\"" + json_escape(dp.plan_id) +
            "\",\"path\":\"" + json_escape(path) +
            "\",\"sha\":\"" + json_escape(dp.sha256) +
            "\",\"sections\":" + std::to_string(dp.sections) +
            ",\"requirements\":" + std::to_string(dp.requirements) +
            ",\"cutwires\":" + std::to_string(dp.cutwires) +
            ",\"kill_gates\":" + std::to_string(dp.kill_gates) +
            ",\"lines\":" + std::to_string(dp.lines) + "}");
    }
    return wrote;
}

std::vector<GoalPlanStep> MetaOrchestrator::expand_goal_plans(WorldState& state) {
    std::vector<GoalPlanStep> steps;
    /* The evidence sources are the Conductor's durable planning inputs. Without
     * them this integration would be routing against nothing, so it does not
     * run and does not pretend to. */
    if (!context_sources_set_) return steps;

    const GoalPlanningLimits limits = goal_planning_limits_;

    plan::RouterConfig cfg;
    if (!limits.repo_root.empty()) {
        cfg.repo_root = limits.repo_root;
    } else {
        cfg.repo_root = oracle_options_.repo_root.empty() ? std::string(".")
                                                         : oracle_options_.repo_root;
    }
    cfg.workspace_db = context_sources_.workspace_db;
    cfg.project_memory_path = context_sources_.project_memory_dir;
    cfg.session_bus_db = context_sources_.session_bus_db;
    cfg.universal_memory_db = context_sources_.universal_memory_db;
    cfg.source_roots = limits.source_roots.empty()
                           ? std::vector<std::string>{"include/cyber", "src"}
                           : limits.source_roots;
    cfg.max_rows = 256;
    const uint64_t now = cyber::core::now_ns();

    std::vector<std::string> goal_ids;
    goal_ids.reserve(state.goals.size());
    for (const Goal& g : state.goals) {
        if (g.state != GoalState::Retired && !g.parked) goal_ids.push_back(g.id);
    }

    for (const std::string& gid : goal_ids) {
        if (state.goals.size() >= limits.max_goals) break;
        Goal* goal = find_goal(state, gid);
        if (goal == nullptr || goal->parked || goal->state == GoalState::Retired) continue;
        if (goal->expansions >= goal->expansion_cap) continue;

        const std::string parent_id = goal->id;
        const std::string parent_statement = goal->statement;
        const std::string parent_target_file = goal->target_file;
        const std::string parent_target_symbol = goal->target_symbol;
        const std::string parent_owning_plan = goal->owning_plan;
        const std::string parent_master_plane = goal->master_plane;
        const std::string parent_compile = goal->compile_cmd;
        const std::string parent_test = goal->test_cmd;
        const std::string parent_bench = goal->bench_cmd;
        const std::vector<std::string> parent_criteria = goal->success_criteria;
        const std::string parent_nodata = goal->plan_nodata;

        plan::PlanRequest req;
        req.goal = parent_statement;
        if (!goal->target_file.empty()) req.target_paths.push_back(goal->target_file);
        if (!goal->target_symbol.empty()) {
            req.constraints.push_back("symbol:" + goal->target_symbol);
        }
        if (!parent_owning_plan.empty()) req.existing_plan_ids.push_back(parent_owning_plan);
        req.seed = parent_id;

        const plan::PlanDecision decision = plan::route(req, cfg);

        GoalPlanStep step;
        step.goal_id = parent_id;
        step.level = plan::to_string(decision.level);
        step.children = decision.children.size();
        step.replan_after = decision.replan_after;
        step.prerequisite_upgrades = decision.prerequisite_upgrades.size();
        step.unification_links = decision.unification.links.size();
        step.sha256 = decision.sha256;

        for (const std::string& entry : decision.nodata) step.nodata.push_back(entry);

        /* Deep engineering design: synthesize and persist a long-form,
         * evidence-bound systems/R&D plan for every routed goal (Macro through
         * Task). The document is DESIGN-ONLY and grounded in observed files;
         * missing evidence stays typed NODATA. It rides the same ledger entry
         * as the plan decision so planning and design stay traceable. */
        {
            design::DesignGoal dg;
            dg.id = parent_id;
            dg.title = parent_statement.empty() ? parent_id : unit_title(parent_statement);
            const std::size_t nl = dg.title.find('\n');
            if (nl != std::string::npos) dg.title.resize(nl);
            if (dg.title.size() > 120) dg.title.resize(120);
            if (dg.title.empty()) dg.title = parent_id;
            dg.statement = parent_statement;
            dg.target_file = parent_target_file;
            dg.target_symbol = parent_target_symbol;
            dg.master_plane = parent_master_plane;
            dg.owning_plan = parent_owning_plan;
            dg.compile_cmd = parent_compile;
            dg.test_cmd = parent_test;
            dg.bench_cmd = parent_bench;
            dg.success_criteria = parent_criteria;
            design::DesignOptions dopts;
            dopts.source_roots = cfg.source_roots;
            const design::DesignEvidence dev =
                design::gather_evidence(dg, cfg.repo_root, dopts);
            const design::DesignPlan dp = design::synthesize_design_plan(dg, dev);
            std::string design_path;
            std::string design_err;
            if (design::write_design_plan(cfg.repo_root, dp, &design_path,
                                          &design_err)) {
                step.design_plan_id = dp.plan_id;
                step.design_plan_path = design_path;
                step.design_plan_sha256 = dp.sha256;
                step.design_sections = dp.sections;
                step.design_requirements = dp.requirements;
                step.design_cutwires = dp.cutwires;
                step.design_kill_gates = dp.kill_gates;
                step.design_lines = dp.lines;
            } else {
                step.nodata.push_back(
                    "NODATA:design-plan:" +
                    (design_err.empty() ? std::string("write-failed") : design_err));
            }
        }

        std::size_t child_goals = 0;
        std::size_t work_items = 0;

        const bool subplan = decision.level == plan::PlanLevel::Macro ||
                             decision.level == plan::PlanLevel::Subsystem;
        if (subplan) {
            /* Children become child goals carrying their acceptance, proof bar
             * and integration declaration. The goal is added only when its
             * stable id is new, so a repeated routing is idempotent. */
            for (const plan::SubplanRequest& child : decision.children) {
                if (state.goals.size() >= limits.max_goals) {
                    step.nodata.push_back("NODATA:plan-goal-cap:" +
                                          std::to_string(limits.max_goals));
                    break;
                }
                const std::string child_id =
                    plan_child_goal_id(parent_id, child.title, child.scope);
                if (find_goal(state, child_id) != nullptr) continue;

                Goal cg;
                cg.id = child_id;
                cg.statement = child.title + " @ " + child.scope;
                cg.owning_plan = parent_owning_plan;
                if (plan_scope_is_file(child.scope)) cg.target_file = child.scope;
                cg.success_criteria = child.acceptance;
                for (const std::string& proof : child.proof_bar) {
                    cg.success_criteria.push_back("proof:" + proof);
                }
                for (const std::string& integration : child.integration_paths) {
                    cg.success_criteria.push_back("integration:" + integration);
                    if (cg.master_plane.empty() && integration.rfind("plane:", 0) == 0) {
                        cg.master_plane = integration.substr(6);
                    }
                }
                cg.source = child.derived_from.empty()
                                ? "plan:" + parent_id
                                : "plan:" + parent_id + ":" + child.derived_from;
                cg.compile_cmd = parent_compile;
                cg.test_cmd = parent_test;
                cg.bench_cmd = parent_bench;
                cg.created_ns = now;
                cg.updated_ns = now;
                const std::string child_target = cg.target_file;
                const std::string child_symbol = cg.target_symbol;
                const std::string child_statement = cg.statement;
                const std::string child_owning_plan = cg.owning_plan;
                const std::string child_master_plane = cg.master_plane;
                state.goals.push_back(std::move(cg));
                ++child_goals;

                WorkItem wi;
                wi.id = "w:" + child_id;
                wi.goal_id = child_id;
                wi.target_file = child_target;
                wi.target_symbol = child_symbol;
                wi.statement = child_statement;
                wi.owning_plan = child_owning_plan;
                wi.master_plane = child_master_plane;
                wi.compile_cmd = parent_compile;
                wi.test_cmd = parent_test;
                wi.bench_cmd = parent_bench;
                if (!queue_has_id(state.queue, wi.id)) {
                    state.queue.push_back(std::move(wi));
                    ++work_items;
                }
            }

            /* Too large for one cycle: split into atomic leaves and queue each
             * leaf as its own work item, preserving the decomposition's
             * dependency edges (containment + sibling order + declared deps).
             * The evidence sources are reused for the child routings, so a
             * leaf is grounded in the same real inputs as its parent. */
            if (decision.children.size() > limits.decompose_threshold) {
                decomp::Unit root;
                root.kind = "Goal";
                root.text = parent_statement;
                root.acceptance = parent_criteria.empty()
                                      ? "plan:" + decision.sha256
                                      : join_lines(parent_criteria);

                const auto decomposer = [&cfg, &parent_statement](
                                            const decomp::Unit& unit) {
                    plan::PlanRequest child_req;
                    child_req.goal = unit_title(unit.text);
                    const std::string scope = unit_scope(unit.text);
                    if (plan_scope_is_path(scope)) child_req.target_paths.push_back(scope);
                    child_req.constraints.push_back("parent:" + parent_statement);
                    child_req.seed = unit.id;
                    const plan::PlanDecision routed = plan::route(child_req, cfg);
                    std::vector<decomp::Unit> children;
                    children.reserve(routed.children.size());
                    for (const plan::SubplanRequest& c : routed.children) {
                        decomp::Unit u;
                        u.kind = plan::to_string(c.level);
                        u.text = c.title + " @ " + c.scope;
                        u.acceptance =
                            c.acceptance.empty() ? std::string() : c.acceptance.front();
                        // Declared integration becomes a dependency on the
                        // sibling that exposes the interface, when present.
                        children.push_back(std::move(u));
                    }
                    return children;
                };
                const auto is_atomic = [](const decomp::Unit& unit) {
                    if (unit.kind == "Task" || unit.kind == "Module") return true;
                    return plan_scope_is_file(unit_scope(unit.text));
                };
                const auto recomposes = [](const decomp::Unit& parent,
                                           const std::vector<decomp::Unit>& leaves) {
                    if (leaves.empty() || parent.text.empty()) return false;
                    for (const decomp::Unit& leaf : leaves) {
                        if (leaf.acceptance.empty() || leaf.text.empty()) return false;
                    }
                    return true;
                };

                decomp::DecomposeLimits dl;
                dl.max_depth = limits.decomposition_max_depth;
                dl.max_units = limits.decomposition_max_units;
                dl.max_parallel_branches = limits.decomposition_max_branches;
                const decomp::DecompositionResult dr =
                    decomp::decompose(root, decomposer, is_atomic, recomposes, dl);

                step.decomposed = true;
                step.leaves = dr.leaves.size();
                step.decomposition_sha = dr.sha256;
                for (const std::string& entry : dr.nodata) step.nodata.push_back(entry);

                std::map<std::string, std::string> work_of_unit;
                for (const decomp::Unit& leaf : dr.leaves) {
                    WorkItem wi;
                    wi.id = "w:plan:" + parent_id + ":" +
                            cyber::core::sha256_hex(std::string_view(leaf.id)).substr(0, 12);
                    wi.goal_id = parent_id;
                    wi.statement = parent_statement;
                    wi.owning_plan = parent_owning_plan;
                    wi.master_plane = parent_master_plane;
                    const std::string scope = unit_scope(leaf.text);
                    if (plan_scope_is_path(scope)) wi.target_file = scope;
                    wi.compile_cmd = parent_compile;
                    wi.test_cmd = parent_test;
                    wi.bench_cmd = parent_bench;
                    for (const std::string& dep : leaf.deps) {
                        const auto found = work_of_unit.find(dep);
                        if (found != work_of_unit.end()) {
                            wi.depends_on.push_back(found->second);
                        }
                    }
                    wi.last_reason = "plan-leaf:" + leaf.kind + ":" + unit_title(leaf.text);
                    work_of_unit.emplace(leaf.id, wi.id);
                    if (!queue_has_id(state.queue, wi.id)) {
                        state.queue.push_back(std::move(wi));
                        ++work_items;
                    }
                }
            }
        }

        /* The parent pointer may have been invalidated by goal insertion. */
        Goal* parent = find_goal(state, parent_id);
        if (parent != nullptr) {
            std::string nodata = parent_nodata;
            for (const std::string& entry : step.nodata) {
                if (entry.empty()) continue;
                if (!nodata.empty()) nodata.push_back('\n');
                nodata += entry;
            }
            constexpr std::size_t kMaxPlanNodata = 8192;
            if (nodata.size() > kMaxPlanNodata) {
                nodata.resize(kMaxPlanNodata);
                nodata += "\nNODATA:plan-nodata-truncated";
            }
            parent->plan_nodata = std::move(nodata);
            ++parent->expansions;
        }

        step.child_goals_created = child_goals;
        step.work_items_created = work_items;
        steps.push_back(std::move(step));

        /* The ledger entry is the durable record of the decision: level,
         * children, replan marker, prerequisite upgrades, unification links
         * and the plan digest. */
        const GoalPlanStep& recorded = steps.back();
        std::vector<std::string> prerequisites;
        for (const plan::PrerequisiteUpgrade& upgrade : decision.prerequisite_upgrades) {
            prerequisites.push_back(upgrade.capability + "@" + upgrade.module);
        }
        std::string payload =
            "\"plan_decision\":{\"goal_id\":\"" + json_escape(recorded.goal_id) +
            "\",\"level\":\"" + recorded.level +
            "\",\"children\":" + std::to_string(recorded.children) +
            ",\"child_goals\":" + std::to_string(recorded.child_goals_created) +
            ",\"work_items\":" + std::to_string(recorded.work_items_created) +
            ",\"replan_after\":" + (recorded.replan_after ? "true" : "false") +
            ",\"prerequisites\":" + json_string_array(prerequisites) +
            ",\"unification_links\":" + std::to_string(recorded.unification_links) +
            ",\"sha\":\"" + json_escape(recorded.sha256) + "\"";
        if (recorded.decomposed) {
            payload += ",\"decomposition_sha\":\"" +
                       json_escape(recorded.decomposition_sha) +
                       "\",\"leaves\":" + std::to_string(recorded.leaves);
        }
        if (!recorded.design_plan_id.empty()) {
            payload += ",\"design_plan\":{\"id\":\"" +
                       json_escape(recorded.design_plan_id) +
                       "\",\"path\":\"" + json_escape(recorded.design_plan_path) +
                       "\",\"sha\":\"" + json_escape(recorded.design_plan_sha256) +
                       "\",\"sections\":" + std::to_string(recorded.design_sections) +
                       ",\"requirements\":" +
                       std::to_string(recorded.design_requirements) +
                       ",\"cutwires\":" + std::to_string(recorded.design_cutwires) +
                       ",\"kill_gates\":" + std::to_string(recorded.design_kill_gates) +
                       ",\"lines\":" + std::to_string(recorded.design_lines) + "}";
        }
        if (!recorded.nodata.empty()) {
            payload += ",\"nodata\":" + json_string_array(recorded.nodata);
        }
        payload += "}";
        append_ledger_line(payload);
    }
    return steps;
}

std::vector<std::string> MetaOrchestrator::mine_goals_from_mag(
    WorldState& state, const cyber::arch::MacroArchGraph& mag,
    std::vector<std::string>* notes) {
    constexpr size_t kMaxNewPerCycle = 2;
    constexpr size_t kMaxGoals = 256;
    std::vector<std::string> created;
    if (state.goals.size() >= kMaxGoals) {
        if (notes != nullptr) {
            notes->push_back("NODATA:mag-goal-cap:" + std::to_string(kMaxGoals));
        }
        return created;
    }

    std::set<std::string> contradicts_endpoints;
    for (const Edge* e : mag.edges()) {
        if (e->kind == EdgeKind::Contradicts) {
            contradicts_endpoints.insert(e->from);
            contradicts_endpoints.insert(e->to);
        }
    }
    std::set<std::string> unwired;
    for (const std::string& id : mag.unwired_capabilities()) unwired.insert(id);

    /* mag.nodes() is sorted by id, so the creation order is deterministic. */
    for (const Node* n : mag.nodes()) {
        if (created.size() >= kMaxNewPerCycle || state.goals.size() >= kMaxGoals) break;
        if (n->kind == NodeKind::Plane || n->kind == NodeKind::Plan ||
            n->kind == NodeKind::Goal || n->kind == NodeKind::WorkItem) {
            continue;
        }
        const Target t = target_of_node(*n);
        /* A gap without a concrete source file and symbol is not an
         * actionable goal (e.g. semantic MAG class labels). */
        if (t.file.empty() || t.symbol.empty()) continue;
        /* Never mint a goal for harness scratch: those files are rewritten
         * underneath the goal and can only refuse at P0. */
        if (!t.file.empty() && cyber::gaps::is_transient_scratch_path(t.file)) continue;
        /* Target validation root: a MAG gap pointing at a missing file cannot
         * be grounded, so it is skipped with a typed note. */
        if (!target_validation_root_.empty() &&
            !target_file_is_regular_under(target_validation_root_, t.file)) {
            if (notes != nullptr) {
                notes->push_back("skipped:target-file-missing:" + n->id + ":" + t.file);
            }
            continue;
        }

        std::string gap;
        if (contradicts_endpoints.contains(n->id)) {
            gap = "contradiction";
        } else if (n->kind == NodeKind::Requirement &&
                   !has_edge_kind(mag, n->id, EdgeKind::Implements) &&
                   !has_edge_kind(mag, n->id, EdgeKind::Evidences)) {
            gap = "unimplemented-requirement";
        } else if (n->kind == NodeKind::Capability && unwired.contains(n->id)) {
            gap = "unwired-capability";
        } else if (n->evidence == EvidenceState::NoData) {
            gap = "nodata-with-target";
        }
        if (gap.empty()) continue;

        const std::string id = "goal:mag:" + n->id;
        bool duplicate = false;
        for (const Goal& g : state.goals) {
            if (g.id == id) { duplicate = true; break; }
            if (!t.file.empty() && g.target_file == t.file &&
                g.target_symbol == t.symbol) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            for (const WorkItem& w : state.queue) {
                if (same_signature(w, t.file, t.symbol)) { duplicate = true; break; }
            }
        }
        if (duplicate) {
            if (notes != nullptr) {
                notes->push_back("skipped:duplicate-signature:" + n->id);
            }
            continue;
        }

        const uint64_t now = cyber::core::now_ns();
        Goal g;
        g.id = id;
        g.statement = "Close MAG gap (" + gap + ") at " + n->id + ": " +
                      cyber::arch::to_string(n->kind) + " evidence=" +
                      cyber::arch::to_string(n->evidence);
        g.master_plane = n->master_plane;
        g.owning_plan = n->owning_plan;
        g.target_file = t.file;
        g.target_symbol = t.symbol;
        g.source = "mag";
        /* Tooling inheritance: a mined goal has no tooling of its own, so it
         * adopts the commands of an existing goal on the same owning plan
         * (falling back to the same master plane). Tooling is owned per plan.
         * With no such goal it stays tooling-less and will park as
         * NODATA:no-tooling instead of dispatching a dead cycle. */
        for (const Goal& src : state.goals) {
            if (src.compile_cmd.empty() && src.test_cmd.empty() && src.bench_cmd.empty()) {
                continue;
            }
            const bool same_plan =
                !g.owning_plan.empty() && src.owning_plan == g.owning_plan;
            const bool same_plane = g.owning_plan.empty() &&
                                    !g.master_plane.empty() &&
                                    src.master_plane == g.master_plane;
            if (same_plan || same_plane) {
                g.compile_cmd = src.compile_cmd;
                g.test_cmd = src.test_cmd;
                g.bench_cmd = src.bench_cmd;
                break;
            }
        }
        g.created_ns = now;
        g.updated_ns = now;
        state.goals.push_back(g);

        WorkItem wi;
        wi.id = "w:" + id;
        wi.goal_id = id;
        wi.target_file = t.file;
        wi.target_symbol = t.symbol;
        wi.statement = g.statement;
        wi.owning_plan = g.owning_plan;
        wi.master_plane = g.master_plane;
        wi.compile_cmd = g.compile_cmd;
        wi.test_cmd = g.test_cmd;
        wi.bench_cmd = g.bench_cmd;
        state.queue.push_back(std::move(wi));
        created.push_back(id);

        /* Supersede a strictly worse goal: a parked goal on the same target
         * file with its revision budget spent can no longer make progress,
         * so the freshly mined goal replaces it. */
        for (Goal& old : state.goals) {
            if (old.id == id || old.state == GoalState::Retired) continue;
            if (!old.parked || old.target_file.empty() || old.target_file != t.file) {
                continue;
            }
            if (old.revisions < old.revision_budget) continue;
            old.state = GoalState::Retired;
            old.retire_reason = "superseded by " + id;
            old.parked = true;
            old.park_reason = "superseded";
            old.updated_ns = now;
        }
    }
    return created;
}

std::vector<std::string> MetaOrchestrator::park_exhausted_goals(
    WorldState& state, const cyber::arch::MacroArchGraph* mag) {
    std::vector<std::string> newly_parked;
    for (Goal& goal : state.goals) {
        if (goal.state == GoalState::Retired) continue;

        /* Tooling rule: no compile/test/bench command means the goal cannot
         * produce evidence. Park it with a typed reason (once) instead of
         * dispatching a cycle that can only end in NODATA. If tooling is
         * later supplied to a goal parked for exactly this reason, unpark it
         * so the next cycle can act on it. */
        if (!goal_has_tooling(goal)) {
            if (!goal.parked) {
                goal.parked = true;
                goal.park_reason = "NODATA:no-tooling";
                newly_parked.push_back(goal.id);
            }
            continue;
        }
        if (goal.parked) {
            if (goal.park_reason != "NODATA:no-tooling") continue;
            goal.parked = false;
            goal.park_reason.clear();
        }

        bool has_work = false;
        bool all_terminal = true;
        bool all_settled = true;
        bool all_sealed = true;
        bool any_escalated = false;
        for (const WorkItem& w : state.queue) {
            if (w.goal_id != goal.id) continue;
            has_work = true;
            if (!is_terminal_state(w.state)) all_terminal = false;
            if (w.state != WorkState::Sealed) all_sealed = false;
            if (w.state == WorkState::Escalated) any_escalated = true;
            /* FailedNodata is terminal but not settled: step() still has a
             * Retry/Escalate/Abandon to apply to it. Park only after that
             * action has moved it to Abandoned or Escalated. */
            if (w.state == WorkState::FailedNodata) all_settled = false;
        }
        if (!has_work || !all_terminal) continue;
        /* A fully sealed goal is done, not parked: step() proposes the
         * upgrade. Otherwise park when an escalation exists, when the
         * expansion budget is spent, or when there is no architecture to
         * plan against and every item is settled. */
        if (all_sealed) continue;
        if (!any_escalated && goal.expansions < goal.expansion_cap &&
            !(mag == nullptr && all_settled)) {
            continue;
        }

        /* Would a Replan still add a signature that does not exist? If the
         * expansion budget is spent, or there is no architecture to plan
         * against, a Replan cannot add anything. */
        bool replan_adds_new = false;
        if (goal.expansions < goal.expansion_cap && mag != nullptr) {
            try {
                cyber::arch::ArchitecturePlanner planner;
                const cyber::arch::PlanProposal proposal =
                    planner.propose(*mag, goal.id, goal.statement);
                std::string invalid;
                if (planner.validate(*mag, proposal, &invalid)) {
                    for (const cyber::arch::PlanPatch& patch : proposal.patches) {
                        if (patch.op != cyber::arch::PatchOp::AddWorkItem) continue;
                        std::string file;
                        std::string symbol;
                        if (!patch.edge.to.empty()) {
                            if (const cyber::arch::Node* target = mag->node(patch.edge.to)) {
                                const auto rel = target->attrs.find("rel_path");
                                if (rel != target->attrs.end()) file = rel->second;
                                const auto qn = target->attrs.find("qname");
                                symbol = qn != target->attrs.end() ? qn->second : target->name;
                            }
                        }
                        bool duplicate = false;
                        for (const WorkItem& w : state.queue) {
                            if (w.id == patch.node.id) { duplicate = true; break; }
                            if (w.goal_id == goal.id && same_signature(w, file, symbol)) {
                                duplicate = true;
                                break;
                            }
                        }
                        if (!duplicate) { replan_adds_new = true; break; }
                    }
                }
            } catch (...) {
                /* Planning is best-effort here: an allocation failure must not
                 * park a goal we cannot prove is exhausted. */
                replan_adds_new = true;
            }
        }
        if (replan_adds_new) continue;

        goal.parked = true;
        goal.park_reason =
            "exhausted: escalated with all work terminal and no new replan signature";
        newly_parked.push_back(goal.id);
    }
    return newly_parked;
}

std::string refine_upgrade_refusal(const std::string& gate_code,
                                  const UpgradeEvidence& evidence) {
    if (gate_code == "LEG1_BUILD_ABI_FAIL") {
        if (!evidence.build_ok) return "LEG1_BUILD_NODATA";
        if (!evidence.abi_ok) return "LEG1_ABI_NODATA";
        return gate_code;
    }
    if (gate_code == "CW_SELF_UPGRADE_NO_REPLAY") {
        if (!evidence.replay_measured) return "LEG2_REPLAY_NODATA";
        return gate_code;
    }
    if (gate_code == "LEG3_ADVERSARIAL_FAIL") {
        if (evidence.honeypots_passed == 0 && evidence.honeypot_fp == 0) {
            return "LEG3_HONEYPOT_NODATA";
        }
        if (evidence.mutation_kill_rate <= 0.0) return "LEG3_MUTATION_NODATA";
        return gate_code;
    }
    if (gate_code == "LEG4_TOST_REGRESSION") {
        if (!evidence.tost_measured) return "LEG4_TOST_NODATA";
        return gate_code;
    }
    /* The controller's leg 4 has no "measured" input: defaulted zero deltas
     * pass it. An approval without TOST evidence is downgraded to a refusal. */
    if (gate_code == "OK" && !evidence.tost_measured) return "LEG4_TOST_NODATA";
    return gate_code;
}

MetaDecision MetaOrchestrator::step(const WorldState& state,
                                    const MacroArchGraph* mag,
                                    uint64_t context_token_budget) const {
    return step_impl(state, mag, context_token_budget, {});
}

MetaDecision MetaOrchestrator::step_impl(const WorldState& state,
                                         const MacroArchGraph* mag,
                                         uint64_t context_token_budget,
                                         const std::string& exclude_work_id) const {
    MetaDecision d;

    /* Attach the FCE working set to whichever decision we are about to return.
     * Pure: projection and selection are deterministic reads of `mag`. */
    const auto find_work = [&state](const MetaDecision& decision) -> const WorkItem* {
        for (const WorkItem& w : state.queue) {
            if (!decision.work_id.empty() && w.id == decision.work_id) return &w;
        }
        return nullptr;
    };
    const auto finish = [&](MetaDecision decision) {
        /* Attach the graph context BEFORE deliberation so the deliberator sees
         * the same bounded working set, Focus projection and graph self-model
         * the policy decision carries. */
        attach_context(state, find_work(decision), decision, mag, context_token_budget,
                       context_max_items_);
        if (deliberator_) {
            const std::string before_work = decision.work_id;
            const MetaAction before_action = decision.action;
            MetaDecision revised = deliberator_(state, mag, decision);
            /* Deliberation is advisory over admissible actions only. The
             * model may not abandon/retire a goal or invent an ungrounded stop:
             * those are policy/lifecycle decisions. Reject and keep the
             * deterministic decision, recording the typed override. */
            const bool forbidden_abandon =
                revised.action == MetaAction::Abandon || !revised.retire_goal_id.empty();
            const bool forbidden_stop =
                revised.action == MetaAction::Stop && decision.action != MetaAction::Stop;
            if (forbidden_abandon || forbidden_stop) {
                const std::string override =
                    forbidden_abandon ? "abandon-or-retire" : "ungrounded-stop";
                decision.reason =
                    "deliberated_override=NODATA:model-action-forbidden:" + override + ";" +
                    decision.reason;
            } else if (revised.action != MetaAction::NoData) {
                /* Accept the deliberator's choice, but keep the work item
                 * resolvable: a made-up id would only produce a dead run. */
                bool known_work = revised.work_id.empty();
                for (const WorkItem& w : state.queue) {
                    if (w.id == revised.work_id) known_work = true;
                }
                decision.action = revised.action;
                decision.work_id = known_work ? revised.work_id : decision.work_id;
                decision.reason = revised.reason.empty() ? decision.reason : revised.reason;
                if (!revised.proposal_json.empty()) decision.proposal_json = revised.proposal_json;
                decision.revision = std::move(revised.revision);
            }
            /* Re-attach only when the deliberation moved the target or the
             * action, so the context always describes the final decision. */
            if (decision.work_id != before_work || decision.action != before_action) {
                decision.context_ids.clear();
                decision.mag_projection.clear();
                attach_context(state, find_work(decision), decision, mag,
                               context_token_budget, context_max_items_);
            }
        }
        decision.brief_sha256 = state.brief_sha256;
        if (mag != nullptr && decision.action == MetaAction::Replan && !state.goals.empty()) {
            /* Plan INSIDE the macro architecture, but never apply the plan:
             * propose + validate only. A separate reviewer applies it.
             * Prefer an open goal over a parked one. */
            cyber::arch::ArchitecturePlanner planner;
            const Goal* open = nullptr;
            for (const Goal& g : state.goals) {
                if (!g.parked) { open = &g; break; }
            }
            const Goal& goal = open != nullptr ? *open : state.goals.front();
            const cyber::arch::PlanProposal proposal =
                planner.propose(*mag, goal.id, goal.statement);
            std::string invalid;
            const bool valid = planner.validate(*mag, proposal, &invalid);
            auto esc = [](const std::string& in) {
                std::string out;
                for (char c : in) {
                    if (c == '"' || c == '\\') out.push_back('\\');
                    out.push_back(c);
                }
                return out;
            };
            std::ostringstream js;
            js << "{\"action\":\"replan\",\"goal_id\":\"" << esc(goal.id)
               << "\",\"patches\":" << proposal.patches.size()
               << ",\"valid\":" << (valid ? 1 : 0)
               << ",\"ranked\":" << proposal.ranked_targets.size();
            if (!valid) js << ",\"invalid_reason\":\"" << esc(invalid) << "\"";
            js << "}";
            decision.proposal_json = js.str();
        }
        /* Evidence-driven goal revision: a stalled goal is restructured from
         * the architecture instead of being retried with the same plan. The
         * MAG is the only source of targets - nothing is invented. */
        if (mag != nullptr && !decision.revision.has_value() &&
            !decision.prerequisite.has_value() &&
            (decision.action == MetaAction::Replan ||
             decision.action == MetaAction::NoData)) {
            BanditChoice revision_choice;
            const Goal* stalled = select_revision_goal(state, bandit_config_,
                                                       &revision_choice);
            if (stalled != nullptr) {
                decision.revision_bandit = revision_choice;
                const std::string goal_id = stalled->id;
                if (stalled->revisions >= stalled->revision_budget) {
                    decision.reason += " revision_rejected:cap:" + goal_id;
                } else {
                    std::optional<GoalRevision> rev =
                        derive_revision(state, *mag, *stalled);
                    if (rev.has_value()) {
                        decision.revision = std::move(rev);
                        decision.action = MetaAction::Replan;
                        decision.reason += " revision_proposed:" + goal_id;
                        decision.proposal_json =
                            "{\"action\":\"replan\",\"revision_proposed\":true,\"goal_id\":\"" +
                            json_escape(goal_id) + "\"}";
                    } else {
                        decision.reason +=
                            " revision_rejected:no-new-evidence:" + goal_id;
                    }
                }
            }
        }
        return decision;
    };

    if (state.operator_stop) {
        d.action = MetaAction::Stop;
        d.reason = "operator-stop";
        return finish(std::move(d));
    }
    if (state.budget_cycles != 0 && state.cycles_used >= state.budget_cycles) {
        d.action = MetaAction::Stop;
        d.reason = "budget-exhausted";
        return finish(std::move(d));
    }

    /* Queue head: receipt-driven priority, never a parked goal. Exploration
     * may re-rank admissible items but never widens the admissible set. */
    BanditChoice bandit_choice;
    std::vector<std::string> dependency_blocked;
    const WorkItem* head = select_head(state, exclude_work_id, bandit_config_,
                                       &bandit_choice, &dependency_blocked);
    if (head == nullptr && !dependency_blocked.empty()) {
        /* Deterministic refusal, not an arbitrary pick: every otherwise
         * dispatchable item is waiting on a declared dependency (or a cycle
         * or an unknown id). The typed reason names each blocked item. */
        d.action = MetaAction::NoData;
        d.reason = "NODATA:depends-on-blocked:";
        for (std::size_t i = 0; i < dependency_blocked.size(); ++i) {
            if (i != 0) d.reason.push_back(';');
            d.reason += dependency_blocked[i];
        }
        return finish(std::move(d));
    }
    if (head != nullptr) {
        const WorkItem& w = *head;
        d.work_id = w.id;
        d.bandit = bandit_choice;
        if (w.state == WorkState::Pending) {
            d.action = MetaAction::Dispatch;
            d.reason = "pending-priority-head";
            return finish(std::move(d));
        }
        /* Blocker -> prerequisite: the same typed failure repeated is not
         * retried again. Derive a prerequisite that fixes the cause; the
         * original waits for it (run_once materializes and parks it). The id is
         * deterministic and the parent's prerequisite_goal_id dedupes it, so
         * two identical failures spawn exactly one prerequisite. */
        {
            const Goal* goal = find_goal(state, w.goal_id);
            const uint32_t threshold =
                state.blocker_threshold == 0 ? 2u : state.blocker_threshold;
            if (goal != nullptr && goal->prerequisite_goal_id.empty() &&
                w.repeated_failures >= threshold) {
                const std::string cause = prerequisite_cause_for(w.last_reason);
                if (!cause.empty()) {
                    PrerequisiteSpec spec;
                    spec.goal_id = goal->id;
                    spec.cause = cause;
                    spec.reason = w.last_reason;
                    spec.depth = goal->prerequisite_depth + 1;
                    spec.target_file =
                        w.target_file.empty() ? goal->target_file : w.target_file;
                    if (cause == "no-oracle") {
                        /* Never copy a file path into target_symbol. Recover
                         * the actual symbol from the work item, the goal, or
                         * the goal's candidate list; if none exists this is a
                         * non-function target, not an implementable prereq. */
                        std::string sym = w.target_symbol;
                        if (is_file_like_target(sym) || sym == spec.target_file) sym.clear();
                        if (sym.empty() && !goal->target_symbol.empty() &&
                            !is_file_like_target(goal->target_symbol) &&
                            goal->target_symbol != spec.target_file) {
                            sym = goal->target_symbol;
                        }
                        if (sym.empty()) {
                            for (const std::string& cand : goal->candidate_symbols) {
                                if (is_file_like_target(cand) || cand == spec.target_file) continue;
                                if (cand.find("::") == 0 || cand.find(' ') != std::string::npos) continue;
                                sym = cand;
                                break;
                            }
                        }
                        if (sym.empty()) {
                            d.park_goal_id = goal->id;
                            d.park_goal_reason = "NODATA:target-not-a-function:" +
                                                 spec.target_file;
                            d.action = MetaAction::NoData;
                            d.reason = "NODATA:no-oracle-target-not-a-function:" +
                                       spec.target_file;
                            return finish(std::move(d));
                        }
                        spec.target_symbol = std::move(sym);
                    } else {
                        spec.target_symbol =
                            w.target_symbol.empty() ? goal->target_symbol : w.target_symbol;
                        if (is_file_like_target(spec.target_symbol) ||
                            spec.target_symbol == spec.target_file) {
                            spec.target_symbol = goal->target_symbol;
                        }
                    }
                    spec.id = prerequisite_goal_id(goal->id, cause);
                    spec.statement =
                        prerequisite_statement(cause, spec.target_symbol, w.last_reason);
                    d.action = MetaAction::Replan;
                    d.reason = "blocker-prerequisite:" + cause + ":" +
                               failure_class(w.last_reason);
                    d.prerequisite = std::move(spec);
                    return finish(std::move(d));
                }
            }
        }
        if (w.attempts >= 5) {
            d.action = MetaAction::Abandon;
            d.reason = "attempts-exhausted";
            return finish(std::move(d));
        }
        if (!is_retryable_reason(w.last_reason)) {
            d.action = MetaAction::Abandon;
            d.reason = "non-retryable:" + w.last_reason;
            return finish(std::move(d));
        }
        const auto it = state.failure_counts.find(failure_class(w.last_reason));
        if (it != state.failure_counts.end() && it->second >= 3) {
            /* Retrospective: a repeated failure is not re-escalated. Derive a
             * genuinely different signature from the MAG (test oracle or a
             * narrower neighbour); if none exists, retire the goal. */
            if (mag != nullptr) {
                const Goal* goal = find_goal(state, w.goal_id);
                const FailureFamily family = failure_family(w.last_reason);
                std::optional<Target> alt;
                if (family == FailureFamily::Compile) {
                    alt = resolve_oracle(*mag, w, goal, state);
                } else {
                    alt = resolve_narrowing(*mag, w, goal, state);
                    if (!alt.has_value()) {
                        alt = resolve_oracle(*mag, w, goal, state);
                    }
                }
                if (alt.has_value()) {
                    d.action = MetaAction::Replan;
                    d.reason = "repeated-failure:alternative:" + w.last_reason;
                    d.follow_up = make_follow_up(state, w, *alt,
                                                 family == FailureFamily::Compile
                                                     ? "oracle"
                                                     : "narrow");
                    d.hypothesis =
                        "retry cannot change a deterministic failure; try " +
                        (family == FailureFamily::Compile ? std::string("the test oracle ")
                                                          : std::string("a narrower neighbour ")) +
                        alt->file + ":" + alt->symbol;
                    return finish(std::move(d));
                }
                if (is_synthesis_quality_reason(w.last_reason)) {
                    /* Model/repair failure, not goal infeasibility: park the
                     * goal for a synthesis retry without retiring it. */
                    d.park_goal_id = w.goal_id;
                    d.park_goal_reason = "blocked:synthesis-quality:" +
                                         MetaOrchestrator::failure_class(w.last_reason);
                    d.action = MetaAction::Abandon;
                    d.reason = "synthesis-quality-blocked:" + w.last_reason;
                    d.hypothesis =
                        "repeated synthesis/compile refusal is not goal infeasibility; "
                        "parking work without retiring the goal";
                    return finish(std::move(d));
                }
                d.action = MetaAction::Abandon;
                d.reason = "repeated-failure:no-alternative:retire:" + w.goal_id;
                d.retire_goal_id = w.goal_id;
                d.retire_reason = "escalated with no untried MAG signature";
                d.hypothesis =
                    "no untried oracle or neighbour exists under the MAG for " +
                    w.goal_id + "; retire it instead of escalating again";
                return finish(std::move(d));
            }
            d.action = MetaAction::Escalate;
            d.reason = "repeated-failure:" + w.last_reason;
            return finish(std::move(d));
        }
        /* Failure-family routing: retrying the same symbol cannot fix a
         * deterministic compile/type error or a no-diff patch. Route to a
         * genuinely different signature instead. */
        if (mag != nullptr) {
            const Goal* goal = find_goal(state, w.goal_id);
            const FailureFamily family = failure_family(w.last_reason);
            if (family == FailureFamily::Compile) {
                if (std::optional<Target> t =
                        resolve_oracle(*mag, w, goal, state)) {
                    d.action = MetaAction::Replan;
                    d.reason = "compile-family:oracle-follow-up:" + w.last_reason;
                    d.follow_up = make_follow_up(state, w, *t, "oracle");
                    return finish(std::move(d));
                }
            } else if (family == FailureFamily::NoDiff) {
                if (std::optional<Target> t =
                        resolve_narrowing(*mag, w, goal, state)) {
                    d.action = MetaAction::Replan;
                    d.reason = "no-diff:narrow-follow-up:" + w.last_reason;
                    d.follow_up = make_follow_up(state, w, *t, "narrow");
                    return finish(std::move(d));
                }
            }
        }
        d.action = MetaAction::Retry;
        d.reason = "retry:" + w.last_reason;
        return finish(std::move(d));
    }

    /* Nothing actionable left. A parked goal is not open: it is exhausted
     * until a receipt or revision changes the world. */
    bool any_open_goal = false;
    bool any_parked = false;
    bool all_goals_sealed = true;
    for (const auto& g : state.goals) {
        bool has_sealed = false;
        for (const auto& w : state.queue) {
            if (w.goal_id == g.id && w.state == WorkState::Sealed) {
                has_sealed = true;
                break;
            }
        }
        if (!has_sealed) all_goals_sealed = false;
        if (g.parked || g.state == GoalState::Retired) {
            any_parked = true;
            continue;
        }
        if (!has_sealed) any_open_goal = true;
    }

    if (!state.goals.empty() && all_goals_sealed) {
        d.action = MetaAction::ProposeUpgrade;
        d.reason = "all-goals-have-sealed-work";
        d.proposal_json = "{\"action\":\"propose_upgrade\",\"goals\":" +
                          std::to_string(state.goals.size()) + "}";
        return finish(std::move(d));
    }
    if (any_open_goal) {
        d.action = MetaAction::Replan;
        d.reason = "no-actionable-work-for-open-goals";
        return finish(std::move(d));
    }
    if (any_parked) {
        d.action = MetaAction::NoData;
        d.reason = "all-open-goals-parked";
        return finish(std::move(d));
    }
    d.action = MetaAction::NoData;
    d.reason = state.queue.empty() ? "empty-queue" : "no-goals";
    return finish(std::move(d));
}

void MetaOrchestrator::apply_outcome(WorldState& state, const std::string& work_id,
                                     const MetaCycleOutcome& outcome,
                                     const cyber::arch::MacroArchGraph* mag) {
for (auto& w : state.queue) {
    if (w.id != work_id) continue;

    const bool has_receipt = !outcome.receipt_sha.empty();
    const bool closes = outcome.sealed && has_receipt;

    /* A sealed, receipt-backed item is terminal: a stale or duplicate
     * unsealed outcome must never downgrade it back into a failure. */
    if (!closes && w.state == WorkState::Sealed) return;

    /* One applied outcome is one bandit pull for the item's arm: reward 1 for
     * a receipted seal, 0 otherwise. Bounded and deterministic. */
    bandit_observe(state, bandit_arm_key(find_goal(state, w.goal_id), w),
                   closes ? 1.0 : 0.0, kBanditArmCap);
    /* A revision-derived item ("w:rev:<goal>:<n>") is one pull for the goal's
     * revision arm too: the arm learns which plane/plan turns revisions into
     * sealed work, not merely which one proposes the most revisions. Same
     * ledger, same bound, same transaction. */
    if (w.id.rfind("w:rev:", 0) == 0) {
        const Goal* rev_goal = find_goal(state, w.goal_id);
        if (rev_goal != nullptr) {
            bandit_observe(state, revision_arm_key(*rev_goal), closes ? 1.0 : 0.0,
                           kBanditArmCap);
        }
    }

    if (closes) {
        w.state = WorkState::Sealed;
        w.last_reason = outcome.reason.empty() ? "sealed" : outcome.reason;
        w.repeated_failures = 0;
        w.last_failure_class.clear();

        /* Commit the receipt to the architecture before the goal is retired,
         * so the MAG reflects the evidenced target even when the goal is only
         * partially closed. */
        mark_targets_observed(mag, w, outcome.receipt_sha);

        Goal* g = find_goal(state, w.goal_id);
        if (g == nullptr) return;

        /* A real receipt is a real state change: a parked goal may make
         * progress again and must be re-examined. A retired goal is terminal
         * and is never unparked. */
        if (g->state != GoalState::Retired) {
            g->parked = false;
            g->park_reason.clear();
        }

        bool any = false;
        bool all_sealed = true;
        for (const WorkItem& q : state.queue) {
            if (q.goal_id != g->id) continue;
            any = true;
            if (q.state != WorkState::Sealed) {
                all_sealed = false;
                break;
            }
        }

        if (g->state != GoalState::Retired && any && all_sealed) {
            const bool prerequisite_open =
                !g->prerequisite_goal_id.empty() && !g->prerequisite_done;
            if (prerequisite_open) {
                /* The goal's own work is complete, but its prerequisite has
                 * not reported yet: wait instead of retiring it early. */
                g->parked = true;
                g->park_reason = "prerequisite-pending:" + g->prerequisite_goal_id;
            } else {
                g->state = GoalState::Retired;
                g->retire_reason = "sealed receipt=" + outcome.receipt_sha;
                g->receipt_sha = outcome.receipt_sha;
                g->parked = true;
                g->park_reason = "sealed";
            }
        }
        return;
    }

    std::string reason = outcome.reason.empty() ? "NODATA:no-reason" : outcome.reason;
    if (outcome.sealed && !has_receipt) reason = "RED:sealed-without-receipt";
    w.state = WorkState::FailedNodata;
    w.last_reason = reason;
    const std::string fc = failure_class(reason);
    if (w.last_failure_class == fc) {
        ++w.repeated_failures;
    } else {
        w.last_failure_class = fc;
        w.repeated_failures = 1;
    }
    state.failure_counts[fc] += 1;
    return;
}
}

/* Internal release-plan helpers defined with the planning engine below. */
namespace {
PlanItem* find_plan_item(ReleasePlan& plan, const WorkItem& w);
bool plan_all_terminal(const ReleasePlan& plan);
bool work_matches_item(const PlanItem& it, const WorkItem& w);

/* Park a goal while honouring the parked-goal bound. Reaching the bound is a
 * typed NODATA recorded in the goal's reason and in the notes, never silence. */
void park_bounded(WorldState& state, Goal& g, const std::string& reason,
                  std::vector<std::string>* notes) {
    uint32_t parked = 0;
    for (const Goal& other : state.goals) {
        if (other.id == g.id) continue;
        if (other.parked && other.state != GoalState::Retired) ++parked;
    }
    const uint32_t cap = state.max_parked_goals;
    g.parked = true;
    if (cap != 0 && parked >= cap) {
        g.park_reason =
            "NODATA:parked-goals-truncated@" + std::to_string(cap) + ":" + reason;
        if (notes != nullptr) notes->push_back("NODATA:parked-goals-truncated:" + g.id);
    } else {
        g.park_reason = reason;
    }
}

/* Resolves every prerequisite chain one step:
 *   - a sealed prerequisite work item attaches its receipt to the parent,
 *     unparks it and resets the blocked work so it can run again;
 *   - a prerequisite whose work is terminally failed parks the parent with the
 *     exact reason (the parent is never silently dropped);
 *   - when the chain is already at the depth bound, the parent is retired with
 *     that evidence instead of parking forever. */
void reconcile_prerequisites(WorldState& state, std::vector<std::string>* notes) {
    const uint32_t threshold =
        state.blocker_threshold == 0 ? 2u : state.blocker_threshold;
    for (Goal& child : state.goals) {
        if (child.prerequisite_of.empty()) continue;
        if (child.state == GoalState::Retired) continue;
        Goal* parent = find_goal(state, child.prerequisite_of);
        if (parent == nullptr) continue;

        bool sealed = false;
        bool any_pending = false;
        const WorkItem* failed = nullptr;
        std::string receipt;
        for (const WorkItem& w : state.queue) {
            if (w.goal_id != child.id) continue;
            if (w.state == WorkState::Sealed) {
                sealed = true;
                receipt = w.last_reason;
            } else if (w.state == WorkState::Pending || w.state == WorkState::Running) {
                any_pending = true;
            } else if (failed == nullptr) {
                failed = &w;
            }
        }

        if (sealed) {
            parent->prerequisite_ok = true;
            parent->prerequisite_done = true;
            parent->prerequisite_result = "sealed:" + receipt;
            parent->prerequisite_goal_id.clear();
            parent->parked = false;
            parent->park_reason.clear();
            for (WorkItem& w : state.queue) {
                if (w.goal_id != parent->id) continue;
                if (w.state != WorkState::FailedNodata) continue;
                w.state = WorkState::Pending;
                w.repeated_failures = 0;
                w.last_failure_class.clear();
            }
            child.state = GoalState::Retired;
            child.retire_reason = "prerequisite-succeeded:" + receipt;
            child.parked = true;
            child.park_reason = child.retire_reason;
            notes->push_back("prerequisite:resumed:" + parent->id + ":" + child.id);
            continue;
        }

        const bool terminal_failure =
            failed != nullptr &&
            (failed->state == WorkState::Escalated ||
             failed->state == WorkState::Abandoned ||
             failed->repeated_failures >= threshold);
        if (!any_pending && terminal_failure) {
            const std::string reason = failed->last_reason.empty()
                                           ? std::string("NODATA:prerequisite-failed")
                                           : failed->last_reason;
            parent->prerequisite_ok = false;
            parent->prerequisite_done = true;
            parent->prerequisite_result = reason;
            child.state = GoalState::Retired;
            child.retire_reason = "prerequisite-failed:" + reason;
            child.parked = true;
            child.park_reason = child.retire_reason;
            if (parent->prerequisite_depth >= state.max_prerequisite_depth) {
                parent->state = GoalState::Retired;
                parent->retire_reason = "unachievable-as-written:" + reason +
                                        ":prerequisite-depth=" +
                                        std::to_string(parent->prerequisite_depth);
                parent->parked = true;
                parent->park_reason = parent->retire_reason;
                notes->push_back("retired-unachievable:" + parent->id + ":" + reason);
            } else {
                park_bounded(state, *parent, "prerequisite-failed:" + reason, notes);
                notes->push_back("prerequisite:failed:" + parent->id + ":" + reason);
            }
        }
    }
}
} // namespace

/* Turns a gate rejection into the concrete next instruction for the model.
 * This is the dynamic steering half of a refusal: the typed reason says what
 * failed, the directive says what to change. Empty when the reason carries no
 * actionable class (the raw reason is still preserved by the caller). */
std::string repair_directive_for_reason(const std::string& reason) {
    const auto has = [&reason](const char* key) {
        return reason.find(key) != std::string::npos;
    };
    const auto has_ci = [&reason](std::string_view needle) {
        std::string lower;
        lower.reserve(reason.size());
        for (char c : reason) {
            lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
        }
        std::string n(needle);
        for (char& c : n) {
            c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        }
        return lower.find(n) != std::string::npos;
    };
    /* The refusal policy is the single classifier/action authority. This
     * function turns its structured decision into operator/model steering. */
    const cyber::seal::SealRepairDirective directive =
        cyber::seal::directive_for_reason(reason, /*real_definition=*/true);

    if (has_ci("SABOTAGE_BLOCK") || has_ci("FORTRESS_SABOTAGE")) {
        if (has("V10")) {
            return "keep the public ABI identical: do not change extern \"C\" declarations "
                   "or exported signatures";
        }
        if (has("V11")) {
            return "remove the hallucinated or typosquatted dependency; use an existing "
                   "project or a standard header";
        }
        if (has("V29")) return "write only under the work root; no path may escape it";
        if (has("V4")) return "open with O_NOFOLLOW instead of access/stat followed by open";
        if (has("V26") || has("V28")) return "bound the loop/process spawn; no unbounded work";
        return "read the fortress finding, remove the flagged pattern, and preserve every "
               "safety assertion";
    }
    if (has_ci("unmeasurable")) {
        return "make the metric axis measurable (or pick a measured axis); the oracle "
               "cannot observe the refused claim";
    }
    if (has_ci("rss") || has_ci("peak_rss")) {
        return "avoid extra allocations and reuse buffers; the memory axis regressed";
    }
    if (has_ci("replay")) {
        return "keep the receipt chain contiguous; do not rewrite prior receipts";
    }
    if (has_ci("abi")) {
        return "restore the ABI-visible signature and exported symbol set";
    }

    using cyber::seal::SealRepairAction;
    switch (directive.action) {
        case SealRepairAction::RetargetSymbol:
            if (directive.failure_class == "oracle" &&
                directive.detail.find("measurement-gap") != std::string::npos) {
                return "make the metric axis measurable (or pick a measured axis); the "
                       "oracle cannot observe the refused claim";
            }
            return "retarget to a drivable signature (scalars, std::string, enum) or add a "
                   "covering test that references the symbol";
        case SealRepairAction::RepairSplice:
            return "repair the splice: keep the target signature fixed and supply a valid "
                   "body diff that compiles against the existing declarations";
        case SealRepairAction::RequestNewSynthesis:
            if (directive.failure_class == "mutation") {
                return "add assertions that exercise the changed branches; surviving mutants "
                       "mean the tests do not observe the change";
            }
            if (directive.failure_class == "compile") {
                return "fix the compile/ABI error before another seal attempt; preserve "
                       "the public signature and change only the faulty body";
            }
            return "request a genuinely new synthesis; the previous edit did not change or "
                   "repair the judged behavior";
        case SealRepairAction::NarrowDiff:
            return "the oracle never executes the changed lines or the change did not "
                   "materialize: narrow the diff to an exercised path or extend the covering "
                   "test so the new branch is reached";
        case SealRepairAction::RefreshOracle:
            return "the oracle never executes the changed lines: put the change on an "
                   "exercised path or extend the covering test so the new branch is reached";
        case SealRepairAction::NewAxis:
            return "make the change measurably better on the target axis, not merely different";
        case SealRepairAction::MoreSamples:
            return "the TOST comparison is underpowered: collect more paired samples "
                   "before claiming non-inferiority";
        case SealRepairAction::ReclassifyGoal:
            return "this goal is on the wrong axis or kind for the observed effect: "
                   "reclassify the goal or pre-register a matched control";
        case SealRepairAction::TransportRetry:
            return "transient provider/control refusal: keep the bar and retry when the "
                   "gate or transport is available; no attempt was consumed";
        case SealRepairAction::Stop:
            if (directive.failure_class == "rights") {
                return "hard stop: rights/quarantine/sandbox constraint forbids this work; "
                       "do not retry — choose an allowed target";
            }
            if (directive.failure_class == "integrity") {
                return "hard stop: integrity/fortress/receipt check failed; repair the "
                       "finding or receipt before any retry";
            }
            if (directive.failure_class == "authority") {
                return "hard stop: authority/signature refusal; obtain the required signed "
                       "authorization before retrying";
            }
            if (directive.failure_class == "control") {
                return "wait for the viability/control gate to clear and reduce WIP or "
                       "narrow the scope before retrying";
            }
            if (directive.failure_class == "budget") {
                return "the loop/budget is exhausted: narrow the target or split the work "
                       "instead of retrying the same attempt";
            }
            if (directive.failure_class == "unknown") {
                /* Preserve the contract that an unclassified reason yields no made-up
                 * steering directive; the raw typed reason is still recorded. */
                return {};
            }
            return "inspect the typed refusal before retrying; do not repeat the same "
                   "action on the same target";
        case SealRepairAction::Count:
            break;
    }
    return {};
}

namespace {

std::string plan_digest_body_json(const ReleasePlan& plan);

/* Resolve a target path against the opt-in validation root. A relative path
 * is rooted at `root`; an absolute path is used as-is. Existence is a regular
 * file check, never a directory or dangling symlink. */
bool target_file_is_regular_under(const std::string& root, const std::string& rel) {
    if (rel.empty()) return false;
    std::error_code ec;
    std::filesystem::path p(rel);
    if (p.is_relative()) p = std::filesystem::path(root) / p;
    return std::filesystem::is_regular_file(p, ec) && !ec;
}

bool target_file_size_at_most(const std::string& root, const std::string& rel,
                              std::uintmax_t cap) {
    if (rel.empty()) return false;
    std::error_code ec;
    std::filesystem::path p(rel);
    if (p.is_relative()) p = std::filesystem::path(root) / p;
    if (!std::filesystem::is_regular_file(p, ec) || ec) return false;
    const std::uintmax_t size = std::filesystem::file_size(p, ec);
    return !ec && size <= cap;
}

bool validation_target_exists(const std::string& validation_root,
                              const std::string& fallback_root,
                              const std::string& rel) {
    if (!validation_root.empty()) return target_file_is_regular_under(validation_root, rel);
    if (rel.empty()) return false;
    std::error_code ec;
    std::filesystem::path p(rel);
    if (p.is_relative()) p = std::filesystem::path(fallback_root) / p;
    return std::filesystem::exists(p, ec) && !ec;
}

/* Exclude plan items whose non-empty target file does not exist as a regular
 * file under `root`. The exclusion is typed and the plan stays valid: removed
 * items never leave dangling dependency ids behind, and the digest is updated. */
void exclude_missing_target_plan_items(ReleasePlan& plan, const std::string& root) {
    if (root.empty()) return;
    std::set<std::string> removed;
    std::vector<PlanItem> kept;
    kept.reserve(plan.items.size());
    for (PlanItem& it : plan.items) {
        if (!it.target_file.empty() &&
            !target_file_is_regular_under(root, it.target_file)) {
            plan.exclusions.push_back("excluded:NODATA:target-file-missing:" + it.id);
            plan.excluded_items.push_back(it);
            removed.insert(it.id);
            continue;
        }
        kept.push_back(std::move(it));
    }
    if (removed.empty()) {
        plan.items = std::move(kept);
        return;
    }
    for (PlanItem& it : kept) {
        std::vector<std::string> deps;
        for (const std::string& dep : it.depends_on) {
            if (!removed.contains(dep)) deps.push_back(dep);
        }
        it.depends_on = std::move(deps);
    }
    plan.items = std::move(kept);
    plan.plan_sha256 = cyber::core::sha256_hex(plan_digest_body_json(plan));
}

/* Single-line bounded reason for journal lines. Newlines are folded to spaces
 * and the result is capped; no prompt text or secret is ever copied. */
std::string bounded_journal_text(const std::string& in, std::size_t cap) {
    std::string out;
    out.reserve(std::min(in.size(), cap));
    bool last_space = false;
    for (char c : in) {
        if (out.size() >= cap) break;
        char ch = c;
        if (ch == '\n' || ch == '\r' || ch == '\t') ch = ' ';
        if (ch == ' ') {
            if (last_space) continue;
            last_space = true;
        } else {
            last_space = false;
        }
        out.push_back(ch);
    }
    const std::string marker = "...[truncated]";
    if (in.size() > cap && cap >= marker.size()) {
        if (out.size() > cap - marker.size()) out.resize(cap - marker.size());
        out += marker;
    } else if (out.size() > cap) {
        out.resize(cap);
    }
    return out;
}

/* W7 cross-session sync + ArchitectureLedgerBridge.  Declared here and
 * defined after GoalStore (they use its SQL helpers). */
struct LedgerBridgeStats {
    std::size_t examined = 0;
    std::size_t promoted = 0;
    std::size_t dispatched = 0;
    std::size_t sealed = 0;
    std::size_t refused = 0;
    std::size_t already = 0;
    std::vector<std::string> notes;
};

struct W7Stats {
    bool absorbed = false;
    std::size_t published = 0;
    std::size_t conflicts = 0;
    std::size_t gaps = 0;
    std::size_t routed = 0;
    std::string gaps_sha;
    std::vector<std::string> notes;
};

/* The .cyber directory is derived from the first configured durable source
 * and the repo root from it when the directory is named .cyber.  Empty when no
 * source is configured. */
std::string cyber_dir_from_context(const ContextSourceConfig& cfg, std::string* repo_root);

LedgerBridgeStats drain_architecture_ledger(WorldState& state, const MacroArchGraph* mag,
                                            const std::string& ledger_db,
                                            const std::string& repo_root);

W7Stats run_w7_sync(const ContextSourceConfig& cfg, const std::string& cyber_dir,
                    const std::string& repo_root, WorldState& state);

} // namespace

MetaDecision MetaOrchestrator::run_once(WorldState& state, const CycleRunner& runner,
                                        const UpgradeEvidence& upgrade_evidence,
                                        const MacroArchGraph* mag,
                                        uint64_t context_token_budget,
                                        const std::vector<cyber::invent::Seed>* ideation_seeds,
                                        const std::vector<std::string>* ideation_plan_signatures,
                                        const DiscoveryRequest* discovery) {
    const auto join_ids = [](const std::vector<std::string>& ids) {
        std::string s;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (i != 0) s.push_back(',');
            s += ids[i];
        }
        return s;
    };
    /* Parking is recorded with the typed reason so a consumer can tell a
     * tooling-less goal from an exhausted one. */
    const auto join_parked = [&state](const std::vector<std::string>& ids) {
        std::string s;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (i != 0) s.push_back(',');
            s += ids[i];
            const Goal* g = find_goal(state, ids[i]);
            if (g != nullptr && g->park_reason == "NODATA:no-tooling") {
                s += ":NODATA:no-tooling";
            }
        }
        return s;
    };
    /* Plan-item provenance is append-only: a dial must not erase the
     * derivation or exclusion that produced the item. */
    const auto append_reason = [](std::string& dst, const std::string& add) {
        if (!dst.empty()) dst += ';';
        dst += add;
    };

    /* This cycle's receipts, tallied for the homeostatic step at the end:
     * attempted work units and how many did not close with a receipt. */
    std::size_t homeostasis_attempts = 0;
    std::size_t homeostasis_failures = 0;

    /* Apply the persistent model-escalation queue first: a pending/claimed
     * entry restores its model override (and, after a restart or catalog
     * promotion, requeues the work under the better model). */
    {
        const std::vector<std::string> escalation_notes = apply_model_escalations(state);
        if (!escalation_notes.empty()) {
            state.release_plan.reset();
        }
    }

    /* Prerequisite chain: attach a completed prerequisite's receipt to its
     * parent (or park/retire it on failure) before anything is planned. */
    {
        std::vector<std::string> prerequisite_notes;
        reconcile_prerequisites(state, &prerequisite_notes);
        for (const std::string& note : prerequisite_notes) {
            append_ledger_line("\"prerequisite\":\"" + json_escape(note) + "\"");
        }
    }

    /* W7 cross-session sync + ArchitectureLedgerBridge: absorb the shared bus
     * into universal memory, publish terminal outcomes, scan native gaps
     * incrementally, and promote validated architecture-ledger proposals into
     * the goal set BEFORE planning.  Both hooks are no-ops without context
     * sources (and the bridge is a no-op without a ledger file), so the pure
     * policy path is unchanged. */
    if (context_sources_set_) {
        std::string repo_root;
        const std::string cyber_dir = cyber_dir_from_context(context_sources_, &repo_root);
        if (!cyber_dir.empty()) {
            try {
                const W7Stats w7 = run_w7_sync(context_sources_, cyber_dir, repo_root, state);
                if (w7.absorbed || w7.published != 0 || w7.gaps != 0 || w7.routed != 0 ||
                    w7.conflicts != 0 || !w7.notes.empty()) {
                    std::string line = "w7:absorb=" + std::to_string(w7.absorbed ? 1 : 0) +
                                       ":published=" + std::to_string(w7.published) +
                                       ":conflicts=" + std::to_string(w7.conflicts) +
                                       ":gaps=" + std::to_string(w7.gaps) +
                                       ":routed=" + std::to_string(w7.routed) +
                                       (w7.gaps_sha.empty() ? std::string()
                                                            : ":gap_sha=" + w7.gaps_sha.substr(0, 16));
                    for (const std::string& n : w7.notes) line += ":" + n;
                    append_ledger_line("\"w7\":\"" + json_escape(line) + "\"");
                }
            } catch (const std::exception& ex) {
                append_ledger_line("\"w7\":\"NODATA:w7-exception:" +
                                   json_escape(ex.what()) + "\"");
            }
            try {
                const LedgerBridgeStats br = drain_architecture_ledger(
                    state, mag, cyber_dir + "/architecture_ledger.db", repo_root);
                if (br.examined != 0 || !br.notes.empty()) {
                    std::string line = "examined=" + std::to_string(br.examined) +
                                       ":promoted=" + std::to_string(br.promoted) +
                                       ":dispatched=" + std::to_string(br.dispatched) +
                                       ":sealed=" + std::to_string(br.sealed) +
                                       ":refused=" + std::to_string(br.refused) +
                                       ":already=" + std::to_string(br.already);
                    for (const std::string& n : br.notes) line += ":" + n;
                    append_ledger_line("\"architecture_bridge\":\"" + json_escape(line) + "\"");
                }
            } catch (const std::exception& ex) {
                append_ledger_line("\"architecture_bridge\":\"NODATA:bridge-exception:" +
                                   json_escape(ex.what()) + "\"");
            }
        }
    }

    /* Deep engineering design for every active goal, independent of the
     * action this cycle takes (Dispatch/Amendment/Dispatch etc., not only
     * Replan). Cached per goal signature; records a design_plan ledger entry. */
    (void)synthesize_goal_design_plans(state);

    /* Oracle-ranked target selection. Only goals that declare candidate
     * symbols pay for a resolution; the ranking is recorded in the ledger and
     * a better non-NoOracle target replaces a NoOracle one - unless the goal
     * statement names a symbol, which is authoritative and is never
     * substituted (an unresolvable named target parks the goal instead).
     * Resolutions are cached per (file, symbol, source sha): a second cycle
     * over an unchanged source reuses the tier/reason instead of re-resolving
     * it. */
    const OracleResolutionCacheStats cache_before = oracle_cache_.stats();
    /* Bound first-cycle oracle work: ranking every goal across two large repos
     * synchronously before any dispatch starved the actual R&D loop. Four new
     * resolver probes per cycle (cache hits are free and do not count) keep
     * startup bounded while progressively ranking the full goal set. */
    constexpr uint64_t kMaxNewOracleResolutionsPerCycle = 4;
    uint64_t new_oracle_resolutions = 0;
    for (Goal& goal : state.goals) {
        /* A statement that names its symbol is checked even when candidate
         * derivation failed: the named target is still authoritative. */
        if (goal.state == GoalState::Retired ||
            (goal.candidate_symbols.empty() && statement_target_symbol(goal).empty())) {
            continue;
        }
        const OracleResolutionCacheStats goal_cache_before = oracle_cache_.stats();
        const TargetChoice choice = rank_goal_targets(goal, oracle_options_, &oracle_cache_);
        const OracleResolutionCacheStats goal_cache_after = oracle_cache_.stats();
        new_oracle_resolutions += goal_cache_after.misses - goal_cache_before.misses;
        std::string ranking =
            "goal=" + goal.id + ":selected=" +
            (choice.chosen ? choice.symbol : std::string("NODATA")) + ":";
        for (std::size_t i = 0; i < choice.ranking.size(); ++i) {
            if (i != 0) ranking += ',';
            ranking += std::string(oracle_tier_name(choice.ranking[i].tier)) + ":" +
                       choice.ranking[i].symbol;
        }
        if (choice.ranking_prefix) {
            ranking += ":prefix:stopped-at-first-resolvable";
        }
        /* Definability refusals are part of the receipt: a candidate that was
         * dropped before ranking must be visible in the ledger, not just in
         * the (transient) TargetChoice. */
        if (choice.reason.find("candidate-not-a-function") != std::string::npos) {
            ranking += ":reason=" + choice.reason;
        }
        if (!choice.chosen &&
            choice.reason.rfind("NODATA:statement-target-unresolvable:", 0) == 0) {
            /* The statement names the target and it cannot resolve. Keep the
             * named symbol on the goal and its work, then park with the typed
             * reason: never substitute the ranked winner for the intent. */
            const std::string named = choice.symbol;
            if (!named.empty() && goal.target_symbol != named) {
                const std::string previous = goal.target_symbol;
                goal.target_symbol = named;
                for (WorkItem& w : state.queue) {
                    if (w.goal_id == goal.id && w.target_symbol == previous) {
                        w.target_symbol = named;
                    }
                }
                ranking += ":kept-statement-target=" + named;
            }
            park_bounded(state, goal, choice.reason, nullptr);
            ranking += ":parked=" + choice.reason;
        } else if (choice.chosen && choice.symbol != goal.target_symbol) {
            const std::string previous = goal.target_symbol;
            goal.target_symbol = choice.symbol;
            for (WorkItem& w : state.queue) {
                if (w.goal_id == goal.id && w.target_symbol == previous) {
                    w.target_symbol = choice.symbol;
                }
            }
            ranking += ":retargeted=" + previous + "->" + choice.symbol;
        }
        append_ledger_line("\"target_ranking\":\"" + json_escape(ranking) + "\"");
        if (new_oracle_resolutions >= kMaxNewOracleResolutionsPerCycle) break;
    }
    {
        const OracleResolutionCacheStats after = oracle_cache_.stats();
        const uint64_t hits = after.hits - cache_before.hits;
        const uint64_t misses = after.misses - cache_before.misses;
        if (hits + misses != 0) {
            append_ledger_line("\"oracle_cache\":\"hits=" + std::to_string(hits) +
                               ":misses=" + std::to_string(misses) +
                               ":invalidations=" +
                               std::to_string(after.invalidations -
                                              cache_before.invalidations) +
                               ":entries=" + std::to_string(after.entries) + "\"");
        }
    }

    /* Conductor-mode self-generation: bounded campaign ideation and MAG gap
     * mining run on a fixed cadence BEFORE the release plan is compiled so new
     * goals join this cycle's plan. Both paths obey the same target-validation
     * root, duplicate-signature checks and amendment invariants as any other
     * goal source. */
    if (conductor_enabled_ && (state.cycles_used % 4 == 0)) {
        if (mag != nullptr) {
            std::vector<std::string> mining_notes;
            const std::vector<std::string> mined =
                mine_goals_from_mag(state, *mag, &mining_notes);
            std::string line = "created=" + join_ids(mined);
            if (mined.empty()) line += "NODATA:no-mag-goal-created";
            std::size_t noted = 0;
            for (const std::string& note : mining_notes) {
                if (noted >= 8) break;
                line += ";" + note;
                ++noted;
            }
            if (mining_notes.size() > noted) {
                line += ";NODATA:notes-truncated:" +
                        std::to_string(mining_notes.size() - noted);
            }
            append_ledger_line("\"mag_goal_mining\":\"" +
                               json_escape(bounded_journal_text(line, 1024)) + "\"");
            if (!mined.empty()) state.release_plan.reset();
        }
        if (ideation_seeds != nullptr && !ideation_seeds->empty()) {
            std::vector<cyber::invent::Seed> seeds = *ideation_seeds;
            std::sort(seeds.begin(), seeds.end(),
                      [](const cyber::invent::Seed& a, const cyber::invent::Seed& b) {
                          return a.id < b.id;
                      });
            seeds.erase(std::unique(seeds.begin(), seeds.end(),
                                    [](const cyber::invent::Seed& a,
                                       const cyber::invent::Seed& b) {
                                        return a.id == b.id;
                                    }),
                        seeds.end());
            const std::size_t invent_budget =
                ideation_seed_budget(context_token_budget);
            std::string budget_receipt = cap_ideation_seeds(&seeds, invent_budget);
            const std::size_t seed_count = seeds.size();
            std::size_t candidate_count = 0;
            std::vector<std::string> applied;
            std::string ideation_state;
            if (seeds.empty()) {
                ideation_state = "NODATA:no-ideation-seeds";
            } else {
                const std::vector<std::string> empty_sigs;
                const std::vector<std::string>& sigs =
                    ideation_plan_signatures != nullptr ? *ideation_plan_signatures
                                                        : empty_sigs;
                std::string invent_nodata;
                const std::vector<cyber::invent::Candidate> candidates =
                    cyber::invent::invent(seeds, sigs, invent_budget, &invent_nodata);
                candidate_count = candidates.size();
                const cyber::invent::ArchitectureDelta delta =
                    cyber::invent::unify(candidates);
                if (delta.items.empty()) {
                    ideation_state = invent_nodata.empty()
                                         ? std::string("NODATA:no-ideation-candidates")
                                         : invent_nodata;
                } else {
                    std::string applied_note;
                    applied = apply_ideation_delta(state, delta, &applied_note);
                    ideation_state = applied_note;
                    if (applied.empty() &&
                        ideation_state.find("ideated_skip=") == std::string::npos) {
                        if (!ideation_state.empty()) ideation_state += ' ';
                        ideation_state += "NODATA:no-ideation-applied";
                    }
                }
            }
            if (!budget_receipt.empty()) {
                if (!ideation_state.empty()) ideation_state += ' ';
                ideation_state += budget_receipt;
            }
            std::string line = "seeds=" + std::to_string(seed_count) +
                               ":candidates=" + std::to_string(candidate_count) +
                               ":applied=" + join_ids(applied);
            if (!ideation_state.empty()) line += ":" + ideation_state;
            append_ledger_line("\"campaign_ideation\":\"" +
                               json_escape(bounded_journal_text(line, 1024)) + "\"");
            if (!applied.empty()) state.release_plan.reset();
        }
    }

    /* Goal self-amendment: audit the set and apply the conservative repairs
     * (retool, retire-stale) before planning, so the plan sees the amended
     * goals. Every proposal still passes through apply_amendment's invariant
     * gate, which records it in the ledger. Ideation (add/retarget/reword)
     * stays available through generate_amendments/the source seam. */
    std::vector<std::string> amended;
    try {
        for (const GoalAmendment& amendment :
             generate_amendments(state, mag, ".", 3)) {
            if (amendment.action != "retool" && amendment.action != "retire") continue;
            std::string why;
            if (apply_amendment(state, amendment, &why)) {
                amended.push_back(amendment.goal_id + ":" + amendment.action);
            }
        }
    } catch (const std::exception&) {
        /* An audit failure must never kill a cycle. */
        amended.clear();
    }

    /* Plan-first: compile and validate the release plan before anything is
     * dispatched. Nothing dispatches while the plan is invalid. The plan is
     * kept across cycles so per-item dial progress survives; it is recompiled
     * when it is missing, invalid, or fully settled (a new version starts). */
    ReleasePlan* plan = nullptr;
    bool plan_ready = false;
    if (!state.goals.empty()) {
        bool all_settled = true;
        bool any_settled = false;
        if (state.release_plan.has_value()) {
            for (const PlanItem& it : state.release_plan->items) {
                if (it.state == "passed" || it.state == "retired") {
                    any_settled = true;
                } else {
                    all_settled = false;
                }
            }
        }
        /* An excluded item whose goal or work has since gained tooling must be
         * replanned, not left excluded forever. */
        bool excluded_now_plannable = false;
        if (state.release_plan.has_value()) {
            for (const PlanItem& ex : state.release_plan->excluded_items) {
                bool tooling = false;
                if (const Goal* g = find_goal(state, ex.goal_id)) {
                    tooling = !g->compile_cmd.empty() || !g->test_cmd.empty() ||
                              !g->bench_cmd.empty();
                }
                for (const WorkItem& w : state.queue) {
                    if (tooling) break;
                    if (!work_matches_item(ex, w)) continue;
                    tooling = !w.compile_cmd.empty() || !w.test_cmd.empty() ||
                              !w.bench_cmd.empty();
                }
                if (tooling) {
                    excluded_now_plannable = true;
                    break;
                }
            }
        }
        const bool need_plan = !state.release_plan.has_value() ||
                               !state.release_plan->validated ||
                               excluded_now_plannable ||
                               (all_settled && any_settled) ||
                               (state.release_plan->items.empty() &&
                                state.release_plan->exclusions.empty());
        if (need_plan) {
            state.release_plan = compile_release_plan(state, mag, 128);
            exclude_missing_target_plan_items(*state.release_plan,
                                              target_validation_root_);
            std::string why;
            state.release_plan->validated =
                validate_release_plan(state, *state.release_plan, &why);
            state.release_plan->validation_findings.clear();
            if (!state.release_plan->validated) {
                state.release_plan->validation_findings.push_back(
                    why.empty() ? std::string("NODATA:invalid") : why);
            }
        }
        plan = &*state.release_plan;
        plan_ready = plan->validated;

        /* Make derived tooling effective: select_head refuses a goal with no
         * tooling, so a derived command is written to the goal and to its
         * matching queue work (only where a field is empty). */
        for (const PlanItem& it : plan->items) {
            if (it.last_reason.find("derived-tooling:") == std::string::npos) continue;
            if (Goal* g = find_goal(state, it.goal_id)) {
                if (g->compile_cmd.empty()) g->compile_cmd = it.compile_cmd;
                if (g->test_cmd.empty()) g->test_cmd = it.test_cmd;
                if (g->bench_cmd.empty()) g->bench_cmd = it.bench_cmd;
            }
            for (WorkItem& w : state.queue) {
                if (!work_matches_item(it, w)) continue;
                if (w.compile_cmd.empty()) w.compile_cmd = it.compile_cmd;
                if (w.test_cmd.empty()) w.test_cmd = it.test_cmd;
                if (w.bench_cmd.empty()) w.bench_cmd = it.bench_cmd;
            }
        }
    }

    /* Discovery: when the caller attached a measurable workload (or a
     * prebuilt report), run the bounded loop and feed its ranked hypotheses
     * into this cycle's plan candidates. No measurement is a typed absence,
     * never a silent skip. */
    std::vector<std::string> discovery_ids;
    std::string discovery_note;
    std::optional<GoalRevision> discovery_revision;
    if (discovery != nullptr) {
        DiscoveryResult dr = discover(*discovery);
        if (dr.measured) {
            for (const DiscoveryHypothesis& h : dr.hypotheses) {
                discovery_ids.push_back(h.id + ":" + h.kind);
            }
            discovery_note = "discovery=measured:" + dr.bottleneck_class +
                             ":hypotheses=" + std::to_string(discovery_ids.size());
            if (!dr.winner_id.empty()) {
                discovery_note += ":winner=" + dr.winner_id;
            } else if (!dr.selection_nodata.empty()) {
                discovery_note += ":NODATA:" + dr.selection_nodata;
            }
            if (dr.revision.has_value()) discovery_revision = dr.revision;
        } else {
            discovery_note = dr.bottleneck_nodata.empty()
                                 ? std::string("NODATA:bottleneck-unmeasurable")
                                 : "NODATA:bottleneck-unmeasurable:" + dr.bottleneck_nodata;
        }
    }

    /* Planning context: every configured durable source is consulted and its
     * provenance-tagged ids ride on the decision into the ledger. */
    const bool any_context_source =
        !context_sources_.project_memory_dir.empty() ||
        !context_sources_.session_bus_db.empty() ||
        !context_sources_.universal_memory_db.empty() ||
        !context_sources_.workspace_db.empty();
    const auto attach_planning_context = [&](MetaDecision& d) {
        if (!context_sources_set_ || !any_context_source || state.goals.empty()) return;
        const Goal* goal = nullptr;
        for (const WorkItem& w : state.queue) {
            if (w.id != d.work_id) continue;
            goal = find_goal(state, w.goal_id);
            break;
        }
        if (goal == nullptr) {
            for (const Goal& g : state.goals) {
                if (g.state != GoalState::Retired && !g.parked) {
                    goal = &g;
                    break;
                }
            }
        }
        if (goal == nullptr) goal = &state.goals.front();
        const ContextAssembly ctx = assemble_context(*goal);
        for (const std::string& id : ctx.ids()) d.context_ids.push_back(id);
        for (const ContextEntry& e : ctx.entries) d.context_entries.push_back(e);
        d.context_tokens_used = ctx.tokens_used;
        for (const std::string& n : ctx.nodata) d.reason += " " + n;
    };

    /* Conductor DAG substrate: when enabled, the release plan is executed as
     * session-per-node work instead of the single-item dispatch switch.  The
     * phased pipeline is only the Pipeline node kind; audits, retools and
     * oracle dials are separate nodes with their own durable sessions.  State
     * mutations are serialized; the DAG still bounds and schedules the work. */
    if (conductor_enabled_ && plan != nullptr && !plan->items.empty()) {
        std::mutex state_mu;
        std::vector<std::string> truncation;
        std::size_t conductor_runner_attempts = 0;
        std::size_t conductor_runner_failures = 0;
        /* The DAG bound is sized from the plan when the caller asked for it,
         * so a >64-node plan is not silently clipped at the old default. */
        ConductorDagLimits conductor_limits = conductor_limits_;
        if (conductor_limits.derive_max_nodes) {
            conductor_limits.max_nodes = conductor_node_limit(*plan, conductor_limits);
        }
        /* Wave limiting: cap this run_once to min(effective limit, wave_nodes)
         * so a large plan executes in bounded waves instead of one blocking
         * DAG. Completed plan items are skipped so the next wave continues
         * with the remaining work rather than replaying passed nodes. */
        std::size_t wave_cap = 0;
        ReleasePlan wave_plan = *plan;
        if (conductor_limits.wave_nodes > 0) {
            const std::size_t effective_limit =
                conductor_limits.max_nodes == 0
                    ? conductor_node_limit(*plan, conductor_limits)
                    : conductor_limits.max_nodes;
            wave_cap = std::min(effective_limit, conductor_limits.wave_nodes);
            conductor_limits.max_nodes = wave_cap;

            std::set<std::string> settled;
            std::set<std::string> blocked;
            std::set<std::string> present;
            for (const PlanItem& it : plan->items) {
                present.insert(it.id);
                if (it.state == "passed" || it.state == "retired") {
                    settled.insert(it.id);
                } else if (it.state == "blocked") {
                    blocked.insert(it.id);
                }
            }
            std::vector<const PlanItem*> remaining;
            for (const PlanItem& it : plan->items) {
                if (settled.contains(it.id) || blocked.contains(it.id)) continue;
                remaining.push_back(&it);
            }
            /* A dependency is satisfied for wave admission only when it is
             * absent from the plan or already settled (passed/retired). A
             * blocked dependency is present and unsettled: unavailable. */
            const auto dep_satisfied = [&](const std::string& dep) {
                return !present.contains(dep) || settled.contains(dep);
            };
            std::vector<const PlanItem*> ready;
            for (const PlanItem* it : remaining) {
                bool all_ok = true;
                for (const std::string& dep : it->depends_on) {
                    if (!dep_satisfied(dep)) {
                        all_ok = false;
                        break;
                    }
                }
                if (all_ok) ready.push_back(it);
            }
            /* No ready root: deterministic fallback in plan order. */
            std::vector<const PlanItem*> pool =
                !ready.empty() ? ready : remaining;

            const auto module_of = [](const std::string& file) {
                if (file.empty()) return std::string{};
                const std::size_t slash = file.find_last_of('/');
                if (slash == std::string::npos) return std::string(".");
                return file.substr(0, slash);
            };
            const auto is_easy = [&](const PlanItem& it) {
                if (it.target_file.empty() || it.target_symbol.empty() ||
                    it.test_cmd.empty()) {
                    return false;
                }
                if (!target_validation_root_.empty()) {
                    return target_file_size_at_most(target_validation_root_,
                                                     it.target_file, 64u * 1024u);
                }
                return true;
            };
            struct WaveCandidate {
                const PlanItem* item = nullptr;
                double          score = 0.0;
                std::string     module;
                std::string     plan_key;
                bool            easy = false;
            };
            std::vector<WaveCandidate> candidates;
            candidates.reserve(pool.size());
            for (const PlanItem* it : pool) {
                int heuristic = 0;
                const WorkItem* match = nullptr;
                int repeat_penalty = 0;
                std::string fail_cls;
                for (const WorkItem& w : state.queue) {
                    if (!work_matches_item(*it, w)) continue;
                    if (match == nullptr) match = &w;
                    if (w.repeated_failures > 0) {
                        repeat_penalty = std::max(
                            repeat_penalty,
                            static_cast<int>(w.repeated_failures) * 3);
                    }
                    if (w.state != WorkState::Sealed) {
                        const std::string cls =
                            w.last_failure_class.empty()
                                ? (w.last_reason.empty()
                                       ? std::string{}
                                       : MetaOrchestrator::failure_class(w.last_reason))
                                : w.last_failure_class;
                        if (!cls.empty()) fail_cls = cls;
                    }
                }
                if (match != nullptr) heuristic += selection_score(state, *match);
                const bool easy = is_easy(*it);
                if (easy) heuristic += 10;
                heuristic -= repeat_penalty;
                if (!fail_cls.empty()) {
                    const auto fit = state.failure_counts.find(fail_cls);
                    if (fit != state.failure_counts.end() && fit->second > 0) {
                        heuristic -= static_cast<int>(std::min<uint32_t>(fit->second, 5));
                    }
                }
                double score = static_cast<double>(heuristic);
                if (bandit_config_.exploration > 0.0) {
                    WorkItem probe;
                    probe.goal_id = it->goal_id;
                    probe.target_file = it->target_file;
                    probe.target_symbol = it->target_symbol;
                    const WorkItem& arm_item = match != nullptr ? *match : probe;
                    const Goal* g = find_goal(state, it->goal_id);
                    const std::string arm = bandit_arm_key(g, arm_item);
                    const auto ait = state.bandit.arms.find(arm);
                    const uint32_t pulls =
                        ait == state.bandit.arms.end() ? 0 : ait->second.pulls;
                    const double mean =
                        ait == state.bandit.arms.end() ? 0.0 : ait->second.reward_mean();
                    const double bonus =
                        bandit_bonus(state.bandit.total_pulls, pulls);
                    score += mean + bandit_config_.exploration * bonus;
                }
                WaveCandidate c;
                c.item = it;
                c.score = score;
                c.module = module_of(it->target_file);
                c.plan_key = it->owning_plan;
                c.easy = easy;
                candidates.push_back(std::move(c));
            }
            std::sort(candidates.begin(), candidates.end(),
                      [](const WaveCandidate& a, const WaveCandidate& b) {
                          if (a.score != b.score) return a.score > b.score;
                          return a.item->id < b.item->id;
                      });

            std::set<std::string> selected_ids;
            std::set<std::string> used_modules;
            std::set<std::string> used_plans;
            const auto select_candidate = [&](const WaveCandidate& c) {
                if (selected_ids.size() >= wave_cap) return;
                if (!selected_ids.insert(c.item->id).second) return;
                if (!c.module.empty()) used_modules.insert(c.module);
                if (!c.plan_key.empty()) used_plans.insert(c.plan_key);
            };
            /* Ensure at least one easy item enters the wave when one exists. */
            if (wave_cap > 0) {
                for (const WaveCandidate& c : candidates) {
                    if (c.easy) {
                        select_candidate(c);
                        break;
                    }
                }
                while (selected_ids.size() < wave_cap) {
                    const WaveCandidate* pick = nullptr;
                    /* Tier preference: distinct module AND owning plan, then
                     * distinct module, then distinct plan, then any remaining. */
                    for (int tier = 0; tier < 4 && pick == nullptr; ++tier) {
                        for (const WaveCandidate& c : candidates) {
                            if (selected_ids.contains(c.item->id)) continue;
                            const bool mod_used =
                                !c.module.empty() && used_modules.contains(c.module);
                            const bool plan_used =
                                !c.plan_key.empty() && used_plans.contains(c.plan_key);
                            bool ok = false;
                            if (tier == 0) ok = !mod_used && !plan_used;
                            else if (tier == 1) ok = !mod_used;
                            else if (tier == 2) ok = !plan_used;
                            else ok = true;
                            if (ok) {
                                pick = &c;
                                break;
                            }
                        }
                    }
                    if (pick == nullptr) break;
                    select_candidate(*pick);
                }
            }
            /* Emit the selected wave in plan order; dependencies that are not
             * part of this wave are dropped so plan_conductor_nodes never drops
             * a selected node as upstream-truncated. */
            wave_plan.items.clear();
            for (const PlanItem& it : plan->items) {
                if (!selected_ids.contains(it.id)) continue;
                PlanItem keep = it;
                std::vector<std::string> deps;
                for (const std::string& dep : keep.depends_on) {
                    if (selected_ids.contains(dep)) deps.push_back(dep);
                }
                keep.depends_on = std::move(deps);
                wave_plan.items.push_back(std::move(keep));
            }
        }
        const std::vector<ConductorNodeSpec> planned_nodes =
            plan_conductor_nodes(state,
                                 conductor_limits.wave_nodes > 0 ? wave_plan : *plan,
                                 conductor_limits, &truncation);
        std::vector<ConductorNodeSpec> nodes = planned_nodes;
        if (!conductor_extra_nodes_.empty()) {
            if (conductor_limits.wave_nodes > 0) {
                /* Explicitly queued nodes are never lost: admit as many as fit
                 * in this wave, retain the rest for the next wave. */
                const std::size_t room =
                    wave_cap > nodes.size() ? wave_cap - nodes.size() : 0;
                const std::size_t take =
                    std::min(room, conductor_extra_nodes_.size());
                for (std::size_t i = 0; i < take; ++i) {
                    nodes.push_back(std::move(conductor_extra_nodes_[i]));
                }
                if (take > 0) {
                    std::vector<ConductorNodeSpec> deferred;
                    deferred.reserve(conductor_extra_nodes_.size() - take);
                    for (std::size_t i = take; i < conductor_extra_nodes_.size(); ++i) {
                        deferred.push_back(std::move(conductor_extra_nodes_[i]));
                    }
                    conductor_extra_nodes_ = std::move(deferred);
                }
            } else {
                for (ConductorNodeSpec& extra : conductor_extra_nodes_) {
                    nodes.push_back(std::move(extra));
                }
                conductor_extra_nodes_.clear();
                /* Operator-queued nodes are explicit work: never let the plan cap
                 * silently drop them (the hard cap still applies). */
                conductor_limits.max_nodes =
                    std::max(conductor_limits.max_nodes,
                             std::min(nodes.size(), conductor_limits.max_nodes_cap));
            }
        }

        ConductorNodeExecutor node_exec =
            [&](const ConductorNodeSpec& node, const ConductorSteer&) -> ConductorNodeOutcome {
            /* Act nodes do not touch world state: run them outside the state
             * mutex so the DAG's parallelism is real for shell/edit work. */
            if (node.kind == ConductorNodeKind::Act) {
                ConductorNodeOutcome act_out;
                if (engineering_pool_ != nullptr) {
                    cyber::control::EngineeringTask task;
                    task.kind = "act";
                    task.target_file = node.target_file;
                    task.target_symbol = node.target_symbol;
                    task.prompt = node.action_kind + " " + node.action_target;
                    task.run = [this, node, &act_out](
                                   const cyber::control::EngineeringContext& ctx) {
                        act_out = execute_conductor_act(node);
                        append_graph_context(ctx, &act_out.artifacts);
                        return act_out.ok ? 0 : 1;
                    };
                    const std::string tid = engineering_pool_->submit(std::move(task));
                    cyber::control::EngineeringOutcome eo;
                    if (tid.empty()) {
                        act_out.nodata = "NODATA:engineering-pool-refused";
                    } else if (!engineering_pool_->wait(tid, &eo)) {
                        act_out.nodata = eo.nodata;
                    } else if (eo.state != "Succeeded" && act_out.nodata.empty()) {
                        act_out.nodata = eo.nodata;
                    }
                } else {
                    act_out = execute_conductor_act(node);
                }
                const std::string directive = repair_directive_for_reason(act_out.nodata);
                if (!act_out.ok && !directive.empty()) {
                    act_out.nodata += " steer:" + directive;
                }
                return act_out;
            }
            ConductorNodeOutcome out;
            std::unique_lock lk(state_mu);
            WorkItem* item = nullptr;
            for (auto& w : state.queue) {
                if (w.id == node.work_id) {
                    item = &w;
                    break;
                }
            }
            const Goal* goal = find_goal(state, node.goal_id);
            switch (node.kind) {
                case ConductorNodeKind::Pipeline:
                case ConductorNodeKind::Oracle: {
                    if (item == nullptr || !runner) {
                        out.nodata = item == nullptr ? "NODATA:no-runnable-work"
                                                     : "NODATA:runner-unavailable";
                        return out;
                    }
                    item->state = WorkState::Running;
                    item->attempts += 1;
                    const WorkItem snapshot = *item;
                    /* The engineering pool owns its own concurrency: release
                     * the world-state lock while the pipeline runs so other
                     * conductor nodes (and other pool tasks) make progress. */
                    lk.unlock();
                    MetaCycleOutcome outcome;
                    if (engineering_pool_ != nullptr) {
                        cyber::control::EngineeringTask task;
                        task.kind = "pipeline";
                        task.target_file = snapshot.target_file;
                        task.target_symbol = snapshot.target_symbol;
                        task.prompt = "work=" + snapshot.id;
                        task.run = [&runner, snapshot, &outcome,
                                    &out](const cyber::control::EngineeringContext& ctx) {
                            outcome = runner(snapshot);
                            append_graph_context(ctx, &out.artifacts);
                            return outcome.sealed ? 0 : 1;
                        };
                        const std::string tid = engineering_pool_->submit(std::move(task));
                        cyber::control::EngineeringOutcome eo;
                        if (tid.empty()) {
                            outcome.reason = "NODATA:engineering-pool-refused";
                        } else if (!engineering_pool_->wait(tid, &eo)) {
                            outcome.reason = eo.nodata.empty()
                                                 ? std::string("NODATA:engineering-pool")
                                                 : eo.nodata;
                        } else if (eo.state != "Succeeded" && outcome.reason.empty()) {
                            outcome.reason = eo.nodata;
                        }
                    } else {
                        outcome = runner(snapshot);
                    }
                    lk.lock();
                    apply_outcome(state, snapshot.id, outcome, mag);
                    state.cycles_used += 1;
                    ++conductor_runner_attempts;
                    if (!(outcome.sealed && !outcome.receipt_sha.empty())) {
                        ++conductor_runner_failures;
                    }
                    /* Attempt/experiment journal: one bounded line per node
                     * attempt. Only identifiers, target coordinates, the seal
                     * flag, failure class and a sanitized reason are recorded;
                     * prompt text and secrets never enter the ledger. */
                    {
                        const std::string exp_reason =
                            outcome.reason.empty()
                                ? (outcome.sealed ? std::string("sealed")
                                                  : std::string("NODATA:no-reason"))
                                : outcome.reason;
                        const std::string exp_class =
                            outcome.sealed
                                ? std::string{}
                                : MetaOrchestrator::failure_class(exp_reason);
                        const std::string exp_line =
                            "\"experiment\":{\"goal_id\":\"" +
                            json_escape(bounded_journal_text(snapshot.goal_id, 256)) +
                            "\",\"work_id\":\"" +
                            json_escape(bounded_journal_text(snapshot.id, 256)) +
                            "\",\"target_file\":\"" +
                            json_escape(bounded_journal_text(snapshot.target_file, 256)) +
                            "\",\"target_symbol\":\"" +
                            json_escape(bounded_journal_text(snapshot.target_symbol, 256)) +
                            "\",\"sealed\":" + (outcome.sealed ? "1" : "0") +
                            ",\"failure_class\":\"" +
                            json_escape(bounded_journal_text(exp_class, 128)) +
                            "\",\"reason\":\"" +
                            json_escape(bounded_journal_text(exp_reason, 200)) + "\"}";
                        (void)append_ledger_line(exp_line);
                    }
                    /* Conductor nodes bypass the single-item MetaDecision
                     * switch, so wire the same model-escalation ladder here:
                     * an unsealed, model-fixable failure queues the work for
                     * the next strictly-better catalog rung (then sparse cloud
                     * after the local catalog is exhausted). The DAG retry
                     * re-reads the WorkItem and its model_override. */
                    if (!outcome.sealed) {
                        const std::string& why = outcome.reason;
                        const bool fixable_by_model =
                            !why.empty() && why.find("RIGHTS_") == std::string::npos &&
                            why.find("RIGHTS_DENIED") == std::string::npos &&
                            why.find("no-oracle") == std::string::npos &&
                            why.find("target-not-a-function") == std::string::npos &&
                            why.find("BASELINE_NOT_GREEN") == std::string::npos &&
                            why.find("TARGET_FILE_MISSING") == std::string::npos;
                        if (fixable_by_model) {
                            WorkItem* failed_item = nullptr;
                            for (auto& w : state.queue) {
                                if (w.id == snapshot.id) {
                                    failed_item = &w;
                                    break;
                                }
                            }
                            if (failed_item != nullptr) {
                                MetaDecision esc;
                                esc.action = MetaAction::Escalate;
                                esc.reason = "repeated-failure:" + outcome.reason;
                                esc.work_id = failed_item->id;
                                std::string esc_goal_id;
                                (void)try_escalate_decision(state, esc, &esc_goal_id);
                            }
                        }
                    }
                    if (plan != nullptr) {
                        if (PlanItem* pi = find_plan_item(*plan, snapshot)) {
                            if (outcome.sealed && !outcome.receipt_sha.empty()) {
                                pi->state = "passed";
                                append_reason(pi->last_reason,
                                              "sealed receipt=" + outcome.receipt_sha +
                                                  " gate=PASS");
                            } else {
                                const DialDecision dd = derive_dial(
                                    outcome.reason.empty() ? "NODATA:no-reason"
                                                           : outcome.reason,
                                    pi->dial_rounds, 5);
                                pi->dial_rounds = dd.round;
                                pi->state = dd.blocked ? "blocked" : "running";
                                const std::string directive =
                                    repair_directive_for_reason(outcome.reason);
                                append_reason(pi->last_reason,
                                              dd.reason +
                                                  (directive.empty()
                                                       ? std::string()
                                                       : " steer:" + directive));
                            }
                        }
                    }
                    if (outcome.sealed && !outcome.receipt_sha.empty()) {
                        out.ok = true;
                        out.receipt = outcome.receipt_sha;
                    } else {
                        const std::string directive = repair_directive_for_reason(outcome.reason);
                        out.nodata = outcome.reason.empty() ? "NODATA:unsealed"
                                                            : outcome.reason;
                        if (!directive.empty()) out.nodata += " steer:" + directive;
                    }
                    return out;
                }
                case ConductorNodeKind::Audit: {
                    const auto findings = audit_goals(state, mag, ".");
                    out.ok = true;
                    out.artifacts.push_back("audit-findings=" +
                                            std::to_string(findings.size()));
                    return out;
                }
                case ConductorNodeKind::Retool: {
                    std::size_t applied = 0;
                    for (const GoalAmendment& a : generate_amendments(state, mag, ".", 3)) {
                        if (a.action != "retool" && a.action != "retire") continue;
                        std::string why;
                        if (apply_amendment(state, a, &why)) ++applied;
                    }
                    out.ok = true;
                    out.artifacts.push_back("amendments-applied=" +
                                            std::to_string(applied));
                    return out;
                }
                case ConductorNodeKind::Planning: {
                    if (mag == nullptr || goal == nullptr) {
                        out.nodata = mag == nullptr ? "NODATA:no-mag" : "NODATA:no-goal";
                        return out;
                    }
                    cyber::arch::ArchitecturePlanner planner;
                    const auto proposal = planner.propose(*mag, goal->id, goal->statement);
                    std::string invalid;
                    const bool valid = planner.validate(*mag, proposal, &invalid);
                    out.ok = true;
                    out.artifacts.push_back("planning patches=" +
                                            std::to_string(proposal.patches.size()) +
                                            " valid=" + (valid ? "1" : "0"));
                    return out;
                }
                case ConductorNodeKind::Act: /* handled before the lock */
                case ConductorNodeKind::Count:
                    break;
            }
            out.nodata = "NODATA:unknown-node-kind";
            return out;
        };

        const ConductorDagResult dag = run_conductor_dag(
            nodes, conductor_limits, node_exec, conductor_state_db_, false);
        MetaDecision d;
        d.action = MetaAction::NoData;
        std::size_t ok = 0;
        std::size_t failed = 0;
        std::size_t skipped = 0;
        for (const ConductorNodeRecord& r : dag.nodes) {
            if (r.state == "Succeeded") ++ok;
            else if (r.state == "Failed") ++failed;
            else if (r.state == "Skipped" || r.state == "Cancelled") ++skipped;
        }
        homeostasis_attempts = ok + failed;
        homeostasis_failures = failed;
        if (conductor_runner_attempts != 0) {
            homeostasis_attempts = conductor_runner_attempts;
            homeostasis_failures = conductor_runner_failures;
        }
        d.reason = "conductor-dag nodes=" + std::to_string(dag.nodes.size()) +
                   ":succeeded=" + std::to_string(ok) +
                   ":failed=" + std::to_string(failed) +
                   ":skipped=" + std::to_string(skipped);
        if (conductor_limits.wave_nodes > 0) {
            d.reason += " wave=" + std::to_string(dag.nodes.size()) + "/" +
                        std::to_string(conductor_limits.wave_nodes);
        }
        for (const std::string& t : truncation) d.reason += " " + t;
        if (!dag.nodata.empty()) d.reason += " " + dag.nodata;
        for (const ConductorNodeRecord& r : dag.nodes) {
            d.context_ids.push_back("dag:" + r.kind + ":" + r.id + ":" + r.state);
        }
        d.plan_ready = plan_ready;
        d.release = *plan;
        record(d, "");
        (void)govern_homeostasis(state, d, mag, homeostasis_attempts,
                                 homeostasis_failures);
        return d;
    }

    /* One retry pass: if a cycle throws, the failed item is parked as
     * FailedNodata and the next pass selects work excluding it, so the loop
     * moves on to the next goal instead of dying or re-picking the same item. */
    std::string skip_id;
    MetaDecision last;
    for (int pass = 0; pass < 2; ++pass) {
        std::vector<std::string> parked_now;
        try {
            parked_now = park_exhausted_goals(state, mag);
        } catch (const std::exception&) {
            /* Parking is an optimisation; never let it kill a cycle. */
            parked_now.clear();
        }

        MetaDecision d = pass == 0
                             ? step(state, mag, context_token_budget)
                             : step_impl(state, mag, context_token_budget, skip_id);
        /* Genuinely unpassable work (attempt/repair budget exhausted or
         * synthesis-quality blocked with no alternative) is queued for the
         * next strictly-better catalog model instead of being parked/retired.
         * Intercept BEFORE park/retire materialization so the goal stays
         * runnable under the stronger model. */
        {
            std::string escalation_goal_id;
            if (try_escalate_decision(state, d, &escalation_goal_id)) {
                state.release_plan.reset();
                attach_planning_context(d);
                record(d, "", escalation_goal_id);
                (void)govern_homeostasis(state, d, mag, homeostasis_attempts,
                                         homeostasis_failures);
                return d;
            }
        }
        if (!d.park_goal_id.empty()) {
            for (Goal& g : state.goals) {
                if (g.id == d.park_goal_id) {
                    park_bounded(state, g, d.park_goal_reason, nullptr);
                    break;
                }
            }
        }

        if (plan != nullptr) {
            d.plan_ready = plan_ready;
            d.release = *plan;
            if (!plan_ready &&
                (d.action == MetaAction::Dispatch || d.action == MetaAction::Retry)) {
                const std::string why =
                    plan->validation_findings.empty()
                        ? std::string("NODATA:invalid")
                        : plan->validation_findings.front();
                d.action = MetaAction::NoData;
                d.reason = "plan-invalid:" + why;
            } else if (plan_ready && !plan->items.empty()) {
                std::string ready_why;
                const bool ready = is_production_ready(*plan, state.queue, &ready_why);
                d.reason += " plan=" + std::to_string(plan->items.size()) +
                            ":sha=" + plan->plan_sha256.substr(0, 12) +
                            ":ready=" + (ready ? "1" : "0");
                if (!ready) d.reason += " release=NODATA:" + ready_why;
            }
            /* An excluded item is not executable: never dispatch its work. */
            if (plan_ready && (d.action == MetaAction::Dispatch ||
                               d.action == MetaAction::Retry) &&
                !d.work_id.empty()) {
                const WorkItem* selected = nullptr;
                for (const WorkItem& w : state.queue) {
                    if (w.id == d.work_id) {
                        selected = &w;
                        break;
                    }
                }
                if (selected != nullptr) {
                    bool excluded = false;
                    bool included = false;
                    for (const PlanItem& it : plan->excluded_items) {
                        if (work_matches_item(it, *selected)) excluded = true;
                    }
                    for (const PlanItem& it : plan->items) {
                        if (work_matches_item(it, *selected)) included = true;
                    }
                    if (excluded && !included) {
                        d.action = MetaAction::NoData;
                        d.reason = "plan-excluded:" + selected->id;
                    }
                }
            }
        }

        /* Materialize a blocker prerequisite: create its goal + work once,
         * park the blocked parent until it resolves, and bound the depth. */
        bool prerequisite_applied = false;
        if (d.prerequisite.has_value()) {
            const PrerequisiteSpec spec = *d.prerequisite;
            Goal* parent = find_goal(state, spec.goal_id);
            if (parent == nullptr) {
                d.reason += " NODATA:prerequisite-unknown-goal:" + spec.goal_id;
                d.action = MetaAction::NoData;
            } else if (spec.depth > state.max_prerequisite_depth) {
                park_bounded(state, *parent,
                             "NODATA:prerequisite-depth-exceeded:" + spec.cause + ":" +
                                 std::to_string(spec.depth),
                             nullptr);
                append_ledger_line("\"prerequisite_truncated\":\"" +
                                   json_escape(parent->id) + ":depth=" +
                                   std::to_string(spec.depth) + "\"");
                d.reason += " NODATA:prerequisite-depth-exceeded";
                d.action = MetaAction::NoData;
            } else {
                bool retargeted = false;
                /* An oracle refusal for an unsupported shape is fixed by
                 * picking a winnable target, not by extending the oracle. */
                if (spec.cause == "no-oracle" && !parent->candidate_symbols.empty()) {
                    const TargetChoice choice =
                        rank_goal_targets(*parent, oracle_options_, &oracle_cache_);
                    if (choice.chosen && choice.symbol != parent->target_symbol) {
                        const std::string previous = parent->target_symbol;
                        parent->target_symbol = choice.symbol;
                        for (WorkItem& w : state.queue) {
                            if (w.goal_id == parent->id && w.target_symbol == previous) {
                                w.target_symbol = choice.symbol;
                            }
                        }
                        append_ledger_line("\"target_ranking\":\"goal=" + json_escape(parent->id) +
                                           ":retargeted=" + json_escape(previous) + "->" +
                                           json_escape(choice.symbol) + "\"");
                        d.reason += " prerequisite:retargeted:" + choice.symbol;
                        retargeted = true;
                    }
                }
                if (!retargeted) {
                    bool exists = false;
                    for (const Goal& g : state.goals) {
                        if (g.id == spec.id) exists = true;
                    }
                    if (!parent->prerequisite_goal_id.empty()) {
                        d.reason += " prerequisite_pending:" + parent->prerequisite_goal_id;
                    } else if (exists) {
                        parent->prerequisite_goal_id = spec.id;
                        park_bounded(state, *parent, "prerequisite-pending:" + spec.id, nullptr);
                        d.reason += " prerequisite_linked:" + spec.id;
                    } else {
                        Goal p;
                        p.id = spec.id;
                        p.statement = spec.statement;
                        p.target_file = spec.target_file;
                        p.target_symbol = spec.target_symbol;
                        p.master_plane = parent->master_plane;
                        p.owning_plan = parent->owning_plan;
                        p.compile_cmd = parent->compile_cmd;
                        p.test_cmd = parent->test_cmd;
                        p.bench_cmd = parent->bench_cmd;
                        p.source = "prerequisite:" + spec.cause;
                        p.prerequisite_of = parent->id;
                        p.prerequisite_depth = spec.depth;
                        p.created_ns = cyber::core::now_ns();
                        p.updated_ns = p.created_ns;

                        const std::string parent_id = parent->id;
                        parent->prerequisite_goal_id = p.id;
                        park_bounded(state, *parent, "prerequisite-pending:" + p.id, nullptr);

                        WorkItem wi;
                        wi.id = "w:" + p.id;
                        wi.goal_id = p.id;
                        wi.target_file = p.target_file;
                        wi.target_symbol = p.target_symbol;
                        wi.statement = p.statement;
                        wi.owning_plan = p.owning_plan;
                        wi.master_plane = p.master_plane;
                        wi.compile_cmd = p.compile_cmd;
                        wi.test_cmd = p.test_cmd;
                        wi.bench_cmd = p.bench_cmd;
                        state.goals.push_back(std::move(p));
                        state.queue.push_back(std::move(wi));
                        state.release_plan.reset();
                        plan = nullptr;
                        prerequisite_applied = true;
                        d.reason += " prerequisite_created=" + spec.id;
                        append_ledger_line(
                            "\"prerequisite_created\":\"" + json_escape(parent_id) + ":" +
                            json_escape(spec.cause) + ":" + json_escape(spec.reason) + "\"");
                    }
                }
            }
        }

        if (pass > 0 && (d.action == MetaAction::Replan || d.work_id == skip_id)) {
            d.action = MetaAction::NoData;
            d.reason = "NODATA:cycle-exception:no-alternative";
        }
        if (!parked_now.empty() && d.action != MetaAction::Stop) {
            d.reason += " parked=" + join_parked(parked_now);
        }
        if (!amended.empty() && d.action != MetaAction::Stop) {
            d.reason += " amended=";
            for (size_t i = 0; i < amended.size(); ++i) {
                if (i != 0) d.reason += ',';
                d.reason += amended[i];
            }
        }

        /* Discovery provenance and planning context ride on every decision. */
        if (!discovery_note.empty() && d.action != MetaAction::Stop) {
            d.reason += " " + discovery_note;
        }
        if (!discovery_ids.empty()) d.discovery_hypotheses = discovery_ids;
        if (discovery_revision.has_value() && !d.revision.has_value() &&
            d.action == MetaAction::Replan) {
            d.revision = *discovery_revision;
        }
        attach_planning_context(d);

        /* Retirement is a real state change decided by the pure policy and
         * applied here. A retired goal never dispatches again. */
        if (!d.retire_goal_id.empty()) {
            if (Goal* g = find_goal(state, d.retire_goal_id)) {
                if (g->state != GoalState::Retired) {
                    g->state = GoalState::Retired;
                    g->retire_reason =
                        d.retire_reason.empty() ? "policy" : d.retire_reason;
                    g->parked = true;
                    g->park_reason = g->retire_reason;
                    d.reason += " retired=" + g->id;
                }
            }
        }

        /* Goal ideation: when no goal is open any more, mine the MAG for
         * architecture gaps and create goals the Conductor can act on. This is
         * the only place goals are created - step() stays pure. */
        if (mag != nullptr && !d.follow_up.has_value() && !d.revision.has_value() &&
            (d.action == MetaAction::Replan || d.action == MetaAction::NoData)) {
            bool any_open = false;
            for (const Goal& g : state.goals) {
                if (g.state != GoalState::Retired && !g.parked) {
                    any_open = true;
                    break;
                }
            }
            if (!any_open) {
                const std::vector<std::string> ideated =
                    mine_goals_from_mag(state, *mag);
                if (!ideated.empty()) {
                    d.reason += " ideated=" + join_ids(ideated);
                    if (d.action == MetaAction::NoData) {
                        d.action = MetaAction::Replan;
                        d.reason += " goal-ideation";
                    }
                }
            }
        }

        /* Failure-family follow-up: step() only decided the route; here it is
         * materialized once, deduped by signature, so a compile error cannot
         * re-queue the same oracle forever. */
        bool follow_up_applied = false;
        std::string applied_goal_id;
        if (d.action == MetaAction::Replan && d.follow_up.has_value()) {
            WorkItem fu = *d.follow_up;
            bool duplicate = false;
            for (const WorkItem& w : state.queue) {
                if (w.id == fu.id) { duplicate = true; break; }
                if (w.goal_id == fu.goal_id &&
                    same_signature(w, fu.target_file, fu.target_symbol)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                d.reason += " follow_up_duplicate";
            } else {
                applied_goal_id = fu.goal_id;
                d.reason += " follow_up=" + fu.id;
                state.queue.push_back(std::move(fu));
                follow_up_applied = true;
            }
        }

        /* Goal revision: it changes WHAT work is done, never the verdict.
         * Applied before dispatch resolution so the new item is visible. A
         * revision is a real state change: it unparks the goal and grants a
         * fresh but shrinking expansion budget. The total is capped per goal. */
        bool revision_applied = false;
        if (!follow_up_applied && d.action == MetaAction::Replan &&
            d.revision.has_value()) {
            const GoalRevision& rev = *d.revision;
            Goal* goal = find_goal(state, rev.goal_id);
            if (goal == nullptr || rev.statement.empty() || rev.statement.size() > 2000) {
                d.proposal_json = "{\"action\":\"replan\",\"revision_rejected\":true}";
            } else if (goal->revisions >= goal->revision_budget) {
                d.reason += " revision_rejected:cap";
                d.proposal_json = "{\"action\":\"replan\",\"revision_rejected\":\"cap\"}";
            } else if (signature_used(state, goal->id,
                                      Target{rev.target_file, rev.target_symbol})) {
                d.reason += " revision_rejected:no-new-evidence";
                d.proposal_json =
                    "{\"action\":\"replan\",\"revision_rejected\":\"no-new-evidence\"}";
            } else {
                goal->statement = rev.statement;
                goal->expansions = 0;
                goal->parked = false;
                goal->park_reason.clear();
                ++goal->revisions;
                goal->expansion_cap = goal->revisions >= 3 ? 1 : 3 - goal->revisions;
                uint32_t n = 1;
                for (const WorkItem& w : state.queue) {
                    if (w.id.rfind("w:rev:" + goal->id + ":", 0) == 0) ++n;
                }
                WorkItem wi;
                wi.id = "w:rev:" + goal->id + ":" + std::to_string(n);
                wi.goal_id = goal->id;
                wi.target_file = rev.target_file;
                wi.target_symbol = rev.target_symbol;
                wi.statement = goal->statement;
                wi.owning_plan = goal->owning_plan;
                wi.master_plane = goal->master_plane;
                state.queue.push_back(std::move(wi));
                applied_goal_id = goal->id;
                d.reason += " revision_applied";
                d.proposal_json =
                    "{\"action\":\"replan\",\"revision_applied\":true,\"goal_id\":\"" +
                    json_escape(goal->id) + "\",\"revisions\":" +
                    std::to_string(goal->revisions) + "}";
                revision_applied = true;
            }
        }

        /* Invention-stack ideation: on Replan, or the all-parked NoData path,
         * turn the caller's seeds into a unified architecture delta and consume
         * it through the amendment gate. It composes with a revision/follow-up
         * (each is independently capped and deduped), so a Replan that already
         * routed one item can still architect the next. step() stays pure -
         * this block only runs here, and it does no I/O of its own. */
        if (ideation_seeds != nullptr &&
            (d.action == MetaAction::Replan || d.action == MetaAction::NoData)) {
            /* Sorted, deduped seeds make the delta independent of harvest
             * order. */
            std::vector<cyber::invent::Seed> seeds = *ideation_seeds;
            std::sort(seeds.begin(), seeds.end(),
                      [](const cyber::invent::Seed& a, const cyber::invent::Seed& b) {
                          return a.id < b.id;
                      });
            seeds.erase(std::unique(seeds.begin(), seeds.end(),
                                    [](const cyber::invent::Seed& a,
                                       const cyber::invent::Seed& b) {
                                        return a.id == b.id;
                                    }),
                        seeds.end());

            /* The candidate budget is the same model-window-derived seed
             * budget the harvest uses; 0 stays unbounded. A finite budget
             * that actually drops seeds leaves an explicit receipt. */
            const std::size_t invent_budget =
                ideation_seed_budget(context_token_budget);
            std::string budget_receipt =
                cap_ideation_seeds(&seeds, invent_budget);

            std::string ideation_note;
            if (seeds.empty()) {
                ideation_note = "NODATA:no-ideation-seeds";
            } else {
                const std::vector<std::string> empty_sigs;
                const std::vector<std::string>& sigs =
                    ideation_plan_signatures != nullptr ? *ideation_plan_signatures
                                                        : empty_sigs;
                std::string invent_nodata;
                const std::vector<cyber::invent::Candidate> candidates =
                    cyber::invent::invent(seeds, sigs, invent_budget, &invent_nodata);
                const cyber::invent::ArchitectureDelta delta =
                    cyber::invent::unify(candidates);
                if (delta.items.empty()) {
                    ideation_note = invent_nodata.empty()
                                        ? std::string("NODATA:no-ideation-candidates")
                                        : invent_nodata;
                } else {
                    std::string applied_note;
                    const std::vector<std::string> applied =
                        apply_ideation_delta(state, delta, &applied_note);
                    ideation_note = applied_note;
                    if (!applied.empty() && applied_goal_id.empty()) {
                        applied_goal_id = applied.front();
                    } else if (applied.empty() &&
                               ideation_note.find("ideated_skip=") == std::string::npos) {
                        if (!ideation_note.empty()) ideation_note += ' ';
                        ideation_note += "NODATA:no-ideation-applied";
                    }
                }
            }
            if (!budget_receipt.empty()) {
                if (!ideation_note.empty()) ideation_note += ' ';
                ideation_note += budget_receipt;
            }
            if (!ideation_note.empty()) d.reason += " " + ideation_note;
        }

        /* The handoff lives here, not in step(): the policy stays pure while
         * the upgrade authority may inspect real evidence and have side
         * effects. */
        if (d.action == MetaAction::ProposeUpgrade && upgrade_handoff_) {
            const UpgradeHandoffResult hr = upgrade_handoff_(upgrade_evidence);
            d.proposal_json = "{\"action\":\"propose_upgrade\",\"approved\":" +
                              std::string(hr.approved ? "true" : "false") +
                              ",\"refusal\":\"" + json_escape(hr.refusal_code) + "\"";
            if (!hr.detail.empty()) {
                d.proposal_json += ",\"detail\":\"" + json_escape(hr.detail) + "\"";
            }
            d.proposal_json += "}";
        }

        WorkItem* item = nullptr;
        for (auto& w : state.queue) {
            if (w.id == d.work_id) {
                item = &w;
                break;
            }
        }
        /* Expansion may reallocate state.queue, so capture what record()
         * needs before the switch instead of dereferencing `item` after. */
        const std::string record_goal_id =
            item != nullptr ? item->goal_id : applied_goal_id;

        try {
            switch (d.action) {
                case MetaAction::Dispatch:
                case MetaAction::Retry: {
                    /* A deliberation may name a work item that no longer
                     * exists (parked, renamed, or expanded away). Resolve to
                     * the current queue head instead of emitting a dead
                     * "runner-unavailable" Dispatch. */
                    if (item == nullptr) {
                        const WorkItem* head =
                            select_head(state, std::string{}, bandit_config_, nullptr);
                        if (head != nullptr) {
                            for (auto& w : state.queue) {
                                if (w.id == head->id) {
                                    item = &w;
                                    d.work_id = w.id;
                                    break;
                                }
                            }
                        }
                    }
                    if (item == nullptr || !runner) {
                        d.action = MetaAction::NoData;
                        d.reason = runner ? "no-runnable-work" : "runner-unavailable";
                        record(d, "");
                        (void)govern_homeostasis(state, d, mag, 0, 0);
                        return d;
                    }
                    item->state = WorkState::Running;
                    item->attempts += 1;
                    const std::string work_id = item->id;
                    const std::string goal_id = item->goal_id;
                    const WorkItem snapshot = *item;
                    const MetaCycleOutcome outcome = runner(snapshot);
                    apply_outcome(state, work_id, outcome, mag);
                    state.cycles_used += 1;
                    ++homeostasis_attempts;
                    if (!(outcome.sealed && !outcome.receipt_sha.empty())) {
                        ++homeostasis_failures;
                    }
                    /* Dial-until-pass: an unsealed outcome is classified and
                     * the plan item is dialled to a NEW action signature. A
                     * sealed receipt with a gate report is the ONLY way an
                     * item becomes passed; after the cap it blocks honestly. */
                    if (plan != nullptr) {
                        if (PlanItem* pi = find_plan_item(*plan, snapshot)) {
                            if (outcome.sealed && !outcome.receipt_sha.empty()) {
                                pi->state = "passed";
                                append_reason(pi->last_reason,
                                              "sealed receipt=" + outcome.receipt_sha +
                                                  " gate=PASS");
                            } else {
                                const DialDecision dd = derive_dial(
                                    outcome.reason.empty() ? "NODATA:no-reason"
                                                           : outcome.reason,
                                    pi->dial_rounds, 5);
                                pi->dial_rounds = dd.round;
                                d.dial_class = dd.failure_class;
                                d.dial_round = dd.round;
                                if (dd.blocked) {
                                    pi->state = "blocked";
                                    append_reason(pi->last_reason,
                                                  "NODATA:dial-cap:" + dd.failure_class +
                                                      ":rounds=" +
                                                      std::to_string(dd.round));
                                    d.dial_action = "blocked";
                                    d.reason += " dial=blocked:cap:" + dd.failure_class;
                                } else {
                                    pi->state = "running";
                                    append_reason(pi->last_reason, dd.reason);
                                    d.dial_action = dd.dial_action;
                                    d.reason += " dial=" + dd.dial_action + ":" +
                                                dd.failure_class + ":" +
                                                std::to_string(dd.round);
                                }
                            }
                        }
                        d.release = *plan;
                        std::string ready_why;
                        if (!plan->items.empty() &&
                            is_production_ready(*plan, state.queue, &ready_why)) {
                            std::string stamp_why;
                            if (auto rec =
                                    stamp_release(state, *plan, state.queue, &stamp_why)) {
                                d.release_record = *rec;
                                d.reason += " release=v" + std::to_string(rec->version) +
                                            ":production-ready";
                                state.release_plan.reset();
                                plan = nullptr;
                            }
                        } else if (plan_all_terminal(*plan)) {
                            d.reason += " release=NODATA:" + ready_why;
                        }
                    }
                    /* Closure: only a sealed outcome with a non-empty receipt
                     * closes work. Record the machine-readable closure fields
                     * (plan/REQ) alongside the receipt in the ledger. */
                    if (outcome.sealed && !outcome.receipt_sha.empty()) {
                        d.closure = true;
                        if (const Goal* g = find_goal(state, goal_id)) {
                            d.closure_plan = g->owning_plan;
                        }
                        d.closure_requirement = requirement_from_work_id(work_id);
                    }
                    record(d, outcome.receipt_sha, goal_id);
                    (void)govern_homeostasis(state, d, mag, homeostasis_attempts,
                                             homeostasis_failures);
                    return d;
                }
                case MetaAction::Abandon:
                    if (item) item->state = WorkState::Abandoned;
                    break;
                case MetaAction::Escalate:
                    if (item) item->state = WorkState::Escalated;
                    break;
                case MetaAction::Replan:
                    if (!revision_applied && !follow_up_applied &&
                        !prerequisite_applied) {
                        if (mag != nullptr) {
                            const uint64_t skipped_before = total_skipped_expansions(state);
                            const size_t added = expand_from_architecture(state, *mag);
                            const uint64_t skipped =
                                total_skipped_expansions(state) - skipped_before;
                            d.reason += " expanded=" + std::to_string(added);
                            if (skipped != 0) {
                                d.reason += " skipped=" + std::to_string(skipped);
                            }
                            const std::vector<std::string> parked_after =
                                park_exhausted_goals(state, mag);
                            if (!parked_after.empty()) {
                                d.reason += " parked=" + join_parked(parked_after);
                            }
                        }
                        /* Plan routing: size each goal, fan a Macro/Subsystem
                         * goal out into child goals, and split one too large
                         * for a cycle into leaf work items. Every decision is
                         * in the ledger; the summary rides the reason. */
                        const std::vector<GoalPlanStep> planned =
                            expand_goal_plans(state);
                        if (!planned.empty()) {
                            std::size_t children = 0;
                            std::size_t work = 0;
                            std::size_t typed = 0;
                            for (const GoalPlanStep& p : planned) {
                                children += p.child_goals_created;
                                work += p.work_items_created;
                                typed += p.nodata.size();
                            }
                            d.reason += " plan_goals=" + std::to_string(planned.size()) +
                                        ":children=" + std::to_string(children) +
                                        ":work=" + std::to_string(work);
                            if (typed != 0) {
                                d.reason += ":nodata=" + std::to_string(typed);
                            }
                            /* The plan compiled earlier no longer covers the
                             * new goals/work. Drop it so the next cycle
                             * recompiles from the expanded world; the decision
                             * still carries the plan that was in force. */
                            if (children != 0 || work != 0) {
                                state.release_plan.reset();
                                plan = nullptr;
                            }
                        }
                    }
                    break;
                default:
                    break;
            }
        } catch (const std::bad_alloc&) {
            const char* phase = d.action == MetaAction::Replan ? "expand" : "runner";
            std::string reason =
                std::string("NODATA:cycle-exception:std::bad_alloc:phase=") + phase;
            if (d.action != MetaAction::Replan && item != nullptr &&
                item->state == WorkState::Running) {
                item->state = WorkState::FailedNodata;
                item->last_reason = reason;
                state.failure_counts[failure_class(reason)] += 1;
                skip_id = item->id;
            }
            d.action = MetaAction::NoData;
            d.reason = std::move(reason);
            record(d, "");
            last = d;
            continue;
        } catch (const std::exception& ex) {
            const char* phase = d.action == MetaAction::Replan ? "expand" : "runner";
            std::string what = ex.what();
            if (what.empty()) what = "unknown";
            std::string reason =
                std::string("NODATA:cycle-exception:") + what + ":phase=" + phase;
            if (d.action != MetaAction::Replan && item != nullptr &&
                item->state == WorkState::Running) {
                item->state = WorkState::FailedNodata;
                item->last_reason = reason;
                state.failure_counts[failure_class(reason)] += 1;
                skip_id = item->id;
            }
            d.action = MetaAction::NoData;
            d.reason = std::move(reason);
            record(d, "");
            last = d;
            continue;
        }
        record(d, "", record_goal_id);
        (void)govern_homeostasis(state, d, mag, homeostasis_attempts,
                                 homeostasis_failures);
        return d;
    }
    (void)govern_homeostasis(state, last, mag, homeostasis_attempts,
                             homeostasis_failures);
    return last;
}

/* ============================================================================
 * Bottleneck-first discovery loop
 * ========================================================================== */

namespace {

constexpr const char* kNodataBottleneck = "NODATA:bottleneck-unmeasurable";
constexpr const char* kNodataNoPrototype = "NODATA:no-prototype";

std::string fmt_metric(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return std::string(buf);
}

bool is_experiment_kind(const std::string& kind) {
    return kind == "repair" || kind == "narrow" || kind == "new-oracle" ||
           kind == "new-axis" || kind == "simulation" || kind == "audit";
}

std::string kind_thesis(const std::string& kind, const std::string& text) {
    if (kind == "repair") return "Repair the existing mechanism before adding another: " + text;
    if (kind == "narrow") return "Narrow the search to the discriminating measurement: " + text;
    if (kind == "new-oracle") {
        return "The current oracle cannot separate the competing explanations: " + text;
    }
    if (kind == "new-axis") return "A missing measurement axis hides the cause: " + text;
    if (kind == "simulation") {
        return "The measurement is too noisy or expensive to discriminate: " + text;
    }
    return "Audit the claimed number before trusting it: " + text;
}

/* Canonical receipt material. Binds the goal, the seed, the bottleneck
 * identity, the ranked hypotheses and the measured tournament - never
 * wall-clock noise. Same inputs + same seed => same digest. */
std::string discovery_canon(const DiscoveryResult& out, const DiscoveryConfig& cfg) {
    std::string canon = "discovery/v1\n";
    canon += "goal=" + out.goal_id + "\n";
    canon += "statement=" + out.statement + "\n";
    canon += "seed=" + std::to_string(cfg.seed) + "\n";
    canon += "max_hypotheses=" + std::to_string(cfg.max_hypotheses) + "\n";
    canon += "max_parallel=" + std::to_string(cfg.max_parallel) + "\n";
    canon += "min_improvement=" + fmt_metric(cfg.min_improvement) + "\n";
    canon += "bottleneck=" + out.bottleneck_class + "\n";
    canon += "bottleneck_sha=" + out.bottleneck_sha + "\n";
    canon += "bottleneck_nodata=" + out.bottleneck_nodata + "\n";
    for (const std::string& experiment : out.next_experiments) {
        canon += "experiment=" + experiment + "\n";
    }
    for (const DiscoveryHypothesis& h : out.hypotheses) {
        canon += "H|" + h.id + "|" + h.kind + "|" + h.thesis + "|" + h.mechanism + "|" +
                 h.source + "|" + fmt_metric(h.taste) + "|" + fmt_metric(h.prior) + "\n";
    }
    canon += "taste_rank=" + fmt_metric(out.taste_rank) + "\n";
    canon += "tournament=" + out.tournament_sha + "\n";
    canon += "winner=" + out.winner_id + "\n";
    canon += "selection=" + out.selection_nodata + "\n";
    return canon;
}

} // namespace

std::vector<DiscoveryHypothesis> derive_hypotheses(
    const Goal& goal, const cyber::diag::BottleneckReport& report,
    const cyber::taste::TasteProfile& taste, const DiscoveryConfig& config) {
    struct Candidate {
        std::string kind;
        std::string thesis;
        std::string mechanism;
        std::string source;
    };
    std::vector<Candidate> candidates;
    std::set<std::string> kinds;

    std::string origin = "bottleneck:" + std::string(cyber::diag::bottleneck_class_name(report.cls));
    if (!report.sha256.empty()) origin += ":" + report.sha256.substr(0, 12);

    /* One hypothesis per experiment kind keeps them orthogonal. */
    for (const std::string& experiment : report.next_experiments) {
        std::string kind = "audit";
        std::string text = experiment;
        const size_t colon = experiment.find(':');
        if (colon != std::string::npos) {
            const std::string prefix = experiment.substr(0, colon);
            if (is_experiment_kind(prefix)) {
                kind = prefix;
                text = experiment.substr(colon + 1);
            }
        }
        const size_t first = text.find_first_not_of(' ');
        if (first == std::string::npos) {
            continue;
        }
        text.erase(0, first);
        if (text.empty() || !kinds.insert(kind).second) continue;
        candidates.push_back({kind, kind_thesis(kind, text), text, origin});
    }

    /* Goal-text fallbacks fill the axes the report did not cover, so there are
     * always at least two hypotheses to compare. */
    const auto add_goal = [&](const char* kind, std::string thesis, std::string mechanism) {
        if (!kinds.insert(kind).second) return;
        candidates.push_back({kind, std::move(thesis), std::move(mechanism), "goal:" + goal.id});
    };
    const std::string target = !goal.target_symbol.empty() ? goal.target_symbol : goal.target_file;
    add_goal("audit",
             "Audit every success criterion against a fresh receipt before trusting the goal: " +
                 goal.statement,
             "re-check each criterion against a persisted artifact");
    add_goal("narrow",
             "Narrow the goal to one measurable target" +
                 (target.empty() ? std::string{} : ": " + target),
             "reduce the goal to a single file/symbol and one metric");
    add_goal("repair",
             "Repair the existing mechanism instead of accreting a new one: " + goal.statement,
             "extend the current implementation and re-measure");
    add_goal("new-oracle",
             "Give the goal an independent oracle so a claim can be checked: " + goal.statement,
             "add a test or benchmark that fails when the claim is false");
    add_goal("simulation", "Model the goal before paying for the real run: " + goal.statement,
             "simulate the expected effect and pre-register the kill line");
    add_goal("new-axis", "Add the missing measurement axis for the goal: " + goal.statement,
             "measure a second dimension (latency, memory, bandwidth) alongside the first");

    std::vector<DiscoveryHypothesis> ranked;
    ranked.reserve(candidates.size());
    for (Candidate& c : candidates) {
        DiscoveryHypothesis h;
        h.kind = std::move(c.kind);
        h.thesis = std::move(c.thesis);
        h.mechanism = std::move(c.mechanism);
        h.source = std::move(c.source);
        const cyber::taste::TasteScore score =
            cyber::taste::score_text(taste, h.thesis + " " + h.mechanism);
        h.taste = score.score;
        h.prior = std::clamp(0.5 + 0.5 * score.score, 0.0, 1.0);
        ranked.push_back(std::move(h));
    }

    /* Deterministic order: taste first, then a seeded tie-break, then content. */
    const std::string seed = std::to_string(config.seed);
    std::stable_sort(ranked.begin(), ranked.end(),
                     [&seed](const DiscoveryHypothesis& a, const DiscoveryHypothesis& b) {
                         if (a.taste != b.taste) return a.taste > b.taste;
                         const std::string ka =
                             cyber::core::sha256_hex(seed + "|" + a.kind + "|" + a.mechanism);
                         const std::string kb =
                             cyber::core::sha256_hex(seed + "|" + b.kind + "|" + b.mechanism);
                         if (ka != kb) return ka < kb;
                         if (a.kind != b.kind) return a.kind < b.kind;
                         return a.mechanism < b.mechanism;
                     });

    if (config.max_hypotheses != 0 && ranked.size() > config.max_hypotheses) {
        ranked.resize(config.max_hypotheses);
    }
    for (size_t i = 0; i < ranked.size(); ++i) {
        char id[32];
        std::snprintf(id, sizeof(id), "h%02zu", i + 1);
        ranked[i].id = id;
    }
    return ranked;
}

DiscoveryResult MetaOrchestrator::discover(const DiscoveryRequest& request) {
    DiscoveryResult out;
    out.goal_id = request.goal.id;
    out.statement = request.goal.statement;

    cyber::diag::BottleneckReport report;
    bool have_report = false;
    if (request.report != nullptr) {
        report = *request.report;
        have_report = true;
    } else if (request.workload != nullptr) {
        report = cyber::diag::diagnose(*request.workload, request.config.diagnose_repeats);
        have_report = true;
    }

    const bool measurable = have_report && report.cls != cyber::diag::BottleneckClass::NoData;
    out.measured = measurable;
    out.bottleneck_class = cyber::diag::bottleneck_class_name(report.cls);
    out.bottleneck_sha = report.sha256;
    out.next_experiments = report.next_experiments;
    if (measurable) {
        out.evidence = report.evidence;
    } else {
        out.bottleneck_nodata =
            !report.nodata.empty() ? report.nodata : std::string(kNodataBottleneck);
    }
    out.hypotheses = derive_hypotheses(request.goal, report, request.taste, request.config);
    /* Production caller of taste::rank: one deterministic aggregate over the
     * ranked set, recorded in the receipt. Taste ranks, it never promotes. */
    {
        std::vector<cyber::taste::TasteScore> taste_scores;
        taste_scores.reserve(out.hypotheses.size());
        for (const DiscoveryHypothesis& h : out.hypotheses) {
            taste_scores.push_back(
                cyber::taste::score_text(request.taste, h.thesis + " " + h.mechanism));
        }
        out.taste_rank = cyber::taste::rank(request.taste, taste_scores);
    }

    /* Seal the receipt, then append its line to the ledger. The receipt binds
     * exactly the decision it records (no wall-clock noise, no ledger seq). */
    const auto seal = [&]() {
        out.receipt_sha = cyber::core::sha256_hex(discovery_canon(out, request.config));
        std::string payload = "\"discovery\":{\"goal_id\":\"" + json_escape(out.goal_id) + "\"";
        payload += ",\"measured\":";
        payload += out.measured ? "true" : "false";
        payload += ",\"bottleneck\":\"" + json_escape(out.bottleneck_class) + "\"";
        if (!out.bottleneck_sha.empty()) {
            payload += ",\"bottleneck_sha\":\"" + json_escape(out.bottleneck_sha) + "\"";
        }
        if (!out.bottleneck_nodata.empty()) {
            payload += ",\"nodata\":\"" + json_escape(out.bottleneck_nodata) + "\"";
        }
        payload += ",\"hypotheses\":" + std::to_string(out.hypotheses.size());
        payload += ",\"taste_rank\":" + json_number(out.taste_rank);
        if (!out.winner_id.empty()) {
            payload += ",\"winner\":\"" + json_escape(out.winner_id) + "\"";
        }
        if (!out.selection_nodata.empty()) {
            payload += ",\"selection_nodata\":\"" + json_escape(out.selection_nodata) + "\"";
        }
        if (!out.tournament_sha.empty()) {
            payload += ",\"tournament_sha\":\"" + json_escape(out.tournament_sha) + "\"";
        }
        payload += ",\"receipt_sha\":\"" + json_escape(out.receipt_sha) + "\"}";
        out.ledger_seq = append_ledger_line(payload);
    };

    if (!measurable) {
        /* No bottleneck: record the typed absence and fall back to the existing
         * planning path. Taste may rank the goal-text hypotheses but never
         * promotes an unmeasured result into a revision. */
        out.selection_nodata = out.bottleneck_nodata;
        seal();
        return out;
    }

    cyber::tour::TournamentConfig tcfg;
    tcfg.max_hypotheses = out.hypotheses.empty() ? 1 : out.hypotheses.size();
    tcfg.max_parallel = request.config.max_parallel;
    tcfg.deadline_ns = request.config.deadline_ns;
    tcfg.min_improvement = request.config.min_improvement;
    tcfg.prototype_timeout_ns = request.config.prototype_timeout_ns;
    cyber::tour::Tournament tournament(tcfg);

    std::vector<bool> used(request.prototypes.size(), false);
    std::vector<cyber::tour::PrototypeSpec> specs;
    std::vector<size_t> spec_hypothesis;
    for (size_t rank = 0; rank < out.hypotheses.size(); ++rank) {
        const DiscoveryHypothesis& h = out.hypotheses[rank];
        size_t pick = request.prototypes.size();
        for (size_t i = 0; i < request.prototypes.size(); ++i) {
            if (used[i]) continue;
            const std::string& key = request.prototypes[i].hyp.id;
            if (key == h.id || key == h.kind || key == "@rank" + std::to_string(rank + 1)) {
                pick = i;
                break;
            }
        }
        if (pick == request.prototypes.size()) continue;
        used[pick] = true;

        cyber::tour::Hypothesis th;
        th.id = h.id;
        th.thesis = h.thesis;
        th.mechanism = h.mechanism;
        th.source = h.source;
        th.prior = h.prior;
        if (!tournament.add(th)) continue;

        cyber::tour::PrototypeSpec spec;
        spec.hyp = th;
        spec.build_and_measure = request.prototypes[pick].build_and_measure;
        specs.push_back(std::move(spec));
        spec_hypothesis.push_back(rank);
    }

    if (specs.empty()) {
        out.selection_nodata = kNodataNoPrototype;
        seal();
        return out;
    }

    out.results = tournament.run(specs);
    out.pareto = tournament.pareto_front();
    out.winner = tournament.winner();
    out.tournament_sha = tournament.receipt_sha256();
    if (!out.winner.has_value()) {
        out.selection_nodata = tournament.selection_nodata();
        seal();
        return out;
    }

    const size_t winner_index = *out.winner;
    const size_t winner_rank =
        winner_index < spec_hypothesis.size() ? spec_hypothesis[winner_index] : 0;
    const DiscoveryHypothesis& winner = out.hypotheses[winner_rank];
    const cyber::tour::PrototypeResult& measurement = out.results[winner_index];
    out.winner_id = winner.id;
    seal();

    GoalRevision revision;
    revision.goal_id = request.goal.id;
    revision.statement =
        request.goal.statement + " [discovery " + winner.kind + ": " + winner.thesis + "]";
    revision.target_file = request.goal.target_file;
    revision.target_symbol = request.goal.target_symbol;
    revision.evidence = "discovery:" + out.receipt_sha + " tournament:" + out.tournament_sha +
                        " winner:" + winner.id + " primary:" + fmt_metric(measurement.primary_metric);
    out.revision = std::move(revision);
    return out;
}

const char* discovery_cutwire_name(DiscoveryCutwire cutwire) noexcept {
    switch (cutwire) {
        case DiscoveryCutwire::UnanchoredGoal:           return "CW_A29_UNANCHORED_GOAL";
        case DiscoveryCutwire::UngroundedDiagnosis:      return "CW_A29_UNGROUNDED_DIAGNOSIS";
        case DiscoveryCutwire::UnanchoredHypothesis:     return "CW_A29_UNANCHORED_HYPOTHESIS";
        case DiscoveryCutwire::PrototypeLeak:            return "CW_A29_PROTOTYPE_LEAK";
        case DiscoveryCutwire::SelfJudged:               return "CW_A29_SELF_JUDGED";
        case DiscoveryCutwire::TastePromotes:            return "CW_A29_TASTE_PROMOTES";
        case DiscoveryCutwire::UnearnedWinner:           return "CW_A29_UNEARNED_WINNER";
        case DiscoveryCutwire::ReceiptWithoutJudge:      return "CW_A29_RECEIPT_WITHOUT_JUDGE";
        case DiscoveryCutwire::OrphanRevision:           return "CW_A29_ORPHAN_REVISION";
        case DiscoveryCutwire::MemoryTamper:             return "CW_A29_MEMORY_TAMPER";
        case DiscoveryCutwire::RetrievalNondeterministic: return "CW_A29_RETRIEVAL_NONDETERMINISTIC";
        case DiscoveryCutwire::ProjectMemoryBleed:       return "CW_A29_PROJECT_MEMORY_BLEED";
        case DiscoveryCutwire::Count:                    break;
    }
    return "CW_A29_UNKNOWN";
}

const char* conductor_node_kind_name(ConductorNodeKind kind) noexcept {
    switch (kind) {
        case ConductorNodeKind::Pipeline: return "pipeline";
        case ConductorNodeKind::Audit:    return "audit";
        case ConductorNodeKind::Retool:   return "retool";
        case ConductorNodeKind::Oracle:   return "oracle";
        case ConductorNodeKind::Planning: return "planning";
        case ConductorNodeKind::Act:      return "act";
        case ConductorNodeKind::Count:    break;
    }
    return "unknown";
}

namespace {

uint64_t conductor_steady_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

ConductorNodeKind kind_for_plan_item(const PlanItem& it) {    const std::string& r = it.last_reason;
    const std::size_t pos = r.rfind("dial:");
    if (pos == std::string::npos) return ConductorNodeKind::Pipeline;
    const std::string tail = r.substr(pos + 5);
    const auto starts = [&tail](const char* key) {
        return tail.rfind(key, 0) == 0;
    };
    if (starts("audit")) return ConductorNodeKind::Audit;
    if (starts("new-oracle")) return ConductorNodeKind::Oracle;
    if (starts("repair") || starts("narrow") || starts("new-axis") ||
        starts("simulation")) {
        return ConductorNodeKind::Retool;
    }
    return ConductorNodeKind::Pipeline;
}

/* Pulls one node's typed nodata out of the deterministic receipt JSON, since
 * DagNode does not expose it. Keys inside a node object are fixed, and the
 * anchor is the node's own "id" (never an artifact's "node_id"). */
std::string receipt_nodata_for(const std::string& receipt, const std::string& id) {
    const std::string anchor = "\"id\":\"" + id + "\"";
    const std::size_t at = receipt.find(anchor);
    if (at == std::string::npos) return {};
    const std::size_t key = receipt.find("\"nodata\":\"", at);
    if (key == std::string::npos) return {};
    std::size_t i = key + 10;
    std::string out;
    while (i < receipt.size()) {
        const char c = receipt[i];
        if (c == '\\' && i + 1 < receipt.size()) {
            const char n = receipt[i + 1];
            if (n == 'n') out.push_back('\n');
            else if (n == 't') out.push_back('\t');
            else if (n == 'r') out.push_back('\r');
            else out.push_back(n);
            i += 2;
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
        ++i;
    }
    return out;
}

} // namespace

std::size_t conductor_node_limit(const ReleasePlan& plan,
                                 const ConductorDagLimits& limits) {
    if (!limits.derive_max_nodes) {
        return limits.max_nodes == 0 ? plan.items.size() : limits.max_nodes;
    }
    /* Ready nodes are the executable plan items: a retired item never runs.
     * Every remaining item becomes a conductor node, so sizing on them means
     * a plan of N ready items is never truncated at the old fixed 64. */
    std::size_t ready = 0;
    for (const PlanItem& it : plan.items) {
        if (it.state == "retired") continue;
        ++ready;
    }
    const std::size_t cap = limits.max_nodes_cap == 0 ? ready : limits.max_nodes_cap;
    return std::min(ready, cap);
}

std::vector<ConductorNodeSpec> plan_conductor_nodes(
    const WorldState& state, const ReleasePlan& plan, const ConductorDagLimits& limits,
    std::vector<std::string>* nodata) {
    std::vector<ConductorNodeSpec> out;
    std::vector<std::string> notes;
    const std::size_t cap = conductor_node_limit(plan, limits);
    std::map<std::string, std::string> node_of_item;
    std::map<std::string, std::string> last_of_goal;
    std::size_t dropped = 0;

    for (const PlanItem& it : plan.items) {
        if (out.size() >= cap) {
            ++dropped;
            continue;
        }
        std::vector<std::string> deps;
        bool upstream_missing = false;
        for (const std::string& dep : it.depends_on) {
            const auto found = node_of_item.find(dep);
            if (found == node_of_item.end()) {
                upstream_missing = true;
                break;
            }
            deps.push_back(found->second);
        }
        const auto goal_dep = last_of_goal.find(it.goal_id);
        if (goal_dep != last_of_goal.end() &&
            std::find(deps.begin(), deps.end(), goal_dep->second) == deps.end()) {
            deps.push_back(goal_dep->second);
        }
        if (upstream_missing) {
            notes.push_back("NODATA:conductor-node-dropped:" + it.id +
                            ":upstream-truncated");
            ++dropped;
            continue;
        }

        ConductorNodeSpec n;
        n.kind = kind_for_plan_item(it);
        n.id = std::string("cn:") + conductor_node_kind_name(n.kind) + ":" + it.id;
        n.goal_id = it.goal_id;
        n.target_file = it.target_file;
        n.target_symbol = it.target_symbol;
        n.depends_on = std::move(deps);
        for (const WorkItem& w : state.queue) {
            if (work_matches_item(it, w)) {
                n.work_id = w.id;
                break;
            }
        }
        n.prompt = "kind=" + std::string(conductor_node_kind_name(n.kind)) +
                   " goal=" + it.goal_id + " target=" + it.target_file + ":" +
                   it.target_symbol + " gate=" + it.expected_gate;
        node_of_item[it.id] = n.id;
        last_of_goal[it.goal_id] = n.id;
        out.push_back(std::move(n));
    }

    if (dropped != 0) {
        notes.push_back("NODATA:conductor-nodes-truncated:" + std::to_string(dropped) +
                        "@max:" + std::to_string(cap));
    }
    if (nodata != nullptr) *nodata = std::move(notes);
    return out;
}

ConductorDagResult run_conductor_dag(const std::vector<ConductorNodeSpec>& nodes,
                                     const ConductorDagLimits& limits,
                                     ConductorNodeExecutor executor,
                                     const std::string& state_db,
                                     bool resume) {
    ConductorDagResult out;
    if (nodes.empty()) {
        out.nodata = "NODATA:conductor-empty";
        return out;
    }
    if (!executor) {
        out.nodata = "NODATA:no-executor";
        return out;
    }

    /* Bound the DAG. A node whose dependency was dropped cannot run: it is
     * dropped too, with the truncation recorded instead of a silent hole. */
    const std::size_t cap = limits.max_nodes == 0 ? nodes.size() : limits.max_nodes;
    std::vector<ConductorNodeSpec> kept;
    std::set<std::string> kept_ids;
    std::size_t dropped = 0;
    for (const ConductorNodeSpec& n : nodes) {
        if (kept.size() >= cap) {
            ++dropped;
            continue;
        }
        bool missing = false;
        for (const std::string& dep : n.depends_on) {
            if (!kept_ids.contains(dep)) {
                missing = true;
                break;
            }
        }
        if (missing) {
            ++dropped;
            continue;
        }
        kept_ids.insert(n.id);
        kept.push_back(n);
    }
    if (dropped != 0) {
        out.nodata = "NODATA:conductor-nodes-truncated:" + std::to_string(dropped) +
                     "@max:" + std::to_string(cap);
    }
    if (kept.empty()) {
        if (!out.nodata.empty()) out.nodata += " ";
        out.nodata += "NODATA:conductor-no-runnable-nodes";
        return out;
    }

    cyber::dag::DagSpec spec;
    spec.name = "conductor";
    spec.seed = "conductor-v1";
    spec.max_parallel = limits.max_parallel == 0 ? 1 : limits.max_parallel;
    if (limits.deadline_ns != 0) {
        spec.deadline_ns = conductor_steady_ns() + limits.deadline_ns;
    }

    std::map<std::string, ConductorNodeSpec> by_id;
    for (const ConductorNodeSpec& n : kept) {
        by_id[n.id] = n;
        cyber::dag::DagNode dn;
        dn.id = n.id;
        dn.kind = conductor_node_kind_name(n.kind);
        dn.prompt = n.prompt.empty() ? ("kind=" + dn.kind + " goal=" + n.goal_id) : n.prompt;
        dn.depends_on = n.depends_on;
        dn.max_attempts = n.max_attempts == 0 ? 1 : n.max_attempts;
        spec.nodes.push_back(std::move(dn));
    }

    std::mutex mu;
    std::map<std::string, uint32_t> attempts;
    std::map<std::string, std::string> nodata_by_id;
    cyber::dag::SessionDag* dag_ptr = nullptr;

    cyber::dag::Executor exec =
        [&](const cyber::dag::DagNode& dn,
            const std::vector<cyber::dag::NodeArtifact>& inputs) -> cyber::dag::NodeResult {
        cyber::dag::NodeResult res;
        const auto found = by_id.find(dn.id);
        if (found == by_id.end()) {
            res.nodata = "NODATA:unknown-conductor-node:" + dn.id;
            return res;
        }
        {
            std::lock_guard lk(mu);
            ++attempts[dn.id];
        }
        const ConductorSteer steer = [dag_ptr](const std::string& id,
                                               const std::string& command) {
            return dag_ptr != nullptr && dag_ptr->steer(id, command);
        };
        ConductorNodeOutcome outcome;
        {
            /* Dependency artifacts are this node's isolated input. Carry their
             * text on a copy of the spec so Act nodes can consume it via
             * {DEPS} without changing the executor signature. */
            ConductorNodeSpec with_inputs = found->second;
            for (const cyber::dag::NodeArtifact& in : inputs) {
                with_inputs.input_texts.push_back(in.text);
            }
            outcome = executor(with_inputs, steer);
        }
        res.ok = outcome.ok;
        res.nodata = outcome.nodata;
        res.instruction_next = outcome.nodata;
        if (!outcome.receipt.empty()) {
            cyber::dag::NodeArtifact a;
            a.node_id = dn.id;
            a.name = "receipt";
            a.sha256 = outcome.receipt;
            a.text = outcome.receipt;
            res.artifacts.push_back(std::move(a));
        }
        std::size_t i = 0;
        for (const std::string& text : outcome.artifacts) {
            cyber::dag::NodeArtifact a;
            a.node_id = dn.id;
            a.name = "artifact-" + std::to_string(i++);
            a.sha256 = cyber::core::sha256_hex(text);
            a.text = text;
            res.artifacts.push_back(std::move(a));
        }
        /* Dependency artifacts are the node's isolated input; their provenance
         * is already in the receipt of the producing node. */
        (void)inputs;
        if (!outcome.ok) {
            std::lock_guard lk(mu);
            nodata_by_id[dn.id] =
                outcome.nodata.empty() ? std::string("NODATA:executor-failed") : outcome.nodata;
        }
        return res;
    };

    const std::string db = state_db.empty() ? std::string(":memory:") : state_db;
    cyber::dag::SessionDag dag(spec, exec, db);
    dag_ptr = &dag;
    std::string err;
    out.ran = resume ? dag.resume(&err) : dag.run(&err);
    dag_ptr = nullptr;
    if (!out.ran && !err.empty()) {
        if (!out.nodata.empty()) out.nodata += " ";
        out.nodata += err;
    }
    out.receipt = dag.receipt();
    out.max_parallel_observed = dag.max_parallel_observed();
    bool deadline_seen = false;
    for (const cyber::dag::DagNode& n : dag.nodes()) {
        ConductorNodeRecord r;
        r.id = n.id;
        r.kind = n.kind;
        r.session_id = n.session_id;
        r.state = cyber::dag::node_state_name(n.state);
        {
            std::lock_guard lk(mu);
            const auto a = attempts.find(n.id);
            r.attempts = a == attempts.end() ? 0 : a->second;
            const auto nd = nodata_by_id.find(n.id);
            if (nd != nodata_by_id.end()) {
                r.nodata = nd->second;
            } else {
                r.nodata = receipt_nodata_for(out.receipt, n.id);
            }
        }
        out.nodes.push_back(std::move(r));
    }
    for (const ConductorNodeRecord& r : out.nodes) {
        if (r.nodata == "NODATA:deadline") deadline_seen = true;
    }
    if (deadline_seen) {
        if (!out.nodata.empty()) out.nodata += " ";
        out.nodata += "NODATA:deadline";
    }
    return out;
}

std::string MetaOrchestrator::import_legacy_homeostasis_jsonl(int64_t ts_ns) {
    if (frontier_wal_ == nullptr || !frontier_wal_->is_open()) {
        return "NODATA:no-wal";
    }
    std::string kv_err;
    const auto existing_marker =
        frontier_wal_->get_kv("preset_bandit_state", "homeostasis_legacy_import",
                              &kv_err);
    if (!kv_err.empty()) {
        return "NODATA:legacy-import-marker-read:" + kv_err;
    }
    if (existing_marker.has_value()) {
        /* The marker is the migration receipt: without a valid pinned source
         * digest the WAL cannot prove what was imported, so refuse as tamper
         * rather than silently trusting a forged marker. */
        const cyber::json::ParseResult parsed =
            cyber::json::parse(existing_marker->value_json, 16);
        std::string pinned_sha;
        bool hex_ok = parsed.ok &&
                      parsed.value.kind == cyber::json::Value::Kind::Object &&
                      cyber::json::read_string(parsed.value, "source_sha256",
                                               &pinned_sha) &&
                      pinned_sha.size() == 64;
        if (hex_ok) {
            for (const char c : pinned_sha) {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                    hex_ok = false;
                    break;
                }
            }
        }
        if (!hex_ok) return "NODATA:legacy-import-marker-tampered";
        return "skipped:already-imported";
    }
    if (homeostasis_ledger_path_.empty()) return "NODATA:no-legacy-sidecar";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(homeostasis_ledger_path_, ec) || ec) {
        return "NODATA:no-legacy-sidecar";
    }
    /* The import is one-shot but must stay inside the daemon RSS envelope. */
    const std::uintmax_t sidecar_bytes = std::filesystem::file_size(homeostasis_ledger_path_, ec);
    if (ec) {
        return "NODATA:legacy-sidecar-unreadable";
    }
    if (sidecar_bytes > (64ull << 20)) {
        return "NODATA:legacy-sidecar-too-large";
    }
    std::ifstream in(homeostasis_ledger_path_);
    if (!in) return "NODATA:legacy-sidecar-unreadable";
    std::vector<std::string> lines;
    std::string line;
    std::string source;
    std::size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (line.empty()) continue;
        /* Validate the entire sidecar before writing any row: a truncated or
         * forged line must reject the import as a typed NODATA, never enter
         * the authoritative table partially. */
        const cyber::json::ParseResult parsed = cyber::json::parse(line, 16);
        std::string cycle_id;
        const bool shape_ok =
            parsed.ok &&
            parsed.value.kind == cyber::json::Value::Kind::Object &&
            cyber::json::read_string(parsed.value, "cycle_id", &cycle_id) &&
            !cycle_id.empty();
        if (!shape_ok) {
            return "NODATA:legacy-sidecar-tampered:line-" +
                   std::to_string(line_no);
        }
        lines.push_back(line);
        source += line;
        source.push_back('\n');
    }
    std::size_t imported = 0;
    std::set<std::string> seen_ids;
    for (const std::string& row : lines) {
        const std::string digest = cyber::core::sha256_hex(row);
        const std::string id = "legacy-jsonl-" + digest.substr(0, 16);
        if (!seen_ids.insert(id).second) continue;
        std::string err;
        if (!frontier_wal_->append_receipt("homeostasis_ticks", id, row, ts_ns,
                                           nullptr, &err)) {
            /* A WAL that already holds this row (marker lost, sidecar re-read)
             * is not a failure: the content-addressed id deduplicates it. */
            if (err.find("UNIQUE") == std::string::npos) {
                return "NODATA:legacy-import-failed:" + err;
            }
            continue;
        }
        ++imported;
    }
    const std::string marker =
        "{\"source\":\"" + json_escape(homeostasis_ledger_path_) +
        "\",\"source_sha256\":\"" + cyber::core::sha256_hex(source) +
        "\",\"rows_seen\":" + std::to_string(lines.size()) +
        ",\"imported\":" + std::to_string(imported) +
        ",\"ts_ns\":" + std::to_string(ts_ns) + "}";
    std::string marker_err;
    if (!frontier_wal_->put_kv("preset_bandit_state", "homeostasis_legacy_import",
                              marker, ts_ns, nullptr, &marker_err)) {
        return "NODATA:legacy-import-marker:" + marker_err;
    }
    return "imported:" + std::to_string(imported);
}

HomeostasisCycleRecord MetaOrchestrator::govern_homeostasis(
    const WorldState& state, const MetaDecision& decision,
    const cyber::arch::MacroArchGraph* mag, std::size_t attempted, std::size_t failed) {
    using cyber::control::HomeostasisParams;
    using cyber::control::HomeostasisReceipt;
    using cyber::control::HomeostasisSignals;

    HomeostasisCycleRecord rec;
    rec.cycle_seq = seq_;
    rec.cycle_id = "meta:" + std::to_string(seq_) + ":" + meta_action_name(decision.action) +
                   ":" + (decision.work_id.empty() ? "none" : decision.work_id);
    rec.head_sha = head_sha_.empty() ? std::string("NODATA:head-sha:unsupplied") : head_sha_;

    /* One writer per fact: when the frontier WAL is attached it is the sole
     * homeostasis authority and the JSONL sidecar is read-only legacy. */
    const bool wal_authority = frontier_wal_ != nullptr && frontier_wal_->is_open();
    bool wal_tick_written = false;
    if (wal_authority) {
        rec.legacy_import = import_legacy_homeostasis_jsonl(
            static_cast<int64_t>(cyber::core::now_ns()));
    }

    std::string notes;
    const auto note = [&notes](const std::string& n) {
        if (!notes.empty()) notes += '\n';
        notes += n;
    };

    HomeostasisSignals signals;
    /* 1. Failure rate from THIS cycle's receipts. No attempt is not a zero
     * failure measurement: it is recorded as a typed absence and fed as 0. */
    if (attempted == 0) {
        signals.failure_rate = 0.0;
        note("NODATA:failure-rate:no-attempts");
    } else {
        signals.failure_rate = std::clamp(
            static_cast<double>(failed) / static_cast<double>(attempted), 0.0, 1.0);
    }
    /* 2. Archive occupancy of the durable bandit ledger. */
    signals.archive_occupancy = std::clamp(
        static_cast<double>(state.bandit.arms.size()) / static_cast<double>(kBanditArmCap),
        0.0, 1.0);
    /* 3. Spread of candidate scores over the live queue. */
    double lo = 0.0;
    double hi = 0.0;
    std::size_t candidates = 0;
    for (const WorkItem& w : state.queue) {
        if (w.state != WorkState::Pending && w.state != WorkState::FailedNodata &&
            w.state != WorkState::Running) {
            continue;
        }
        const double score = static_cast<double>(selection_score(state, w));
        if (candidates == 0) {
            lo = hi = score;
        } else {
            lo = std::min(lo, score);
            hi = std::max(hi, score);
        }
        ++candidates;
    }
    if (candidates >= 2) {
        signals.score_spread = hi - lo;
    } else {
        note("NODATA:score-spread:fewer-than-two-candidates");
    }
    /* 4. Obstruction energy from the MAG's sheaf H^1. An unavailable solve is
     * a typed reason plus 0, never an invented obstruction. */
    if (mag == nullptr) {
        note("NODATA:obstruction:no-mag");
    } else {
        try {
            const cyber::kg::SheafCohomologyReport sheaf =
                cyber::kg::compute_mag_cohomology(*mag);
            if (!sheaf.nodata_reason.empty()) {
                note("NODATA:obstruction:" + sheaf.nodata_reason);
            } else if (sheaf.h1_clamped) {
                note("NODATA:obstruction:sheaf-h1-clamped");
            } else {
                signals.obstruction_energy = static_cast<double>(sheaf.dim_h1);
            }
        } catch (const std::exception& ex) {
            note(std::string("NODATA:obstruction:sheaf-exception:") + ex.what());
        }
    }
    /* Step the 3-timescale HomeostaticGovernor (CBF-QP shield, Welford scaler,
     * Floquet monodromy watchdog) on the same live cycle signals and persist
     * its snapshot into frontier.db when attached. */
    cyber::control::ViabilitySample vs{};
    vs.queue_depth = static_cast<double>(candidates);
    vs.p95_latency = 0.0;
    vs.error_rate = signals.failure_rate;
    vs.cpu_fraction = 0.0;
    vs.wal_lag = signals.obstruction_energy;
    vs.cost_spent = static_cast<double>(state.cycles_used);
    const cyber::control::PiReceipt pi_rec = governor_.tick(signals.failure_rate, 0.05, vs);
    if (pi_rec.floquet_trip) {
        note("FLOQUET_OSCILLATION_TRIP");
    }
    if (wal_authority) {
        const cyber::control::HomeostasisSnapshot snap =
            governor_.snapshot(rec.cycle_seq, rec.head_sha);
        const int64_t ts_ns = static_cast<int64_t>(cyber::core::now_ns());
        std::string wal_err;
        if (frontier_wal_->append_receipt("homeostasis_ticks", rec.cycle_id,
                                          snap.to_json(), ts_ns, nullptr, &wal_err)) {
            wal_tick_written = true;
        } else {
            note("NODATA:frontier-wal-homeostasis-ticks:" + wal_err);
        }
        std::string arms_json = "[";
        for (std::size_t i = 0; i < snap.bandit_arms.size(); ++i) {
            const auto& arm = snap.bandit_arms[i];
            if (i > 0) arms_json += ',';
            arms_json += "{\"preset_id\":\"" + json_escape(arm.preset_id) +
                         "\",\"kp\":" + json_number(arm.kp) +
                         ",\"ki\":" + json_number(arm.ki) +
                         ",\"validated\":" + (arm.validated ? "true" : "false") +
                         ",\"pulls\":" + std::to_string(arm.pulls) +
                         ",\"cum_reward\":" + json_number(arm.cum_reward) +
                         ",\"active\":" + (arm.active ? "true" : "false") + "}";
        }
        arms_json += "]";
        std::string kv_err;
        if (!frontier_wal_->put_kv("preset_bandit_state", "active_arms", arms_json,
                                   ts_ns, nullptr, &kv_err)) {
            note("NODATA:frontier-wal-preset-bandit:" + kv_err);
        }
    }

    rec.signals = signals;
    rec.signal_nodata = notes;

    /* Exactly one control step. A frozen or refused step returns new_params
     * bit-identical to old_params, so nothing below can move. */
    const HomeostasisParams before = homeostasis_.current();
    const HomeostasisReceipt receipt = homeostasis_.step(signals);
    rec.old_params = before;
    rec.new_params = receipt.new_params;
    rec.reason = receipt.reason;
    rec.guard_verdict = receipt.guard_verdict;
    rec.receipt_sha256 = receipt.receipt_sha256;

    HomeostasisKnobs applied = homeostasis_knobs_;
    if (receipt.applied) {
        applied.exploration = std::clamp(
            receipt.new_params.exploration, homeostasis_config_.floor.exploration,
            homeostasis_config_.ceiling.exploration);
        applied.width = std::clamp(receipt.new_params.width,
                                   homeostasis_config_.floor.width,
                                   homeostasis_config_.ceiling.width);
        applied.depth = std::clamp(receipt.new_params.depth,
                                   homeostasis_config_.floor.depth,
                                   homeostasis_config_.ceiling.depth);
        applied.temperature = std::clamp(
            receipt.new_params.temperature, homeostasis_config_.floor.temperature,
            homeostasis_config_.ceiling.temperature);
    }
    homeostasis_knobs_ = applied;
    /* The UCB coefficient is the one knob with an in-file production consumer. */
    bandit_config_.exploration = applied.exploration;
    rec.applied = applied;
    rec.consumer_nodata = homeostasis_temperature_applicable_
                              ? std::string{}
                              : std::string("NODATA:not-applicable:temperature-fixed-at-1");

    /* Persistence authority. With a frontier WAL attached the tick is already
     * in `homeostasis_ticks` (single writer), so the sidecar is never appended
     * to. Without a WAL the legacy JSONL stays the durable fallback. A failed
     * write is recorded as typed NODATA, never silently dropped. */
    if (wal_authority) {
        rec.authority = "wal:homeostasis_ticks";
        rec.ledger_path = wal_tick_written
                              ? std::string("wal:homeostasis_ticks")
                              : std::string("NODATA:frontier-wal-homeostasis-ticks");
        if (wal_tick_written) ++homeostasis_receipts_;
    } else if (homeostasis_ledger_path_.empty()) {
        rec.authority = "NODATA:homeostasis-ledger-unset";
        rec.ledger_path = "NODATA:homeostasis-ledger-unset";
    } else {
        rec.authority = homeostasis_ledger_path_;
        rec.ledger_path = homeostasis_ledger_path_;
        std::ofstream out(homeostasis_ledger_path_, std::ios::app);
        if (!out) {
            rec.ledger_path =
                "NODATA:homeostasis-ledger-unwritable:" + homeostasis_ledger_path_;
        } else {
            const auto params_json = [](const HomeostasisParams& p) {
                return std::string("{\"exploration\":") + json_number(p.exploration) +
                       ",\"width\":" + json_number(p.width) +
                       ",\"depth\":" + json_number(p.depth) +
                       ",\"temperature\":" + json_number(p.temperature) + "}";
            };
            std::string line = "{\"cycle_id\":\"" + json_escape(rec.cycle_id) +
                               "\",\"cycle_seq\":" + std::to_string(rec.cycle_seq) +
                               ",\"head_sha\":\"" + json_escape(rec.head_sha) +
                               "\",\"signals\":{\"failure_rate\":" +
                               json_number(signals.failure_rate) +
                               ",\"archive_occupancy\":" +
                               json_number(signals.archive_occupancy) +
                               ",\"score_spread\":" + json_number(signals.score_spread) +
                               ",\"obstruction_energy\":" +
                               json_number(signals.obstruction_energy) + "},\"signal_nodata\":\"" +
                               json_escape(rec.signal_nodata) + "\",\"old_params\":" +
                               params_json(rec.old_params) + ",\"new_params\":" +
                               params_json(rec.new_params) + ",\"applied\":" +
                               params_json(HomeostasisParams{applied.exploration,
                                                             applied.width, applied.depth,
                                                             applied.temperature}) +
                               ",\"reason\":\"" + json_escape(rec.reason) +
                               "\",\"guard\":\"" + json_escape(rec.guard_verdict) +
                               "\",\"consumer_nodata\":\"" +
                               json_escape(rec.consumer_nodata) +
                               "\",\"receipt_sha256\":\"" +
                               json_escape(rec.receipt_sha256) + "\"}";
            out << line << '\n';
            out.flush();
            if (!out) {
                rec.ledger_path =
                    "NODATA:homeostasis-ledger-write-failed:" + homeostasis_ledger_path_;
            } else {
                ++homeostasis_receipts_;
            }
        }
    }
    last_homeostasis_ = rec;
    return rec;
}

uint64_t MetaOrchestrator::record(const MetaDecision& decision, const std::string& receipt_sha,
                                 const std::string& goal_id) {
    std::string payload =
        "\"goal_id\":\"" + json_escape(goal_id) +
        "\",\"work_id\":\"" + json_escape(decision.work_id) +
        "\",\"action\":\"" + meta_action_name(decision.action) +
        "\",\"reason\":\"" + json_escape(decision.reason) +
        "\",\"receipt_sha\":\"" + json_escape(receipt_sha) + "\"";
    if (!decision.hypothesis.empty()) {
        payload += ",\"hypothesis\":\"" + json_escape(decision.hypothesis) + "\"";
    }
    /* Provenance of everything consulted before planning: context ids are
     * tagged by source (pm:theme, bus:finding, um:unit, hnsw:symbol, ...). */
    if (!decision.context_ids.empty()) {
        payload += ",\"context\":[";
        for (std::size_t i = 0; i < decision.context_ids.size(); ++i) {
            if (i != 0) payload += ',';
            payload += "\"" + json_escape(decision.context_ids[i]) + "\"";
        }
        payload += "]";
    }
    /* Graph items consulted for this decision. A typed NODATA is recorded
     * when the graph or the target was unavailable, never a silent empty. */
    if (!decision.graph_self.graph_node_ids.empty()) {
        payload += ",\"graph_items\":[";
        for (std::size_t i = 0; i < decision.graph_self.graph_node_ids.size(); ++i) {
            if (i != 0) payload += ',';
            payload += "\"" + json_escape(decision.graph_self.graph_node_ids[i]) + "\"";
        }
        payload += "]";
    } else if (!decision.graph_self.nodata.empty()) {
        payload += ",\"graph_nodata\":\"" + json_escape(decision.graph_self.nodata) + "\"";
    }
    if (!decision.graph_self.must_preserve.empty()) {
        payload += ",\"must_preserve\":[";
        for (std::size_t i = 0; i < decision.graph_self.must_preserve.size(); ++i) {
            if (i != 0) payload += ',';
            payload += "\"" + json_escape(decision.graph_self.must_preserve[i]) + "\"";
        }
        payload += "]";
    }
    payload += ",\"context_tokens_used\":" + std::to_string(decision.context_tokens_used);
    payload += ",\"context_token_budget\":" + std::to_string(decision.context_token_budget);
    if (!decision.discovery_hypotheses.empty()) {
        payload += ",\"hypotheses\":[";
        for (std::size_t i = 0; i < decision.discovery_hypotheses.size(); ++i) {
            if (i != 0) payload += ',';
            payload += "\"" + json_escape(decision.discovery_hypotheses[i]) + "\"";
        }
        payload += "]";
    }
    if (!decision.retire_goal_id.empty()) {
        payload += ",\"retire_goal_id\":\"" + json_escape(decision.retire_goal_id) + "\"";
    }
    /* Plan-first ledger: the full plan is recorded once per plan digest, then
     * only its digest; per-item dial progress is recorded on every decision. */
    if (decision.release.has_value()) {
        payload += ",\"plan_ready\":";
        payload += decision.plan_ready ? "true" : "false";
        const std::string& sha = decision.release->plan_sha256;
        bool already = false;
        for (const std::string& prior : ledger_) {
            if (prior.find("\"plan_sha256\":\"" + sha + "\"") != std::string::npos) {
                already = true;
                break;
            }
        }
        if (already) {
            payload += ",\"plan_sha256\":\"" + json_escape(sha) + "\"";
        } else {
            payload += ",\"plan\":" + release_plan_to_json(*decision.release);
        }
    }
    if (!decision.dial_action.empty()) {
        payload += ",\"dial\":{\"class\":\"" + json_escape(decision.dial_class) +
                   "\",\"action\":\"" + json_escape(decision.dial_action) +
                   "\",\"round\":" + std::to_string(decision.dial_round) + "}";
    }
    if (decision.release_record.has_value()) {
        payload += ",\"release\":" + release_record_to_json(*decision.release_record);
    }
    /* Machine-readable closure line: goal + work + receipt + plan/REQ. Only a
     * sealed outcome with a receipt sets this, so a closure field can never
     * appear without a receipt. */
    if (decision.closure) {
        payload += ",\"closure\":true";
        payload += ",\"owning_plan\":\"" + json_escape(decision.closure_plan) + "\"";
        payload += ",\"requirement\":\"" + json_escape(decision.closure_requirement) + "\"";
        std::string key = decision.closure_plan;
        if (!decision.closure_requirement.empty()) {
            if (!key.empty()) key += "/";
            key += decision.closure_requirement;
        }
        payload += ",\"completion\":\"" + json_escape(key) + "\"";
    }
    if (decision.prerequisite.has_value()) {
        const PrerequisiteSpec& p = *decision.prerequisite;
        payload += ",\"prerequisite\":{\"id\":\"" + json_escape(p.id) +
                   "\",\"goal_id\":\"" + json_escape(p.goal_id) +
                   "\",\"cause\":\"" + json_escape(p.cause) +
                   "\",\"reason\":\"" + json_escape(p.reason) +
                   "\",\"depth\":" + std::to_string(p.depth) + "}";
    }
    if (!decision.target_ranking.empty()) {
        payload += ",\"target_ranking\":[";
        for (std::size_t i = 0; i < decision.target_ranking.size(); ++i) {
            if (i != 0) payload += ',';
            payload += "\"" + json_escape(decision.target_ranking[i]) + "\"";
        }
        payload += "]";
    }
    /* Exploration rationale: which arm was chosen, what it had earned, the
     * exploration bonus and the score it competed against. A selection is
     * auditable from this record alone. The revision allocator records the
     * same shape under its own key so one line explains both allocations. */
    const auto bandit_json = [](const BanditChoice& b) {
        return "{\"arm\":\"" + json_escape(b.arm) +
               "\",\"pulls\":" + std::to_string(b.pulls) +
               ",\"reward_mean\":" + json_number(b.reward_mean) +
               ",\"exploration_bonus\":" + json_number(b.exploration_bonus) +
               ",\"ucb\":" + json_number(b.ucb) +
               ",\"base_score\":" + std::to_string(b.base_score) +
               ",\"exploration\":" + json_number(b.exploration) +
               ",\"seed\":" + std::to_string(b.seed) +
               ",\"total_pulls\":" + std::to_string(b.total_pulls) +
               ",\"admissible\":" + std::to_string(b.admissible) +
               ",\"explored\":" + (b.explored ? "true" : "false") + "}";
    };
    if (decision.bandit.has_value()) {
        payload += ",\"bandit\":" + bandit_json(*decision.bandit);
    }
    if (decision.revision_bandit.has_value()) {
        payload += ",\"revision_bandit\":" + bandit_json(*decision.revision_bandit);
    }
    return append_ledger_line(payload);
}

uint64_t MetaOrchestrator::append_ledger_line(const std::string& payload) {
    ++seq_;
    const std::string line =
        "{\"seq\":" + std::to_string(seq_) + "," + payload + "}";
    ledger_.push_back(line);
    if (!ledger_path_.empty()) {
        std::ofstream ofs(ledger_path_, std::ios::app);
        if (ofs) {
            ofs << line << '\n';
            ofs.flush();
        }
    }
    return seq_;
}

bool MetaOrchestrator::replay(std::vector<std::string>* lines) const {
    std::vector<std::string> src = ledger_;
    if (!ledger_path_.empty()) {
        src.clear();
        std::ifstream in(ledger_path_);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty()) src.push_back(line);
        }
    }

    uint64_t expect = 1;
    for (const auto& l : src) {
        const auto p = l.find("\"seq\":");
        if (p == std::string::npos) return false;
        size_t i = p + 6;
        uint64_t v = 0;
        bool any = false;
        while (i < l.size() && l[i] >= '0' && l[i] <= '9') {
            v = v * 10 + static_cast<uint64_t>(l[i] - '0');
            ++i;
            any = true;
        }
        if (!any || v != expect) return false;
        if (l.find("\"action\":\"\"") != std::string::npos) return false;
        ++expect;
    }
    if (lines) *lines = src;
    return true;
}

/* ============================================================================
 * GoalStore - durable goal lifecycle state
 * ========================================================================== */

namespace {

const char* kGoalColumns =
    "id, statement, master_plane, owning_plan, target_file, target_symbol, "
    "state, created_ns, updated_ns, source, receipt_sha, retire_reason, "
    "parked, park_reason, revisions, revision_budget, expansions, expansion_cap, "
    "compile_cmd, test_cmd, bench_cmd, candidate_symbols, candidate_nodata, "
    "prerequisite_goal_id, "
    "prerequisite_of, prerequisite_depth, prerequisite_done, prerequisite_ok, "
    "prerequisite_result, plan_nodata";

/* candidate_symbols is a vector; it is persisted as one newline-separated
 * column. Symbols never contain a newline. */
std::string join_symbols(const std::vector<std::string>& symbols) {
    std::string out;
    for (std::size_t i = 0; i < symbols.size(); ++i) {
        if (i != 0) out.push_back('\n');
        out += symbols[i];
    }
    return out;
}

std::vector<std::string> split_symbols(const std::string& text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size() && !text.empty()) {
        const std::size_t nl = text.find('\n', start);
        const std::string piece = text.substr(
            start, nl == std::string::npos ? std::string::npos : nl - start);
        if (!piece.empty()) out.push_back(piece);
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return out;
}

/* Candidate symbols already indexed for one file. The workspace index is the
 * authoritative symbol ledger, so it is consulted first; an absent/unreadable
 * index is simply empty and the caller falls back to source extraction. */
std::vector<std::string> workspace_candidate_names(const std::string& db_path,
                                                   const std::string& rel_file) {
    std::vector<std::string> out;
    if (db_path.empty() || rel_file.empty()) return out;
    try {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* db = nullptr;
        if (api.open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK ||
            db == nullptr) {
            return out;
        }
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT qname FROM symbols WHERE file=? ORDER BY line, qname LIMIT 64;";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK && stmt != nullptr) {
            (void)api.bind_text(stmt, 1, rel_file.c_str(),
                                static_cast<int>(rel_file.size()),
                                CYBER_SQLITE_TRANSIENT);
            while (api.step(stmt) == SQLITE_ROW) {
                const unsigned char* p = api.column_text(stmt, 0);
                const int n = api.column_bytes(stmt, 0);
                if (p != nullptr && n > 0) {
                    out.emplace_back(reinterpret_cast<const char*>(p),
                                     static_cast<std::size_t>(n));
                }
            }
            (void)api.finalize(stmt);
        }
        (void)api.close_v2(db);
    } catch (const std::exception&) {
        out.clear();
    }
    return out;
}

bool sql_exec(sqlite3* db, const std::string& sql, std::string* err) {
    const auto& api = cyber::sqlite::Api::get();
    char* msg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        if (err) {
            *err = msg != nullptr ? std::string(msg) : std::string(api.errmsg(db));
        }
        if (msg != nullptr) api.free(msg);
        return false;
    }
    return true;
}

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

std::string column_text(sqlite3_stmt* stmt, int col) {
    const auto& api = cyber::sqlite::Api::get();
    const unsigned char* p = api.column_text(stmt, col);
    const int n = api.column_bytes(stmt, col);
    if (p == nullptr || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
}

bool bind_text(sqlite3_stmt* stmt, int idx, const std::string& v) {
    const auto& api = cyber::sqlite::Api::get();
    return api.bind_text(stmt, idx, v.c_str(), static_cast<int>(v.size()),
                         CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
}

} // namespace

std::vector<std::string> derive_candidate_symbols(const std::string& target_file,
                                                  const std::string& repo_root,
                                                  const std::string& workspace_db,
                                                  std::string* nodata) {
    /* The index query returns at most 64 qnames; keeping all of them here
     * means rank_goal_targets (which ranks the stored set with the oracle)
     * sees every candidate instead of an alphabetical first-16 slice. */
    constexpr std::size_t kMaxCandidates = 64;
    std::vector<std::string> out;
    if (nodata != nullptr) nodata->clear();
    if (target_file.empty()) {
        if (nodata != nullptr) *nodata = "NODATA:candidates:no-target-file";
        return out;
    }
    const std::string root = repo_root.empty() ? std::string(".") : repo_root;
    std::filesystem::path target(target_file);
    if (!target.is_absolute()) target = std::filesystem::path(root) / target;
    {
        std::ifstream probe(target, std::ios::binary);
        if (!probe) {
            if (nodata != nullptr) {
                *nodata = "NODATA:candidates:target-unreadable:" + target_file;
            }
            return out;
        }
    }
    std::string rel = target_file;
    if (std::filesystem::path(rel).is_absolute()) {
        std::error_code ec;
        const std::string r = std::filesystem::relative(rel, root, ec).string();
        if (!ec) rel = r;
    }

    /* The workspace index is the durable symbol ledger; consult it first. */
    std::set<std::string> names;
    for (const std::string& n : workspace_candidate_names(workspace_db, rel)) {
        names.insert(n);
    }
    if (names.empty()) {
        cyber::arch::MacroArchGraph graph;
        cyber::arch::FlowStats stats;
        std::string extract_err;
        if (!cyber::arch::extract_call_graph(root, {rel}, graph, &stats, &extract_err)) {
            if (nodata != nullptr) {
                *nodata = (extract_err.empty()
                               ? std::string("NODATA:candidates:extract-failed")
                               : extract_err) +
                          ":" + target_file;
            }
            return out;
        }
        for (const cyber::arch::Node* n : graph.nodes()) {
            if (n->kind != cyber::arch::NodeKind::Symbol || n->name.empty()) continue;
            names.insert(n->name);
        }
    }
    for (const std::string& n : names) {
        if (n.empty()) continue;
        out.push_back(n);
        if (out.size() >= kMaxCandidates) break;
    }
    if (out.empty() && nodata != nullptr) {
        *nodata = "NODATA:candidates:no-symbols:" + target_file;
    }
    return out;
}

void GoalStore::populate_candidates(WorldState& state, const std::string& repo_root,
                                    const std::string& workspace_db,
                                    std::vector<std::string>* nodata) {
    for (Goal& g : state.goals) {
        if (g.state != GoalState::Active || g.target_file.empty()) continue;
        if (!g.candidate_symbols.empty()) continue;
        std::string why;
        g.candidate_symbols = derive_candidate_symbols(g.target_file, repo_root,
                                                       workspace_db, &why);
        g.candidate_nodata = std::move(why);
        if (!g.candidate_nodata.empty() && nodata != nullptr) {
            nodata->push_back(g.id + ":" + g.candidate_nodata);
        }
    }
}

struct GoalStore::Impl {
    sqlite3* db = nullptr;
};

GoalStore::GoalStore(std::string path)
    : path_(std::move(path)), impl_(std::make_unique<Impl>()) {}

GoalStore::~GoalStore() { (void)close(); }

bool GoalStore::open(std::string* err) {
    if (impl_->db != nullptr) return true;
    try {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* db = nullptr;
        const int rc = api.open_v2(
            path_.c_str(), &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nullptr);
        if (rc != SQLITE_OK || db == nullptr) {
            set_err(err, db != nullptr ? std::string(api.errmsg(db))
                                       : std::string("sqlite-open-failed"));
            if (db != nullptr) (void)api.close_v2(db);
            return false;
        }
        impl_->db = db;
        (void)api.busy_timeout(db, 5000);
        if (!sql_exec(db, "PRAGMA journal_mode=WAL;", err)) {
            (void)close();
            return false;
        }
        const char* ddl =
            "CREATE TABLE IF NOT EXISTS goals("
            "id TEXT PRIMARY KEY, statement TEXT NOT NULL, master_plane TEXT,"
            "owning_plan TEXT, target_file TEXT, target_symbol TEXT,"
            "state TEXT NOT NULL, created_ns INTEGER NOT NULL DEFAULT 0,"
            "updated_ns INTEGER NOT NULL DEFAULT 0, source TEXT,"
            "receipt_sha TEXT, retire_reason TEXT,"
            "parked INTEGER NOT NULL DEFAULT 0, park_reason TEXT,"
            "revisions INTEGER NOT NULL DEFAULT 0,"
            "revision_budget INTEGER NOT NULL DEFAULT 3,"
            "expansions INTEGER NOT NULL DEFAULT 0,"
            "expansion_cap INTEGER NOT NULL DEFAULT 3,"
            "compile_cmd TEXT, test_cmd TEXT, bench_cmd TEXT,"
            "candidate_symbols TEXT, candidate_nodata TEXT, prerequisite_goal_id TEXT,"
            "prerequisite_of TEXT, prerequisite_depth INTEGER NOT NULL DEFAULT 0,"
            "prerequisite_done INTEGER NOT NULL DEFAULT 0,"
            "prerequisite_ok INTEGER NOT NULL DEFAULT 0,"
            "prerequisite_result TEXT, plan_nodata TEXT);";
        if (!sql_exec(db, ddl, err)) {
            (void)close();
            return false;
        }
        /* Exploration-allocator statistics live beside the goals, in the same
         * database, but in their own tables: arm -> (pulls, reward sum) and the
         * running total. CREATE IF NOT EXISTS migrates an older store in place
         * without touching the goals schema. */
        const char* bandit_ddl =
            "CREATE TABLE IF NOT EXISTS bandit_arms("
            "arm TEXT PRIMARY KEY, pulls INTEGER NOT NULL DEFAULT 0,"
            "reward_sum REAL NOT NULL DEFAULT 0);"
            "CREATE TABLE IF NOT EXISTS bandit_meta("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL);";
        if (!sql_exec(db, bandit_ddl, err)) {
            (void)close();
            return false;
        }
        /* In-place migration for databases created before the prerequisite
         * columns existed. A duplicate-column error is expected on a fresh
         * database and is ignored; a real failure surfaces on the first query. */
        for (const char* alter : {
                 "ALTER TABLE goals ADD COLUMN candidate_symbols TEXT;",
                 "ALTER TABLE goals ADD COLUMN candidate_nodata TEXT;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_goal_id TEXT;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_of TEXT;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_depth INTEGER NOT NULL DEFAULT 0;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_done INTEGER NOT NULL DEFAULT 0;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_ok INTEGER NOT NULL DEFAULT 0;",
                 "ALTER TABLE goals ADD COLUMN prerequisite_result TEXT;",
                 "ALTER TABLE goals ADD COLUMN plan_nodata TEXT;"}) {
            (void)sql_exec(db, alter, nullptr);
        }
        return true;
    } catch (const std::exception& ex) {
        set_err(err, ex.what());
        return false;
    }
}

bool GoalStore::close() {
    if (impl_->db == nullptr) return true;
    const auto& api = cyber::sqlite::Api::get();
    const int rc = api.close_v2(impl_->db);
    impl_->db = nullptr;
    return rc == SQLITE_OK;
}

bool GoalStore::is_empty(bool* empty, std::string* err) const {
    if (impl_->db == nullptr) {
        set_err(err, "store-not-open");
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, "SELECT COUNT(*) FROM goals;", -1, &stmt, nullptr) !=
            SQLITE_OK ||
        stmt == nullptr) {
        set_err(err, api.errmsg(impl_->db));
        return false;
    }
    bool ok = false;
    if (api.step(stmt) == SQLITE_ROW) {
        if (empty != nullptr) *empty = api.column_int64(stmt, 0) == 0;
        ok = true;
    } else {
        set_err(err, api.errmsg(impl_->db));
    }
    (void)api.finalize(stmt);
    return ok;
}

bool GoalStore::import_tsv(const std::string& tsv_path, std::string* err,
                           const std::string& repo_root,
                           const std::string& workspace_db) {
    std::ifstream in(tsv_path);
    if (!in) {
        set_err(err, "unreadable:" + tsv_path);
        return false;
    }
    WorldState state;
    const uint64_t now = cyber::core::now_ns();
    const auto split_targets = [](const std::string& raw) {
        std::vector<std::string> out;
        std::string cur;
        const auto flush = [&out, &cur]() {
            const size_t b = cur.find_first_not_of(" \t\r\n");
            if (b != std::string::npos) {
                const size_t e = cur.find_last_not_of(" \t\r\n");
                out.push_back(cur.substr(b, e - b + 1));
            }
            cur.clear();
        };
        for (const char c : raw) {
            if (c == ';' || c == ',') flush();
            else cur.push_back(c);
        }
        flush();
        return out;
    };
    std::string line;
    size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> f;
        std::string field;
        std::istringstream ls(line);
        while (std::getline(ls, field, '\t')) f.push_back(field);
        if (f.size() < 6) {
            set_err(err, "malformed-line:" + std::to_string(lineno));
            return false;
        }
        const std::vector<std::string> multi_targets = split_targets(f[3]);
        if (multi_targets.size() > 1) {
            /* A multi-file goal is fanned into one goal/work item per file so
             * the Conductor can run independent components in parallel under
             * its engineering pool; each component carries the shared contract
             * and its sibling file list. */
            for (size_t ti = 0; ti < multi_targets.size(); ++ti) {
                Goal g;
                g.id = ti == 0 ? f[0]
                               : (f[0] + "::f" + std::to_string(ti + 1));
                g.master_plane = f[1];
                g.owning_plan  = f[2];
                g.target_file  = multi_targets[ti];
                g.target_symbol = ti == 0 ? f[4] : std::string();
                g.statement = f[5] + " [multi-file " + f[0] + " component " +
                              std::to_string(ti + 1) + "/" +
                              std::to_string(multi_targets.size()) + ": " +
                              multi_targets[ti] + "]";
                if (f.size() > 6) g.compile_cmd = f[6];
                if (f.size() > 7) g.test_cmd   = f[7];
                if (f.size() > 8) g.bench_cmd  = f[8];
                g.source     = "goals.tsv:multi-file";
                g.created_ns = now;
                g.updated_ns = now;
                state.goals.push_back(std::move(g));
            }
            continue;
        }
        Goal g;
        g.id           = f[0];
        g.master_plane = f[1];
        g.owning_plan  = f[2];
        g.target_file  = f[3];
        g.target_symbol = f[4];
        g.statement    = f[5];
        if (f.size() > 6) g.compile_cmd = f[6];
        if (f.size() > 7) g.test_cmd   = f[7];
        if (f.size() > 8) g.bench_cmd  = f[8];
        g.source     = "goals.tsv";
        g.created_ns = now;
        g.updated_ns = now;
        state.goals.push_back(std::move(g));
    }
    if (state.goals.empty()) {
        set_err(err, "no-goals:" + tsv_path);
        return false;
    }
    if (!repo_root.empty()) {
        /* Derive candidates at import time so the conductor never starts from
         * a goal with no symbol to rank. */
        std::vector<std::string> nodata;
        populate_candidates(state, repo_root, workspace_db, &nodata);
    }
    return save(state, err);
}

bool GoalStore::load(WorldState& state, std::string* err) const {
    if (impl_->db == nullptr) {
        set_err(err, "store-not-open");
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql =
        std::string("SELECT ") + kGoalColumns + " FROM goals ORDER BY id;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        set_err(err, api.errmsg(impl_->db));
        return false;
    }
    state.goals.clear();
    state.queue.clear();
    int rc = SQLITE_ROW;
    while ((rc = api.step(stmt)) == SQLITE_ROW) {
        Goal g;
        int c = 0;
        g.id            = column_text(stmt, c++);
        g.statement     = column_text(stmt, c++);
        g.master_plane  = column_text(stmt, c++);
        g.owning_plan   = column_text(stmt, c++);
        g.target_file   = column_text(stmt, c++);
        g.target_symbol = column_text(stmt, c++);
        g.state = column_text(stmt, c++) == "retired" ? GoalState::Retired
                                                      : GoalState::Active;
        g.created_ns    = static_cast<uint64_t>(api.column_int64(stmt, c++));
        g.updated_ns    = static_cast<uint64_t>(api.column_int64(stmt, c++));
        g.source        = column_text(stmt, c++);
        g.receipt_sha   = column_text(stmt, c++);
        g.retire_reason = column_text(stmt, c++);
        g.parked        = api.column_int(stmt, c++) != 0;
        g.park_reason   = column_text(stmt, c++);
        g.revisions     = static_cast<uint32_t>(api.column_int(stmt, c++));
        g.revision_budget = static_cast<uint32_t>(api.column_int(stmt, c++));
        g.expansions    = static_cast<uint32_t>(api.column_int(stmt, c++));
        g.expansion_cap = static_cast<uint32_t>(api.column_int(stmt, c++));
        g.compile_cmd   = column_text(stmt, c++);
        g.test_cmd      = column_text(stmt, c++);
        g.bench_cmd     = column_text(stmt, c++);
        g.candidate_symbols = split_symbols(column_text(stmt, c++));
        g.candidate_nodata = column_text(stmt, c++);
        g.prerequisite_goal_id = column_text(stmt, c++);
        g.prerequisite_of = column_text(stmt, c++);
        g.prerequisite_depth = static_cast<uint32_t>(api.column_int(stmt, c++));
        g.prerequisite_done = api.column_int(stmt, c++) != 0;
        g.prerequisite_ok = api.column_int(stmt, c++) != 0;
        g.prerequisite_result = column_text(stmt, c++);
        g.plan_nodata = column_text(stmt, c++);
        state.goals.push_back(std::move(g));
    }
    (void)api.finalize(stmt);
    if (rc != SQLITE_DONE) {
        set_err(err, api.errmsg(impl_->db));
        return false;
    }
    /* Arm statistics: durable so exploration survives a restart. A corrupt or
     * absent row is simply not loaded (typed as no pulls, the optimistic
     * prior), never invented. */
    state.bandit = BanditLedger{};
    {
        sqlite3_stmt* bs = nullptr;
        if (api.prepare_v2(impl_->db,
                           "SELECT arm, pulls, reward_sum FROM bandit_arms ORDER BY arm;",
                           -1, &bs, nullptr) == SQLITE_OK &&
            bs != nullptr) {
            while (api.step(bs) == SQLITE_ROW) {
                const std::string arm = column_text(bs, 0);
                if (arm.empty()) continue;
                BanditArm a;
                a.pulls = static_cast<uint32_t>(api.column_int(bs, 1));
                a.reward_sum = api.column_double(bs, 2);
                state.bandit.arms[arm] = a;
            }
            (void)api.finalize(bs);
        }
        sqlite3_stmt* ms = nullptr;
        if (api.prepare_v2(impl_->db,
                           "SELECT value FROM bandit_meta WHERE key='total_pulls';",
                           -1, &ms, nullptr) == SQLITE_OK &&
            ms != nullptr) {
            if (api.step(ms) == SQLITE_ROW) {
                state.bandit.total_pulls =
                    static_cast<uint64_t>(api.column_int64(ms, 0));
            }
            (void)api.finalize(ms);
        }
    }
    for (const Goal& g : state.goals) {
        if (g.state != GoalState::Active) continue;
        WorkItem wi;
        wi.id            = "w:" + g.id;
        wi.goal_id       = g.id;
        wi.target_file   = g.target_file;
        wi.target_symbol = g.target_symbol;
        wi.statement     = g.statement;
        wi.owning_plan   = g.owning_plan;
        wi.master_plane  = g.master_plane;
        wi.compile_cmd   = g.compile_cmd;
        wi.test_cmd      = g.test_cmd;
        wi.bench_cmd     = g.bench_cmd;
        state.queue.push_back(std::move(wi));
    }
    return true;
}

bool GoalStore::save(const WorldState& state, std::string* err) {
    if (impl_->db == nullptr) {
        set_err(err, "store-not-open");
        return false;
    }
    sqlite3* db = impl_->db;
    const auto& api = cyber::sqlite::Api::get();
    if (!sql_exec(db, "BEGIN IMMEDIATE;", err)) return false;
    if (!sql_exec(db, "DELETE FROM goals;", err)) {
        (void)sql_exec(db, "ROLLBACK;", nullptr);
        return false;
    }
    const std::string sql = std::string("INSERT INTO goals(") + kGoalColumns +
                           ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                           "?,?,?,?,?,?,?,?,?);";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        set_err(err, api.errmsg(db));
        (void)sql_exec(db, "ROLLBACK;", nullptr);
        return false;
    }
    bool ok = true;
    for (const Goal& g : state.goals) {
        (void)api.reset(stmt);
        (void)api.clear_bindings(stmt);
        int i = 1;
        ok = bind_text(stmt, i++, g.id) &&
             bind_text(stmt, i++, g.statement) &&
             bind_text(stmt, i++, g.master_plane) &&
             bind_text(stmt, i++, g.owning_plan) &&
             bind_text(stmt, i++, g.target_file) &&
             bind_text(stmt, i++, g.target_symbol) &&
             bind_text(stmt, i++,
                       g.state == GoalState::Retired ? "retired" : "active");
        if (!ok) break;
        (void)api.bind_int64(stmt, i++, static_cast<int64_t>(g.created_ns));
        (void)api.bind_int64(stmt, i++, static_cast<int64_t>(g.updated_ns));
        ok = bind_text(stmt, i++, g.source) &&
             bind_text(stmt, i++, g.receipt_sha) &&
             bind_text(stmt, i++, g.retire_reason);
        if (!ok) break;
        (void)api.bind_int(stmt, i++, g.parked ? 1 : 0);
        ok = bind_text(stmt, i++, g.park_reason);
        if (!ok) break;
        (void)api.bind_int(stmt, i++, static_cast<int>(g.revisions));
        (void)api.bind_int(stmt, i++, static_cast<int>(g.revision_budget));
        (void)api.bind_int(stmt, i++, static_cast<int>(g.expansions));
        (void)api.bind_int(stmt, i++, static_cast<int>(g.expansion_cap));
        ok = bind_text(stmt, i++, g.compile_cmd) &&
             bind_text(stmt, i++, g.test_cmd) &&
             bind_text(stmt, i++, g.bench_cmd) &&
             bind_text(stmt, i++, join_symbols(g.candidate_symbols)) &&
             bind_text(stmt, i++, g.candidate_nodata) &&
             bind_text(stmt, i++, g.prerequisite_goal_id) &&
             bind_text(stmt, i++, g.prerequisite_of);
        if (!ok) break;
        (void)api.bind_int(stmt, i++, static_cast<int>(g.prerequisite_depth));
        (void)api.bind_int(stmt, i++, g.prerequisite_done ? 1 : 0);
        (void)api.bind_int(stmt, i++, g.prerequisite_ok ? 1 : 0);
        ok = bind_text(stmt, i++, g.prerequisite_result) &&
             bind_text(stmt, i++, g.plan_nodata);
        if (!ok) break;
        if (api.step(stmt) != SQLITE_DONE) { ok = false; break; }
    }
    (void)api.finalize(stmt);
    if (!ok) {
        set_err(err, api.errmsg(db));
        (void)sql_exec(db, "ROLLBACK;", nullptr);
        return false;
    }
    /* Arm statistics ride the same transaction as the goals: a crash leaves
     * the previous complete ledger, never a partial one. */
    if (!sql_exec(db, "DELETE FROM bandit_arms;", err) ||
        !sql_exec(db, "DELETE FROM bandit_meta;", err)) {
        (void)sql_exec(db, "ROLLBACK;", nullptr);
        return false;
    }
    {
        sqlite3_stmt* bs = nullptr;
        if (api.prepare_v2(db,
                           "INSERT INTO bandit_arms(arm,pulls,reward_sum)"
                           " VALUES(?1,?2,?3);",
                           -1, &bs, nullptr) != SQLITE_OK ||
            bs == nullptr) {
            set_err(err, api.errmsg(db));
            (void)sql_exec(db, "ROLLBACK;", nullptr);
            return false;
        }
        bool bok = true;
        for (const auto& [arm, a] : state.bandit.arms) {
            (void)api.reset(bs);
            (void)api.clear_bindings(bs);
            if (!bind_text(bs, 1, arm)) {
                bok = false;
                break;
            }
            (void)api.bind_int(bs, 2, static_cast<int>(a.pulls));
            (void)api.bind_double(bs, 3, a.reward_sum);
            if (api.step(bs) != SQLITE_DONE) {
                bok = false;
                break;
            }
        }
        (void)api.finalize(bs);
        if (!bok) {
            set_err(err, api.errmsg(db));
            (void)sql_exec(db, "ROLLBACK;", nullptr);
            return false;
        }
    }
    {
        sqlite3_stmt* ms = nullptr;
        if (api.prepare_v2(db,
                           "INSERT INTO bandit_meta(key,value)"
                           " VALUES('total_pulls',?1);",
                           -1, &ms, nullptr) != SQLITE_OK ||
            ms == nullptr) {
            set_err(err, api.errmsg(db));
            (void)sql_exec(db, "ROLLBACK;", nullptr);
            return false;
        }
        (void)api.bind_int64(ms, 1, static_cast<int64_t>(state.bandit.total_pulls));
        const bool mok = api.step(ms) == SQLITE_DONE;
        (void)api.finalize(ms);
        if (!mok) {
            set_err(err, api.errmsg(db));
            (void)sql_exec(db, "ROLLBACK;", nullptr);
            return false;
        }
    }
    if (!sql_exec(db, "COMMIT;", err)) {
        (void)sql_exec(db, "ROLLBACK;", nullptr);
        return false;
    }
    return true;
}

/* ============================================================================
 * W7 cross-session sync + ArchitectureLedgerBridge
 *
 * W7 (plan 30 §5.7) closes the cross-session loop:
 *   K0  absorb the shared SessionBus into UniversalMemory exactly once
 *       (bus_absorbed is the exactly-once record) and publish terminal work
 *       outcomes through BusSink + MemorySink (content-deduped).
 *   K1  native_gaps::run_incremental() with mtime:size:sha256 cursors, so an
 *       unchanged input costs zero analysis.
 *   K2  route the top unpromoted UpgradeSelf gap into the goal set.
 *
 * The bridge (plan 30 §8.3 L2.5) is the architecture_ledger -> GoalStore
 * producer. It reads proposed/promoted rows, validates a work item with
 * ArchitecturePlanner::validate() against the live MAG, promotes into
 * WorldState (which GoalStore persists), and records every lifecycle step in
 * plan_transitions. The ledger schema written by research_phase.cpp is the
 * authority; the columns this bridge adds are migrated in place.
 * ========================================================================== */

namespace {

using cyber::arch::ArchitecturePlanner;
using cyber::arch::PatchOp;
using cyber::arch::PlanPatch;
using cyber::arch::PlanProposal;

struct LedgerStmt {
    sqlite3_stmt* s = nullptr;
    LedgerStmt() = default;
    LedgerStmt(const LedgerStmt&) = delete;
    LedgerStmt& operator=(const LedgerStmt&) = delete;
    ~LedgerStmt() {
        if (s != nullptr) cyber::sqlite::Api::get().finalize(s);
    }
    bool prepare(sqlite3* db, const char* sql) {
        return cyber::sqlite::Api::get().prepare_v2(db, sql, -1, &s, nullptr) == SQLITE_OK &&
               s != nullptr;
    }
};

bool ledger_has_column(sqlite3* db, const char* table, const char* column) {
    LedgerStmt st;
    const std::string sql = std::string("PRAGMA table_info(") + table + ")";
    if (!st.prepare(db, sql.c_str())) return false;
    const auto& api = cyber::sqlite::Api::get();
    while (api.step(st.s) == SQLITE_ROW) {
        if (column_text(st.s, 1) == column) return true;
    }
    return false;
}

bool ledger_append_transition(sqlite3* db, const std::string& plan_id, const std::string& from,
                              const std::string& to, const std::string& reason,
                              const std::string& receipt) {
    const auto& api = cyber::sqlite::Api::get();
    {
        LedgerStmt sel;
        if (sel.prepare(db,
                        "SELECT 1 FROM plan_transitions WHERE plan_id=?1"
                        " AND from_status=?2 AND to_status=?3 LIMIT 1")) {
            bind_text(sel.s, 1, plan_id);
            bind_text(sel.s, 2, from);
            bind_text(sel.s, 3, to);
            if (api.step(sel.s) == SQLITE_ROW) return true; /* idempotent */
        }
    }
    LedgerStmt ins;
    if (!ins.prepare(db,
                     "INSERT INTO plan_transitions(plan_id,from_status,to_status,"
                     "actor_plane,reason,receipt_sha256,ts_ns)"
                     " VALUES(?1,?2,?3,?4,?5,?6,?7)")) {
        return false;
    }
    bind_text(ins.s, 1, plan_id);
    bind_text(ins.s, 2, from);
    bind_text(ins.s, 3, to);
    bind_text(ins.s, 4, "L2_BRIDGE");
    bind_text(ins.s, 5, reason);
    bind_text(ins.s, 6, receipt);
    api.bind_int64(ins.s, 7, static_cast<int64_t>(cyber::core::now_ns()));
    return api.step(ins.s) == SQLITE_DONE;
}

bool ledger_set_status(sqlite3* db, const std::string& plan_id, const std::string& status,
                       const std::string& goal_id, const std::string& receipt) {
    const auto& api = cyber::sqlite::Api::get();
    LedgerStmt st;
    if (!st.prepare(db,
                    "UPDATE architecture_plan SET status=?1, goal_id=?2,"
                    " receipt_sha256=?3, updated_ns=?4 WHERE plan_id=?5")) {
        return false;
    }
    bind_text(st.s, 1, status);
    bind_text(st.s, 2, goal_id);
    bind_text(st.s, 3, receipt);
    api.bind_int64(st.s, 4, static_cast<int64_t>(cyber::core::now_ns()));
    bind_text(st.s, 5, plan_id);
    return api.step(st.s) == SQLITE_DONE;
}

/* A plan row's live lifecycle state. An empty status means "no such row". */
struct PlanLifecycle {
    std::string status;
    std::string goal_id;
};

PlanLifecycle ledger_lifecycle(sqlite3* db, const std::string& plan_id) {
    PlanLifecycle out;
    LedgerStmt st;
    if (!st.prepare(db,
                    "SELECT status, goal_id FROM architecture_plan WHERE plan_id=?1")) {
        return out;
    }
    bind_text(st.s, 1, plan_id);
    if (cyber::sqlite::Api::get().step(st.s) == SQLITE_ROW) {
        out.status = column_text(st.s, 0);
        out.goal_id = column_text(st.s, 1);
    }
    return out;
}

/* Strict lifecycle (Plan 30 §7.1.2 / REQ-30-11):
 *   proposed -> promoted -> dispatched -> sealed | baseline_refused
 * plus the validation refusal proposed -> baseline_refused. Re-writing the
 * state a row is already in is a no-op. Everything else - notably a direct
 * proposed -> sealed jump - is refused with a typed error. */
bool ledger_transition_allowed(const std::string& from, const std::string& to) {
    if (from == to) return true;
    if (from == "proposed" && to == "promoted") return true;
    if (from == "proposed" && to == "baseline_refused") return true;
    if (from == "promoted" && to == "dispatched") return true;
    if (from == "dispatched" && to == "sealed") return true;
    if (from == "dispatched" && to == "baseline_refused") return true;
    return false;
}

enum class Writeback { Applied, Already, Refused };

/* The single writer for a lifecycle edge. Enforces the strict machine, keeps
 * the status row and the append-only transition log in lockstep, and is
 * idempotent: re-writing the current state adds no row and changes nothing.
 * `goal_id` empty preserves the row's recorded goal id; the receipt is the P6
 * seal SHA for `sealed` and the baseline record id for `baseline_refused`. */
Writeback ledger_writeback(sqlite3* db, const std::string& plan_id, const std::string& to,
                           const std::string& goal_id, const std::string& reason,
                           const std::string& receipt, std::string* error) {
    const PlanLifecycle cur = ledger_lifecycle(db, plan_id);
    if (cur.status.empty()) {
        if (error != nullptr) *error = "NODATA:plan-missing:" + plan_id;
        return Writeback::Refused;
    }
    if (cur.status == to) return Writeback::Already; /* idempotent re-write */
    if (!ledger_transition_allowed(cur.status, to)) {
        if (error != nullptr) {
            *error = "NODATA:illegal-transition:" + cur.status + "->" + to + ":" + plan_id;
        }
        return Writeback::Refused;
    }
    const std::string next_goal = goal_id.empty() ? cur.goal_id : goal_id;
    if (!ledger_set_status(db, plan_id, to, next_goal, receipt)) {
        if (error != nullptr) *error = "NODATA:ledger-update-failed:" + plan_id;
        return Writeback::Refused;
    }
    (void)ledger_append_transition(db, plan_id, cur.status, to, reason, receipt);
    return Writeback::Applied;
}

/* A goal is sealed only by a recorded P6 seal receipt (or the matching
 * retire marker). A bare claim with no receipt is never a seal. */
bool goal_sealed_state(const Goal& g) {
    return !g.receipt_sha.empty() ||
           (g.state == GoalState::Retired && g.retire_reason.rfind("sealed", 0) == 0);
}

enum class GoalVerdict { InFlight, Sealed, Refused };

struct GoalOutcome {
    GoalVerdict verdict = GoalVerdict::InFlight;
    std::string receipt;     /* P6 seal SHA */
    std::string baseline_id; /* baseline record id for a refusal */
    std::string reason;      /* typed reason */
};

/* The completion verdict of a dispatched plan's goal, from persisted state
 * only:
 *   Sealed  - a P6 receipt was recorded (the goal's work all sealed);
 *   Refused - the goal is terminally failed (retired without a seal, or parked
 *             for a terminal reason) and no work under it can still run. The
 *             baseline record id names the goal and the failing work item; the
 *             reason is the recorded typed failure;
 *   InFlight - anything else; the plan stays dispatched.
 * Nothing is guessed: absence of evidence is InFlight, never a seal/refusal. */
GoalOutcome classify_goal_outcome(const WorldState& state, const Goal& g) {
    GoalOutcome out;
    if (goal_sealed_state(g)) {
        out.verdict = GoalVerdict::Sealed;
        out.receipt = g.receipt_sha;
        out.reason = g.retire_reason.empty() ? std::string("P6-sealed") : g.retire_reason;
        return out;
    }

    std::string failure_reason;
    std::string failure_work;
    bool any_live = false;
    for (const WorkItem& w : state.queue) {
        if (w.goal_id != g.id) continue;
        if (w.state == WorkState::Pending || w.state == WorkState::Running) {
            any_live = true;
            continue;
        }
        if (w.state == WorkState::FailedNodata || w.state == WorkState::Escalated ||
            w.state == WorkState::Abandoned) {
            if (failure_work.empty() || w.id < failure_work) failure_work = w.id;
            if (failure_reason.empty() && !w.last_reason.empty()) {
                failure_reason = w.last_reason;
            }
        }
    }
    const bool terminal_park =
        g.parked && !g.park_reason.empty() && g.park_reason != "sealed" &&
        g.park_reason.rfind("prerequisite-pending:", 0) != 0;
    const bool terminal = g.state == GoalState::Retired || terminal_park;
    if (!terminal || any_live) return out; /* still in flight */

    out.verdict = GoalVerdict::Refused;
    if (!failure_reason.empty()) {
        out.reason = failure_reason;
    } else if (g.state == GoalState::Retired && !g.retire_reason.empty()) {
        out.reason = g.retire_reason;
    } else if (!g.park_reason.empty()) {
        out.reason = g.park_reason;
    } else {
        out.reason = "NODATA:no-refusal-reason";
    }
    out.baseline_id =
        "baseline:" + g.id + ":" + (failure_work.empty() ? std::string("goal") : failure_work);
    return out;
}

bool path_inside(const std::string& root, const std::string& file) {
    if (root.empty() || file.empty()) return true;
    std::error_code ec;
    const std::filesystem::path r = std::filesystem::weakly_canonical(root, ec);
    if (ec) return true;
    const std::filesystem::path f = std::filesystem::weakly_canonical(
        std::filesystem::path(file).is_absolute() ? std::filesystem::path(file) : r / file, ec);
    if (ec) return true;
    const std::string rs = r.string();
    const std::string fs = f.string();
    return fs == rs ||
           fs.rfind(rs + std::string(1, std::filesystem::path::preferred_separator), 0) == 0;
}

/* Anchors a ledger proposal in the live MAG: the target node itself when it is
 * a Requirement/Invariant/Capability, otherwise an adjacent one.  With no
 * target the first anchor-kind node by id is used (deterministic). */
const Node* bridge_anchor(const MacroArchGraph& mag, const std::string& target_file,
                          const std::string& target_symbol) {
    const auto is_anchor = [](NodeKind k) {
        return k == NodeKind::Requirement || k == NodeKind::Invariant ||
               k == NodeKind::Capability;
    };
    const Node* target = nullptr;
    for (const Node* n : mag.nodes()) {
        if (target == nullptr && !target_file.empty()) {
            for (const char* key : {"rel_path", "file", "path"}) {
                const auto it = n->attrs.find(key);
                if (it != n->attrs.end() && it->second == target_file) target = n;
            }
        }
        if (target == nullptr && !target_symbol.empty()) {
            for (const char* key : {"qname", "symbol", "name"}) {
                const auto it = n->attrs.find(key);
                if (it != n->attrs.end() && it->second == target_symbol) target = n;
            }
        }
    }
    if (target == nullptr) {
        for (const Node* n : mag.nodes()) {
            if (is_anchor(n->kind)) return n;
        }
        return nullptr;
    }
    if (is_anchor(target->kind)) return target;
    for (const Edge* e : mag.edges_of(target->id, true)) {
        const Node* other = mag.node(e->to);
        if (other != nullptr && is_anchor(other->kind)) return other;
    }
    for (const Edge* e : mag.edges_of(target->id, false)) {
        const Node* other = mag.node(e->from);
        if (other != nullptr && is_anchor(other->kind)) return other;
    }
    return nullptr;
}

/* Resolves the (master_plane, owning_plan) a proposal will carry: the ledger
 * row's own value when it names one, otherwise the live MAG anchor's. There is
 * no third source: a proposal that names neither is refused (no orphan work),
 * never promoted under an invented default. */
bool bridge_resolve_authority(const std::string& plan_id, const std::string& row_plane,
                              const std::string& row_plan, const Node& anchor,
                              std::string* plane_out, std::string* plan_out,
                              std::string* reason) {
    *plane_out = !row_plane.empty() ? row_plane : anchor.master_plane;
    *plan_out = !row_plan.empty() ? row_plan : anchor.owning_plan;
    if (plane_out->empty()) {
        *reason = "NODATA:missing-master-plane:" + plan_id;
        return false;
    }
    if (plan_out->empty()) {
        *reason = "NODATA:missing-owning-plan:" + plan_id;
        return false;
    }
    reason->clear();
    return true;
}

bool bridge_validate(const MacroArchGraph& mag, const std::string& plan_id,
                     const std::string& title, const std::string& statement,
                     const std::string& target_file, const std::string& target_symbol,
                     const std::string& row_master_plane, const std::string& row_owning_plan,
                     std::string* reason, std::string* anchor_out,
                     std::string* master_plane_out, std::string* owning_plan_out) {
    const Node* anchor = bridge_anchor(mag, target_file, target_symbol);
    if (anchor == nullptr) {
        *reason = "NODATA:no-anchor";
        return false;
    }
    std::string plane;
    std::string owning;
    if (!bridge_resolve_authority(plan_id, row_master_plane, row_owning_plan, *anchor,
                                 &plane, &owning, reason)) {
        return false;
    }
    PlanProposal proposal;
    proposal.goal_id = plan_id;
    PlanPatch patch;
    patch.op = PatchOp::AddWorkItem;
    patch.node.id = "wi:arch:" + plan_id;
    patch.node.name = title.empty() ? plan_id : title;
    patch.node.kind = NodeKind::WorkItem;
    patch.node.master_plane = plane;
    patch.node.owning_plan = owning;
    patch.node.evidence = EvidenceState::Target;
    if (!target_file.empty()) patch.node.attrs["rel_path"] = target_file;
    if (!target_symbol.empty()) patch.node.attrs["qname"] = target_symbol;
    patch.edge.from = patch.node.id;
    patch.edge.to = anchor->id;
    patch.edge.kind = EdgeKind::DerivedFrom;
    patch.rationale = statement.empty() ? "architecture ledger proposal " + plan_id : statement;
    patch.evidence = "architecture_plan:" + plan_id;
    proposal.rationale = patch.rationale;
    proposal.patches.push_back(std::move(patch));

    ArchitecturePlanner planner;
    std::string invalid;
    if (!planner.validate(mag, proposal, &invalid)) {
        *reason = "NODATA:validate:" + invalid;
        return false;
    }
    anchor_out->assign(anchor->id);
    master_plane_out->assign(plane);
    owning_plan_out->assign(owning);
    reason->clear();
    return true;
}

std::string cyber_dir_from_context(const ContextSourceConfig& cfg, std::string* repo_root) {
    std::filesystem::path p;
    if (!cfg.project_memory_dir.empty()) {
        p = cfg.project_memory_dir;
    } else if (!cfg.session_bus_db.empty()) {
        p = cfg.session_bus_db;
    } else if (!cfg.universal_memory_db.empty()) {
        p = cfg.universal_memory_db;
    } else if (!cfg.workspace_db.empty()) {
        p = cfg.workspace_db;
    }
    if (p.empty()) return {};
    std::error_code ec;
    std::filesystem::path dir =
        std::filesystem::is_directory(p, ec) && !ec ? p : p.parent_path();
    if (dir.filename() == "project_memory") dir = dir.parent_path();
    /* Runtime sources are commonly supplied below .cyber (e.g.
     * .cyber/evolution/prompt_memory). The ledger lives at the repository's
     * .cyber root, so climb to the nearest ancestor named .cyber instead of
     * looking for architecture_ledger.db inside the corpus subdirectory. */
    for (std::filesystem::path probe = dir; !probe.empty();) {
        if (probe.filename() == ".cyber") {
            dir = probe;
            break;
        }
        const std::filesystem::path parent = probe.parent_path();
        if (parent == probe) break;
        probe = parent;
    }
    if (dir.empty()) return {};
    if (repo_root != nullptr) {
        *repo_root = dir.filename() == ".cyber" ? dir.parent_path().string() : dir.string();
    }
    return dir.string();
}

LedgerBridgeStats drain_architecture_ledger(WorldState& state, const MacroArchGraph* mag,
                                            const std::string& ledger_db,
                                            const std::string& repo_root) {
    LedgerBridgeStats stats;
    std::error_code ec;
    if (ledger_db.empty() || !std::filesystem::is_regular_file(ledger_db, ec) || ec) {
        return stats; /* the normal case: no ledger yet, no noise */
    }
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    if (api.open_v2(ledger_db.c_str(), &db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK ||
        db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        stats.notes.push_back("NODATA:ledger-unreadable");
        return stats;
    }
    struct DbCloser {
        sqlite3* db;
        ~DbCloser() {
            if (db != nullptr) cyber::sqlite::Api::get().close_v2(db);
        }
    } closer{db};
    (void)api.busy_timeout(db, 5000);

    std::string err;
    (void)sql_exec(db, "PRAGMA journal_mode=WAL;", &err);
    if (!ledger_has_column(db, "architecture_plan", "plan_id")) {
        stats.notes.push_back("NODATA:no-architecture-plan-table");
        return stats;
    }
    (void)sql_exec(db,
                   "CREATE TABLE IF NOT EXISTS plan_transitions("
                   " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                   " plan_id TEXT NOT NULL,"
                   " from_status TEXT NOT NULL,"
                   " to_status TEXT NOT NULL,"
                   " actor_plane TEXT NOT NULL,"
                   " reason TEXT NOT NULL,"
                   " receipt_sha256 TEXT NOT NULL DEFAULT '',"
                   " ts_ns INTEGER NOT NULL);",
                   &err);
    (void)sql_exec(
        db, "CREATE INDEX IF NOT EXISTS idx_plan_transitions"
            " ON plan_transitions(plan_id, to_status);",
        &err);
    if (!ledger_has_column(db, "architecture_plan", "goal_id")) {
        (void)sql_exec(db,
                       "ALTER TABLE architecture_plan ADD COLUMN goal_id TEXT NOT NULL"
                       " DEFAULT '';",
                       nullptr);
    }
    if (!ledger_has_column(db, "architecture_plan", "receipt_sha256")) {
        (void)sql_exec(db,
                       "ALTER TABLE architecture_plan ADD COLUMN receipt_sha256 TEXT NOT NULL"
                       " DEFAULT '';",
                       nullptr);
    }
    /* Authority columns (Plan 30 §7.1.2, CW_R20_NO_ORPHAN_WORK). A row that
     * names its plane/plan carries it into the promoted goal; an older row that
     * does not falls back to the live MAG anchor, and is refused when that
     * anchor cannot name them either. */
    for (const char* column : {"master_plane", "owning_plan"}) {
        if (!ledger_has_column(db, "architecture_plan", column)) {
            const std::string ddl =
                std::string("ALTER TABLE architecture_plan ADD COLUMN ") + column +
                " TEXT NOT NULL DEFAULT '';";
            (void)sql_exec(db, ddl, nullptr);
        }
    }

    struct Row {
        std::string plan_id, title, statement, target_file, target_symbol, acceptance, status;
        std::string master_plane, owning_plan;
        int64_t updated_ns = 0;
    };
    std::vector<Row> rows;
    {
        LedgerStmt st;
        if (!st.prepare(db,
                        "SELECT plan_id, title, statement, target_file, target_symbol,"
                        " acceptance, status, updated_ns, master_plane, owning_plan"
                        " FROM architecture_plan"
                        " WHERE status IN ('proposed','promoted','dispatched')"
                        " ORDER BY updated_ns ASC, plan_id ASC")) {
            stats.notes.push_back("NODATA:ledger-select-failed");
            return stats;
        }
        while (api.step(st.s) == SQLITE_ROW) {
            Row r;
            r.plan_id = column_text(st.s, 0);
            r.title = column_text(st.s, 1);
            r.statement = column_text(st.s, 2);
            r.target_file = column_text(st.s, 3);
            r.target_symbol = column_text(st.s, 4);
            r.acceptance = column_text(st.s, 5);
            r.status = column_text(st.s, 6);
            r.updated_ns = api.column_int64(st.s, 7);
            r.master_plane = column_text(st.s, 8);
            r.owning_plan = column_text(st.s, 9);
            rows.push_back(std::move(r));
        }
    }

    const auto goal_of = [&state](const std::string& id) -> Goal* {
        for (Goal& g : state.goals) {
            if (g.id == id) return &g;
        }
        return nullptr;
    };

    /* One write per plan per generation: a row handled on the forward leg is
     * never re-proposed later in the same drain (no re-dispatch loop). */
    std::set<std::string> handled;
    for (const Row& r : rows) {
        ++stats.examined;
        if (!handled.insert(r.plan_id).second) continue;
        const std::string goal_id = "g:arch:" + r.plan_id;

        /* ---------------- Forward leg: proposed -> promoted -> dispatched -- */
        if (r.status == "proposed") {
            Goal* existing = goal_of(goal_id);
            if (existing != nullptr) {
                const GoalOutcome pre = classify_goal_outcome(state, *existing);
                if (pre.verdict == GoalVerdict::Sealed) {
                    /* (c) The completion state is only reachable through
                     * dispatch: a direct proposed -> sealed jump is refused
                     * with a typed error and recorded as a refusal. */
                    const std::string illegal =
                        "NODATA:illegal-transition:proposed->sealed:" + r.plan_id;
                    std::string err;
                    (void)ledger_writeback(db, r.plan_id, "sealed", goal_id,
                                           "seal before dispatch", pre.receipt, &err);
                    if (ledger_writeback(db, r.plan_id, "baseline_refused", goal_id, illegal,
                                         "", nullptr) == Writeback::Applied) {
                        ++stats.refused;
                    }
                    stats.notes.push_back(illegal);
                    continue;
                }
                if (pre.verdict == GoalVerdict::Refused) {
                    /* (b) A refuted plan is never re-proposed: record the
                     * refusal and stop. */
                    if (ledger_writeback(db, r.plan_id, "baseline_refused", goal_id,
                                         pre.reason, pre.baseline_id,
                                         nullptr) == Writeback::Applied) {
                        ++stats.refused;
                    }
                    continue;
                }
            }

            std::string refusal;
            if (r.statement.empty()) {
                refusal = "NODATA:empty-statement";
            } else if (r.acceptance.empty()) {
                refusal = "NODATA:no-acceptance";
            } else if (!path_inside(repo_root, r.target_file)) {
                refusal = "NODATA:not-harness-scope:" + r.target_file;
            } else if (mag == nullptr) {
                /* No structural judge this cycle: leave the row proposed and say
                 * so. Absence of a reviewer is not a refusal. */
                stats.notes.push_back("NODATA:no-mag:" + r.plan_id);
                continue;
            }
            std::string anchor;
            std::string authority_plane;
            std::string authority_plan;
            if (refusal.empty() &&
                !bridge_validate(*mag, r.plan_id, r.title, r.statement, r.target_file,
                                 r.target_symbol, r.master_plane, r.owning_plan, &refusal,
                                 &anchor, &authority_plane, &authority_plan)) {
                /* already a typed reason */
            }
            if (!refusal.empty()) {
                if (ledger_writeback(db, r.plan_id, "baseline_refused", "", refusal, "",
                                     nullptr) == Writeback::Applied) {
                    ++stats.refused;
                }
                continue;
            }

            if (existing == nullptr) {
                const uint64_t now = cyber::core::now_ns();
                Goal g;
                g.id = goal_id;
                g.statement = r.statement;
                g.target_file = r.target_file;
                g.target_symbol = r.target_symbol;
                g.master_plane = authority_plane;
                g.owning_plan = authority_plan;
                g.source = "architecture_ledger:" + r.plan_id;
                g.created_ns = now;
                g.updated_ns = now;
                state.goals.push_back(std::move(g));

                WorkItem wi;
                wi.id = "w:" + goal_id;
                wi.goal_id = goal_id;
                wi.target_file = r.target_file;
                wi.target_symbol = r.target_symbol;
                wi.statement = r.statement;
                wi.owning_plan = authority_plan;
                wi.master_plane = authority_plane;
                state.queue.push_back(std::move(wi));
                state.release_plan.reset();
                ++stats.promoted;
            } else {
                ++stats.already;
            }
            (void)ledger_writeback(db, r.plan_id, "promoted", goal_id,
                                   "validated anchor=" + anchor, "", nullptr);
            (void)ledger_writeback(db, r.plan_id, "dispatched", goal_id, "work queued", "",
                                   nullptr);
            ++stats.dispatched;
            continue;
        }

        if (r.status == "promoted") {
            /* Recovery path: promoted externally (or a crash between the two
             * transitions) - make sure the work is queued, then dispatch. */
            Goal* g = goal_of(goal_id);
            if (g == nullptr) {
                stats.notes.push_back("NODATA:promoted-goal-missing:" + r.plan_id);
                continue;
            }
            bool queued = false;
            for (const WorkItem& w : state.queue) {
                if (w.goal_id == goal_id) queued = true;
            }
            if (!queued) {
                WorkItem wi;
                wi.id = "w:" + goal_id;
                wi.goal_id = goal_id;
                wi.target_file = g->target_file;
                wi.target_symbol = g->target_symbol;
                wi.statement = g->statement;
                wi.owning_plan = g->owning_plan;
                wi.master_plane = g->master_plane;
                wi.compile_cmd = g->compile_cmd;
                wi.test_cmd = g->test_cmd;
                wi.bench_cmd = g->bench_cmd;
                state.queue.push_back(std::move(wi));
            }
            (void)ledger_writeback(db, r.plan_id, "dispatched", goal_id, "work queued", "",
                                   nullptr);
            ++stats.dispatched;
            /* fall through: a just-dispatched plan still gets its completion
             * write-back in this generation. */
        }

        /* ---------------- Write-back leg: dispatched -> sealed | refused -- */
        Goal* g = goal_of(goal_id);
        if (g == nullptr) {
            /* (e) The goal vanished: never guess a seal or a refusal. */
            stats.notes.push_back("NODATA:goal-missing:" + r.plan_id + ":stays-dispatched");
            continue;
        }
        const GoalOutcome outcome = classify_goal_outcome(state, *g);
        if (outcome.verdict == GoalVerdict::Sealed) {
            if (outcome.receipt.empty()) {
                /* A seal claim with no receipt is not a seal: stay dispatched. */
                stats.notes.push_back("NODATA:sealed-without-receipt:" + r.plan_id);
                continue;
            }
            std::string err;
            const Writeback wr =
                ledger_writeback(db, r.plan_id, "sealed", goal_id, outcome.reason,
                                 outcome.receipt, &err);
            if (wr == Writeback::Applied) {
                ++stats.sealed;
            } else if (wr == Writeback::Refused) {
                stats.notes.push_back(err);
            }
            continue;
        }
        if (outcome.verdict == GoalVerdict::Refused) {
            std::string err;
            const Writeback wr =
                ledger_writeback(db, r.plan_id, "baseline_refused", goal_id, outcome.reason,
                                 outcome.baseline_id, &err);
            if (wr == Writeback::Applied) {
                ++stats.refused;
            } else if (wr == Writeback::Refused) {
                stats.notes.push_back(err);
            }
            continue;
        }
        /* In flight: the plan stays dispatched until real evidence lands. */
    }
    return stats;
}

W7Stats run_w7_sync(const ContextSourceConfig& cfg, const std::string& cyber_dir,
                    const std::string& repo_root, WorldState& state) {
    W7Stats out;
    std::error_code ec;
    const std::string bus_path =
        cfg.session_bus_db.empty() ? cyber_dir + "/session_bus.db" : cfg.session_bus_db;
    const std::string umem_path = cfg.universal_memory_db.empty()
                                      ? cyber_dir + "/universal_memory.db"
                                      : cfg.universal_memory_db;
    const bool bus_exists = std::filesystem::is_regular_file(bus_path, ec) && !ec;
    const bool umem_exists = std::filesystem::is_regular_file(umem_path, ec) && !ec;

    /* K0: absorb exactly once, then publish terminal outcomes (content
     * deduped by the bus and by umem's semantic id, so a repeat is a no-op). */
    if (bus_exists && umem_exists) {
        cyber::bus::SessionBus bus;
        cyber::umem::UniversalMemory memory;
        std::string err;
        if (bus.open(bus_path, err) && memory.open(umem_path, err)) {
            const std::size_t umem_before = memory.count(cyber::umem::UnitState::Count);
            if (bus.absorb_into(memory, cfg.project, err)) {
                /* Exactly-once is the bus's record; report whether THIS call
                 * actually added anything, not merely that it succeeded. */
                out.absorbed =
                    memory.count(cyber::umem::UnitState::Count) > umem_before;
            } else {
                out.notes.push_back("NODATA:w7-absorb:" + err);
            }
            const std::size_t bus_before = bus.count();
            cyber::bus::BusSink bus_sink(bus);
            cyber::umem::MemorySink memory_sink(memory);
            for (const WorkItem& w : state.queue) {
                if (w.state != WorkState::Sealed && w.state != WorkState::FailedNodata &&
                    w.state != WorkState::Escalated && w.state != WorkState::Abandoned) {
                    continue;
                }
                const Goal* g = nullptr;
                for (const Goal& x : state.goals) {
                    if (x.id == w.goal_id) g = &x;
                }
                cyber::umem::CycleRecord rec;
                rec.session = "cyberd:meta";
                rec.project = cfg.project;
                rec.target = !w.target_file.empty() ? w.target_file : w.target_symbol;
                rec.sealed = w.state == WorkState::Sealed;
                rec.reason = w.last_reason;
                rec.receipt_sha = g != nullptr ? g->receipt_sha : "";
                std::string bus_err;
                std::string mem_err;
                (void)bus_sink.record_cycle(rec, bus_err);
                (void)memory_sink.record_cycle(rec, mem_err);
            }
            /* Content dedupe makes a repeat publish a no-op: count rows, not
             * calls. */
            out.published = bus.count() > bus_before ? bus.count() - bus_before : 0;
            /* K0 contradiction surface: never auto-merged. The top pair is
             * offered as a U18 decision card when an operator inbox exists;
             * the count always rides in the ledger line. */
            const auto conflicts = bus.conflicts();
            out.conflicts = conflicts.size();
            if (!conflicts.empty()) {
                const std::string inbox_path = cyber_dir + "/operator_inbox.db";
                if (std::filesystem::is_regular_file(inbox_path, ec) && !ec) {
                    try {
                        cyber::inbox::OperatorInbox inbox(inbox_path);
                        const auto& c = conflicts.front();
                        const std::string card =
                            "fork: resolve contradiction on " + c.first.topic + "\n"
                            "option:1 keep " + c.first.id.substr(0, 12) +
                            "; blast-radius=1 topic; cost=0\n"
                            "option:2 keep " + c.second.id.substr(0, 12) +
                            "; blast-radius=1 topic; cost=0\n"
                            "default: keep the earlier finding\n"
                            "timeout: expire after 1h\n"
                            "exhausted:session_bus\n"
                            "exhausted:universal_memory\n";
                        /* 50 = U18 blocking priority band (operator_inbox.cpp). */
                        (void)inbox.ask("contradiction on " + c.first.topic + ": " +
                                            c.first.text + " vs " + c.second.text,
                                        card, cfg.project, 50);
                    } catch (const std::exception& ex) {
                        out.notes.push_back("NODATA:w7-inbox:" + std::string(ex.what()));
                    }
                }
            }
        } else {
            out.notes.push_back("NODATA:w7-store-open:" + err);
        }
    }

    /* K1: incremental native-gap scan. Only runs when there is something to
     * scan, so a fixture directory is never turned into harness state. */
    const bool have_gap_sources =
        bus_exists || !cfg.workspace_db.empty() ||
        std::filesystem::is_regular_file(cyber_dir + "/native_gaps.jsonl", ec);
    if (have_gap_sources) {
        const std::string gap_jsonl = cyber_dir + "/native_gaps.jsonl";
        const std::string cursor_path = cyber_dir + "/native_gaps.cursor";
        cyber::gaps::GapLedger ledger;
        std::string err;
        if (ledger.open(gap_jsonl, err)) {
            cyber::gaps::GapInputs in;
            in.max_gaps = 200;
            if (!cfg.workspace_db.empty() &&
                std::filesystem::is_regular_file(cfg.workspace_db, ec)) {
                in.workspace_db = cfg.workspace_db;
            }
            if (bus_exists) in.session_bus_db = bus_path;
            if (!repo_root.empty()) in.harness_roots.push_back(repo_root);
            if (!cfg.project_memory_dir.empty()) {
                std::vector<std::filesystem::path> files;
                for (const auto& ent :
                     std::filesystem::directory_iterator(cfg.project_memory_dir, ec)) {
                    if (ent.is_regular_file(ec)) files.push_back(ent.path());
                }
                std::sort(files.begin(), files.end());
                const std::size_t cap = cfg.max_transcripts == 0 ? 1 : cfg.max_transcripts;
                if (files.size() > cap) files.resize(cap);
                for (const auto& p : files) {
                    in.project_memory_md.push_back(read_bounded_text(p, 1u << 20));
                }
            }
            cyber::gaps::GapCursor cursor = cyber::gaps::GapCursor::load(cursor_path, &err);
            const cyber::gaps::GapReport report =
                cyber::gaps::run_incremental(in, ledger, &cursor, &err);
            out.gaps = report.gaps.size();
            out.gaps_sha = report.sha256;
            for (const std::string& n : report.nodata) {
                if (n == "NODATA:incremental:no-changes") continue; /* the good case */
                out.notes.push_back(n);
            }
            if (!cursor.save(cursor_path, &err)) {
                out.notes.push_back("NODATA:cursor-save:" + err);
            }

            /* K2: route at most one unpromoted UpgradeSelf gap per run. */
            for (const cyber::gaps::NativeGap& gap : ledger.pending(8)) {
                if (gap.disposition != cyber::gaps::GapDisposition::UpgradeSelf) continue;
                const std::string gid = "g:gap:" + gap.id.substr(0, 16);
                bool exists = false;
                for (const Goal& g : state.goals) {
                    if (g.id == gid) exists = true;
                }
                if (exists) continue;
                Goal g;
                g.id = gid;
                g.statement = "Close native gap: " + gap.capability;
                g.target_file = gap.source_path;
                g.source = "native_gap:" + gap.id;
                g.master_plane = "L2";
                g.owning_plan = "Plan 30";
                g.created_ns = cyber::core::now_ns();
                g.updated_ns = g.created_ns;
                state.goals.push_back(std::move(g));
                WorkItem wi;
                wi.id = "w:" + gid;
                wi.goal_id = gid;
                wi.target_file = gap.source_path;
                wi.statement = g.statement;
                wi.owning_plan = g.owning_plan;
                wi.master_plane = g.master_plane;
                state.queue.push_back(std::move(wi));
                state.release_plan.reset();
                std::string promote_err;
                (void)ledger.promote(gap.id, promote_err);
                ++out.routed;
                break;
            }
        } else {
            out.notes.push_back("NODATA:gap-ledger:" + err);
        }
    }
    return out;
}

} // namespace

/* ============================================================================
 * Release planning: plan-first, dial-until-pass, production versioning
 * ========================================================================== */

namespace {

bool has_signature(const PlanItem& it) {
    return !it.target_file.empty() || !it.target_symbol.empty();
}

std::string signature_key(const std::string& file, const std::string& symbol) {
    return file + '\x1f' + symbol;
}

/* A candidate is deduped by its (file, symbol) signature. An unsigned item is
 * deduped by goal so the goal's plan item and its queue items are one entry;
 * with no goal either, by id so unrelated items never collapse. */
std::string candidate_key(const PlanItem& it) {
    if (has_signature(it)) return "sig:" + signature_key(it.target_file, it.target_symbol);
    if (!it.goal_id.empty()) return "goal:" + it.goal_id;
    return "id:" + it.id;
}

std::string expected_gate_for(const PlanItem& it) {
    std::string gate = "P7_SEAL";
    if (!it.test_cmd.empty()) gate += "+test";
    if (!it.compile_cmd.empty()) gate += "+compile";
    if (!it.bench_cmd.empty()) gate += "+bench";
    if (it.test_cmd.empty() && it.compile_cmd.empty() && it.bench_cmd.empty()) {
        return "NODATA:no-tooling";
    }
    return gate;
}

bool item_has_tooling(const PlanItem& it) {
    return !it.compile_cmd.empty() || !it.test_cmd.empty() || !it.bench_cmd.empty();
}

/* --- Default tooling derivation ------------------------------------------
 * A C++ target with no tooling is not dead: it gets the documented default
 * template (compile-only syntax check), its owning test binary when one is
 * registered on disk, and the TOST bench harness when the symbol is registered
 * there. Anything that cannot be derived honestly stays NODATA and the item is
 * excluded rather than invalidating the whole plan. */

bool ends_with(const std::string& s, const char* suffix) {
    const size_t n = std::char_traits<char>::length(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

bool is_cpp_target(const std::string& file) {
    for (const char* ext : {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h"}) {
        if (ends_with(file, ext)) return true;
    }
    return false;
}

std::string path_stem(const std::string& file) {
    const size_t slash = file.find_last_of('/');
    std::string base = slash == std::string::npos ? file : file.substr(slash + 1);
    const size_t dot = base.find_last_of('.');
    if (dot != std::string::npos) base.resize(dot);
    return base;
}

bool path_exists(const std::string& p) {
    std::error_code ec;
    return std::filesystem::exists(std::filesystem::path(p), ec);
}

bool file_mentions(const std::string& path, const std::string& needle) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos) return true;
    }
    return false;
}

std::string default_compile_cmd(const std::string& src) {
    return "g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
           "-Wall -Wextra -Werror -Iinclude -fsyntax-only " + src;
}

std::string derive_test_cmd(const std::string& file) {
    const std::string stem = path_stem(file);
    if (stem.empty()) return {};
    for (const std::string& candidate : {std::string("build/test_") + stem,
                                         std::string("build/") + stem + "_test"}) {
        if (path_exists(candidate)) return candidate;
    }
    return {};
}

std::string derive_bench_cmd(const std::string& symbol) {
    if (symbol.empty()) return {};
    if (!path_exists("tests/bench_tost.cpp")) return {};
    if (!file_mentions("tests/bench_tost.cpp", "\"" + symbol + "\"")) return {};
    return "g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
           "-Wall -Wextra -Werror -Iinclude tests/bench_tost.cpp -o {BIN} && "
           "{BIN} --bench " + symbol;
}

void derive_missing_tooling(PlanItem& it) {
    std::vector<std::string> notes;
    if (it.compile_cmd.empty() && is_cpp_target(it.target_file)) {
        it.compile_cmd = default_compile_cmd(it.target_file);
        notes.push_back("derived-tooling:compile");
    }
    if (it.test_cmd.empty()) {
        const std::string test = derive_test_cmd(it.target_file);
        if (!test.empty()) {
            it.test_cmd = test;
            notes.push_back("derived-tooling:test");
        } else {
            notes.push_back("NODATA:no-test-binary");
        }
    }
    if (it.bench_cmd.empty()) {
        const std::string bench = derive_bench_cmd(it.target_symbol);
        if (!bench.empty()) {
            it.bench_cmd = bench;
            notes.push_back("derived-tooling:bench");
        } else {
            notes.push_back("NODATA:no-bench-harness");
        }
    }
    for (const std::string& note : notes) {
        if (!it.last_reason.empty()) it.last_reason += ';';
        it.last_reason += note;
    }
}

std::string plan_item_json(const PlanItem& it, bool progress = true) {
    std::ostringstream o;
    o << "{\"id\":\"" << json_escape(it.id) << "\""
      << ",\"goal_id\":\"" << json_escape(it.goal_id) << "\""
      << ",\"target_file\":\"" << json_escape(it.target_file) << "\""
      << ",\"target_symbol\":\"" << json_escape(it.target_symbol) << "\""
      << ",\"owning_plan\":\"" << json_escape(it.owning_plan) << "\""
      << ",\"compile_cmd\":\"" << json_escape(it.compile_cmd) << "\""
      << ",\"test_cmd\":\"" << json_escape(it.test_cmd) << "\""
      << ",\"bench_cmd\":\"" << json_escape(it.bench_cmd) << "\""
      << ",\"depends_on\":[";
    for (size_t i = 0; i < it.depends_on.size(); ++i) {
        if (i != 0) o << ',';
        o << '"' << json_escape(it.depends_on[i]) << '"';
    }
    o << "],\"expected_gate\":\"" << json_escape(it.expected_gate) << "\"";
    if (progress) {
        o << ",\"dial_rounds\":" << it.dial_rounds
          << ",\"state\":\"" << json_escape(it.state) << "\""
          << ",\"last_reason\":\"" << json_escape(it.last_reason) << "\"";
    }
    o << "}";
    return o.str();
}

/* The digest identifies the PLAN, not its progress: dial rounds, item state and
 * last reasons are deliberately excluded, so a digest changes only when the
 * plan's structure or tooling does (a derivation, an exclusion, a new item). */
std::string plan_digest_body_json(const ReleasePlan& plan) {
    std::ostringstream o;
    o << "{\"release_id\":\"" << json_escape(plan.release_id) << "\""
      << ",\"version\":" << plan.version << ",\"items\":[";
    for (size_t i = 0; i < plan.items.size(); ++i) {
        if (i != 0) o << ',';
        o << plan_item_json(plan.items[i], false);
    }
    o << "],\"exclusions\":[";
    for (size_t i = 0; i < plan.exclusions.size(); ++i) {
        if (i != 0) o << ',';
        o << '"' << json_escape(plan.exclusions[i]) << '"';
    }
    o << "]}";
    return o.str();
}

std::string record_body_json(const ReleaseRecord& r) {
    std::ostringstream o;
    o << "{\"version\":" << r.version
      << ",\"release_id\":\"" << json_escape(r.release_id) << "\""
      << ",\"plan_sha256\":\"" << json_escape(r.plan_sha256) << "\""
      << ",\"items_passed\":" << r.items_passed
      << ",\"items_blocked\":" << r.items_blocked
      << ",\"items_retired\":" << r.items_retired
      << ",\"readiness\":\"" << json_escape(r.readiness) << "\""
      << ",\"blockers\":[";
    for (size_t i = 0; i < r.blockers.size(); ++i) {
        if (i != 0) o << ',';
        o << '"' << json_escape(r.blockers[i]) << '"';
    }
    o << "]}";
    return o.str();
}

bool work_matches_item(const PlanItem& it, const WorkItem& w) {
    if (!it.goal_id.empty() && it.goal_id != w.goal_id) return false;
    if (has_signature(it)) {
        return it.target_file == w.target_file && it.target_symbol == w.target_symbol;
    }
    return true;
}

PlanItem* find_plan_item(ReleasePlan& plan, const WorkItem& w) {
    PlanItem* fallback = nullptr;
    for (PlanItem& it : plan.items) {
        if (it.goal_id != w.goal_id) continue;
        if (has_signature(it)) {
            if (it.target_file == w.target_file && it.target_symbol == w.target_symbol) {
                return &it;
            }
        } else if (fallback == nullptr) {
            fallback = &it;
        }
    }
    return fallback;
}

bool plan_all_terminal(const ReleasePlan& plan) {
    for (const PlanItem& it : plan.items) {
        if (it.state != "passed" && it.state != "blocked" && it.state != "retired") {
            return false;
        }
    }
    return true;
}

} // namespace

DialDecision derive_dial(const std::string& reason, uint32_t prior, uint32_t cap) {
    const cyber::seal::SealRepairDirective refusal =
        cyber::seal::directive_for_reason(reason, /*real_definition=*/true);

    DialDecision d;
    if (refusal.failure_class == "rights") {
        d.failure_class = "rights";
        d.dial_action = "audit";
    } else if (refusal.failure_class == "integrity" ||
               refusal.failure_class == "authority") {
        d.failure_class = refusal.failure_class;
        d.dial_action = "audit";
    } else if (refusal.failure_class == "compile") {
        d.failure_class = "compile";
        d.dial_action = "new-oracle";
    } else if (refusal.failure_class == "splice") {
        d.failure_class = "splice";
        d.dial_action = "repair";
    } else if (refusal.failure_class == "oracle") {
        d.failure_class = "oracle";
        d.dial_action = "new-oracle";
    } else if (refusal.failure_class == "mutation") {
        d.failure_class = "mutation";
        d.dial_action = "new-axis";
    } else if (refusal.failure_class == "tost") {
        d.failure_class = "tost";
        d.dial_action = "simulation";
    } else if (refusal.failure_class == "no-diff") {
        d.failure_class = "no-diff";
        d.dial_action = "narrow";
    } else if (refusal.failure_class == "exception") {
        d.failure_class = "exception";
        d.dial_action = "repair";
    } else {
        d.failure_class = "control";
        d.dial_action = "audit";
    }

    d.round = prior + 1;
    if (prior >= cap) {
        d.blocked = true;
        d.reason = "dial-cap:" + d.failure_class + ":rounds=" + std::to_string(prior);
    } else {
        d.reason = "dial:" + d.failure_class + "->" + d.dial_action +
                   ":round=" + std::to_string(d.round);
    }
    return d;
}

std::string release_plan_to_json(const ReleasePlan& plan) {
    std::ostringstream o;
    o << "{\"release_id\":\"" << json_escape(plan.release_id) << "\""
      << ",\"version\":" << plan.version
      << ",\"plan_sha256\":\"" << json_escape(plan.plan_sha256) << "\""
      << ",\"validated\":" << (plan.validated ? "true" : "false")
      << ",\"validation_findings\":[";
    for (size_t i = 0; i < plan.validation_findings.size(); ++i) {
        if (i != 0) o << ',';
        o << '"' << json_escape(plan.validation_findings[i]) << '"';
    }
    o << "],\"items\":[";
    for (size_t i = 0; i < plan.items.size(); ++i) {
        if (i != 0) o << ',';
        o << plan_item_json(plan.items[i]);
    }
    o << "],\"exclusions\":[";
    for (size_t i = 0; i < plan.exclusions.size(); ++i) {
        if (i != 0) o << ',';
        o << '"' << json_escape(plan.exclusions[i]) << '"';
    }
    o << "]}";
    return o.str();
}

std::string release_record_to_json(const ReleaseRecord& r) {
    std::ostringstream o;
    std::string body = record_body_json(r);
    if (!body.empty() && body.back() == '}') body.pop_back();
    o << body << ",\"receipt_sha\":\"" << json_escape(r.receipt_sha) << "\"}";
    return o.str();
}

ReleasePlan compile_release_plan(WorldState& state,
                                 const cyber::arch::MacroArchGraph* mag,
                                 size_t max_items) {
    ReleasePlan plan;
    plan.version = state.release_version + 1;
    plan.release_id = "release:v" + std::to_string(plan.version);

    std::vector<PlanItem> candidates;
    std::map<std::string, size_t> by_key;
    const auto merge = [&candidates, &by_key](PlanItem it) {
        const std::string key = candidate_key(it);
        const auto found = by_key.find(key);
        if (found != by_key.end()) {
            PlanItem& ex = candidates[found->second];
            if (ex.goal_id.empty()) ex.goal_id = it.goal_id;
            if (ex.owning_plan.empty()) ex.owning_plan = it.owning_plan;
            if (ex.compile_cmd.empty()) ex.compile_cmd = it.compile_cmd;
            if (ex.test_cmd.empty()) ex.test_cmd = it.test_cmd;
            if (ex.bench_cmd.empty()) ex.bench_cmd = it.bench_cmd;
            for (const std::string& dep : it.depends_on) {
                if (std::find(ex.depends_on.begin(), ex.depends_on.end(), dep) ==
                    ex.depends_on.end()) {
                    ex.depends_on.push_back(dep);
                }
            }
            return;
        }
        by_key.emplace(key, candidates.size());
        candidates.push_back(std::move(it));
    };

    /* 1. Every active goal contributes its target with its own tooling. */
    for (const Goal& g : state.goals) {
        if (g.state == GoalState::Retired) continue;
        PlanItem it;
        it.id = "pi:goal:" + g.id;
        it.goal_id = g.id;
        it.target_file = g.target_file;
        it.target_symbol = g.target_symbol;
        it.owning_plan = g.owning_plan;
        it.compile_cmd = g.compile_cmd;
        it.test_cmd = g.test_cmd;
        it.bench_cmd = g.bench_cmd;
        merge(std::move(it));
    }

    /* 2. Non-terminal queue work, inheriting its goal's tooling when it has
     * none of its own. */
    for (const WorkItem& w : state.queue) {
        if (w.state == WorkState::Sealed || w.state == WorkState::Abandoned ||
            w.state == WorkState::Escalated) {
            continue;
        }
        PlanItem it;
        it.id = "pi:w:" + w.id;
        it.goal_id = w.goal_id;
        it.target_file = w.target_file;
        it.target_symbol = w.target_symbol;
        it.compile_cmd = w.compile_cmd;
        it.test_cmd = w.test_cmd;
        it.bench_cmd = w.bench_cmd;
        /* Plan-decomposition dependency edges are work-id based; translate
         * them to the plan-item ids the scheduler orders on. */
        for (const std::string& dep : w.depends_on) {
            it.depends_on.push_back("pi:w:" + dep);
        }
        if (const Goal* g = find_goal(state, w.goal_id)) {
            it.owning_plan = g->owning_plan;
            if (it.compile_cmd.empty()) it.compile_cmd = g->compile_cmd;
            if (it.test_cmd.empty()) it.test_cmd = g->test_cmd;
            if (it.bench_cmd.empty()) it.bench_cmd = g->bench_cmd;
        }
        merge(std::move(it));
    }

    /* 3. Architecture gaps: an unwired requirement/capability, a contradiction
     * endpoint, or a NoData node that names a target. Tooling is inherited
     * from the goal that owns the same plan, then the same plane, then the
     * first tooled goal (deterministic). */
    if (mag != nullptr) {
        std::set<std::string> contradicts_endpoints;
        for (const Edge* e : mag->edges()) {
            if (e->kind == EdgeKind::Contradicts) {
                contradicts_endpoints.insert(e->from);
                contradicts_endpoints.insert(e->to);
            }
        }
        std::set<std::string> unwired;
        for (const std::string& id : mag->unwired_capabilities()) unwired.insert(id);

        const auto inherit_tooling = [&state](PlanItem& it, const Node& n) {
            const Goal* best = nullptr;
            int best_score = -1;
            for (const Goal& g : state.goals) {
                if (g.state == GoalState::Retired) continue;
                if (g.compile_cmd.empty() && g.test_cmd.empty() && g.bench_cmd.empty()) {
                    continue;
                }
                int score = 0;
                if (!n.owning_plan.empty() && g.owning_plan == n.owning_plan) score += 4;
                if (!n.master_plane.empty() && g.master_plane == n.master_plane) score += 2;
                score += 1; /* a tooled goal beats no goal */
                if (score > best_score) {
                    best = &g;
                    best_score = score;
                }
            }
            if (best != nullptr) {
                it.compile_cmd = best->compile_cmd;
                it.test_cmd = best->test_cmd;
                it.bench_cmd = best->bench_cmd;
                if (it.owning_plan.empty()) it.owning_plan = best->owning_plan;
            }
        };

        for (const Node* n : mag->nodes()) {
            if (n->kind == NodeKind::Plane || n->kind == NodeKind::Plan ||
                n->kind == NodeKind::Goal || n->kind == NodeKind::WorkItem) {
                continue;
            }
            const Target t = target_of_node(*n);
            if (t.file.empty() && t.symbol.empty()) continue;

            bool gap = false;
            if (contradicts_endpoints.contains(n->id)) {
                gap = true;
            } else if (n->kind == NodeKind::Requirement &&
                       !has_edge_kind(*mag, n->id, EdgeKind::Implements) &&
                       !has_edge_kind(*mag, n->id, EdgeKind::Evidences)) {
                gap = true;
            } else if (n->kind == NodeKind::Capability && unwired.contains(n->id)) {
                gap = true;
            } else if (n->evidence == EvidenceState::NoData) {
                gap = true;
            }
            if (!gap) continue;

            PlanItem it;
            it.id = "pi:mag:" + n->id;
            it.goal_id = "goal:mag:" + n->id;
            it.target_file = t.file;
            it.target_symbol = t.symbol;
            it.owning_plan = n->owning_plan;
            inherit_tooling(it, *n);
            merge(std::move(it));
        }
    }

    /* 4. Derive default tooling where it is missing, or exclude the item with
     * a typed receipt. One dead item must never invalidate the whole plan. */
    {
        std::vector<PlanItem> executable;
        executable.reserve(candidates.size());
        for (PlanItem& it : candidates) {
            if (!item_has_tooling(it)) derive_missing_tooling(it);
            if (!item_has_tooling(it)) {
                plan.exclusions.push_back("excluded:NODATA:no-tooling:" + it.id);
                plan.excluded_items.push_back(it);
                continue;
            }
            executable.push_back(std::move(it));
        }
        candidates = std::move(executable);
    }

    /* 5. Dependency edges from the architecture between planned signatures.
     * A depends on B when A is wired to / depends on / implements B. */
    if (mag != nullptr) {
        std::map<std::string, size_t> sig_index;
        for (size_t i = 0; i < candidates.size(); ++i) {
            if (!has_signature(candidates[i])) continue;
            sig_index.emplace(signature_key(candidates[i].target_file,
                                            candidates[i].target_symbol),
                              i);
        }
        for (const Edge* e : mag->edges()) {
            if (e->kind != EdgeKind::DependsOn && e->kind != EdgeKind::Contains &&
                e->kind != EdgeKind::Implements && e->kind != EdgeKind::WiredTo &&
                e->kind != EdgeKind::Owns) {
                continue;
            }
            const Node* from = mag->node(e->from);
            const Node* to = mag->node(e->to);
            if (from == nullptr || to == nullptr) continue;
            const Target tf = target_of_node(*from);
            const Target tt = target_of_node(*to);
            if ((tf.file.empty() && tf.symbol.empty()) ||
                (tt.file.empty() && tt.symbol.empty())) {
                continue;
            }
            const auto ia = sig_index.find(signature_key(tf.file, tf.symbol));
            const auto ib = sig_index.find(signature_key(tt.file, tt.symbol));
            if (ia == sig_index.end() || ib == sig_index.end()) continue;
            if (ia->second == ib->second) continue;
            PlanItem& dependent = candidates[ia->second];
            const std::string dep_id = candidates[ib->second].id;
            if (std::find(dependent.depends_on.begin(), dependent.depends_on.end(),
                          dep_id) == dependent.depends_on.end()) {
                dependent.depends_on.push_back(dep_id);
            }
        }
    }

    /* 6. Deterministic topological order (dependencies first). A cycle leaves
     * the remaining items in id order; validation reports the cycle. */
    std::map<std::string, size_t> index;
    for (size_t i = 0; i < candidates.size(); ++i) index.emplace(candidates[i].id, i);

    /* A dependency on an item that was excluded (typed no-tooling) would make
     * the plan structurally invalid. The edge is dropped here; the exclusion
     * receipt is already recorded and the missing item is never invented. */
    for (PlanItem& it : candidates) {
        std::vector<std::string> kept;
        for (const std::string& dep : it.depends_on) {
            if (dep == it.id || !index.contains(dep)) continue;
            if (std::find(kept.begin(), kept.end(), dep) == kept.end()) {
                kept.push_back(dep);
            }
        }
        it.depends_on = std::move(kept);
    }

    std::map<std::string, int> indegree;
    std::map<std::string, std::vector<std::string>> dependents;
    for (const PlanItem& it : candidates) {
        indegree.emplace(it.id, 0);
        std::set<std::string> seen;
        for (const std::string& dep : it.depends_on) {
            if (dep == it.id || !index.contains(dep) || !seen.insert(dep).second) continue;
            ++indegree[it.id];
            dependents[dep].push_back(it.id);
        }
    }
    std::set<std::string> ready;
    for (const auto& [id, deg] : indegree) {
        if (deg == 0) ready.insert(id);
    }
    std::vector<PlanItem> ordered;
    while (!ready.empty()) {
        const std::string id = *ready.begin();
        ready.erase(ready.begin());
        ordered.push_back(candidates[index[id]]);
        for (const std::string& next : dependents[id]) {
            if (--indegree[next] == 0) ready.insert(next);
        }
    }
    if (ordered.size() < candidates.size()) {
        std::vector<bool> used(candidates.size(), false);
        for (const PlanItem& it : ordered) used[index[it.id]] = true;
        for (size_t i = 0; i < candidates.size(); ++i) {
            if (!used[i]) ordered.push_back(candidates[i]);
        }
    }

    if (max_items != 0 && ordered.size() > max_items) ordered.resize(max_items);
    for (PlanItem& it : ordered) {
        it.expected_gate = expected_gate_for(it);
    }
    plan.items = std::move(ordered);
    plan.plan_sha256 = cyber::core::sha256_hex(plan_digest_body_json(plan));
    return plan;
}

bool validate_release_plan(const WorldState& state, const ReleasePlan& plan,
                           std::string* why) {
    std::vector<std::string> findings;
    std::set<std::string> ids;
    std::set<std::string> signatures;
    for (const PlanItem& it : plan.items) {
        if (!ids.insert(it.id).second) {
            findings.push_back("NODATA:duplicate-id:" + it.id);
        }
        if (!item_has_tooling(it)) {
            findings.push_back("NODATA:no-tooling:" + it.id);
        }
        if (has_signature(it)) {
            const std::string key = signature_key(it.target_file, it.target_symbol);
            if (!signatures.insert(key).second) {
                findings.push_back("NODATA:duplicate-signature:" + it.target_file +
                                   ":" + it.target_symbol);
            }
        }
        /* An owning plan is real only when a goal carries it, or when the item
         * came from a plan node in the architecture itself. */
        if (!it.owning_plan.empty() && it.id.rfind("pi:mag:", 0) != 0 &&
            !state.goals.empty()) {
            bool known = false;
            for (const Goal& g : state.goals) {
                if (g.owning_plan == it.owning_plan || g.id == it.goal_id) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                findings.push_back("NODATA:owning-plan-missing:" + it.owning_plan +
                                   ":" + it.id);
            }
        }
    }
    /* Unknown dependencies and cycles are checked on the complete id set. */
    std::map<std::string, const PlanItem*> by_id;
    for (const PlanItem& it : plan.items) by_id[it.id] = &it;
    for (const PlanItem& it : plan.items) {
        for (const std::string& dep : it.depends_on) {
            if (!by_id.contains(dep)) {
                findings.push_back("NODATA:unknown-dependency:" + it.id + "->" + dep);
            }
        }
    }

    std::map<std::string, int> color; /* 0 white, 1 gray, 2 black */
    bool cycle = false;
    std::function<bool(const std::string&)> visit = [&](const std::string& id) -> bool {
        int& c = color[id];
        if (c == 1) return true;
        if (c == 2) return false;
        c = 1;
        const auto found = by_id.find(id);
        if (found != by_id.end()) {
            for (const std::string& dep : found->second->depends_on) {
                if (!by_id.contains(dep)) continue;
                if (visit(dep)) return true;
            }
        }
        c = 2;
        return false;
    };
    for (const PlanItem& it : plan.items) {
        if (visit(it.id)) {
            cycle = true;
            break;
        }
    }
    if (cycle) findings.push_back("NODATA:dependency-cycle");

    if (why != nullptr) {
        *why = findings.empty() ? std::string{} : findings.front();
    }
    return findings.empty();
}

bool is_production_ready(const ReleasePlan& plan,
                         const std::vector<WorkItem>& queue, std::string* why) {
    std::vector<std::string> blockers;
    if (!plan.validated) blockers.push_back("NODATA:plan-unvalidated");
    for (const PlanItem& it : plan.items) {
        if (it.state == "passed") {
            if (it.last_reason.find("gate=PASS") == std::string::npos) {
                blockers.push_back("NODATA:no-gate-report:" + it.id);
                continue;
            }
            bool sealed = false;
            for (const WorkItem& w : queue) {
                if (w.state == WorkState::Sealed && work_matches_item(it, w)) {
                    sealed = true;
                    break;
                }
            }
            if (!sealed) blockers.push_back("NODATA:no-sealed-receipt:" + it.id);
        } else if (it.state == "retired") {
            if (it.last_reason.rfind("retired:receipt:", 0) != 0) {
                blockers.push_back("NODATA:retired-without-receipt:" + it.id);
            }
        } else if (it.state == "blocked") {
            blockers.push_back("NODATA:blocked:" + it.id + ":" + it.last_reason);
        } else {
            blockers.push_back("NODATA:not-terminal:" + it.id + ":" + it.state);
        }
    }
    /* An open NODATA work item under a planned target is a blocker even when
     * the plan item has not been dialled yet. */
    for (const WorkItem& w : queue) {
        if (w.state != WorkState::FailedNodata && w.state != WorkState::Escalated) continue;
        for (const PlanItem& it : plan.items) {
            if (work_matches_item(it, w) && it.state != "passed" && it.state != "retired") {
                blockers.push_back("NODATA:item:" + w.id + ":" +
                                   (w.last_reason.empty() ? "unsealed" : w.last_reason));
                break;
            }
        }
    }
    if (why != nullptr) {
        *why = blockers.empty() ? std::string{} : blockers.front();
    }
    return blockers.empty();
}

uint32_t next_version(const WorldState& state, const ReleasePlan& plan,
                      const std::vector<WorkItem>& queue, std::string* why) {
    if (!is_production_ready(plan, queue, why)) return state.release_version;
    return state.release_version + 1;
}

std::optional<ReleaseRecord> stamp_release(WorldState& state,
                                           const ReleasePlan& plan,
                                           const std::vector<WorkItem>& queue,
                                           std::string* why) {
    if (!is_production_ready(plan, queue, why)) return std::nullopt;
    ReleaseRecord r;
    r.version = state.release_version + 1;
    r.release_id = plan.release_id;
    r.plan_sha256 = plan.plan_sha256;
    for (const PlanItem& it : plan.items) {
        if (it.state == "passed") ++r.items_passed;
        else if (it.state == "blocked") ++r.items_blocked;
        else if (it.state == "retired") ++r.items_retired;
    }
    r.readiness = "production-ready";
    r.receipt_sha = cyber::core::sha256_hex(record_body_json(r));
    state.release_version = r.version;
    state.releases.push_back(r);
    return r;
}

/* ============================================================================
 * Goal self-audit and amendment
 * ========================================================================== */

namespace {

std::string lower_copy(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
    }
    return out;
}

bool has_token(const std::string& lower, const char* token) {
    const std::string t(token);
    size_t pos = 0;
    while ((pos = lower.find(t, pos)) != std::string::npos) {
        const bool left_ok = pos == 0 || !(lower[pos - 1] >= 'a' && lower[pos - 1] <= 'z');
        const size_t end = pos + t.size();
        const bool right_ok =
            end >= lower.size() || !(lower[end] >= 'a' && lower[end] <= 'z');
        if (left_ok && right_ok) return true;
        pos = end;
    }
    return false;
}

bool statement_has_verb(const std::string& statement) {
    const std::string lower = lower_copy(statement);
    for (const char* verb :
         {"do", "make", "achieve", "port", "run", "close", "implement", "fix",
          "add", "remove", "build", "test", "verify", "ensure", "create", "wire",
          "seal", "prove", "support", "reduce", "increase", "migrate", "document",
          "refactor", "audit", "derive", "harden", "complete", "integrate",
          "validate", "measure", "optimize", "extend", "replace", "update",
          "correct", "resolve", "restructure", "ground", "deliver", "establish",
          "enable", "enforce", "inspect", "index", "scale", "train", "evaluate",
          "publish", "maintain", "design", "develop", "write", "read", "parse",
          "compile", "link", "generate", "execute", "apply", "commit", "stage",
          "rollback", "replay", "monitor", "expose", "guard"}) {
        if (has_token(lower, verb)) return true;
    }
    return false;
}

std::string target_display(const Goal& g) {
    if (!g.target_file.empty() && !g.target_symbol.empty()) {
        return g.target_file + ":" + g.target_symbol;
    }
    if (!g.target_file.empty()) return g.target_file;
    if (!g.target_symbol.empty()) return g.target_symbol;
    return g.id;
}

bool goal_is_sealed(const Goal& g) {
    return g.state == GoalState::Retired &&
           (!g.receipt_sha.empty() || g.retire_reason.rfind("sealed", 0) == 0);
}

bool signature_taken(const WorldState& state, const std::string& file,
                     const std::string& symbol, const std::string& exclude_goal) {
    if (file.empty() && symbol.empty()) return false;
    for (const Goal& g : state.goals) {
        if (g.id == exclude_goal) continue;
        if (g.state == GoalState::Retired) continue;
        if (g.target_file == file && g.target_symbol == symbol) return true;
    }
    return false;
}

std::string amendment_field(const GoalAmendment& a, const char* key) {
    const auto it = a.fields.find(key);
    return it == a.fields.end() ? std::string{} : it->second;
}

/* A command carries real tooling only when it names its input/output: a {SRC}
 * or the target file for a compile, a {BIN} or a concrete binary for a run. */
bool command_has_input(const std::string& cmd, const std::string& target) {
    if (cmd.find("{SRC}") != std::string::npos) return true;
    return !target.empty() && cmd.find(target) != std::string::npos;
}

bool command_has_binary(const std::string& cmd) {
    return cmd.find("{BIN}") != std::string::npos ||
           cmd.find("build/") != std::string::npos ||
           cmd.find("./") != std::string::npos;
}

} // namespace

std::vector<GoalAuditFinding> MetaOrchestrator::audit_goals(
    const WorldState& state, const cyber::arch::MacroArchGraph* mag,
    const std::string& repo_root) const {
    std::vector<GoalAuditFinding> findings;
    const auto add = [&findings](const Goal& g, const char* cls, std::string detail,
                                 const char* severity) {
        findings.push_back(
            GoalAuditFinding{g.id, cls, std::move(detail), severity});
    };

    std::set<std::string> known_plans;
    std::set<std::string> known_planes;
    for (int i = 0; i <= 10; ++i) known_planes.insert("L" + std::to_string(i));
    if (mag != nullptr) {
        for (const Node* n : mag->nodes()) {
            if (n->kind == NodeKind::Plan) {
                known_plans.insert(n->id);
                if (!n->owning_plan.empty()) known_plans.insert(n->owning_plan);
                for (const char* key : {"plan_id", "plan", "id"}) {
                    const auto it = n->attrs.find(key);
                    if (it != n->attrs.end()) known_plans.insert(it->second);
                }
            } else if (n->kind == NodeKind::Plane) {
                known_planes.insert(n->id);
                for (const char* key : {"plane", "plane_id", "id"}) {
                    const auto it = n->attrs.find(key);
                    if (it != n->attrs.end()) known_planes.insert(it->second);
                }
            }
        }
    }

    std::map<std::string, std::string> first_by_signature;
    for (const Goal& g : state.goals) {
        if (g.state == GoalState::Retired) continue;

        if (g.target_file.empty()) {
            add(g, "missing-target", "goal names no target file", "error");
        } else if (!validation_target_exists(target_validation_root_, repo_root,
                                             g.target_file)) {
            add(g, "missing-target", "target not found: " + g.target_file, "error");
        }

        if (g.compile_cmd.empty()) {
            add(g, "invalid-tooling", "no compile command", "error");
        } else if (!command_has_input(g.compile_cmd, g.target_file)) {
            add(g, "invalid-tooling", "compile command has no {SRC} or target",
                "error");
        }
        if (!g.test_cmd.empty() && !command_has_binary(g.test_cmd)) {
            add(g, "invalid-tooling", "test command has no {BIN} or binary", "error");
        }
        if (!g.bench_cmd.empty() && !command_has_binary(g.bench_cmd)) {
            add(g, "invalid-tooling", "bench command has no {BIN} or binary", "error");
        }

        if (!g.target_file.empty() || !g.target_symbol.empty()) {
            const std::string sig = signature_key(g.target_file, g.target_symbol);
            const auto first = first_by_signature.find(sig);
            if (first != first_by_signature.end()) {
                add(g, "duplicate", "same signature as " + first->second, "warn");
            } else {
                first_by_signature.emplace(sig, g.id);
            }
        }

        bool any_work = false;
        bool all_sealed = true;
        for (const WorkItem& w : state.queue) {
            if (w.goal_id != g.id) continue;
            any_work = true;
            if (w.state != WorkState::Sealed) all_sealed = false;
        }
        if (any_work && all_sealed) {
            add(g, "stale-sealed", "all work sealed but goal is active", "info");
        }

        if (mag != nullptr && !g.owning_plan.empty() &&
            !known_plans.contains(g.owning_plan)) {
            add(g, "out-of-scope", "owning plan not in architecture: " + g.owning_plan,
                "warn");
        }
        if (!g.master_plane.empty() && !known_planes.contains(g.master_plane)) {
            add(g, "out-of-scope", "unknown master plane: " + g.master_plane, "warn");
        }

        if (g.statement.empty()) {
            add(g, "unactionable", "empty statement", "error");
        } else if (g.statement.size() > 200) {
            add(g, "unactionable", "statement longer than 200 chars", "error");
        } else if (!statement_has_verb(g.statement)) {
            add(g, "unactionable", "statement has no verb", "error");
        }
    }

    std::sort(findings.begin(), findings.end(),
              [](const GoalAuditFinding& a, const GoalAuditFinding& b) {
                  return std::tie(a.goal_id, a.finding_class, a.detail) <
                         std::tie(b.goal_id, b.finding_class, b.detail);
              });
    return findings;
}

void MetaOrchestrator::set_amendment_source(AmendmentSource source) {
    amendment_source_ = std::move(source);
}

std::vector<GoalAmendment> MetaOrchestrator::generate_amendments(
    const WorldState& state, const cyber::arch::MacroArchGraph* mag,
    const std::string& repo_root, size_t cap) const {
    std::vector<GoalAmendment> out;
    std::set<std::string> seen;
    const auto push = [&out, &seen, cap](GoalAmendment a) {
        if (cap != 0 && out.size() >= cap) return;
        const std::string key = a.goal_id + "|" + a.action;
        if (!seen.insert(key).second) return;
        out.push_back(std::move(a));
    };

    for (const GoalAuditFinding& f : audit_goals(state, mag, repo_root)) {
        const Goal* g = nullptr;
        for (const Goal& candidate : state.goals) {
            if (candidate.id == f.goal_id) {
                g = &candidate;
                break;
            }
        }
        if (g == nullptr) continue;
        GoalAmendment a;
        a.goal_id = f.goal_id;
        a.evidence = "audit:" + f.finding_class + ":" + f.detail;
        if (f.finding_class == "invalid-tooling") {
            PlanItem probe;
            probe.target_file = g->target_file;
            probe.target_symbol = g->target_symbol;
            probe.compile_cmd = g->compile_cmd;
            probe.test_cmd = g->test_cmd;
            probe.bench_cmd = g->bench_cmd;
            derive_missing_tooling(probe);
            if (!item_has_tooling(probe)) continue;
            a.action = "retool";
            if (!probe.compile_cmd.empty()) a.fields["compile_cmd"] = probe.compile_cmd;
            if (!probe.test_cmd.empty()) a.fields["test_cmd"] = probe.test_cmd;
            if (!probe.bench_cmd.empty()) a.fields["bench_cmd"] = probe.bench_cmd;
            a.rationale = "derive the documented default tooling for " +
                          target_display(*g);
        } else if (f.finding_class == "stale-sealed") {
            a.action = "retire";
            a.fields["reason"] = "stale-sealed: all work sealed";
            a.rationale = "a sealed goal must not stay active";
        } else if (f.finding_class == "missing-target") {
            /* Only when an explicit validation root was configured: retire an
             * invalid goal so the conductor stops re-planning it. Unset root
             * preserves the legacy behaviour exactly. */
            if (target_validation_root_.empty()) continue;
            a.action = "retire";
            a.fields["reason"] = "NODATA:target-file-missing:" + g->target_file;
            a.rationale = "retire a goal whose target file is missing under the validation root";
        } else if (f.finding_class == "unactionable") {
            a.action = "reword";
            std::string statement = "Implement " + target_display(*g) + " for " + g->id;
            if (statement.size() > 200) statement.resize(200);
            a.fields["statement"] = statement;
            a.rationale = "give the goal an actionable statement";
        } else if (f.finding_class == "duplicate") {
            if (mag == nullptr) continue;
            std::optional<Target> alt;
            for (const Node* n : mag->nodes()) {
                const Target t = target_of_node(*n);
                if (t.file.empty()) continue;
                if (!validation_target_exists(target_validation_root_, repo_root,
                                              t.file)) {
                    continue;
                }
                if (signature_taken(state, t.file, t.symbol, g->id)) continue;
                alt = t;
                break;
            }
            if (!alt.has_value()) continue;
            a.action = "retarget";
            a.fields["target_file"] = alt->file;
            a.fields["target_symbol"] = alt->symbol;
            a.rationale = "retarget a duplicate signature to a distinct MAG target";
        } else {
            continue;
        }
        push(std::move(a));
    }

    /* MAG-gap ideation is only proposed when the goal set is empty: adding
     * goals while the conductor is still working would only dilute it. */
    if (state.goals.empty() && mag != nullptr && (cap == 0 || out.size() < cap)) {
        std::set<std::string> known_sigs;
        for (const Goal& g : state.goals) {
            if (!g.target_file.empty() || !g.target_symbol.empty()) {
                known_sigs.insert(signature_key(g.target_file, g.target_symbol));
            }
        }
        std::set<std::string> unwired;
        for (const std::string& id : mag->unwired_capabilities()) unwired.insert(id);
        for (const Node* n : mag->nodes()) {
            if (cap != 0 && out.size() >= cap) break;
            if (n->kind == NodeKind::Plane || n->kind == NodeKind::Plan ||
                n->kind == NodeKind::Goal || n->kind == NodeKind::WorkItem) {
                continue;
            }
            const Target t = target_of_node(*n);
            if (t.file.empty() && t.symbol.empty()) continue;
            if (!target_validation_root_.empty() &&
                !target_file_is_regular_under(target_validation_root_, t.file)) {
                continue;
            }
            if (known_sigs.contains(signature_key(t.file, t.symbol))) continue;
            const bool gap =
                (n->kind == NodeKind::Requirement &&
                 !has_edge_kind(*mag, n->id, EdgeKind::Implements) &&
                 !has_edge_kind(*mag, n->id, EdgeKind::Evidences)) ||
                (n->kind == NodeKind::Capability && unwired.contains(n->id)) ||
                n->evidence == EvidenceState::NoData;
            if (!gap) continue;
            GoalAmendment a;
            a.goal_id = "goal:mag:" + n->id;
            a.action = "add";
            a.fields["statement"] = "Close MAG gap at " + n->id;
            a.fields["target_file"] = t.file;
            a.fields["target_symbol"] = t.symbol;
            a.fields["master_plane"] = n->master_plane;
            a.fields["owning_plan"] = n->owning_plan;
            PlanItem probe;
            probe.target_file = t.file;
            probe.target_symbol = t.symbol;
            derive_missing_tooling(probe);
            if (!item_has_tooling(probe)) continue;
            if (!probe.compile_cmd.empty()) a.fields["compile_cmd"] = probe.compile_cmd;
            if (!probe.test_cmd.empty()) a.fields["test_cmd"] = probe.test_cmd;
            if (!probe.bench_cmd.empty()) a.fields["bench_cmd"] = probe.bench_cmd;
            a.evidence = "mag-gap:" + n->id;
            a.rationale = "ideate a goal from an architecture gap";
            push(std::move(a));
        }
    }

    if (amendment_source_) {
        for (GoalAmendment a : amendment_source_(state)) push(std::move(a));
    }
    return out;
}

bool MetaOrchestrator::apply_amendment(WorldState& state,
                                       const GoalAmendment& amendment,
                                       std::string* why) {
    const auto refuse = [why](const std::string& reason) {
        if (why != nullptr) *why = reason;
        return false;
    };
    if (amendment.action.empty()) return refuse("NODATA:empty-action");

    if (amendment.action == "add") {
        Goal g;
        g.id = !amendment.goal_id.empty() ? amendment.goal_id
                                         : amendment_field(amendment, "id");
        if (g.id.empty()) return refuse("NODATA:add-missing-id");
        for (const Goal& existing : state.goals) {
            if (existing.id == g.id) return refuse("NODATA:add-duplicate-id:" + g.id);
        }
        g.statement = amendment_field(amendment, "statement");
        if (g.statement.empty()) return refuse("NODATA:add-missing-statement");
        g.target_file = amendment_field(amendment, "target_file");
        g.target_symbol = amendment_field(amendment, "target_symbol");
        if (!g.target_file.empty() &&
            !validation_target_exists(target_validation_root_, ".", g.target_file)) {
            return refuse("NODATA:target-missing:" + g.target_file);
        }
        if (signature_taken(state, g.target_file, g.target_symbol, {})) {
            return refuse("NODATA:duplicate-signature:" + g.target_file + ":" +
                          g.target_symbol);
        }
        g.master_plane = amendment_field(amendment, "master_plane");
        g.owning_plan = amendment_field(amendment, "owning_plan");
        g.compile_cmd = amendment_field(amendment, "compile_cmd");
        g.test_cmd = amendment_field(amendment, "test_cmd");
        g.bench_cmd = amendment_field(amendment, "bench_cmd");
        g.source = "amendment:add";
        g.version = 1;
        state.goals.push_back(g);

        std::string receipt_src = "add|" + g.id;
        for (const auto& [k, v] : amendment.fields) receipt_src += "|" + k + "=" + v;
        const std::string receipt = cyber::core::sha256_hex(receipt_src);
        std::string payload =
            "\"action\":\"Amendment\",\"goal_id\":\"" + json_escape(g.id) +
            "\",\"amendment\":\"add\",\"version\":1,\"fields\":{";
        bool first = true;
        for (const auto& [k, v] : amendment.fields) {
            if (!first) payload += ',';
            first = false;
            payload += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
        }
        payload += "},\"prev_statement\":\"\",\"prev_target_file\":\"\","
                   "\"prev_target_symbol\":\"\",\"prev_compile_cmd\":\"\","
                   "\"prev_test_cmd\":\"\",\"prev_bench_cmd\":\"\","
                   "\"prev_state\":\"absent\",\"rationale\":\"" +
                   json_escape(amendment.rationale) + "\",\"evidence\":\"" +
                   json_escape(amendment.evidence) + "\",\"receipt_sha\":\"" +
                   receipt + "\"";
        (void)append_ledger_line(payload);
        return true;
    }

    Goal* g = find_goal(state, amendment.goal_id);
    if (g == nullptr) return refuse("NODATA:unknown-goal:" + amendment.goal_id);
    if (goal_is_sealed(*g)) return refuse("NODATA:goal-sealed:" + g->id);

    const Goal prev = *g;
    if (amendment.action == "retire") {
        const std::string reason = amendment_field(amendment, "reason");
        g->state = GoalState::Retired;
        g->retire_reason = reason.empty()
                               ? (amendment.rationale.empty() ? "amended" :
                                                                amendment.rationale)
                               : reason;
        g->parked = true;
        g->park_reason = g->retire_reason;
    } else if (amendment.action == "retarget") {
        const std::string file = amendment_field(amendment, "target_file");
        const std::string symbol = amendment_field(amendment, "target_symbol");
        if (file.empty()) return refuse("NODATA:retarget-missing-target");
        if (!validation_target_exists(target_validation_root_, ".", file)) {
            return refuse("NODATA:target-missing:" + file);
        }
        if (signature_taken(state, file, symbol, g->id)) {
            return refuse("NODATA:duplicate-signature:" + file + ":" + symbol);
        }
        g->target_file = file;
        g->target_symbol = symbol;
    } else if (amendment.action == "retool") {
        const std::string compile_cmd = amendment_field(amendment, "compile_cmd");
        const std::string test_cmd = amendment_field(amendment, "test_cmd");
        const std::string bench_cmd = amendment_field(amendment, "bench_cmd");
        /* Invariant: an amendment may never clear tooling to force a dispatch
         * of a goal that could not otherwise produce evidence. */
        if (compile_cmd.empty() && test_cmd.empty() && bench_cmd.empty()) {
            return refuse("NODATA:retool-clears-tooling");
        }
        g->compile_cmd = compile_cmd;
        g->test_cmd = test_cmd;
        g->bench_cmd = bench_cmd;
    } else if (amendment.action == "reword") {
        const std::string statement = amendment_field(amendment, "statement");
        if (statement.empty()) return refuse("NODATA:reword-empty-statement");
        if (statement.size() > 200) return refuse("NODATA:reword-too-long");
        g->statement = statement;
    } else {
        return refuse("NODATA:unknown-action:" + amendment.action);
    }

    ++g->version;
    std::string receipt_src = amendment.action + "|" + g->id;
    for (const auto& [k, v] : amendment.fields) receipt_src += "|" + k + "=" + v;
    receipt_src += "|v=" + std::to_string(g->version);
    const std::string receipt = cyber::core::sha256_hex(receipt_src);

    std::string payload =
        "\"action\":\"Amendment\",\"goal_id\":\"" + json_escape(g->id) +
        "\",\"amendment\":\"" + json_escape(amendment.action) +
        "\",\"version\":" + std::to_string(g->version) + ",\"fields\":{";
    bool first = true;
    for (const auto& [k, v] : amendment.fields) {
        if (!first) payload += ',';
        first = false;
        payload += "\"" + json_escape(k) + "\":\"" + json_escape(v) + "\"";
    }
    payload += "},\"prev_statement\":\"" + json_escape(prev.statement) +
               "\",\"prev_target_file\":\"" + json_escape(prev.target_file) +
               "\",\"prev_target_symbol\":\"" + json_escape(prev.target_symbol) +
               "\",\"prev_compile_cmd\":\"" + json_escape(prev.compile_cmd) +
               "\",\"prev_test_cmd\":\"" + json_escape(prev.test_cmd) +
               "\",\"prev_bench_cmd\":\"" + json_escape(prev.bench_cmd) +
               "\",\"prev_state\":\"" + json_escape(goal_state_name(prev.state)) +
               "\",\"rationale\":\"" + json_escape(amendment.rationale) +
               "\",\"evidence\":\"" + json_escape(amendment.evidence) +
               "\",\"receipt_sha\":\"" + receipt + "\"";
    (void)append_ledger_line(payload);
    return true;
}

std::vector<std::string> MetaOrchestrator::apply_ideation_delta(
    WorldState& state, const cyber::invent::ArchitectureDelta& delta,
    std::string* note) {
    /* No per-cycle cap: every delta item that survives the acceptance-test and
     * signature checks is applied. Duplicate signatures are still skipped, and
     * a burst is bounded by the delta's own size, not by a constant. */
    std::vector<std::string> applied;
    std::set<std::string> batch_signatures;
    const auto append_note = [note](const std::string& text) {
        if (note == nullptr) return;
        if (!note->empty()) *note += ' ';
        *note += text;
    };

    for (const cyber::invent::Candidate& candidate : delta.items) {
        const std::string scale = cyber::invent::scale_name(candidate.scale);
        /* An idea without a falsifiable acceptance test is never applied. */
        if (candidate.acceptance_test.empty()) {
            append_note("ideated_skip=" + candidate.id +
                        ":NODATA:no-acceptance-test");
            continue;
        }
        /* A signature-less idea cannot be dispatched, and a repeated signature
         * is already covered by existing goals/work or an earlier item. */
        const bool no_signature =
            candidate.target_file.empty() && candidate.target_symbol.empty();
        const std::string signature =
            candidate.target_file + '\x1f' + candidate.target_symbol;
        bool duplicate = no_signature || batch_signatures.contains(signature);
        if (!duplicate) {
            for (const Goal& g : state.goals) {
                if (g.state == GoalState::Retired) continue;
                if (g.target_file == candidate.target_file &&
                    g.target_symbol == candidate.target_symbol) {
                    duplicate = true;
                    break;
                }
            }
        }
        if (!duplicate) {
            for (const WorkItem& w : state.queue) {
                if (same_signature(w, candidate.target_file,
                                   candidate.target_symbol)) {
                    duplicate = true;
                    break;
                }
            }
        }
        if (duplicate) {
            append_note("ideated_skip=" + candidate.id +
                        ":NODATA:duplicate-signature");
            continue;
        }

        GoalAmendment amendment;
        amendment.goal_id = "goal:ideated:" + candidate.id;
        amendment.action = "add";
        std::string statement = candidate.title.empty() ? candidate.thesis
                                                        : candidate.title;
        if (statement.empty()) statement = "Ideate " + candidate.id;
        if (statement.size() > 200) statement.resize(200);
        amendment.fields["statement"] = statement;
        if (!candidate.target_file.empty()) {
            amendment.fields["target_file"] = candidate.target_file;
        }
        if (!candidate.target_symbol.empty()) {
            amendment.fields["target_symbol"] = candidate.target_symbol;
        }
        if (!candidate.plane.empty()) amendment.fields["master_plane"] = candidate.plane;
        if (!candidate.plan.empty()) amendment.fields["owning_plan"] = candidate.plan;

        /* Derive the documented default tooling from the target, exactly like
         * a release-plan item, so the ideated goal is actionable instead of
         * parking as NODATA:no-tooling. */
        PlanItem probe;
        probe.target_file = candidate.target_file;
        probe.target_symbol = candidate.target_symbol;
        derive_missing_tooling(probe);
        if (!probe.compile_cmd.empty()) amendment.fields["compile_cmd"] = probe.compile_cmd;
        if (!probe.test_cmd.empty()) amendment.fields["test_cmd"] = probe.test_cmd;
        if (!probe.bench_cmd.empty()) amendment.fields["bench_cmd"] = probe.bench_cmd;

        amendment.rationale =
            "ideated:" + candidate.operator_name + ":" + statement;
        amendment.evidence =
            "ideated_delta=" + delta.delta_sha256 + " item=" + candidate.id +
            " op=" + candidate.operator_name + " scale=" + scale +
            " acceptance=" + candidate.acceptance_test;

        std::string why;
        if (apply_amendment(state, amendment, &why)) {
            batch_signatures.insert(signature);
            applied.push_back(amendment.goal_id);
            append_note("ideated_delta=" + delta.delta_sha256 + " item=" +
                        candidate.id + " scale=" + scale + " op=" +
                        candidate.operator_name + " acceptance=" +
                        candidate.acceptance_test);
        } else {
            append_note("ideated_skip=" + candidate.id + ":" + why);
        }
    }
    return applied;
}

} // namespace cyber::meta
