#include "cyber/macro_graph.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <set>
#include <tuple>
#include <utility>

namespace cyber::arch {

/* ============================================================================
 * Vocabulary
 * ========================================================================== */

const char* to_string(NodeKind k) noexcept {
    switch (k) {
        case NodeKind::Plane:       return "Plane";
        case NodeKind::Component:   return "Component";
        case NodeKind::SourceUnit:  return "SourceUnit";
        case NodeKind::Symbol:      return "Symbol";
        case NodeKind::Requirement: return "Requirement";
        case NodeKind::Capability:  return "Capability";
        case NodeKind::Plan:        return "Plan";
        case NodeKind::Receipt:     return "Receipt";
        case NodeKind::Test:        return "Test";
        case NodeKind::Invariant:   return "Invariant";
        case NodeKind::Goal:        return "Goal";
        case NodeKind::WorkItem:    return "WorkItem";
        case NodeKind::Class:       return "Class";
        case NodeKind::Function:    return "Function";
        case NodeKind::Field:       return "Field";
        case NodeKind::Namespace:   return "Namespace";
        case NodeKind::Module:      return "Module";
        case NodeKind::Macro:       return "Macro";
        case NodeKind::Enum:        return "Enum";
        case NodeKind::Struct:      return "Struct";
        case NodeKind::Trait:       return "Trait";
        case NodeKind::Table:       return "Table";
        case NodeKind::Route:       return "Route";
        case NodeKind::ConfigKey:   return "ConfigKey";
        case NodeKind::Section:     return "Section";
    }
    return "Unknown";
}

const char* to_string(EdgeKind k) noexcept {
    switch (k) {
        case EdgeKind::Owns:       return "owns";
        case EdgeKind::Implements: return "implements";
        case EdgeKind::WiredTo:    return "wired_to";
        case EdgeKind::DependsOn:  return "depends_on";
        case EdgeKind::Tests:      return "tests";
        case EdgeKind::Evidences:  return "evidences";
        case EdgeKind::Contradicts:return "contradicts";
        case EdgeKind::DerivedFrom:return "derived_from";
        case EdgeKind::Supersedes: return "supersedes";
        case EdgeKind::Mentions:   return "mentions";
        case EdgeKind::HasRequirement: return "has_requirement";
        case EdgeKind::HasInvariant:   return "has_invariant";
        case EdgeKind::HasSection:     return "has_section";
        case EdgeKind::Contains:       return "contains";
        case EdgeKind::Resolves:       return "resolves";
    }
    return "unknown";
}

const char* to_string(EvidenceState s) noexcept {
    switch (s) {
        case EvidenceState::Observed:  return "Observed";
        case EvidenceState::Reachable: return "Reachable";
        case EvidenceState::NoData:    return "NoData";
        case EvidenceState::Target:    return "Target";
    }
    return "NoData";
}

namespace {

constexpr std::string_view kSchema = "cyber.mag.v1";

void set_err(std::string* err, std::string msg) {
    if (err != nullptr) *err = std::move(msg);
}

int kind_index(EdgeKind k) noexcept { return static_cast<int>(k); }

bool edge_less(const Edge& a, const Edge& b) {
    if (a.from != b.from) return a.from < b.from;
    if (a.to != b.to) return a.to < b.to;
    return kind_index(a.kind) < kind_index(b.kind);
}

std::string edge_label(const Edge& e) {
    return e.from + "->" + e.to + "(" + to_string(e.kind) + ")";
}

/* --- enum parsing (JSON) ------------------------------------------------- */

bool parse_node_kind(std::string_view s, NodeKind& out) {
    for (NodeKind k : kAllNodeKinds) {
        if (s == to_string(k)) { out = k; return true; }
    }
    return false;
}

bool parse_edge_kind(std::string_view s, EdgeKind& out) {
    for (EdgeKind k : kAllEdgeKinds) {
        if (s == to_string(k)) { out = k; return true; }
    }
    return false;
}

bool parse_evidence(std::string_view s, EvidenceState& out) {
    for (EvidenceState e : {EvidenceState::Observed, EvidenceState::Reachable,
                            EvidenceState::NoData, EvidenceState::Target}) {
        if (s == to_string(e)) { out = e; return true; }
    }
    return false;
}

/* --- JSON writer --------------------------------------------------------- */

void append_json_string(std::string& out, std::string_view s) {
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
                    static const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(hex[c >> 4]);
                    out.push_back(hex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

void append_attrs(std::string& out, const std::map<std::string, std::string, std::less<>>& attrs) {
    out.push_back('{');
    bool first = true;
    for (const auto& [k, v] : attrs) {
        if (!first) out.push_back(',');
        first = false;
        append_json_string(out, k);
        out.push_back(':');
        append_json_string(out, v);
    }
    out.push_back('}');
}

/* --- JSON reader --------------------------------------------------------- */

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

struct Cursor {
    std::string_view in;
    std::size_t pos = 0;
    std::string err;

    bool fail(const std::string& msg) {
        if (err.empty()) err = msg + "@" + std::to_string(pos);
        return false;
    }

    void ws() {
        while (pos < in.size()) {
            const char c = in[pos];
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                ++pos;
            } else {
                break;
            }
        }
    }

    bool eat(char c) {
        ws();
        if (pos < in.size() && in[pos] == c) { ++pos; return true; }
        return false;
    }

    bool expect(char c) {
        ws();
        if (pos < in.size() && in[pos] == c) { ++pos; return true; }
        return fail(std::string("json:expected-'") + c + "'");
    }

    bool hex4(std::uint32_t& out) {
        if (pos + 4 > in.size()) return fail("json:short-unicode-escape");
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = in[pos++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return fail("json:bad-hex");
        }
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        ws();
        if (pos >= in.size() || in[pos] != '"') return fail("json:expected-string");
        ++pos;
        out.clear();
        while (pos < in.size()) {
            const unsigned char c = static_cast<unsigned char>(in[pos++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= in.size()) return fail("json:bad-escape");
                const char e = in[pos++];
                switch (e) {
                    case '"':  out.push_back('"');  break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/');  break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t cp = 0;
                        if (!hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (!(pos + 1 < in.size() && in[pos] == '\\' && in[pos + 1] == 'u'))
                                return fail("json:lone-surrogate");
                            pos += 2;
                            std::uint32_t lo = 0;
                            if (!hex4(lo)) return false;
                            if (lo < 0xDC00 || lo > 0xDFFF) return fail("json:bad-surrogate-pair");
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                            return fail("json:lone-surrogate");
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: return fail("json:bad-escape");
                }
            } else if (c < 0x20) {
                return fail("json:control-char-in-string");
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
        return fail("json:unterminated-string");
    }
};

bool parse_attrs(Cursor& c, std::map<std::string, std::string, std::less<>>& attrs) {
    if (!c.expect('{')) return false;
    if (c.eat('}')) return true;
    for (;;) {
        std::string k;
        if (!c.parse_string(k)) return false;
        if (!c.expect(':')) return false;
        std::string v;
        if (!c.parse_string(v)) return false;
        if (!attrs.emplace(std::move(k), std::move(v)).second)
            return c.fail("json:duplicate-attr");
        if (c.eat(',')) continue;
        return c.expect('}');
    }
}

bool parse_node(Cursor& c, Node& n) {
    if (!c.expect('{')) return false;
    std::set<std::string, std::less<>> seen;
    bool have_id = false;
    bool have_kind = false;
    if (c.eat('}')) return c.fail("json:missing-node-id");
    for (;;) {
        std::string k;
        if (!c.parse_string(k)) return false;
        if (!seen.insert(k).second) return c.fail("json:duplicate-node-key:" + k);
        if (!c.expect(':')) return false;
        if (k == "id") {
            if (!c.parse_string(n.id)) return false;
            have_id = true;
        } else if (k == "name") {
            if (!c.parse_string(n.name)) return false;
        } else if (k == "kind") {
            std::string s;
            if (!c.parse_string(s)) return false;
            if (!parse_node_kind(s, n.kind)) return c.fail("json:unknown-node-kind:" + s);
            have_kind = true;
        } else if (k == "evidence") {
            std::string s;
            if (!c.parse_string(s)) return false;
            if (!parse_evidence(s, n.evidence)) return c.fail("json:unknown-evidence:" + s);
        } else if (k == "master_plane") {
            if (!c.parse_string(n.master_plane)) return false;
        } else if (k == "owning_plan") {
            if (!c.parse_string(n.owning_plan)) return false;
        } else if (k == "evidence_reason") {
            if (!c.parse_string(n.evidence_reason)) return false;
        } else if (k == "attrs") {
            if (!parse_attrs(c, n.attrs)) return false;
        } else {
            return c.fail("json:unknown-node-key:" + k);
        }
        if (c.eat(',')) continue;
        if (!c.expect('}')) return false;
        break;
    }
    if (!have_id) return c.fail("json:missing-node-id");
    if (!have_kind) return c.fail("json:missing-node-kind");
    return true;
}

bool parse_edge(Cursor& c, Edge& e) {
    if (!c.expect('{')) return false;
    std::set<std::string, std::less<>> seen;
    bool have_from = false;
    bool have_to = false;
    bool have_kind = false;
    if (c.eat('}')) return c.fail("json:missing-edge-endpoints");
    for (;;) {
        std::string k;
        if (!c.parse_string(k)) return false;
        if (!seen.insert(k).second) return c.fail("json:duplicate-edge-key:" + k);
        if (!c.expect(':')) return false;
        if (k == "from") {
            if (!c.parse_string(e.from)) return false;
            have_from = true;
        } else if (k == "to") {
            if (!c.parse_string(e.to)) return false;
            have_to = true;
        } else if (k == "kind") {
            std::string s;
            if (!c.parse_string(s)) return false;
            if (!parse_edge_kind(s, e.kind)) return c.fail("json:unknown-edge-kind:" + s);
            have_kind = true;
        } else if (k == "attrs") {
            if (!parse_attrs(c, e.attrs)) return false;
        } else {
            return c.fail("json:unknown-edge-key:" + k);
        }
        if (c.eat(',')) continue;
        if (!c.expect('}')) return false;
        break;
    }
    if (!have_from || !have_to) return c.fail("json:missing-edge-endpoints");
    if (!have_kind) return c.fail("json:missing-edge-kind");
    return true;
}

bool parse_nodes(Cursor& c, std::vector<Node>& out) {
    if (!c.expect('[')) return false;
    if (c.eat(']')) return true;
    for (;;) {
        Node n;
        if (!parse_node(c, n)) return false;
        out.push_back(std::move(n));
        if (c.eat(',')) continue;
        return c.expect(']');
    }
}

bool parse_edges(Cursor& c, std::vector<Edge>& out) {
    if (!c.expect('[')) return false;
    if (c.eat(']')) return true;
    for (;;) {
        Edge e;
        if (!parse_edge(c, e)) return false;
        out.push_back(std::move(e));
        if (c.eat(',')) continue;
        return c.expect(']');
    }
}

bool parse_document(std::string_view json, std::vector<Node>& nodes,
                    std::vector<Edge>& edges, std::string& err) {
    Cursor c{json, 0, {}};
    if (!c.expect('{')) { err = c.err; return false; }
    std::set<std::string, std::less<>> seen;
    if (!c.eat('}')) {
        for (;;) {
            std::string k;
            if (!c.parse_string(k)) { err = c.err; return false; }
            if (!seen.insert(k).second) { err = "json:duplicate-key:" + k; return false; }
            if (!c.expect(':')) { err = c.err; return false; }
            bool ok = true;
            if (k == "schema") {
                std::string s;
                ok = c.parse_string(s);
                if (ok && s != kSchema) { err = "json:unsupported-schema:" + s; return false; }
            } else if (k == "nodes") {
                ok = parse_nodes(c, nodes);
            } else if (k == "edges") {
                ok = parse_edges(c, edges);
            } else {
                err = "json:unknown-key:" + k;
                return false;
            }
            if (!ok) { err = c.err; return false; }
            if (c.eat(',')) continue;
            if (!c.expect('}')) { err = c.err; return false; }
            break;
        }
    }
    c.ws();
    if (c.pos != json.size()) {
        err = "json:trailing-data@" + std::to_string(c.pos);
        return false;
    }
    return true;
}

} // namespace

/* ============================================================================
 * MacroArchGraph
 * ========================================================================== */

bool MacroArchGraph::add_node(Node n, std::string* err) {
    if (n.id.empty()) {
        set_err(err, "node:empty-id");
        return false;
    }
    if (nodes_.find(n.id) != nodes_.end()) {
        set_err(err, "node:duplicate-id:" + n.id);
        return false;
    }
    nodes_.emplace(n.id, std::move(n));
    set_err(err, "");
    return true;
}

bool MacroArchGraph::add_edge(Edge e, std::string* err) {
    if (!nodes_.contains(e.from)) {
        set_err(err, "edge:dangling-from:" + e.from);
        return false;
    }
    if (!nodes_.contains(e.to)) {
        set_err(err, "edge:dangling-to:" + e.to);
        return false;
    }
    if (e.from == e.to && e.kind != EdgeKind::Contradicts) {
        set_err(err, "edge:self-loop:" + e.from);
        return false;
    }
    for (const Edge& existing : edges_) {
        if (existing.from == e.from && existing.to == e.to && existing.kind == e.kind) {
            set_err(err, "edge:duplicate:" + edge_label(e));
            return false;
        }
    }
    edges_.push_back(std::move(e));
    set_err(err, "");
    return true;
}

const Node* MacroArchGraph::node(std::string_view id) const {
    const auto it = nodes_.find(id);
    return it == nodes_.end() ? nullptr : &it->second;
}

std::vector<const Edge*> MacroArchGraph::edges_of(std::string_view id, bool outgoing) const {
    std::vector<const Edge*> out;
    for (const Edge& e : edges_) {
        const bool match = outgoing ? std::string_view(e.from) == id : std::string_view(e.to) == id;
        if (match) out.push_back(&e);
    }
    std::sort(out.begin(), out.end(),
              [](const Edge* a, const Edge* b) { return edge_less(*a, *b); });
    return out;
}

std::vector<std::string> MacroArchGraph::nodes_of_plane(std::string_view plane) const {
    std::vector<std::string> out;
    for (const auto& [id, n] : nodes_) {
        if (std::string_view(n.master_plane) == plane) out.push_back(id);
    }
    return out;
}

std::vector<const Node*> MacroArchGraph::nodes() const {
    std::vector<const Node*> out;
    out.reserve(nodes_.size());
    for (const auto& [id, n] : nodes_) out.push_back(&n);
    return out;
}

std::vector<const Edge*> MacroArchGraph::edges() const {
    std::vector<const Edge*> out;
    out.reserve(edges_.size());
    for (const Edge& e : edges_) out.push_back(&e);
    std::sort(out.begin(), out.end(),
              [](const Edge* a, const Edge* b) { return edge_less(*a, *b); });
    return out;
}

std::vector<std::vector<std::string>> MacroArchGraph::find_cycles() const {
    std::map<std::string, std::vector<std::string>, std::less<>> fwd;
    std::map<std::string, std::vector<std::string>, std::less<>> rev;
    for (const auto& [id, n] : nodes_) {
        (void)n;
        fwd[id];
        rev[id];
    }
    for (const Edge& e : edges_) {
        fwd[e.from].push_back(e.to);
        rev[e.to].push_back(e.from);
    }
    for (auto& [id, nbrs] : fwd) {
        (void)id;
        std::sort(nbrs.begin(), nbrs.end());
        nbrs.erase(std::unique(nbrs.begin(), nbrs.end()), nbrs.end());
    }
    for (auto& [id, nbrs] : rev) {
        (void)id;
        std::sort(nbrs.begin(), nbrs.end());
        nbrs.erase(std::unique(nbrs.begin(), nbrs.end()), nbrs.end());
    }

    // Kosaraju pass 1: iterative DFS post-order over the forward graph.
    std::set<std::string, std::less<>> visited;
    std::vector<std::string> order;
    order.reserve(nodes_.size());
    for (const auto& [start, nbrs] : fwd) {
        (void)nbrs;
        if (visited.contains(start)) continue;
        std::vector<std::pair<std::string, std::size_t>> stack;
        visited.insert(start);
        stack.emplace_back(start, 0);
        while (!stack.empty()) {
            auto& top = stack.back();
            const std::vector<std::string>& adj = fwd[top.first];
            if (top.second < adj.size()) {
                std::string v = adj[top.second];
                ++top.second;
                if (visited.insert(v).second) stack.emplace_back(std::move(v), 0);
            } else {
                order.push_back(top.first);
                stack.pop_back();
            }
        }
    }

    // Pass 2: components on the reverse graph in reverse post-order.
    std::vector<std::vector<std::string>> comps;
    visited.clear();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        const std::string& start = *it;
        if (visited.contains(start)) continue;
        std::vector<std::string> comp;
        std::vector<std::string> stack{start};
        visited.insert(start);
        while (!stack.empty()) {
            std::string u = std::move(stack.back());
            stack.pop_back();
            comp.push_back(u);
            for (const std::string& v : rev[u]) {
                if (visited.insert(v).second) stack.push_back(v);
            }
        }
        std::sort(comp.begin(), comp.end());
        comps.push_back(std::move(comp));
    }

    std::vector<std::vector<std::string>> cycles;
    for (auto& comp : comps) {
        if (comp.size() > 1) {
            cycles.push_back(std::move(comp));
        } else if (!comp.empty()) {
            const std::string& u = comp.front();
            const std::vector<std::string>& adj = fwd[u];
            if (std::binary_search(adj.begin(), adj.end(), u)) cycles.push_back(std::move(comp));
        }
    }
    std::sort(cycles.begin(), cycles.end());
    return cycles;
}

std::vector<std::string> MacroArchGraph::orphans() const {
    std::set<std::string, std::less<>> incident;
    for (const Edge& e : edges_) {
        incident.insert(e.from);
        incident.insert(e.to);
    }
    std::vector<std::string> out;
    for (const auto& [id, n] : nodes_) {
        if (n.kind == NodeKind::Plane || n.kind == NodeKind::Goal) continue;
        if (!incident.contains(id)) out.push_back(id);
    }
    return out;
}

std::vector<std::string> MacroArchGraph::contradictions() const {
    std::vector<std::string> out;
    for (const Edge& e : edges_) {
        if (e.kind == EdgeKind::Contradicts) out.push_back("contradicts:" + e.from + "->" + e.to);
    }
    for (const auto& [id, n] : nodes_) {
        // A node cannot be both Observed and NoData; if it claims Observed while
        // its reason is a NODATA:<reason>, the two channels disagree.
        if (n.evidence == EvidenceState::Observed && n.evidence_reason.rfind("NODATA:", 0) == 0) {
            out.push_back("evidence-conflict:" + id + ":" + n.evidence_reason);
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> MacroArchGraph::unwired_capabilities() const {
    std::vector<std::string> out;
    for (const auto& [id, n] : nodes_) {
        if (n.kind != NodeKind::Capability) continue;
        bool wired = false;
        for (const Edge* e : edges_of(id, true)) {
            if (e->kind == EdgeKind::Evidences || e->kind == EdgeKind::WiredTo) { wired = true; break; }
        }
        if (!wired) {
            for (const Edge* e : edges_of(id, false)) {
                if (e->kind == EdgeKind::Evidences || e->kind == EdgeKind::WiredTo) { wired = true; break; }
            }
        }
        if (!wired) out.push_back(id);
    }
    return out;
}

std::string MacroArchGraph::to_json() const {
    std::string out;
    out += "{\"schema\":\"";
    out += kSchema;
    out += "\",\"nodes\":[";
    bool first = true;
    for (const auto& [id, n] : nodes_) {
        if (!first) out.push_back(',');
        first = false;
        out += "{\"id\":";
        append_json_string(out, n.id);
        out += ",\"name\":";
        append_json_string(out, n.name);
        out += ",\"kind\":";
        append_json_string(out, to_string(n.kind));
        out += ",\"evidence\":";
        append_json_string(out, to_string(n.evidence));
        out += ",\"master_plane\":";
        append_json_string(out, n.master_plane);
        out += ",\"owning_plan\":";
        append_json_string(out, n.owning_plan);
        out += ",\"evidence_reason\":";
        append_json_string(out, n.evidence_reason);
        out += ",\"attrs\":";
        append_attrs(out, n.attrs);
        out.push_back('}');
    }
    out += "],\"edges\":[";
    const std::vector<const Edge*> es = edges();
    for (std::size_t i = 0; i < es.size(); ++i) {
        if (i != 0) out.push_back(',');
        const Edge& e = *es[i];
        out += "{\"from\":";
        append_json_string(out, e.from);
        out += ",\"to\":";
        append_json_string(out, e.to);
        out += ",\"kind\":";
        append_json_string(out, to_string(e.kind));
        out += ",\"attrs\":";
        append_attrs(out, e.attrs);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

MacroArchGraph MacroArchGraph::from_json(std::string_view json, std::string* err) {
    std::vector<Node> nodes;
    std::vector<Edge> edges;
    std::string local_err;
    if (!parse_document(json, nodes, edges, local_err)) {
        set_err(err, std::move(local_err));
        return MacroArchGraph{};
    }
    MacroArchGraph g;
    for (Node& n : nodes) {
        std::string e;
        if (!g.add_node(std::move(n), &e)) {
            set_err(err, "from_json:" + e);
            return MacroArchGraph{};
        }
    }
    for (Edge& e : edges) {
        std::string e_err;
        if (!g.add_edge(std::move(e), &e_err)) {
            set_err(err, "from_json:" + e_err);
            return MacroArchGraph{};
        }
    }
    set_err(err, "");
    return g;
}

bool MacroArchGraph::operator==(const MacroArchGraph& other) const {
    if (nodes_ != other.nodes_) return false;
    if (edges_.size() != other.edges_.size()) return false;
    std::vector<Edge> a = edges_;
    std::vector<Edge> b = other.edges_;
    const auto less = [](const Edge& x, const Edge& y) { return edge_less(x, y); };
    std::sort(a.begin(), a.end(), less);
    std::sort(b.begin(), b.end(), less);
    return a == b;
}

std::string MacroArchGraph::canonical_sha256() const {
    return core::sha256_hex(to_json());
}

/* ============================================================================
 * Projections
 * ========================================================================== */

namespace {

std::string join(const std::vector<std::string>& v, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i != 0) out += sep;
        out += v[i];
    }
    return out;
}

std::string join_lines(const std::vector<std::string>& lines) {
    return join(lines, "\n");
}

std::string finalize(std::vector<std::string> lines, std::size_t max_lines) {
    if (max_lines == 0) return {};
    if (lines.size() > max_lines) {
        const std::size_t keep = max_lines - 1;
        const std::size_t dropped = lines.size() - keep;
        lines.resize(keep);
        lines.push_back("...(truncated " + std::to_string(dropped) + " lines)");
    }
    return join_lines(lines);
}

std::string display_plane(const std::string& plane) {
    return plane.empty() ? "(unassigned)" : plane;
}

std::string display_plan(const std::string& plan) {
    return plan.empty() ? "(none)" : plan;
}

std::string evidence_tag(const Node& n) {
    std::string s = to_string(n.evidence);
    if (!n.evidence_reason.empty()) s += ":" + n.evidence_reason;
    return "[" + s + "]";
}

std::vector<std::string> outline_lines(const MacroArchGraph& g) {
    std::map<std::string, std::vector<const Node*>, std::less<>> components;
    std::map<std::string, std::vector<const Node*>, std::less<>> units;
    std::set<std::string, std::less<>> plane_keys;
    for (const Node* n : g.nodes()) {
        if (n->kind == NodeKind::Component) {
            components[n->master_plane].push_back(n);
            plane_keys.insert(n->master_plane);
        } else if (n->kind == NodeKind::SourceUnit) {
            units[n->master_plane].push_back(n);
            plane_keys.insert(n->master_plane);
        } else if (n->kind == NodeKind::Plane) {
            plane_keys.insert(n->id);
        }
    }
    std::vector<std::string> lines;
    if (plane_keys.empty()) {
        lines.emplace_back("none");
        return lines;
    }
    for (const std::string& p : plane_keys) {
        const Node* pn = g.node(p);
        lines.push_back("plane " + display_plane(p) + " " +
                        (pn != nullptr ? pn->name : std::string("(undeclared)")) + " " +
                        (pn != nullptr ? evidence_tag(*pn)
                                       : std::string("[NoData:plane-node-missing]")));
        for (const Node* c : components[p]) {
            lines.push_back("  component " + c->id + " " + c->name + " " + evidence_tag(*c));
        }
        for (const Node* u : units[p]) {
            lines.push_back("    unit " + u->id + " " + u->name + " " + evidence_tag(*u));
        }
    }
    return lines;
}

std::vector<std::string> focus_lines(const MacroArchGraph& g, const ProjectionOptions& opts) {
    std::vector<std::string> lines;
    if (opts.focus_node.empty()) {
        lines.emplace_back("error: focus-node-required");
        return lines;
    }
    if (g.node(opts.focus_node) == nullptr) {
        lines.push_back("error: focus-node-not-found:" + opts.focus_node);
        return lines;
    }
    std::set<std::string, std::less<>> visited{opts.focus_node};
    std::vector<std::string> frontier{opts.focus_node};
    for (std::size_t hop = 0; hop < opts.focus_hops && !frontier.empty(); ++hop) {
        std::vector<std::string> next;
        for (const std::string& u : frontier) {
            for (bool outgoing : {true, false}) {
                for (const Edge* e : g.edges_of(u, outgoing)) {
                    const std::string& v = outgoing ? e->to : e->from;
                    if (visited.insert(v).second) next.push_back(v);
                }
            }
        }
        frontier = std::move(next);
    }
    lines.push_back("focus " + opts.focus_node + " hops=" + std::to_string(opts.focus_hops) +
                    " nodes=" + std::to_string(visited.size()));
    for (const std::string& id : visited) {
        const Node* n = g.node(id);
        if (n == nullptr) continue;
        lines.push_back("node " + id + " kind=" + to_string(n->kind) + " plane=" +
                        display_plane(n->master_plane) + " plan=" + display_plan(n->owning_plan) +
                        " " + evidence_tag(*n));
    }
    for (const Edge* e : g.edges()) {
        if (visited.contains(e->from) && visited.contains(e->to)) {
            lines.push_back("edge " + e->from + " -" + to_string(e->kind) + "-> " + e->to);
        }
    }
    return lines;
}

std::vector<std::string> topology_lines(const MacroArchGraph& g) {
    std::vector<std::string> lines;
    lines.emplace_back("topology");
    const auto section = [&lines](const char* title, const std::vector<std::string>& items) {
        lines.push_back(std::string("  ") + title);
        if (items.empty()) {
            lines.emplace_back("    none");
        } else {
            for (const std::string& it : items) lines.push_back("    " + it);
        }
    };

    std::vector<std::string> cycles;
    for (const auto& comp : g.find_cycles()) cycles.push_back(join(comp, " -> "));
    section("cycles", cycles);
    section("orphans", g.orphans());
    section("contradictions", g.contradictions());
    section("unwired-capabilities", g.unwired_capabilities());
    return lines;
}

std::vector<std::string> crosswalk_lines(const MacroArchGraph& g) {
    std::vector<std::string> lines;
    lines.emplace_back("crosswalk plane x owning_plan");

    std::set<std::string, std::less<>> rows;
    std::set<std::string, std::less<>> cols;
    bool unassigned_col = false;
    std::map<std::pair<std::string, std::string>, std::size_t> counts;
    for (const Node* n : g.nodes()) {
        rows.insert(n->master_plane);
        if (n->owning_plan.empty()) unassigned_col = true;
        cols.insert(n->owning_plan);
        ++counts[{n->master_plane, n->owning_plan}];
    }
    if (rows.empty()) {
        lines.emplace_back("  none");
        return lines;
    }

    std::vector<std::string> row_keys;
    for (const std::string& r : rows) if (!r.empty()) row_keys.push_back(r);
    if (rows.contains("")) row_keys.emplace_back("");
    std::vector<std::string> col_keys;
    for (const std::string& c : cols) if (!c.empty()) col_keys.push_back(c);
    if (unassigned_col) col_keys.emplace_back("");

    std::vector<std::string> col_names;
    col_names.reserve(col_keys.size());
    for (const std::string& c : col_keys) col_names.push_back(c.empty() ? "(unassigned)" : c);

    const auto digits = [](std::size_t v) { return std::to_string(v).size(); };
    std::size_t w0 = std::string("plane").size();
    for (const std::string& r : row_keys) w0 = std::max(w0, display_plane(r).size());
    w0 = std::max(w0, std::string("total").size());
    std::vector<std::size_t> widths(col_names.size(), std::string("total").size());
    for (std::size_t j = 0; j < col_names.size(); ++j) {
        widths[j] = std::max(widths[j], col_names[j].size());
        for (const std::string& r : row_keys) {
            widths[j] = std::max(widths[j], digits(counts[{r, col_keys[j]}]));
        }
    }
    std::size_t w_total = std::string("total").size();
    for (const std::string& r : row_keys) {
        std::size_t row_total = 0;
        for (const std::string& c : col_keys) row_total += counts[{r, c}];
        w_total = std::max(w_total, digits(row_total));
    }
    w_total = std::max(w_total, digits(g.node_count()));

    const auto pad_left = [](std::string s, std::size_t w) {
        if (s.size() < w) s.insert(0, w - s.size(), ' ');
        return s;
    };
    const auto pad_right = [](std::string s, std::size_t w) {
        if (s.size() < w) s.append(w - s.size(), ' ');
        return s;
    };

    std::string header = pad_right("plane", w0);
    for (std::size_t j = 0; j < col_names.size(); ++j) header += "  " + pad_left(col_names[j], widths[j]);
    header += "  " + pad_left("total", w_total);
    lines.push_back(header);

    for (const std::string& r : row_keys) {
        std::string line = pad_right(display_plane(r), w0);
        std::size_t row_total = 0;
        for (std::size_t j = 0; j < col_keys.size(); ++j) {
            const std::size_t v = counts[{r, col_keys[j]}];
            row_total += v;
            line += "  " + pad_left(std::to_string(v), widths[j]);
        }
        line += "  " + pad_left(std::to_string(row_total), w_total);
        lines.push_back(line);
    }

    std::string total_line = pad_right("total", w0);
    for (std::size_t j = 0; j < col_keys.size(); ++j) {
        std::size_t col_total = 0;
        for (const std::string& r : row_keys) col_total += counts[{r, col_keys[j]}];
        total_line += "  " + pad_left(std::to_string(col_total), widths[j]);
    }
    total_line += "  " + pad_left(std::to_string(g.node_count()), w_total);
    lines.push_back(total_line);
    return lines;
}

std::vector<std::string> mass_lines(const MacroArchGraph& g) {
    std::vector<std::string> lines;
    lines.emplace_back("mass");
    std::map<std::string, std::size_t, std::less<>> node_counts;
    std::map<std::string, std::uint64_t, std::less<>> token_mass;
    std::set<std::string, std::less<>> has_mass;
    std::set<std::string, std::less<>> invalid_mass;
    for (const Node* n : g.nodes()) {
        ++node_counts[n->master_plane];
        auto it = n->attrs.find("token_mass");
        if (it == n->attrs.end()) it = n->attrs.find("tokens");
        if (it == n->attrs.end()) continue;
        has_mass.insert(n->master_plane);
        std::uint64_t v = 0;
        const char* b = it->second.data();
        const char* e = b + it->second.size();
        const auto res = std::from_chars(b, e, v);
        if (res.ec != std::errc{} || res.ptr != e) {
            invalid_mass.insert(n->master_plane);
        } else {
            token_mass[n->master_plane] += v;
        }
    }
    if (node_counts.empty()) {
        lines.emplace_back("  none");
        return lines;
    }
    std::size_t total_nodes = 0;
    std::uint64_t total_mass = 0;
    bool any_invalid = false;
    bool any_mass = false;
    for (const auto& [plane, count] : node_counts) {
        std::string tm = "n/a";
        if (has_mass.contains(plane) && !invalid_mass.contains(plane)) {
            tm = std::to_string(token_mass[plane]);
            total_mass += token_mass[plane];
            any_mass = true;
        }
        if (invalid_mass.contains(plane)) any_invalid = true;
        total_nodes += count;
        lines.push_back("  " + display_plane(plane) + " nodes=" + std::to_string(count) +
                        " token_mass=" + tm);
    }
    std::string total_tm = "n/a";
    if (any_mass && !any_invalid) total_tm = std::to_string(total_mass);
    lines.push_back("  (total) nodes=" + std::to_string(total_nodes) + " token_mass=" + total_tm);
    return lines;
}

std::string changed_fields(const Node& a, const Node& b) {
    std::vector<std::string> fields;
    if (a.name != b.name) fields.emplace_back("name");
    if (a.kind != b.kind) fields.emplace_back("kind");
    if (a.evidence != b.evidence) fields.emplace_back("evidence");
    if (a.master_plane != b.master_plane) fields.emplace_back("master_plane");
    if (a.owning_plan != b.owning_plan) fields.emplace_back("owning_plan");
    if (a.evidence_reason != b.evidence_reason) fields.emplace_back("evidence_reason");
    if (a.attrs != b.attrs) fields.emplace_back("attrs");
    return join(fields, ",");
}

std::vector<std::string> diff_lines(const MacroArchGraph& before, const MacroArchGraph& after) {
    std::vector<std::string> lines;
    lines.emplace_back("diff");
    bool any = false;

    std::map<std::string, const Node*, std::less<>> bn;
    std::map<std::string, const Node*, std::less<>> an;
    std::set<std::string, std::less<>> ids;
    for (const Node* n : before.nodes()) { bn[n->id] = n; ids.insert(n->id); }
    for (const Node* n : after.nodes()) { an[n->id] = n; ids.insert(n->id); }
    for (const std::string& id : ids) {
        const auto b = bn.find(id);
        const auto a = an.find(id);
        if (b == bn.end() && a != an.end()) {
            lines.push_back("+node " + id);
            any = true;
        } else if (b != bn.end() && a == an.end()) {
            lines.push_back("-node " + id);
            any = true;
        } else if (b != bn.end() && a != an.end()) {
            const std::string f = changed_fields(*b->second, *a->second);
            if (!f.empty()) {
                lines.push_back("~node " + id + " fields=" + f);
                any = true;
            }
        }
    }

    using EKey = std::tuple<std::string, std::string, EdgeKind>;
    const auto key = [](const Edge& e) { return EKey{e.from, e.to, e.kind}; };
    std::map<EKey, const Edge*> be;
    std::map<EKey, const Edge*> ae;
    std::set<EKey> ekeys;
    for (const Edge* e : before.edges()) { be[key(*e)] = e; ekeys.insert(key(*e)); }
    for (const Edge* e : after.edges()) { ae[key(*e)] = e; ekeys.insert(key(*e)); }
    for (const EKey& k : ekeys) {
        const std::string label = std::get<0>(k) + " -" + to_string(std::get<2>(k)) + "-> " + std::get<1>(k);
        const auto b = be.find(k);
        const auto a = ae.find(k);
        if (b == be.end() && a != ae.end()) {
            lines.push_back("+edge " + label);
            any = true;
        } else if (b != be.end() && a == ae.end()) {
            lines.push_back("-edge " + label);
            any = true;
        } else if (b != be.end() && a != ae.end() && b->second->attrs != a->second->attrs) {
            lines.push_back("~edge " + label + " fields=attrs");
            any = true;
        }
    }

    if (!any) lines.emplace_back("  none");
    return lines;
}

} // namespace

std::string GraphProjector::render(const MacroArchGraph& g, Projection p,
                                   const ProjectionOptions& opts) const {
    switch (p) {
        case Projection::Outline:  return finalize(outline_lines(g), opts.max_lines);
        case Projection::Focus:    return finalize(focus_lines(g, opts), opts.max_lines);
        case Projection::Diff:     return render_diff(MacroArchGraph{}, g, opts);
        case Projection::Topology: return finalize(topology_lines(g), opts.max_lines);
        case Projection::Crosswalk:return finalize(crosswalk_lines(g), opts.max_lines);
        case Projection::Mass:     return finalize(mass_lines(g), opts.max_lines);
    }
    return finalize({"error: unknown-projection"}, opts.max_lines);
}

std::string GraphProjector::render_diff(const MacroArchGraph& before, const MacroArchGraph& after,
                                        const ProjectionOptions& opts) const {
    return finalize(diff_lines(before, after), opts.max_lines);
}

/* ============================================================================
 * No isolated work
 * ========================================================================== */

bool admissible_work_item(const MacroArchGraph& g, const Node& work, std::string* reason) {
    const auto fail = [reason](std::string r) {
        if (reason != nullptr) *reason = std::move(r);
        return false;
    };
    if (work.kind != NodeKind::WorkItem)
        return fail(std::string("not-a-work-item:") + to_string(work.kind));
    if (work.master_plane.empty()) return fail("missing-master-plane");
    if (work.owning_plan.empty()) return fail("missing-owning-plan");

    bool attached = false;
    for (const Edge* e : g.edges_of(work.id, true)) {
        const Node* other = g.node(e->to);
        if (other != nullptr && (other->kind == NodeKind::Requirement ||
                                 other->kind == NodeKind::Invariant ||
                                 other->kind == NodeKind::Capability)) {
            attached = true;
            break;
        }
    }
    if (!attached) {
        for (const Edge* e : g.edges_of(work.id, false)) {
            const Node* other = g.node(e->from);
            if (other != nullptr && (other->kind == NodeKind::Requirement ||
                                     other->kind == NodeKind::Invariant ||
                                     other->kind == NodeKind::Capability)) {
                attached = true;
                break;
            }
        }
    }
    if (!attached) return fail("no-requirement-invariant-or-capability-edge");
    if (reason != nullptr) reason->clear();
    return true;
}

} // namespace cyber::arch
