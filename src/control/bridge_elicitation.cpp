#include "cyber/bridge_elicitation.hpp"

#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <cctype>
#include <functional>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

namespace cyber::control {

/* ============================================================================
 * Small deterministic helpers
 * ========================================================================== */

namespace {

bool ascii_ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

bool ascii_ieq_prefix(std::string_view text, std::size_t pos,
                      std::string_view needle) noexcept {
    if (pos + needle.size() > text.size()) return false;
    return ascii_ieq(text.substr(pos, needle.size()), needle);
}

std::string ascii_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

bool is_ident_char(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

std::string collapse_ws(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool in_ws = false;
    for (char c : s) {
        const bool ws = std::isspace(static_cast<unsigned char>(c)) != 0;
        if (ws) {
            in_ws = true;
            continue;
        }
        if (in_ws && !out.empty()) out.push_back(' ');
        in_ws = false;
        out.push_back(c);
    }
    return out;
}

std::string one_line(std::string_view s) {
    std::string flat(s);
    for (char& c : flat) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    }
    return collapse_ws(flat);
}

std::string truncate(std::string s, std::size_t max_len) {
    if (s.size() > max_len) {
        s.resize(max_len);
        s += "...";
    }
    return s;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out.append(sep);
        out.append(parts[i]);
    }
    return out;
}

std::string sanitize_field(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\n' || c == '\r') {
            out.push_back(' ');
        } else if (c == '|') {
            out.push_back('/');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

} // namespace

/* ============================================================================
 * 1. Entity mentions
 * ========================================================================== */

const char* entity_origin_name(EntityOrigin origin) noexcept {
    switch (origin) {
        case EntityOrigin::KgNode:          return "kg_node";
        case EntityOrigin::WorkspaceSymbol: return "workspace_symbol";
    }
    return "unknown";
}

std::optional<EntityOrigin> parse_entity_origin(std::string_view name) noexcept {
    if (name == "kg_node" || name == "kg") return EntityOrigin::KgNode;
    if (name == "workspace_symbol" || name == "workspace") return EntityOrigin::WorkspaceSymbol;
    return std::nullopt;
}

namespace {

struct EntityEntry {
    std::string  name;
    EntityOrigin origin = EntityOrigin::KgNode;
};

bool entry_before(const EntityEntry& a, const EntityEntry& b) {
    if (a.name.size() != b.name.size()) return a.name.size() > b.name.size();
    if (a.name != b.name) return a.name < b.name;
    return static_cast<int>(a.origin) < static_cast<int>(b.origin);
}

} // namespace

std::vector<EntityMention> extract_entity_mentions(std::string_view text,
                                                  const EntitySource& source) {
    /* Deduplicate case-insensitively; KG wins over workspace, and the first
     * canonical spelling (sorted) is kept. Deterministic regardless of the
     * order of the input vectors. */
    std::map<std::string, EntityEntry> by_lower;
    auto add_all = [&](const std::vector<std::string>& names, EntityOrigin origin) {
        std::vector<std::string> sorted = names;
        std::sort(sorted.begin(), sorted.end());
        for (const std::string& name : sorted) {
            if (name.empty()) continue;
            const std::string key = ascii_lower(name);
            auto it = by_lower.find(key);
            if (it == by_lower.end()) {
                by_lower.emplace(key, EntityEntry{name, origin});
            } else if (origin == EntityOrigin::KgNode &&
                       it->second.origin != EntityOrigin::KgNode) {
                it->second = EntityEntry{name, origin};
            }
        }
    };
    add_all(source.kg_nodes, EntityOrigin::KgNode);
    add_all(source.workspace_symbols, EntityOrigin::WorkspaceSymbol);

    std::vector<EntityEntry> entries;
    entries.reserve(by_lower.size());
    for (const auto& [key, entry] : by_lower) {
        (void)key;
        entries.push_back(entry);
    }
    std::sort(entries.begin(), entries.end(), entry_before);

    std::map<char, std::vector<EntityEntry>> buckets;
    for (const EntityEntry& entry : entries) {
        const char first = static_cast<char>(
            std::tolower(static_cast<unsigned char>(entry.name.front())));
        buckets[first].push_back(entry);
    }

    std::vector<EntityMention> mentions;
    std::size_t i = 0;
    while (i < text.size()) {
        const char cur = static_cast<char>(
            std::tolower(static_cast<unsigned char>(text[i])));
        auto bucket = buckets.find(cur);
        bool matched = false;
        if (bucket != buckets.end()) {
            for (const EntityEntry& entry : bucket->second) {
                const std::size_t end = i + entry.name.size();
                if (end > text.size()) continue;
                if (!ascii_ieq_prefix(text, i, entry.name)) continue;
                const bool left_ok =
                    i == 0 || !is_ident_char(text[i - 1]) || !is_ident_char(entry.name.front());
                const bool right_ok =
                    end == text.size() || !is_ident_char(text[end]) || !is_ident_char(entry.name.back());
                if (!left_ok || !right_ok) continue;
                mentions.push_back(EntityMention{entry.name, entry.origin, i, end});
                i = end;
                matched = true;
                break;
            }
        }
        if (!matched) ++i;
    }
    return mentions;
}

/* ============================================================================
 * 2. Bridge candidates over a KG view
 * ========================================================================== */

namespace {

constexpr std::size_t kMaxPathExpansions = 20000;

struct PathRecord {
    std::vector<std::string> nodes;
    std::vector<std::string> relations;
    std::vector<bool>        evidence;
};

bool candidate_better(const BridgeCandidate& a, const BridgeCandidate& b) {
    if (a.hops != b.hops) return a.hops < b.hops;
    if (a.degree != b.degree) return a.degree > b.degree;
    if (a.evidence != b.evidence) return a.evidence > b.evidence;
    return a.path < b.path;
}

bool candidate_rank(const BridgeCandidate& a, const BridgeCandidate& b) {
    if (a.hops != b.hops) return a.hops < b.hops;
    if (a.degree != b.degree) return a.degree > b.degree;
    if (a.evidence != b.evidence) return a.evidence > b.evidence;
    return a.entity < b.entity;
}

} // namespace

BridgeSearch find_bridge_candidates(const BridgeKg& kg, std::string_view a,
                                    std::string_view b, std::size_t max_hops,
                                    std::size_t limit) {
    BridgeSearch out;
    if (a.empty() || b.empty()) {
        out.nodata = "NODATA:invalid-query";
        return out;
    }
    if (a == b) {
        out.nodata = "NODATA:same-entity:" + std::string(a);
        return out;
    }
    if (limit == 0) {
        out.nodata = "NODATA:limit-zero";
        return out;
    }
    if (!kg.has_node(a)) {
        out.nodata = "NODATA:endpoint-absent:" + std::string(a);
        return out;
    }
    if (!kg.has_node(b)) {
        out.nodata = "NODATA:endpoint-absent:" + std::string(b);
        return out;
    }

    std::vector<PathRecord> paths;
    std::vector<std::string> stack;
    std::vector<std::string> rels;
    std::vector<bool>        evs;
    std::set<std::string>    on_path;
    std::size_t             expansions = 0;
    bool                    capped     = false;

    stack.emplace_back(a);
    on_path.insert(std::string(a));

    std::function<void()> dfs = [&]() {
        if (capped) return;
        const std::string cur = stack.back();
        if (cur == b && stack.size() > 1) {
            paths.push_back(PathRecord{stack, rels, evs});
            return;
        }
        if (stack.size() - 1 >= max_hops) return;

        std::vector<KgNeighbor> nbrs = kg.neighbors(cur);
        std::sort(nbrs.begin(), nbrs.end(), [](const KgNeighbor& x, const KgNeighbor& y) {
            if (x.name != y.name) return x.name < y.name;
            return x.relation < y.relation;
        });
        for (const KgNeighbor& nb : nbrs) {
            if (on_path.count(nb.name) != 0) continue;
            if (expansions >= kMaxPathExpansions) {
                capped = true;
                return;
            }
            ++expansions;
            stack.push_back(nb.name);
            rels.push_back(nb.relation);
            evs.push_back(!nb.evidence.empty());
            on_path.insert(nb.name);
            dfs();
            on_path.erase(nb.name);
            evs.pop_back();
            rels.pop_back();
            stack.pop_back();
            if (capped) return;
        }
    };
    dfs();

    std::map<std::string, BridgeCandidate> best;
    for (const PathRecord& rec : paths) {
        if (rec.nodes.size() < 3) continue; // no interior node
        std::uint32_t evidence = 0;
        for (bool e : rec.evidence) {
            if (e) ++evidence;
        }
        for (std::size_t i = 1; i + 1 < rec.nodes.size(); ++i) {
            BridgeCandidate cand;
            cand.entity   = rec.nodes[i];
            cand.hops     = rec.nodes.size() - 1;
            cand.degree   = kg.degree(cand.entity);
            cand.evidence = evidence;
            cand.path     = rec.nodes;
            cand.relations = rec.relations;
            auto it = best.find(cand.entity);
            if (it == best.end() || candidate_better(cand, it->second)) {
                best[cand.entity] = std::move(cand);
            }
        }
    }

    for (auto& [name, cand] : best) {
        (void)name;
        out.candidates.push_back(std::move(cand));
    }
    std::sort(out.candidates.begin(), out.candidates.end(), candidate_rank);
    if (out.candidates.size() > limit) out.candidates.resize(limit);
    out.truncated = capped;

    if (out.candidates.empty()) {
        out.nodata = capped ? "NODATA:path-enumeration-capped:" + std::to_string(max_hops)
                            : "NODATA:no-bridge-within-hops:" + std::to_string(max_hops);
    }
    return out;
}

/* ============================================================================
 * 3. Elicitation prompt, answer verification, composition
 * ========================================================================== */

std::string build_elicitation_prompt(std::string_view question, std::string_view a,
                                     std::string_view b,
                                     const std::vector<BridgeCandidate>& candidates) {
    std::string out;
    if (!question.empty()) {
        out += "Question: ";
        out += one_line(question);
        out += "\n";
    }
    out += "Entity A: ";
    out += a;
    out += "\nEntity B: ";
    out += b;
    out += "\n";
    if (candidates.empty()) {
        out += "Candidate bridge entities: (none)\n";
    } else {
        out += "Candidate bridge entities: ";
        for (std::size_t i = 0; i < candidates.size(); ++i) {
            if (i != 0) out += ", ";
            out += candidates[i].entity;
        }
        out += "\n";
    }
    out += "Reply with exactly one candidate bridge entity on one line, or NODATA.";
    return out;
}

BridgeAnswer parse_bridge_answer(std::string_view text,
                                 const std::vector<BridgeCandidate>& candidates) {
    BridgeAnswer out;
    std::string line(text);
    const std::size_t nl = line.find('\n');
    if (nl != std::string::npos) line.resize(nl);
    line = collapse_ws(line);

    /* Strip common wrappers: quotes, backticks, trailing punctuation. */
    auto strip_edges = [](std::string& s) {
        bool changed = true;
        while (changed) {
            changed = false;
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
                s.erase(s.begin());
                changed = true;
            }
            while (!s.empty() && (s.front() == '"' || s.front() == '\'' || s.front() == '`')) {
                s.erase(s.begin());
                changed = true;
            }
            while (!s.empty() &&
                   (std::isspace(static_cast<unsigned char>(s.back())) != 0 ||
                    s.back() == '"' || s.back() == '\'' || s.back() == '`' ||
                    s.back() == '.' || s.back() == ',' || s.back() == ';')) {
                s.pop_back();
                changed = true;
            }
        }
        if (s.rfind("- ", 0) == 0) s.erase(0, 2);
        if (ascii_ieq_prefix(s, 0, "bridge:")) {
            s.erase(0, 7);
            std::size_t c = 0;
            while (c < s.size() && std::isspace(static_cast<unsigned char>(s[c])) != 0) ++c;
            s.erase(0, c);
        }
    };
    strip_edges(line);
    out.answer = line;

    if (line.empty()) {
        out.nodata = "NODATA:bridge-empty-answer";
        return out;
    }
    if (ascii_ieq(line, "nodata") || ascii_ieq_prefix(line, 0, "nodata:")) {
        out.nodata = "NODATA:bridge-declined";
        return out;
    }
    for (const BridgeCandidate& cand : candidates) {
        if (ascii_ieq(line, cand.entity)) {
            out.verified = cand.entity;
            return out;
        }
    }
    out.nodata = "NODATA:bridge-not-in-candidates:" + truncate(line, 80);
    return out;
}

std::string compose_augmented_prompt(std::string_view original,
                                     std::string_view verified_bridge,
                                     const BridgeEvidence& evidence) {
    if (verified_bridge.empty()) return std::string(original);

    std::string marker(kBridgeMarker);
    marker += " entity=";
    marker += verified_bridge;
    if (!evidence.path.empty()) {
        marker += " path=";
        marker += sanitize_field(evidence.path);
    }
    if (!evidence.relations.empty()) {
        marker += " relations=";
        marker += sanitize_field(evidence.relations);
    }
    if (!evidence.digest.empty()) {
        marker += " sha256=";
        marker += sanitize_field(evidence.digest);
    }

    std::string out = marker;
    out += "\n";
    out.append(original);
    return out;
}

/* ============================================================================
 * 4. Receipt
 * ========================================================================== */

namespace {

std::string receipt_payload(const BridgeReceipt& r) {
    std::ostringstream os;
    os << "bridge_receipt v1\n";
    os << "mentions=" << r.mentions.size() << "\n";
    for (const EntityMention& m : r.mentions) {
        os << "mention=" << entity_origin_name(m.origin) << ":" << sanitize_field(m.name)
           << "@" << m.begin << "-" << m.end << "\n";
    }
    os << "candidates=" << r.candidates.size() << "\n";
    for (const BridgeCandidate& c : r.candidates) {
        os << "candidate=" << sanitize_field(c.entity) << "|hops=" << c.hops
           << "|degree=" << c.degree << "|evidence=" << c.evidence
           << "|path=" << sanitize_field(join(c.path, "->")) << "\n";
    }
    os << "answer=" << sanitize_field(r.answer) << "\n";
    os << "verified=" << (r.verified ? 1 : 0) << "\n";
    os << "bridge=" << sanitize_field(r.bridge) << "\n";
    os << "path=" << sanitize_field(join(r.path, "->")) << "\n";
    os << "search_truncated=" << (r.search_truncated ? 1 : 0) << "\n";
    os << "nodata=" << sanitize_field(r.nodata) << "\n";
    return os.str();
}

void finalize_receipt(BridgeReceipt& r) {
    if (!r.verified && r.nodata.empty()) r.nodata = "NODATA:not-verified";
    const std::string payload = receipt_payload(r);
    r.sha256 = cyber::core::sha256_hex(payload);
}

} // namespace

std::string serialize_bridge_receipt(const BridgeReceipt& receipt) {
    std::string out = receipt_payload(receipt);
    out += "sha256=";
    out += receipt.sha256;
    out += "\n";
    return out;
}

/* ============================================================================
 * 5. Optional pre-step
 * ========================================================================== */

BridgeElicitationResult elicit_bridge(
    const BridgeKg& kg, const EntitySource& source, std::string_view question,
    std::string_view original_prompt,
    const std::function<std::string(std::string_view)>& ask_model,
    const std::function<std::string(std::string_view)>& answer_model,
    const BridgeElicitationOptions& opts) {
    BridgeElicitationResult res;
    res.original_prompt  = std::string(original_prompt);
    res.augmented_prompt = res.original_prompt;

    if (opts.cut_wire) {
        res.receipt.nodata = "NODATA:cut-wire";
        res.nodata         = res.receipt.nodata;
        finalize_receipt(res.receipt);
        return res;
    }
    if (!opts.enabled) {
        res.receipt.nodata = "NODATA:feature-disabled";
        res.nodata         = res.receipt.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    res.receipt.mentions = extract_entity_mentions(question.empty() ? original_prompt : question,
                                                   source);

    std::string a = opts.anchor_a;
    std::string b = opts.anchor_b;
    if (a.empty() || b.empty()) {
        std::vector<std::string> distinct;
        for (const EntityMention& m : res.receipt.mentions) {
            if (std::find(distinct.begin(), distinct.end(), m.name) == distinct.end()) {
                distinct.push_back(m.name);
            }
        }
        if (a.empty() && !distinct.empty()) a = distinct[0];
        if (b.empty()) {
            for (const std::string& name : distinct) {
                if (name != a) {
                    b = name;
                    break;
                }
            }
        }
    }

    if (a.empty() || b.empty()) {
        res.receipt.nodata = a.empty() && b.empty()
                                 ? "NODATA:no-mentions"
                                 : "NODATA:one-mention:" + (a.empty() ? b : a);
        res.nodata = res.receipt.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    BridgeSearch search = find_bridge_candidates(kg, a, b, opts.max_hops, opts.limit);
    res.receipt.candidates = search.candidates;
    res.receipt.search_truncated = search.truncated;
    if (!search.ok()) {
        res.receipt.nodata = search.nodata;
        res.nodata         = search.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    if (!ask_model) {
        res.receipt.nodata = "NODATA:no-elicitation-model";
        res.nodata         = res.receipt.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    res.elicitation_prompt = build_elicitation_prompt(question, a, b, search.candidates);
    res.elicitation_answer = ask_model(res.elicitation_prompt);
    ++res.model_calls;
    res.receipt.answer = res.elicitation_answer;

    const BridgeAnswer parsed = parse_bridge_answer(res.elicitation_answer, search.candidates);
    if (!parsed.ok()) {
        res.receipt.nodata = parsed.nodata;
        res.nodata         = parsed.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    const BridgeCandidate* chosen = nullptr;
    for (const BridgeCandidate& cand : search.candidates) {
        if (cand.entity == *parsed.verified) {
            chosen = &cand;
            break;
        }
    }
    if (chosen == nullptr) { // unreachable: parse only returns candidates
        res.receipt.nodata = "NODATA:bridge-not-in-candidates:" + *parsed.verified;
        res.nodata         = res.receipt.nodata;
        finalize_receipt(res.receipt);
        return res;
    }

    res.receipt.verified = true;
    res.receipt.bridge   = *parsed.verified;
    res.receipt.path     = chosen->path;

    BridgeEvidence evidence;
    evidence.path      = join(chosen->path, " -> ");
    evidence.relations = join(chosen->relations, ",");
    evidence.digest    = cyber::core::sha256_hex(join(chosen->path, "\x1f"));

    res.augmented_prompt = compose_augmented_prompt(original_prompt, res.receipt.bridge, evidence);
    res.augmented        = res.augmented_prompt != res.original_prompt;

    if (answer_model && res.augmented) {
        res.final_answer = answer_model(res.augmented_prompt);
        ++res.model_calls;
    }

    finalize_receipt(res.receipt);
    return res;
}

/* ============================================================================
 * 6. MacroArchGraph adapter
 * ========================================================================== */

namespace {

class MagBridgeKg final : public BridgeKg {
public:
    explicit MagBridgeKg(const arch::MacroArchGraph& graph) : graph_(graph) {
        for (const arch::Node* node : graph_.nodes()) {
            std::string key = node->name.empty() ? node->id : node->name;
            if (key_to_id_.count(key) != 0) key = node->id;
            int suffix = 2;
            const std::string base = key;
            while (key_to_id_.count(key) != 0) {
                key = base + "#" + std::to_string(suffix++);
            }
            key_to_id_.emplace(key, node->id);
            id_to_key_.emplace(node->id, key);
        }
    }

    bool has_node(std::string_view name) const override {
        return key_to_id_.find(std::string(name)) != key_to_id_.end();
    }

    std::vector<KgNeighbor> neighbors(std::string_view name) const override {
        std::vector<KgNeighbor> out;
        auto it = key_to_id_.find(std::string(name));
        if (it == key_to_id_.end()) return out;
        const std::string& id = it->second;

        std::set<std::pair<std::string, std::string>> seen;
        for (bool outgoing : {true, false}) {
            for (const arch::Edge* edge : graph_.edges_of(id, outgoing)) {
                if (edge->from == id && edge->to == id) continue; // self-loop
                const std::string& other_id = edge->from == id ? edge->to : edge->from;
                auto other = id_to_key_.find(other_id);
                if (other == id_to_key_.end()) continue;
                const std::string relation = arch::edge_kind_name(edge->kind);
                if (!seen.insert({other->second, relation}).second) continue;
                std::string evidence;
                auto attr = edge->attrs.find("evidence");
                if (attr != edge->attrs.end()) evidence = attr->second;
                out.push_back(KgNeighbor{other->second, relation, evidence});
            }
        }
        std::sort(out.begin(), out.end(), [](const KgNeighbor& x, const KgNeighbor& y) {
            if (x.name != y.name) return x.name < y.name;
            return x.relation < y.relation;
        });
        return out;
    }

    std::uint32_t degree(std::string_view name) const override {
        auto it = key_to_id_.find(std::string(name));
        if (it == key_to_id_.end()) return 0;
        const std::string& id = it->second;
        std::set<const arch::Edge*> incident;
        for (bool outgoing : {true, false}) {
            for (const arch::Edge* edge : graph_.edges_of(id, outgoing)) incident.insert(edge);
        }
        return static_cast<std::uint32_t>(incident.size());
    }

    std::vector<std::string> node_names() const override {
        std::vector<std::string> names;
        names.reserve(key_to_id_.size());
        for (const auto& [key, id] : key_to_id_) {
            (void)id;
            names.push_back(key);
        }
        std::sort(names.begin(), names.end());
        return names;
    }

private:
    const arch::MacroArchGraph& graph_;
    std::map<std::string, std::string> key_to_id_;
    std::map<std::string, std::string> id_to_key_;
};

} // namespace

std::unique_ptr<BridgeKg> make_mag_bridge_kg(const arch::MacroArchGraph& graph) {
    return std::make_unique<MagBridgeKg>(graph);
}

} // namespace cyber::control
