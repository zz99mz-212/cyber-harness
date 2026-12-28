#include "cyber/rdf.hpp"
#include "cyber/rdf_projection.hpp"
#include "cyber/sparql.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>

namespace cyber::rdf {

namespace {

constexpr std::string_view kOnto = IriMap::kOntologyNamespace;

constexpr std::string_view kRdfNs  = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
constexpr std::string_view kRdfsNs = "http://www.w3.org/2000/01/rdf-schema#";
constexpr std::string_view kXsdNs  = "http://www.w3.org/2001/XMLSchema#";

constexpr std::string_view kXsdBoolean     = "http://www.w3.org/2001/XMLSchema#boolean";
constexpr std::string_view kXsdUnsignedByte = "http://www.w3.org/2001/XMLSchema#unsignedByte";
constexpr std::string_view kXsdUnsignedShort = "http://www.w3.org/2001/XMLSchema#unsignedShort";
constexpr std::string_view kXsdUnsignedLong = "http://www.w3.org/2001/XMLSchema#unsignedLong";

constexpr uint16_t kRelationCount = 139;
constexpr uint16_t kHpcFirst      = 129;

std::string hex8(uint32_t v) {
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", v);
    return std::string(buf);
}

std::string sanitize_kind(std::string_view kind) {
    if (kind.empty()) return "node";
    std::string out;
    out.reserve(kind.size());
    for (char c : kind) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
            (uc >= '0' && uc <= '9') || c == '_' || c == '-') {
            out.push_back(static_cast<char>(uc >= 'A' && uc <= 'Z' ? uc - 'A' + 'a' : uc));
        } else {
            out.push_back('_');
        }
    }
    return out;
}

std::string escape_literal(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string iri_term(std::string_view iri) {
    return "<" + std::string(iri) + ">";
}

std::string lit_str(std::string_view lex) {
    return "\"" + escape_literal(lex) + "\"";
}

std::string lit_typed(std::string_view lex, std::string_view datatype) {
    return "\"" + escape_literal(lex) + "\"^^<" + std::string(datatype) + ">";
}

std::string u8_to_string(uint64_t v) {
    return std::to_string(v);
}

uint8_t confidence_from_weight(float w) {
    if (!(w > 0.0f)) return 0;   // also catches NaN
    if (w >= 1.0f) return 255;
    const long q = std::lround(static_cast<double>(w) * 255.0);
    if (q < 0) return 0;
    if (q > 255) return 255;
    return static_cast<uint8_t>(q);
}

std::string family_plane(cyber::kg::RelationFamily fam) {
    std::string name;
    if (static_cast<uint8_t>(fam) < static_cast<uint8_t>(cyber::kg::RelationFamily::Count)) {
        name = std::string(cyber::kg::relation_family_name(fam));
    } else {
        name = "unknown";
    }
    return "kg_" + name;
}

/* ---- term parsing helpers (N-Triples) ---------------------------------- */

void skip_ws(std::string_view s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) ++i;
}

bool parse_iri(std::string_view s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '<') return false;
    const size_t end = s.find('>', i + 1);
    if (end == std::string_view::npos) return false;
    out.assign(s.substr(i, end - i + 1));
    i = end + 1;
    return true;
}

bool parse_bnode(std::string_view s, size_t& i, std::string& out) {
    if (i + 1 >= s.size() || s[i] != '_' || s[i + 1] != ':') return false;
    const size_t start = i;
    i += 2;
    while (i < s.size() && s[i] != ' ' && s[i] != '\t' && s[i] != '\r') ++i;
    out.assign(s.substr(start, i - start));
    return out.size() > 2;
}

bool parse_literal(std::string_view s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    const size_t start = i;
    size_t j = i + 1;
    bool esc = false;
    bool closed = false;
    while (j < s.size()) {
        const char c = s[j];
        if (esc) { esc = false; ++j; continue; }
        if (c == '\\') { esc = true; ++j; continue; }
        if (c == '"') { closed = true; ++j; break; }
        ++j;
    }
    if (!closed) return false;
    if (j < s.size() && s[j] == '@') {
        ++j;
        while (j < s.size() && ((s[j] >= 'a' && s[j] <= 'z') ||
                                (s[j] >= 'A' && s[j] <= 'Z') ||
                                (s[j] >= '0' && s[j] <= '9') || s[j] == '-')) {
            ++j;
        }
    } else if (j + 1 < s.size() && s[j] == '^' && s[j + 1] == '^') {
        size_t k = j + 2;
        std::string dt;
        if (!parse_iri(s, k, dt)) return false;
        j = k;
    }
    out.assign(s.substr(start, j - start));
    i = j;
    return true;
}

std::string strip_angles(std::string_view term) {
    if (term.size() >= 2 && term.front() == '<' && term.back() == '>') {
        return std::string(term.substr(1, term.size() - 2));
    }
    return std::string(term);
}

bool is_iri_term(std::string_view term) {
    return term.size() >= 2 && term.front() == '<' && term.back() == '>';
}

/* Extract the lexical value of a literal term (quotes stripped, escapes
 * decoded).  Returns an empty string for non-literals. */
std::string literal_lexical(std::string_view term) {
    if (term.empty() || term.front() != '"') return {};
    std::string out;
    size_t i = 1;
    while (i < term.size()) {
        const char c = term[i];
        if (c == '\\' && i + 1 < term.size()) {
            const char n = term[i + 1];
            switch (n) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default:  out.push_back(n);    break;
            }
            i += 2;
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
        ++i;
    }
    return out;
}

bool is_known_predicate(std::string_view p) {
    if (p.starts_with("urn:cyber:")) return true;
    if (p.starts_with(kOnto)) return true;
    if (p.starts_with(kRdfNs)) return true;
    if (p.starts_with(kRdfsNs)) return true;
    // A handful of external vocabularies are pinned in Plan 17 §2.1.
    static constexpr std::string_view kPinned[] = {
        "http://www.w3.org/ns/prov#",
        "http://www.w3.org/2004/02/skos/core#",
        "http://www.w3.org/2002/07/owl#",
        "http://www.w3.org/2006/time#",
        "https://schema.org/",
        "http://purl.org/dc/terms/",
        "http://purl.org/dc/elements/1.1/",
        "http://www.w3.org/ns/sosa/",
        "http://www.w3.org/ns/shacl#",
    };
    for (auto ns : kPinned) {
        if (p.starts_with(ns)) return true;
    }
    return false;
}

std::string join_lines(std::vector<std::string> lines) {
    std::sort(lines.begin(), lines.end());
    lines.erase(std::unique(lines.begin(), lines.end()), lines.end());
    std::string out;
    for (const auto& l : lines) {
        out += l;
        out.push_back('\n');
    }
    return out;
}

} // namespace

/* ============================================================================
 * IriMap
 * ========================================================================== */

std::string IriMap::node_iri(uint32_t cid, std::string_view kind) const {
    return std::string(kEntityNamespace) + sanitize_kind(kind) + ":" + hex8(cid);
}

std::string IriMap::predicate_iri(uint16_t rel_id) const {
    std::string base(kOntologyNamespace);
    if (rel_id >= kHpcFirst && rel_id < static_cast<uint16_t>(kHpcFirst + 10)) {
        base += "hpc_control/";
    } else {
        base += "relation/";
    }
    base += "rel_";
    base += std::to_string(rel_id);
    return base;
}

std::string IriMap::receipt_iri(std::string_view sha) const {
    return std::string(kEntityNamespace) + "receipt:" + std::string(sha);
}

std::string IriMap::graph_iri(std::string_view plane) const {
    return std::string(kEntityNamespace) + "graph:plane:" + std::string(plane);
}

/* ============================================================================
 * Export
 * ========================================================================== */

std::vector<Quad> export_quads(const cyber::kg::HyperKG& kg, const IriMap& iri) {
    std::vector<Quad> quads;
    quads.reserve(kg.nodes().size() * 8 + kg.edges().size() * 12);

    const std::string meta_graph = iri.graph_iri("meta");
    const std::string node_graph = iri.graph_iri("kg_nodes");

    auto add = [&quads](std::string s, std::string p, std::string o, std::string g) {
        quads.push_back(Quad{Triple{std::move(s), std::move(p), std::move(o)}, std::move(g)});
    };

    auto nodata = [&](const std::string& subject, const std::string& graph,
                      std::string_view property, std::string_view reason) {
        const std::string reason_iri = std::string(IriMap::kEntityNamespace) +
                                       "nodata:" + std::string(reason);
        add(subject, iri_term(std::string(kOnto) + "nodataFor"), iri_term(property), graph);
        add(subject, iri_term(std::string(kOnto) + "nodata"), iri_term(reason_iri), graph);
        add(iri_term(reason_iri), iri_term(std::string(kOnto) + "evidenceState"),
            lit_str("NODATA"), graph);
        add(iri_term(reason_iri), iri_term(std::string(kOnto) + "nodataReason"),
            lit_str(reason), graph);
    };

    /* ---- node declarations ---- */
    for (const auto& n : kg.nodes()) {
        const std::string ni = iri_term(iri.node_iri(n.id, n.kind));
        add(ni, iri_term(std::string(kRdfNs) + "type"),
            iri_term(std::string(kOnto) + "Node"), node_graph);
        add(ni, iri_term(std::string(kOnto) + "cid"),  lit_str(n.cid),  node_graph);
        add(ni, iri_term(std::string(kOnto) + "kind"), lit_str(n.kind), node_graph);
        add(ni, iri_term(std::string(kOnto) + "name"), lit_str(n.name), node_graph);
        if (!n.qname.empty()) {
            add(ni, iri_term(std::string(kOnto) + "qname"), lit_str(n.qname), node_graph);
        }
        if (!n.path.empty()) {
            add(ni, iri_term(std::string(kOnto) + "path"), lit_str(n.path), node_graph);
        }
        add(ni, iri_term(std::string(kOnto) + "validFromNs"),
            lit_typed(u8_to_string(n.valid_from_ns), kXsdUnsignedLong), node_graph);
        if (n.valid_to_ns != 0) {
            add(ni, iri_term(std::string(kOnto) + "validToNs"),
                lit_typed(u8_to_string(n.valid_to_ns), kXsdUnsignedLong), node_graph);
        }
        add(ni, iri_term(std::string(kOnto) + "tombstoned"),
            lit_typed(n.tombstoned ? "true" : "false", kXsdBoolean), node_graph);

        // Missing kind is explicit NODATA, never an absent/false statement.
        if (n.kind.empty()) {
            nodata(ni, node_graph, std::string(kOnto) + "kind", "node-kind-absent");
        }
    }

    /* ---- edge reification ---- */
    std::set<std::string> planes;
    size_t occurrence = 0;
    for (const auto& e : kg.edges()) {
        const cyber::kg::KgNode& src = kg.node(e.src);
        const cyber::kg::KgNode& dst = kg.node(e.dst);
        const std::string si = iri_term(iri.node_iri(e.src, src.kind));
        const std::string di = iri_term(iri.node_iri(e.dst, dst.kind));
        const std::string pi = iri_term(iri.predicate_iri(e.relation_id));

        const uint8_t conf = confidence_from_weight(e.weight);
        const std::string edge_sha = cyber::core::sha256_hex(
            si + "|" + pi + "|" + di + "|" + std::to_string(conf) + "|" +
            std::to_string(occurrence));
        ++occurrence;

        const std::string ei = iri_term(std::string(IriMap::kEntityNamespace) + "edge:" + edge_sha);
        const std::string g  = iri.graph_iri(family_plane(e.family));
        planes.insert(g);

        add(ei, iri_term(std::string(kRdfNs) + "type"),
            iri_term(std::string(kRdfNs) + "Statement"), g);
        add(ei, iri_term(std::string(kRdfNs) + "subject"),   si, g);
        add(ei, iri_term(std::string(kRdfNs) + "predicate"), pi, g);
        add(ei, iri_term(std::string(kRdfNs) + "object"),    di, g);
        add(ei, iri_term(std::string(kOnto) + "confidenceQ8"),
            lit_typed(std::to_string(conf), kXsdUnsignedByte), g);
        add(ei, iri_term(std::string(kOnto) + "relationId"),
            lit_typed(std::to_string(e.relation_id), kXsdUnsignedShort), g);
        add(ei, iri_term(std::string(kOnto) + "familyId"),
            lit_typed(std::to_string(static_cast<unsigned>(e.family)), kXsdUnsignedByte), g);
        add(ei, iri_term(std::string(kOnto) + "relationName"), lit_str(e.relation_name), g);
        add(ei, iri_term(std::string(kOnto) + "receiptSha256"), lit_str(edge_sha), g);

        // KgEdge carries no bi-temporal validity.  Say so explicitly rather
        // than omitting the property (which a CWA consumer would read as false).
        nodata(ei, g, std::string(kOnto) + "validFrom", "edge-valid-time-absent");

        // Derived convenience assertion; deduplicated by to_ntriples.  It is
        // never used to reconstruct the edge (parallel edges collapse here).
        add(si, pi, di, g);
    }

    /* ---- graph-level provenance metadata ---- */
    for (const auto& g : planes) {
        const std::string plane = g.substr(g.rfind(':') + 1);
        add(iri_term(g), iri_term(std::string(kRdfNs) + "type"),
            iri_term(std::string(kOnto) + "ProducerGraph"), meta_graph);
        add(iri_term(g), iri_term(std::string(kOnto) + "producerPlane"),
            lit_str(plane), meta_graph);
        add(iri_term(g), iri_term(std::string(kOnto) + "judgePlane"),
            lit_str("fortress_mull_verifier"), meta_graph);
    }

    std::sort(quads.begin(), quads.end(), [](const Quad& a, const Quad& b) {
        return std::tie(a.graph, a.t.s, a.t.p, a.t.o) <
               std::tie(b.graph, b.t.s, b.t.p, b.t.o);
    });
    quads.erase(std::unique(quads.begin(), quads.end(), [](const Quad& a, const Quad& b) {
        return a.graph == b.graph && a.t.s == b.t.s && a.t.p == b.t.p && a.t.o == b.t.o;
    }), quads.end());
    return quads;
}

/* ============================================================================
 * N-Triples serialization
 * ========================================================================== */

std::string to_ntriples(const std::vector<Quad>& quads) {
    std::set<std::string> lines;
    for (const auto& q : quads) {
        lines.insert(q.t.s + " " + q.t.p + " " + q.t.o + " .");
        if (!q.graph.empty()) {
            lines.insert(iri_term(q.graph) + " " +
                         iri_term(std::string(kOnto) + "inGraph") + " " +
                         q.t.s + " .");
        }
    }
    std::string out;
    for (const auto& l : lines) {
        out += l;
        out.push_back('\n');
    }
    return out;
}

/* ============================================================================
 * N-Triples parser
 * ========================================================================== */

ParseResult parse_ntriples(std::string_view doc) {
    ParseResult res;
    std::set<std::string> seen;
    std::set<std::string> quarantine;

    size_t pos = 0;
    while (pos <= doc.size()) {
        const size_t nl = doc.find('\n', pos);
        std::string_view line = doc.substr(pos, nl == std::string_view::npos
                                                     ? doc.size() - pos
                                                     : nl - pos);
        pos = (nl == std::string_view::npos) ? doc.size() + 1 : nl + 1;

        size_t i = 0;
        skip_ws(line, i);
        if (i >= line.size() || line[i] == '#') continue;

        std::string st, pt, ot;
        bool ok = (line[i] == '<') ? parse_iri(line, i, st)
                                  : parse_bnode(line, i, st);
        skip_ws(line, i);
        ok = ok && parse_iri(line, i, pt);
        skip_ws(line, i);
        if (ok) {
            if (line[i] == '<') {
                ok = parse_iri(line, i, ot);
            } else if (line[i] == '"') {
                ok = parse_literal(line, i, ot);
            } else {
                ok = parse_bnode(line, i, ot);
            }
        }
        skip_ws(line, i);
        if (ok && i < line.size() && line[i] == '.') ++i;
        skip_ws(line, i);
        if (ok && i < line.size() && line[i] != '#') ok = false;

        if (!ok) {
            ++res.dropped;
            continue;
        }

        const std::string key = st + " " + pt + " " + ot;
        if (seen.insert(key).second) {
            res.triples.push_back(Triple{st, pt, ot});
        }
        const std::string pred = strip_angles(pt);
        if (!is_known_predicate(pred)) quarantine.insert(pred);
    }

    res.quarantined_predicates.assign(quarantine.begin(), quarantine.end());
    res.ok = (res.dropped == 0);
    return res;
}

/* ============================================================================
 * Round-trip cut-wire
 * ========================================================================== */

namespace {

using LabelFn = std::function<std::string(uint32_t)>;

std::map<uint16_t, std::string> relation_hashes(const cyber::kg::HyperKG& kg,
                                                const LabelFn& label) {
    std::map<uint16_t, std::vector<std::string>> lines;
    for (uint16_t r = 0; r < kRelationCount; ++r) lines[r]; // empty relations hash SHA256("")

    for (const auto& e : kg.edges()) {
        const uint8_t conf = confidence_from_weight(e.weight);
        lines[e.relation_id].push_back(
            label(e.src) + "|" + std::to_string(e.relation_id) + "|" +
            label(e.dst) + "|" + std::to_string(conf));
    }

    std::map<uint16_t, std::string> out;
    for (auto& [r, v] : lines) {
        out[r] = cyber::core::sha256_hex(join_lines(std::move(v)));
    }
    return out;
}

struct ParsedNode {
    std::string iri;
    std::string cid;
    std::string kind;
    std::string name;
    std::string qname;
    std::string path;
    uint64_t    valid_from = 0;
    uint64_t    valid_to   = 0;
    bool        tombstoned = false;
};

struct ParsedEdge {
    std::string src;
    std::string dst;
    std::string name;
    uint16_t    relation_id = 0;
    uint8_t     family_id   = 0;
    uint8_t     confidence  = 0;
    bool        has_src     = false;
    bool        has_dst     = false;
    bool        has_rel     = false;
    bool        has_family  = false;
    bool        has_conf    = false;
};

bool split_node_iri(std::string_view iri, std::string& kind, uint32_t& id) {
    constexpr std::string_view prefix = IriMap::kEntityNamespace;
    if (!iri.starts_with(prefix)) return false;
    const std::string_view rest = iri.substr(prefix.size());
    const size_t colon = rest.rfind(':');
    if (colon == std::string_view::npos) return false;
    kind.assign(rest.substr(0, colon));
    const std::string_view hex = rest.substr(colon + 1);
    if (hex.empty() || hex.size() > 8) return false;
    uint32_t v = 0;
    for (char c : hex) {
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
        else return false;
    }
    id = v;
    return true;
}

} // namespace

RoundTripReport round_trip(const cyber::kg::HyperKG& kg, const IriMap& iri) {
    RoundTripReport report;
    report.nodes_before = kg.total_node_count();
    report.edges_before = kg.edge_count();

    const std::vector<Quad> quads = export_quads(kg, iri);
    const std::string nt = to_ntriples(quads);
    const ParseResult parsed = parse_ntriples(nt);

    std::map<std::string, ParsedNode> nodes;
    std::map<std::string, ParsedEdge> edges;
    std::set<std::string> edge_nodes;

    const std::string p_cid      = std::string(kOnto) + "cid";
    const std::string p_kind     = std::string(kOnto) + "kind";
    const std::string p_name     = std::string(kOnto) + "name";
    const std::string p_qname    = std::string(kOnto) + "qname";
    const std::string p_path     = std::string(kOnto) + "path";
    const std::string p_vfrom    = std::string(kOnto) + "validFromNs";
    const std::string p_vto      = std::string(kOnto) + "validToNs";
    const std::string p_tomb     = std::string(kOnto) + "tombstoned";
    const std::string p_conf     = std::string(kOnto) + "confidenceQ8";
    const std::string p_relid    = std::string(kOnto) + "relationId";
    const std::string p_famid    = std::string(kOnto) + "familyId";
    const std::string p_relname  = std::string(kOnto) + "relationName";
    const std::string r_type     = std::string(kRdfNs) + "type";
    const std::string r_subject  = std::string(kRdfNs) + "subject";
    const std::string r_object   = std::string(kRdfNs) + "object";
    const std::string r_statement = iri_term(std::string(kRdfNs) + "Statement");

    for (const auto& t : parsed.triples) {
        if (t.p == iri_term(r_type) && t.o == r_statement && is_iri_term(t.s)) {
            edge_nodes.insert(strip_angles(t.s));
        }
    }

    for (const auto& t : parsed.triples) {
        if (!is_iri_term(t.s)) continue;
        const std::string s = strip_angles(t.s);
        const std::string p = strip_angles(t.p);

        const bool object_is_literal = !t.o.empty() && t.o.front() == '"';
        if (object_is_literal &&
            (p == p_cid || p == p_kind || p == p_name || p == p_qname || p == p_path ||
             p == p_vfrom || p == p_vto || p == p_tomb)) {
            ParsedNode& n = nodes[s];
            if (n.iri.empty()) n.iri = s;
            const std::string v = literal_lexical(t.o);
            if (p == p_cid)       n.cid   = v;
            else if (p == p_kind) n.kind  = v;
            else if (p == p_name) n.name  = v;
            else if (p == p_qname) n.qname = v;
            else if (p == p_path) n.path  = v;
            else if (p == p_vfrom) n.valid_from = std::strtoull(v.c_str(), nullptr, 10);
            else if (p == p_vto)   n.valid_to   = std::strtoull(v.c_str(), nullptr, 10);
            else if (p == p_tomb)  n.tombstoned = (v == "true");
        }

        if (edge_nodes.count(s) != 0) {
            ParsedEdge& e = edges[s];
            if (p == r_subject && is_iri_term(t.o))      { e.src = strip_angles(t.o); e.has_src = true; }
            else if (p == r_object && is_iri_term(t.o))  { e.dst = strip_angles(t.o); e.has_dst = true; }
            else if (p == p_conf)  { e.confidence  = static_cast<uint8_t>(std::strtoul(literal_lexical(t.o).c_str(), nullptr, 10)); e.has_conf = true; }
            else if (p == p_relid) { e.relation_id = static_cast<uint16_t>(std::strtoul(literal_lexical(t.o).c_str(), nullptr, 10)); e.has_rel = true; }
            else if (p == p_famid) { e.family_id   = static_cast<uint8_t>(std::strtoul(literal_lexical(t.o).c_str(), nullptr, 10)); e.has_family = true; }
            else if (p == p_relname) e.name      = literal_lexical(t.o);
        }
    }

    /* Insert nodes in their original numeric order so a fresh KG reproduces
     * the same ids (and therefore the same IRIs) when the fixture is dense. */
    std::vector<std::string> order;
    order.reserve(nodes.size());
    for (const auto& [k, v] : nodes) {
        (void)v;
        order.push_back(k);
    }
    std::sort(order.begin(), order.end(), [](const std::string& a, const std::string& b) {
        std::string ka, kb;
        uint32_t ia = 0, ib = 0;
        const bool oa = split_node_iri(a, ka, ia);
        const bool ob = split_node_iri(b, kb, ib);
        if (oa && ob && ia != ib) return ia < ib;
        return a < b;
    });

    cyber::kg::HyperKG fresh;
    std::map<std::string, uint32_t> id_of;
    for (const auto& node_iri : order) {
        const ParsedNode& pn = nodes[node_iri];
        cyber::kg::KgNode n;
        std::string parsed_kind;
        uint32_t parsed_id = 0;
        split_node_iri(node_iri, parsed_kind, parsed_id);
        n.kind          = pn.kind.empty() ? parsed_kind : pn.kind;
        n.cid           = pn.cid.empty() ? node_iri : pn.cid;
        n.name          = pn.name;
        n.qname         = pn.qname;
        n.path          = pn.path;
        n.valid_from_ns = pn.valid_from;
        n.valid_to_ns   = pn.valid_to;
        const uint32_t new_id = fresh.add_node(n);
        if (new_id != UINT32_MAX) id_of[node_iri] = new_id;
    }

    for (const auto& [k, e] : edges) {
        (void)k;
        // A reified edge missing a required field is not repaired or defaulted:
        // it is simply not re-imported, so the counts/hashes diverge and the
        // report is honestly lossy (RED), never a silent approximation.
        if (!e.has_src || !e.has_dst || !e.has_rel || !e.has_family || !e.has_conf) continue;
        auto sit = id_of.find(e.src);
        auto dit = id_of.find(e.dst);
        if (sit == id_of.end() || dit == id_of.end()) continue;
        const float weight = static_cast<float>(e.confidence) / 255.0f;
        fresh.add_edge(sit->second, dit->second,
                       static_cast<cyber::kg::RelationFamily>(e.family_id),
                       e.name, e.relation_id, weight);
    }

    for (const auto& node_iri : order) {
        if (nodes[node_iri].tombstoned) {
            auto it = id_of.find(node_iri);
            if (it != id_of.end()) fresh.tombstone_node(it->second);
        }
    }

    report.nodes_after = fresh.total_node_count();
    report.edges_after = fresh.edge_count();

    const LabelFn before_label = [&kg, &iri](uint32_t id) {
        return iri.node_iri(id, kg.node(id).kind);
    };
    const LabelFn after_label = [&fresh, &iri](uint32_t id) {
        return iri.node_iri(id, fresh.node(id).kind);
    };
    report.relation_hash_before = relation_hashes(kg, before_label);
    report.relation_hash_after  = relation_hashes(fresh, after_label);

    report.lossless = report.nodes_before == report.nodes_after &&
                      report.edges_before == report.edges_after &&
                      report.relation_hash_before == report.relation_hash_after;
    return report;
}

/* ============================================================================
 * Optional JSON-LD projection
 * ========================================================================== */

std::string canonical_json_ld(const std::vector<Quad>& quads) {
    std::vector<Quad> sorted = quads;
    std::sort(sorted.begin(), sorted.end(), [](const Quad& a, const Quad& b) {
        return std::tie(a.graph, a.t.s, a.t.p, a.t.o) <
               std::tie(b.graph, b.t.s, b.t.p, b.t.o);
    });

    auto esc = [](std::string_view s) {
        std::string out;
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
    };

    std::ostringstream oss;
    oss << "[";
    bool first = true;
    for (const auto& q : sorted) {
        if (!first) oss << ",";
        first = false;
        oss << "{\"@id\":\"" << esc(q.t.s) << "\","
            << "\"predicate\":\"" << esc(q.t.p) << "\","
            << "\"object\":\"" << esc(q.t.o) << "\","
            << "\"@graph\":\"" << esc(q.graph) << "\"}";
    }
    oss << "]";
    return oss.str();
}

/* ============================================================================
 * JSON-LD re-import and SHACL-like shape validation
 * ========================================================================== */

JsonLdParseResult parse_json_ld(std::string_view doc) {
    JsonLdParseResult out;
    const cyber::json::ParseResult parsed = cyber::json::parse(doc);
    if (!parsed.ok) {
        out.error = std::string("NODATA:jsonld-parse:") +
                    cyber::json::parse_error_name(parsed.error);
        return out;
    }
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Array) {
        out.error = "NODATA:jsonld-parse:expected-array";
        return out;
    }

    std::vector<Quad> quads;
    quads.reserve(root.items.size());
    for (const cyber::json::Value& item : root.items) {
        if (item.kind != cyber::json::Value::Kind::Object) {
            out.error = "NODATA:jsonld-parse:expected-object";
            return out;
        }
        Quad q;
        if (!cyber::json::read_string(item, "@id", &q.t.s) ||
            !cyber::json::read_string(item, "predicate", &q.t.p) ||
            !cyber::json::read_string(item, "object", &q.t.o) ||
            !cyber::json::read_string(item, "@graph", &q.graph)) {
            out.error = "NODATA:jsonld-parse:missing-field";
            return out;
        }
        quads.push_back(std::move(q));
    }

    out.quads = std::move(quads);
    out.ok = true;
    return out;
}

ShapeReport validate_shapes(const std::vector<Quad>& quads,
                            const std::vector<ShapeConstraint>& shapes) {
    ShapeReport report;

    const std::string rdf_type = iri_term(std::string(kRdfNs) + "type");
    std::set<std::pair<std::string, std::string>> present; // (subject, predicate)
    std::map<std::string, std::set<std::string>>  by_type; // type term -> focus nodes
    std::set<std::string>                        subjects;

    for (const auto& q : quads) {
        present.emplace(q.t.s, q.t.p);
        subjects.insert(q.t.s);
        if (q.t.p == rdf_type) by_type[q.t.o].insert(q.t.s);
    }
    report.nodes_checked = subjects.size();

    for (const auto& shape : shapes) {
        const auto it = by_type.find(shape.focus_type);
        if (it == by_type.end()) continue;
        for (const std::string& focus : it->second) {
            for (const std::string& required : shape.required) {
                if (present.count({focus, required}) != 0) continue;
                report.violations.push_back(
                    ShapeViolation{focus, required, "required property missing"});
            }
        }
    }

    report.conforms = report.violations.empty();
    return report;
}

/* ============================================================================
 * OWL-RL inferred-only graph layer (Plan 17 §5.2, REQ-A17-12)
 * ========================================================================== */

namespace {

using TripleTuple = std::tuple<std::string, std::string, std::string>;

bool is_bnode_term(std::string_view t) {
    return t.size() > 2 && t[0] == '_' && t[1] == ':';
}

bool is_resource_term(std::string_view t) {
    return is_iri_term(t) || is_bnode_term(t);
}

} // namespace

std::vector<Quad> InferredGraph::inferred_quads() const {
    std::vector<Quad> out;
    out.reserve(inferred.size());
    for (const auto& t : inferred) {
        out.push_back(Quad{t, graph});
    }
    return out;
}

std::vector<Quad> InferredGraph::operational_quads() const {
    return base_quads;
}

std::vector<Quad> InferredGraph::combined_quads() const {
    std::vector<Quad> out = base_quads;
    const auto inf = inferred_quads();
    out.insert(out.end(), inf.begin(), inf.end());
    return out;
}

InferredGraph infer_owl_rl(const std::vector<Triple>& base,
                           const OwlRlOptions& opts) {
    InferredGraph result;
    result.graph = std::string(kInferredGraphIri);
    result.base_quads.reserve(base.size());
    for (const auto& t : base) {
        result.base_quads.push_back(Quad{t, ""});
    }

    std::set<TripleTuple> stated;
    for (const auto& t : base) stated.emplace(t.s, t.p, t.o);
    result.base_triples.reserve(stated.size());
    for (const auto& [s, p, o] : stated) {
        result.base_triples.push_back(Triple{s, p, o});
    }

    const std::string rdf_type = iri_term(std::string(kRdfNs) + "type");
    const std::string rdf_first = iri_term(std::string(kRdfNs) + "first");
    const std::string rdf_rest = iri_term(std::string(kRdfNs) + "rest");
    const std::string rdf_nil = iri_term(std::string(kRdfNs) + "nil");
    const std::string rdfs_subclass = iri_term(std::string(kRdfsNs) + "subClassOf");
    const std::string rdfs_subprop = iri_term(std::string(kRdfsNs) + "subPropertyOf");
    const std::string rdfs_domain = iri_term(std::string(kRdfsNs) + "domain");
    const std::string rdfs_range = iri_term(std::string(kRdfsNs) + "range");
    constexpr std::string_view kOwl = "http://www.w3.org/2002/07/owl#";
    const auto owl = [&](std::string_view local) {
        return iri_term(std::string(kOwl) + std::string(local));
    };
    const std::string owl_equiv_class = owl("equivalentClass");
    const std::string owl_equiv_prop = owl("equivalentProperty");
    const std::string owl_disjoint = owl("disjointWith");
    const std::string owl_transitive = owl("TransitiveProperty");
    const std::string owl_symmetric = owl("SymmetricProperty");
    const std::string owl_functional = owl("FunctionalProperty");
    const std::string owl_inverse_functional = owl("InverseFunctionalProperty");
    const std::string owl_nothing = owl("Nothing");
    const std::string owl_thing = owl("Thing");
    const std::string owl_class = owl("Class");
    const std::string owl_same_as = owl("sameAs");
    const std::string owl_different_from = owl("differentFrom");
    const std::string owl_inverse_of = owl("inverseOf");
    const std::string owl_intersection_of = owl("intersectionOf");
    const std::string owl_union_of = owl("unionOf");
    const std::string owl_one_of = owl("oneOf");
    const std::string owl_complement_of = owl("complementOf");
    const std::string owl_on_property = owl("onProperty");
    const std::string owl_some_values_from = owl("someValuesFrom");
    const std::string owl_all_values_from = owl("allValuesFrom");
    const std::string owl_has_value = owl("hasValue");
    const std::string owl_object_property = owl("ObjectProperty");
    const std::string owl_datatype_property = owl("DatatypeProperty");
    const std::string owl_annotation_property = owl("AnnotationProperty");
    const std::string owl_all_different = owl("AllDifferent");
    const std::string owl_members = owl("members");
    const std::string owl_distinct_members = owl("distinctMembers");
    const std::string owl_all_disjoint_classes = owl("AllDisjointClasses");
    const std::string owl_all_disjoint_properties = owl("AllDisjointProperties");
    const std::string owl_property_disjoint_with = owl("propertyDisjointWith");
    const std::string owl_irreflexive = owl("IrreflexiveProperty");
    const std::string owl_asymmetric = owl("AsymmetricProperty");
    const std::string owl_has_key = owl("hasKey");
    const std::string owl_property_chain = owl("propertyChainAxiom");
    const std::string owl_max_cardinality = owl("maxCardinality");
    const std::string owl_max_qualified_cardinality = owl("maxQualifiedCardinality");
    const std::string owl_on_class = owl("onClass");
    const std::string owl_source_individual = owl("sourceIndividual");
    const std::string owl_assertion_property = owl("assertionProperty");
    const std::string owl_target_individual = owl("targetIndividual");
    const std::string owl_target_value = owl("targetValue");
    const std::string xsd_non_negative_integer =
        iri_term(std::string(kXsdNs) + "nonNegativeInteger");
    const std::string card_zero = "\"0\"^^" + xsd_non_negative_integer;
    const std::string card_one = "\"1\"^^" + xsd_non_negative_integer;

    /* Constructs with OWL semantic force outside this deterministic subset.
     * Their presence is a typed NODATA refusal, never a silent partial
     * materialisation.  Identity metadata (owl:Ontology, owl:versionIRI,
     * owl:priorVersion) is deliberately not listed.  The RL profile grammar
     * itself disallows owl:ReflexiveProperty and owl:disjointUnionOf, and
     * owl:min/qualified cardinality axioms are outside OWL 2 RL. */
    const std::vector<std::string> unsupported_constructs = {
        owl("imports"),
        owl("cardinality"),
        owl("minCardinality"),
        owl("qualifiedCardinality"),
        owl("minQualifiedCardinality"),
        owl("hasSelf"),
        owl("ReflexiveProperty"),
        owl("disjointUnionOf"),
        owl("datatypeComplementOf"),
        owl("withRestrictions"),
        owl("onDataRange"),
    };
    std::set<std::string> unsupported_found;
    for (const auto& [s, p, o] : stated) {
        for (const auto& construct : unsupported_constructs) {
            if (p == construct || o == construct) unsupported_found.insert(construct);
        }
        /* Only max cardinality 0/1 is in OWL 2 RL; anything else is refused
         * rather than silently not materialised. */
        if ((p == owl_max_cardinality || p == owl_max_qualified_cardinality) &&
            o != card_zero && o != card_one) {
            unsupported_found.insert(p);
        }
    }
    if (!unsupported_found.empty()) {
        result.unsupported.assign(unsupported_found.begin(), unsupported_found.end());
        result.ok = false;
        result.error = "NODATA:owl-rl-unsupported:" + *unsupported_found.begin();
        result.inferred.clear();
        return result;
    }

    std::set<TripleTuple> closure = stated;
    bool changed = true;
    bool cap_hit = false;

    auto add = [&](const std::string& s, const std::string& p, const std::string& o) {
        if (cap_hit) return;
        if (closure.count(TripleTuple{s, p, o}) != 0) return;
        if (closure.size() - stated.size() >= opts.max_inferred) {
            cap_hit = true;
            return;
        }
        closure.emplace(s, p, o);
        changed = true;
    };

    while (changed && !cap_hit) {
        changed = false;
        const std::vector<TripleTuple> snapshot(closure.begin(), closure.end());

        std::map<std::string, std::set<std::string>> sc;
        std::map<std::string, std::set<std::string>> sp;
        std::map<std::string, std::set<std::string>> domains;
        std::map<std::string, std::set<std::string>> ranges;
        std::map<std::string, std::set<std::string>> types;
        std::map<std::string, std::set<std::string>> first;
        std::map<std::string, std::set<std::string>> rest;
        std::map<std::pair<std::string, std::string>, std::set<std::string>> prop_values;
        std::map<std::string, std::map<std::string, std::set<std::string>>> prop_adj;
        std::set<std::string> transitive;
        std::set<std::string> symmetric;
        std::set<std::string> functional_props;
        std::set<std::string> inverse_functional_props;
        std::vector<std::pair<std::string, std::string>> type_assertions;
        struct PropAssertion {
            std::string s, p, o;
        };
        std::vector<PropAssertion> prop_assertions;
        std::vector<std::pair<std::string, std::string>> equiv_classes;
        std::vector<std::pair<std::string, std::string>> equiv_props;
        std::vector<std::pair<std::string, std::string>> same_as_pairs;
        std::vector<std::pair<std::string, std::string>> inverse_pairs;
        std::vector<std::pair<std::string, std::string>> chain_specs; // property, list head
        std::vector<std::pair<std::string, std::string>> key_specs;   // class, list head
        std::set<std::string> irreflexive_props;
        std::set<std::string> asymmetric_props;
        std::vector<std::pair<std::string, std::string>> prop_disjoint_pairs;
        struct RestrSpec {
            std::set<std::string> props, some, all, has_value;
        };
        std::map<std::string, RestrSpec> restr;
        struct CardSpec {
            std::set<std::string> props, classes;
            std::string          max; // card_zero / card_one / empty
            bool                 qualified = false;
        };
        std::map<std::string, CardSpec> cards;

        for (const auto& [s, p, o] : snapshot) {
            if (p == rdfs_subclass) sc[s].insert(o);
            if (p == rdfs_subprop) sp[s].insert(o);
            if (p == rdfs_domain) domains[s].insert(o);
            if (p == rdfs_range) ranges[s].insert(o);
            if (p == rdf_first) first[s].insert(o);
            if (p == rdf_rest) rest[s].insert(o);
            if (p == owl_equiv_class) equiv_classes.emplace_back(s, o);
            if (p == owl_equiv_prop) equiv_props.emplace_back(s, o);
            if (p == owl_same_as) same_as_pairs.emplace_back(s, o);
            if (p == owl_inverse_of) inverse_pairs.emplace_back(s, o);
            if (p == owl_property_chain) chain_specs.emplace_back(s, o);
            if (p == owl_has_key) key_specs.emplace_back(s, o);
            if (p == owl_property_disjoint_with) prop_disjoint_pairs.emplace_back(s, o);
            if (p == owl_on_property) {
                restr[s].props.insert(o);
                cards[s].props.insert(o);
            }
            if (p == owl_some_values_from) restr[s].some.insert(o);
            if (p == owl_all_values_from) restr[s].all.insert(o);
            if (p == owl_has_value) restr[s].has_value.insert(o);
            if (p == owl_max_cardinality || p == owl_max_qualified_cardinality) {
                cards[s].max = o;
                cards[s].qualified = (p == owl_max_qualified_cardinality);
            }
            if (p == owl_on_class) cards[s].classes.insert(o);
            if (p == rdf_type) {
                types[s].insert(o);
                type_assertions.emplace_back(s, o);
                if (o == owl_transitive) transitive.insert(s);
                if (o == owl_symmetric) symmetric.insert(s);
                if (o == owl_functional) functional_props.insert(s);
                if (o == owl_inverse_functional) inverse_functional_props.insert(s);
                if (o == owl_irreflexive) irreflexive_props.insert(s);
                if (o == owl_asymmetric) asymmetric_props.insert(s);
            }
            prop_assertions.push_back(PropAssertion{s, p, o});
            prop_values[{s, p}].insert(o);
            prop_adj[p][s].insert(o);
        }

        if (opts.equivalence) {
            for (const auto& [a, b] : equiv_classes) {
                if (opts.sub_class) {
                    add(a, rdfs_subclass, b);
                    add(b, rdfs_subclass, a);
                }
            }
            for (const auto& [a, b] : equiv_props) {
                if (opts.sub_property) {
                    add(a, rdfs_subprop, b);
                    add(b, rdfs_subprop, a);
                }
            }
        }

        if (opts.sub_class) {
            for (const auto& [a, bs] : sc) {
                for (const auto& b : bs) {
                    const auto it = sc.find(b);
                    if (it == sc.end()) continue;
                    for (const auto& c : it->second) add(a, rdfs_subclass, c);
                }
            }
        }

        if (opts.sub_property) {
            for (const auto& [a, bs] : sp) {
                for (const auto& b : bs) {
                    const auto it = sp.find(b);
                    if (it == sp.end()) continue;
                    for (const auto& c : it->second) add(a, rdfs_subprop, c);
                }
            }
        }

        if (opts.sub_class) {
            for (const auto& [x, cls] : type_assertions) {
                const auto it = sc.find(cls);
                if (it == sc.end()) continue;
                for (const auto& sup : it->second) add(x, rdf_type, sup);
            }
        }

        if (opts.sub_property) {
            for (const auto& pa : prop_assertions) {
                const auto it = sp.find(pa.p);
                if (it == sp.end()) continue;
                for (const auto& q : it->second) add(pa.s, q, pa.o);
            }
        }

        if (opts.domain_range) {
            for (const auto& pa : prop_assertions) {
                const auto dit = domains.find(pa.p);
                if (dit != domains.end()) {
                    for (const auto& cls : dit->second) add(pa.s, rdf_type, cls);
                }
                const auto rit = ranges.find(pa.p);
                if (rit != ranges.end() && is_resource_term(pa.o)) {
                    for (const auto& cls : rit->second) add(pa.o, rdf_type, cls);
                }
            }
        }

        if (opts.transitive_property) {
            for (const auto& p : transitive) {
                std::map<std::string, std::set<std::string>> adj;
                for (const auto& pa : prop_assertions) {
                    if (pa.p == p) adj[pa.s].insert(pa.o);
                }
                for (const auto& [x, ys] : adj) {
                    for (const auto& y : ys) {
                        const auto it = adj.find(y);
                        if (it == adj.end()) continue;
                        for (const auto& z : it->second) add(x, p, z);
                    }
                }
            }
        }

        if (opts.symmetric_property) {
            for (const auto& p : symmetric) {
                for (const auto& pa : prop_assertions) {
                    if (pa.p == p) add(pa.o, p, pa.s);
                }
            }
        }

        if (opts.inverse_property) {
            for (const auto& [a, b] : inverse_pairs) {
                for (const auto& pa : prop_assertions) {
                    if (pa.p == a) add(pa.o, b, pa.s);
                    if (pa.p == b) add(pa.o, a, pa.s);
                }
            }
        }

        if (opts.same_as) {
            if (opts.reflexive_same_as) {
                /* eq-ref: every term in a triple is sameAs itself. */
                for (const auto& [s, p, o] : snapshot) {
                    add(s, owl_same_as, s);
                    add(p, owl_same_as, p);
                    add(o, owl_same_as, o);
                }
            }
            std::vector<std::pair<std::string, std::string>> eq_pairs;
            for (const auto& [a, b] : same_as_pairs) {
                if (a != b) eq_pairs.emplace_back(a, b);
            }
            for (const auto& [a, b] : eq_pairs) add(b, owl_same_as, a);
            for (const auto& [a, b] : eq_pairs) {
                for (const auto& [c, d] : eq_pairs) {
                    if (b == c) add(a, owl_same_as, d);
                }
            }
            for (const auto& [a, b] : eq_pairs) {
                for (const auto& [s, p, o] : snapshot) {
                    /* Identity merging must not rewrite RDF list structure:
                     * a second rdf:first on a list cell would make every list
                     * rule see a malformed list.  Member equalities still
                     * reach eq-diff2/3 and every non-structural predicate. */
                    if (p == rdf_first || p == rdf_rest) continue;
                    if (s == a) add(b, p, o);
                    if (o == a) add(s, p, b);
                    if (p == a) add(s, b, o);
                }
            }
        }

        if (opts.functional_property) {
            /* prp-fp: functional property values are sameAs, not a false. */
            for (const auto& p : functional_props) {
                for (const auto& [key, vals] : prop_values) {
                    if (key.second != p) continue;
                    std::vector<std::string> ys(vals.begin(), vals.end());
                    for (std::size_t i = 0; i < ys.size(); ++i) {
                        for (std::size_t j = i + 1; j < ys.size(); ++j) {
                            if (ys[i] != ys[j]) add(ys[i], owl_same_as, ys[j]);
                        }
                    }
                }
            }
        }

        if (opts.inverse_functional_property) {
            /* prp-ifp: inverse-functional property subjects are sameAs. */
            for (const auto& p : inverse_functional_props) {
                std::map<std::string, std::set<std::string>> by_object;
                for (const auto& [key, vals] : prop_values) {
                    if (key.second != p) continue;
                    for (const auto& y : vals) by_object[y].insert(key.first);
                }
                for (const auto& [y, xs] : by_object) {
                    std::vector<std::string> ss(xs.begin(), xs.end());
                    for (std::size_t i = 0; i < ss.size(); ++i) {
                        for (std::size_t j = i + 1; j < ss.size(); ++j) {
                            if (ss[i] != ss[j]) add(ss[i], owl_same_as, ss[j]);
                        }
                    }
                }
            }
        }

        std::string malformed_list;
        const auto read_list =
            [&](const std::string& head) -> std::optional<std::vector<std::string>> {
            std::vector<std::string> out;
            std::string cur = head;
            std::set<std::string> seen;
            while (cur != rdf_nil) {
                if (!seen.insert(cur).second) return std::nullopt; // cyclic list
                const auto f = first.find(cur);
                const auto r = rest.find(cur);
                if (f == first.end() || f->second.size() != 1 ||
                    r == rest.end() || r->second.size() != 1) {
                    return std::nullopt;
                }
                out.push_back(*f->second.begin());
                if (out.size() > 256) return std::nullopt;
                cur = *r->second.begin();
            }
            return out;
        };
        const auto note_malformed = [&](const std::string& head) {
            if (malformed_list.empty()) malformed_list = head;
        };

        if (opts.class_expressions) {
            std::map<std::string, std::vector<std::string>> intersections;
            std::map<std::string, std::vector<std::string>> unions;
            std::map<std::string, std::vector<std::string>> one_ofs;
            for (const auto& [s, p, o] : snapshot) {
                if (p == owl_intersection_of || p == owl_union_of || p == owl_one_of) {
                    const auto members = read_list(o);
                    if (!members) {
                        note_malformed(o);
                        continue;
                    }
                    if (p == owl_intersection_of) intersections[s] = *members;
                    else if (p == owl_union_of) unions[s] = *members;
                    else one_ofs[s] = *members;
                }
            }

            for (const auto& [e, members] : intersections) {
                for (const auto& m : members) add(e, rdfs_subclass, m);
                for (const auto& [x, ts] : types) {
                    bool all = true;
                    for (const auto& m : members) {
                        if (ts.count(m) == 0) {
                            all = false;
                            break;
                        }
                    }
                    if (all) add(x, rdf_type, e);
                }
            }
            for (const auto& [e, members] : unions) {
                for (const auto& m : members) add(m, rdfs_subclass, e);
            }
            for (const auto& [e, members] : one_ofs) {
                for (const auto& m : members) add(m, rdf_type, e);
            }
            for (const auto& [e, r] : restr) {
                for (const auto& p : r.props) {
                    for (const auto& [x, ts] : types) {
                        if (ts.count(e) == 0) continue;
                        for (const auto& v : r.has_value) add(x, p, v);
                        for (const auto& filler : r.some) {
                            const std::string witness =
                                "_:some_" +
                                cyber::core::sha256_hex(x + "|" + p + "|" + filler)
                                    .substr(0, 16);
                            add(x, p, witness);
                            add(witness, rdf_type, filler);
                        }
                        for (const auto& filler : r.all) {
                            const auto it = prop_values.find({x, p});
                            if (it == prop_values.end()) continue;
                            for (const auto& y : it->second) add(y, rdf_type, filler);
                        }
                    }
                    /* cls-svf1 / cls-svf2: an existing assertion whose target
                     * is typed by the filler makes the source an instance. */
                    for (const auto& filler : r.some) {
                        for (const auto& [key, vals] : prop_values) {
                            if (key.second != p) continue;
                            for (const auto& v : vals) {
                                const auto vit = types.find(v);
                                if (filler == owl_thing ||
                                    (vit != types.end() && vit->second.count(filler))) {
                                    add(key.first, rdf_type, e);
                                }
                            }
                        }
                    }
                    /* cls-hv2: a matching value assertion makes the subject an
                     * instance of the hasValue restriction. */
                    for (const auto& v : r.has_value) {
                        for (const auto& [key, vals] : prop_values) {
                            if (key.second == p && vals.count(v)) {
                                add(key.first, rdf_type, e);
                            }
                        }
                    }
                }
            }
        }

        if (opts.property_chain) {
            for (const auto& [p, head] : chain_specs) {
                const auto members = read_list(head);
                if (!members) {
                    note_malformed(head);
                    continue;
                }
                std::vector<const std::map<std::string, std::set<std::string>>*> adjs;
                bool iri_members = true;
                for (const auto& m : *members) {
                    if (!is_iri_term(m)) {
                        iri_members = false;
                        break;
                    }
                    const auto it = prop_adj.find(m);
                    adjs.push_back(it == prop_adj.end() ? nullptr : &it->second);
                }
                if (!iri_members) {
                    note_malformed(head);
                    continue;
                }
                if (adjs.empty() || adjs[0] == nullptr) continue;
                std::function<void(std::size_t, const std::string&, const std::string&)> walk =
                    [&](std::size_t i, const std::string& start, const std::string& cur) {
                        if (cap_hit) return;
                        if (i == adjs.size()) {
                            add(start, p, cur);
                            return;
                        }
                        if (adjs[i] == nullptr) return;
                        const auto it = adjs[i]->find(cur);
                        if (it == adjs[i]->end()) return;
                        for (const auto& next : it->second) walk(i + 1, start, next);
                    };
                for (const auto& [start, targets] : *adjs[0]) {
                    (void)targets;
                    walk(0, start, start);
                }
            }
        }

        if (opts.has_key) {
            for (const auto& [cls, head] : key_specs) {
                const auto props = read_list(head);
                if (!props) {
                    note_malformed(head);
                    continue;
                }
                /* prp-key: instances are every subject typed by the class. */
                std::vector<std::string> inst;
                for (const auto& [subj, ts] : types) {
                    if (ts.count(cls) != 0) inst.push_back(subj);
                }
                if (inst.size() < 2) continue;
                for (std::size_t i = 0; i < inst.size(); ++i) {
                    for (std::size_t j = i + 1; j < inst.size(); ++j) {
                        if (inst[i] == inst[j]) continue;
                        bool all_shared = true;
                        for (const auto& p : *props) {
                            const auto it1 = prop_values.find({inst[i], p});
                            const auto it2 = prop_values.find({inst[j], p});
                            bool shared = false;
                            if (it1 != prop_values.end() && it2 != prop_values.end()) {
                                for (const auto& z : it1->second) {
                                    if (it2->second.count(z) != 0) {
                                        shared = true;
                                        break;
                                    }
                                }
                            }
                            if (!shared) {
                                all_shared = false;
                                break;
                            }
                        }
                        if (all_shared) add(inst[i], owl_same_as, inst[j]);
                    }
                }
            }
        }

        if (opts.cardinality) {
            for (const auto& [r, spec] : cards) {
                if (spec.max != card_one) continue;
                /* cls-maxc2/cls-maxqc3: instances are subjects typed by r. */
                std::vector<std::string> insts;
                for (const auto& [subj, ts] : types) {
                    if (ts.count(r) != 0) insts.push_back(subj);
                }
                if (insts.empty()) continue;
                for (const auto& p : spec.props) {
                    for (const auto& u : insts) {
                        const auto vit = prop_values.find({u, p});
                        if (vit == prop_values.end()) continue;
                        std::vector<std::string> vals;
                        for (const auto& y : vit->second) {
                            if (!spec.qualified || spec.classes.count(owl_thing) != 0) {
                                vals.push_back(y);
                                continue;
                            }
                            const auto yit = types.find(y);
                            if (yit == types.end()) continue;
                            for (const auto& c : spec.classes) {
                                if (yit->second.count(c) != 0) {
                                    vals.push_back(y);
                                    break;
                                }
                            }
                        }
                        for (std::size_t i = 0; i < vals.size(); ++i) {
                            for (std::size_t j = i + 1; j < vals.size(); ++j) {
                                if (vals[i] != vals[j]) {
                                    add(vals[i], owl_same_as, vals[j]);
                                }
                            }
                        }
                    }
                }
            }
        }

        if (opts.builtin_class_axioms) {
            /* cls-thing, cls-nothing1 */
            add(owl_thing, rdf_type, owl_class);
            add(owl_nothing, rdf_type, owl_class);
        }

        if (opts.annotation_properties) {
            /* prp-ap: built-in annotation properties of OWL 2 RL. */
            const std::string rdfs_label = iri_term(std::string(kRdfsNs) + "label");
            const std::string rdfs_comment = iri_term(std::string(kRdfsNs) + "comment");
            const std::string rdfs_see_also = iri_term(std::string(kRdfsNs) + "seeAlso");
            const std::string rdfs_is_defined_by =
                iri_term(std::string(kRdfsNs) + "isDefinedBy");
            for (const auto& ap :
                 {iri_term(std::string(kOwl) + "versionInfo"),
                  iri_term(std::string(kOwl) + "deprecated"),
                  iri_term(std::string(kOwl) + "priorVersion"),
                  iri_term(std::string(kOwl) + "backwardCompatibleWith"),
                  iri_term(std::string(kOwl) + "incompatibleWith"), rdfs_label, rdfs_comment,
                  rdfs_see_also, rdfs_is_defined_by}) {
                add(ap, rdf_type, owl_annotation_property);
            }
        }

        if (opts.schema_rules) {
            for (const auto& [c, ts] : types) {
                if (ts.count(owl_class) == 0) continue;
                add(c, rdfs_subclass, c);
                add(c, owl_equiv_class, c);
                add(c, rdfs_subclass, owl_thing);
                add(owl_nothing, rdfs_subclass, c);
            }
            for (const auto& [p, ts] : types) {
                if (ts.count(owl_object_property) == 0 &&
                    ts.count(owl_datatype_property) == 0) {
                    continue;
                }
                add(p, rdfs_subprop, p);
                add(p, owl_equiv_prop, p);
            }
            for (const auto& [p, cs] : domains) {
                for (const auto& c1 : cs) {
                    const auto cit = sc.find(c1);
                    if (cit != sc.end()) {
                        for (const auto& c2 : cit->second) add(p, rdfs_domain, c2);
                    }
                    for (const auto& [p2, supers] : sp) {
                        if (supers.count(p) != 0) add(p2, rdfs_domain, c1);
                    }
                }
            }
            for (const auto& [p, cs] : ranges) {
                for (const auto& c1 : cs) {
                    const auto cit = sc.find(c1);
                    if (cit != sc.end()) {
                        for (const auto& c2 : cit->second) add(p, rdfs_range, c2);
                    }
                    for (const auto& [p2, supers] : sp) {
                        if (supers.count(p) != 0) add(p2, rdfs_range, c1);
                    }
                }
            }
            for (const auto& [a, bs] : sc) {
                for (const auto& b : bs) {
                    const auto bit = sc.find(b);
                    if (bit != sc.end() && bit->second.count(a) != 0) {
                        add(a, owl_equiv_class, b);
                    }
                }
            }
            for (const auto& [a, bs] : sp) {
                for (const auto& b : bs) {
                    const auto bit = sp.find(b);
                    if (bit != sp.end() && bit->second.count(a) != 0) {
                        add(a, owl_equiv_prop, b);
                    }
                }
            }
            /* scm-hv */
            for (const auto& [c1, r1] : restr) {
                for (const auto& v : r1.has_value) {
                    for (const auto& p1 : r1.props) {
                        const auto pit = sp.find(p1);
                        if (pit == sp.end()) continue;
                        for (const auto& [c2, r2] : restr) {
                            if (r2.has_value.count(v) == 0) continue;
                            for (const auto& p2 : r2.props) {
                                if (pit->second.count(p2) != 0) add(c1, rdfs_subclass, c2);
                            }
                        }
                    }
                }
            }
            /* scm-svf1 / scm-svf2 */
            for (const auto& [c1, r1] : restr) {
                for (const auto& y1 : r1.some) {
                    for (const auto& p1 : r1.props) {
                        for (const auto& [c2, r2] : restr) {
                            for (const auto& y2 : r2.some) {
                                for (const auto& p2 : r2.props) {
                                    const auto yit = sc.find(y1);
                                    const auto pit = sp.find(p1);
                                    if ((p1 == p2 && yit != sc.end() &&
                                         yit->second.count(y2) != 0) ||
                                        (y1 == y2 && pit != sp.end() &&
                                         pit->second.count(p2) != 0)) {
                                        add(c1, rdfs_subclass, c2);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            /* scm-avf1 / scm-avf2 */
            for (const auto& [c1, r1] : restr) {
                for (const auto& y1 : r1.all) {
                    for (const auto& p1 : r1.props) {
                        for (const auto& [c2, r2] : restr) {
                            for (const auto& y2 : r2.all) {
                                for (const auto& p2 : r2.props) {
                                    const auto yit = sc.find(y1);
                                    const auto pit = sp.find(p1);
                                    if (p1 == p2 && yit != sc.end() &&
                                        yit->second.count(y2) != 0) {
                                        add(c1, rdfs_subclass, c2);
                                    }
                                    if (y1 == y2 && pit != sp.end() &&
                                        pit->second.count(p2) != 0) {
                                        add(c2, rdfs_subclass, c1);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (!malformed_list.empty()) {
            result.ok = false;
            result.error = "NODATA:owl-rl-malformed-list:" + malformed_list;
            result.inferred.clear();
            return result;
        }
    }

    if (cap_hit) {
        result.ok = false;
        result.capped = true;
        result.error = "NODATA:materialisation-cap";
        result.inferred.clear();
        return result;
    }

    if (opts.check_contradictions) {
        std::map<std::string, std::set<std::string>> types;
        std::map<std::pair<std::string, std::string>, std::set<std::string>> values;
        std::set<std::string> nothing_classes;
        std::set<std::string> irreflexive;
        std::set<std::string> asymmetric;
        std::vector<std::pair<std::string, std::string>> disjoints;
        std::vector<std::pair<std::string, std::string>> complements;
        std::vector<std::pair<std::string, std::string>> same_as_pairs;
        std::vector<std::pair<std::string, std::string>> different_from_pairs;
        std::vector<std::pair<std::string, std::string>> prop_disjoint;
        std::map<std::string, std::set<std::string>> first;
        std::map<std::string, std::set<std::string>> rest;
        std::map<std::string, std::set<std::string>> members_lists;
        std::map<std::string, std::set<std::string>> distinct_lists;
        std::map<std::string, std::set<std::string>> source_ind;
        std::map<std::string, std::set<std::string>> assertion_prop;
        std::map<std::string, std::set<std::string>> target_ind;
        std::map<std::string, std::set<std::string>> target_val;
        struct CardSpec {
            std::set<std::string> props, classes;
            std::string          max;
            bool                 qualified = false;
        };
        std::map<std::string, CardSpec> cards;

        for (const auto& [s, p, o] : closure) {
            if (p == rdf_type) {
                types[s].insert(o);
                if (o == owl_irreflexive) irreflexive.insert(s);
                if (o == owl_asymmetric) asymmetric.insert(s);
            }
            if (p == rdfs_subclass && o == owl_nothing) nothing_classes.insert(s);
            if (p == owl_disjoint) disjoints.emplace_back(s, o);
            if (p == owl_complement_of) complements.emplace_back(s, o);
            if (p == owl_same_as) same_as_pairs.emplace_back(s, o);
            if (p == owl_different_from) different_from_pairs.emplace_back(s, o);
            if (p == owl_property_disjoint_with) prop_disjoint.emplace_back(s, o);
            if (p == rdf_first) first[s].insert(o);
            if (p == rdf_rest) rest[s].insert(o);
            if (p == owl_members) members_lists[s].insert(o);
            if (p == owl_distinct_members) distinct_lists[s].insert(o);
            if (p == owl_source_individual) source_ind[s].insert(o);
            if (p == owl_assertion_property) assertion_prop[s].insert(o);
            if (p == owl_target_individual) target_ind[s].insert(o);
            if (p == owl_target_value) target_val[s].insert(o);
            if (p == owl_max_cardinality || p == owl_max_qualified_cardinality) {
                cards[s].max = o;
                cards[s].qualified = (p == owl_max_qualified_cardinality);
            }
            if (p == owl_on_property) cards[s].props.insert(o);
            if (p == owl_on_class) cards[s].classes.insert(o);
            values[{s, p}].insert(o);
        }

        const auto read_closure_list = [&](const std::string& head)
            -> std::optional<std::vector<std::string>> {
            std::vector<std::string> out;
            std::string cur = head;
            std::set<std::string> seen;
            while (cur != rdf_nil) {
                if (!seen.insert(cur).second) return std::nullopt;
                const auto f = first.find(cur);
                const auto r = rest.find(cur);
                if (f == first.end() || f->second.size() != 1 || r == rest.end() ||
                    r->second.size() != 1) {
                    return std::nullopt;
                }
                out.push_back(*f->second.begin());
                if (out.size() > 256) return std::nullopt;
                cur = *r->second.begin();
            }
            return out;
        };

        auto fail = [&](const std::string& detail) {
            result.ok = false;
            result.contradiction = true;
            result.error = "RED:owl-rl-contradiction:" + detail;
            result.inferred.clear();
        };

        for (const auto& [a, b] : disjoints) {
            for (const auto& [x, ts] : types) {
                if (ts.count(a) != 0 && ts.count(b) != 0) {
                    fail("disjoint-classes:" + x + ";" + a + ";" + b);
                    return result;
                }
            }
        }

        for (const auto& [a, b] : complements) {
            for (const auto& [x, ts] : types) {
                if (ts.count(a) != 0 && ts.count(b) != 0) {
                    fail("complement-classes:" + x + ";" + a + ";" + b);
                    return result;
                }
            }
        }

        for (const auto& cls : nothing_classes) {
            for (const auto& [x, ts] : types) {
                if (ts.count(cls) != 0) {
                    fail("class-of-nothing:" + x + ";" + cls);
                    return result;
                }
            }
        }
        for (const auto& [x, ts] : types) {
            if (ts.count(owl_nothing) != 0) {
                fail("instance-of-nothing:" + x);
                return result;
            }
        }

        for (const auto& [a, b] : same_as_pairs) {
            for (const auto& [c, d] : different_from_pairs) {
                if ((a == c && b == d) || (a == d && b == c)) {
                    fail("same-as-different-from:" + a + ";" + b);
                    return result;
                }
            }
        }

        /* prp-irp: an irreflexive property asserted on itself is false. */
        if (opts.property_checks)
        for (const auto& p : irreflexive) {
            for (const auto& [key, vals] : values) {
                if (key.second == p && vals.count(key.first) != 0) {
                    fail("irreflexive-property:" + key.first + ";" + p);
                    return result;
                }
            }
        }

        /* prp-asyp: an asymmetric property asserted both ways is false. */
        if (opts.property_checks)
        for (const auto& p : asymmetric) {
            for (const auto& [key, vals] : values) {
                if (key.second != p) continue;
                for (const auto& y : vals) {
                    const auto back = values.find({y, p});
                    if (back != values.end() && back->second.count(key.first) != 0) {
                        fail("asymmetric-property:" + key.first + ";" + y + ";" + p);
                        return result;
                    }
                }
            }
        }

        /* prp-pdw: two disjoint properties cannot share a subject/object pair. */
        if (opts.property_checks)
        for (const auto& [p1, p2] : prop_disjoint) {
            for (const auto& [key, vals] : values) {
                if (key.second != p1) continue;
                const auto other = values.find({key.first, p2});
                if (other == values.end()) continue;
                for (const auto& v : vals) {
                    if (other->second.count(v) != 0) {
                        fail("disjoint-properties:" + key.first + ";" + v + ";" + p1 + ";" + p2);
                        return result;
                    }
                }
            }
        }

        /* eq-diff2/3, cax-adc, prp-adp: list-valued disjointness structures. */
        const auto check_members =
            [&](const std::string& node, const std::string& head, bool all_diff,
                bool all_disjoint_classes,
                bool all_disjoint_props) -> std::optional<std::string> {
            const auto members = read_closure_list(head);
            if (!members) return "NODATA:owl-rl-malformed-list:" + head;
            for (std::size_t i = 0; i < members->size(); ++i) {
                for (std::size_t j = i + 1; j < members->size(); ++j) {
                    const std::string& a = (*members)[i];
                    const std::string& b = (*members)[j];
                    if (all_diff) {
                        for (const auto& [x, y] : same_as_pairs) {
                            if ((x == a && y == b) || (x == b && y == a)) {
                                return "RED:owl-rl-contradiction:all-different:" + node + ";" +
                                       a + ";" + b;
                            }
                        }
                    }
                    if (all_disjoint_classes) {
                        for (const auto& [x, ts] : types) {
                            if (ts.count(a) != 0 && ts.count(b) != 0) {
                                return "RED:owl-rl-contradiction:all-disjoint-classes:" + x +
                                       ";" + a + ";" + b;
                            }
                        }
                    }
                    if (all_disjoint_props) {
                        for (const auto& [key, vals] : values) {
                            if (key.second != a) continue;
                            const auto other = values.find({key.first, b});
                            if (other == values.end()) continue;
                            for (const auto& v : vals) {
                                if (other->second.count(v) != 0) {
                                    return "RED:owl-rl-contradiction:all-disjoint-properties:" +
                                           key.first + ";" + v + ";" + a + ";" + b;
                                }
                            }
                        }
                    }
                }
            }
            return std::nullopt;
        };

        for (const auto& [node, heads] : members_lists) {
            const auto tit = types.find(node);
            const bool is_ad = opts.all_different && tit != types.end() &&
                               tit->second.count(owl_all_different) != 0;
            const bool is_adc = opts.all_different && tit != types.end() &&
                                tit->second.count(owl_all_disjoint_classes) != 0;
            const bool is_adp = opts.property_checks && tit != types.end() &&
                                tit->second.count(owl_all_disjoint_properties) != 0;
            if (!is_ad && !is_adc && !is_adp) continue;
            for (const auto& head : heads) {
                const auto r = check_members(node, head, is_ad, is_adc, is_adp);
                if (!r) continue;
                if (r->rfind("NODATA:", 0) == 0) {
                    result.ok = false;
                    result.error = *r;
                    result.inferred.clear();
                    return result;
                }
                fail(r->substr(std::string("RED:owl-rl-contradiction:").size()));
                return result;
            }
        }
        if (opts.all_different)
        for (const auto& [node, heads] : distinct_lists) {
            const auto tit = types.find(node);
            if (tit == types.end() || tit->second.count(owl_all_different) == 0) continue;
            for (const auto& head : heads) {
                const auto r = check_members(node, head, true, false, false);
                if (!r) continue;
                if (r->rfind("NODATA:", 0) == 0) {
                    result.ok = false;
                    result.error = *r;
                    result.inferred.clear();
                    return result;
                }
                fail(r->substr(std::string("RED:owl-rl-contradiction:").size()));
                return result;
            }
        }

        /* prp-npa1/2: a negative property assertion must not also hold. */
        if (opts.negative_assertions)
        for (const auto& [node, subjects] : source_ind) {
            const auto pit = assertion_prop.find(node);
            if (pit == assertion_prop.end()) continue;
            for (const auto& i1 : subjects) {
                for (const auto& p : pit->second) {
                    const auto vit = values.find({i1, p});
                    if (vit == values.end()) continue;
                    const auto ti = target_ind.find(node);
                    if (ti != target_ind.end()) {
                        for (const auto& i2 : ti->second) {
                            if (vit->second.count(i2) != 0) {
                                fail("negative-property-assertion:" + i1 + ";" + p + ";" + i2);
                                return result;
                            }
                        }
                    }
                    const auto tv = target_val.find(node);
                    if (tv != target_val.end()) {
                        for (const auto& lt : tv->second) {
                            if (vit->second.count(lt) != 0) {
                                fail("negative-property-assertion:" + i1 + ";" + p + ";" + lt);
                                return result;
                            }
                        }
                    }
                }
            }
        }

        /* cls-maxc1, cls-maxqc1/2: a max cardinality 0 restriction with a
         * (qualified) value is a contradiction. */
        if (opts.cardinality)
        for (const auto& [r, spec] : cards) {
            if (spec.max != card_zero) continue;
            std::vector<std::string> insts;
            for (const auto& [subj, ts] : types) {
                if (ts.count(r) != 0) insts.push_back(subj);
            }
            if (insts.empty()) continue;
            for (const auto& p : spec.props) {
                for (const auto& u : insts) {
                    const auto vit = values.find({u, p});
                    if (vit == values.end()) continue;
                    for (const auto& y : vit->second) {
                        bool counts = true;
                        if (spec.qualified) {
                            counts = spec.classes.count(owl_thing) != 0;
                            if (!counts) {
                                const auto yit = types.find(y);
                                if (yit != types.end()) {
                                    for (const auto& c : spec.classes) {
                                        if (yit->second.count(c) != 0) {
                                            counts = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if (counts) {
                            fail("max-cardinality-0:" + u + ";" + p + ";" + y);
                            return result;
                        }
                    }
                }
            }
        }
    }

    result.inferred.clear();
    for (const auto& [s, p, o] : closure) {
        if (stated.count(TripleTuple{s, p, o}) == 0) {
            result.inferred.push_back(Triple{s, p, o});
        }
    }
    result.ok = true;
    return result;
}

InferredGraph infer_owl_rl(const std::vector<Quad>& base,
                           const OwlRlOptions& opts) {
    std::vector<Triple> triples;
    triples.reserve(base.size());
    for (const auto& q : base) triples.push_back(q.t);
    InferredGraph result = infer_owl_rl(triples, opts);
    result.base_quads = base;
    return result;
}

/* ============================================================================
 * Production wiring seam: projection snapshot -> deterministic SHACL receipt
 * -> deterministic OWL-RL batch receipt -> analysis-only combined view.
 * ========================================================================== */

namespace {

void append_seam_field(std::string& out, std::string_view value) {
    out += std::to_string(value.size());
    out.push_back(':');
    out.append(value);
    out.push_back(';');
}

std::string quad_set_sha256(const std::vector<Quad>& quads) {
    return cyber::core::sha256_hex(to_ntriples(quads));
}

} // namespace

ProjectionSnapshot project_kg(const cyber::kg::HyperKG& kg, const IriMap& iri) {
    ProjectionSnapshot snap;
    snap.iri = iri;
    snap.nodes = kg.total_node_count();
    snap.edges = kg.edge_count();
    snap.quads = export_quads(kg, iri);
    snap.canonical_ntriples = to_ntriples(snap.quads);
    snap.snapshot_sha256 = cyber::core::sha256_hex(snap.canonical_ntriples);
    return snap;
}

OperationalValidationReceipt validate_operational(const std::vector<Quad>& data,
                                                  const std::vector<Triple>& shapes) {
    const shacl::ValidationReport report = shacl::validate(data, shapes);
    OperationalValidationReceipt out;
    out.ok = report.ok;
    out.conforms = report.conforms;
    out.error = report.error;
    out.data_sha256 = report.data_sha256;
    out.shapes_sha256 = report.shapes_sha256;
    out.report_sha256 = report.receipt_sha256;
    out.shapes_checked = report.shapes_checked;
    out.focus_nodes_checked = report.focus_nodes_checked;
    out.violations = report.violations.size();
    return out;
}

OperationalValidationReceipt validate_operational(const std::vector<Quad>& data,
                                                  const std::vector<Quad>& shapes) {
    std::vector<Triple> shape_triples;
    shape_triples.reserve(shapes.size());
    for (const auto& q : shapes) shape_triples.push_back(q.t);
    return validate_operational(data, shape_triples);
}

OwlRlBatchReceipt run_owl_rl_batch(const std::vector<Quad>& base,
                                   const OwlRlOptions& opts) {
    const InferredGraph g = infer_owl_rl(base, opts);
    OwlRlBatchReceipt out;
    out.ok = g.ok;
    out.capped = g.capped;
    out.contradiction = g.contradiction;
    out.error = g.error;
    out.graph = g.graph;
    out.base_sha256 = quad_set_sha256(base);
    out.operational_quads = g.operational_quads();
    out.inferred_quads = g.inferred_quads();
    out.inferred_sha256 = quad_set_sha256(out.inferred_quads);
    out.combined_sha256 = quad_set_sha256(g.combined_quads());
    out.base_triples = g.base_triples.size();
    out.inferred_triples = g.inferred.size();
    out.unsupported = g.unsupported;

    std::string canonical;
    append_seam_field(canonical, "cyber.owl-rl.batch.v1");
    append_seam_field(canonical, out.graph);
    append_seam_field(canonical, out.base_sha256);
    append_seam_field(canonical, out.inferred_sha256);
    append_seam_field(canonical, out.combined_sha256);
    append_seam_field(canonical, out.ok ? "ok" : "not-ok");
    append_seam_field(canonical, out.capped ? "capped" : "uncapped");
    append_seam_field(canonical, out.contradiction ? "contradiction" : "consistent");
    append_seam_field(canonical, out.error);
    append_seam_field(canonical, std::to_string(out.base_triples));
    append_seam_field(canonical, std::to_string(out.inferred_triples));
    for (const auto& construct : out.unsupported) append_seam_field(canonical, construct);
    out.receipt_sha256 = cyber::core::sha256_hex(canonical);
    return out;
}

Plan17WiringResult run_wiring(const std::vector<Quad>& base,
                              const std::vector<Triple>& shapes,
                              const OwlRlOptions& opts) {
    Plan17WiringResult out;
    out.operational_quads = base;
    out.report = shacl::validate(base, shapes);
    out.owl_rl = run_owl_rl_batch(base, opts);
    out.inferred_quads = out.owl_rl.inferred_quads;
    out.analysis_quads = base;
    out.analysis_quads.insert(out.analysis_quads.end(), out.inferred_quads.begin(),
                              out.inferred_quads.end());
    out.conforms = out.report.conforms;
    out.ok = out.report.ok && out.owl_rl.ok;
    if (!out.report.ok) out.error = out.report.error;
    else if (!out.owl_rl.ok) out.error = out.owl_rl.error;

    std::string canonical;
    append_seam_field(canonical, "cyber.plan17.wiring.v1");
    append_seam_field(canonical, out.owl_rl.base_sha256);
    append_seam_field(canonical, out.report.shapes_sha256);
    append_seam_field(canonical, out.report.receipt_sha256);
    append_seam_field(canonical, out.owl_rl.receipt_sha256);
    append_seam_field(canonical, out.ok ? "ok" : "not-ok");
    append_seam_field(canonical, out.conforms ? "conforms" : "nonconform");
    append_seam_field(canonical, out.error);
    append_seam_field(canonical, std::to_string(out.report.violations.size()));
    append_seam_field(canonical, std::to_string(out.inferred_quads.size()));
    out.receipt_sha256 = cyber::core::sha256_hex(canonical);
    return out;
}

Plan17WiringResult run_wiring(const std::vector<Quad>& base,
                              const std::vector<Quad>& shapes,
                              const OwlRlOptions& opts) {
    std::vector<Triple> shape_triples;
    shape_triples.reserve(shapes.size());
    for (const auto& q : shapes) shape_triples.push_back(q.t);
    return run_wiring(base, shape_triples, opts);
}

Plan17WiringResult run_wiring(const cyber::kg::HyperKG& kg, const IriMap& iri,
                              const std::vector<Triple>& shapes,
                              const OwlRlOptions& opts) {
    const ProjectionSnapshot snap = project_kg(kg, iri);
    return run_wiring(snap.quads, shapes, opts);
}

} // namespace cyber::rdf
