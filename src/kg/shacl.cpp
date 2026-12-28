#include "cyber/shacl.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace cyber::shacl {

namespace {

constexpr std::string_view kRdfNs  = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
constexpr std::string_view kRdfsNs = "http://www.w3.org/2000/01/rdf-schema#";
constexpr std::string_view kXsdNs  = "http://www.w3.org/2001/XMLSchema#";

std::string iri_term(std::string_view iri) {
    return "<" + std::string(iri) + ">";
}

std::string rdf_type_iri()     { return iri_term(std::string(kRdfNs) + "type"); }
std::string rdf_first_iri()    { return iri_term(std::string(kRdfNs) + "first"); }
std::string rdf_rest_iri()     { return iri_term(std::string(kRdfNs) + "rest"); }
std::string rdf_nil_iri()      { return iri_term(std::string(kRdfNs) + "nil"); }
std::string rdf_langstring_dt(){ return std::string(kRdfNs) + "langString"; }
std::string rdfs_subclass_iri(){ return iri_term(std::string(kRdfsNs) + "subClassOf"); }
std::string sh_iri(std::string_view local) {
    return iri_term(std::string(kShaclNamespace) + std::string(local));
}

std::string shape_error(std::string_view detail) {
    return "NODATA:shacl-shape:" + std::string(detail);
}

std::string canonical_triple_digest(const std::vector<rdf::Triple>& triples) {
    std::vector<std::string> lines;
    lines.reserve(triples.size());
    for (const auto& t : triples) lines.push_back(t.s + " " + t.p + " " + t.o);
    std::sort(lines.begin(), lines.end());
    lines.erase(std::unique(lines.begin(), lines.end()), lines.end());
    std::string serialized;
    for (const auto& line : lines) {
        serialized += line;
        serialized.push_back('\n');
    }
    return cyber::core::sha256_hex(serialized);
}

void append_receipt_field(std::string& out, std::string_view value) {
    out += std::to_string(value.size());
    out.push_back(':');
    out.append(value);
    out.push_back(';');
}

void seal_validation_report(ValidationReport& report,
                            const std::vector<rdf::Triple>& data,
                            const std::vector<rdf::Triple>& shapes) {
    report.data_sha256 = canonical_triple_digest(data);
    report.shapes_sha256 = canonical_triple_digest(shapes);

    std::string canonical;
    append_receipt_field(canonical, "cyber.shacl.report.v1");
    append_receipt_field(canonical, report.data_sha256);
    append_receipt_field(canonical, report.shapes_sha256);
    append_receipt_field(canonical, report.ok ? "ok" : "not-ok");
    append_receipt_field(canonical, report.conforms ? "conforms" : "nonconform");
    append_receipt_field(canonical, report.error);
    append_receipt_field(canonical, std::to_string(report.shapes_checked));
    append_receipt_field(canonical, std::to_string(report.focus_nodes_checked));
    for (const auto& v : report.violations) {
        append_receipt_field(canonical, v.shape);
        append_receipt_field(canonical, v.focus_node);
        append_receipt_field(canonical, v.path);
        append_receipt_field(canonical, v.value);
        append_receipt_field(canonical, v.component);
        append_receipt_field(canonical, v.message);
        append_receipt_field(canonical, "violation");
    }
    report.receipt_sha256 = cyber::core::sha256_hex(canonical);
}

enum class TermKind { Iri, Bnode, Literal, Invalid };

struct Term {
    TermKind kind = TermKind::Invalid;
    std::string raw;
    std::string iri;      // bare IRI when kind == Iri
    std::string lex;      // decoded lexical form when kind == Literal
    std::string datatype; // bare datatype IRI when kind == Literal
    std::string lang;     // language tag (empty when none)
};

bool is_unescaped_quote_at(std::string_view s, size_t pos) {
    size_t backslashes = 0;
    while (pos > 0 && s[pos - 1] == '\\') {
        --pos;
        ++backslashes;
    }
    return (backslashes % 2) == 0;
}

std::string unescape_literal(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            switch (n) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default:  out.push_back(n);    break;
            }
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

bool valid_iri_text(std::string_view iri) {
    if (iri.empty()) return false;
    for (char c : iri) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20 || c == '<' || c == '>' || c == '"' || c == '{' || c == '}' ||
            c == '|' || c == '^' || c == '`' || c == '\\') {
            return false;
        }
    }
    return true;
}

bool valid_lang_tag(std::string_view tag) {
    if (tag.empty()) return false;
    for (char c : tag) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '-')) return false;
    }
    return true;
}

Term parse_term(std::string_view t) {
    Term out;
    out.raw = std::string(t);

    if (t.size() >= 2 && t.front() == '<' && t.back() == '>') {
        const std::string_view inner = t.substr(1, t.size() - 2);
        if (inner.find('>') != std::string_view::npos || !valid_iri_text(inner)) return out;
        out.kind = TermKind::Iri;
        out.iri = std::string(inner);
        return out;
    }

    if (t.size() > 2 && t[0] == '_' && t[1] == ':') {
        for (char c : t) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (uc <= 0x20 || c == '<' || c == '>') return out;
        }
        out.kind = TermKind::Bnode;
        return out;
    }

    if (!t.empty() && t.front() == '"') {
        size_t i = 1;
        size_t closing = std::string_view::npos;
        while (i < t.size()) {
            if (t[i] == '\\') {
                if (i + 1 >= t.size()) return out;
                i += 2;
                continue;
            }
            if (t[i] == '"' && is_unescaped_quote_at(t, i)) {
                closing = i;
                ++i;
                break;
            }
            ++i;
        }
        if (closing == std::string_view::npos) return out;
        out.kind = TermKind::Literal;
        out.lex = unescape_literal(t.substr(1, closing - 1));

        if (i == t.size()) {
            out.datatype = std::string(kXsdNs) + "string";
            return out;
        }
        if (t[i] == '@') {
            const std::string_view tag = t.substr(i + 1);
            if (!valid_lang_tag(tag)) {
                out.kind = TermKind::Invalid;
                return out;
            }
            out.lang = std::string(tag);
            out.datatype = rdf_langstring_dt();
            return out;
        }
        if (i + 3 < t.size() && t[i] == '^' && t[i + 1] == '^' && t[i + 2] == '<' &&
            t.back() == '>') {
            const std::string_view dt = t.substr(i + 3, t.size() - (i + 3) - 1);
            if (!valid_iri_text(dt)) {
                out.kind = TermKind::Invalid;
                return out;
            }
            out.datatype = std::string(dt);
            return out;
        }
        out.kind = TermKind::Invalid;
    }
    return out;
}

bool is_integer_datatype(std::string_view dt) {
    static constexpr std::string_view kInts[] = {
        "integer", "int", "long", "short", "byte",
        "nonNegativeInteger", "positiveInteger", "nonPositiveInteger", "negativeInteger",
        "unsignedLong", "unsignedInt", "unsignedShort", "unsignedByte",
    };
    if (!dt.starts_with(kXsdNs)) return false;
    const std::string_view local = dt.substr(kXsdNs.size());
    for (auto n : kInts) {
        if (local == n) return true;
    }
    return false;
}

/* Parse an integer lexical form.  When `allow_negative` is false a leading '-'
 * is rejected.  Magnitude overflow is rejected. */
bool parse_integer_lexical(std::string_view lex, bool allow_negative, bool& negative,
                           uint64_t& magnitude) {
    negative = false;
    magnitude = 0;
    if (lex.empty()) return false;
    size_t i = 0;
    if (lex[0] == '+' || lex[0] == '-') {
        if (lex[0] == '-' && !allow_negative) return false;
        negative = (lex[0] == '-');
        ++i;
    }
    if (i >= lex.size()) return false;
    for (; i < lex.size(); ++i) {
        const char c = lex[i];
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (magnitude > (std::numeric_limits<uint64_t>::max() - d) / 10) return false;
        magnitude = magnitude * 10 + d;
    }
    return true;
}

uint64_t unsigned_datatype_max(std::string_view local) {
    if (local == "unsignedByte") return 255;
    if (local == "unsignedShort") return 65535;
    if (local == "unsignedInt") return 4294967295ULL;
    return std::numeric_limits<uint64_t>::max();
}

bool lexical_valid_integer_family(std::string_view dt, std::string_view lex) {
    const std::string_view local = dt.substr(kXsdNs.size());
    if (local == "nonNegativeInteger" || local == "unsignedLong" ||
        local == "unsignedInt" || local == "unsignedShort" || local == "unsignedByte") {
        bool neg = false;
        uint64_t mag = 0;
        if (!parse_integer_lexical(lex, false, neg, mag)) return false;
        if (local != "nonNegativeInteger" && mag > unsigned_datatype_max(local)) return false;
        return true;
    }
    if (local == "positiveInteger") {
        bool neg = false;
        uint64_t mag = 0;
        if (!parse_integer_lexical(lex, false, neg, mag)) return false;
        return mag > 0;
    }
    if (local == "negativeInteger") {
        bool neg = false;
        uint64_t mag = 0;
        if (!parse_integer_lexical(lex, true, neg, mag)) return false;
        return neg && mag > 0;
    }
    if (local == "nonPositiveInteger") {
        bool neg = false;
        uint64_t mag = 0;
        if (!parse_integer_lexical(lex, true, neg, mag)) return false;
        return neg || mag == 0;
    }
    bool neg = false;
    uint64_t mag = 0;
    return parse_integer_lexical(lex, true, neg, mag);
}

bool lexical_valid_decimal(std::string_view lex) {
    if (lex.empty()) return false;
    size_t i = 0;
    if (lex[i] == '+' || lex[i] == '-') ++i;
    bool digits = false;
    while (i < lex.size() && lex[i] >= '0' && lex[i] <= '9') {
        digits = true;
        ++i;
    }
    if (i < lex.size() && lex[i] == '.') {
        ++i;
        while (i < lex.size() && lex[i] >= '0' && lex[i] <= '9') {
            digits = true;
            ++i;
        }
    }
    return digits && i == lex.size();
}

/* Lexical validation for the datatypes whose lexical space is checked here;
 * other datatypes are matched by IRI only (documented subset). */
bool lexical_valid(std::string_view datatype, std::string_view lex) {
    if (datatype == std::string(kXsdNs) + "boolean") {
        return lex == "true" || lex == "false" || lex == "1" || lex == "0";
    }
    if (is_integer_datatype(datatype)) return lexical_valid_integer_family(datatype, lex);
    if (datatype == std::string(kXsdNs) + "decimal") return lexical_valid_decimal(lex);
    return true;
}

struct GraphIndex {
    // subject -> sorted unique (predicate, object) terms
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> spo;

    static GraphIndex from_triples(const std::vector<rdf::Triple>& triples) {
        GraphIndex g;
        for (const auto& t : triples) {
            g.spo[t.s].emplace_back(t.p, t.o);
        }
        for (auto& [s, v] : g.spo) {
            (void)s;
            std::sort(v.begin(), v.end());
            v.erase(std::unique(v.begin(), v.end()), v.end());
        }
        return g;
    }

    std::vector<std::string> objects(const std::string& s, const std::string& p) const {
        std::vector<std::string> out;
        const auto it = spo.find(s);
        if (it == spo.end()) return out;
        for (const auto& [pp, oo] : it->second) {
            if (pp == p) out.push_back(oo);
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    }

    bool has_triple(const std::string& s, const std::string& p, const std::string& o) const {
        const auto it = spo.find(s);
        if (it == spo.end()) return false;
        for (const auto& [pp, oo] : it->second) {
            if (pp == p && oo == o) return true;
        }
        return false;
    }
};

bool is_subclass_of(const GraphIndex& g, const std::string& sub, const std::string& sup) {
    if (sub == sup) return true;
    const std::string p = rdfs_subclass_iri();
    std::set<std::string> seen;
    std::vector<std::string> stack;
    stack.push_back(sub);
    while (!stack.empty()) {
        const std::string cur = stack.back();
        stack.pop_back();
        if (cur == sup) return true;
        if (!seen.insert(cur).second) continue;
        for (const auto& up : g.objects(cur, p)) stack.push_back(up);
    }
    return false;
}

bool has_type(const GraphIndex& g, const std::string& node, const std::string& cls) {
    const auto types = g.objects(node, rdf_type_iri());
    for (const auto& t : types) {
        if (t == cls) return true;
        if (is_subclass_of(g, t, cls)) return true;
    }
    return false;
}

struct ShapeDef {
    std::string node;
    bool explicit_node_type = false;
    bool explicit_prop_type = false;
    bool has_path = false;
    std::string path;
    bool has_datatype = false;
    std::string datatype;
    bool has_class = false;
    std::string cls;
    bool has_min = false;
    uint64_t min_count = 0;
    bool has_max = false;
    uint64_t max_count = 0;
    std::vector<std::string> node_refs;
    bool has_or = false;
    std::vector<std::string> or_shapes;
    std::vector<std::string> property_refs;
    std::vector<std::string> target_classes;
    std::vector<std::string> target_nodes;

    bool has_constraint() const {
        return has_datatype || has_class || has_min || has_max ||
               !node_refs.empty() || has_or || !property_refs.empty();
    }
    bool is_property_shape() const { return has_path; }
};

struct ShapeSet {
    std::map<std::string, ShapeDef> defs;
};

void sort_unique(std::vector<std::string>& v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

bool parse_rdf_list(const std::string& head, const GraphIndex& shape_graph,
                    std::vector<std::string>& out, std::string& error) {
    const std::string p_first = rdf_first_iri();
    const std::string p_rest = rdf_rest_iri();
    const std::string nil = rdf_nil_iri();
    std::set<std::string> seen;
    std::string cur = head;
    while (cur != nil) {
        if (!seen.insert(cur).second) {
            error = shape_error("cyclic-rdf-list");
            return false;
        }
        const auto it = shape_graph.spo.find(cur);
        if (it == shape_graph.spo.end()) {
            error = shape_error("malformed-rdf-list");
            return false;
        }
        const std::string* first = nullptr;
        const std::string* rest = nullptr;
        for (const auto& [p, o] : it->second) {
            if (p == p_first) {
                if (first != nullptr) {
                    error = shape_error("duplicate-rdf-first");
                    return false;
                }
                first = &o;
            } else if (p == p_rest) {
                if (rest != nullptr) {
                    error = shape_error("duplicate-rdf-rest");
                    return false;
                }
                rest = &o;
            } else {
                error = shape_error("rdf-list-cell-extra-predicate");
                return false;
            }
        }
        if (first == nullptr || rest == nullptr) {
            error = shape_error("malformed-rdf-list");
            return false;
        }
        const Term member = parse_term(*first);
        if (member.kind != TermKind::Iri && member.kind != TermKind::Bnode) {
            error = shape_error("or-member-not-shape");
            return false;
        }
        out.push_back(*first);
        const Term next = parse_term(*rest);
        if (next.kind != TermKind::Iri && next.kind != TermKind::Bnode) {
            error = shape_error("malformed-rdf-list");
            return false;
        }
        cur = *rest;
    }
    return true;
}

bool parse_cardinality(const Term& t, std::string_view label, uint64_t& out,
                       std::string& error) {
    if (t.kind != TermKind::Literal) {
        error = shape_error(std::string(label) + "-not-literal");
        return false;
    }
    if (!is_integer_datatype(t.datatype)) {
        error = shape_error(std::string(label) + "-not-integer");
        return false;
    }
    if (!lexical_valid(t.datatype, t.lex)) {
        error = shape_error(std::string(label) + "-invalid-integer");
        return false;
    }
    bool neg = false;
    uint64_t mag = 0;
    if (!parse_integer_lexical(t.lex, false, neg, mag)) {
        error = shape_error(std::string(label) + "-negative");
        return false;
    }
    out = mag;
    return true;
}

bool parse_shapes(const std::vector<rdf::Triple>& shapes,
                  ShapeSet& out, std::string& error) {
    const std::string sh_ns = "<" + std::string(kShaclNamespace);
    const std::string p_rdf_type = rdf_type_iri();
    const std::string p_rdf_first = rdf_first_iri();
    const std::string p_rdf_rest = rdf_rest_iri();
    const std::string sh_node_shape = sh_iri("NodeShape");
    const std::string sh_prop_shape = sh_iri("PropertyShape");
    const std::string p_label = iri_term(std::string(kRdfsNs) + "label");
    const std::string p_comment = iri_term(std::string(kRdfsNs) + "comment");

    // Validate every term in the shape graph first.
    for (const auto& t : shapes) {
        const Term st = parse_term(t.s);
        const Term pt = parse_term(t.p);
        const Term ot = parse_term(t.o);
        if ((st.kind != TermKind::Iri && st.kind != TermKind::Bnode) ||
            pt.kind != TermKind::Iri || ot.kind == TermKind::Invalid) {
            error = shape_error("malformed-term");
            return false;
        }
    }

    GraphIndex shape_graph = GraphIndex::from_triples(shapes);
    std::set<std::string> list_cells;
    std::set<std::string> shape_nodes;

    for (const auto& [s, v] : shape_graph.spo) {
        bool is_list_cell = false;
        bool is_shape_candidate = false;
        for (const auto& [p, o] : v) {
            if (p == p_rdf_first || p == p_rdf_rest) is_list_cell = true;
            if (p.starts_with(sh_ns)) is_shape_candidate = true;
            if (p == p_rdf_type && (o == sh_node_shape || o == sh_prop_shape)) {
                is_shape_candidate = true;
            }
        }
        if (is_list_cell) list_cells.insert(s);
        if (is_shape_candidate) shape_nodes.insert(s);
    }

    for (const auto& s : shape_nodes) {
        if (list_cells.count(s) != 0) {
            error = shape_error("list-cell-is-shape");
            return false;
        }
    }

    // Reject predicates outside the documented subset.  A shape graph is
    // closed: silently ignoring an unsupported constraint would make shapes
    // vacuous, which is exactly the failure mode REQ-A17-17 forbids.
    const std::set<std::string> allowed_sh = {
        sh_iri("targetClass"), sh_iri("targetNode"), sh_iri("path"),
        sh_iri("datatype"), sh_iri("class"), sh_iri("minCount"),
        sh_iri("maxCount"), sh_iri("node"), sh_iri("or"), sh_iri("property"),
    };

    for (const auto& [s, v] : shape_graph.spo) {
        (void)s;
        for (const auto& [p, o] : v) {
            if (p == p_rdf_first || p == p_rdf_rest) continue;
            if (p == p_rdf_type) {
                if (o != sh_node_shape && o != sh_prop_shape) {
                    error = shape_error("unsupported-type:" + o);
                    return false;
                }
                continue;
            }
            if (p == p_label || p == p_comment) continue;
            if (p.starts_with(sh_ns)) {
                if (allowed_sh.count(p) == 0) {
                    const std::string bare = p.substr(1, p.size() - 2);
                    error = shape_error("unsupported-predicate:" + bare);
                    return false;
                }
                continue;
            }
            // Any other predicate in the shape graph is outside the subset.
            const std::string bare = (p.size() >= 2 && p.front() == '<') ?
                p.substr(1, p.size() - 2) : p;
            error = shape_error("unsupported-predicate:" + bare);
            return false;
        }
    }

    const std::string p_target_class = sh_iri("targetClass");
    const std::string p_target_node = sh_iri("targetNode");
    const std::string p_path = sh_iri("path");
    const std::string p_datatype = sh_iri("datatype");
    const std::string p_class = sh_iri("class");
    const std::string p_min = sh_iri("minCount");
    const std::string p_max = sh_iri("maxCount");
    const std::string p_node = sh_iri("node");
    const std::string p_or = sh_iri("or");
    const std::string p_property = sh_iri("property");

    for (const auto& node : shape_nodes) {
        ShapeDef def;
        def.node = node;
        const auto it = shape_graph.spo.find(node);
        if (it == shape_graph.spo.end()) {
            error = shape_error("undefined-shape:" + node);
            return false;
        }
        for (const auto& [p, o] : it->second) {
            const Term ot = parse_term(o);
            if (p == p_rdf_type) {
                if (o == sh_node_shape) def.explicit_node_type = true;
                if (o == sh_prop_shape) def.explicit_prop_type = true;
                continue;
            }
            if (p == p_label || p == p_comment) continue;
            if (p == p_target_class) {
                if (ot.kind != TermKind::Iri) {
                    error = shape_error("targetClass-not-iri");
                    return false;
                }
                def.target_classes.push_back(o);
            } else if (p == p_target_node) {
                if (ot.kind != TermKind::Iri && ot.kind != TermKind::Bnode) {
                    error = shape_error("targetNode-not-node");
                    return false;
                }
                def.target_nodes.push_back(o);
            } else if (p == p_path) {
                if (def.has_path) {
                    error = shape_error("duplicate-path");
                    return false;
                }
                if (ot.kind != TermKind::Iri) {
                    error = shape_error("path-not-simple-iri");
                    return false;
                }
                def.has_path = true;
                def.path = o;
            } else if (p == p_datatype) {
                if (def.has_datatype) {
                    error = shape_error("duplicate-datatype");
                    return false;
                }
                if (ot.kind != TermKind::Iri) {
                    error = shape_error("datatype-not-iri");
                    return false;
                }
                def.has_datatype = true;
                def.datatype = o;
            } else if (p == p_class) {
                if (def.has_class) {
                    error = shape_error("duplicate-class");
                    return false;
                }
                if (ot.kind != TermKind::Iri) {
                    error = shape_error("class-not-iri");
                    return false;
                }
                def.has_class = true;
                def.cls = o;
            } else if (p == p_min) {
                if (def.has_min) {
                    error = shape_error("duplicate-minCount");
                    return false;
                }
                if (!parse_cardinality(ot, "minCount", def.min_count, error)) return false;
                def.has_min = true;
            } else if (p == p_max) {
                if (def.has_max) {
                    error = shape_error("duplicate-maxCount");
                    return false;
                }
                if (!parse_cardinality(ot, "maxCount", def.max_count, error)) return false;
                def.has_max = true;
            } else if (p == p_node) {
                if (ot.kind != TermKind::Iri && ot.kind != TermKind::Bnode) {
                    error = shape_error("node-ref-not-shape");
                    return false;
                }
                def.node_refs.push_back(o);
            } else if (p == p_or) {
                if (def.has_or) {
                    error = shape_error("duplicate-or");
                    return false;
                }
                if (ot.kind != TermKind::Iri && ot.kind != TermKind::Bnode) {
                    error = shape_error("or-not-rdf-list");
                    return false;
                }
                std::vector<std::string> members;
                if (!parse_rdf_list(o, shape_graph, members, error)) return false;
                if (members.empty()) {
                    error = shape_error("empty-or-list");
                    return false;
                }
                def.has_or = true;
                def.or_shapes = std::move(members);
            } else if (p == p_property) {
                if (ot.kind != TermKind::Iri && ot.kind != TermKind::Bnode) {
                    error = shape_error("property-ref-not-shape");
                    return false;
                }
                def.property_refs.push_back(o);
            }
        }
        sort_unique(def.target_classes);
        sort_unique(def.target_nodes);
        sort_unique(def.node_refs);
        sort_unique(def.property_refs);

        if (def.explicit_node_type && def.explicit_prop_type) {
            error = shape_error("conflicting-shape-types");
            return false;
        }
        if (def.has_path && def.explicit_node_type) {
            error = shape_error("node-shape-with-path");
            return false;
        }
        if (!def.has_path && def.explicit_prop_type) {
            error = shape_error("property-shape-without-path");
            return false;
        }
        if ((def.has_min || def.has_max) && !def.has_path) {
            error = shape_error("cardinality-without-path");
            return false;
        }
        if (def.has_path && !def.property_refs.empty()) {
            error = shape_error("property-on-property-shape");
            return false;
        }
        if (def.has_min && def.has_max && def.min_count > def.max_count) {
            error = shape_error("minCount-greater-than-maxCount");
            return false;
        }
        if (!def.has_constraint()) {
            error = shape_error("empty-shape:" + node);
            return false;
        }
        out.defs[node] = std::move(def);
    }

    // Resolve shape references and verify their shape kind.
    for (const auto& [node, def] : out.defs) {
        for (const auto& ref : def.node_refs) {
            const auto it = out.defs.find(ref);
            if (it == out.defs.end()) {
                error = shape_error("undefined-node-shape:" + ref);
                return false;
            }
            if (it->second.has_path) {
                error = shape_error("node-ref-is-property-shape:" + ref);
                return false;
            }
        }
        for (const auto& ref : def.or_shapes) {
            const auto it = out.defs.find(ref);
            if (it == out.defs.end()) {
                error = shape_error("undefined-or-shape:" + ref);
                return false;
            }
            if (it->second.has_path) {
                error = shape_error("or-member-is-property-shape:" + ref);
                return false;
            }
        }
        for (const auto& ref : def.property_refs) {
            const auto it = out.defs.find(ref);
            if (it == out.defs.end()) {
                error = shape_error("undefined-property-shape:" + ref);
                return false;
            }
            if (!it->second.has_path) {
                error = shape_error("property-ref-without-path:" + ref);
                return false;
            }
        }
    }

    // Recursive shape graphs are undefined in the subset: reject fail-closed.
    enum class Color : uint8_t { White = 0, Grey = 1, Black = 2 };
    std::map<std::string, Color> color;
    for (const auto& [node, d] : out.defs) {
        (void)d;
        color[node] = Color::White;
    }
    std::function<bool(const std::string&)> dfs = [&](const std::string& node) -> bool {
        color[node] = Color::Grey;
        const ShapeDef& d = out.defs.at(node);
        std::vector<std::string> children;
        children.insert(children.end(), d.node_refs.begin(), d.node_refs.end());
        children.insert(children.end(), d.or_shapes.begin(), d.or_shapes.end());
        children.insert(children.end(), d.property_refs.begin(), d.property_refs.end());
        for (const auto& child : children) {
            if (color[child] == Color::Grey) {
                error = shape_error("recursive-shape:" + child);
                return false;
            }
            if (color[child] == Color::White) {
                if (!dfs(child)) return false;
            }
        }
        color[node] = Color::Black;
        return true;
    };
    for (const auto& [node, c] : color) {
        (void)c;
        if (color[node] == Color::White) {
            if (!dfs(node)) return false;
        }
    }
    return true;
}

class Evaluator {
public:
    Evaluator(const ShapeSet& shapes, const GraphIndex& data)
        : shapes_(shapes), data_(data) {}

    std::vector<ValidationViolation> eval_shape(const std::string& shape_node,
                                                const std::string& focus) const {
        std::vector<ValidationViolation> out;
        const auto it = shapes_.defs.find(shape_node);
        if (it == shapes_.defs.end()) return out;
        const ShapeDef& sh = it->second;

        if (sh.is_property_shape()) {
            const std::vector<std::string> values = data_.objects(focus, sh.path);
            if (sh.has_min && values.size() < sh.min_count) {
                out.push_back(ValidationViolation{
                    shape_node, focus, sh.path, "", "sh:minCount",
                    "minCount " + std::to_string(sh.min_count) +
                        " not satisfied (found " + std::to_string(values.size()) + ")"});
            }
            if (sh.has_max && values.size() > sh.max_count) {
                out.push_back(ValidationViolation{
                    shape_node, focus, sh.path, "", "sh:maxCount",
                    "maxCount " + std::to_string(sh.max_count) +
                        " exceeded (found " + std::to_string(values.size()) + ")"});
            }
            for (const auto& value : values) {
                eval_value(sh, shape_node, focus, value, sh.path, out);
            }
            return out;
        }

        eval_value(sh, shape_node, focus, focus, "", out);
        for (const auto& ref : sh.property_refs) {
            auto sub = eval_shape(ref, focus);
            out.insert(out.end(), sub.begin(), sub.end());
        }
        return out;
    }

private:
    void eval_value(const ShapeDef& sh, const std::string& shape_node,
                    const std::string& focus, const std::string& value,
                    const std::string& path,
                    std::vector<ValidationViolation>& out) const {
        if (sh.has_datatype) {
            const Term vt = parse_term(value);
            bool ok = false;
            std::string msg;
            if (vt.kind != TermKind::Literal) {
                msg = "value is not a literal (required datatype " + sh.datatype + ")";
            } else {
                const std::string actual = "<" + vt.datatype + ">";
                if (actual != sh.datatype) {
                    msg = "datatype " + actual + " does not match required " + sh.datatype;
                } else if (!lexical_valid(vt.datatype, vt.lex)) {
                    msg = "literal lexical form \"" + vt.lex +
                          "\" is not valid for datatype " + sh.datatype;
                } else {
                    ok = true;
                }
            }
            if (!ok) {
                out.push_back(ValidationViolation{
                    shape_node, focus, path, value, "sh:datatype", std::move(msg)});
            }
        }

        if (sh.has_class) {
            const Term vt = parse_term(value);
            const bool ok =
                (vt.kind == TermKind::Iri || vt.kind == TermKind::Bnode) &&
                has_type(data_, value, sh.cls);
            if (!ok) {
                out.push_back(ValidationViolation{
                    shape_node, focus, path, value, "sh:class",
                    "value is not a SHACL instance of " + sh.cls});
            }
        }

        for (const auto& ref : sh.node_refs) {
            if (!eval_shape(ref, value).empty()) {
                out.push_back(ValidationViolation{
                    shape_node, focus, path, value, "sh:node",
                    "value does not conform to node shape " + ref});
            }
        }

        if (sh.has_or) {
            bool passes = false;
            for (const auto& member : sh.or_shapes) {
                if (eval_shape(member, value).empty()) {
                    passes = true;
                    break;
                }
            }
            if (!passes) {
                std::string members;
                for (size_t i = 0; i < sh.or_shapes.size(); ++i) {
                    if (i != 0) members += ", ";
                    members += sh.or_shapes[i];
                }
                out.push_back(ValidationViolation{
                    shape_node, focus, path, value, "sh:or",
                    "value does not conform to any sh:or member (" + members + ")"});
            }
        }
    }

    const ShapeSet& shapes_;
    const GraphIndex& data_;
};

} // namespace

ValidationReport validate(const std::vector<rdf::Triple>& data,
                          const std::vector<rdf::Triple>& shapes) {
    ValidationReport report;

    // Shape graph is parsed and closed first; malformed shapes fail closed and
    // never validate data (a malformed shape must not silently pass).
    ShapeSet shape_set;
    std::string shape_err;
    if (!parse_shapes(shapes, shape_set, shape_err)) {
        report.ok = false;
        report.conforms = false;
        report.error = shape_err;
        seal_validation_report(report, data, shapes);
        return report;
    }

    // Validate data graph term syntax (fail closed on malformed terms).
    for (const auto& t : data) {
        const Term st = parse_term(t.s);
        const Term pt = parse_term(t.p);
        const Term ot = parse_term(t.o);
        if ((st.kind != TermKind::Iri && st.kind != TermKind::Bnode) ||
            pt.kind != TermKind::Iri || ot.kind == TermKind::Invalid) {
            report.ok = false;
            report.conforms = false;
            report.error = "NODATA:shacl-data:malformed-term";
            seal_validation_report(report, data, shapes);
            return report;
        }
    }

    const GraphIndex data_graph = GraphIndex::from_triples(data);
    const Evaluator eval(shape_set, data_graph);

    std::set<std::string> focus_nodes;
    for (const auto& [node, sh] : shape_set.defs) {
        (void)node;
        std::set<std::string> targets;
        for (const auto& cls : sh.target_classes) {
            for (const auto& [subject, pairs] : data_graph.spo) {
                (void)pairs;
                if (has_type(data_graph, subject, cls)) targets.insert(subject);
            }
        }
        for (const auto& t : sh.target_nodes) targets.insert(t);
        for (const auto& focus : targets) {
            focus_nodes.insert(focus);
            auto violations = eval.eval_shape(node, focus);
            report.violations.insert(report.violations.end(),
                                     violations.begin(), violations.end());
        }
    }

    std::sort(report.violations.begin(), report.violations.end(),
              [](const ValidationViolation& a, const ValidationViolation& b) {
                  return std::tie(a.focus_node, a.shape, a.path, a.component, a.value,
                                  a.message) <
                         std::tie(b.focus_node, b.shape, b.path, b.component, b.value,
                                  b.message);
              });
    report.violations.erase(
        std::unique(report.violations.begin(), report.violations.end()),
        report.violations.end());

    report.shapes_checked = shape_set.defs.size();
    report.focus_nodes_checked = focus_nodes.size();
    report.ok = true;
    report.conforms = report.violations.empty();
    seal_validation_report(report, data, shapes);
    return report;
}

ValidationReport validate(const std::vector<rdf::Quad>& data,
                          const std::vector<rdf::Triple>& shapes) {
    std::vector<rdf::Triple> triples;
    triples.reserve(data.size());
    for (const auto& q : data) triples.push_back(q.t);
    return validate(triples, shapes);
}

ValidationReport validate(const std::vector<rdf::Quad>& data,
                          const std::vector<rdf::Quad>& shapes) {
    std::vector<rdf::Triple> shape_triples;
    shape_triples.reserve(shapes.size());
    for (const auto& q : shapes) shape_triples.push_back(q.t);
    return validate(data, shape_triples);
}

} // namespace cyber::shacl
