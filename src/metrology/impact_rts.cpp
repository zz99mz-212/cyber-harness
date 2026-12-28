#include "cyber/impact_rts.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>

namespace cyber::metrology {
namespace {

using arch::Edge;
using arch::EdgeKind;
using arch::MacroArchGraph;
using arch::Node;

bool is_source_ext(std::string_view ext) {
    return ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c" || ext == ".c++";
}

bool is_header_ext(std::string_view ext) {
    return ext == ".hpp" || ext == ".h" || ext == ".hh" || ext == ".hxx" || ext == ".ipp" ||
           ext == ".inc" || ext == ".inl";
}

std::string extension_of(std::string_view path) {
    const std::size_t slash = path.find_last_of('/');
    const std::size_t dot = path.find_last_of('.');
    if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) {
        return {};
    }
    std::string ext(path.substr(dot));
    for (char& c : ext) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return ext;
}

bool is_source_unit(std::string_view p) { return is_source_ext(extension_of(p)); }
bool is_header_unit(std::string_view p) { return is_header_ext(extension_of(p)); }
bool is_compilable_unit(std::string_view p) { return is_source_unit(p) || is_header_unit(p); }

std::string basename_of(std::string_view p) {
    const std::size_t slash = p.find_last_of('/');
    return std::string(slash == std::string_view::npos ? p : p.substr(slash + 1));
}

/* A test identity by file convention: tests/... or a test_* translation unit.
 * `build/test_foo.o` is recognized through its object name. */
bool is_test_path(std::string_view p) {
    const std::string base = basename_of(p);
    const std::string ext = extension_of(p);
    if (!is_source_ext(ext) && ext != ".o") {
        return false;
    }
    if (base.rfind("test_", 0) == 0) {
        return true;
    }
    return p.find("tests/") != std::string_view::npos;
}

bool is_test_object(std::string_view p) {
    return extension_of(p) == ".o" && basename_of(p).rfind("test_", 0) == 0;
}

bool looks_like_path(std::string_view s) {
    return s.find('/') != std::string_view::npos || !extension_of(s).empty();
}

/* Over-approximation is safe, under-approximation is a false negative, so the
 * closure follows every semantic edge except the two that express conflict /
 * replacement instead of dependency. */
bool is_dependency_edge(EdgeKind kind) {
    switch (kind) {
        case EdgeKind::Contradicts:
        case EdgeKind::Supersedes:
            return false;
        default:
            return true;
    }
}

std::string mag_node_key(const Node& n) {
    for (const char* attr : {"rel_path", "path", "file", "source_path"}) {
        const auto it = n.attrs.find(attr);
        if (it != n.attrs.end() && !it->second.empty()) {
            return normalize_path(it->second);
        }
    }
    if (looks_like_path(n.id)) {
        return normalize_path(n.id);
    }
    return n.id;
}

/* Exact identity, or a path-component suffix match when exactly one side is
 * absolute (the build may record an absolute path while the MAG is
 * repo-relative). A bare filename never suffix-matches. */
bool path_match(std::string_view a, std::string_view b) {
    if (a == b) {
        return true;
    }
    if (a.empty() || b.empty()) {
        return false;
    }
    const bool a_abs = a.front() == '/';
    const bool b_abs = b.front() == '/';
    if (a_abs == b_abs) {
        return false;
    }
    std::string_view abs = a_abs ? a : b;
    std::string_view rel = a_abs ? b : a;
    if (rel.find('/') == std::string_view::npos) {
        return false;
    }
    if (abs.size() <= rel.size() || abs[abs.size() - rel.size() - 1] != '/') {
        return false;
    }
    return abs.substr(abs.size() - rel.size()) == rel;
}

void json_escape(std::ostringstream& out, std::string_view s) {
    out << '"';
    for (const char c : s) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    out << "\\u00" << hex[(c >> 4) & 0xF] << hex[c & 0xF];
                } else {
                    out << c;
                }
        }
    }
    out << '"';
}

void json_str_array(std::ostringstream& out, const std::vector<std::string>& values) {
    out << '[';
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out << ',';
        json_escape(out, values[i]);
    }
    out << ']';
}

} // namespace

/* ============================================================================
 * Path normalization
 * ========================================================================== */

std::string normalize_path(std::string_view path) {
    std::string s(path);
    /* file:///abs/path or file://host/abs/path -> /abs/path */
    constexpr std::string_view kFileScheme = "file://";
    if (s.rfind(kFileScheme, 0) == 0) {
        s.erase(0, kFileScheme.size());
        if (!s.empty() && s.front() != '/') {
            const std::size_t slash = s.find('/');
            s = slash == std::string::npos ? std::string() : s.substr(slash);
        }
    }
    std::replace(s.begin(), s.end(), '\\', '/');
    while (s.rfind("./", 0) == 0) {
        s.erase(0, 2);
    }
    while (!s.empty() && s.back() == '/') {
        s.pop_back();
    }
    if (s.empty()) {
        return s;
    }
    return std::filesystem::path(s).lexically_normal().generic_string();
}

/* ============================================================================
 * GCC -MMD parsing
 * ========================================================================== */

namespace {

std::vector<std::string> dep_tokens(std::string_view s) {
    std::vector<std::string> out;
    std::string cur;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\\' && i + 1 < s.size()) {
            /* GCC escapes a space, '#', ':' or '\' with a backslash. */
            cur.push_back(s[++i]);
        } else if (c == '$' && i + 1 < s.size() && s[i + 1] == '$') {
            cur.push_back('$');
            ++i;
        } else if (c == ' ' || c == '\t' || c == '\r') {
            if (!cur.empty()) {
                out.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) {
        out.push_back(std::move(cur));
    }
    return out;
}

std::size_t find_rule_colon(std::string_view line) {
    bool escaped = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == ':' && (i + 1 == line.size() || line[i + 1] == ' ' || line[i + 1] == '\t')) {
            return i;
        }
    }
    return std::string_view::npos;
}

} // namespace

std::vector<DepRule> parse_dependency_text_all(std::string_view text) {
    /* Splice `\`-newline continuations into one logical line. */
    std::string spliced;
    spliced.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '\\' && i + 1 < text.size() && (text[i + 1] == '\n' || text[i + 1] == '\r')) {
            ++i;
            if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') {
                ++i;
            }
            spliced.push_back(' ');
            continue;
        }
        spliced.push_back(c);
    }

    std::vector<DepRule> rules;
    std::size_t begin = 0;
    while (begin <= spliced.size()) {
        std::size_t end = spliced.find('\n', begin);
        if (end == std::string::npos) end = spliced.size();
        const std::string_view line(spliced.data() + begin, end - begin);
        begin = end + 1;

        const std::size_t colon = find_rule_colon(line);
        if (colon == std::string_view::npos) {
            continue;
        }
        const std::vector<std::string> targets = dep_tokens(line.substr(0, colon));
        const std::vector<std::string> prereqs = dep_tokens(line.substr(colon + 1));
        /* `-MP` emits `header:` with no prerequisites; it carries no edges. */
        if (targets.empty() || prereqs.empty()) {
            continue;
        }
        /* A multi-target rule (rare) keeps its first target; the dependency
         * set is identical for every target. */
        DepRule rule;
        rule.object = normalize_path(targets.front());
        rule.prerequisites.reserve(prereqs.size());
        for (const std::string& p : prereqs) {
            rule.prerequisites.push_back(normalize_path(p));
        }
        rules.push_back(std::move(rule));
    }
    return rules;
}

DepRule parse_dependency_text(std::string_view text) {
    std::vector<DepRule> rules = parse_dependency_text_all(text);
    if (rules.empty()) {
        return {};
    }
    return std::move(rules.front());
}

std::vector<DepRule> parse_dependency_files(const std::vector<std::filesystem::path>& paths,
                                           std::vector<std::string>* nodata) {
    std::vector<DepRule> out;
    for (const std::filesystem::path& path : paths) {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            if (nodata != nullptr) {
                nodata->push_back("NODATA:d-file-unreadable:" + path.generic_string());
            }
            continue;
        }
        std::ostringstream buf;
        buf << in.rdbuf();
        std::vector<DepRule> rules = parse_dependency_text_all(buf.str());
        if (rules.empty()) {
            if (nodata != nullptr) {
                nodata->push_back("NODATA:d-file-empty-or-malformed:" + path.generic_string());
            }
            continue;
        }
        out.insert(out.end(), std::make_move_iterator(rules.begin()),
                   std::make_move_iterator(rules.end()));
    }
    return out;
}

/* ============================================================================
 * Impact radius
 * ========================================================================== */

RtsSelection compute_impact_radius(const MacroArchGraph& mag,
                                   const std::vector<LspImpactEdge>& lsp_edges,
                                   const std::vector<DepRule>& dep_rules,
                                   const std::vector<std::string>& changed_files,
                                   const RtsOptions& options) {
    RtsSelection out;

    std::set<std::string> changed;
    for (const std::string& c : changed_files) {
        const std::string n = normalize_path(c);
        if (!n.empty()) changed.insert(n);
    }
    out.changed_files.assign(changed.begin(), changed.end());
    if (changed.empty()) {
        out.nodata.push_back("NODATA:no-changed-files");
        return out;
    }

    /* ---- Build the forward dependency graph (from depends on to). ---- */
    std::map<std::string, std::set<std::string>> fwd;
    auto touch = [&fwd](const std::string& n) { fwd.try_emplace(n); };
    auto add_edge = [&fwd](const std::string& from, const std::string& to) {
        if (from.empty() || to.empty() || from == to) return;
        fwd[from].insert(to);
        fwd.try_emplace(to);
    };

    std::set<std::string> test_ids;
    std::map<std::string, std::string> node_key;
    for (const Node* n : mag.nodes()) {
        node_key[n->id] = mag_node_key(*n);
        touch(node_key[n->id]);
        if (n->kind == arch::NodeKind::Test) {
            test_ids.insert(node_key[n->id]);
        }
    }
    for (const Edge* e : mag.edges()) {
        const auto from = node_key.find(e->from);
        const auto to = node_key.find(e->to);
        if (from == node_key.end() || to == node_key.end()) continue;
        if (is_dependency_edge(e->kind)) {
            add_edge(from->second, to->second);
        } else {
            touch(from->second);
            touch(to->second);
        }
    }

    for (const LspImpactEdge& e : lsp_edges) {
        const std::string from = normalize_path(e.from);
        const std::string to = normalize_path(e.to);
        touch(from);
        touch(to);
        add_edge(from, to);
    }

    for (const DepRule& rule : dep_rules) {
        const std::string obj = normalize_path(rule.object);
        if (obj.empty()) continue;
        std::vector<std::string> prereqs;
        prereqs.reserve(rule.prerequisites.size());
        for (const std::string& p : rule.prerequisites) {
            const std::string n = normalize_path(p);
            if (!n.empty()) prereqs.push_back(n);
        }
        if (prereqs.empty()) continue;

        std::string primary;
        for (const std::string& p : prereqs) {
            if (is_source_unit(p)) {
                primary = p;
                break;
            }
        }
        if (primary.empty()) primary = obj;
        touch(obj);
        touch(primary);
        for (const std::string& p : prereqs) {
            add_edge(primary, p); // the TU depends on every prerequisite
        }
        add_edge(obj, primary); // the object depends on its TU

        if (is_test_path(primary) || is_test_object(obj)) {
            test_ids.insert(primary);
        }
    }

    /* Test identities also come from the graph itself (a test TU that only
     * appears as a prerequisite, or a MAG Test node with a path). */
    for (const auto& [node, deps] : fwd) {
        (void)deps;
        if (is_test_path(node)) test_ids.insert(node);
    }

    /* ---- Reverse adjacency. ---- */
    std::map<std::string, std::set<std::string>> rev;
    for (const auto& [from, tos] : fwd) {
        for (const std::string& to : tos) {
            rev[to].insert(from);
        }
    }

    out.graph_nodes = fwd.size();
    std::uint64_t edge_count = 0;
    for (const auto& [from, tos] : fwd) {
        (void)from;
        edge_count += tos.size();
    }
    out.graph_edges = edge_count;

    const bool no_sources = mag.empty() && lsp_edges.empty() && dep_rules.empty();
    if (no_sources) {
        out.nodata.push_back("NODATA:no-impact-sources");
    }

    /* ---- Seed the closure: match each changed path onto graph keys. ---- */
    std::set<std::string> impacted;
    std::vector<std::string> queue;
    std::vector<std::string> unknown;
    std::set<std::string> all_keys;
    for (const auto& [from, tos] : fwd) {
        all_keys.insert(from);
        all_keys.insert(tos.begin(), tos.end());
    }

    auto push = [&impacted, &queue](const std::string& key) {
        if (impacted.insert(key).second) queue.push_back(key);
    };

    for (const std::string& c : changed) {
        bool matched = false;
        for (const std::string& key : all_keys) {
            if (path_match(c, key)) {
                push(key);
                matched = true;
            }
        }
        /* A changed test file is its own root even when it has no edge yet. */
        if (!matched && test_ids.count(c) != 0) {
            push(c);
            matched = true;
        }
        if (!matched) {
            unknown.push_back(c);
        }
    }

    for (std::size_t i = 0; i < queue.size(); ++i) {
        const std::string key = queue[i];
        const auto it = rev.find(key);
        if (it == rev.end()) continue;
        for (const std::string& dependent : it->second) {
            push(dependent);
        }
    }

    out.impacted_files.assign(impacted.begin(), impacted.end());

    /* ---- Tier-1 escape audit: impacted units with no provable owner. ---- */
    auto forward_closure = [&fwd](const std::string& root) {
        std::set<std::string> seen;
        std::vector<std::string> q{root};
        seen.insert(root);
        for (std::size_t i = 0; i < q.size(); ++i) {
            const auto it = fwd.find(q[i]);
            if (it == fwd.end()) continue;
            for (const std::string& dep : it->second) {
                if (seen.insert(dep).second) q.push_back(dep);
            }
        }
        return seen;
    };

    std::map<std::string, std::set<std::string>> test_cover;
    for (const std::string& t : test_ids) {
        test_cover[t] = forward_closure(t);
    }

    auto record_escape = [&out, &options](const std::string& detail) {
        ++out.rts_escape;
        if (out.escape_details.size() < options.max_escape_details) {
            out.escape_details.push_back(detail);
        }
    };

    for (const std::string& u : unknown) {
        const bool known_as_test = test_ids.count(u) != 0;
        if (!known_as_test) {
            record_escape("RTS_ESCAPE:" + u + ":unknown-to-graph");
        }
    }

    std::set<std::string> audited;
    for (const std::string& f : impacted) {
        if (test_ids.count(f) != 0 || is_test_path(f)) continue;
        if (!is_compilable_unit(f)) continue;
        if (!options.audit_headers && is_header_unit(f)) continue;
        bool owned = false;
        for (const auto& [test, cover] : test_cover) {
            (void)test;
            if (cover.count(f) != 0) {
                owned = true;
                break;
            }
        }
        if (!owned && audited.insert(f).second) {
            record_escape("RTS_ESCAPE:" + f + ":no-owning-test");
        }
    }

    /* ---- Project onto the test set. ---- */
    std::vector<std::string> tests(test_ids.begin(), test_ids.end());
    std::sort(tests.begin(), tests.end());
    for (const std::string& t : tests) {
        if (impacted.count(t) != 0) {
            out.selected_tests.push_back(t);
        } else {
            out.unselected_tests.push_back(t);
        }
    }

    if (options.conservative_on_unknown && !unknown.empty()) {
        out.tier0_fallback = true;
        out.selected_tests = tests;
        out.unselected_tests.clear();
    }

    if (out.selected_tests.empty() && !tests.empty() && out.rts_escape == 0) {
        out.nodata.push_back("NODATA:no-impacted-tests");
    }
    return out;
}

/* ============================================================================
 * Serialization
 * ========================================================================== */

std::string RtsSelection::to_json() const {
    std::ostringstream out;
    out << '{';
    out << "\"changed_files\":";
    json_str_array(out, changed_files);
    out << ",\"escape_details\":";
    json_str_array(out, escape_details);
    out << ",\"graph_edges\":" << graph_edges;
    out << ",\"graph_nodes\":" << graph_nodes;
    out << ",\"impacted_files\":";
    json_str_array(out, impacted_files);
    out << ",\"nodata\":";
    json_str_array(out, nodata);
    out << ",\"rts_escape\":" << rts_escape;
    out << ",\"selected_tests\":";
    json_str_array(out, selected_tests);
    out << ",\"tier0_fallback\":" << (tier0_fallback ? "true" : "false");
    out << ",\"unselected_tests\":";
    json_str_array(out, unselected_tests);
    out << '}';
    return out.str();
}

} // namespace cyber::metrology
