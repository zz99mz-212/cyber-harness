#include "cyber/plan_ingestor.hpp"

#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::arch {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view kNodataPlans = "NODATA:plans-unavailable";
constexpr std::string_view kNodataNoFiles = "NODATA:no-plan-files";
constexpr std::string_view kNodataRegistry = "NODATA:capability-registry-unavailable";
constexpr std::string_view kNodataMalformed = "NODATA:capability-registry-malformed";
constexpr std::string_view kNodataPlane = "NODATA:plane-unknown";
constexpr std::string_view kNoReceipt = "NODATA:no-receipt";

void set_err(std::string* err, std::string msg) {
    if (err != nullptr) *err = std::move(msg);
}

void publish(PlanIngestStats* stats, const PlanIngestStats& local) {
    if (stats != nullptr) *stats = local;
}

bool read_file(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string line;
    out.clear();
    while (std::getline(in, line)) {
        out += line;
        out.push_back('\n');
    }
    return in.eof() || in.good();
}

bool is_token_char(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_' || c == '-';
}

bool has_lower(char c) { return c >= 'a' && c <= 'z'; }

bool req_token_valid(std::string_view tok) {
    // REQ-<...>, at least one digit, no lowercase placeholders (REQ-xx,
    // REQ-family) and no filename fragments (REQ-REGISTER-...).
    if (tok.size() <= 4 || tok.rfind("REQ-", 0) != 0) return false;
    if (tok.back() == '-' || tok.back() == '_') return false;
    bool digit = false;
    for (char c : tok) {
        if (has_lower(c)) return false;
        if (c >= '0' && c <= '9') digit = true;
    }
    return digit;
}

bool cw_token_valid(std::string_view tok) {
    // CW_<...>: reject the bare `CW_` and prefix wildcards such as `CW_A02_`.
    return tok.size() > 3 && tok.back() != '_';
}

bool kg_token_valid(std::string_view tok) {
    // KG-<...> kill-gates (KG-07-CAL, KG-A01-1, KG-03-R2-1). Reject the bare
    // `KG-`, trailing separators and lowercase placeholders (`KG-nn`, `KG-xx`).
    if (tok.size() <= 3 || tok.rfind("KG-", 0) != 0) return false;
    if (tok.back() == '-' || tok.back() == '_') return false;
    bool digit = false;
    for (char c : tok) {
        if (has_lower(c)) return false;
        if (c >= '0' && c <= '9') digit = true;
    }
    return digit;
}

// Tokens are returned in first-seen order, de-duplicated within one line.
std::vector<std::string> scan_tokens(std::string_view line, std::string_view prefix,
                                    bool (*valid)(std::string_view)) {
    std::vector<std::string> out;
    std::set<std::string, std::less<>> seen;
    std::size_t i = 0;
    while (i < line.size()) {
        const std::size_t hit = line.find(prefix, i);
        if (hit == std::string_view::npos) break;
        std::size_t j = hit + prefix.size();
        while (j < line.size() && is_token_char(line[j])) ++j;
        const std::string_view tok = line.substr(hit, j - hit);
        if (valid(tok) && seen.insert(std::string(tok)).second) out.emplace_back(tok);
        i = j > hit ? j : hit + 1;
    }
    return out;
}

std::string trim(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return std::string(s.substr(b, e - b));
}

std::string strip_markup(std::string s) {
    const auto cut = [&s](char c) {
        s.erase(std::remove(s.begin(), s.end(), c), s.end());
    };
    cut('`');
    cut('*');
    return trim(s);
}

std::string plan_key(std::string_view basename) {
    std::size_t i = 0;
    while (i < basename.size() && basename[i] >= '0' && basename[i] <= '9') ++i;
    if (i >= 2 && i < basename.size() && basename[i] == '-') {
        return std::string(basename.substr(0, 2));
    }
    return "master";
}

std::string title_of(const std::string& text, std::string_view fallback) {
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line(text.data() + pos,
                                    (nl == std::string::npos ? text.size() : nl) - pos);
        if (line.rfind("# ", 0) == 0) return trim(line.substr(2));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return std::string(fallback);
}

/* A crosswalk plane cell may read `L5` or `L3 (judged by L5)`; the primary
 * plane is the first `L<n>` token with n in 0..10. Anything else is a typed
 * absence, never an empty string that could pass for "no plane needed". */
std::string parse_plane(std::string_view raw) {
    const std::string s = trim(raw);
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] != 'L') continue;
        if (i + 1 >= s.size() || s[i + 1] < '0' || s[i + 1] > '9') continue;
        std::size_t j = i + 1;
        unsigned n = 0;
        while (j < s.size() && s[j] >= '0' && s[j] <= '9' && n <= 1000) {
            n = n * 10 + static_cast<unsigned>(s[j] - '0');
            ++j;
        }
        if (n <= 10) return "L" + std::to_string(n);
        return std::string(kNodataPlane);
    }
    return std::string(kNodataPlane);
}

/* The master declares itself the root of the plan set (master §0). Record the
 * declaration on the root Plan node; never infer a plane from it. */
bool declares_root(const std::string& text) {
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        const std::string_view line(text.data() + pos,
                                    (nl == std::string::npos ? text.size() : nl) - pos);
        if (line.find("root of the plan set") != std::string_view::npos) return true;
        if (line.find("The Master Is the Root") != std::string_view::npos) return true;
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return false;
}

std::string slugify(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool dash = false;
    for (char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0) {
            out.push_back(static_cast<char>(std::tolower(u)));
            dash = false;
        } else if (!out.empty() && !dash) {
            out.push_back('-');
            dash = true;
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? std::string("section") : out;
}

/* A plan key namespaces every id a document produces (plan:<key>,
 * req:<key>:<REQ>, inv:<key>:<CW>, sec:<key>:<ordinal>). The two-digit prefix
 * is unique for most of the corpus, but two documents can share it - e.g.
 * plans/29-inventive-self-architecture.md and
 * plans/plans/29-DISCOVERY-LOOP-AND-AUTONOMOUS-RND.md. A shared key silently
 * loses the second document's Plan node and every section whose ordinal was
 * already taken. Assign one key per file instead: the first file in sorted
 * order keeps the plain key, later collisions get a deterministic suffix
 * taken from the filename, so previously ingested documents keep their ids. */
std::string unique_plan_key(std::string_view basename,
                            std::set<std::string, std::less<>>& used) {
    const std::string base = plan_key(basename);
    if (used.insert(base).second) return base;
    std::string stem(basename);
    const std::size_t dot = stem.rfind('.');
    if (dot != std::string::npos) stem.resize(dot);
    if (stem.size() >= 3 && stem[2] == '-') stem.erase(0, 3);
    const std::string suffix = slugify(stem);
    std::string candidate = base + "-" + suffix;
    for (unsigned n = 2; !used.insert(candidate).second; ++n) {
        candidate = base + "-" + suffix + "-" + std::to_string(n);
    }
    return candidate;
}

/* ---------------------------------------------------------------------------
 * Code-identifier classification for prose plans.
 *
 * Only backticked spans are considered, and only shapes with an unambiguous
 * code reading become nodes. Prose words (a backticked English phrase, a
 * NODATA token, a URL) are deliberately not classified: a false node is worse
 * than an honest absence. The rules are:
 *
 *   name()           -> Function            a::b / a::B  -> Namespace | Function | Class
 *   path or *.ext    -> Module              FOO_BAR      -> Macro
 *   PascalCase       -> Class               camelCase    -> Field
 *   snake_case       -> Function            a.b.c        -> ConfigKey
 *   --flag / K=V     -> ConfigKey           /route/path  -> Route
 *
 * Table nodes come from the workspace index (`sql_table`), not from prose.
 * ------------------------------------------------------------------------- */
struct CodeRef {
    NodeKind kind = NodeKind::Symbol;
    std::string name;
};

bool is_ident_char(char c) {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

bool has_ext(std::string_view s) {
    static constexpr std::string_view kExts[] = {
        ".cpp", ".cc", ".c",  ".hpp", ".h",  ".cs",  ".py", ".md", ".sql",
        ".toml", ".json", ".axaml", ".xml", ".sh", ".cmake", ".db", ".txt"};
    for (std::string_view e : kExts) {
        if (s.size() > e.size() && s.substr(s.size() - e.size()) == e) return true;
    }
    return false;
}

bool all_lower_snake(std::string_view s) {
    bool underscore = false;
    for (char c : s) {
        if (c == '_') { underscore = true; continue; }
        if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')) return false;
    }
    return underscore && s.front() != '_';
}

bool classify_code(std::string_view raw, CodeRef& out) {
    std::string s = trim(raw);
    if (s.empty() || s.size() > 96) return false;
    if (s.front() == '"' || s.front() == '\'') return false;
    if (s.rfind("NODATA:", 0) == 0 || s.rfind("http", 0) == 0) return false;
    if (s.rfind("REQ-", 0) == 0 || s.rfind("CW_", 0) == 0 || s.rfind("KG-", 0) == 0) return false;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) return false;
    }

    // name() -> Function
    if (s.size() > 2 && s.compare(s.size() - 2, 2, "()") == 0) {
        out = CodeRef{NodeKind::Function, s.substr(0, s.size() - 2)};
        return true;
    }
    // --flag / KEY=value -> ConfigKey
    if (s.rfind("--", 0) == 0) { out = CodeRef{NodeKind::ConfigKey, s}; return true; }
    if (s.find('=') != std::string::npos) {
        out = CodeRef{NodeKind::ConfigKey, s.substr(0, s.find('='))};
        return true;
    }
    // /route/path -> Route
    if (s.front() == '/' && s.size() > 1) { out = CodeRef{NodeKind::Route, s}; return true; }
    // qualified name a::b: all-lowercase -> Namespace; PascalCase tail -> Class
    if (s.find("::") != std::string::npos) {
        bool all_lower = true;
        for (char c : s) {
            if (c >= 'A' && c <= 'Z') { all_lower = false; break; }
        }
        if (all_lower) { out = CodeRef{NodeKind::Namespace, s}; return true; }
        const std::size_t at = s.rfind("::");
        const std::string last = s.substr(at + 2);
        const bool type_like = !last.empty() && last.front() >= 'A' && last.front() <= 'Z';
        out = CodeRef{type_like ? NodeKind::Class : NodeKind::Function, s};
        return true;
    }
    // file paths and modules
    if (s.find('/') != std::string::npos || has_ext(s)) {
        out = CodeRef{NodeKind::Module, s};
        return true;
    }
    // dotted config key a.b.c (no extension)
    if (s.find('.') != std::string::npos && s.find('.') != s.size() - 1) {
        out = CodeRef{NodeKind::ConfigKey, s};
        return true;
    }
    bool upper = true, lower = false, digit = false;
    for (char c : s) {
        if (c >= 'a' && c <= 'z') { upper = false; lower = true; }
        else if (c >= '0' && c <= '9') digit = true;
        else if (c >= 'A' && c <= 'Z') { /* still upper */ }
        else if (c != '_') { upper = false; }
    }
    if (upper && !lower && digit == false && s.find('_') != std::string::npos) {
        out = CodeRef{NodeKind::Macro, s};
        return true;
    }
    if (!s.empty() && s.front() >= 'A' && s.front() <= 'Z' && s.find('_') == std::string::npos) {
        out = CodeRef{NodeKind::Class, s};
        return true;
    }
    if (all_lower_snake(s)) {
        out = CodeRef{NodeKind::Function, s};
        return true;
    }
    // camelCase -> Field (requires an uppercase letter; a bare lowercase word
    // is prose, not a code identifier).
    bool camel = !s.empty() && s.front() >= 'a' && s.front() <= 'z';
    bool camel_upper = false;
    for (char c : s) {
        if (c >= 'A' && c <= 'Z') camel_upper = true;
        if (!is_ident_char(c)) { camel = false; break; }
    }
    if (camel && camel_upper) { out = CodeRef{NodeKind::Field, s}; return true; }
    return false;
}

std::string kind_slug(NodeKind k) {
    const std::string name = node_kind_name(k);
    std::string out;
    out.reserve(name.size() + 4);
    for (std::size_t i = 0; i < name.size(); ++i) {
        const char c = name[i];
        if (c >= 'A' && c <= 'Z') {
            if (i != 0) out.push_back('-');
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        lines.push_back(text.substr(pos, (nl == std::string::npos ? text.size() : nl) - pos));
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return lines;
}

// Inline-code spans: the text between matched backticks on one line.
std::vector<std::string_view> backtick_spans(std::string_view line) {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        const std::size_t open = line.find('`', i);
        if (open == std::string_view::npos) break;
        const std::size_t close = line.find('`', open + 1);
        if (close == std::string_view::npos) break;
        out.push_back(line.substr(open + 1, close - open - 1));
        i = close + 1;
    }
    return out;
}

// Crosswalk rows in the master look like:
//   | `07-METROLOGY-....md` | L5 | ... |
// The first cell names a plan file, the second its master plane.
void parse_crosswalk(const std::string& text,
                     std::map<std::string, std::string, std::less<>>& plane_by_file) {
    for (std::string_view line : split_lines(text)) {
        if (line.empty() || line.front() != '|') continue;
        std::vector<std::string_view> cells;
        std::size_t start = 1;
        for (std::size_t i = 1; i < line.size(); ++i) {
            if (line[i] == '|') {
                cells.push_back(line.substr(start, i - start));
                start = i + 1;
            }
        }
        if (cells.size() < 2) continue;
        const std::string first = strip_markup(std::string(cells[0]));
        if (first.find(".md") == std::string::npos) continue;
        const std::size_t slash = first.find_last_of('/');
        const std::string base = slash == std::string::npos ? first : first.substr(slash + 1);
        const std::string plane = parse_plane(cells[1]);
        if (base.empty()) continue;
        plane_by_file.emplace(base, plane);
    }
}

Node make_node(std::string id, std::string name, NodeKind kind, const std::string& plane,
               const std::string& plan, std::string reason) {
    Node n;
    n.id = std::move(id);
    n.name = std::move(name);
    n.kind = kind;
    n.evidence = EvidenceState::NoData;
    n.master_plane = plane;
    n.owning_plan = plan;
    n.evidence_reason = std::move(reason);
    return n;
}

/* --- flat JSON object of strings (capability registry) ------------------- */

struct JsonCursor {
    std::string_view in;
    std::size_t pos = 0;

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

    bool parse_string(std::string& out) {
        ws();
        if (pos >= in.size() || in[pos] != '"') return false;
        ++pos;
        out.clear();
        while (pos < in.size()) {
            const char c = in[pos++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (pos >= in.size()) return false;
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
                default: return false;
            }
        }
        return false;
    }
};

bool parse_registry(std::string_view json,
                    std::map<std::string, std::string, std::less<>>& out,
                    std::string& err) {
    JsonCursor c{json, 0};
    if (!c.eat('{')) { err = "capability-registry:expected-object"; return false; }
    if (c.eat('}')) {
        c.ws();
        if (c.pos != json.size()) { err = "capability-registry:trailing-data"; return false; }
        return true;
    }
    for (;;) {
        std::string key;
        std::string value;
        if (!c.parse_string(key)) { err = "capability-registry:expected-key"; return false; }
        if (!c.eat(':')) { err = "capability-registry:expected-colon"; return false; }
        if (!c.parse_string(value)) { err = "capability-registry:non-string-value:" + key; return false; }
        if (!out.emplace(std::move(key), std::move(value)).second) {
            err = "capability-registry:duplicate-key";
            return false;
        }
        if (c.eat(',')) continue;
        if (!c.eat('}')) { err = "capability-registry:expected-close"; return false; }
        break;
    }
    c.ws();
    if (c.pos != json.size()) { err = "capability-registry:trailing-data"; return false; }
    return true;
}

bool parse_registry_state(const std::string& raw, EvidenceState& ev, std::string& reason) {
    if (raw == "Observed")  { ev = EvidenceState::Observed;  reason.clear(); return true; }
    if (raw == "Reachable") { ev = EvidenceState::Reachable; reason.clear(); return true; }
    if (raw == "Target")    { ev = EvidenceState::Target;    reason.clear(); return true; }
    if (raw == "NoData")    { ev = EvidenceState::NoData;    reason = "NODATA:registry"; return true; }
    if (raw.rfind("NoData:", 0) == 0) {
        ev = EvidenceState::NoData;
        reason = "NODATA:" + raw.substr(7);
        return true;
    }
    if (raw.rfind("NODATA:", 0) == 0) {
        ev = EvidenceState::NoData;
        reason = raw;
        return true;
    }
    return false;
}

// Replace an existing node in place (the MAG has no mutator) while preserving
// every other node and edge. Deterministic because the graph serializes sorted.
bool replace_node(MacroArchGraph& graph, Node replacement) {
    const std::string id = replacement.id;
    std::vector<Node> nodes;
    nodes.reserve(graph.node_count());
    for (const Node* n : graph.nodes()) {
        nodes.push_back(n->id == id ? replacement : *n);
    }
    std::vector<Edge> edges;
    edges.reserve(graph.edge_count());
    for (const Edge* e : graph.edges()) edges.push_back(*e);

    MacroArchGraph rebuilt;
    for (Node& n : nodes) {
        if (!rebuilt.add_node(std::move(n))) return false;
    }
    for (Edge& e : edges) {
        if (!rebuilt.add_edge(std::move(e))) return false;
    }
    graph = std::move(rebuilt);
    return true;
}

std::string plan_reference(std::string_view name) {
    static constexpr std::string_view kPrefixes[] = {"plan:", "plan-", "plan_", "Plan "};
    for (std::string_view p : kPrefixes) {
        const std::size_t hit = name.find(p);
        if (hit == std::string_view::npos) continue;
        const std::size_t at = hit + p.size();
        if (at + 1 < name.size() && std::isdigit(static_cast<unsigned char>(name[at])) != 0 &&
            std::isdigit(static_cast<unsigned char>(name[at + 1])) != 0) {
            return std::string(name.substr(at, 2));
        }
    }
    return {};
}

} // namespace

/* ============================================================================
 * Plan corpus ingestion
 * ========================================================================== */

bool ingest_plans_into_mag(const std::string& plans_dir, MacroArchGraph& out,
                           PlanIngestStats* stats, std::string* err) {
    PlanIngestStats local;
    std::error_code ec;
    const fs::path root(plans_dir);
    if (!fs::is_directory(root, ec) || ec) {
        local.nodata_reason = std::string(kNodataPlans);
        publish(stats, local);
        set_err(err, local.nodata_reason);
        return false;
    }

    // Collect the master documents (root *.md) and the numbered plans.
    std::vector<fs::path> files;
    fs::directory_iterator it(root, ec);
    if (ec) {
        local.nodata_reason = std::string(kNodataPlans);
        publish(stats, local);
        set_err(err, local.nodata_reason);
        return false;
    }
    for (const fs::directory_entry& entry : it) {
        std::error_code fec;
        if (entry.is_regular_file(fec) && entry.path().extension() == ".md") {
            files.push_back(entry.path());
        }
    }
    const fs::path plans_subdir = root / "plans";
    if (fs::is_directory(plans_subdir, ec) && !ec) {
        for (const fs::directory_entry& entry : fs::directory_iterator(plans_subdir, ec)) {
            std::error_code fec;
            if (entry.is_regular_file(fec) && entry.path().extension() == ".md") {
                files.push_back(entry.path());
            }
        }
    }
    std::sort(files.begin(), files.end(),
              [](const fs::path& a, const fs::path& b) { return a.string() < b.string(); });
    if (files.empty()) {
        local.nodata_reason = std::string(kNodataNoFiles);
        publish(stats, local);
        set_err(err, local.nodata_reason);
        return true;
    }

    // One namespace per document, even when two filenames share a prefix.
    std::map<std::string, std::string, std::less<>> key_by_file;
    {
        std::set<std::string, std::less<>> used_keys;
        for (const fs::path& path : files) {
            key_by_file.emplace(path.string(),
                                unique_plan_key(path.filename().string(), used_keys));
        }
    }

    // Crosswalk: basename -> master plane. Read every root document first.
    std::map<std::string, std::string, std::less<>> plane_by_file;
    for (const fs::path& path : files) {
        if (path.parent_path() == root) {
            std::string text;
            if (read_file(path, text)) parse_crosswalk(text, plane_by_file);
        }
    }

    const auto add_edge = [&out, &local, err](const std::string& from, const std::string& to,
                                             EdgeKind kind) {
        if (out.node(from) == nullptr || out.node(to) == nullptr) return;
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = kind;
        std::string eerr;
        if (out.add_edge(std::move(e), &eerr)) {
            ++local.edges;
        } else if (eerr.rfind("edge:duplicate:", 0) == 0) {
            ++local.skipped;
        } else {
            set_err(err, eerr);
        }
    };

    for (const fs::path& path : files) {
        std::string text;
        if (!read_file(path, text)) {
            local.nodata_reason = "NODATA:plan-unreadable:" + path.string();
            continue;
        }
        const std::string basename = path.filename().string();
        const std::string key = key_by_file.at(path.string());
        const std::string source_rel = path.lexically_relative(root).generic_string();
        const std::string plan_id = "plan:" + key;
        std::string plane = std::string(kNodataPlane);
        if (const auto pit = plane_by_file.find(basename); pit != plane_by_file.end()) {
            plane = pit->second;
        }

        ++local.plans;
        if (out.node(plan_id) == nullptr) {
            Node p = make_node(plan_id, title_of(text, basename), NodeKind::Plan, plane, key,
                               std::string(kNoReceipt));
            p.attrs.emplace("source", basename);
            p.attrs.emplace("source_rel", source_rel);
            if (path.parent_path() == root && declares_root(text)) {
                p.attrs.emplace("root", "true");
            }
            std::string nerr;
            if (!out.add_node(std::move(p), &nerr)) {
                set_err(err, nerr);
            }
        } else {
            ++local.skipped;
        }

        std::set<std::string, std::less<>> seen_req;
        std::set<std::string, std::less<>> seen_inv;
        std::set<std::string, std::less<>> seen_sec;
        std::set<std::string, std::less<>> seen_code;

        int line_ordinal = 0;
        const auto ensure_invariant = [&](const std::string& name, const char* family) {
            const std::string id = "inv:" + key + ":" + name;
            if (!seen_inv.insert(name).second) return;
            ++local.invariants;
            if (out.node(id) != nullptr) { ++local.skipped; return; }
            Node n = make_node(id, name, NodeKind::Invariant, plane, key, std::string(kNoReceipt));
            n.attrs.emplace("source", basename);
            n.attrs.emplace("source_rel", source_rel);
            n.attrs.emplace("line", std::to_string(line_ordinal));
            n.attrs.emplace("family", family);
            std::string nerr;
            if (!out.add_node(std::move(n), &nerr)) set_err(err, nerr);
        };

        std::string section_id;
        std::vector<std::pair<int, std::string>> section_stack;
        int section_ordinal = 0;
        bool in_fence = false;

        const auto link_section = [&](const std::string& id, EdgeKind kind) {
            if (!section_id.empty()) add_edge(section_id, id, kind);
        };

        for (std::string_view line : split_lines(text)) {
            ++line_ordinal;
            const std::string trimmed = trim(line);
            if (trimmed.rfind("```", 0) == 0) in_fence = !in_fence;

            // Every markdown heading is a Section node owned by its Plan; a
            // heading nested under another gets a Contains edge from its parent.
            if (!in_fence) {
                std::size_t h = 0;
                while (h < line.size() && line[h] == '#') ++h;
                if (h >= 1 && h <= 6 && h < line.size() && line[h] == ' ') {
                    ++section_ordinal;
                    const std::string heading = trim(line.substr(h));
                    section_id = "sec:" + key + ":" + std::to_string(section_ordinal);
                    if (seen_sec.insert(section_id).second) {
                        if (const Node* existing = out.node(section_id); existing != nullptr) {
                            // A re-ingest of the same document is a skip. A section
                            // id already held by a *different* document means the
                            // key namespace failed and this heading would be
                            // silently truncated: report it as typed NODATA.
                            ++local.skipped;
                            const auto src = existing->attrs.find("source");
                            if (src != existing->attrs.end() && src->second != basename &&
                                local.nodata_reason.empty()) {
                                local.nodata_reason = "NODATA:plan-id-collision:" + section_id;
                            }
                        } else {
                            Node s = make_node(section_id, heading, NodeKind::Section, plane, key,
                                               std::string(kNoReceipt));
                            s.attrs.emplace("source", basename);
                            s.attrs.emplace("source_rel", source_rel);
                            s.attrs.emplace("line", std::to_string(line_ordinal));
                            s.attrs.emplace("level", std::to_string(h));
                            s.attrs.emplace("slug", slugify(heading));
                            std::string nerr;
                            if (!out.add_node(std::move(s), &nerr)) set_err(err, nerr);
                        }
                    }
                    add_edge(plan_id, section_id, EdgeKind::Owns);
                    while (!section_stack.empty() &&
                           section_stack.back().first >= static_cast<int>(h)) {
                        section_stack.pop_back();
                    }
                    if (!section_stack.empty()) {
                        add_edge(section_stack.back().second, section_id, EdgeKind::Contains);
                    }
                    section_stack.emplace_back(static_cast<int>(h), section_id);
                }
            }

            const std::vector<std::string> cws = scan_tokens(line, "CW_", &cw_token_valid);
            const std::vector<std::string> kgs = scan_tokens(line, "KG-", &kg_token_valid);
            for (const std::string& inv : cws) ensure_invariant(inv, "cut-wire");
            for (const std::string& gate : kgs) ensure_invariant(gate, "kill-gate");
            std::vector<std::string> invs = cws;
            invs.insert(invs.end(), kgs.begin(), kgs.end());

            const std::vector<std::string> reqs = scan_tokens(line, "REQ-", &req_token_valid);
            for (const std::string& req : reqs) {
                const bool first = seen_req.insert(req).second;
                const std::string id = "req:" + key + ":" + req;
                if (!first) {
                    ++local.skipped;
                } else {
                    ++local.requirements;
                    if (out.node(id) == nullptr) {
                        Node n = make_node(id, req, NodeKind::Requirement, plane, key,
                                           std::string(kNoReceipt));
                        n.attrs.emplace("source", basename);
                        n.attrs.emplace("source_rel", source_rel);
                        n.attrs.emplace("line", std::to_string(line_ordinal));
                        std::string nerr;
                        if (!out.add_node(std::move(n), &nerr)) set_err(err, nerr);
                    } else {
                        ++local.skipped;
                    }
                    add_edge(plan_id, id, EdgeKind::Owns);
                }
                link_section(id, EdgeKind::HasRequirement);
                for (const std::string& inv : invs) {
                    add_edge(id, "inv:" + key + ":" + inv, EdgeKind::DependsOn);
                }
            }
            for (const std::string& inv : invs) {
                const std::string id = "inv:" + key + ":" + inv;
                add_edge(plan_id, id, EdgeKind::Owns);
                link_section(id, EdgeKind::HasInvariant);
            }

            // Code identifiers named in inline code become granular nodes.
            for (std::string_view span : backtick_spans(line)) {
                CodeRef ref;
                if (!classify_code(span, ref)) continue;
                const std::string id = "code:" + kind_slug(ref.kind) + ":" + ref.name;
                if (seen_code.insert(id).second && out.node(id) == nullptr) {
                    Node n = make_node(id, ref.name, ref.kind, plane, key,
                                       std::string(kNoReceipt));
                    n.attrs.emplace("source", basename);
                    n.attrs.emplace("source_rel", source_rel);
                    n.attrs.emplace("line", std::to_string(line_ordinal));
                    std::string nerr;
                    if (!out.add_node(std::move(n), &nerr)) set_err(err, nerr);
                }
                link_section(id, EdgeKind::Mentions);
            }
        }
    }

    publish(stats, local);
    set_err(err, "");
    return true;
}

/* ============================================================================
 * Plan clause ingestion (R20: no isolated work)
 * ========================================================================== */

namespace {

bool plane_valid(std::string_view p) {
    // Exactly `L<n>` with n in 0..10: the master's plane vocabulary.
    if (p.size() < 2 || p[0] != 'L') return false;
    unsigned n = 0;
    for (std::size_t i = 1; i < p.size(); ++i) {
        if (p[i] < '0' || p[i] > '9') return false;
        n = n * 10 + static_cast<unsigned>(p[i] - '0');
        if (n > 1000) return false;
    }
    return n <= 10;
}

bool clause_token_valid(std::string_view s) {
    // An id fragment: non-empty, no whitespace and no control characters.
    if (s.empty()) return false;
    for (char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isspace(u) != 0 || std::iscntrl(u) != 0) return false;
    }
    return true;
}

} // namespace

bool ingest_plan_clauses(const std::vector<PlanClause>& clauses, MacroArchGraph& out,
                         PlanClauseStats* stats, std::string* err) {
    PlanClauseStats local;
    const auto nodata = [&local](std::string reason) {
        if (local.nodata_reason.empty()) local.nodata_reason = std::move(reason);
    };
    const auto add_edge = [&out, &local](const std::string& from, const std::string& to,
                                        EdgeKind kind) {
        if (out.node(from) == nullptr || out.node(to) == nullptr) return;
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = kind;
        std::string eerr;
        if (out.add_edge(std::move(e), &eerr)) ++local.edges;
    };

    for (const PlanClause& clause : clauses) {
        // 1. Mandatory fields. A clause without any one of the three is
        //    orphan work and is refused by name, never silently dropped.
        const std::pair<const char*, const std::string*> required[] = {
            {"master_plane", &clause.master_plane},
            {"owning_plan", &clause.owning_plan},
            {"target", &clause.target},
        };
        bool refused = false;
        for (const auto& [field, value] : required) {
            if (!value->empty()) continue;
            ++local.refused;
            local.refusals.push_back(std::string("CW_R20_NO_ORPHAN_WORK:") + field);
            refused = true;
            break;
        }
        if (refused) continue;

        // 2. Present but unreadable fields are typed NODATA, not a refusal.
        const std::string plane = trim(clause.master_plane);
        if (!plane_valid(plane)) {
            nodata("NODATA:clause-malformed:master_plane:" + clause.master_plane);
            continue;
        }
        if (!clause_token_valid(clause.owning_plan)) {
            nodata("NODATA:clause-malformed:owning_plan:" + clause.owning_plan);
            continue;
        }
        if (!clause_token_valid(clause.target)) {
            nodata("NODATA:clause-malformed:target:" + clause.target);
            continue;
        }
        // A target that is not a node cannot be linked: refuse to invent it.
        if (out.node(clause.target) == nullptr) {
            nodata("NODATA:target-unresolved:" + clause.target);
            continue;
        }
        std::string cid = clause.clause_id;
        if (cid.empty()) cid = slugify(clause.target) + "@" + plane;
        if (!clause_token_valid(cid)) {
            nodata("NODATA:clause-malformed:clause_id:" + clause.clause_id);
            continue;
        }

        const std::string work_id = "work:" + clause.owning_plan + ":" + cid;
        if (out.node(work_id) != nullptr) {
            // Idempotent re-ingest: the node already exists, never duplicate it.
            ++local.skipped;
            add_edge("plan:" + clause.owning_plan, work_id, EdgeKind::Owns);
            add_edge(work_id, clause.target, EdgeKind::DependsOn);
            continue;
        }

        Node n;
        n.id = work_id;
        n.name = clause.statement.empty() ? work_id : clause.statement;
        n.kind = NodeKind::WorkItem;
        n.evidence = EvidenceState::NoData;
        n.evidence_reason = std::string(kNoReceipt);
        n.master_plane = plane;
        n.owning_plan = clause.owning_plan;
        n.attrs.emplace("target", clause.target);
        n.attrs.emplace("clause_id", cid);
        if (!clause.statement.empty()) n.attrs.emplace("statement", clause.statement);
        std::string nerr;
        if (!out.add_node(std::move(n), &nerr)) {
            set_err(err, nerr);
            continue;
        }
        ++local.ingested;
        add_edge("plan:" + clause.owning_plan, work_id, EdgeKind::Owns);
        add_edge(work_id, clause.target, EdgeKind::DependsOn);
    }

    if (stats != nullptr) *stats = local;
    if (!local.nodata_reason.empty()) {
        set_err(err, local.nodata_reason);
    } else if (!local.refusals.empty()) {
        set_err(err, local.refusals.front());
    } else {
        set_err(err, "");
    }
    return true;
}

/* ============================================================================
 * Capability registry ingestion
 * ========================================================================== */

bool ingest_capability_registry(const std::string& json_path, MacroArchGraph& out,
                                PlanIngestStats* stats, std::string* err) {
    PlanIngestStats local;
    std::error_code ec;
    const fs::path path(json_path);
    if (!fs::is_regular_file(path, ec) || ec) {
        local.nodata_reason = std::string(kNodataRegistry);
        publish(stats, local);
        set_err(err, local.nodata_reason);
        return false;
    }

    std::string text;
    if (!read_file(path, text)) {
        local.nodata_reason = std::string(kNodataRegistry);
        publish(stats, local);
        set_err(err, local.nodata_reason);
        return false;
    }

    std::map<std::string, std::string, std::less<>> registry;
    std::string perr;
    if (!parse_registry(text, registry, perr)) {
        local.nodata_reason = std::string(kNodataMalformed);
        publish(stats, local);
        set_err(err, perr);
        return false;
    }

    // Validate every state before mutating the graph.
    std::map<std::string, std::pair<EvidenceState, std::string>, std::less<>> states;
    for (const auto& [name, raw] : registry) {
        EvidenceState ev = EvidenceState::NoData;
        std::string reason;
        if (name.empty()) {
            local.nodata_reason = std::string(kNodataMalformed);
            publish(stats, local);
            set_err(err, "capability-registry:empty-name");
            return false;
        }
        if (!parse_registry_state(raw, ev, reason)) {
            local.nodata_reason = std::string(kNodataMalformed);
            publish(stats, local);
            set_err(err, "capability-registry:unknown-state:" + name + ":" + raw);
            return false;
        }
        states.emplace(name, std::make_pair(ev, std::move(reason)));
    }

    const auto add_edge = [&out, &local, err](const std::string& from, const std::string& to,
                                             EdgeKind kind) {
        if (out.node(from) == nullptr || out.node(to) == nullptr) return;
        Edge e;
        e.from = from;
        e.to = to;
        e.kind = kind;
        std::string eerr;
        if (out.add_edge(std::move(e), &eerr)) {
            ++local.edges;
        } else if (eerr.rfind("edge:duplicate:", 0) == 0) {
            ++local.skipped;
        } else {
            set_err(err, eerr);
        }
    };

    for (const auto& [name, state] : states) {
        const std::string id = "cap:" + name;
        ++local.capabilities;
        Node n;
        n.id = id;
        n.name = name;
        n.kind = NodeKind::Capability;
        n.evidence = state.first;
        n.evidence_reason = state.second;
        n.attrs.emplace("registry_state", registry.at(name));

        const std::string ref = plan_reference(name);
        if (!ref.empty()) {
            if (const Node* plan = out.node("plan:" + ref); plan != nullptr) {
                n.owning_plan = plan->owning_plan;
                n.master_plane = plan->master_plane;
            }
        }

        if (const Node* existing = out.node(id); existing != nullptr) {
            n.master_plane = existing->master_plane.empty() ? n.master_plane : existing->master_plane;
            n.owning_plan = existing->owning_plan.empty() ? n.owning_plan : existing->owning_plan;
            n.attrs = existing->attrs;
            n.attrs["registry_state"] = registry.at(name);
            if (!replace_node(out, std::move(n))) {
                local.nodata_reason = std::string(kNodataMalformed);
                publish(stats, local);
                set_err(err, "capability-registry:update-failed:" + id);
                return false;
            }
        } else {
            std::string nerr;
            if (!out.add_node(std::move(n), &nerr)) {
                local.nodata_reason = std::string(kNodataMalformed);
                publish(stats, local);
                set_err(err, nerr);
                return false;
            }
        }

        if (!ref.empty()) add_edge("plan:" + ref, id, EdgeKind::Owns);
    }

    publish(stats, local);
    set_err(err, "");
    return true;
}

/* ============================================================================
 * Completeness accounting
 *
 * Source counts are measured independently of ingestion (the same text
 * validators, a fresh directory walk and read-only SQL) so the report is a
 * check on the ingestor, not a restatement of its stats.
 * ========================================================================== */
namespace {

struct CoverageDb {
    sqlite3* db = nullptr;
    CoverageDb() = default;
    ~CoverageDb() {
        if (db != nullptr) cyber::sqlite::Api::get().close_v2(db);
    }
    CoverageDb(const CoverageDb&) = delete;
    CoverageDb& operator=(const CoverageDb&) = delete;
};

bool cov_open(const std::string& path, CoverageDb& out) {
    sqlite3* raw = nullptr;
    if (cyber::sqlite::Api::get().open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) !=
        SQLITE_OK) {
        if (raw != nullptr) cyber::sqlite::Api::get().close_v2(raw);
        return false;
    }
    out.db = raw;
    return true;
}

bool cov_scalar(sqlite3* db, const char* sql, std::uint64_t& out) {
    sqlite3_stmt* st = nullptr;
    if (cyber::sqlite::Api::get().prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        if (st != nullptr) cyber::sqlite::Api::get().finalize(st);
        return false;
    }
    bool ok = false;
    if (cyber::sqlite::Api::get().step(st) == SQLITE_ROW) {
        const unsigned char* t = cyber::sqlite::Api::get().column_text(st, 0);
        if (t != nullptr) {
            out = std::stoull(reinterpret_cast<const char*>(t));
            ok = true;
        }
    }
    cyber::sqlite::Api::get().finalize(st);
    return ok;
}

bool cov_symbol_kinds(sqlite3* db, std::map<std::string, std::uint64_t, std::less<>>& out) {
    sqlite3_stmt* st = nullptr;
    if (cyber::sqlite::Api::get().prepare_v2(
            db, "SELECT kind, COUNT(*) FROM symbols GROUP BY kind", -1, &st, nullptr) !=
        SQLITE_OK) {
        if (st != nullptr) cyber::sqlite::Api::get().finalize(st);
        return false;
    }
    int rc = 0;
    while ((rc = cyber::sqlite::Api::get().step(st)) == SQLITE_ROW) {
        const unsigned char* k = cyber::sqlite::Api::get().column_text(st, 0);
        const unsigned char* v = cyber::sqlite::Api::get().column_text(st, 1);
        if (k == nullptr || v == nullptr) continue;
        out[reinterpret_cast<const char*>(k)] = std::stoull(reinterpret_cast<const char*>(v));
    }
    cyber::sqlite::Api::get().finalize(st);
    return rc == SQLITE_DONE;
}

std::uint64_t mag_count_kind(const MacroArchGraph& g, NodeKind k) {
    std::uint64_t n = 0;
    for (const Node* node : g.nodes()) {
        if (node->kind == k) ++n;
    }
    return n;
}

std::uint64_t mag_count_family(const MacroArchGraph& g, std::string_view family) {
    std::uint64_t n = 0;
    for (const Node* node : g.nodes()) {
        if (node->kind != NodeKind::Invariant) continue;
        const auto it = node->attrs.find("family");
        if (it != node->attrs.end() && it->second == family) ++n;
    }
    return n;
}

std::uint64_t mag_count_id_prefix(const MacroArchGraph& g, std::string_view prefix) {
    std::uint64_t n = 0;
    for (const Node* node : g.nodes()) {
        if (node->id.rfind(prefix, 0) == 0) ++n;
    }
    return n;
}

} // namespace

std::uint64_t MagCoverage::total_missing() const noexcept {
    std::uint64_t total = 0;
    for (const CoverageClass& c : classes) total += c.missing;
    return total;
}

bool MagCoverage::complete() const noexcept {
    if (!nodata_reason.empty()) return false;
    for (const CoverageClass& c : classes) {
        if (c.missing != 0 && c.nodata_reason.empty()) return false;
    }
    return true;
}

std::string MagCoverage::to_text() const {
    std::vector<const CoverageClass*> rows;
    rows.reserve(classes.size());
    for (const CoverageClass& c : classes) rows.push_back(&c);
    std::sort(rows.begin(), rows.end(),
              [](const CoverageClass* a, const CoverageClass* b) { return a->name < b->name; });
    std::string out = "class\tsource\tmag\tmissing\tnodata\n";
    for (const CoverageClass* c : rows) {
        out += c->name;
        out += '\t';
        out += std::to_string(c->source);
        out += '\t';
        out += std::to_string(c->mag);
        out += '\t';
        out += std::to_string(c->missing);
        out += '\t';
        out += c->nodata_reason.empty() ? "-" : c->nodata_reason;
        out += '\n';
    }
    out += "TOTAL\t\t\t";
    out += std::to_string(total_missing());
    out += '\t';
    out += complete() ? "complete" : "incomplete";
    out += '\n';
    return out;
}

MagCoverage measure_coverage(const MacroArchGraph& g, const std::string& plans_dir,
                             const std::string& workspace_db) {
    MagCoverage cov;
    const auto add = [&cov](std::string name, std::uint64_t source, std::uint64_t mag,
                            std::string reason) {
        CoverageClass c;
        c.name = std::move(name);
        c.source = source;
        c.mag = mag;
        c.missing = source > mag ? source - mag : 0;
        c.nodata_reason = std::move(reason);
        cov.classes.push_back(std::move(c));
    };
    // A report where nothing could be measured is not "complete".
    const auto finish = [&cov]() {
        bool any_measured = false;
        for (const CoverageClass& c : cov.classes) {
            if (c.nodata_reason.empty()) any_measured = true;
        }
        if (!any_measured) cov.nodata_reason = "NODATA:no-source-measured";
    };

    /* ---------------------------------------------------------- plan corpus */
    std::error_code ec;
    const fs::path root(plans_dir);
    if (!fs::is_directory(root, ec) || ec) {
        for (const char* name : {"plan.file", "plan.section", "plan.req", "plan.cw", "plan.kg",
                                 "plan.code"}) {
            add(name, 0, 0, std::string(kNodataPlans));
        }
    } else {
        std::vector<fs::path> files;
        for (const fs::directory_entry& entry : fs::directory_iterator(root, ec)) {
            std::error_code fec;
            if (entry.is_regular_file(fec) && entry.path().extension() == ".md") {
                files.push_back(entry.path());
            }
        }
        const fs::path sub = root / "plans";
        if (fs::is_directory(sub, ec) && !ec) {
            for (const fs::directory_entry& entry : fs::directory_iterator(sub, ec)) {
                std::error_code fec;
                if (entry.is_regular_file(fec) && entry.path().extension() == ".md") {
                    files.push_back(entry.path());
                }
            }
        }
        std::sort(files.begin(), files.end(),
                  [](const fs::path& a, const fs::path& b) { return a.string() < b.string(); });

        // Same per-document namespaces as ingestion, so the independent source
        // counts are not merged by a shared two-digit prefix.
        std::map<std::string, std::string, std::less<>> key_by_file;
        {
            std::set<std::string, std::less<>> used_keys;
            for (const fs::path& path : files) {
                key_by_file.emplace(path.string(),
                                    unique_plan_key(path.filename().string(), used_keys));
            }
        }

        std::uint64_t file_count = 0;
        std::uint64_t section_count = 0;
        std::set<std::string, std::less<>> reqs;
        std::set<std::string, std::less<>> cws;
        std::set<std::string, std::less<>> kgs;
        std::set<std::string, std::less<>> codes;
        for (const fs::path& path : files) {
            std::string text;
            if (!read_file(path, text)) continue;
            ++file_count;
            const std::string key = key_by_file.at(path.string());
            bool fence = false;
            for (std::string_view line : split_lines(text)) {
                const std::string t = trim(line);
                if (t.rfind("```", 0) == 0) fence = !fence;
                if (!fence) {
                    std::size_t h = 0;
                    while (h < line.size() && line[h] == '#') ++h;
                    if (h >= 1 && h <= 6 && h < line.size() && line[h] == ' ') ++section_count;
                }
                for (const std::string& r : scan_tokens(line, "REQ-", &req_token_valid)) {
                    reqs.insert(key + ":" + r);
                }
                for (const std::string& r : scan_tokens(line, "CW_", &cw_token_valid)) {
                    cws.insert(key + ":" + r);
                }
                for (const std::string& r : scan_tokens(line, "KG-", &kg_token_valid)) {
                    kgs.insert(key + ":" + r);
                }
                for (std::string_view span : backtick_spans(line)) {
                    CodeRef ref;
                    if (classify_code(span, ref)) {
                        codes.insert("code:" + kind_slug(ref.kind) + ":" + ref.name);
                    }
                }
            }
        }
        if (files.empty()) {
            for (const char* name : {"plan.file", "plan.section", "plan.req", "plan.cw", "plan.kg",
                                     "plan.code"}) {
                add(name, 0, 0, std::string(kNodataNoFiles));
            }
        } else {
            add("plan.file", file_count, mag_count_kind(g, NodeKind::Plan), "");
            add("plan.section", section_count, mag_count_kind(g, NodeKind::Section), "");
            add("plan.req", reqs.size(), mag_count_kind(g, NodeKind::Requirement), "");
            add("plan.cw", cws.size(), mag_count_family(g, "cut-wire"), "");
            add("plan.kg", kgs.size(), mag_count_family(g, "kill-gate"), "");
            add("plan.code", codes.size(), mag_count_id_prefix(g, "code:"), "");
        }
    }

    /* ------------------------------------------------------ workspace index */
    CoverageDb db;
    if (!cov_open(workspace_db, db)) {
        for (const char* name : {"db.repo", "db.file", "db.symbol", "db.edge"}) {
            add(name, 0, 0, "NODATA:workspace-db-unavailable");
        }
        finish();
        return cov;
    }

    std::uint64_t repos = 0;
    std::uint64_t file_rows = 0;
    std::uint64_t edge_rows = 0;
    const bool ok_repos = cov_scalar(db.db, "SELECT COUNT(*) FROM repos", repos);
    const bool ok_files = cov_scalar(db.db, "SELECT COUNT(*) FROM files", file_rows);
    const bool ok_edges = cov_scalar(db.db, "SELECT COUNT(*) FROM edges", edge_rows);
    std::map<std::string, std::uint64_t, std::less<>> kinds;
    const bool ok_kinds = cov_symbol_kinds(db.db, kinds);

    add("db.repo", ok_repos ? repos : 0, mag_count_id_prefix(g, "repo:"),
        ok_repos ? "" : "NODATA:workspace-db-schema");
    add("db.file", ok_files ? file_rows : 0, mag_count_id_prefix(g, "file:"),
        ok_files ? "" : "NODATA:workspace-db-schema");

    std::uint64_t edge_mag = 0;
    for (const Edge* e : g.edges()) {
        if (e->attrs.find("relation") != e->attrs.end()) ++edge_mag;
    }
    add("db.edge", ok_edges ? edge_rows : 0, edge_mag,
        ok_edges ? "" : "NODATA:workspace-db-schema");

    std::map<std::string, std::uint64_t, std::less<>> mag_kinds;
    std::map<std::string, std::string, std::less<>> mag_kind_nodata;
    for (const Node* node : g.nodes()) {
        const auto it = node->attrs.find("index_kind");
        if (it == node->attrs.end()) continue;
        ++mag_kinds[it->second];
        if (node->evidence == EvidenceState::NoData && !node->evidence_reason.empty()) {
            mag_kind_nodata[it->second] = node->evidence_reason;
        }
    }
    if (!ok_kinds) {
        add("db.symbol", 0, 0, "NODATA:workspace-db-schema");
    } else {
        for (const auto& [kind, count] : kinds) {
            const auto mit = mag_kinds.find(kind);
            const auto nit = mag_kind_nodata.find(kind);
            add("db.symbol." + kind, count, mit == mag_kinds.end() ? 0 : mit->second,
                nit == mag_kind_nodata.end() ? std::string() : nit->second);
        }
    }

    // A report where nothing could be measured is not "complete".
    finish();
    return cov;
}

} // namespace cyber::arch
