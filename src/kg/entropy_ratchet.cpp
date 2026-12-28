/*
 * U20 - architectural entropy ratchet (Plan 30 §6.20).
 *
 * The reachability metrics reuse the real flow graph (src/kg/flow_graph.cpp)
 * over the production file set: entrypoints are detected from shipped code,
 * calls are resolved into a MAG, and a BFS marks what a shipped entrypoint can
 * reach.  The ratchet then compares the observed vector against a receipted
 * baseline and refuses any increase.
 *
 * Everything uncomputable is a typed NODATA (never zero): an unreadable repo,
 * a missing sheaf audit, or an unparsable baseline all say why.
 */

#include "cyber/entropy_ratchet.hpp"

#include "cyber/cellular_sheaf.hpp"
#include "cyber/core.hpp"
#include "cyber/flow_graph.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace fs = std::filesystem;

namespace cyber::arch {
namespace {

constexpr size_t kMaxSourceBytes = 8u << 20;

std::string sha_hex(std::string_view text) { return core::sha256_hex(text); }

bool is_cpp_ext(std::string_view ext) {
    return ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c" || ext == ".hpp" ||
           ext == ".hh" || ext == ".hxx" || ext == ".h" || ext == ".inl";
}

bool excluded_component(const std::string& name) {
    static const std::set<std::string> kExcluded = {
        "build", ".git", "tests", "test", "fuzz", "benchmarks", "third_party",
        "vendor", "node_modules", ".cyber", "packs"};
    return kExcluded.count(name) != 0;
}

bool read_text(const fs::path& path, std::string& out) {
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec || size > kMaxSourceBytes) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !in.bad();
}

/* --------------------------- duplicate detector --------------------------- */

const std::set<std::string_view>& cpp_keywords() {
    static const std::set<std::string_view> kKeywords = {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor", "bool",
        "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t", "class",
        "compl", "concept", "const", "consteval", "constexpr", "constinit", "const_cast",
        "continue", "co_await", "co_return", "co_yield", "decltype", "default", "delete",
        "do", "double", "dynamic_cast", "else", "enum", "explicit", "export", "extern",
        "false", "float", "for", "friend", "goto", "if", "inline", "int", "long",
        "mutable", "namespace", "new", "noexcept", "not", "not_eq", "nullptr", "operator",
        "or", "or_eq", "private", "protected", "public", "register", "reinterpret_cast",
        "requires", "return", "short", "signed", "sizeof", "static", "static_assert",
        "static_cast", "struct", "switch", "template", "this", "thread_local", "throw",
        "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq", "std",
        "size_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
        "int32_t", "int64_t", "auto", "string", "vector", "map", "set", "optional"};
    return kKeywords;
}

struct TokenProfile {
    std::string file;
    std::map<std::string, uint32_t> counts;
    double norm = 0.0;
};

bool profile_of(const fs::path& path, const std::string& rel, size_t min_tokens,
                TokenProfile& out) {
    std::string text;
    if (!read_text(path, text)) return false;
    std::map<std::string, uint32_t> counts;
    size_t total = 0;
    size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isalpha(c) || c == '_') {
            const size_t start = i;
            while (i < text.size()) {
                const unsigned char d = static_cast<unsigned char>(text[i]);
                if (!(std::isalnum(d) || d == '_')) break;
                ++i;
            }
            std::string tok = text.substr(start, i - start);
            if (cpp_keywords().count(tok) == 0) {
                ++counts[tok];
                ++total;
            }
        } else {
            ++i;
        }
    }
    if (total < min_tokens) return false;
    double sum_sq = 0.0;
    for (const auto& [tok, n] : counts) {
        (void)tok;
        sum_sq += static_cast<double>(n) * static_cast<double>(n);
    }
    out.file = rel;
    out.counts = std::move(counts);
    out.norm = std::sqrt(sum_sq);
    return out.norm > 0.0;
}

double cosine(const TokenProfile& a, const TokenProfile& b) {
    const TokenProfile* small = &a;
    const TokenProfile* large = &b;
    if (small->counts.size() > large->counts.size()) std::swap(small, large);
    double dot = 0.0;
    for (const auto& [tok, n] : small->counts) {
        auto it = large->counts.find(tok);
        if (it != large->counts.end()) dot += static_cast<double>(n) * it->second;
    }
    return dot / (a.norm * b.norm);
}

/* ----------------------------- CLI flag wiring ---------------------------- */

bool wired_context(std::string_view line) {
    static constexpr std::string_view kMarkers[] = {
        "argv", "==", "rfind", "find(", "starts_with", "strcmp", "strncmp",
        "parse", "option", "flag"};
    for (std::string_view m : kMarkers) {
        if (line.find(m) != std::string_view::npos) return true;
    }
    return false;
}

bool flag_shape(std::string_view flag) {
    if (flag.size() < 3 || flag.rfind("--", 0) != 0) return false;
    bool has_alnum = false;
    for (char c : flag) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) || c == '-' || c == '_' || c == '=' || c == '.')) return false;
        has_alnum = has_alnum || std::isalnum(u) != 0;
    }
    return has_alnum;
}

/* A help/usage line declares flags to the operator. Only those declarations
 * can be orphaned: flags handed to external tools (git --ff-only, clangd
 * --background-index) are not part of this CLI grammar. */
bool help_context(std::string_view line) {
    if (line.find("[--") != std::string_view::npos) return true;
    std::string lower;
    lower.reserve(line.size());
    for (char c : line) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return lower.find("usage") != std::string::npos || lower.find("help") != std::string::npos;
}

void collect_flags(const std::string& text, std::map<std::string, bool>& declared,
                   std::set<std::string>& parsed) {
    size_t pos = 0;
    while ((pos = text.find("--", pos)) != std::string::npos) {
        /* The flag token ends at the first character that cannot be part of a
         * flag: help text like "[--unwired]\n" must still yield "--unwired". */
        size_t end = pos + 2;
        while (end < text.size()) {
            const unsigned char c = static_cast<unsigned char>(text[end]);
            if (!(std::isalnum(c) || c == '-' || c == '_' || c == '=' || c == '.')) break;
            ++end;
        }
        const std::string flag = text.substr(pos, end - pos);
        const size_t line_start = text.rfind('\n', pos);
        const size_t ls = line_start == std::string::npos ? 0 : line_start + 1;
        const size_t le = text.find('\n', pos);
        const std::string_view line(text.data() + ls,
                                    (le == std::string::npos ? text.size() : le) - ls);
        /* Only string-literal flags count as CLI declarations: an odd number of
         * quotes before the token means it is inside a literal on this line. */
        size_t quotes = 0;
        for (size_t i = ls; i < pos; ++i) {
            if (text[i] == '"') ++quotes;
        }
        if ((quotes % 2) == 1 && flag_shape(flag)) {
            if (wired_context(line)) parsed.insert(flag);
            if (help_context(line)) declared.emplace(flag, true);
        }
        pos = end;
    }
}

/* --------------------------------- JSON ---------------------------------- */

EntropyMetric metric_from_json(const json::Value& object, const char* key) {
    const json::Value* value = object.find(key);
    if (value == nullptr) return EntropyMetric::absent("NODATA:metric-missing");
    if (value->kind == json::Value::Kind::Number) {
        if (value->number < 0.0) return EntropyMetric::absent("NODATA:metric-negative");
        return EntropyMetric::of(static_cast<uint64_t>(value->number));
    }
    if (value->kind == json::Value::Kind::String) return EntropyMetric::absent(value->text);
    return EntropyMetric::absent("NODATA:metric-bad-type");
}

std::string metrics_json(const EntropyVector& v) {
    std::ostringstream o;
    o << '{';
    o << "\"built_only_module_count\":" << v.built_only_module_count.to_json() << ',';
    o << "\"duplicate_mechanism_pairs\":" << v.duplicate_mechanism_pairs.to_json() << ',';
    o << "\"orphaned_cli_flags\":" << v.orphaned_cli_flags.to_json() << ',';
    o << "\"sheaf_h1_obstructions\":" << v.sheaf_h1_obstructions.to_json() << ',';
    o << "\"unreachable_prod_symbols\":" << v.unreachable_prod_symbols.to_json();
    o << '}';
    return o.str();
}

/* ---------------------- sheaf H^1 over the MAG planes ---------------------- */

/* One R^3 stalk per MAG vertex holding the three architectural invariants a
 * node declares; every edge stalk is R^3 so the 2-cell boundary is a signed
 * identity and d1 * d0 == 0 exactly:
 *   channel 0  plane   - master_plane (L0..L10)
 *   channel 1  ABI     - abi / abi_hash / language
 *   channel 2  schema  - schema / schema_version / index_kind / mag_kind
 *
 * A vertex gets ONE diagonal restriction P_v = diag(p_v0, p_v1, p_v2) on every
 * incident edge. p_vc is 0 when v declares channel c and a neighbor declares c
 * incompatibly (the contradicted channel is quarantined at v), else 1. An edge
 * whose endpoints are both quarantined on c contributes a zero row: an
 * irreducible H^1 obstruction, not a resolvable difference. A consistent
 * graph quarantines nothing, so H^1 == 0. This mirrors the R5 audit. */
constexpr uint16_t kSheafChannels = 3;

std::string attr_first(const Node& n, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const auto it = n.attrs.find(key);
        if (it != n.attrs.end() && !it->second.empty()) return it->second;
    }
    return {};
}

std::string invariant_value(const Node& n, uint16_t channel) {
    switch (channel) {
        case 0: return n.master_plane;
        case 1: return attr_first(n, {"abi", "abi_hash", "language"});
        case 2: return attr_first(n, {"schema", "schema_version", "index_kind", "mag_kind"});
        default: return {};
    }
}

/* Typed absence never fabricates a contradiction: only two DECLARED values can
 * disagree. */
bool invariants_agree(const std::string& a, const std::string& b) {
    return a.empty() || b.empty() || a == b;
}

struct SheafH1 {
    std::optional<uint64_t> value;
    std::string nodata;
};

std::string sheaf_clamped_reason(const kg::SheafCohomologyReport& report) {
    if (!report.nodata_reason.empty()) return report.nodata_reason;
    std::ostringstream o;
    o << "NODATA:sheaf-clamped:gap0=" << report.gap0 << ";gap1=" << report.gap1
      << ";complex_error=" << report.complex_error;
    return o.str();
}

/* Solves the invariant sheaf over the deterministic edge-seeded MAG window. A
 * clamped solve is a typed NODATA, never a trusted H^1. */
SheafH1 sheaf_h1_of_mag(const MacroArchGraph& mag, double rank_tol, size_t max_nodes,
                       size_t max_edges) {
    SheafH1 out;
    const std::vector<const Node*> all_nodes = mag.nodes();
    if (all_nodes.empty()) {
        out.nodata = "NODATA:sheaf-empty-mag";
        return out;
    }

    /* Deterministic window. It is seeded from the id-ordered edge list so the
     * window is never an edge-free prefix of a graph that has edges (an
     * edgeless window would leave d0 empty and clamp for no architectural
     * reason), then filled to the node budget in id order. */
    std::set<std::string, std::less<>> window;
    std::vector<const Edge*> window_edges;
    for (const Edge* edge : mag.edges()) {
        if (max_edges != 0 && window_edges.size() >= max_edges) break;
        const bool has_from = window.count(edge->from) != 0;
        const bool has_to = window.count(edge->to) != 0;
        const size_t extra = (has_from ? 0u : 1u) + (has_to ? 0u : 1u);
        if (max_nodes != 0 && window.size() + extra > max_nodes) continue;
        window.insert(edge->from);
        window.insert(edge->to);
        window_edges.push_back(edge);
    }
    for (const Node* n : all_nodes) {
        if (max_nodes != 0 && window.size() >= max_nodes) break;
        window.insert(n->id);
    }

    kg::InternedCellularSheaf sheaf;
    std::map<std::string, uint32_t, std::less<>> ids;
    for (const Node* n : all_nodes) {
        if (window.count(n->id) == 0) continue;
        ids[n->id] = sheaf.intern_node(n->id, n->master_plane, kSheafChannels);
    }

    /* Pass 1: which (vertex, channel) invariants a neighbor contradicts? The
     * quarantine is a property of the vertex alone, so P_v is edge-independent
     * and the complex stays exact. */
    std::map<std::string, std::array<bool, kSheafChannels>, std::less<>> quarantined;
    for (const Edge* edge : window_edges) {
        const Node* a = mag.node(edge->from);
        const Node* b = mag.node(edge->to);
        if (a == nullptr || b == nullptr) continue;
        for (uint16_t c = 0; c < kSheafChannels; ++c) {
            if (invariants_agree(invariant_value(*a, c), invariant_value(*b, c))) continue;
            quarantined[edge->from][c] = true;
            quarantined[edge->to][c] = true;
        }
    }

    /* Pass 2: intern P_v per vertex content and attach the contract edges. */
    for (const Edge* edge : window_edges) {
        const auto qa = quarantined.find(edge->from);
        const auto qb = quarantined.find(edge->to);
        std::vector<double> rho_src;
        std::vector<double> rho_dst;
        rho_src.reserve(kSheafChannels * kSheafChannels);
        rho_dst.reserve(kSheafChannels * kSheafChannels);
        for (uint16_t c = 0; c < kSheafChannels; ++c) {
            const bool bad_a = qa != quarantined.end() && qa->second[c];
            const bool bad_b = qb != quarantined.end() && qb->second[c];
            for (uint16_t k = 0; k < kSheafChannels; ++k) {
                rho_src.push_back((!bad_a && k == c) ? 1.0 : 0.0);
                rho_dst.push_back((!bad_b && k == c) ? 1.0 : 0.0);
            }
        }
        kg::SheafEdge se;
        se.src_node = ids.at(edge->from);
        se.dst_node = ids.at(edge->to);
        se.rho_src = sheaf.intern_map(rho_src, kSheafChannels, kSheafChannels);
        se.rho_dst = sheaf.intern_map(rho_dst, kSheafChannels, kSheafChannels);
        sheaf.add_edge(se, edge->from + "->" + edge->to);
    }

    const kg::SheafCohomologyReport report = sheaf.compute_cohomology(rank_tol);
    if (report.h1_clamped) {
        out.nodata = sheaf_clamped_reason(report);
        return out;
    }
    out.value = report.dim_h1;
    return out;
}

} // namespace

/* ------------------------------- EntropyMetric ---------------------------- */

EntropyMetric EntropyMetric::of(uint64_t v) {
    EntropyMetric m;
    m.value = v;
    return m;
}

EntropyMetric EntropyMetric::absent(std::string reason) {
    EntropyMetric m;
    m.nodata = reason.empty() ? "NODATA:metric-unavailable" : std::move(reason);
    return m;
}

std::string EntropyMetric::to_json() const {
    if (value) return std::to_string(*value);
    std::ostringstream o;
    o << '"';
    for (char c : nodata) {
        if (c == '"' || c == '\\') o << '\\';
        o << c;
    }
    o << '"';
    return o.str();
}

/* ------------------------------- EntropyVector ---------------------------- */

std::string EntropyVector::to_json() const { return metrics_json(*this); }

std::vector<std::string> EntropyVector::nodata() const {
    std::vector<std::string> out;
    const EntropyMetric* metrics[] = {&unreachable_prod_symbols, &built_only_module_count,
                                      &sheaf_h1_obstructions, &duplicate_mechanism_pairs,
                                      &orphaned_cli_flags};
    for (const EntropyMetric* m : metrics) {
        if (!m->ok()) out.push_back(m->nodata);
    }
    return out;
}

/* ---------------------------------- scan ---------------------------------- */

std::vector<std::string> discover_production_files(const std::string& repo_root,
                                                  size_t max_files) {
    std::vector<std::string> out;
    std::error_code ec;
    const fs::path base(repo_root);
    if (!fs::is_directory(base, ec)) return out;
    for (const char* sub : {"src", "include"}) {
        const fs::path dir = base / sub;
        if (!fs::is_directory(dir, ec)) continue;
        fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied,
                                            ec);
        const fs::recursive_directory_iterator end;
        while (!ec && it != end) {
            const fs::path& p = it->path();
            if (it->is_directory(ec)) {
                if (excluded_component(p.filename().string())) it.disable_recursion_pending();
            } else if (it->is_regular_file(ec) && is_cpp_ext(p.extension().string())) {
                fs::path rel = fs::relative(p, base, ec);
                if (!ec) out.push_back(rel.generic_string());
            }
            it.increment(ec);
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    if (out.size() > max_files) out.resize(max_files);
    return out;
}

EntropyScan scan_entropy(const EntropyScanInputs& inputs) {
    EntropyScan scan;
    std::vector<std::string> files = inputs.files;
    if (files.empty()) files = discover_production_files(inputs.repo_root, inputs.max_files);
    std::sort(files.begin(), files.end());
    files.erase(std::unique(files.begin(), files.end()), files.end());

    std::map<std::string, bool> declared_flags;
    std::set<std::string> parsed_flags;

    /* The flow-projected MAG is built once: it feeds the reachability metrics
     * and, when no explicit sheaf audit is supplied, the H^1 solve. */
    MacroArchGraph mag;
    bool mag_ready = false;

    if (files.empty()) {
        scan.vector.unreachable_prod_symbols =
            EntropyMetric::absent("NODATA:no-production-files");
        scan.vector.built_only_module_count =
            EntropyMetric::absent("NODATA:no-production-files");
    } else {
        FlowStats stats;
        std::string err;
        if (!extract_call_graph(inputs.repo_root, files, mag, &stats, &err)) {
            const std::string why =
                err.empty() ? (stats.nodata_reason.empty() ? "NODATA:flow-graph-unavailable"
                                                          : stats.nodata_reason)
                            : err;
            scan.vector.unreachable_prod_symbols = EntropyMetric::absent(why);
            scan.vector.built_only_module_count = EntropyMetric::absent(why);
        } else {
            mag_ready = true;
            std::vector<std::string> unreachable = unreachable_symbols(mag);
            std::sort(unreachable.begin(), unreachable.end());
            scan.unreachable_symbols = unreachable;
            scan.vector.unreachable_prod_symbols =
                EntropyMetric::of(static_cast<uint64_t>(unreachable.size()));

            /* A module is built-only when it defines at least one function and
             * none of them is reachable from a shipped entrypoint. */
            for (const Node* node : mag.nodes()) {
                if (node->kind != NodeKind::SourceUnit) continue;
                const std::string& id = node->id;
                if (id.rfind("file:", 0) != 0) continue;
                const std::string rel = id.substr(5);
                if (rel.rfind("src/", 0) != 0 || fs::path(rel).extension() != ".cpp") continue;
                bool defines = false;
                bool reachable = false;
                for (const Edge* edge : mag.edges_of(id, true)) {
                    if (edge->kind != EdgeKind::Owns) continue;
                    defines = true;
                    const Node* target = mag.node(edge->to);
                    if (target != nullptr && target->evidence == EvidenceState::Reachable) {
                        reachable = true;
                        break;
                    }
                }
                if (defines && !reachable) scan.built_only_modules.push_back(rel);
            }
            std::sort(scan.built_only_modules.begin(), scan.built_only_modules.end());
            scan.vector.built_only_module_count =
                EntropyMetric::of(static_cast<uint64_t>(scan.built_only_modules.size()));
        }
    }

    /* Sheaf H^1: an explicit audit wins; else solve over the available MAG
     * (an explicit MAG input, otherwise the flow-projected one). No MAG means a
     * typed absence, never a fabricated zero. */
    if (inputs.sheaf_h1_obstructions) {
        scan.vector.sheaf_h1_obstructions = EntropyMetric::of(*inputs.sheaf_h1_obstructions);
    } else {
        const MacroArchGraph* sheaf_mag =
            inputs.mag != nullptr ? inputs.mag : (mag_ready ? &mag : nullptr);
        if (sheaf_mag == nullptr) {
            scan.vector.sheaf_h1_obstructions = EntropyMetric::absent(inputs.sheaf_nodata);
        } else {
            const SheafH1 h1 = sheaf_h1_of_mag(*sheaf_mag, inputs.sheaf_rank_tol,
                                              inputs.sheaf_max_nodes, inputs.sheaf_max_edges);
            scan.vector.sheaf_h1_obstructions =
                h1.value ? EntropyMetric::of(*h1.value) : EntropyMetric::absent(h1.nodata);
        }
    }

    /* Duplicate mechanisms: token cosine inside one plane (same directory). */
    std::map<std::string, std::vector<TokenProfile>> planes;
    for (const std::string& rel : files) {
        TokenProfile profile;
        if (!profile_of(fs::path(inputs.repo_root) / rel, rel, inputs.duplicate_min_tokens,
                        profile)) {
            continue;
        }
        planes[fs::path(rel).parent_path().generic_string()].push_back(std::move(profile));
    }
    for (auto& [plane, profiles] : planes) {
        (void)plane;
        std::sort(profiles.begin(), profiles.end(),
                  [](const TokenProfile& a, const TokenProfile& b) { return a.file < b.file; });
        for (size_t i = 0; i < profiles.size(); ++i) {
            for (size_t j = i + 1; j < profiles.size(); ++j) {
                const double c = cosine(profiles[i], profiles[j]);
                if (c > inputs.duplicate_threshold) {
                    scan.duplicate_pairs.push_back(
                        DuplicatePair{profiles[i].file, profiles[j].file, c});
                }
            }
        }
    }
    std::sort(scan.duplicate_pairs.begin(), scan.duplicate_pairs.end(),
              [](const DuplicatePair& a, const DuplicatePair& b) {
                  if (a.a != b.a) return a.a < b.a;
                  if (a.b != b.b) return a.b < b.b;
                  return a.cosine > b.cosine;
              });
    scan.vector.duplicate_mechanism_pairs =
        EntropyMetric::of(static_cast<uint64_t>(scan.duplicate_pairs.size()));

    /* Orphaned CLI flags: declared as a literal but never in a parse context
     * in any production file (cross-file wiring counts). */
    for (const std::string& rel : files) {
        std::string text;
        if (read_text(fs::path(inputs.repo_root) / rel, text)) {
            collect_flags(text, declared_flags, parsed_flags);
        }
    }
    for (const auto& [flag, declared] : declared_flags) {
        (void)declared;
        if (parsed_flags.count(flag) == 0) scan.orphaned_cli_flags.push_back(flag);
    }
    std::sort(scan.orphaned_cli_flags.begin(), scan.orphaned_cli_flags.end());
    scan.vector.orphaned_cli_flags =
        EntropyMetric::of(static_cast<uint64_t>(scan.orphaned_cli_flags.size()));

    scan.nodata = scan.vector.nodata();
    return scan;
}

/* --------------------------------- ratchet -------------------------------- */

namespace {

struct RatchetItem {
    const char* name;
    EntropyMetric EntropyVector::*member;
    const char* block_code;
    bool warn_only;
};

const RatchetItem kItems[] = {
    {"unreachable_prod_symbols", &EntropyVector::unreachable_prod_symbols,
     "RED:unreachable-symbol-regression", false},
    {"built_only_module_count", &EntropyVector::built_only_module_count,
     "RED:built-only-module-regression", false},
    {"sheaf_h1_obstructions", &EntropyVector::sheaf_h1_obstructions,
     "RED:sheaf-h1-regression", false},
    {"duplicate_mechanism_pairs", &EntropyVector::duplicate_mechanism_pairs,
     "WARN:duplicate-mechanism", true},
    {"orphaned_cli_flags", &EntropyVector::orphaned_cli_flags,
     "RED:orphaned-cli-flag-regression", false},
};

} // namespace

EntropyRatchet::EntropyRatchet(EntropyVector baseline) : baseline_(std::move(baseline)) {}

const char* EntropyRatchet::status_name(Status status) noexcept {
    switch (status) {
        case Status::Pass: return "pass";
        case Status::Warn: return "warn";
        case Status::Blocked: return "blocked";
        case Status::NoData: return "nodata";
    }
    return "nodata";
}

EntropyRatchet::Verdict EntropyRatchet::observe(const EntropyVector& current) {
    Verdict verdict;
    verdict.observed = current;
    EntropyVector next = baseline_;
    bool blocked = false;
    bool warned = false;
    bool nodata = false;
    for (const RatchetItem& item : kItems) {
        const EntropyMetric& cur = current.*item.member;
        const EntropyMetric& base = baseline_.*item.member;
        EntropyMetric& out = next.*item.member;
        if (!cur.ok()) {
            nodata = true;
            if (verdict.code.empty()) verdict.code = cur.nodata;
            out = base;
            continue;
        }
        if (!base.ok()) {
            out = cur; /* first observation establishes the baseline */
            continue;
        }
        if (*cur.value > *base.value) {
            if (verdict.detail.empty()) {
                verdict.detail = std::string(item.name) + ": " + std::to_string(*base.value) +
                                 " -> " + std::to_string(*cur.value);
            }
            if (item.warn_only) {
                warned = true;
                if (verdict.code.empty()) verdict.code = item.block_code;
                out = base; /* monotone: the ratchet never rises */
            } else {
                blocked = true;
                if (verdict.code.empty() || verdict.code.rfind("WARN:", 0) == 0) {
                    verdict.code = item.block_code;
                }
                out = base;
            }
        } else {
            out = cur; /* equal or lower: ratchet down */
        }
    }
    if (blocked) {
        verdict.status = Status::Blocked;
        verdict.accepted = baseline_;
        if (verdict.code.rfind("NODATA:", 0) == 0 || verdict.code.empty()) {
            verdict.code = "RED:entropy-regression";
        }
    } else {
        verdict.accepted = next;
        baseline_ = next;
        if (warned) {
            verdict.status = Status::Warn;
        } else if (nodata) {
            verdict.status = Status::NoData;
        } else {
            verdict.status = Status::Pass;
            verdict.code = "OK";
        }
    }
    return verdict;
}

std::string EntropyRatchet::receipt_sha256() const { return sha_hex(metrics_json(baseline_)); }

std::string EntropyRatchet::to_json() const {
    std::ostringstream o;
    o << '{';
    o << "\"metrics\":" << metrics_json(baseline_) << ',';
    o << "\"receipt_sha256\":\"" << receipt_sha256() << "\",";
    o << "\"schema\":\"cyber.entropy_ratchet.v1\"";
    o << '}';
    return o.str();
}

std::optional<EntropyRatchet> EntropyRatchet::load(const fs::path& json_path, std::string* err) {
    if (err) err->clear();
    std::string text;
    if (!read_text(json_path, text)) {
        if (err) *err = "NODATA:ratchet-unreadable:" + json_path.string();
        return std::nullopt;
    }
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok) {
        if (err) *err = std::string("NODATA:ratchet-unparsable:") + json::parse_error_name(parsed.error);
        return std::nullopt;
    }
    const json::Value* metrics = parsed.value.find("metrics");
    if (metrics == nullptr || metrics->kind != json::Value::Kind::Object) {
        if (err) *err = "NODATA:ratchet-missing-metrics";
        return std::nullopt;
    }
    EntropyVector v;
    v.unreachable_prod_symbols = metric_from_json(*metrics, "unreachable_prod_symbols");
    v.built_only_module_count = metric_from_json(*metrics, "built_only_module_count");
    v.sheaf_h1_obstructions = metric_from_json(*metrics, "sheaf_h1_obstructions");
    v.duplicate_mechanism_pairs = metric_from_json(*metrics, "duplicate_mechanism_pairs");
    v.orphaned_cli_flags = metric_from_json(*metrics, "orphaned_cli_flags");
    EntropyRatchet ratchet(v);
    std::string receipt;
    if (json::read_string(parsed.value, "receipt_sha256", &receipt) && !receipt.empty() &&
        receipt != ratchet.receipt_sha256()) {
        if (err) *err = "NODATA:ratchet-receipt-mismatch";
        return std::nullopt;
    }
    return ratchet;
}

bool EntropyRatchet::save(const fs::path& json_path, std::string* err) const {
    if (err) err->clear();
    std::ofstream out(json_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (err) *err = "NODATA:ratchet-unwritable:" + json_path.string();
        return false;
    }
    const std::string text = to_json();
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.put('\n');
    if (!out) {
        if (err) *err = "NODATA:ratchet-write-failed:" + json_path.string();
        return false;
    }
    return true;
}

} // namespace cyber::arch
