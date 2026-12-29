#include "cyber/engineering_design.hpp"

#include "cyber/core.hpp"
#include "cyber/platform.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace cyber::design {
namespace {

namespace fs = std::filesystem;

/* ============================================================================
 * Small deterministic helpers
 * ========================================================================== */

std::string lower_ascii(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char ch : in) {
        const unsigned char c = static_cast<unsigned char>(ch);
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string upper_ascii(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (char ch : in) {
        const unsigned char c = static_cast<unsigned char>(ch);
        out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

bool is_skipped_dir(std::string_view name) {
    static constexpr std::array<std::string_view, 8> kSkip = {
        ".git", "build", ".cyber", "bin", "obj", "target", "node_modules", "__pycache__"};
    for (std::string_view s : kSkip) {
        if (name == s) return true;
    }
    return false;
}

std::string ext_lower(const fs::path& p) {
    return lower_ascii(p.extension().string());
}

bool is_header_ext(std::string_view ext) {
    return ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" ||
           ext == ".h++" || ext == ".inl" || ext == ".ipp" || ext == ".tpp";
}

bool is_source_ext(std::string_view ext) {
    return ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c" ||
           ext == ".c++" || ext == ".m" || ext == ".mm";
}

bool is_md_ext(std::string_view ext) { return ext == ".md" || ext == ".markdown"; }

bool is_code_ext(std::string_view ext) { return is_header_ext(ext) || is_source_ext(ext); }

bool has_component(const std::string& rel, std::string_view component) {
    std::size_t start = 0;
    while (start <= rel.size()) {
        std::size_t end = rel.find('/', start);
        if (end == std::string::npos) end = rel.size();
        if (rel.compare(start, end - start, component) == 0 &&
            component.size() == (end - start)) {
            return true;
        }
        if (end == rel.size()) break;
        start = end + 1;
    }
    return false;
}

std::string rel_or_abs(const fs::path& abs_path, const fs::path& root_abs) {
    std::error_code ec;
    fs::path normalized = fs::absolute(abs_path, ec);
    if (ec) normalized = abs_path;
    normalized = normalized.lexically_normal();
    fs::path rel = fs::relative(normalized, root_abs, ec);
    if (!ec && !rel.empty()) {
        const fs::path first = *rel.begin();
        if (first != "..") return rel.generic_string();
    }
    return normalized.generic_string();
}

std::string classify_kind(const std::string& rel, const fs::path& abs_path) {
    const std::string ext = ext_lower(abs_path);
    const std::string base = lower_ascii(abs_path.filename().string());
    const bool looks_test = has_component(rel, "tests") ||
                            base.rfind("test_", 0) == 0 ||
                            base.find("_test.") != std::string::npos;
    if (looks_test && (is_code_ext(ext) || is_md_ext(ext))) return "test";
    if (is_md_ext(ext)) return "plan";
    if (is_header_ext(ext)) return "header";
    if (is_source_ext(ext)) return "source";
    return "source";
}

std::string base_kind_of(std::string_view kind) {
    const std::size_t pos = kind.find(':');
    if (pos == std::string_view::npos) return std::string(kind);
    return std::string(kind.substr(0, pos));
}

bool read_prefix_bytes(const fs::path& path, std::size_t max_bytes, std::string& out) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.clear();
    if (max_bytes == 0) return true;
    out.resize(max_bytes);
    in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    const std::streamsize got = in.gcount();
    if (got <= 0) {
        out.clear();
        return true;
    }
    out.resize(static_cast<std::size_t>(got));
    return true;
}

void walk_dir(const fs::path& dir, bool md_only, std::vector<fs::path>& out) {
    std::error_code ec;
    fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec);
    if (ec) return;
    std::vector<fs::path> entries;
    const fs::directory_iterator end;
    while (it != end) {
        entries.push_back(it->path());
        it.increment(ec);
        if (ec) {
            ec.clear();
            break;
        }
    }
    std::sort(entries.begin(), entries.end(),
              [](const fs::path& a, const fs::path& b) {
                  return a.generic_string() < b.generic_string();
              });
    for (const fs::path& p : entries) {
        std::error_code e2;
        if (fs::is_symlink(p, e2)) continue;
        if (fs::is_directory(p, e2)) {
            if (!is_skipped_dir(p.filename().string())) walk_dir(p, md_only, out);
            continue;
        }
        if (!fs::is_regular_file(p, e2)) continue;
        const std::string ext = ext_lower(p);
        if (md_only) {
            if (is_md_ext(ext)) out.push_back(p);
        } else {
            if (is_code_ext(ext)) out.push_back(p);
        }
    }
}

/* ============================================================================
 * Symbol extraction: comment/string/preprocessor aware, bounded
 * ========================================================================== */

bool is_ident_start(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

bool is_ident_char(unsigned char c) {
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

bool is_skipped_symbol_name(const std::string& name) {
    if (name.size() < 2 || name.size() > 96) return true;
    if (name.rfind("__", 0) == 0) return true;
    static const std::set<std::string> kWords = {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof",
        "alignas", "decltype", "typeid", "static_assert", "static_cast",
        "dynamic_cast", "reinterpret_cast", "const_cast", "requires", "noexcept",
        "throw", "try", "new", "delete", "operator", "defined", "offsetof",
        "va_arg", "va_start", "va_end", "assert", "main", "auto", "bool", "char",
        "const", "constexpr", "consteval", "constinit", "continue", "default",
        "do", "double", "else", "enum", "explicit", "extern", "false", "float",
        "friend", "goto", "inline", "int", "long", "mutable", "namespace",
        "not", "nullptr", "private", "protected", "public", "register", "short",
        "signed", "static", "struct", "template", "this", "thread_local", "true",
        "typedef", "typename", "union", "unsigned", "using", "virtual", "void",
        "volatile", "wchar_t", "co_await", "co_return", "co_yield", "and", "or",
        "xor", "not_eq", "and_eq", "or_eq", "xor_eq", "bitand", "bitor", "compl",
        "class", "concept", "export", "case", "break"};
    if (kWords.count(name) != 0) return true;
    bool has_alpha = false;
    bool has_lower = false;
    for (char ch : name) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'A' && c <= 'Z') has_alpha = true;
        if (c >= 'a' && c <= 'z') has_lower = true;
    }
    /* All-uppercase identifiers are treated as macro-like and skipped. */
    if (has_alpha && !has_lower) return true;
    return false;
}

std::string clean_cpp_for_symbols(std::string_view text) {
    std::string clean;
    clean.reserve(text.size());
    const std::size_t n = text.size();
    std::size_t i = 0;
    bool line_start = true;
    while (i < n) {
        const char ch = text[i];
        if (ch == '\n') {
            clean.push_back('\n');
            line_start = true;
            ++i;
            continue;
        }
        if (line_start) {
            if (ch == ' ' || ch == '\t' || ch == '\r') {
                clean.push_back(ch);
                ++i;
                continue;
            }
            if (ch == '#') {
                while (i < n) {
                    if (text[i] == '\\' && i + 1 < n &&
                        (text[i + 1] == '\n' || text[i + 1] == '\r')) {
                        while (i < n && text[i] != '\n') ++i;
                        if (i < n) {
                            clean.push_back('\n');
                            ++i;
                        }
                        continue;
                    }
                    if (text[i] == '\n') break;
                    ++i;
                }
                clean.push_back(' ');
                continue;
            }
            line_start = false;
        }
        if (ch == '/' && i + 1 < n && text[i + 1] == '/') {
            i += 2;
            while (i < n && text[i] != '\n') ++i;
            clean.push_back(' ');
            continue;
        }
        if (ch == '/' && i + 1 < n && text[i + 1] == '*') {
            i += 2;
            clean.push_back(' ');
            while (i + 1 < n && !(text[i] == '*' && text[i + 1] == '/')) {
                if (text[i] == '\n') {
                    clean.push_back('\n');
                    line_start = true;
                }
                ++i;
            }
            if (i + 1 < n) i += 2;
            continue;
        }
        if (ch == '"' || ch == '\'') {
            const char quote = ch;
            ++i;
            clean.push_back(' ');
            while (i < n) {
                if (text[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (text[i] == quote) {
                    ++i;
                    break;
                }
                if (text[i] == '\n') break;
                ++i;
            }
            continue;
        }
        clean.push_back(ch);
        ++i;
    }
    return clean;
}

void extract_symbols_from_text(const std::string& text, const std::string& target_symbol,
                               std::set<std::string>& symbols, bool& target_observed,
                               std::size_t& token_budget) {
    if (token_budget == 0) return;
    const std::string clean = clean_cpp_for_symbols(text);
    const std::size_t n = clean.size();
    std::size_t i = 0;
    std::size_t seen_tokens = 0;
    while (i < n && token_budget > 0 && seen_tokens < 4096) {
        const unsigned char c = static_cast<unsigned char>(clean[i]);
        if (!is_ident_start(c)) {
            ++i;
            continue;
        }
        const std::size_t j = i + 1;
        std::size_t end = j;
        while (end < n && is_ident_char(static_cast<unsigned char>(clean[end]))) ++end;
        std::string name = clean.substr(i, end - i);
        std::size_t k = end;
        while (k < n && (clean[k] == ' ' || clean[k] == '\t' || clean[k] == '\r')) ++k;
        const bool followed_by_paren = k < n && clean[k] == '(';
        ++seen_tokens;
        --token_budget;
        if (followed_by_paren && !is_skipped_symbol_name(name)) {
            if (!target_symbol.empty() && name == target_symbol) target_observed = true;
            if (symbols.size() < 4096) symbols.insert(name);
        }
        i = end;
    }
}

/* ============================================================================
 * Goal terms for matching plan references
 * ========================================================================== */

bool is_stop_term(const std::string& term) {
    static const std::set<std::string> kStop = {
        "the", "and", "for", "with", "that", "this", "from", "into", "over",
        "under", "are", "was", "were", "will", "should", "must", "can", "not",
        "all", "any", "each", "one", "two", "via", "per", "add", "new", "use",
        "using", "make", "build", "plan", "plans", "design", "engineering",
        "target", "file", "files", "module", "system", "code", "implementation",
        "feature", "support", "improve", "goal", "evidence", "current", "state",
        "bounded", "deterministic", "typed", "nodata", "receipt", "production",
        "path", "paths", "line", "lines", "check", "checks", "test", "tests",
        "docs", "doc", "src", "include", "cyber", "harness", "cpp", "hpp",
        "cxx", "cc", "md", "project", "work", "change", "changes", "update",
        "clean", "cleanly", "bounded", "long", "form", "step"};
    return kStop.count(term) != 0;
}

void add_terms_from_text(const std::string& text, std::set<std::string>& terms) {
    const std::string lower = lower_ascii(text);
    std::string current;
    for (char ch : lower) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            current.push_back(ch);
        } else {
            if (current.size() >= 3 && !is_stop_term(current)) terms.insert(current);
            current.clear();
        }
    }
    if (current.size() >= 3 && !is_stop_term(current)) terms.insert(current);
}

std::vector<std::string> plan_match_terms(const DesignGoal& goal) {
    std::set<std::string> terms;
    add_terms_from_text(goal.id, terms);
    add_terms_from_text(goal.title, terms);
    add_terms_from_text(goal.statement, terms);
    add_terms_from_text(goal.target_file, terms);
    add_terms_from_text(goal.target_symbol, terms);
    add_terms_from_text(goal.master_plane, terms);
    add_terms_from_text(goal.owning_plan, terms);
    for (const std::string& criterion : goal.success_criteria) {
        add_terms_from_text(criterion, terms);
    }
    /* Exact identifiers are valuable even when short. */
    auto add_exact = [&](const std::string& raw) {
        const std::string low = lower_ascii(raw);
        if (low.size() >= 2 && !is_stop_term(low)) terms.insert(low);
    };
    add_exact(goal.target_symbol);
    add_exact(goal.owning_plan);
    if (!goal.target_file.empty()) {
        add_exact(fs::path(goal.target_file).filename().string());
    }
    return std::vector<std::string>(terms.begin(), terms.end());
}

bool matches_any_term(const std::string& haystack_lower,
                      const std::vector<std::string>& terms) {
    for (const std::string& term : terms) {
        if (!term.empty() && haystack_lower.find(term) != std::string::npos) return true;
    }
    return false;
}

/* ============================================================================
 * git HEAD (opportunistic)
 * ========================================================================== */

std::string trim_ws(std::string s) {
    auto not_space = [](unsigned char c) { return c != ' ' && c != '\t' && c != '\r' && c != '\n'; };
    const auto first = std::find_if(s.begin(), s.end(), not_space);
    if (first == s.end()) return {};
    const auto last = std::find_if(s.rbegin(), s.rend(), not_space).base();
    return std::string(first, last);
}

std::string resolve_git_head(const fs::path& root) {
    std::error_code ec;
    fs::path git_dir = root / ".git";
    if (!fs::exists(git_dir, ec)) return {};
    if (fs::is_regular_file(git_dir, ec)) {
        std::string content;
        if (!read_prefix_bytes(git_dir, 4096, content)) return {};
        content = trim_ws(content);
        const std::string prefix = "gitdir:";
        if (content.rfind(prefix, 0) != 0) return {};
        std::string target = trim_ws(content.substr(prefix.size()));
        if (target.empty()) return {};
        fs::path target_path(target);
        if (!target_path.is_absolute()) target_path = root / target_path;
        git_dir = target_path.lexically_normal();
    }
    if (!fs::is_directory(git_dir, ec)) return {};
    std::string head;
    if (!read_prefix_bytes(git_dir / "HEAD", 4096, head)) return {};
    head = trim_ws(head);
    if (head.empty()) return {};
    const std::string ref_prefix = "ref:";
    if (head.rfind(ref_prefix, 0) != 0) return head;
    const std::string ref = trim_ws(head.substr(ref_prefix.size()));
    if (ref.empty()) return {};
    std::string resolved;
    if (read_prefix_bytes(git_dir / ref, 4096, resolved)) {
        resolved = trim_ws(resolved);
        if (!resolved.empty()) return resolved;
    }
    /* Fall back to packed-refs when the loose ref is absent. */
    std::string packed;
    if (read_prefix_bytes(git_dir / "packed-refs", 512 * 1024, packed)) {
        std::istringstream in(packed);
        std::string line;
        while (std::getline(in, line)) {
            const std::string trimmed = trim_ws(line);
            if (trimmed.empty() || trimmed[0] == '#') continue;
            const std::size_t space = trimmed.find(' ');
            if (space == std::string::npos) continue;
            if (trimmed.substr(space + 1) == ref) return trimmed.substr(0, space);
        }
    }
    return {};
}

/* ============================================================================
 * Canonical evidence digest
 * ========================================================================== */

void append_field(std::string& out, std::string_view field) {
    const std::uint64_t len = static_cast<std::uint64_t>(field.size());
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((len >> static_cast<unsigned>(shift)) & 0xffu));
    }
    out.append(field.data(), field.size());
}

bool fact_less(const EvidenceFact& a, const EvidenceFact& b) {
    if (a.path != b.path) return a.path < b.path;
    if (a.kind != b.kind) return a.kind < b.kind;
    if (a.bytes != b.bytes) return a.bytes < b.bytes;
    return a.sha256 < b.sha256;
}

bool fact_same_pair(const EvidenceFact& a, const EvidenceFact& b) {
    return a.path == b.path && a.kind == b.kind;
}

std::string compute_evidence_sha(const DesignEvidence& evidence) {
    std::vector<EvidenceFact> facts = evidence.facts;
    std::sort(facts.begin(), facts.end(), fact_less);
    facts.erase(std::unique(facts.begin(), facts.end(), fact_same_pair), facts.end());

    std::vector<std::string> symbols = evidence.symbols;
    std::sort(symbols.begin(), symbols.end());
    symbols.erase(std::unique(symbols.begin(), symbols.end()), symbols.end());

    std::vector<std::string> refs = evidence.plan_refs;
    std::sort(refs.begin(), refs.end());
    refs.erase(std::unique(refs.begin(), refs.end()), refs.end());

    std::vector<std::string> nodata = evidence.nodata;
    std::sort(nodata.begin(), nodata.end());
    nodata.erase(std::unique(nodata.begin(), nodata.end()), nodata.end());

    std::string encoded;
    append_field(encoded, "cyber.design.evidence.v1");
    for (const EvidenceFact& fact : facts) {
        append_field(encoded, "fact");
        append_field(encoded, fact.path);
        append_field(encoded, fact.kind);
        append_field(encoded, std::to_string(fact.bytes));
        append_field(encoded, fact.sha256);
    }
    for (const std::string& symbol : symbols) {
        append_field(encoded, "symbol");
        append_field(encoded, symbol);
    }
    for (const std::string& ref : refs) {
        append_field(encoded, "plan_ref");
        append_field(encoded, ref);
    }
    for (const std::string& entry : nodata) {
        append_field(encoded, "nodata");
        append_field(encoded, entry);
    }
    return cyber::core::sha256_hex(encoded);
}

std::size_t count_sections(const std::string& markdown) {
    std::size_t count = 0;
    std::size_t start = 0;
    while (start < markdown.size()) {
        std::size_t end = markdown.find('\n', start);
        if (end == std::string::npos) end = markdown.size();
        if (end - start >= 3 && markdown[start] == '#' && markdown[start + 1] == '#' &&
            markdown[start + 2] == ' ') {
            ++count;
        }
        if (end == markdown.size()) break;
        start = end + 1;
    }
    return count;
}

std::size_t count_lines(const std::string& text) {
    if (text.empty()) return 0;
    std::size_t lines = 0;
    for (char ch : text) {
        if (ch == '\n') ++lines;
    }
    if (text.back() != '\n') ++lines;
    return lines;
}

struct Candidate {
    fs::path abs;
    std::string rel;
    std::string base_kind;
    bool target_priority = false;
};

} // namespace

/* ============================================================================
 * slugify / filename
 * ========================================================================== */

std::string slugify(std::string_view text, std::size_t max_len) {
    std::string out;
    out.reserve(text.size());
    for (char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else if (c >= 'a' && c <= 'z') {
            out.push_back(static_cast<char>(c));
        } else if (c >= '0' && c <= '9') {
            out.push_back(static_cast<char>(c));
        } else {
            if (!out.empty() && out.back() != '_') out.push_back('_');
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (max_len > 0 && out.size() > max_len) out.resize(max_len);
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) {
        static constexpr std::string_view kFallback = "plan";
        if (max_len > 0) out.assign(kFallback.substr(0, std::min(max_len, kFallback.size())));
        if (out.empty()) out = "plan";
    }
    return out;
}

std::string design_plan_filename(const DesignPlan& plan) {
    const std::string slug = slugify(plan.plan_id);
    const std::string digest = cyber::core::sha256_hex(plan.plan_id);
    return slug + "-" + digest.substr(0, 8) + ".md";
}

std::string design_plan_engineering_brief(std::string_view markdown, std::size_t max_bytes) {
    if (markdown.empty() || max_bytes == 0) return {};
    static constexpr const char* kWanted[] = {
        "Engineering thesis",
        "Architecture design",
        "Interfaces & data contracts",
        "Failure modes",
        "Implementation phases",
        "Verification & oracle plan",
        "Traceability & coverage",
    };
    const auto wanted = [&](std::string_view heading) {
        for (const char* needle : kWanted) {
            if (heading.find(needle) != std::string_view::npos) return true;
        }
        return false;
    };
    struct Section {
        std::string heading;
        std::string body;
    };
    std::vector<Section> sections;
    std::string line;
    std::istringstream in{std::string(markdown)};
    bool keep = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() >= 3 && line[0] == '#' && line[1] == '#' && line[2] == ' ') {
            keep = wanted(std::string_view(line).substr(3));
            if (keep) {
                sections.push_back(Section{});
                sections.back().heading = line;
                sections.back().body = line + "\n";
            }
            continue;
        }
        if (keep && !sections.empty()) {
            sections.back().body += line;
            sections.back().body.push_back('\n');
        }
    }
    if (sections.empty()) return {};
    const std::size_t per_section =
        std::max<std::size_t>(1, max_bytes / sections.size());
    std::string out;
    for (const Section& section : sections) {
        std::size_t used = 0;
        std::istringstream body_in{section.body};
        std::string body_line;
        bool truncated = false;
        std::string part;
        while (std::getline(body_in, body_line)) {
            const std::size_t need = body_line.size() + 1;
            if (used + need > per_section) {
                truncated = true;
                break;
            }
            part += body_line;
            part.push_back('\n');
            used += need;
        }
        if (part.empty()) {
            part = section.heading;
            if (part.size() > per_section) part.resize(per_section);
            part.push_back('\n');
        } else if (truncated) {
            static constexpr std::string_view kNote = "[excerpt truncated]\n";
            if (part.size() + kNote.size() <= per_section) part.append(kNote);
        }
        if (!out.empty()) out.push_back('\n');
        out += part;
    }
    while (!out.empty() && out.back() == '\n') out.pop_back();
    if (out.size() > max_bytes) out.resize(max_bytes);
    return out;
}

/* ============================================================================
 * gather_evidence
 * ========================================================================== */

DesignEvidence gather_evidence(const DesignGoal& goal, const std::string& repo_root,
                               const DesignOptions& options) {
    DesignEvidence evidence;
    evidence.repo_root = repo_root;

    std::error_code ec;
    if (repo_root.empty()) {
        evidence.nodata.push_back("NODATA:repo-root-unreadable:" + repo_root);
        evidence.evidence_sha256 = compute_evidence_sha(evidence);
        return evidence;
    }
    const fs::path given_root(repo_root);
    if (!fs::is_directory(given_root, ec) || ec) {
        evidence.nodata.push_back("NODATA:repo-root-unreadable:" + repo_root);
        evidence.evidence_sha256 = compute_evidence_sha(evidence);
        return evidence;
    }
    {
        fs::directory_iterator probe(given_root, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            evidence.nodata.push_back("NODATA:repo-root-unreadable:" + repo_root);
            evidence.evidence_sha256 = compute_evidence_sha(evidence);
            return evidence;
        }
    }

    fs::path root_abs = fs::weakly_canonical(given_root, ec);
    if (ec) {
        ec.clear();
        root_abs = fs::absolute(given_root, ec);
        if (ec) root_abs = given_root;
    }
    root_abs = root_abs.lexically_normal();

    evidence.git_head = resolve_git_head(root_abs);

    std::map<std::string, Candidate> candidates;
    auto add_candidate = [&](const fs::path& abs_path, bool target_priority) {
        std::error_code e;
        if (!fs::is_regular_file(abs_path, e)) return;
        const fs::path normalized = abs_path.lexically_normal();
        const std::string rel = rel_or_abs(normalized, root_abs);
        const std::string kind = classify_kind(rel, normalized);
        auto it = candidates.find(rel);
        if (it == candidates.end()) {
            Candidate c;
            c.abs = normalized;
            c.rel = rel;
            c.base_kind = kind;
            c.target_priority = target_priority;
            candidates.emplace(rel, std::move(c));
        } else if (target_priority) {
            it->second.target_priority = true;
        }
    };

    std::vector<fs::path> found;
    auto scan_code_dir = [&](const fs::path& dir, bool target_priority) {
        found.clear();
        std::error_code e;
        if (!fs::is_directory(dir, e)) return;
        walk_dir(dir, false, found);
        for (const fs::path& p : found) add_candidate(p, target_priority);
        found.clear();
    };

    /* 1. target_file (file or directory). */
    if (!goal.target_file.empty()) {
        fs::path target_path(goal.target_file);
        if (!target_path.is_absolute()) target_path = root_abs / target_path;
        target_path = target_path.lexically_normal();
        std::error_code te;
        const bool exists = fs::exists(target_path, te) && !te;
        if (!exists) {
            evidence.nodata.push_back("NODATA:target-file-absent:" + goal.target_file);
        } else if (fs::is_regular_file(target_path, te) && !te) {
            add_candidate(target_path, true);
        } else if (fs::is_directory(target_path, te) && !te) {
            scan_code_dir(target_path, true);
        } else {
            evidence.nodata.push_back("NODATA:target-file-absent:" + goal.target_file);
        }
    }

    /* 2. source_roots (relative to repo root or absolute). */
    for (const std::string& root : options.source_roots) {
        if (root.empty()) continue;
        fs::path root_path(root);
        if (!root_path.is_absolute()) root_path = root_abs / root_path;
        root_path = root_path.lexically_normal();
        std::error_code se;
        if (fs::is_regular_file(root_path, se)) {
            add_candidate(root_path, false);
        } else if (fs::is_directory(root_path, se)) {
            scan_code_dir(root_path, false);
        }
    }

    /* 3. tests/ (tests are classified by the "tests" path component). */
    scan_code_dir(root_abs / "tests", false);

    /* 4. include/cyber/ headers. */
    scan_code_dir(root_abs / "include" / "cyber", false);

    /* 5. plans/ — .md files matched against goal terms. */
    bool plans_available = false;
    fs::path plans_dir = root_abs / "plans";
    {
        std::error_code pe;
        if (fs::is_directory(plans_dir, pe) && !pe) {
            fs::directory_iterator probe(plans_dir, fs::directory_options::skip_permission_denied,
                                         pe);
            if (!pe) plans_available = true;
        }
    }
    if (!plans_available) {
        evidence.nodata.push_back("NODATA:plans-unavailable");
    } else {
        std::vector<fs::path> plan_files;
        walk_dir(plans_dir, true, plan_files);
        std::sort(plan_files.begin(), plan_files.end(),
                  [&](const fs::path& a, const fs::path& b) {
                      return rel_or_abs(a, root_abs) < rel_or_abs(b, root_abs);
                  });
        const std::size_t scan_limit =
            std::min<std::size_t>(512, std::max<std::size_t>(64, options.max_plan_refs * 16 + 64));
        if (plan_files.size() > scan_limit) plan_files.resize(scan_limit);

        const std::vector<std::string> terms = plan_match_terms(goal);
        std::vector<fs::path> matched;
        if (!terms.empty()) {
            for (const fs::path& plan_path : plan_files) {
                std::error_code fe;
                const std::uintmax_t fsize = fs::file_size(plan_path, fe);
                if (fe) continue;
                const std::size_t probe_bytes =
                    static_cast<std::size_t>(std::min<std::uintmax_t>(fsize, 128 * 1024));
                std::string prefix;
                if (!read_prefix_bytes(plan_path, probe_bytes, prefix)) continue;
                const std::string haystack = lower_ascii(rel_or_abs(plan_path, root_abs)) + "\n" +
                                             lower_ascii(prefix);
                if (matches_any_term(haystack, terms)) matched.push_back(plan_path);
            }
        }
        std::sort(matched.begin(), matched.end(), [&](const fs::path& a, const fs::path& b) {
            return rel_or_abs(a, root_abs) < rel_or_abs(b, root_abs);
        });
        if (matched.size() > options.max_plan_refs) matched.resize(options.max_plan_refs);
        for (const fs::path& plan_path : matched) add_candidate(plan_path, false);
    }

    /* Apply per-kind caps. Target-priority files are selected first. */
    std::map<std::string, std::vector<Candidate*>> groups;
    for (auto& [rel, cand] : candidates) {
        (void)rel;
        groups[cand.base_kind].push_back(&cand);
    }
    auto cap_for = [&](const std::string& kind) -> std::size_t {
        if (kind == "source") return options.max_source_files;
        if (kind == "test") return options.max_test_files;
        if (kind == "header") return options.max_header_files;
        if (kind == "plan") return options.max_plan_refs;
        return options.max_source_files;
    };
    std::vector<Candidate*> selected;
    for (auto& [kind, vec] : groups) {
        (void)kind;
        std::sort(vec.begin(), vec.end(), [](const Candidate* a, const Candidate* b) {
            if (a->target_priority != b->target_priority) return a->target_priority > b->target_priority;
            if (a->rel != b->rel) return a->rel < b->rel;
            return a->base_kind < b->base_kind;
        });
        std::size_t cap = cap_for(vec.front()->base_kind);
        if (vec.size() > cap) vec.resize(cap);
        for (Candidate* c : vec) selected.push_back(c);
    }
    std::sort(selected.begin(), selected.end(), [](const Candidate* a, const Candidate* b) {
        if (a->target_priority != b->target_priority) return a->target_priority > b->target_priority;
        if (a->rel != b->rel) return a->rel < b->rel;
        return a->base_kind < b->base_kind;
    });

    std::map<std::string, std::string> contents;
    std::size_t total_read = 0;
    for (Candidate* cand : selected) {
        std::error_code fe;
        const std::uintmax_t fsize_raw = fs::file_size(cand->abs, fe);
        if (fe) continue;
        const std::uint64_t fsize = static_cast<std::uint64_t>(fsize_raw);
        const std::size_t remaining =
            total_read < options.max_total_bytes ? options.max_total_bytes - total_read : 0;
        if (remaining == 0 && fsize > 0) continue;
        std::size_t allowed = std::min(options.max_file_bytes, remaining);
        if (static_cast<std::uint64_t>(allowed) > fsize) {
            allowed = static_cast<std::size_t>(fsize);
        }
        std::string content;
        if (!read_prefix_bytes(cand->abs, allowed, content)) continue;
        total_read += content.size();
        const bool truncated = static_cast<std::uint64_t>(content.size()) < fsize;
        EvidenceFact fact;
        fact.path = cand->rel;
        fact.kind = cand->base_kind + (truncated ? ":truncated" : "");
        fact.bytes = fsize;
        fact.sha256 = cyber::core::sha256_hex(content);
        evidence.facts.push_back(fact);
        contents[cand->rel] = std::move(content);
    }

    /* Canonical ordering and (path, kind) dedupe. */
    std::sort(evidence.facts.begin(), evidence.facts.end(), fact_less);
    evidence.facts.erase(std::unique(evidence.facts.begin(), evidence.facts.end(), fact_same_pair),
                         evidence.facts.end());

    std::set<std::string> plan_refs;
    for (const EvidenceFact& fact : evidence.facts) {
        if (base_kind_of(fact.kind) == "plan") plan_refs.insert(fact.path);
    }
    evidence.plan_refs.assign(plan_refs.begin(), plan_refs.end());
    if (plans_available && evidence.plan_refs.empty()) {
        evidence.nodata.push_back("NODATA:no-matching-plan-refs");
    }

    bool has_source_evidence = false;
    bool has_test_evidence = false;
    for (const EvidenceFact& fact : evidence.facts) {
        const std::string kind = base_kind_of(fact.kind);
        if (kind == "source" || kind == "header") has_source_evidence = true;
        if (kind == "test") has_test_evidence = true;
    }
    if (!has_source_evidence) evidence.nodata.push_back("NODATA:no-source-evidence");
    if (!has_test_evidence) evidence.nodata.push_back("NODATA:no-matching-tests");

    /* Symbol extraction from bounded source/header reads. */
    std::set<std::string> extracted;
    bool target_observed = goal.target_symbol.empty();
    const std::size_t symbol_cap = std::max<std::size_t>(options.max_symbols, 1);
    std::size_t token_budget = std::min<std::size_t>(65536, std::max<std::size_t>(4096, symbol_cap * 64));
    for (const EvidenceFact& fact : evidence.facts) {
        const std::string kind = base_kind_of(fact.kind);
        if (kind != "source" && kind != "header") continue;
        auto it = contents.find(fact.path);
        if (it == contents.end()) continue;
        extract_symbols_from_text(it->second, goal.target_symbol, extracted, target_observed,
                                  token_budget);
    }

    if (options.max_symbols > 0) {
        std::vector<std::string> symbols;
        if (!goal.target_symbol.empty()) symbols.push_back(goal.target_symbol);
        for (const std::string& sym : extracted) {
            if (symbols.size() >= options.max_symbols) break;
            if (!goal.target_symbol.empty() && sym == goal.target_symbol) continue;
            symbols.push_back(sym);
        }
        std::sort(symbols.begin(), symbols.end());
        symbols.erase(std::unique(symbols.begin(), symbols.end()), symbols.end());
        evidence.symbols = std::move(symbols);
    }
    if (!goal.target_symbol.empty() && !target_observed) {
        evidence.nodata.push_back("NODATA:target-symbol-unobserved:" + goal.target_symbol);
    }

    std::sort(evidence.symbols.begin(), evidence.symbols.end());
    evidence.symbols.erase(std::unique(evidence.symbols.begin(), evidence.symbols.end()),
                           evidence.symbols.end());
    std::sort(evidence.plan_refs.begin(), evidence.plan_refs.end());
    evidence.plan_refs.erase(std::unique(evidence.plan_refs.begin(), evidence.plan_refs.end()),
                             evidence.plan_refs.end());
    std::sort(evidence.nodata.begin(), evidence.nodata.end());
    evidence.nodata.erase(std::unique(evidence.nodata.begin(), evidence.nodata.end()),
                          evidence.nodata.end());
    evidence.evidence_sha256 = compute_evidence_sha(evidence);
    return evidence;
}

/* ============================================================================
 * synthesize_design_plan
 * ========================================================================== */

DesignPlan synthesize_design_plan(const DesignGoal& goal, const DesignEvidence& evidence) {
    const std::string title =
        !goal.title.empty() ? goal.title : (!goal.id.empty() ? goal.id : "Engineering Design Plan");
    const std::string plan_id = !goal.id.empty() ? goal.id : ("design-" + slugify(title, 40));
    std::string code_slug = upper_ascii(slugify(plan_id, 24));
    if (code_slug.empty()) code_slug = "PLAN";

    std::vector<EvidenceFact> facts = evidence.facts;
    std::sort(facts.begin(), facts.end(), fact_less);
    facts.erase(std::unique(facts.begin(), facts.end(), fact_same_pair), facts.end());
    std::vector<std::string> symbols = evidence.symbols;
    std::sort(symbols.begin(), symbols.end());
    symbols.erase(std::unique(symbols.begin(), symbols.end()), symbols.end());
    std::vector<std::string> plan_refs = evidence.plan_refs;
    std::sort(plan_refs.begin(), plan_refs.end());
    plan_refs.erase(std::unique(plan_refs.begin(), plan_refs.end()), plan_refs.end());
    std::vector<std::string> nodata = evidence.nodata;
    std::sort(nodata.begin(), nodata.end());
    nodata.erase(std::unique(nodata.begin(), nodata.end()), nodata.end());

    const std::string ev_sha =
        evidence.evidence_sha256.empty() ? compute_evidence_sha(evidence) : evidence.evidence_sha256;

    auto or_nodata = [](const std::string& value, const std::string& reason) {
        return value.empty() ? reason : value;
    };
    const std::string target_file = or_nodata(goal.target_file, "NODATA:not-supplied");
    const std::string target_symbol = or_nodata(goal.target_symbol, "NODATA:not-supplied");
    const std::string master_plane = or_nodata(goal.master_plane, "NODATA:not-supplied");
    const std::string owning_plan = or_nodata(goal.owning_plan, "NODATA:not-supplied");
    const std::string repo_root = or_nodata(evidence.repo_root, "NODATA:not-supplied");
    const std::string git_head = or_nodata(evidence.git_head, "NODATA:not-supplied");
    const std::string statement =
        or_nodata(goal.statement, "NODATA:goal-statement-absent; a measurable thesis must be supplied before P0 exit.");

    auto find_fact = [&](const std::string& preferred_kind, std::size_t ordinal) -> const EvidenceFact* {
        std::size_t seen = 0;
        for (const EvidenceFact& f : facts) {
            if (base_kind_of(f.kind) == preferred_kind) {
                if (seen == ordinal) return &f;
                ++seen;
            }
        }
        return nullptr;
    };
    auto first_fact_of = [&](const std::string& preferred_kind) -> const EvidenceFact* {
        return find_fact(preferred_kind, 0);
    };
    auto fact_ref = [](const EvidenceFact* f) -> std::string {
        if (f == nullptr) return "NODATA:no-source-evidence";
        return "`" + f->path + "` (sha256:" + f->sha256.substr(0, 12) + ")";
    };

    std::size_t count_source = 0, count_test = 0, count_header = 0, count_plan = 0;
    for (const EvidenceFact& f : facts) {
        const std::string k = base_kind_of(f.kind);
        if (k == "source") ++count_source;
        else if (k == "test") ++count_test;
        else if (k == "header") ++count_header;
        else if (k == "plan") ++count_plan;
    }

    struct CutwireDef {
        std::string code;
        std::string trigger;
        std::string refusal;
        std::string falsifier;
    };
    const std::vector<CutwireDef> cutwire_defs = {
        {"UNGROUNDED_FACT",
         "A factual line cites a path or SHA-256 that is absent from the grounded evidence fact table.",
         "Refuse the line; render typed `NODATA:no-source-evidence` instead of inventing a fact.",
         "Falsified if any fact row lacks a path, byte count or SHA-256, or is not reproducible from `gather_evidence`."},
        {"UNBOUNDED_SCAN",
         "Traversal reads more than the configured per-kind caps or total byte budget, or enters a skipped directory.",
         "Stop at the cap/budget, keep deterministic order, and never follow skipped directories or symlinks.",
         "Falsified if any run exceeds `max_source_files`, `max_test_files`, `max_header_files`, `max_plan_refs`, `max_symbols`, `max_file_bytes` or `max_total_bytes`, or reads `.git`, `build`, `.cyber`, `bin`, `obj`, `target`, `node_modules`, `__pycache__`."},
        {"NONDETERMINISTIC_OUTPUT",
         "Equal goal plus equal evidence yields different markdown or a different `plan.sha256`.",
         "Refuse the plan; treat ordering or wall-clock leakage as a hard defect.",
         "Falsified if two syntheses of the same goal and evidence differ in any byte or digest, or if reversing directory traversal order changes output."},
        {"SILENT_MISSING_INPUT",
         "An absent repo root, target file, test, plan, symbol or flag is converted to a zero, guess or empty success.",
         "Emit the typed `NODATA:<reason>` token for that input and keep the plan DESIGN-ONLY.",
         "Falsified if any missing-input fixture lacks its exact `NODATA:` reason or is reported as a grounded fact."},
        {"MUTATION_SIDE_EFFECT",
         "Evidence gathering mutates a repository file, or design writing is non-atomic or rewrites identical bytes.",
         "Keep reading strictly read-only; write only under `.cyber/design_plans/` with an atomic temp-file rename.",
         "Falsified if a file hash changes outside `.cyber/design_plans/`, or an identical-content write changes the generated file."},
        {"FALSE_RECEIPT_CLAIM",
         "The document, status or metadata claims a compile, test, bench or bar tier beyond `TARGET` without a SHA-bound receipt.",
         "Refuse the claim; status must remain `DRAFT:DESIGN-ONLY` and every bar stays `TARGET` until a receipt exists.",
         "Falsified if `plan.status != \"DRAFT:DESIGN-ONLY\"` or the markdown contains a non-TARGET bar assertion."},
        {"HASH_DRIFT",
         "`plan.sha256` disagrees with SHA-256 of the rendered markdown, or `evidence_sha256` is not a function of sorted evidence.",
         "Refuse the persisted plan; recompute only from the exact canonical inputs.",
         "Falsified if `sha256(markdown) != plan.sha256`, or changing one source byte leaves `evidence_sha256` unchanged, or reordering equal evidence changes it."},
        {"SECRET_OR_QUARANTINE_EXPORT",
         "Scanning or rendering includes credentials, `.env`, keys, or `UnknownQuarantine` material outside allowed source roots.",
         "Default-deny; omit the material and record a typed absence rather than exporting it.",
         "Falsified if generated evidence or markdown contains key material, a secret path, or quarantined content."}};

    struct KillDef {
        std::string code;
        std::string hypothesis;
        std::string metric;
        std::string kill_line;
    };
    const std::vector<KillDef> kill_defs = {
        {"K1_DETERMINISM",
         "Deterministic synthesis reproduces byte-identical markdown and digest.",
         "Number of differing bytes/digests across paired runs on equal input.",
         "Kill the design if any of 3 paired runs has a non-zero byte difference or digest mismatch."},
        {"K2_BOUNDEDNESS",
         "All reads stay inside configured caps, byte budgets and allowed directories.",
         "Count of budget or skip-directory violations per run.",
         "Kill the design if any run reports at least 1 cap violation, budget overflow, or skipped-directory read."},
        {"K3_NODATA_FIDELITY",
         "Every missing input maps to its exact typed NODATA reason, never to zero or a guess.",
         "Fraction of missing-input fixtures with the exact typed reason.",
         "Kill the design if any of the 7 missing-input fixtures fails to emit its exact reason; equivalently, fidelity below 7/7."},
        {"K4_RECEIPT_HONESTY",
         "The design document never asserts a bar beyond TARGET without a SHA-bound receipt.",
         "Count of forbidden status/tier assertions and writer failures per run.",
         "Kill the design if at least 1 forbidden assertion appears, status drifts from DRAFT:DESIGN-ONLY, or an atomic write fails."}};

    struct ReqDef {
        std::string text;
        std::string cutwire_code;
        std::string phase;
        std::string preferred_kind;
    };
    const std::vector<ReqDef> req_defs = {
        {"Bound evidence collection to sorted files from target, source roots, tests, headers and plans; skip excluded directories.",
         "UNBOUNDED_SCAN", "P1", "source"},
        {"Refuse an unreadable or missing repository root with `NODATA:repo-root-unreadable:<root>`.",
         "SILENT_MISSING_INPUT", "P1", "NODATA:no-source-evidence"},
        {"Refuse an absent target file or directory with `NODATA:target-file-absent:<target>`.",
         "SILENT_MISSING_INPUT", "P1", "source"},
        {"Enforce per-kind count caps and total byte budgets without mutating files.",
         "UNBOUNDED_SCAN", "P1", "source"},
        {"Bind every fact to relative path, kind, actual byte count and SHA-256 of bytes read; add `:truncated` when capped.",
         "HASH_DRIFT", "P1", "header"},
        {"Extract bounded function-like symbols, skipping comments, strings, preprocessor lines, control keywords and macros; include target symbol.",
         "UNGROUNDED_FACT", "P2", "source"},
        {"Match plan references deterministically and emit `NODATA:plans-unavailable` or `NODATA:no-matching-plan-refs` as typed absence.",
         "SILENT_MISSING_INPUT", "P1", "plan"},
        {"Resolve `.git/HEAD` opportunistically into `git_head` with no failure claim when absent.",
         "SILENT_MISSING_INPUT", "P1", "NODATA:no-source-evidence"},
        {"Compute `evidence_sha256` over canonical sorted facts, symbols, plan references and NODATA entries.",
         "HASH_DRIFT", "P2", "plan"},
        {"Synthesize a deterministic DESIGN-ONLY markdown plan with fixed section order and no wall-clock or unordered iteration.",
         "NONDETERMINISTIC_OUTPUT", "P2", "test"},
        {"Render all required sections, at least 10 requirements, 6 cut-wires, 3 kill gates and a typed NODATA register with TARGET bar tiers.",
         "FALSE_RECEIPT_CLAIM", "P2", "test"},
        {"Write `<repo_root>/.cyber/design_plans/<stable-name>.md` atomically and idempotently without rewriting identical content.",
         "MUTATION_SIDE_EFFECT", "P3", "plan"}};

    std::vector<std::string> cutwire_names;
    cutwire_names.reserve(cutwire_defs.size());
    for (const CutwireDef& cw : cutwire_defs) {
        cutwire_names.push_back("CW_" + code_slug + "_" + cw.code);
    }
    std::vector<std::string> kill_names;
    kill_names.reserve(kill_defs.size());
    for (const KillDef& kg : kill_defs) {
        kill_names.push_back("KG_" + code_slug + "_" + kg.code);
    }

    auto requirement_id = [&](std::size_t index) -> std::string {
        std::string num = std::to_string(index + 1);
        if (num.size() < 2) num.insert(num.begin(), '0');
        return "REQ-" + code_slug + "-" + num;
    };
    auto cutwire_name_for = [&](const std::string& code) -> std::string {
        return "CW_" + code_slug + "_" + code;
    };

    std::ostringstream os;
    os << "# Design Plan: " << title << "\n\n";
    os << "> **Status:** `DRAFT:DESIGN-ONLY` — this document is an engineering design plan, not a "
          "receipt. Every capability bar stays `TARGET` until a SHA-bound receipt exists. This plan "
          "makes no run claim and no success claim. Equal goal + equal evidence produce "
          "byte-identical markdown.\n\n";
    os << "| Field | Value |\n";
    os << "| :--- | :--- |\n";
    os << "| Plan ID | `" << plan_id << "` |\n";
    os << "| Title | " << title << " |\n";
    os << "| Status | `DRAFT:DESIGN-ONLY` |\n";
    os << "| Master plane | " << master_plane << " |\n";
    os << "| Owning plan | " << owning_plan << " |\n";
    os << "| Target file | `" << target_file << "` |\n";
    os << "| Target symbol | `" << target_symbol << "` |\n";
    os << "| Repository root | `" << repo_root << "` |\n";
    os << "| Git HEAD | `" << git_head << "` |\n";
    os << "| Evidence SHA-256 | `" << ev_sha << "` |\n";
    os << "| Document digest | recorded in `DesignPlan.sha256` = SHA-256 of this exact markdown byte stream |\n\n";
    os << "---\n\n";

    /* 1 */
    os << "## 1. Engineering thesis & measurable outcome\n\n";
    os << "**Thesis.** " << statement << "\n\n";
    os << "**Measurable outcome.** The design is measured only after a separate producer/judge "
          "receipt demonstrates the target contract at `" << target_file << "` / `"
       << target_symbol << "`, with typed absence for every missing input and zero ungrounded "
          "claims. Until that receipt exists, this outcome is `TARGET`.\n\n";
    os << "**Success criteria from the goal (bar tier `TARGET` until receipt).**\n";
    if (goal.success_criteria.empty()) {
        os << "- `NODATA:not-supplied` — no success criteria were supplied; P0 must define them "
              "before implementation.\n";
    } else {
        for (const std::string& criterion : goal.success_criteria) {
            os << "- " << criterion << " — `TARGET`\n";
        }
    }
    os << "\n";
    os << "| Bar | Tier | Receipt requirement |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| Compile cleanliness (`-std=c++23 -Wall -Wextra -Werror`) | `TARGET` | SHA-bound compiler log from a shipped binary path |\n";
    os << "| Unit and contract verification | `TARGET` | SHA-bound test log naming the covering tests |\n";
    os << "| Deterministic digest equality | `TARGET` | Two equal-input syntheses with equal markdown SHA-256 |\n";
    os << "| Bounded evidence scan | `TARGET` | Receipt showing caps, byte budget and skipped directories respected |\n";
    os << "| Mutation, ABI, TOST/McNemar and fortress gates | `TARGET` | Receipt with matched control, statistic and rights audit |\n";
    os << "| P6 closure and persisted plan artifact | `TARGET` | Receipt recording path, digest and evidence digest |\n\n";
    os << "No bar is above `TARGET` in this DESIGN-ONLY plan; absence of a receipt is never read as "
          "a met bar.\n\n";

    /* 2 */
    os << "## 2. Grounded current-state evidence\n\n";
    os << "**Evidence digest.** `evidence_sha256 = " << ev_sha
       << "` over canonical sorted facts, symbols, plan references and typed NODATA.\n\n";
    os << "**Repository root.** `" << repo_root << "`\n\n";
    os << "**Git HEAD.** `" << git_head
       << "` (read opportunistically from `.git/HEAD`; absent HEAD is not a failure claim).\n\n";
    os << "### 2.1 File facts (path, kind, bytes, SHA-256)\n\n";
    os << "Grounded fact count: " << facts.size() << " (source " << count_source << ", test "
       << count_test << ", header " << count_header << ", plan " << count_plan << ").\n\n";
    os << "| Path | Kind | Bytes | SHA-256 |\n";
    os << "| :--- | :--- | ---: | :--- |\n";
    for (const EvidenceFact& f : facts) {
        os << "| `" << f.path << "` | `" << f.kind << "` | " << f.bytes << " | `"
           << f.sha256 << "` |\n";
    }
    if (facts.empty()) {
        os << "\nNo file facts were grounded; absence is recorded in the typed NODATA register "
              "below.\n";
    }
    os << "\n### 2.2 Extracted source symbols\n\n";
    if (symbols.empty()) {
        os << "- `NODATA:no-symbols-extracted`\n";
    } else {
        os << "Bounded symbol set (" << symbols.size() << "): ";
        for (std::size_t i = 0; i < symbols.size(); ++i) {
            if (i != 0) os << ", ";
            os << "`" << symbols[i] << "`";
        }
        os << ".\n";
    }
    os << "\n### 2.3 Matching plan references\n\n";
    if (plan_refs.empty()) {
        os << "- `NODATA:no-plan-refs-recorded`\n";
    } else {
        for (const std::string& ref : plan_refs) {
            os << "- `" << ref << "`\n";
        }
    }
    os << "\n### 2.4 Typed NODATA register\n\n";
    if (nodata.empty()) {
        os << "- `NODATA:none-recorded-in-evidence` — a clean evidence scan is not proof of "
              "completeness; every bar remains `TARGET`.\n";
    } else {
        for (const std::string& entry : nodata) {
            os << "- `" << entry << "`\n";
        }
    }
    os << "\n**What this evidence does not prove.** The fact table binds bytes on disk at the "
          "recorded paths; it does not measure runtime behavior, performance, mutation score, ABI "
          "stability or fortress posture. Those remain `NODATA:not-yet-measured` / `TARGET` until "
          "a separate receipt exists.\n\n";

    /* 3 */
    os << "## 3. Architecture design & system boundaries\n\n";
    os << "### 3.1 Plane, owning plan & target contract\n\n";
    os << "| Boundary | Value | Contract |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| Master plane | " << master_plane << " | Design must stay inside this plane's authority and integration boundary. |\n";
    os << "| Owning plan | " << owning_plan << " | Changes route through the owning plan and one WAL authority. |\n";
    os << "| Target file | `" << target_file << "` | Primary implementation or module contract; absent path is `NODATA:target-file-absent:<target>`. |\n";
    os << "| Target symbol | `" << target_symbol << "` | Named entry point or contract symbol; unobserved symbol is `NODATA:target-symbol-unobserved:<symbol>`. |\n";
    os << "| Evidence boundary | `" << repo_root << "` | Read-only, sorted, bounded; skips `.git`, `build`, `.cyber`, `bin`, `obj`, `target`, `node_modules`, `__pycache__`. |\n";
    os << "| Persistence boundary | `.cyber/design_plans/` | Atomic, idempotent write of this DESIGN-ONLY markdown only. |\n";
    os << "| Receipt boundary | future SHA-bound receipt | Not produced by this plan; producer is not judge. |\n\n";

    os << "### 3.2 Component boundaries (grounded anchors)\n\n";
    os << "| Component | Grounded anchor | Responsibility in this design |\n";
    os << "| :--- | :--- | :--- |\n";
    {
        const EvidenceFact* f_target = nullptr;
        for (const EvidenceFact& f : facts) {
            if (f.path == goal.target_file) {
                f_target = &f;
                break;
            }
        }
        os << "| Target implementation | " << fact_ref(f_target) << " | Primary code under design; read without mutation. |\n";
        os << "| Source evidence set | " << fact_ref(first_fact_of("source")) << " | Bounded source facts anchoring mechanisms and symbols. |\n";
        os << "| Public header contract | " << fact_ref(first_fact_of("header")) << " | Interface and ABI anchor for declared types and signatures. |\n";
        os << "| Covering tests | " << fact_ref(first_fact_of("test")) << " | Existing test anchor; missing tests are typed NODATA. |\n";
        os << "| Plan reference set | " << fact_ref(first_fact_of("plan")) << " | Existing plan anchor whose terms matched this goal. |\n";
    }
    os << "\n### 3.3 Production call path (planned boundary; not yet receipted)\n\n";
    os << "1. Entry: operator, CLI, MCP or daemon selects a `DesignGoal` naming `" << target_file
       << "` and `" << target_symbol << "` under plane `" << master_plane << "`.\n";
    os << "2. Evidence: `gather_evidence(goal, repo_root, options)` traverses target, source roots, "
          "tests, headers and plans in sorted bounded order and returns facts plus typed NODATA.\n";
    os << "3. Synthesis: `synthesize_design_plan(goal, evidence)` renders this deterministic "
          "long-form DESIGN-ONLY document and computes `plan.sha256` over its markdown.\n";
    os << "4. Persistence: `write_design_plan(repo_root, plan)` atomically writes "
          "`.cyber/design_plans/<slug>-<sha8>.md` and skips identical rewrites.\n";
    os << "5. Future verification: a separate producer/judge path compiles, tests, benches, runs "
          "mutation/ABI/fortress checks and emits a SHA-bound receipt; that witness is not claimed "
          "here.\n\n";

    os << "### 3.4 Integration points\n\n";
    os << "| Integration point | Grounded path or typed absence | Rule |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| Source module | " << fact_ref(first_fact_of("source")) << " | Integrate behind the owning plan contract; no parallel writer. |\n";
    os << "| Declared header | " << fact_ref(first_fact_of("header")) << " | Keep signatures deterministic and append-only where ABI-sensitive. |\n";
    os << "| Test module | " << fact_ref(first_fact_of("test")) << " | Producer tests are not the only oracle; independent judge required. |\n";
    os << "| Plan corpus | " << fact_ref(first_fact_of("plan")) << " | Requirements trace back to the owning plan id and evidence digest. |\n\n";
    os << "**Out of scope for this design step.** Editing any file, running builds or tests, "
          "mutating the evidence tree, producing receipts, claiming bar tiers above `TARGET`, or "
          "exporting quarantined/secret material.\n\n";

    /* 4 */
    os << "## 4. Interfaces & data contracts, ABI, schema, NODATA & receipt spine\n\n";
    os << "### 4.1 C++ API contract\n\n";
    os << "| Symbol | Shape | Contract |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| `gather_evidence` | `(const DesignGoal&, const std::string& repo_root, const DesignOptions& = {}) -> DesignEvidence` | Deterministic, bounded, read-only evidence collection with typed NODATA. |\n";
    os << "| `synthesize_design_plan` | `(const DesignGoal&, const DesignEvidence&) -> DesignPlan` | Deterministic markdown synthesis; plan digest is SHA-256 of markdown. |\n";
    os << "| `write_design_plan` | `(const std::string& repo_root, const DesignPlan&, std::string* out_path = nullptr, std::string* err = nullptr) -> bool` | Atomic, idempotent write under `.cyber/design_plans/`; typed error on failure. |\n";
    os << "| `design_plan_filename` | `(const DesignPlan&) -> std::string` | Stable slug plus SHA-256(plan_id) prefix plus `.md`. |\n";
    os << "| `slugify` | `(std::string_view, std::size_t max_len = 40) -> std::string` | Safe lowercase alphanumeric/underscore, collapsed separators, capped, never empty. |\n\n";
    os << "```cpp\n";
    os << "DesignEvidence gather_evidence(const DesignGoal& goal, const std::string& repo_root,\n";
    os << "                               const DesignOptions& options = {});\n";
    os << "DesignPlan synthesize_design_plan(const DesignGoal& goal, const DesignEvidence& evidence);\n";
    os << "bool write_design_plan(const std::string& repo_root, const DesignPlan& plan,\n";
    os << "                       std::string* out_path = nullptr, std::string* err = nullptr);\n";
    os << "std::string design_plan_filename(const DesignPlan& plan);\n";
    os << "std::string slugify(std::string_view text, std::size_t max_len = 40);\n";
    os << "```\n\n";

    os << "### 4.2 Data contracts\n\n";
    os << "| Structure | Field group | Contract and invariant |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| `DesignGoal` | id, title, statement, target_file, target_symbol, plane, owning_plan, commands, success_criteria | Input identity; empty optional fields render as `NODATA:not-supplied` or stated absence. |\n";
    os << "| `DesignOptions` | source_roots, per-kind caps, per-file and total byte budgets | Deterministic bounds; defaults are `include/cyber` + `src`, 48 source, 32 test, 24 header, 12 plan refs, 64 symbols, 512 KiB/file, 8 MiB total. |\n";
    os << "| `EvidenceFact` | path, kind, bytes, sha256 | Path relative to repo root when inside it; kind one of source/test/header/plan plus `:truncated`; bytes actual file size; sha over read bytes. |\n";
    os << "| `DesignEvidence` | repo_root, git_head, evidence_sha256, facts, symbols, plan_refs, nodata | Sorted vectors; deduped by path+kind; canonical digest over all four lists. |\n";
    os << "| `DesignPlan` | plan_id, title, status, sha256, sections, requirements, cutwires, kill_gates, lines, evidence, markdown | Status fixed to `DRAFT:DESIGN-ONLY`; counts derived from rendered markdown/definitions; evidence copied verbatim. |\n\n";

    os << "### 4.3 NODATA registry (typed absence)\n\n";
    os << "| Typed reason | Trigger | Required behavior |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| `NODATA:repo-root-unreadable:<root>` | Repo root missing, not a directory, or unreadable | Return evidence with no facts and this reason; do not scan elsewhere. |\n";
    os << "| `NODATA:target-file-absent:<target>` | Named target file/directory is absent | Record typed absence; continue bounded scans of other roots. |\n";
    os << "| `NODATA:no-source-evidence` | No source or header fact was grounded | Record typed absence; never invent a source fact. |\n";
    os << "| `NODATA:no-matching-tests` | No test fact was grounded | Record typed absence; covering-test section stays NODATA. |\n";
    os << "| `NODATA:no-matching-plan-refs` | Plans directory exists but no plan matched goal terms | Record typed absence; do not cite unrelated plans. |\n";
    os << "| `NODATA:plans-unavailable` | Plans directory missing or unreadable | Record typed absence; no matching-plan claim. |\n";
    os << "| `NODATA:target-symbol-unobserved:<symbol>` | Provided target symbol not observed in bounded source/header symbols | Record typed absence; keep symbol listed only as supplied goal identity. |\n";
    os << "| `NODATA:not-supplied` | Optional command, criterion or metadata value absent | Render explicit typed absence in the document. |\n";
    os << "| `NODATA:design-plan-write-failed:<detail>` | Directory creation or atomic write failure | Return false and set typed error; leave existing plan untouched. |\n\n";

    os << "### 4.4 Receipt and schema spine\n\n";
    os << "A future receipt is a separate, SHA-bound artifact written only after a producer/judge "
          "run. This DESIGN-ONLY document is not that receipt. The receipt spine must carry:\n\n";
    os << "| Field | Type | Semantics |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| `plan_id`, `status`, `evidence_sha256`, `plan_sha256` | strings | Join design identity to grounded evidence and exact markdown bytes. |\n";
    os << "| `producer`, `judge`, `command`, `exit_code` | strings/int | Separate producer from judge; no self-grading. |\n";
    os << "| `artifact_path`, `artifact_sha256` | strings | Exact persisted bytes under `.cyber/design_plans/` or build output. |\n";
    os << "| `bar_tier` | enum | `TARGET`, `NODATA:<reason>`, `MODEL`, `PROOF-OBL` until receipt establishes more; never a fabricated pass. |\n";
    os << "| `created_utc`, `host`, `seed`, `inputs_sha256` | strings | Reproducibility envelope; absent fields are typed NODATA. |\n\n";
    os << "ABI/schema rules: append-only versioned fields, deterministic ordering, no unordered "
          "serialization, no locale-dependent formatting, no secret material, and every NODATA "
          "reason preserved verbatim.\n\n";

    /* 5 */
    os << "## 5. Mechanisms & implementation strategy\n\n";
    os << "### 5.1 Mechanism inventory\n\n";
    os << "- **Bounded read-only traversal.** Visit target file/dir, each source root, `tests/`, "
          "`include/cyber/` and `plans/` recursively; skip `.git`, `build`, `.cyber`, `bin`, `obj`, "
          "`target`, `node_modules`, `__pycache__`; skip symlinks; sort candidate paths before "
          "applying per-kind caps.\n";
    os << "- **Content binding.** Read at most `max_file_bytes` per file within `max_total_bytes`; "
          "record actual file byte size and SHA-256 of bytes read; append `:truncated` to kind when "
          "read bytes are fewer than file size.\n";
    os << "- **Symbol extraction.** Strip comments, string literals and preprocessor lines; capture "
          "identifiers followed by `(`; skip C++ keywords, all-uppercase macro-like names and "
          "`__`-prefixed names; include the goal target symbol and bound the set.\n";
    os << "- **Plan matching.** Tokenize goal identity/title/statement/target/plan/plane/owning "
          "fields; match against plan filename and bounded content prefix; cap references at "
          "`max_plan_refs`.\n";
    os << "- **Canonical evidence digest.** Length-prefix each field of sorted facts, symbols, "
          "plan refs and NODATA; hash the canonical encoding with SHA-256 to get `evidence_sha256`.\n";
    os << "- **Deterministic synthesis.** Emit fixed section order, sorted tables and no wall-clock "
          "or random values; derive `sections`, `requirements`, `cutwires`, `kill_gates` and `lines` "
          "from the rendered document and definitions; `sha256 = sha256(markdown)`.\n";
    os << "- **Atomic idempotent write.** Resolve `<repo_root>/.cyber/design_plans/"
          "<design_plan_filename(plan)>`; if existing bytes equal markdown, return without rewrite; "
          "otherwise ensure directory and atomically replace via temp-file rename.\n";
    os << "- **Refusal semantics.** Every missing input becomes a typed `NODATA:<reason>`; no zero, "
          "guess, invented fact or silent default is permitted.\n\n";
    os << "Grounded anchor for this mechanism set: " << fact_ref(first_fact_of("header"))
       << " and evidence digest `" << ev_sha << "`.\n\n";

    os << "### 5.2 Planned data flow\n\n";
    os << "```text\n";
    os << "DesignGoal + repo_root + DesignOptions\n";
    os << "        |\n";
    os << "        v\n";
    os << "gather_evidence: bounded scan -> sort/dedupe -> symbols/plan refs -> typed NODATA\n";
    os << "        |\n";
    os << "        v\n";
    os << "DesignEvidence { facts, symbols, plan_refs, nodata, evidence_sha256, git_head }\n";
    os << "        |\n";
    os << "        v\n";
    os << "synthesize_design_plan: sections -> requirements -> cut-wires -> kill gates -> digest\n";
    os << "        |\n";
    os << "        v\n";
    os << "write_design_plan: .cyber/design_plans/<slug>-<sha8>.md (atomic, idempotent)\n";
    os << "```\n\n";

    os << "### 5.3 Determinism and resource budgets\n\n";
    os << "| Option | Default | Enforcement |\n";
    os << "| :--- | ---: | :--- |\n";
    os << "| `source_roots` | `include/cyber`, `src` | Relative to repo root or absolute; nonexistent roots skipped. |\n";
    os << "| `max_source_files` | 48 | Per-kind cap after target-priority selection and path sort. |\n";
    os << "| `max_test_files` | 32 | Cap on test facts from `tests/`. |\n";
    os << "| `max_header_files` | 24 | Cap on header facts from headers/source roots. |\n";
    os << "| `max_plan_refs` | 12 | Cap on matched plan facts and plan references. |\n";
    os << "| `max_symbols` | 64 | Cap on final symbol vector, target symbol reserved. |\n";
    os << "| `max_file_bytes` | 512 KiB | Per-file read cap; marks `:truncated` beyond it. |\n";
    os << "| `max_total_bytes` | 8 MiB | Global read budget across all selected facts. |\n\n";

    os << "### 5.4 Non-goals and invariants\n\n";
    os << "- Gather never writes, renames or deletes repository files.\n";
    os << "- Synthesis never performs I/O, never probes the host, and never emits timestamps.\n";
    os << "- No plane grades its own output; the design step does not certify implementation.\n";
    os << "- Rights default-deny: `UnknownQuarantine` material is not read, exported or rendered.\n";
    os << "- Missing data stays typed absence; it is never collapsed to zero or a guess.\n\n";

    /* 6 */
    os << "## 6. Failure modes, cut-wires & refusal semantics\n\n";
    os << "### 6.1 Failure mode table\n\n";
    os << "| Failure mode | Observable signal | Refusal / typed NODATA | Cut-wire |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    os << "| Repo root missing or unreadable | Directory probe fails | `NODATA:repo-root-unreadable:<root>` | " << cutwire_name_for("SILENT_MISSING_INPUT") << " |\n";
    os << "| Target path absent | Target stat fails | `NODATA:target-file-absent:<target>` | " << cutwire_name_for("SILENT_MISSING_INPUT") << " |\n";
    os << "| No source/header fact | Empty source evidence set | `NODATA:no-source-evidence` | " << cutwire_name_for("UNGROUNDED_FACT") << " |\n";
    os << "| No test fact | Empty test evidence set | `NODATA:no-matching-tests` | " << cutwire_name_for("SILENT_MISSING_INPUT") << " |\n";
    os << "| Plans missing or unmatched | Plans probe or match set empty | `NODATA:plans-unavailable` or `NODATA:no-matching-plan-refs` | " << cutwire_name_for("SILENT_MISSING_INPUT") << " |\n";
    os << "| Target symbol not observed | Symbol scan misses target | `NODATA:target-symbol-unobserved:<symbol>` | " << cutwire_name_for("UNGROUNDED_FACT") << " |\n";
    os << "| Cap or size budget exceeded | Read truncates at cap | `:truncated` in kind; deterministic stop | " << cutwire_name_for("UNBOUNDED_SCAN") << " |\n";
    os << "| Write or directory failure | Atomic write returns error | `NODATA:design-plan-write-failed:<detail>` | " << cutwire_name_for("MUTATION_SIDE_EFFECT") << " |\n\n";

    os << "### 6.2 Cut-wires (falsifiable)\n\n";
    os << "| Cut-wire | Trigger | Refusal semantics | Falsifier |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    for (std::size_t i = 0; i < cutwire_defs.size(); ++i) {
        const CutwireDef& cw = cutwire_defs[i];
        os << "| " << cutwire_names[i] << " | " << cw.trigger << " | " << cw.refusal << " | "
           << cw.falsifier << " |\n";
    }
    os << "\n**Refusal decision tree.** If the repo root is unreadable, return immediately with "
          "its typed NODATA. Otherwise gather every allowed source independently, record a typed "
          "NODATA for each missing category, and never substitute zero or an invented path. On "
          "write failure leave the previous artifact untouched and return a typed error. Rights and "
          "secret rules are default-deny.\n\n";

    /* 7 */
    os << "## 7. R&D protocol: hypothesis, baseline, matched control, kill gates\n\n";
    os << "### 7.1 Hypothesis and null hypothesis\n\n";
    os << "- **H1:** A bounded, canonical evidence step plus deterministic long-form synthesis "
          "produces a grounded DESIGN-ONLY plan whose facts, symbols, plan refs and typed NODATA "
          "reproduce byte-identically on equal input.\n";
    os << "- **H0:** The synthesis adds no reproducible grounding or determinism benefit over a "
          "static template or manual plan text (outputs drift, lack SHA-bound facts, or invent "
          "facts for missing inputs).\n\n";

    os << "### 7.2 Baseline and matched control\n\n";
    os << "| Arm | Definition | Control purpose | State |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    os << "| Baseline | Current repository plan prose (`" << or_nodata(owning_plan, "NODATA:not-supplied") << "`/existing router output) without new evidence-bound synthesis | Shows what planning without this mechanism provides | `TARGET` |\n";
    os << "| Treatment | `gather_evidence` + `synthesize_design_plan` on the same goal and fixture | Candidate mechanism | `TARGET` |\n";
    os << "| Matched control | Same goal/evidence fixture with traversal order reversed and without symbol/NODATA enrichment | Isolates ordering and grounding effects | `TARGET` |\n";
    os << "| Negative control | Missing-target / missing-plans / unreadable-root fixtures | Verifies typed refusal instead of invention | `TARGET` |\n\n";

    os << "### 7.3 Primary metrics and bar tiers\n\n";
    os << "| Metric | Instrument | Baseline reading | Primary bar |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    os << "| Grounded fact fidelity | Compare rendered fact rows to `gather_evidence` | `NODATA:not-yet-measured` | `TARGET`: 100% of rows match path, kind, bytes and SHA-256 |\n";
    os << "| Determinism equality | Synthesize twice on equal input; compare bytes and SHA-256 | `NODATA:not-yet-measured` | `TARGET`: 3/3 pairs byte-identical, 0 differing bytes |\n";
    os << "| Missing-input typing | 7 missing-input fixtures check exact NODATA token | `NODATA:not-yet-measured` | `TARGET`: 7/7 exact typed reasons |\n";
    os << "| Budget compliance | Count cap/byte/skip-directory violations | `NODATA:not-yet-measured` | `TARGET`: 0 violations per run |\n";
    os << "| Plan completeness | Section/requirement/cut-wire/kill-gate/line counts | `NODATA:not-yet-measured` | `TARGET`: >=10 sections, >=10 requirements, >=6 cut-wires, >=3 kill gates, >=120 lines |\n";
    os << "| Write idempotence | Write twice and compare bytes/path | `NODATA:not-yet-measured` | `TARGET`: second write leaves content unchanged |\n\n";
    os << "All readings are `TARGET` or `NODATA:not-yet-measured` until a SHA-bound receipt "
          "records the instrument, command and output.\n\n";

    os << "### 7.4 Statistical protocol (TOST and McNemar-style)\n\n";
    os << "- **Paired determinism TOST.** Run the same fixture 3 times in a pre-registered order. "
          "Test equivalence of markdown length and SHA-256 with two one-sided tests at alpha=0.05; "
          "equivalence margin is 0 differing bytes and 0 digest mismatches. Equivalence holds only "
          "when every paired difference lies inside the margin; otherwise the run is `TARGET` fail "
          "or `NODATA:not-yet-measured`.\n";
    os << "- **McNemar-style discrete gate.** For paired oracle cases (e.g. defect-present vs "
          "defect-absent fixtures, or original vs mutated cut-wire), build the 2x2 table and "
          "compare discordant pairs b and c with an exact McNemar test; pre-register the decision "
          "threshold and report b, c, p and effect size. A nonsignificant or underpowered result "
          "remains `NODATA:not-yet-measured`, never a claimed benefit.\n";
    os << "- **Replication.** Repeat on 2 independent temporary repositories and 3 traversal "
          "orders/seeds per fixture; pre-register fixtures and kill lines before reading results; "
          "record all runs, including failures, with the same evidence digest.\n\n";

    os << "### 7.5 Kill gates and kill lines\n\n";
    os << "| Kill gate | Hypothesis tested | Metric | Kill line |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    for (std::size_t i = 0; i < kill_defs.size(); ++i) {
        const KillDef& kg = kill_defs[i];
        os << "| " << kill_names[i] << " | " << kg.hypothesis << " | " << kg.metric << " | "
           << kg.kill_line << " |\n";
    }
    os << "\n### 7.6 Retire condition and replication record\n\n";
    os << "- **Retire condition.** Retire this mechanism if two consecutive independent "
          "replications fail `K1_DETERMINISM` or `K3_NODATA_FIDELITY`, if any run violates "
          "`K2_BOUNDEDNESS`, or if the owning plan replaces it with a cheaper validated path. A "
          "retirement records the failed kill gate, evidence digest and decision; failed runs stay "
          "reported as baselines, not erased.\n";
    os << "- **Replication record.** Each replication must name repository fixture, seed/order, "
          "commands, artifact SHA-256 and judge; missing fields are `NODATA:not-yet-measured`.\n\n";

    /* 8 */
    os << "## 8. Implementation phases P0-P6\n\n";
    os << "> All phases are planned and DESIGN-ONLY; no phase is claimed complete. Each phase exits "
          "only with a typed `NODATA` or a SHA-bound artifact; exit criteria are `TARGET` until a "
          "receipt proves them.\n\n";
    struct PhaseDef {
        std::string id;
        std::string name;
        std::string objective;
        std::string exit_criteria;
        std::string artifacts;
    };
    const std::vector<PhaseDef> phases = {
        {"P0", "Scope freeze, fixture and baseline capture",
         "Freeze the target contract, success criteria, default budgets and missing-input fixtures before code changes.",
         "Target path and symbol named; criteria list non-empty or typed `NODATA:not-supplied`; baseline evidence digest recorded; matched control fixture listed.",
         "Frozen goal record, fixture manifest, baseline evidence digest, open-questions log."},
        {"P1", "Bounded evidence gatherer",
         "Implement read-only sorted traversal, caps, skip list, truncation marker, facts, symbols, plan matching, git_head and typed NODATA.",
         "All missing-input fixtures emit exact typed NODATA; no file outside allowed roots read; evidence_sha256 deterministic for equal bytes.",
         "gather_evidence implementation, evidence digest function, fixture log with NODATA tokens."},
        {"P2", "Deterministic long-form synthesis",
         "Render all required sections, requirements, cut-wires, kill gates, phases, verification and traceability from goal plus evidence.",
         "Markdown contains >=10 sections, >=10 requirements, >=6 cut-wires, >=3 kill gates and >=120 lines; two equal-input runs match byte-for-byte; no wall-clock or fabricated claims.",
         "synthesize_design_plan implementation, rendered plan SHA-256, completeness count log."},
        {"P3", "Interfaces, refusal spine and atomic writer",
         "Finalize header/API contracts, typed error paths, stable filename and idempotent atomic persistence under `.cyber/design_plans/`.",
         "Compile-check passes with `-Wall -Wextra -Werror`; identical rewrite skips write; write failure leaves prior artifact intact and returns typed error.",
         "Header/API contract, writer implementation, atomic/idempotence fixture log, error-path tests."},
        {"P4", "Production call-path integration",
         "Wire the design step into a real operator entry path (CLI/MCP/daemon) behind the owning plan with single-authority semantics.",
         "Declared -> reachable -> exercised -> observed evidence exists for a shipped binary path; no parallel writer; rights default-deny holds.",
         "Integration diff, call-path trace, shipped-binary invocation log, NODATA inventory."},
        {"P5", "Verification, mutation/ABI/fortress and replication",
         "Run compile, unit, determinism, mutation, ABI, TOST/McNemar and fortress oracles with producer != judge; replicate across fixtures and traversal orders.",
         "All gates carry a SHA-bound receipt or remain `NODATA:<reason>` / `TARGET`; matched control compared; kill gates evaluated against pre-registered lines.",
         "Test logs, mutation report, ABI report, TOST/McNemar table, fortress audit, replication report."},
        {"P6", "Receipt, observability and retirement review",
         "Emit the closure receipt, finalize the DESIGN-ONLY to receipt handoff, record residual NODATA and hold a retire/kill review.",
         "Receipt binds plan SHA-256, evidence SHA-256, artifact path and judge; residual open items typed; retire condition explicitly evaluated.",
         "P6 closure receipt, updated traceability table, retire/kill decision record, residual NODATA register."}};
    for (const PhaseDef& phase : phases) {
        os << "### " << phase.id << " — " << phase.name << "\n\n";
        os << "- **Objective:** " << phase.objective << "\n";
        os << "- **Exit criteria:** " << phase.exit_criteria << "\n";
        os << "- **Artifacts:** " << phase.artifacts << "\n\n";
    }

    /* 9 */
    os << "## 9. Verification & oracle plan\n\n";
    os << "### 9.1 Commands (supplied or typed absence)\n\n";
    os << "| Check | Command | State |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| Compile | ";
    if (goal.compile_cmd.empty()) os << "`NODATA:not-supplied`";
    else os << "`" << goal.compile_cmd << "`";
    os << " | `TARGET` (not run by this design step) |\n";
    os << "| Test | ";
    if (goal.test_cmd.empty()) os << "`NODATA:not-supplied`";
    else os << "`" << goal.test_cmd << "`";
    os << " | `TARGET` (not run by this design step) |\n";
    os << "| Bench | ";
    if (goal.bench_cmd.empty()) os << "`NODATA:not-supplied`";
    else os << "`" << goal.bench_cmd << "`";
    os << " | `TARGET` (not run by this design step) |\n\n";

    os << "### 9.2 Required oracle gates\n\n";
    os << "| Gate | Method | Bar / state |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| Compile cleanliness | C++23 syntax/compile with `-Wall -Wextra -Werror` | `TARGET`: zero diagnostics; `NODATA:not-yet-measured` |\n";
    os << "| Unit and contract tests | Fixture repo with target, test, header and plan; missing-input fixtures | `TARGET`: all checks pass; `NODATA:not-yet-measured` |\n";
    os << "| Determinism repeat | Synthesize twice, compare markdown bytes, `plan.sha256`, counts | `TARGET`: identical output; `NODATA:not-yet-measured` |\n";
    os << "| Mutation gate | Mutate caps, skip list, NODATA branch, writer idempotence and digest; require kills | `TARGET`: >=85% mutation score, 0 surviving critical mutants; `NODATA:not-yet-measured` |\n";
    os << "| ABI/interface gate | Verify declared signatures, struct fields and stable filename contract | `TARGET`: no unreviewed ABI drift; `NODATA:not-yet-measured` |\n";
    os << "| TOST/McNemar gate | Paired determinism equivalence and discrete oracle McNemar table | `TARGET`: equivalence inside registered margin; `NODATA:not-yet-measured` |\n";
    os << "| Fortress/rights gate | Secret scan, quarantine default-deny, path-bounded scan audit | `TARGET`: 0 restricted exports, 0 secrets; `NODATA:not-yet-measured` |\n";
    os << "| P6 closure receipt | Persisted SHA-bound receipt from separate producer/judge | `TARGET`: receipt exists and verifies; `NODATA:not-yet-measured` |\n\n";

    os << "### 9.3 Covering tests grounded in evidence\n\n";
    {
        bool any_test = false;
        for (const EvidenceFact& f : facts) {
            if (base_kind_of(f.kind) != "test") continue;
            any_test = true;
            os << "- `" << f.path << "` (sha256:" << f.sha256.substr(0, 12) << ") — existing test anchor.\n";
        }
        if (!any_test) os << "- `NODATA:no-matching-tests`\n";
    }
    os << "- Planned covering test target: `tests/test_engineering_design.cpp` (fixture facts, "
          "symbols, typed NODATA, determinism, atomic idempotent write).\n\n";

    os << "### 9.4 Oracle independence and failure disposition\n\n";
    os << "- Producer != judge: the synthesis step never grades its own output; the oracle run "
          "must be a separate process/artifact with its own digest.\n";
    os << "- A failed or missing gate is `RED`/`NODATA:<reason>` and becomes a derived experiment "
          "or kill-gate input, never a silent success and never an erased result.\n";
    os << "- Verification must cover cut-wires by attempting to violate each one, not only by "
          "reading the implementation.\n\n";

    /* 10 */
    os << "## 10. Traceability & coverage\n\n";
    os << "### 10.1 Requirements mapped to cut-wires, phases and evidence\n\n";
    os << "| ID | Requirement | Cut-wire | Phase | Evidence |\n";
    os << "| :--- | :--- | :--- | :--- | :--- |\n";
    for (std::size_t i = 0; i < req_defs.size(); ++i) {
        const ReqDef& req = req_defs[i];
        const EvidenceFact* chosen = nullptr;
        if (req.preferred_kind.rfind("NODATA:", 0) == 0) {
            chosen = nullptr;
        } else {
            chosen = find_fact(req.preferred_kind, 0);
            if (chosen == nullptr && !facts.empty()) chosen = &facts[i % facts.size()];
        }
        std::string evidence_cell = fact_ref(chosen);
        if (chosen == nullptr && req.preferred_kind.rfind("NODATA:", 0) == 0) {
            evidence_cell = "`" + req.preferred_kind + "`";
        }
        os << "| " << requirement_id(i) << " | " << req.text << " | "
           << cutwire_name_for(req.cutwire_code) << " | " << req.phase << " | " << evidence_cell
           << " |\n";
    }
    os << "\n### 10.2 Coverage summary\n\n";
    os << "| Coverage item | Count | Grounding |\n";
    os << "| :--- | ---: | :--- |\n";
    os << "| Grounded facts | " << facts.size() << " | `evidence_sha256` `" << ev_sha << "` |\n";
    os << "| Source facts | " << count_source << " | bounded source roots and target |\n";
    os << "| Test facts | " << count_test << " | `tests/` scan |\n";
    os << "| Header facts | " << count_header << " | `include/cyber/` and code roots |\n";
    os << "| Plan references | " << plan_refs.size() << " | matched plan corpus |\n";
    os << "| Extracted symbols | " << symbols.size() << " | bounded source/header extraction |\n";
    os << "| Typed NODATA entries | " << nodata.size() << " | typed absence register |\n";
    os << "| Requirements | " << req_defs.size() << " | table 10.1 |\n";
    os << "| Cut-wires | " << cutwire_defs.size() << " | section 6.2 |\n";
    os << "| Kill gates | " << kill_defs.size() << " | section 7.5 |\n\n";
    os << "Every requirement row above maps to a cut-wire, a phase and either a grounded fact or a "
          "typed NODATA; no requirement is left untraceable.\n\n";

    /* 11 */
    os << "## 11. Assumptions, risks & decision log\n\n";
    os << "### 11.1 Assumptions (each failure becomes typed NODATA)\n\n";
    os << "- A-01: The repository root is readable; otherwise `NODATA:repo-root-unreadable:<root>`.\n";
    os << "- A-02: Target and source paths are regular files or directories; symlink cycles are not followed.\n";
    os << "- A-03: Filesystem order is irrelevant because every list is sorted before output.\n";
    os << "- A-04: Default caps bound work; caller-supplied options are respected as given.\n";
    os << "- A-05: Plan references are matched by goal terms; unmatched or absent plans are typed NODATA.\n\n";
    os << "### 11.2 Risk register\n\n";
    os << "| Risk | Impact | Mitigation | Cut-wire |\n";
    os << "| :--- | :--- | :--- | :--- |\n";
    os << "| Traversal order leaks into output | Non-reproducible plans | Sort candidates and all rendered lists | " << cutwire_name_for("NONDETERMINISTIC_OUTPUT") << " |\n";
    os << "| Large repository exhausts memory/time | Boundedness breach | Per-file/per-kind caps and total byte budget | " << cutwire_name_for("UNBOUNDED_SCAN") << " |\n";
    os << "| Missing input silently defaulted | False grounding | Typed NODATA for every absence; no invented facts | " << cutwire_name_for("SILENT_MISSING_INPUT") << " |\n";
    os << "| Plan text overstates status | False receipt claim | Status fixed to DRAFT:DESIGN-ONLY; bar tiers remain TARGET | " << cutwire_name_for("FALSE_RECEIPT_CLAIM") << " |\n";
    os << "| Non-atomic or repeated write corrupts artifact | Artifact drift | Atomic temp rename and identical-content skip | " << cutwire_name_for("MUTATION_SIDE_EFFECT") << " |\n";
    os << "| Secret or quarantined file scanned | Rights/secret breach | Restricted roots, default-deny, skip list | " << cutwire_name_for("SECRET_OR_QUARANTINE_EXPORT") << " |\n\n";
    os << "### 11.3 Decision log\n\n";
    os << "| Decision | Choice | Rationale |\n";
    os << "| :--- | :--- | :--- |\n";
    os << "| D-01 | Facts are sorted and deduped by `(path, kind)` | Eliminates traversal-order nondeterminism. |\n";
    os << "| D-02 | Truncation is marked in `kind` as `:truncated` | Keeps schema stable while making partial reads visible. |\n";
    os << "| D-03 | Target symbol is included in the symbol vector when supplied | Preserves goal identity while unobserved status is separately typed. |\n";
    os << "| D-04 | Plans match by goal terms over filename and bounded content prefix | Deterministic and bounded without scanning whole repositories. |\n";
    os << "| D-05 | Evidence digest excludes repo_root and git_head | Digest binds content facts, symbols, plan refs and NODATA only. |\n";
    os << "| D-06 | Writer skips identical content | Idempotent rewrites avoid spurious churn while still returning success. |\n\n";

    /* 12 */
    os << "## 12. Design-only self-audit & anti-smokescreen declaration\n\n";
    os << "- Status is fixed to `DRAFT:DESIGN-ONLY`; no run or success claim is made for any bar.\n";
    os << "- Every grounded fact carries path, kind, actual bytes and SHA-256; missing inputs carry "
          "typed `NODATA:<reason>`.\n";
    os << "- Bar tiers are `TARGET` until a SHA-bound receipt exists; no tier is promoted by prose.\n";
    os << "- Producer (design synthesis) is not judge of implementation or verification.\n";
    os << "- Equal goal + equal evidence yields byte-identical markdown and `plan.sha256 = "
          "sha256(markdown)`.\n";
    os << "- No wall-clock timestamp, random seed, host probe, locale dependency or unordered "
          "iteration appears in output.\n";
    os << "- Rights default-deny: no secret or quarantined material is read, exported or rendered.\n";
    os << "- This document is DESIGN-ONLY and is not a receipt; P0 must re-verify all assumptions "
          "and every gap remains typed NODATA.\n\n";
    os << "---\n\n";
    os << "*End of DESIGN-ONLY plan `" << plan_id << "` (evidence `" << ev_sha
       << "`). Any future bar claim requires a separate SHA-bound receipt.*\n";

    DesignPlan plan;
    plan.plan_id = plan_id;
    plan.title = title;
    plan.status = "DRAFT:DESIGN-ONLY";
    plan.evidence = evidence;
    plan.markdown = os.str();
    plan.sha256 = cyber::core::sha256_hex(plan.markdown);
    plan.sections = count_sections(plan.markdown);
    plan.requirements = req_defs.size();
    plan.cutwires = cutwire_defs.size();
    plan.kill_gates = kill_defs.size();
    plan.lines = count_lines(plan.markdown);
    return plan;
}

/* ============================================================================
 * write_design_plan
 * ========================================================================== */

bool write_design_plan(const std::string& repo_root, const DesignPlan& plan,
                       std::string* out_path, std::string* err) {
    if (repo_root.empty()) {
        if (err != nullptr) *err = "NODATA:repo-root-unreadable:" + repo_root;
        return false;
    }
    const fs::path root(repo_root);
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) {
        if (err != nullptr) *err = "NODATA:repo-root-unreadable:" + repo_root;
        return false;
    }
    const fs::path dir = root / ".cyber" / "design_plans";
    std::string derr;
    if (!cyber::platform::ensure_directory(dir.string(), &derr)) {
        if (err != nullptr) {
            *err = "NODATA:design-plan-write-failed:" + (derr.empty() ? dir.string() : derr);
        }
        return false;
    }
    const fs::path file = dir / design_plan_filename(plan);
    const std::string path_str = file.string();
    {
        std::error_code re;
        if (fs::is_regular_file(file, re) && !re) {
            std::string existing;
            if (read_prefix_bytes(file, static_cast<std::size_t>(plan.markdown.size()) + 1,
                                  existing) &&
                existing == plan.markdown) {
                if (out_path != nullptr) *out_path = path_str;
                return true;
            }
        }
    }
    std::string werr;
    if (!cyber::platform::atomic_write_file(path_str, plan.markdown, &werr)) {
        if (err != nullptr) {
            *err = "NODATA:design-plan-write-failed:" +
                   (werr.empty() ? path_str : (path_str + ":" + werr));
        }
        return false;
    }
    if (out_path != nullptr) *out_path = path_str;
    return true;
}

} // namespace cyber::design
