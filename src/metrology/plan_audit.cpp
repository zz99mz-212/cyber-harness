#include "cyber/plan_audit.hpp"

#include "cyber/certify_v1.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/cutwire_synth.hpp"
#include "cyber/entropy_ratchet.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"
#include "cyber/plan_ingestor.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <sys/stat.h>

namespace cyber::metrology {
namespace {

namespace fs = std::filesystem;

/* ============================================================================
 * String / IO / JSON helpers (no <regex>)
 * ========================================================================== */

std::string trim(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return std::string(s.substr(b, e - b));
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string to_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool read_text_file(const fs::path& path, std::string& out, std::size_t max_bytes = 32u << 20) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec) || ec) return false;
    const auto sz = fs::file_size(path, ec);
    if (ec || sz > max_bytes) return false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !in.bad();
}

bool write_text_atomic(const fs::path& path, std::string_view text) {
    std::error_code ec;
    if (path.has_parent_path()) {
        fs::create_directories(path.parent_path(), ec);
        if (ec) return false;
    }
    const fs::path tmp = path.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) {
            fs::remove(tmp, ec);
            return false;
        }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

bool path_exists(const fs::path& p) {
    std::error_code ec;
    const bool ok = fs::exists(p, ec);
    return ok && !ec;
}

std::int64_t file_mtime_epoch(const fs::path& p) {
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) return -1;
    return static_cast<std::int64_t>(st.st_mtime);
}

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

void append_json_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (const char raw : s) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(raw);
                }
        }
    }
    out.push_back('"');
}

void append_json_string_array(std::string& out, const std::vector<std::string>& arr) {
    out.push_back('[');
    for (std::size_t i = 0; i < arr.size(); ++i) {
        if (i != 0) out.push_back(',');
        append_json_string(out, arr[i]);
    }
    out.push_back(']');
}

void dedupe_sort(std::vector<std::string>& v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        std::string_view line = text.substr(pos, (nl == std::string_view::npos ? text.size() : nl) - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        lines.push_back(line);
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    return lines;
}

/* Splits a markdown table row on unescaped `|`. A backslash escapes the next
 * character for table purposes: `\|` is a literal pipe inside a cell and `\\`
 * is a literal backslash. Other backslashes (LaTeX such as `\delta`) are kept
 * verbatim so math in titles is not mangled. */
std::vector<std::string> split_md_cells(std::string_view line) {
    std::vector<std::string> cells;
    std::string cur;
    bool escaped = false;
    for (const char c : line) {
        if (escaped) {
            if (c == '|' || c == '\\') {
                cur.push_back(c);
            } else {
                cur.push_back('\\');
                cur.push_back(c);
            }
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '|') {
            cells.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (escaped) cur.push_back('\\');
    cells.push_back(trim(cur));
    if (!cells.empty() && cells.front().empty()) cells.erase(cells.begin());
    if (!cells.empty() && cells.back().empty()) cells.pop_back();
    return cells;
}

/* A table declared with N columns can still contain an unescaped `|` inside a
 * free-text cell (Plan 31 §12.1 `PROD_FRONTIER | MUTATE_NEXT`). Re-join the
 * overflow back into `merge_at` so the structured columns stay in position. */
void coalesce_md_cells(std::vector<std::string>& cells, std::size_t expected,
                       std::size_t merge_at) {
    while (cells.size() > expected && merge_at + 1 < cells.size()) {
        cells[merge_at] += " | " + cells[merge_at + 1];
        cells.erase(cells.begin() + static_cast<std::ptrdiff_t>(merge_at + 1));
    }
}

/* Plan 30 REQ rows have a fixed 7-column layout. If a cell contains an
 * unescaped `|` (e.g. the Bar column of REQ-30-10 quotes `"|||"`), anchor from
 * the right: the Wave column stays at index 4, the Bar column absorbs the
 * overflow, and the last cell remains the Cut-Wire column. */
void coalesce_plan30_req_cells(std::vector<std::string>& cells) {
    constexpr std::size_t kCols = 7;
    if (cells.size() <= kCols) return;
    const auto looks_like_wave = [](const std::string& s) {
        return s == "-" || (s.size() >= 2 && s[0] == 'W' &&
                            std::isdigit(static_cast<unsigned char>(s[1])) != 0);
    };
    if (cells.size() > 5 && looks_like_wave(cells[4])) {
        std::string bar;
        for (std::size_t i = 5; i + 1 < cells.size(); ++i) {
            if (!bar.empty()) bar += " | ";
            bar += cells[i];
        }
        const std::string cutwires = cells.back();
        cells.resize(5);
        cells.push_back(std::move(bar));
        cells.push_back(cutwires);
        return;
    }
    coalesce_md_cells(cells, kCols, 2);
}

bool is_md_separator_row(const std::vector<std::string>& cells) {
    if (cells.empty()) return false;
    for (const std::string& cell : cells) {
        if (cell.empty()) return false;
        for (const char c : cell) {
            if (c != '-' && c != ':' && c != ' ') return false;
        }
    }
    return true;
}

std::vector<std::string> backtick_spans(std::string_view line) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < line.size()) {
        const std::size_t open = line.find('`', i);
        if (open == std::string_view::npos) break;
        const std::size_t close = line.find('`', open + 1);
        if (close == std::string_view::npos) break;
        out.emplace_back(line.substr(open + 1, close - open - 1));
        i = close + 1;
    }
    return out;
}

std::string strip_md_emphasis(std::string s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        if (c != '`' && c != '*') out.push_back(c);
    }
    return trim(out);
}

std::vector<std::string> split_csv(std::string_view csv) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (pos <= csv.size()) {
        const std::size_t comma = csv.find(',', pos);
        std::string tok = trim(csv.substr(pos, comma == std::string_view::npos ? std::string_view::npos : comma - pos));
        if (!tok.empty()) out.push_back(std::move(tok));
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
    return out;
}

/* ============================================================================
 * Shell-safe git probes
 * ========================================================================== */

bool safe_shell_path(std::string_view p) {
    return !p.empty() && p.find_first_of("\"'`$;&|<>()\\\n\r") == std::string_view::npos;
}

std::string run_git_capture(const fs::path& repo_root, std::string_view args) {
    std::error_code ec;
    const fs::path abs = fs::absolute(repo_root, ec);
    if (ec) return {};
    const std::string dir = abs.lexically_normal().string();
    if (!safe_shell_path(dir)) return {};
    const std::string cmd = "git -C \"" + dir + "\" " + std::string(args) + " 2>/dev/null";
    /* posix_spawn with ChildEnv instead of a shell popen, per REQ-31-13. */
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(cmd, /*capture_stdout=*/true);
    if (run.status == -1 || run.exit_code != 0) return {};
    return run.output;
}

/* ============================================================================
 * Path-expression cleaning & expansion (brace, range, glob)
 * ========================================================================== */

bool looks_like_repo_path(std::string_view s) {
    if (s.empty() || s.size() > 220) return false;
    if (starts_with(s, "http://") || starts_with(s, "https://")) return false;
    if (starts_with(s, "--") || starts_with(s, "REQ-") || starts_with(s, "CW_") ||
        starts_with(s, "RED:") || starts_with(s, "NODATA:")) {
        return false;
    }
    if (s.find(' ') != std::string_view::npos) return false;
    if (s == "Makefile" || s == "CMakeLists.txt" || s == "AGENTS.md") return true;
    static constexpr std::string_view kRoots[] = {
        "src/", "include/", "tests/", "gui/", "scripts/", "config/",
        "plans/", "verification/", "shaders/", "benchmarks/", "fuzz/", ".cyber/",
    };
    for (std::string_view r : kRoots) {
        if (starts_with(s, r)) return true;
    }
    return false;
}

/* Cleans `[NEW] `, `[MODIFY] `, trailing `:123-456` line annotations. */
std::string clean_path_token(std::string_view raw) {
    std::string s = trim(raw);
    while (starts_with(s, "[NEW]") || starts_with(s, "[MODIFY]") ||
           starts_with(s, "[EDIT]") || starts_with(s, "[DELETE]")) {
        const std::size_t close = s.find(']');
        if (close == std::string::npos) break;
        s = trim(std::string_view(s).substr(close + 1));
    }
    // Strip trailing punctuation like comma/semicolon/period
    while (!s.empty() && (s.back() == ',' || s.back() == ';' || s.back() == ')')) {
        s.pop_back();
    }
    // Strip line-number suffix like `:123` or `:123-456`
    const std::size_t colon = s.find(':');
    if (colon != std::string::npos && colon + 1 < s.size() &&
        std::isdigit(static_cast<unsigned char>(s[colon + 1])) != 0) {
        s.resize(colon);
    }
    return trim(s);
}

/* Expands one brace group `{a,b,c}` and numeric ranges `P01..P12.json`. */
std::vector<std::string> expand_path_expression(std::string_view expr) {
    const std::string cleaned = clean_path_token(expr);
    if (!looks_like_repo_path(cleaned)) return {};

    // 1. Brace expansion: prefix{a,b,c}suffix
    const std::size_t open = cleaned.find('{');
    const std::size_t close = (open == std::string::npos) ? std::string::npos : cleaned.find('}', open + 1);
    if (open != std::string::npos && close != std::string::npos && close > open + 1) {
        const std::string prefix = cleaned.substr(0, open);
        const std::string body = cleaned.substr(open + 1, close - open - 1);
        const std::string suffix = cleaned.substr(close + 1);
        std::vector<std::string> out;
        for (const std::string& item : split_csv(body)) {
            std::string joined = prefix + item + suffix;
            for (std::string& sub : expand_path_expression(joined)) {
                out.push_back(std::move(sub));
            }
        }
        return out;
    }

    // 2. Zero-padded numeric range expansion: e.g. config/domain_packs/P01..P12.json
    const std::size_t dots = cleaned.find("..");
    if (dots != std::string::npos && dots > 0 && dots + 2 < cleaned.size()) {
        std::size_t left_dig = dots;
        while (left_dig > 0 && std::isdigit(static_cast<unsigned char>(cleaned[left_dig - 1])) != 0) {
            --left_dig;
        }
        std::size_t left_pref = left_dig;
        while (left_pref > 0 && std::isalpha(static_cast<unsigned char>(cleaned[left_pref - 1])) != 0) {
            --left_pref;
        }
        std::size_t right_alpha = dots + 2;
        while (right_alpha < cleaned.size() &&
               std::isalpha(static_cast<unsigned char>(cleaned[right_alpha])) != 0) {
            ++right_alpha;
        }
        std::size_t right_dig = right_alpha;
        while (right_dig < cleaned.size() &&
               std::isdigit(static_cast<unsigned char>(cleaned[right_dig])) != 0) {
            ++right_dig;
        }
        const std::string alpha_l = cleaned.substr(left_pref, left_dig - left_pref);
        const std::string alpha_r = cleaned.substr(dots + 2, right_alpha - (dots + 2));
        const std::string num_l = cleaned.substr(left_dig, dots - left_dig);
        const std::string num_r = cleaned.substr(right_alpha, right_dig - right_alpha);
        if (!num_l.empty() && !num_r.empty() && (alpha_r.empty() || alpha_r == alpha_l)) {
            const int lo = std::atoi(num_l.c_str());
            const int hi = std::atoi(num_r.c_str());
            if (lo >= 0 && hi >= lo && (hi - lo) <= 64) {
                const std::string head = cleaned.substr(0, left_dig);
                const std::string tail = cleaned.substr(right_dig);
                const std::size_t width = num_l.size();
                std::vector<std::string> out;
                for (int n = lo; n <= hi; ++n) {
                    std::ostringstream os;
                    os << head << std::setw(static_cast<int>(width)) << std::setfill('0') << n << tail;
                    out.push_back(os.str());
                }
                return out;
            }
        }
    }

    return {cleaned};
}

bool simple_wildcard_match(std::string_view pattern, std::string_view text) {
    std::size_t p = 0, t = 0;
    std::size_t star_p = std::string_view::npos, star_t = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star_p = p++;
            star_t = t;
        } else if (star_p != std::string_view::npos) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

std::vector<std::string> match_glob_on_disk(const fs::path& repo_root, std::string_view glob_pattern) {
    std::vector<std::string> matches;
    const bool recursive = glob_pattern.find("**") != std::string_view::npos;
    std::size_t first_star = glob_pattern.find('*');
    if (first_star == std::string_view::npos) return matches;
    std::size_t slash = glob_pattern.rfind('/', first_star);
    const std::string base_rel = (slash == std::string_view::npos) ? "" : std::string(glob_pattern.substr(0, slash));
    const fs::path base_dir = base_rel.empty() ? repo_root : (repo_root / base_rel);
    std::error_code ec;
    if (!fs::is_directory(base_dir, ec) || ec) return matches;

    // Normalize `**` to `*` for simple_wildcard_match over relative generic paths
    std::string norm_pat;
    for (std::size_t i = 0; i < glob_pattern.size(); ++i) {
        if (glob_pattern[i] == '*' && i + 1 < glob_pattern.size() && glob_pattern[i + 1] == '*') {
            norm_pat.push_back('*');
            ++i;
        } else {
            norm_pat.push_back(glob_pattern[i]);
        }
    }

    if (recursive) {
        for (auto it = fs::recursive_directory_iterator(base_dir, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            const std::string fname = it->path().filename().string();
            if (it->is_directory(ec)) {
                if (fname == ".git" || fname == "build" || fname == "obj" || fname == "bin") {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (!it->is_regular_file(ec)) continue;
            const std::string rel = fs::relative(it->path(), repo_root, ec).generic_string();
            if (!ec && simple_wildcard_match(norm_pat, rel)) matches.push_back(rel);
        }
    } else {
        for (auto it = fs::directory_iterator(base_dir, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::directory_iterator(); it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            const std::string rel = fs::relative(it->path(), repo_root, ec).generic_string();
            if (!ec && simple_wildcard_match(norm_pat, rel)) matches.push_back(rel);
        }
    }
    dedupe_sort(matches);
    return matches;
}

std::vector<std::string> extract_paths_from_text(std::string_view text) {
    std::vector<std::string> out;
    for (const std::string& span : backtick_spans(text)) {
        for (std::string& p : expand_path_expression(span)) {
            out.push_back(std::move(p));
        }
    }
    dedupe_sort(out);
    return out;
}

/* ============================================================================
 * Build-system parsers (Makefile & CMakeLists.txt)
 * ========================================================================== */

struct BuildRegistration {
    std::set<std::string> makefile_lib_srcs;
    std::set<std::string> makefile_test_bins;
    std::set<std::string> cmake_lib_srcs;
    std::set<std::string> cmake_test_bins;
    bool global_mavx2_makefile = false;
    bool global_mavx2_cmake = false;
    bool makefile_ok = false;
    bool cmake_ok = false;
};

void parse_makefile(const fs::path& root, BuildRegistration& reg) {
    std::string text;
    if (!read_text_file(root / "Makefile", text)) return;
    reg.makefile_ok = true;
    const auto lines = split_lines(text);
    std::string active_var;
    for (std::string_view raw_line : lines) {
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#') continue;

        if (active_var.empty()) {
            if (starts_with(line, "CXXFLAGS") || starts_with(line, "ASAN_CXXFLAGS") ||
                starts_with(line, "TSAN_CXXFLAGS")) {
                if (line.find("-mavx2") != std::string::npos || line.find("-mfma") != std::string::npos) {
                    reg.global_mavx2_makefile = true;
                }
            }
            if (starts_with(line, "LIB_SRCS") && line.find('=') != std::string::npos) {
                active_var = "LIB_SRCS";
                line = trim(line.substr(line.find('=') + 1));
            } else if (starts_with(line, "TEST_BINS") && line.find('=') != std::string::npos) {
                active_var = "TEST_BINS";
                line = trim(line.substr(line.find('=') + 1));
            } else {
                continue;
            }
        }
        const bool continued = !line.empty() && line.back() == '\\';
        if (continued) line.pop_back();
        std::istringstream iss(line);
        std::string tok;
        while (iss >> tok) {
            if (active_var == "LIB_SRCS") {
                if (ends_with(tok, ".cpp") || ends_with(tok, ".c")) reg.makefile_lib_srcs.insert(tok);
            } else if (active_var == "TEST_BINS") {
                const std::size_t slash = tok.find_last_of('/');
                const std::string base = (slash == std::string::npos) ? tok : tok.substr(slash + 1);
                if (!base.empty()) reg.makefile_test_bins.insert(base);
            }
        }
        if (!continued) active_var.clear();
    }
}

void parse_cmakelists(const fs::path& root, BuildRegistration& reg) {
    std::string text;
    if (!read_text_file(root / "CMakeLists.txt", text)) return;
    reg.cmake_ok = true;
    const auto lines = split_lines(text);
    enum class Section { None, CompileOpts, LibSources, TestForeach };
    Section sec = Section::None;
    for (std::string_view raw_line : lines) {
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#') continue;
        // Strip inline # comments
        const std::size_t hash = line.find('#');
        if (hash != std::string::npos) line = trim(line.substr(0, hash));
        if (line.empty()) continue;

        if (sec == Section::None) {
            if (starts_with(line, "add_compile_options(")) {
                sec = Section::CompileOpts;
                line = line.substr(std::string("add_compile_options(").size());
            } else if (starts_with(line, "set(CYBER_LIB_SOURCES")) {
                sec = Section::LibSources;
                line = line.substr(std::string("set(CYBER_LIB_SOURCES").size());
            } else if (starts_with(line, "foreach(t")) {
                sec = Section::TestForeach;
                line = line.substr(std::string("foreach(t").size());
            } else {
                continue;
            }
        }

        const bool closes = line.find(')') != std::string::npos;
        if (closes) line = line.substr(0, line.find(')'));

        std::istringstream iss(line);
        std::string tok;
        while (iss >> tok) {
            if (sec == Section::CompileOpts) {
                if (tok == "-mavx2" || tok == "-mfma") reg.global_mavx2_cmake = true;
            } else if (sec == Section::LibSources) {
                if (ends_with(tok, ".cpp") || ends_with(tok, ".c")) reg.cmake_lib_srcs.insert(tok);
            } else if (sec == Section::TestForeach) {
                if (starts_with(tok, "test_") || tok == "bench_tost" || tok == "crc32c_bench") {
                    reg.cmake_test_bins.insert(tok);
                }
            }
        }
        if (closes) sec = Section::None;
    }
}

bool is_surface_entrypoint_cpp(std::string_view rel) {
    return rel == "src/surfaces/cyberd.cpp" || rel == "src/surfaces/cyber_cli.cpp" ||
           rel == "src/surfaces/cyber_mcp.cpp";
}

/* ============================================================================
 * Probe binary extraction (shared with contract_registry convention)
 * ========================================================================== */

std::vector<std::string> extract_probe_binaries(std::string_view probe) {
    std::vector<std::string> out;
    constexpr std::string_view kMarker = "build/";
    std::size_t pos = 0;
    while ((pos = probe.find(kMarker, pos)) != std::string_view::npos) {
        const std::size_t begin = pos + kMarker.size();
        std::size_t end = begin;
        while (end < probe.size()) {
            const char c = probe[end];
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
            if (!ok) break;
            ++end;
        }
        if (end > begin) out.emplace_back(probe.substr(begin, end - begin));
        pos = end;
    }
    dedupe_sort(out);
    return out;
}

std::vector<std::string> extract_cw_tokens(std::string_view text) {
    return extract_cutwire_ids(text);
}

std::vector<std::string> extract_gate_tokens(std::string_view text) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i + 2 < text.size(); ++i) {
        if (text[i] != 'G') continue;
        if (i > 0 && (std::isalnum(static_cast<unsigned char>(text[i - 1])) != 0 || text[i - 1] == '_')) {
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(text[i + 1])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 2])) != 0) {
            if (i + 3 < text.size() &&
                (std::isalnum(static_cast<unsigned char>(text[i + 3])) != 0 || text[i + 3] == '_')) {
                continue;
            }
            const int g = (text[i + 1] - '0') * 10 + (text[i + 2] - '0');
            if (g >= 1 && g <= 24) out.emplace_back(text.substr(i, 3));
        }
    }
    dedupe_sort(out);
    return out;
}

/* ============================================================================
 * Plan 30 & Plan 31 structured parsers
 * ========================================================================== */

fs::path find_plan_file(const fs::path& repo_root, std::string_view plan_num) {
    const fs::path dir = repo_root / "plans" / "plans";
    std::error_code ec;
    if (!fs::is_directory(dir, ec) || ec) return {};
    const std::string prefix = std::string(plan_num) + "-";
    std::vector<fs::path> hits;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        const std::string name = entry.path().filename().string();
        if (starts_with(name, prefix) && ends_with(name, ".md")) hits.push_back(entry.path());
    }
    std::sort(hits.begin(), hits.end());
    return hits.empty() ? fs::path{} : hits.front();
}

void parse_plan30(const fs::path& plan_path, std::vector<PlanAuditItem>& items) {
    std::string text;
    if (!read_text_file(plan_path, text)) return;
    const auto lines = split_lines(text);

    std::string current_wave;
    bool in_fence = false;
    PlanAuditItem* active_lane = nullptr;
    std::size_t active_lane_idx = static_cast<std::size_t>(-1);

    for (std::string_view line : lines) {
        const std::string t = trim(line);
        if (starts_with(t, "```")) {
            in_fence = !in_fence;
            continue;
        }
        if (in_fence) continue;

        // Track wave heading in §8: `### 8.1 Wave 0 · ...`
        if (starts_with(t, "### 8.")) {
            active_lane = nullptr;
            active_lane_idx = static_cast<std::size_t>(-1);
            const std::size_t wpos = t.find("Wave ");
            if (wpos != std::string::npos && wpos + 5 < t.size() &&
                std::isdigit(static_cast<unsigned char>(t[wpos + 5])) != 0) {
                current_wave = std::string("W") + t[wpos + 5];
            }
            continue;
        }
        if (starts_with(t, "## ")) {
            active_lane = nullptr;
            active_lane_idx = static_cast<std::size_t>(-1);
            if (!starts_with(t, "## 8.")) current_wave.clear();
            continue;
        }

        // Plan 30 Lane heading: `#### Lane \`L0.1\` · Title`
        if (starts_with(t, "#### Lane ")) {
            const auto spans = backtick_spans(t);
            if (!spans.empty() && starts_with(spans[0], "L")) {
                PlanAuditItem item;
                item.id = spans[0];
                item.plan = "30";
                item.kind = AuditItemKind::Lane;
                item.wave = current_wave;
                const std::size_t dot = t.find("·");
                item.title = (dot != std::string::npos) ? trim(t.substr(dot + 2)) : strip_md_emphasis(t.substr(5));
                items.push_back(std::move(item));
                active_lane_idx = items.size() - 1;
                active_lane = &items[active_lane_idx];
                continue;
            }
        }

        if (active_lane_idx != static_cast<std::size_t>(-1)) {
            active_lane = &items[active_lane_idx];
            if (starts_with(t, "- **Owned Files:**")) {
                for (std::string& p : extract_paths_from_text(t)) {
                    active_lane->expected_files.push_back(std::move(p));
                }
            }
            for (const std::string& cw : extract_cw_tokens(t)) {
                if (starts_with(cw, "CW_30_")) active_lane->linked_cutwires.push_back(cw);
            }
            for (const std::string& g : extract_gate_tokens(t)) {
                active_lane->linked_gates.push_back(g);
            }
        }

        // Plan 30 §10.1 REQ table rows: `| \`REQ-30-01\` | L1 | Title | Files | W0 | Bar | CW_30_01 |`
        if (starts_with(t, "| `REQ-30-") || starts_with(t, "| REQ-30-")) {
            auto cells = split_md_cells(t);
            coalesce_plan30_req_cells(cells);
            if (cells.size() >= 7 && !is_md_separator_row(cells)) {
                const std::string req_id = strip_md_emphasis(cells[0]);
                if (starts_with(req_id, "REQ-30-") && req_id.find("..") == std::string::npos) {
                    PlanAuditItem req;
                    req.id = req_id;
                    req.plan = "30";
                    req.kind = AuditItemKind::Requirement;
                    req.plane = strip_md_emphasis(cells[1]);
                    req.title = strip_md_emphasis(cells[2]);
                    if (req.title.size() > 140) req.title.resize(140);
                    req.expected_files = extract_paths_from_text(cells[3]);
                    req.wave = strip_md_emphasis(cells[4]);
                    for (const std::string& cw : extract_cw_tokens(cells[6])) {
                        req.linked_cutwires.push_back(cw);
                    }
                    for (const std::string& g : extract_gate_tokens(cells[5])) {
                        req.linked_gates.push_back(g);
                    }
                    items.push_back(std::move(req));
                }
            }
        }
    }
}

/* Extracts identifiers like U23, W14, E01, G15, CW_31_01 for Plan 31 cross-linking. */
std::set<std::string> extract_p31_anchor_tags(std::string_view text) {
    std::set<std::string> tags;
    for (const std::string& cw : extract_cw_tokens(text)) tags.insert(cw);
    for (const std::string& g : extract_gate_tokens(text)) tags.insert(g);
    for (std::size_t i = 0; i + 2 < text.size(); ++i) {
        const char c = text[i];
        if (c != 'U' && c != 'W' && c != 'E') continue;
        if (i > 0 && (std::isalnum(static_cast<unsigned char>(text[i - 1])) != 0 || text[i - 1] == '_')) {
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(text[i + 1])) != 0 &&
            std::isdigit(static_cast<unsigned char>(text[i + 2])) != 0) {
            if (i + 3 < text.size() &&
                (std::isalnum(static_cast<unsigned char>(text[i + 3])) != 0 || text[i + 3] == '_')) {
                continue;
            }
            tags.emplace(text.substr(i, 3));
        }
    }
    return tags;
}

/* ============================================================================
 * Plan 31 §12.1 range-row artifact resolution
 *
 * §12.1 declares `REQ-31-01..06` ranges with no per-REQ file column. The
 * artifacts for each REQ live in the rest of the plan: §8 `U23–U40` rows carry
 * header/core files and cut-wires, §11 waves carry files/deliverables, and
 * crosswalk tables such as §S.3 map `REQ-31-16..18` to exact files and
 * cut-wires. We index those structures first, then expand every range row.
 * ========================================================================== */

struct P31ReqHints {
    std::vector<std::string> files;
    std::vector<std::string> cutwires;
    std::vector<std::string> gates;

    bool empty() const { return files.empty() && cutwires.empty() && gates.empty(); }

    void merge(const P31ReqHints& other) {
        files.insert(files.end(), other.files.begin(), other.files.end());
        cutwires.insert(cutwires.end(), other.cutwires.begin(), other.cutwires.end());
        gates.insert(gates.end(), other.gates.begin(), other.gates.end());
        dedupe_sort(files);
        dedupe_sort(cutwires);
        dedupe_sort(gates);
    }
};

P31ReqHints hints_from_text(std::string_view text) {
    P31ReqHints h;
    h.files = extract_paths_from_text(text);
    h.cutwires = extract_cw_tokens(text);
    h.gates = extract_gate_tokens(text);
    return h;
}

/* Parses `REQ-31-07` and `REQ-31-16..18` into the individual REQ numbers. */
std::vector<int> parse_req_range_numbers(std::string_view text) {
    std::vector<int> nums;
    std::size_t i = 0;
    while ((i = text.find("REQ-31-", i)) != std::string_view::npos) {
        const std::size_t p = i + 7;
        std::size_t q = p;
        while (q < text.size() && std::isdigit(static_cast<unsigned char>(text[q])) != 0) ++q;
        if (q == p) {
            i = p;
            continue;
        }
        const int lo = std::atoi(std::string(text.substr(p, q - p)).c_str());
        int hi = lo;
        if (q + 1 < text.size() && text[q] == '.' && text[q + 1] == '.') {
            std::size_t r = q + 2;
            while (r < text.size() && std::isdigit(static_cast<unsigned char>(text[r])) != 0) ++r;
            if (r > q + 2) hi = std::atoi(std::string(text.substr(q + 2, r - (q + 2))).c_str());
        }
        if (hi >= lo && hi - lo <= 64) {
            for (int n = lo; n <= hi; ++n) nums.push_back(n);
        }
        i = q;
    }
    std::sort(nums.begin(), nums.end());
    nums.erase(std::unique(nums.begin(), nums.end()), nums.end());
    return nums;
}

/* Normalizes a backticked span for a conservative substring match against a
 * lane blob: `fleet_list()` -> `fleet_list`, `SKIP_*` -> `skip_`. */
bool span_matches_blob(std::string_view span, const std::string& blob) {
    std::string s = to_lower(span);
    while (!s.empty() && (s.back() == '(' || s.back() == ')' || s.back() == '*' ||
                          s.back() == '.' || s.back() == ',' || s.back() == ':' ||
                          s.back() == ';')) {
        s.pop_back();
    }
    if (s.size() < 4) return false;
    if (blob.find(s) != std::string::npos) return true;
    std::istringstream iss(s);
    std::string tok;
    int total = 0;
    int hits = 0;
    while (iss >> tok) {
        if (tok.size() < 3) continue;
        ++total;
        if (blob.find(tok) != std::string::npos) ++hits;
    }
    return total >= 2 && hits == total;
}

std::set<std::string> significant_words(std::string_view text) {
    static const std::set<std::string> kStop = {
        "about", "across", "after", "against", "always", "among", "another", "before",
        "being", "between", "build", "built", "code", "could", "every", "exactly",
        "files", "first", "from", "have", "into", "lines", "must", "never", "only",
        "other", "over", "plan", "real", "should", "some", "such", "tests", "than",
        "that", "their", "there", "these", "they", "this", "those", "through",
        "under", "using", "wave", "when", "where", "which", "while", "with",
        "within", "without", "zero",
    };
    std::set<std::string> out;
    std::string cur;
    std::string raw;
    auto add_word = [&](std::string w) {
        if (w.size() >= 5 && kStop.count(w) == 0) out.insert(std::move(w));
    };
    auto flush = [&]() {
        add_word(cur);
        // CamelCase / PascalCase identifiers contribute their subwords too:
        // `CyberPackManifestV2` -> cyber, manifest (pack/v2 are too short).
        std::string part;
        for (const char ch : raw) {
            if (std::isupper(static_cast<unsigned char>(ch)) != 0 && !part.empty()) {
                add_word(to_lower(part));
                part.clear();
            }
            part.push_back(ch);
        }
        if (!part.empty()) add_word(to_lower(part));
        cur.clear();
        raw.clear();
    };
    for (const char c : text) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0 || c == '_' || c == '-' || c == '.') {
            cur.push_back(static_cast<char>(std::tolower(u)));
            raw.push_back(c);
        } else {
            flush();
        }
    }
    flush();
    return out;
}

std::size_t keyword_score(const std::set<std::string>& words, const std::string& blob) {
    std::size_t score = 0;
    for (const std::string& w : words) {
        if (blob.find(w) != std::string::npos) ++score;
    }
    return score;
}

/* Lowercases and collapses every non-alphanumeric run to one space so a plan
 * domain label can be compared as a phrase against a lane blob. */
std::string normalize_phrase(std::string_view s) {
    std::string out;
    bool pending_space = false;
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0) {
            if (pending_space && !out.empty()) out.push_back(' ');
            pending_space = false;
            out.push_back(static_cast<char>(std::tolower(u)));
        } else if (!out.empty()) {
            pending_space = true;
        }
    }
    return out;
}

void parse_plan31(const fs::path& plan_path, std::vector<PlanAuditItem>& items) {
    std::string text;
    if (!read_text_file(plan_path, text)) return;
    const auto lines = split_lines(text);

    std::string current_wave;
    bool in_fence = false;
    bool in_wave_section = false;
    bool in_req_section = false;

    std::vector<std::size_t> p31_lane_indices;
    std::vector<std::set<std::string>> p31_lane_tags;
    std::vector<std::string> p31_lane_blobs;

    struct RangeRow {
        std::string range;
        std::string domain;
        std::string body;
    };
    std::vector<RangeRow> range_rows;
    std::map<int, P31ReqHints> req_hints;       // REQ number -> artifacts from other tables
    std::map<std::string, P31ReqHints> u_hints; // `U23` -> artifacts from its §8 row

    for (std::string_view line : lines) {
        const std::string t = trim(line);
        if (starts_with(t, "```")) {
            in_fence = !in_fence;
            continue;
        }
        if (in_fence) continue;

        if (starts_with(t, "## 11.")) {
            in_wave_section = true;
            in_req_section = false;
            continue;
        }
        if (starts_with(t, "## 12.")) {
            in_wave_section = false;
            in_req_section = true;
            continue;
        }
        if (starts_with(t, "## ")) {
            in_wave_section = false;
            in_req_section = false;
            continue;
        }

        if (in_wave_section && starts_with(t, "### 11.")) {
            const std::size_t wpos = t.find("Wave ");
            if (wpos != std::string::npos) {
                std::size_t j = wpos + 5;
                while (j < t.size() && (std::isdigit(static_cast<unsigned char>(t[j])) != 0 || t[j] == '.')) {
                    ++j;
                }
                if (j > wpos + 5) current_wave = "W" + t.substr(wpos + 5, j - (wpos + 5));
            }
            continue;
        }

        // Plan 31 §11.1..11.9 lane rows: `| \`L8.0a\` | files | deliverables |`
        if (in_wave_section && (starts_with(t, "| `L") || starts_with(t, "| L"))) {
            auto cells = split_md_cells(t);
            coalesce_md_cells(cells, 3, 2);
            if (cells.size() >= 3 && !is_md_separator_row(cells)) {
                const std::string lane_id = strip_md_emphasis(cells[0]);
                if (starts_with(lane_id, "L") && lane_id.size() >= 3 &&
                    std::isdigit(static_cast<unsigned char>(lane_id[1])) != 0) {
                    PlanAuditItem lane;
                    lane.id = lane_id;
                    lane.plan = "31";
                    lane.kind = AuditItemKind::Lane;
                    lane.wave = current_wave;
                    lane.expected_files = extract_paths_from_text(cells[1]);
                    lane.title = strip_md_emphasis(cells[2]);
                    if (lane.title.size() > 140) lane.title.resize(140);
                    for (const std::string& cw : extract_cw_tokens(cells[2])) {
                        lane.linked_cutwires.push_back(cw);
                    }
                    for (const std::string& g : extract_gate_tokens(cells[2])) {
                        lane.linked_gates.push_back(g);
                    }
                    p31_lane_indices.push_back(items.size());
                    p31_lane_tags.push_back(extract_p31_anchor_tags(cells[2]));
                    p31_lane_blobs.push_back(to_lower(cells[1] + " " + cells[2]));
                    items.push_back(std::move(lane));
                }
            }
            continue;
        }

        // Index artifacts declared by other Plan 31 tables (§8 `U23–U40` rows,
        // §S.3 REQ-range crosswalks) so §12.1 ranges can be expanded later.
        if (!in_req_section && starts_with(t, "|")) {
            const auto hint_cells = split_md_cells(t);
            if (!is_md_separator_row(hint_cells)) {
                const P31ReqHints row_hints = hints_from_text(t);
                if (!hint_cells.empty()) {
                    for (const std::string& tag : extract_p31_anchor_tags(hint_cells[0])) {
                        if (starts_with(tag, "U")) u_hints[tag].merge(row_hints);
                    }
                }
                for (const int n : parse_req_range_numbers(t)) req_hints[n].merge(row_hints);
            }
        }

        // Plan 31 §12.1 REQ range rows: `| \`REQ-31-01..06\` | **Domain** | clause (`01`), ... |`
        // Rows are collected here and expanded after the full plan has been
        // indexed (a range's file/cut-wire mapping can appear later in §S.3).
        if (in_req_section && (starts_with(t, "| `REQ-31-") || starts_with(t, "| REQ-31-"))) {
            auto cells = split_md_cells(t);
            coalesce_md_cells(cells, 3, 2);
            if (cells.size() >= 3 && !is_md_separator_row(cells)) {
                RangeRow row;
                row.range = strip_md_emphasis(cells[0]);
                row.domain = strip_md_emphasis(cells[1]);
                row.body = cells[2];
                if (starts_with(row.range, "REQ-31-") && row.range.find("..") != std::string::npos) {
                    range_rows.push_back(std::move(row));
                }
            }
        }
    }

    // Expand every collected §12.1 range row into individual REQ items.
    for (const RangeRow& row : range_rows) {
        const std::size_t dots = row.range.find("..");
        if (!starts_with(row.range, "REQ-31-") || dots == std::string::npos || dots <= 7) continue;
        const int lo = std::atoi(row.range.substr(7, dots - 7).c_str());
        const int hi = std::atoi(row.range.substr(dots + 2).c_str());
        std::size_t cursor = 0;
        for (int n = lo; n <= hi; ++n) {
            char numbuf[8];
            std::snprintf(numbuf, sizeof(numbuf), "%02d", n);
            const std::string marker1 = "(`" + std::string(numbuf) + "`)";
            const std::string marker2 = "(" + std::string(numbuf) + ")";
            std::size_t hit = row.body.find(marker1, cursor);
            std::size_t mlen = marker1.size();
            if (hit == std::string::npos) {
                hit = row.body.find(marker2, cursor);
                mlen = marker2.size();
            }
            std::string clause;
            if (hit != std::string::npos) {
                clause = row.body.substr(cursor, hit + mlen - cursor);
                cursor = hit + mlen;
                while (cursor < row.body.size() &&
                       (row.body[cursor] == ',' || row.body[cursor] == '.' || row.body[cursor] == ' ')) {
                    ++cursor;
                }
            } else {
                clause = row.body;
            }

            PlanAuditItem req;
            req.id = std::string("REQ-31-") + numbuf;
            req.plan = "31";
            req.kind = AuditItemKind::Requirement;
            req.title = row.domain + ": " + strip_md_emphasis(clause);
            if (req.title.size() > 150) req.title.resize(150);

            P31ReqHints hints = hints_from_text(clause);
            const auto rit = req_hints.find(n);
            if (rit != req_hints.end()) hints.merge(rit->second);

            const auto ctags = extract_p31_anchor_tags(clause);
            for (const std::string& tag : ctags) {
                const auto uit = u_hints.find(tag);
                if (uit != u_hints.end()) hints.merge(uit->second);
            }

            // Strong cross-links: shared anchor tags (E/U/W/CW/G) or a
            // normalized backticked symbol/file stem found in a lane blob.
            const auto cspans = backtick_spans(clause);
            const auto cwords = significant_words(clause);
            bool strong_match = false;
            std::size_t best_score = 0;
            std::vector<std::size_t> best_lanes;
            const auto merge_lane = [&](std::size_t li) {
                const PlanAuditItem& lane = items[p31_lane_indices[li]];
                if (req.wave.empty()) req.wave = lane.wave;
                hints.files.insert(hints.files.end(), lane.expected_files.begin(),
                                   lane.expected_files.end());
                hints.cutwires.insert(hints.cutwires.end(), lane.linked_cutwires.begin(),
                                      lane.linked_cutwires.end());
                hints.gates.insert(hints.gates.end(), lane.linked_gates.begin(),
                                   lane.linked_gates.end());
            };
            for (std::size_t li = 0; li < p31_lane_indices.size(); ++li) {
                bool matched = false;
                for (const std::string& tag : ctags) {
                    if (p31_lane_tags[li].count(tag) != 0) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    for (const std::string& sp : cspans) {
                        if (span_matches_blob(sp, p31_lane_blobs[li])) {
                            matched = true;
                            break;
                        }
                    }
                }
                if (matched) {
                    strong_match = true;
                    merge_lane(li);
                    continue;
                }
                // Conservative keyword fallback used only when no strong
                // cross-link exists anywhere; requires >= 2 hits.
                const std::size_t score = keyword_score(cwords, p31_lane_blobs[li]);
                if (score > best_score) {
                    best_score = score;
                    best_lanes.assign(1, li);
                } else if (score == best_score && score > 0) {
                    best_lanes.push_back(li);
                }
            }
            if (!strong_match && best_score >= 2) {
                for (const std::size_t li : best_lanes) merge_lane(li);
            } else if (!strong_match) {
                // Last resort: an exact multi-word domain label match (e.g.
                // "Runtime Fleet Control Plane" -> `L8.1`).
                const std::string domain_phrase = normalize_phrase(row.domain);
                if (domain_phrase.find(' ') != std::string::npos) {
                    for (std::size_t li = 0; li < p31_lane_indices.size(); ++li) {
                        if (normalize_phrase(p31_lane_blobs[li]).find(domain_phrase) !=
                            std::string::npos) {
                            merge_lane(li);
                        }
                    }
                }
            }

            dedupe_sort(hints.files);
            dedupe_sort(hints.cutwires);
            dedupe_sort(hints.gates);
            req.expected_files = std::move(hints.files);
            req.linked_cutwires = std::move(hints.cutwires);
            req.linked_gates = std::move(hints.gates);
            items.push_back(std::move(req));
        }
    }
}

void parse_general_plans_via_mag(const fs::path& repo_root,
                                 const std::set<std::string>& extra_plans,
                                 std::vector<PlanAuditItem>& items,
                                 std::vector<std::string>& nodata) {
    if (extra_plans.empty()) return;
    cyber::arch::MacroArchGraph mag;
    cyber::arch::PlanIngestStats stats;
    std::string err;
    if (!cyber::arch::ingest_plans_into_mag((repo_root / "plans").string(), mag, &stats, &err)) {
        nodata.push_back(err.empty() ? "NODATA:plans-ingest-failed" : err);
        return;
    }
    for (const cyber::arch::Node* node : mag.nodes()) {
        if (node->kind != cyber::arch::NodeKind::Requirement) continue;
        if (extra_plans.count(node->owning_plan) == 0) continue;
        PlanAuditItem req;
        req.id = node->name;
        req.plan = node->owning_plan;
        req.kind = AuditItemKind::Requirement;
        req.plane = node->master_plane;
        req.title = node->name;
        for (const cyber::arch::Edge* e : mag.edges_of(node->id, true)) {
            const cyber::arch::Node* target = mag.node(e->to);
            if (target == nullptr) continue;
            if (target->kind == cyber::arch::NodeKind::Invariant) {
                req.linked_cutwires.push_back(target->name);
            } else if (target->kind == cyber::arch::NodeKind::Module &&
                       looks_like_repo_path(target->name)) {
                req.expected_files.push_back(target->name);
            }
        }
        dedupe_sort(req.expected_files);
        dedupe_sort(req.linked_cutwires);
        items.push_back(std::move(req));
    }
}

/* ============================================================================
 * Summary / sorting / filtering helpers
 * ========================================================================== */

void add_to_bucket(PlanSummaryBucket& b, AuditStatus st) {
    ++b.total;
    switch (st) {
        case AuditStatus::Done: ++b.done; break;
        case AuditStatus::ImplementedUnverified: ++b.implemented_unverified; break;
        case AuditStatus::Partial: ++b.partial; break;
        case AuditStatus::NotStarted: ++b.not_started; break;
        case AuditStatus::BlockedFail: ++b.blocked_fail; break;
        case AuditStatus::NoData: ++b.nodata; break;
    }
}

int status_rank_for_diff(AuditStatus s) {
    switch (s) {
        case AuditStatus::BlockedFail: return 0;
        case AuditStatus::NotStarted: return 1;
        case AuditStatus::NoData: return 2;
        case AuditStatus::Partial: return 3;
        case AuditStatus::ImplementedUnverified: return 4;
        case AuditStatus::Done: return 5;
    }
    return 0;
}

bool parse_status_name(std::string_view name, AuditStatus& out) {
    if (name == "DONE") { out = AuditStatus::Done; return true; }
    if (name == "IMPLEMENTED_UNVERIFIED") { out = AuditStatus::ImplementedUnverified; return true; }
    if (name == "PARTIAL") { out = AuditStatus::Partial; return true; }
    if (name == "NOT_STARTED") { out = AuditStatus::NotStarted; return true; }
    if (name == "BLOCKED_FAIL") { out = AuditStatus::BlockedFail; return true; }
    if (name == "NODATA") { out = AuditStatus::NoData; return true; }
    return false;
}

int wave_sort_key(std::string_view wave) {
    if (wave.empty()) return 9999;
    std::string_view w = wave;
    if (w[0] == 'W' || w[0] == 'w') w.remove_prefix(1);
    if (w == "8.0") return 80;
    int major = 0;
    std::size_t i = 0;
    while (i < w.size() && std::isdigit(static_cast<unsigned char>(w[i])) != 0) {
        major = major * 10 + (w[i] - '0');
        ++i;
    }
    return major * 10 + (major >= 8 ? 1 : 0);
}

bool item_matches_view(const PlanAuditItem& item, const PlanAuditOptions& view) {
    if (!view.kind.empty() && view.kind != "all") {
        if (view.kind != audit_item_kind_name(item.kind)) return false;
    }
    if (!view.filter.empty() && view.filter != "all") {
        if (view.filter == "remaining") {
            if (item.status == AuditStatus::Done) return false;
        } else if (view.filter == "partial") {
            if (item.status != AuditStatus::Partial &&
                item.status != AuditStatus::ImplementedUnverified) {
                return false;
            }
        } else if (view.filter == "failed") {
            if (item.status != AuditStatus::BlockedFail) return false;
        } else if (view.filter == "done") {
            if (item.status != AuditStatus::Done) return false;
        } else if (view.filter == "nodata") {
            if (item.status != AuditStatus::NoData) return false;
        }
    }
    return true;
}

void append_bucket_json(std::string& out, const PlanSummaryBucket& b) {
    out += "{\"total\":" + std::to_string(b.total) +
           ",\"done\":" + std::to_string(b.done) +
           ",\"implemented_unverified\":" + std::to_string(b.implemented_unverified) +
           ",\"partial\":" + std::to_string(b.partial) +
           ",\"not_started\":" + std::to_string(b.not_started) +
           ",\"blocked_fail\":" + std::to_string(b.blocked_fail) +
           ",\"nodata\":" + std::to_string(b.nodata) + "}";
}

/* Builds canonical compact JSON WITHOUT `receipt_sha256` (nor closing `}`). */
std::string build_report_json_body(const PlanAuditReport& report,
                                   const PlanAuditOptions& view,
                                   const PlanAuditDiff* diff) {
    std::string out;
    out.reserve(8192);
    out += "{\"schema\":";
    append_json_string(out, report.schema);
    out += ",\"producer_plane\":";
    append_json_string(out, report.producer_plane);

    // hygiene
    out += ",\"hygiene\":{\"repo_root\":";
    append_json_string(out, report.hygiene.repo_root);
    out += ",\"git_head_sha\":";
    append_json_string(out, report.hygiene.git_head_sha);
    out += ",\"git_head_epoch_s\":" + std::to_string(report.hygiene.git_head_epoch_s);
    out += ",\"git_dirty_files\":" + std::to_string(report.hygiene.git_dirty_files);
    out += ",\"makefile_lib_count\":" + std::to_string(report.hygiene.makefile_lib_count);
    out += ",\"cmake_lib_count\":" + std::to_string(report.hygiene.cmake_lib_count);
    out += ",\"makefile_test_count\":" + std::to_string(report.hygiene.makefile_test_count);
    out += ",\"cmake_test_count\":" + std::to_string(report.hygiene.cmake_test_count);
    out += ",\"p6_sealed_receipts\":" + std::to_string(report.hygiene.p6_sealed_receipts);
    out += ",\"project_memory_db_bytes\":" + std::to_string(report.hygiene.project_memory_db_bytes);
    out += ",\"unreachable_prod_symbols\":";
    if (report.hygiene.unreachable_prod_symbols.has_value()) {
        out += std::to_string(*report.hygiene.unreachable_prod_symbols);
    } else {
        append_json_string(out, report.hygiene.entropy_nodata.empty()
                                    ? std::string("NODATA:entropy-unmeasured")
                                    : report.hygiene.entropy_nodata);
    }
    out += ",\"global_mavx2_makefile\":";
    out += report.hygiene.global_mavx2_makefile ? "true" : "false";
    out += ",\"global_mavx2_cmake\":";
    out += report.hygiene.global_mavx2_cmake ? "true" : "false";
    out += ",\"unregistered_src_cpp\":";
    append_json_string_array(out, report.hygiene.unregistered_src_cpp);
    out += ",\"makefile_cmake_drift\":";
    append_json_string_array(out, report.hygiene.makefile_cmake_drift);
    out += ",\"unbuilt_test_bins\":";
    append_json_string_array(out, report.hygiene.unbuilt_test_bins);
    out += ",\"stale_binaries\":";
    append_json_string_array(out, report.hygiene.stale_binaries);
    out += ",\"built_only_modules\":";
    append_json_string_array(out, report.hygiene.built_only_modules);
    out += ",\"orphaned_cli_flags\":";
    append_json_string_array(out, report.hygiene.orphaned_cli_flags);
    out += ",\"anti_slop_violations\":";
    append_json_string_array(out, report.hygiene.anti_slop_violations);
    out += "}";

    // summary
    out += ",\"summary\":{\"overall\":";
    append_bucket_json(out, report.overall);
    out += ",\"by_plan\":{";
    bool first = true;
    for (const auto& [k, b] : report.by_plan) {
        if (!first) out.push_back(',');
        first = false;
        append_json_string(out, k);
        out.push_back(':');
        append_bucket_json(out, b);
    }
    out += "},\"by_kind\":{";
    first = true;
    for (const auto& [k, b] : report.by_kind) {
        if (!first) out.push_back(',');
        first = false;
        append_json_string(out, k);
        out.push_back(':');
        append_bucket_json(out, b);
    }
    out += "}}";

    // items (filtered by view)
    out += ",\"items\":[";
    std::size_t emitted = 0;
    for (const PlanAuditItem& item : report.items) {
        if (!item_matches_view(item, view)) continue;
        if (view.max_items > 0 && emitted >= view.max_items) break;
        if (emitted != 0) out.push_back(',');
        ++emitted;
        out += "{\"id\":";
        append_json_string(out, item.id);
        out += ",\"plan\":";
        append_json_string(out, item.plan);
        out += ",\"kind\":";
        append_json_string(out, audit_item_kind_name(item.kind));
        out += ",\"wave\":";
        append_json_string(out, item.wave);
        out += ",\"plane\":";
        append_json_string(out, item.plane);
        out += ",\"title\":";
        append_json_string(out, item.title);
        out += ",\"status\":";
        append_json_string(out, audit_status_name(item.status));
        out += ",\"status_reason\":";
        append_json_string(out, item.status_reason);
        out += ",\"expected_files\":";
        append_json_string_array(out, item.expected_files);
        out += ",\"present_files\":";
        append_json_string_array(out, item.present_files);
        out += ",\"missing_files\":";
        append_json_string_array(out, item.missing_files);
        out += ",\"unregistered_files\":";
        append_json_string_array(out, item.unregistered_files);
        out += ",\"built_only_files\":";
        append_json_string_array(out, item.built_only_files);
        out += ",\"stale_binaries\":";
        append_json_string_array(out, item.stale_binaries);
        out += ",\"linked_cutwires\":";
        append_json_string_array(out, item.linked_cutwires);
        out += ",\"linked_gates\":";
        append_json_string_array(out, item.linked_gates);
        out += ",\"anti_slop_issues\":";
        append_json_string_array(out, item.anti_slop_issues);
        out += ",\"blockers\":";
        append_json_string_array(out, item.blockers);
        out += ",\"verify_cmd\":";
        append_json_string(out, item.verify_cmd);
        out.push_back('}');
    }
    out += "]";

    // next_actions
    out += ",\"next_actions\":[";
    const std::size_t max_actions = (view.max_items > 0) ? std::min<std::size_t>(report.next_actions.size(), view.max_items)
                                                         : report.next_actions.size();
    for (std::size_t i = 0; i < max_actions; ++i) {
        const NextAction& a = report.next_actions[i];
        if (i != 0) out.push_back(',');
        out += "{\"priority\":" + std::to_string(a.priority) + ",\"plan\":";
        append_json_string(out, a.plan);
        out += ",\"wave\":";
        append_json_string(out, a.wave);
        out += ",\"item_id\":";
        append_json_string(out, a.item_id);
        out += ",\"status\":";
        append_json_string(out, a.status);
        out += ",\"summary\":";
        append_json_string(out, a.summary);
        out += ",\"blockers\":";
        append_json_string_array(out, a.blockers);
        out += ",\"verify_cmd\":";
        append_json_string(out, a.verify_cmd);
        out.push_back('}');
    }
    out += "]";

    // nodata
    out += ",\"nodata\":";
    append_json_string_array(out, report.nodata);

    if (diff != nullptr) {
        out += ",\"diff\":{\"prev_receipt_sha256\":";
        append_json_string(out, diff->prev_receipt_sha256);
        out += ",\"curr_receipt_sha256\":";
        append_json_string(out, diff->curr_receipt_sha256);
        out += ",\"newly_done\":";
        append_json_string_array(out, diff->newly_done);
        out += ",\"regressed\":";
        append_json_string_array(out, diff->regressed);
        out += ",\"improved\":";
        append_json_string_array(out, diff->improved);
        out += ",\"added_items\":";
        append_json_string_array(out, diff->added_items);
        out += ",\"removed_items\":";
        append_json_string_array(out, diff->removed_items);
        out += ",\"hygiene_deltas\":";
        append_json_string_array(out, diff->hygiene_deltas);
        out.push_back('}');
    }
    return out;
}

} // namespace

/* ============================================================================
 * Public enum names
 * ========================================================================== */

const char* audit_item_kind_name(AuditItemKind kind) noexcept {
    switch (kind) {
        case AuditItemKind::Lane: return "lane";
        case AuditItemKind::Requirement: return "req";
        case AuditItemKind::Cutwire: return "cutwire";
        case AuditItemKind::Gate: return "gate";
    }
    return "lane";
}

const char* audit_status_name(AuditStatus status) noexcept {
    switch (status) {
        case AuditStatus::Done: return "DONE";
        case AuditStatus::ImplementedUnverified: return "IMPLEMENTED_UNVERIFIED";
        case AuditStatus::Partial: return "PARTIAL";
        case AuditStatus::NotStarted: return "NOT_STARTED";
        case AuditStatus::BlockedFail: return "BLOCKED_FAIL";
        case AuditStatus::NoData: return "NODATA";
    }
    return "NODATA";
}

/* ============================================================================
 * Core L5 Plan-vs-Code Audit Engine
 * ========================================================================== */

PlanAuditReport run_plan_audit(const PlanAuditOptions& opts) {
    PlanAuditReport report;
    const fs::path repo_root = opts.repo_root.empty() ? fs::path(".") : fs::path(opts.repo_root);
    report.hygiene.repo_root = repo_root.string();

    std::error_code ec;
    if (!fs::is_directory(repo_root, ec) || ec) {
        report.nodata.push_back("NODATA:repo-root-missing:" + repo_root.string());
        const std::string body = build_report_json_body(report, PlanAuditOptions{}, nullptr);
        report.receipt_sha256 = cyber::core::sha256_hex(body + "}");
        return report;
    }

    // 1. Git metadata
    report.hygiene.git_head_sha = trim(run_git_capture(repo_root, "rev-parse HEAD"));
    const std::string epoch_txt = trim(run_git_capture(repo_root, "log -1 --format=%ct"));
    if (!epoch_txt.empty()) {
        char* end = nullptr;
        const long long v = std::strtoll(epoch_txt.c_str(), &end, 10);
        if (end != epoch_txt.c_str() && v > 0) report.hygiene.git_head_epoch_s = static_cast<std::int64_t>(v);
    }
    const std::string status_out = run_git_capture(repo_root, "status --porcelain");
    if (!status_out.empty()) {
        for (std::string_view l : split_lines(status_out)) {
            if (!l.empty()) ++report.hygiene.git_dirty_files;
        }
    }

    // 2. Makefile & CMakeLists.txt registration + parity + staleness
    BuildRegistration breg;
    parse_makefile(repo_root, breg);
    parse_cmakelists(repo_root, breg);
    report.hygiene.makefile_lib_count = breg.makefile_lib_srcs.size();
    report.hygiene.cmake_lib_count = breg.cmake_lib_srcs.size();
    report.hygiene.makefile_test_count = breg.makefile_test_bins.size();
    report.hygiene.cmake_test_count = breg.cmake_test_bins.size();
    report.hygiene.global_mavx2_makefile = breg.global_mavx2_makefile;
    report.hygiene.global_mavx2_cmake = breg.global_mavx2_cmake;

    if (breg.makefile_ok && breg.cmake_ok) {
        for (const std::string& f : breg.makefile_lib_srcs) {
            if (breg.cmake_lib_srcs.count(f) == 0) {
                report.hygiene.makefile_cmake_drift.push_back("missing-in-cmake:lib:" + f);
            }
        }
        for (const std::string& f : breg.cmake_lib_srcs) {
            if (breg.makefile_lib_srcs.count(f) == 0) {
                report.hygiene.makefile_cmake_drift.push_back("missing-in-makefile:lib:" + f);
            }
        }
        for (const std::string& t : breg.makefile_test_bins) {
            if (breg.cmake_test_bins.count(t) == 0) {
                report.hygiene.makefile_cmake_drift.push_back("missing-in-cmake:test:" + t);
            }
        }
        for (const std::string& t : breg.cmake_test_bins) {
            if (breg.makefile_test_bins.count(t) == 0) {
                report.hygiene.makefile_cmake_drift.push_back("missing-in-makefile:test:" + t);
            }
        }
    }

    // Scan src/ for unregistered .cpp files
    const fs::path src_dir = repo_root / "src";
    if (fs::is_directory(src_dir, ec) && !ec) {
        for (auto it = fs::recursive_directory_iterator(src_dir, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            if (it->path().extension() != ".cpp") continue;
            const std::string rel = fs::relative(it->path(), repo_root, ec).generic_string();
            if (ec || is_surface_entrypoint_cpp(rel)) continue;
            const bool in_mk = !breg.makefile_ok || breg.makefile_lib_srcs.count(rel) != 0;
            const bool in_cm = !breg.cmake_ok || breg.cmake_lib_srcs.count(rel) != 0;
            if (!in_mk || !in_cm) report.hygiene.unregistered_src_cpp.push_back(rel);
        }
    }
    dedupe_sort(report.hygiene.unregistered_src_cpp);
    dedupe_sort(report.hygiene.makefile_cmake_drift);

    // Check binary existence & staleness vs build/libcyber_harness.so & sources
    const std::int64_t lib_mtime = file_mtime_epoch(repo_root / "build" / "libcyber_harness.so");
    std::set<std::string> stale_set;
    auto check_bin_stale = [&](const std::string& bin_name, const fs::path& src_path) {
        const fs::path bin_path = repo_root / "build" / bin_name;
        const std::int64_t bm = file_mtime_epoch(bin_path);
        if (bm < 0) return false;
        bool stale = false;
        if (lib_mtime > 0 && bm < lib_mtime) stale = true;
        const std::int64_t sm = file_mtime_epoch(src_path);
        if (sm > 0 && bm < sm) stale = true;
        if (stale) stale_set.insert("build/" + bin_name);
        return true;
    };
    check_bin_stale("cyber", repo_root / "src" / "surfaces" / "cyber_cli.cpp");
    check_bin_stale("cyberd", repo_root / "src" / "surfaces" / "cyberd.cpp");
    check_bin_stale("cyber-mcp", repo_root / "src" / "surfaces" / "cyber_mcp.cpp");

    std::set<std::string> all_reg_tests = breg.makefile_test_bins;
    all_reg_tests.insert(breg.cmake_test_bins.begin(), breg.cmake_test_bins.end());
    for (const std::string& t : all_reg_tests) {
        if (!check_bin_stale(t, repo_root / "tests" / (t + ".cpp"))) {
            report.hygiene.unbuilt_test_bins.push_back("build/" + t);
        }
    }
    report.hygiene.stale_binaries.assign(stale_set.begin(), stale_set.end());
    dedupe_sort(report.hygiene.unbuilt_test_bins);

    // 3. EntropyRatchet scan (built_only_modules, orphaned_cli_flags, unreachable_prod_symbols)
    std::set<std::string> built_only_set;
    if (opts.run_entropy_scan) {
        cyber::arch::EntropyScanInputs ein;
        ein.repo_root = repo_root.string();
        ein.sheaf_h1_obstructions = 0; // Skip dense SVD sheaf solve here; we only need flow_graph + CLI flags
        const cyber::arch::EntropyScan escan = cyber::arch::scan_entropy(ein);
        report.hygiene.built_only_modules = escan.built_only_modules;
        report.hygiene.orphaned_cli_flags = escan.orphaned_cli_flags;
        report.hygiene.unreachable_prod_symbols = escan.vector.unreachable_prod_symbols.value;
        if (!escan.vector.built_only_module_count.ok()) {
            report.hygiene.entropy_nodata = escan.vector.built_only_module_count.nodata;
        }
        for (const std::string& m : escan.built_only_modules) built_only_set.insert(m);
    } else {
        report.hygiene.entropy_nodata = "NODATA:entropy-scan-skipped";
    }

    // 4. P6 receipts & project_memory.db size
    {
        std::string p6_text;
        if (read_text_file(repo_root / ".cyber" / "p6_independent_receipts.jsonl", p6_text)) {
            for (std::string_view line : split_lines(p6_text)) {
                const std::string t = trim(line);
                if (t.empty()) continue;
                const auto parsed = cyber::json::parse(t);
                if (!parsed.ok) continue;
                std::string phase, verdict, prod, judge;
                (void)cyber::json::read_string(parsed.value, "phase", &phase);
                (void)cyber::json::read_string(parsed.value, "verdict", &verdict);
                (void)cyber::json::read_string(parsed.value, "producer_plane", &prod);
                (void)cyber::json::read_string(parsed.value, "judge_plane", &judge);
                const bool is_p6 = (phase == "P6" || verdict == "SEALED" || verdict == "P6_SEALED");
                const bool independent = prod.empty() || judge.empty() || prod != judge;
                if (is_p6 && independent) ++report.hygiene.p6_sealed_receipts;
            }
        }
        const fs::path mem_db = repo_root / ".cyber" / "project_memory.db";
        if (fs::is_regular_file(mem_db, ec) && !ec) {
            const auto sz = fs::file_size(mem_db, ec);
            if (!ec) report.hygiene.project_memory_db_bytes = static_cast<std::uint64_t>(sz);
        }
    }

    // 5. Determine requested plan set
    bool want_all_plans = false;
    std::set<std::string> requested_plans;
    for (const std::string& p : opts.plans) {
        const std::string low = to_lower(trim(p));
        if (low == "all") {
            want_all_plans = true;
        } else if (!low.empty()) {
            requested_plans.insert(low);
        }
    }
    if (requested_plans.empty() && !want_all_plans) {
        requested_plans.insert("30");
        requested_plans.insert("31");
    }
    if (want_all_plans) {
        const fs::path pdir = repo_root / "plans" / "plans";
        if (fs::is_directory(pdir, ec) && !ec) {
            for (const auto& entry : fs::directory_iterator(pdir, ec)) {
                if (!entry.is_regular_file(ec) || entry.path().extension() != ".md") continue;
                const std::string base = entry.path().filename().string();
                if (base.size() >= 3 && std::isdigit(static_cast<unsigned char>(base[0])) != 0 &&
                    std::isdigit(static_cast<unsigned char>(base[1])) != 0 && base[2] == '-') {
                    requested_plans.insert(base.substr(0, 2));
                }
            }
        }
    }

    // Helper: anti-slop scan cache per test file
    std::map<std::string, std::vector<std::string>> antislop_cache;
    auto check_test_antislop = [&](const std::string& rel_test_cpp) -> const std::vector<std::string>& {
        auto it = antislop_cache.find(rel_test_cpp);
        if (it != antislop_cache.end()) return it->second;
        std::vector<std::string> issues;
        if (opts.run_anti_slop_scan) {
            std::string src;
            if (read_text_file(repo_root / rel_test_cpp, src)) {
                const AntiSlopReport rep = audit_test_source_anti_slop(src);
                if (rep.tautology_asserts > 0) {
                    const std::string msg = "RED:tautology-or-clamped-assert:" + rel_test_cpp +
                                            "(count=" + std::to_string(rep.tautology_asserts) + ")";
                    issues.push_back(msg);
                    report.hygiene.anti_slop_violations.push_back(msg);
                }
            }
        }
        return antislop_cache.emplace(rel_test_cpp, std::move(issues)).first->second;
    };

    // Helper: check a single file's presence, registration, built-only, staleness, anti-slop
    auto inspect_file = [&](const std::string& rel, PlanAuditItem& item) {
        if (rel.find('*') != std::string::npos) {
            const auto matches = match_glob_on_disk(repo_root, rel);
            if (matches.empty()) {
                item.missing_files.push_back(rel);
                item.blockers.push_back("missing:" + rel);
            } else {
                item.present_files.push_back(rel);
                for (const std::string& m : matches) {
                    if (starts_with(m, "src/") && ends_with(m, ".cpp") && !is_surface_entrypoint_cpp(m)) {
                        const bool in_mk = !breg.makefile_ok || breg.makefile_lib_srcs.count(m) != 0;
                        const bool in_cm = !breg.cmake_ok || breg.cmake_lib_srcs.count(m) != 0;
                        if (!in_mk || !in_cm) {
                            item.unregistered_files.push_back(m);
                            item.blockers.push_back("unregistered:" + m);
                        }
                        if (built_only_set.count(m) != 0) {
                            item.built_only_files.push_back(m);
                            item.blockers.push_back("built_only:" + m);
                        }
                    }
                }
            }
            return;
        }

        if (!path_exists(repo_root / rel)) {
            item.missing_files.push_back(rel);
            item.blockers.push_back("missing:" + rel);
            return;
        }
        item.present_files.push_back(rel);

        if (starts_with(rel, "src/") && ends_with(rel, ".cpp") && !is_surface_entrypoint_cpp(rel)) {
            const bool in_mk = !breg.makefile_ok || breg.makefile_lib_srcs.count(rel) != 0;
            const bool in_cm = !breg.cmake_ok || breg.cmake_lib_srcs.count(rel) != 0;
            if (!in_mk || !in_cm) {
                item.unregistered_files.push_back(rel);
                item.blockers.push_back("unregistered:" + rel);
            }
            if (built_only_set.count(rel) != 0) {
                item.built_only_files.push_back(rel);
                item.blockers.push_back("built_only:" + rel);
            }
        }
        if (starts_with(rel, "tests/") && ends_with(rel, ".cpp")) {
            const std::string stem = fs::path(rel).stem().string();
            if (starts_with(stem, "test_")) {
                const bool in_mk = !breg.makefile_ok || breg.makefile_test_bins.count(stem) != 0;
                const bool in_cm = !breg.cmake_ok || breg.cmake_test_bins.count(stem) != 0;
                if (!in_mk || !in_cm) {
                    item.unregistered_files.push_back(rel);
                    item.blockers.push_back("unregistered:" + rel);
                }
                const std::string bin_rel = "build/" + stem;
                if (stale_set.count(bin_rel) != 0) {
                    item.stale_binaries.push_back(bin_rel);
                    item.blockers.push_back("stale_binary:" + bin_rel);
                }
                for (const std::string& issue : check_test_antislop(rel)) {
                    item.anti_slop_issues.push_back(issue);
                    item.blockers.push_back(issue);
                }
            }
        }
    };

    // 6. Evaluate VER-09 Cut-Wires (CW_30_01..40, CW_31_01..50)
    std::map<std::string, AuditStatus> cw_status_map;
    std::map<std::string, std::string> cw_probe_map;
    std::vector<PlanAuditItem> cw_items;
    {
        CutwireProbePolicy policy;
        policy.root = repo_root;
        policy.execute_probes = opts.exec_probes;
        policy.timeout_ms = opts.probe_timeout_ms;

        for (const CutwireDescriptor& cw : list_all_cutwires()) {
            if (requested_plans.count(cw.plan) == 0) continue;
            PlanAuditItem item;
            item.id = cw.id;
            item.plan = cw.plan;
            item.kind = AuditItemKind::Cutwire;
            item.plane = cw.owner_plane;
            item.title = cw.red_token;
            item.verify_cmd = cw.canonical_probe;
            if (!cw.owner_file.empty()) item.expected_files.push_back(cw.owner_file);
            if (!cw.fixture_path.empty()) item.expected_files.push_back(cw.fixture_path);

            for (const std::string& f : item.expected_files) inspect_file(f, item);

            // Check referenced test binaries for staleness & anti-slop
            for (const std::string& bin : extract_probe_binaries(cw.canonical_probe)) {
                const std::string bin_rel = "build/" + bin;
                if (stale_set.count(bin_rel) != 0) {
                    item.stale_binaries.push_back(bin_rel);
                    item.blockers.push_back("stale_binary:" + bin_rel);
                }
                if (starts_with(bin, "test_")) {
                    const std::string tcpp = "tests/" + bin + ".cpp";
                    if (path_exists(repo_root / tcpp)) {
                        for (const std::string& issue : check_test_antislop(tcpp)) {
                            item.anti_slop_issues.push_back(issue);
                            item.blockers.push_back(issue);
                        }
                    }
                }
            }

            const CutwireProbeSpec spec{cw.id, cw.canonical_probe, cw.declared_status, cw.red_token};
            const CutwireOutcome outcome = classify_cutwire_probe(spec, policy);

            if (!item.anti_slop_issues.empty() || outcome.state == CutwireState::Red) {
                item.status = AuditStatus::BlockedFail;
                item.status_reason = (outcome.state == CutwireState::Red)
                                         ? ("RED:" + outcome.detail)
                                         : item.anti_slop_issues.front();
                item.blockers.push_back(item.status_reason);
            } else if (item.present_files.empty() && outcome.state == CutwireState::Nodata) {
                item.status = AuditStatus::NotStarted;
                item.status_reason = "NODATA:" + outcome.detail;
                item.blockers.push_back(item.status_reason);
            } else if (!item.missing_files.empty() || !item.unregistered_files.empty() ||
                       !item.built_only_files.empty() || !item.stale_binaries.empty()) {
                item.status = AuditStatus::Partial;
                item.status_reason = item.blockers.front();
            } else if (outcome.state == CutwireState::Nodata) {
                item.status = AuditStatus::NoData;
                item.status_reason = "NODATA:" + outcome.detail;
                item.blockers.push_back(item.status_reason);
            } else if (outcome.state == CutwireState::Runnable) {
                item.status = AuditStatus::Done;
                item.status_reason = "verified-exec-pass";
            } else {
                item.status = AuditStatus::ImplementedUnverified;
                item.status_reason = "probe-present-unexecuted";
            }

            dedupe_sort(item.blockers);
            cw_status_map[item.id] = item.status;
            cw_probe_map[item.id] = cw.canonical_probe;
            cw_items.push_back(std::move(item));
        }
    }

    // 7. Evaluate Certification Gates (G01..G14 via certify_v1, G15..G24 via certify-v2 receipt)
    std::map<std::string, AuditStatus> gate_status_map;
    std::vector<PlanAuditItem> gate_items;
    if (requested_plans.count("30") != 0 || requested_plans.count("31") != 0) {
        cyber::certify::Options copts;
        copts.root = repo_root / ".cyber" / "certify-v1";
        copts.require_fresh_sha = opts.require_fresh_head;
        copts.head_commit_time = report.hygiene.git_head_epoch_s > 0 ? report.hygiene.git_head_epoch_s : -1;
        const cyber::certify::CertifyReport v1rep = cyber::certify::run(copts);
        for (const cyber::certify::GateReport& g : v1rep.gates) {
            AuditStatus st = AuditStatus::NoData;
            if (g.status == cyber::certify::GateStatus::Pass) st = AuditStatus::Done;
            else if (g.status == cyber::certify::GateStatus::Fail) st = AuditStatus::BlockedFail;
            gate_status_map[g.id] = st;

            if (requested_plans.count("30") != 0) {
                PlanAuditItem item;
                item.id = g.id;
                item.plan = "30";
                item.kind = AuditItemKind::Gate;
                item.plane = "L5";
                item.title = g.title;
                item.status = st;
                item.status_reason = (st == AuditStatus::Done) ? "certify-v1-pass" : g.reason;
                item.verify_cmd = "./build/cyber certify-v1 --root .cyber/certify-v1 --require-fresh-sha";
                if (st != AuditStatus::Done && !g.reason.empty()) item.blockers.push_back(g.reason);
                gate_items.push_back(std::move(item));
            }
        }
    }

    if (requested_plans.count("31") != 0) {
        const fs::path v2_path = repo_root / ".cyber" / "certify-v2" / "receipt.json";
        std::string v2_text;
        const bool have_v2 = read_text_file(v2_path, v2_text);
        const std::int64_t v2_mtime = file_mtime_epoch(v2_path);
        const bool v2_stale = opts.require_fresh_head && report.hygiene.git_head_epoch_s > 0 &&
                              v2_mtime >= 0 && v2_mtime < report.hygiene.git_head_epoch_s;
        std::map<std::string, std::pair<std::string, std::string>> v2_by_id; // id -> (title, status)
        if (have_v2) {
            const auto parsed = cyber::json::parse(v2_text);
            if (parsed.ok) {
                const cyber::json::Value* gates = parsed.value.find("gates");
                if (gates != nullptr && gates->kind == cyber::json::Value::Kind::Array) {
                    for (const cyber::json::Value& g : gates->items) {
                        std::string gid, title, status;
                        if (cyber::json::read_string(g, "id", &gid)) {
                            (void)cyber::json::read_string(g, "title", &title);
                            (void)cyber::json::read_string(g, "status", &status);
                            v2_by_id[gid] = {title, status};
                        }
                    }
                }
            }
        }

        static constexpr const char* kV2Titles[10] = {
            "Live unattended cyberd + W17 rc=42 seal",
            "3 unseen external repos (C++/Rust/Python)",
            "Cross-model isomorphism (CMBEI >= 0.70)",
            "CYBUSC01 USCWM workspace scale (>=60 repos, <30 s, <=256 MiB)",
            "FrontierArena E01-E12 oracle & null suite",
            "32-lane AST CRDT + FleetSupervisor",
            "Formal TLA+ TLC + W14 Z3 + W15 Fuzz",
            "0-token W16 skills + U34 immune + U29 + RT",
            "Unified cockpit + binding-manifest + W25 mesh",
            "Hostile red-team v2 + U40 7-SHA attest",
        };
        for (int n = 15; n <= 24; ++n) {
            const std::string gid = "G" + std::to_string(n);
            PlanAuditItem item;
            item.id = gid;
            item.plan = "31";
            item.kind = AuditItemKind::Gate;
            item.plane = "L5";
            item.title = kV2Titles[n - 15];
            item.verify_cmd = "./build/cyber certify-v2 --json";
            const auto it = v2_by_id.find(gid);
            if (!have_v2 || it == v2_by_id.end()) {
                item.status = AuditStatus::NoData;
                item.status_reason = "NODATA:certify-v2-receipt-missing";
                item.blockers.push_back(item.status_reason);
            } else {
                if (!it->second.first.empty()) item.title = it->second.first;
                const std::string& st = it->second.second;
                if (st == "PASS") {
                    if (v2_stale) {
                        item.status = AuditStatus::NoData;
                        item.status_reason = "NODATA:stale-certify-v2-receipt";
                        item.blockers.push_back(item.status_reason);
                    } else {
                        item.status = AuditStatus::Done;
                        item.status_reason = "certify-v2-pass";
                    }
                } else if (starts_with(st, "NODATA:")) {
                    item.status = AuditStatus::NoData;
                    item.status_reason = st;
                    item.blockers.push_back(st);
                } else {
                    item.status = AuditStatus::BlockedFail;
                    item.status_reason = st.empty() ? "FAIL:unknown" : st;
                    item.blockers.push_back(item.status_reason);
                }
            }
            gate_status_map[gid] = item.status;
            gate_items.push_back(std::move(item));
        }
    }

    // 8. Parse Plan 30, Plan 31, and any additional requested plans
    std::vector<PlanAuditItem> parsed_items;
    if (requested_plans.count("30") != 0) {
        const fs::path p30 = find_plan_file(repo_root, "30");
        if (p30.empty()) {
            report.nodata.push_back("NODATA:plan-file-missing:30");
        } else {
            parse_plan30(p30, parsed_items);
        }
    }
    if (requested_plans.count("31") != 0) {
        const fs::path p31 = find_plan_file(repo_root, "31");
        if (p31.empty()) {
            report.nodata.push_back("NODATA:plan-file-missing:31");
        } else {
            parse_plan31(p31, parsed_items);
        }
    }
    std::set<std::string> extra_plans;
    for (const std::string& p : requested_plans) {
        if (p != "30" && p != "31") extra_plans.insert(p);
    }
    parse_general_plans_via_mag(repo_root, extra_plans, parsed_items, report.nodata);

    // 9. Evaluate each parsed Lane / Requirement against disk, build, wiring, CWs, and Gates
    for (PlanAuditItem& item : parsed_items) {
        dedupe_sort(item.expected_files);
        dedupe_sort(item.linked_cutwires);
        dedupe_sort(item.linked_gates);

        for (const std::string& f : item.expected_files) inspect_file(f, item);

        bool any_fail = !item.anti_slop_issues.empty();
        bool any_unmet_link = false;
        bool any_done_link = false;
        bool all_links_done = true;
        std::size_t link_count = 0;

        for (const std::string& cw : item.linked_cutwires) {
            const auto it = cw_status_map.find(cw);
            if (it == cw_status_map.end()) continue;
            ++link_count;
            if (item.verify_cmd.empty()) {
                const auto pit = cw_probe_map.find(cw);
                if (pit != cw_probe_map.end()) item.verify_cmd = pit->second;
            }
            if (it->second == AuditStatus::BlockedFail) {
                any_fail = true;
                all_links_done = false;
                item.blockers.push_back("cutwire_fail:" + cw);
            } else if (it->second == AuditStatus::Done) {
                any_done_link = true;
            } else {
                all_links_done = false;
                if (it->second != AuditStatus::ImplementedUnverified) {
                    any_unmet_link = true;
                    item.blockers.push_back("cutwire_" + to_lower(audit_status_name(it->second)) + ":" + cw);
                }
            }
        }

        for (const std::string& g : item.linked_gates) {
            const auto it = gate_status_map.find(g);
            if (it == gate_status_map.end()) continue;
            ++link_count;
            if (it->second == AuditStatus::BlockedFail) {
                any_fail = true;
                all_links_done = false;
                item.blockers.push_back("gate_fail:" + g);
            } else if (it->second == AuditStatus::Done) {
                any_done_link = true;
            } else {
                all_links_done = false;
                any_unmet_link = true;
                item.blockers.push_back("gate_" + to_lower(audit_status_name(it->second)) + ":" + g);
            }
        }

        if (item.verify_cmd.empty()) {
            for (const std::string& f : item.expected_files) {
                if (starts_with(f, "tests/test_") && ends_with(f, ".cpp")) {
                    item.verify_cmd = "./build/" + fs::path(f).stem().string();
                    break;
                }
            }
        }

        dedupe_sort(item.present_files);
        dedupe_sort(item.missing_files);
        dedupe_sort(item.unregistered_files);
        dedupe_sort(item.built_only_files);
        dedupe_sort(item.stale_binaries);
        dedupe_sort(item.anti_slop_issues);
        dedupe_sort(item.blockers);

        if (any_fail) {
            item.status = AuditStatus::BlockedFail;
            item.status_reason = item.blockers.empty() ? "RED:failed" : item.blockers.front();
        } else if (item.expected_files.empty() && link_count == 0) {
            item.status = AuditStatus::NoData;
            item.status_reason = "NODATA:no-concrete-artifacts-declared";
            item.blockers.push_back(item.status_reason);
        } else if (!item.expected_files.empty() && item.present_files.empty() && !any_done_link &&
                   link_count == 0) {
            item.status = AuditStatus::NotStarted;
            item.status_reason = "no-expected-files-on-disk";
        } else if (!item.expected_files.empty() && item.present_files.empty() && !any_done_link) {
            item.status = AuditStatus::NotStarted;
            item.status_reason = "no-expected-files-on-disk";
        } else if (!item.missing_files.empty() || !item.unregistered_files.empty() ||
                   !item.built_only_files.empty() || !item.stale_binaries.empty() ||
                   any_unmet_link) {
            item.status = AuditStatus::Partial;
            item.status_reason = item.blockers.empty() ? "partial-artifacts" : item.blockers.front();
        } else if (link_count > 0 && all_links_done && any_done_link) {
            item.status = AuditStatus::Done;
            item.status_reason = "verified-all-links-pass";
        } else {
            item.status = AuditStatus::ImplementedUnverified;
            item.status_reason = "wired-awaiting-exec-or-fresh-receipt";
        }
    }

    // Combine all items in deterministic order
    report.items.reserve(parsed_items.size() + cw_items.size() + gate_items.size());
    for (auto& it : parsed_items) report.items.push_back(std::move(it));
    for (auto& it : cw_items) report.items.push_back(std::move(it));
    for (auto& it : gate_items) report.items.push_back(std::move(it));

    std::sort(report.items.begin(), report.items.end(),
              [](const PlanAuditItem& a, const PlanAuditItem& b) {
                  if (a.plan != b.plan) return a.plan < b.plan;
                  if (a.kind != b.kind) return static_cast<int>(a.kind) < static_cast<int>(b.kind);
                  const int wa = wave_sort_key(a.wave);
                  const int wb = wave_sort_key(b.wave);
                  if (wa != wb) return wa < wb;
                  return a.id < b.id;
              });

    dedupe_sort(report.hygiene.anti_slop_violations);
    dedupe_sort(report.nodata);

    // 10. Aggregate summaries
    for (const PlanAuditItem& item : report.items) {
        add_to_bucket(report.overall, item.status);
        add_to_bucket(report.by_plan[item.plan], item.status);
        add_to_bucket(report.by_kind[audit_item_kind_name(item.kind)], item.status);
    }

    // 11. Build prioritized next_actions for OpenCode
    if (!report.hygiene.stale_binaries.empty()) {
        NextAction a;
        a.priority = 1;
        a.plan = "hygiene";
        a.wave = "W0";
        a.item_id = "HYGIENE:stale-binaries";
        a.status = "BLOCKED_FAIL";
        a.summary = std::to_string(report.hygiene.stale_binaries.size()) +
                    " built binary/binaries older than libcyber_harness.so or source";
        a.blockers = report.hygiene.stale_binaries;
        a.verify_cmd = "make -j4 all test-bins";
        report.next_actions.push_back(std::move(a));
    }
    if (!report.hygiene.unregistered_src_cpp.empty() || !report.hygiene.makefile_cmake_drift.empty()) {
        NextAction a;
        a.priority = 1;
        a.plan = "hygiene";
        a.wave = "W0";
        a.item_id = "HYGIENE:build-registration";
        a.status = "BLOCKED_FAIL";
        a.summary = std::to_string(report.hygiene.unregistered_src_cpp.size()) +
                    " unregistered src/*.cpp, " +
                    std::to_string(report.hygiene.makefile_cmake_drift.size()) +
                    " Makefile/CMake drift entries";
        a.blockers = report.hygiene.unregistered_src_cpp;
        for (const std::string& d : report.hygiene.makefile_cmake_drift) a.blockers.push_back(d);
        a.verify_cmd = "make -j4 all && cmake -S . -B build/cmake && cmake --build build/cmake -j4";
        report.next_actions.push_back(std::move(a));
    }
    if (!report.hygiene.built_only_modules.empty()) {
        NextAction a;
        a.priority = 1;
        a.plan = "hygiene";
        a.wave = "W8.0";
        a.item_id = "HYGIENE:built-only-modules";
        a.status = "PARTIAL";
        a.summary = std::to_string(report.hygiene.built_only_modules.size()) +
                    " production .cpp modules have 0 reachable callers from shipped entrypoints";
        a.blockers = report.hygiene.built_only_modules;
        a.verify_cmd = "./build/test_entropy_ratchet";
        report.next_actions.push_back(std::move(a));
    }
    if (report.hygiene.global_mavx2_makefile || report.hygiene.global_mavx2_cmake) {
        NextAction a;
        a.priority = 1;
        a.plan = "hygiene";
        a.wave = "W8.0";
        a.item_id = "HYGIENE:global-mavx2";
        a.status = "BLOCKED_FAIL";
        a.summary = "Global -mavx2/-mfma still enabled in build flags (blocks RT-4 / CW_30_32 / G13)";
        a.verify_cmd = "bash scripts/verify/ymm_audit.sh && ./build/test_linear_work";
        report.next_actions.push_back(std::move(a));
    }
    if (!report.hygiene.anti_slop_violations.empty()) {
        NextAction a;
        a.priority = 1;
        a.plan = "hygiene";
        a.wave = "W8";
        a.item_id = "HYGIENE:anti-slop";
        a.status = "BLOCKED_FAIL";
        a.summary = std::to_string(report.hygiene.anti_slop_violations.size()) +
                    " test source(s) contain tautology/clamped asserts";
        a.blockers = report.hygiene.anti_slop_violations;
        a.verify_cmd = "./build/test_anti_slop_sieve";
        report.next_actions.push_back(std::move(a));
    }

    for (const PlanAuditItem& item : report.items) {
        if (item.status == AuditStatus::Done) continue;
        NextAction a;
        if (item.status == AuditStatus::BlockedFail) a.priority = 1;
        else if (item.status == AuditStatus::Partial) a.priority = 2;
        else if (item.status == AuditStatus::NotStarted) a.priority = 3;
        else if (item.status == AuditStatus::NoData) a.priority = 3;
        else a.priority = 4; // ImplementedUnverified
        a.plan = item.plan;
        a.wave = item.wave;
        a.item_id = item.id;
        a.status = audit_status_name(item.status);
        a.summary = item.title;
        a.blockers = item.blockers;
        a.verify_cmd = item.verify_cmd;
        report.next_actions.push_back(std::move(a));
    }

    std::sort(report.next_actions.begin(), report.next_actions.end(),
              [](const NextAction& a, const NextAction& b) {
                  if (a.priority != b.priority) return a.priority < b.priority;
                  if (a.plan != b.plan) return a.plan < b.plan;
                  const int wa = wave_sort_key(a.wave);
                  const int wb = wave_sort_key(b.wave);
                  if (wa != wb) return wa < wb;
                  return a.item_id < b.item_id;
              });

    // 12. Compute canonical SHA-256 receipt over full unfiltered report
    const std::string body = build_report_json_body(report, PlanAuditOptions{}, nullptr);
    report.receipt_sha256 = cyber::core::sha256_hex(body + "}");
    return report;
}

/* ============================================================================
 * Renderers (JSON, Markdown, Text)
 * ========================================================================== */

std::string render_plan_audit_json(const PlanAuditReport& report,
                                   const PlanAuditOptions& view,
                                   const PlanAuditDiff* diff) {
    const std::string body = build_report_json_body(report, view, diff);
    const std::string sha = cyber::core::sha256_hex(body + "}");
    return body + ",\"receipt_sha256\":\"" + sha + "\"}\n";
}

std::string render_plan_audit_markdown(const PlanAuditReport& report,
                                       const PlanAuditOptions& view,
                                       const PlanAuditDiff* diff) {
    std::ostringstream os;
    os << "# Plan-vs-Code Completion Audit (`" << report.schema << "`)\n\n";
    os << "- **Judge Plane:** `" << report.producer_plane << "`\n";
    os << "- **Repo Root:** `" << report.hygiene.repo_root << "`\n";
    os << "- **Git HEAD:** `" << (report.hygiene.git_head_sha.empty() ? "NODATA:no-git" : report.hygiene.git_head_sha)
       << "` (dirty files: `" << report.hygiene.git_dirty_files << "`)\n";
    os << "- **Receipt SHA-256:** `" << report.receipt_sha256 << "`\n\n";

    os << "## 1. Totals\n\n";
    os << "| Scope | Total | DONE | IMPL_UNVERIFIED | PARTIAL | NOT_STARTED | BLOCKED_FAIL | NODATA |\n";
    os << "|---|---:|---:|---:|---:|---:|---:|---:|\n";
    auto row = [&](const std::string& label, const PlanSummaryBucket& b) {
        os << "| " << label << " | " << b.total << " | " << b.done << " | "
           << b.implemented_unverified << " | " << b.partial << " | " << b.not_started << " | "
           << b.blocked_fail << " | " << b.nodata << " |\n";
    };
    row("**OVERALL**", report.overall);
    for (const auto& [p, b] : report.by_plan) row("Plan " + p, b);
    for (const auto& [k, b] : report.by_kind) row("Kind: " + k, b);

    os << "\n## 2. Repository Hygiene\n\n";
    os << "- `Makefile` vs `CMakeLists.txt`: libs `" << report.hygiene.makefile_lib_count << "` vs `"
       << report.hygiene.cmake_lib_count << "`, tests `" << report.hygiene.makefile_test_count
       << "` vs `" << report.hygiene.cmake_test_count << "`, drift `"
       << report.hygiene.makefile_cmake_drift.size() << "`\n";
    os << "- Unregistered `src/**/*.cpp`: `" << report.hygiene.unregistered_src_cpp.size() << "`\n";
    os << "- Unbuilt test binaries: `" << report.hygiene.unbuilt_test_bins.size() << "`\n";
    os << "- Stale binaries (older than `libcyber_harness.so` or source): `"
       << report.hygiene.stale_binaries.size() << "`\n";
    os << "- Built-only modules (0 prod callers): `"
       << (report.hygiene.entropy_nodata.empty()
               ? std::to_string(report.hygiene.built_only_modules.size())
               : report.hygiene.entropy_nodata)
       << "`\n";
    os << "- Orphaned CLI flags: `" << report.hygiene.orphaned_cli_flags.size() << "`\n";
    os << "- Global `-mavx2/-mfma`: Makefile=`" << (report.hygiene.global_mavx2_makefile ? "YES" : "no")
       << "`, CMake=`" << (report.hygiene.global_mavx2_cmake ? "YES" : "no") << "`\n";
    os << "- Real P6 sealed receipts: `" << report.hygiene.p6_sealed_receipts << "`\n";
    os << "- `.cyber/project_memory.db`: `" << (report.hygiene.project_memory_db_bytes / (1024ull * 1024ull))
       << " MiB`\n";
    os << "- Anti-slop tautology violations: `" << report.hygiene.anti_slop_violations.size() << "`\n";

    if (diff != nullptr) {
        os << "\n## 3. Delta vs Previous Receipt (`" << diff->prev_receipt_sha256.substr(0, 12) << "`)\n\n";
        os << "- Newly DONE: `" << diff->newly_done.size() << "`\n";
        os << "- Improved: `" << diff->improved.size() << "`\n";
        os << "- Regressed: `" << diff->regressed.size() << "`\n";
        for (const std::string& r : diff->regressed) os << "  - REGRESSED: `" << r << "`\n";
        for (const std::string& d : diff->newly_done) os << "  - DONE: `" << d << "`\n";
    }

    os << "\n## Items\n\n";
    os << "| Plan | Kind | Wave | ID | Status | Blockers | Verify |\n";
    os << "|---|---|---|---|---|---|---|\n";
    std::size_t emitted = 0;
    for (const PlanAuditItem& item : report.items) {
        if (!item_matches_view(item, view)) continue;
        if (view.max_items > 0 && emitted >= view.max_items) break;
        ++emitted;
        std::string bstr;
        for (std::size_t i = 0; i < std::min<std::size_t>(item.blockers.size(), 3); ++i) {
            if (i != 0) bstr += "; ";
            bstr += item.blockers[i];
        }
        if (item.blockers.size() > 3) bstr += " (+" + std::to_string(item.blockers.size() - 3) + ")";
        os << "| " << item.plan << " | " << audit_item_kind_name(item.kind) << " | "
           << (item.wave.empty() ? "-" : item.wave) << " | `" << item.id << "` | **"
           << audit_status_name(item.status) << "** | " << (bstr.empty() ? "-" : bstr) << " | `"
           << (item.verify_cmd.empty() ? "-" : item.verify_cmd) << "` |\n";
    }
    return os.str();
}

std::string render_plan_audit_text(const PlanAuditReport& report,
                                   const PlanAuditOptions& view,
                                   const PlanAuditDiff* diff) {
    std::ostringstream os;
    os << "plan-audit (" << report.producer_plane << ") repo=" << report.hygiene.repo_root
       << " head=" << (report.hygiene.git_head_sha.empty() ? "NODATA" : report.hygiene.git_head_sha.substr(0, 12))
       << " dirty=" << report.hygiene.git_dirty_files
       << " receipt=" << report.receipt_sha256.substr(0, 16) << "\n";
    os << "OVERALL: total=" << report.overall.total
       << " DONE=" << report.overall.done
       << " IMPL_UNVERIFIED=" << report.overall.implemented_unverified
       << " PARTIAL=" << report.overall.partial
       << " NOT_STARTED=" << report.overall.not_started
       << " BLOCKED_FAIL=" << report.overall.blocked_fail
       << " NODATA=" << report.overall.nodata << "\n";
    for (const auto& [p, b] : report.by_plan) {
        os << "  Plan " << p << ": total=" << b.total
           << " DONE=" << b.done
           << " IMPL_UNVERIFIED=" << b.implemented_unverified
           << " PARTIAL=" << b.partial
           << " NOT_STARTED=" << b.not_started
           << " BLOCKED_FAIL=" << b.blocked_fail
           << " NODATA=" << b.nodata << "\n";
    }
    for (const auto& [k, b] : report.by_kind) {
        os << "  Kind " << k << ": total=" << b.total
           << " DONE=" << b.done
           << " IMPL_UNVERIFIED=" << b.implemented_unverified
           << " PARTIAL=" << b.partial
           << " NOT_STARTED=" << b.not_started
           << " BLOCKED_FAIL=" << b.blocked_fail
           << " NODATA=" << b.nodata << "\n";
    }
    os << "HYGIENE: libs(mk/cm)=" << report.hygiene.makefile_lib_count << "/" << report.hygiene.cmake_lib_count
       << " tests(mk/cm)=" << report.hygiene.makefile_test_count << "/" << report.hygiene.cmake_test_count
       << " drift=" << report.hygiene.makefile_cmake_drift.size()
       << " unregistered=" << report.hygiene.unregistered_src_cpp.size()
       << " unbuilt_tests=" << report.hygiene.unbuilt_test_bins.size()
       << " stale_bins=" << report.hygiene.stale_binaries.size()
       << " built_only="
       << (report.hygiene.entropy_nodata.empty() ? std::to_string(report.hygiene.built_only_modules.size())
                                                 : report.hygiene.entropy_nodata)
       << " orphan_flags=" << report.hygiene.orphaned_cli_flags.size()
       << " global_mavx2=" << ((report.hygiene.global_mavx2_makefile || report.hygiene.global_mavx2_cmake) ? "YES" : "no")
       << " p6_seals=" << report.hygiene.p6_sealed_receipts
       << " antislop_hits=" << report.hygiene.anti_slop_violations.size() << "\n";

    if (diff != nullptr) {
        os << "DIFF vs " << diff->prev_receipt_sha256.substr(0, 12)
           << ": newly_done=" << diff->newly_done.size()
           << " improved=" << diff->improved.size()
           << " regressed=" << diff->regressed.size() << "\n";
    }

    const std::size_t cap = (view.max_items > 0) ? view.max_items : 25u;
    std::size_t shown = 0;
    os << "TOP NEXT ACTIONS (showing up to " << cap << " of " << report.next_actions.size() << "):\n";
    for (const NextAction& a : report.next_actions) {
        if (shown >= cap) break;
        ++shown;
        os << "  [P" << a.priority << "] plan=" << a.plan
           << (a.wave.empty() ? "" : (" " + a.wave))
           << " " << a.item_id << " (" << a.status << ")";
        if (!a.blockers.empty()) os << " blockers=" << a.blockers.front();
        if (!a.verify_cmd.empty()) os << " | verify: " << a.verify_cmd;
        os << "\n";
    }
    return os.str();
}

/* ============================================================================
 * Receipt verification & delta comparison
 * ========================================================================== */

bool verify_plan_audit_receipt_json(std::string_view json_text, std::string* err) {
    const auto parsed = cyber::json::parse(json_text);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        if (err != nullptr) *err = "RED:receipt-unparseable";
        return false;
    }
    std::string schema;
    if (!cyber::json::read_string(parsed.value, "schema", &schema) || schema != "cyber_plan_audit.v1") {
        if (err != nullptr) *err = "RED:receipt-schema-mismatch";
        return false;
    }
    std::string declared_sha;
    if (!cyber::json::read_string(parsed.value, "receipt_sha256", &declared_sha) ||
        !is_hex64(declared_sha)) {
        if (err != nullptr) *err = "RED:receipt-missing-or-malformed-sha256";
        return false;
    }
    cyber::json::Value copy = parsed.value;
    auto& fields = copy.fields;
    fields.erase(std::remove_if(fields.begin(), fields.end(),
                                [](const auto& kv) { return kv.first == "receipt_sha256"; }),
                 fields.end());
    std::string canonical;
    if (!cyber::json::serialize(copy, &canonical)) {
        if (err != nullptr) *err = "RED:receipt-serialize-failed";
        return false;
    }
    const std::string computed = cyber::core::sha256_hex(canonical);
    if (computed != declared_sha) {
        if (err != nullptr) {
            *err = "RED:receipt-sha-mismatch:declared=" + declared_sha + ":computed=" + computed;
        }
        return false;
    }
    if (err != nullptr) err->clear();
    return true;
}

bool compare_plan_audit_receipt(const std::string& prev_json_path,
                                const PlanAuditReport& current,
                                PlanAuditDiff& out,
                                std::string* err) {
    out = PlanAuditDiff{};
    std::string text;
    if (!read_text_file(prev_json_path, text)) {
        if (err != nullptr) *err = "NODATA:prev-receipt-unreadable:" + prev_json_path;
        return false;
    }
    if (!verify_plan_audit_receipt_json(text, err)) return false;

    const auto parsed = cyber::json::parse(text);
    if (!parsed.ok) {
        if (err != nullptr) *err = "RED:prev-receipt-unparseable";
        return false;
    }
    (void)cyber::json::read_string(parsed.value, "receipt_sha256", &out.prev_receipt_sha256);
    out.curr_receipt_sha256 = current.receipt_sha256;

    std::map<std::string, AuditStatus> prev_map;
    const cyber::json::Value* items = parsed.value.find("items");
    if (items != nullptr && items->kind == cyber::json::Value::Kind::Array) {
        for (const cyber::json::Value& it : items->items) {
            std::string id, plan, kind, st_name;
            if (cyber::json::read_string(it, "id", &id) &&
                cyber::json::read_string(it, "plan", &plan) &&
                cyber::json::read_string(it, "kind", &kind) &&
                cyber::json::read_string(it, "status", &st_name)) {
                AuditStatus st = AuditStatus::NoData;
                if (parse_status_name(st_name, st)) {
                    prev_map[plan + ":" + kind + ":" + id] = st;
                }
            }
        }
    }

    std::set<std::string> curr_keys;
    for (const PlanAuditItem& item : current.items) {
        const std::string key = item.plan + ":" + audit_item_kind_name(item.kind) + ":" + item.id;
        curr_keys.insert(key);
        const auto pit = prev_map.find(key);
        if (pit == prev_map.end()) {
            out.added_items.push_back(key);
            continue;
        }
        const AuditStatus prev_st = pit->second;
        if (prev_st == item.status) continue;
        const std::string label = key + ":" + audit_status_name(prev_st) + "->" + audit_status_name(item.status);
        if (item.status == AuditStatus::Done) {
            out.newly_done.push_back(label);
        } else if (status_rank_for_diff(item.status) > status_rank_for_diff(prev_st)) {
            out.improved.push_back(label);
        } else {
            out.regressed.push_back(label);
        }
    }
    for (const auto& [key, st] : prev_map) {
        (void)st;
        if (curr_keys.count(key) == 0) out.removed_items.push_back(key);
    }
    dedupe_sort(out.newly_done);
    dedupe_sort(out.improved);
    dedupe_sort(out.regressed);
    dedupe_sort(out.added_items);
    dedupe_sort(out.removed_items);
    if (err != nullptr) err->clear();
    return true;
}

/* ============================================================================
 * CLI entrypoint (`cyber plan-audit`)
 * ========================================================================== */

int plan_audit_cli_main(int argc, char** argv) {
    PlanAuditOptions opts;
    bool json_mode = false;
    bool md_mode = false;
    std::string out_path;
    std::string compare_path;
    std::string verify_receipt_path;

    for (int i = 2; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--help" || a == "-h") {
            std::cout
                << "Usage: cyber plan-audit [--repo <dir>] [--plans <30,31|all>]\n"
                << "                        [--filter <all|remaining|partial|failed|done|nodata>]\n"
                << "                        [--kind <all|lane|req|cutwire|gate>] [--exec]\n"
                << "                        [--timeout-ms <N>] [--no-entropy] [--no-antislop]\n"
                << "                        [--no-fresh-head] [--json] [--md] [--out <path>]\n"
                << "                        [--compare <prev.json>] [--verify-receipt <receipt.json>]\n"
                << "                        [--max-items <N>]\n";
            return 0;
        } else if (a == "--repo" && i + 1 < argc) {
            opts.repo_root = argv[++i];
        } else if (a == "--plans" && i + 1 < argc) {
            opts.plans = split_csv(argv[++i]);
        } else if (a == "--filter" && i + 1 < argc) {
            opts.filter = argv[++i];
        } else if (a == "--kind" && i + 1 < argc) {
            opts.kind = argv[++i];
        } else if (a == "--exec") {
            opts.exec_probes = true;
        } else if (a == "--timeout-ms" && i + 1 < argc) {
            opts.probe_timeout_ms = static_cast<std::uint64_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (a == "--no-entropy") {
            opts.run_entropy_scan = false;
        } else if (a == "--no-antislop") {
            opts.run_anti_slop_scan = false;
        } else if (a == "--no-fresh-head") {
            opts.require_fresh_head = false;
        } else if (a == "--json") {
            json_mode = true;
        } else if (a == "--md") {
            md_mode = true;
        } else if (a == "--out" && i + 1 < argc) {
            out_path = argv[++i];
        } else if (a == "--compare" && i + 1 < argc) {
            compare_path = argv[++i];
        } else if (a == "--verify-receipt" && i + 1 < argc) {
            verify_receipt_path = argv[++i];
        } else if (a == "--max-items" && i + 1 < argc) {
            opts.max_items = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else {
            std::cerr << "plan-audit: unknown argument " << a << "\n";
            return 1;
        }
    }

    if (!verify_receipt_path.empty()) {
        std::string text;
        if (!read_text_file(verify_receipt_path, text)) {
            std::cerr << "plan-audit: NODATA:receipt-unreadable:" << verify_receipt_path << "\n";
            return 1;
        }
        std::string err;
        if (!verify_plan_audit_receipt_json(text, &err)) {
            std::cerr << "plan-audit: " << err << "\n";
            return 1;
        }
        std::cout << "PASS:plan-audit-receipt-verified " << verify_receipt_path << "\n";
        return 0;
    }

    std::error_code ec;
    if (!fs::is_directory(opts.repo_root, ec) || ec) {
        std::cerr << "plan-audit: NODATA:repo-root-missing:" << opts.repo_root << "\n";
        return 1;
    }

    const PlanAuditReport report = run_plan_audit(opts);
    PlanAuditDiff diff;
    const PlanAuditDiff* diff_ptr = nullptr;
    if (!compare_path.empty()) {
        std::string err;
        if (!compare_plan_audit_receipt(compare_path, report, diff, &err)) {
            std::cerr << "plan-audit: compare failed: " << err << "\n";
            return 1;
        }
        diff_ptr = &diff;
    }

    std::string rendered;
    if (json_mode) {
        rendered = render_plan_audit_json(report, opts, diff_ptr);
    } else if (md_mode) {
        rendered = render_plan_audit_markdown(report, opts, diff_ptr);
    } else {
        rendered = render_plan_audit_text(report, opts, diff_ptr);
    }

    if (!out_path.empty()) {
        if (!write_text_atomic(out_path, rendered)) {
            std::cerr << "plan-audit: cannot write " << out_path << "\n";
            return 1;
        }
    }
    std::cout << rendered;

    const bool all_done = report.overall.total > 0 &&
                          report.overall.done == report.overall.total &&
                          report.hygiene.stale_binaries.empty() &&
                          report.hygiene.unregistered_src_cpp.empty() &&
                          report.hygiene.makefile_cmake_drift.empty() &&
                          report.hygiene.anti_slop_violations.empty() &&
                          report.hygiene.built_only_modules.empty();
    return all_done ? 0 : 3;
}

} // namespace cyber::metrology
