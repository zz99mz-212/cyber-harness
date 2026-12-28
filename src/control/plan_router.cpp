#include "cyber/plan_router.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

#include "cyber/accounting.hpp"
#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

namespace cyber::plan {
namespace {

namespace fs = std::filesystem;

constexpr char kUnitSep = '\x1f';
constexpr char kRecordSep = '\x1e';

// A plan with children never collapses to one child: two is the floor even if
// a caller sets max_children below it.
constexpr std::size_t kMinChildren = 2;
constexpr std::size_t kMaxReadBytes = 256 * 1024;
constexpr std::size_t kMaxDerivedFrom = 8;

/* ---------------------------------------------------------------- strings */

std::string trim(std::string s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool starts_with(const std::string& s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

std::string last_segment(const std::string& path) {
    const std::size_t pos = path.find_last_of('/');
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::string first_segment(const std::string& path) {
    const std::size_t pos = path.find('/');
    return pos == std::string::npos ? path : path.substr(0, pos);
}

std::string child_path(const std::string& parent, const std::string& name) {
    if (parent.empty() || parent == ".") return name;
    return parent + "/" + name;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) out.append(sep);
        out.append(parts[i]);
    }
    return out;
}

std::string join_set(const std::set<std::string>& values, std::string_view sep) {
    return join(std::vector<std::string>(values.begin(), values.end()), sep);
}

std::vector<std::string> sorted_unique(std::vector<std::string> values) {
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
    return values;
}

// One line, bounded, for a reason or a NODATA entry.
std::string one_line(std::string s, std::size_t max = 160) {
    for (char& c : s) {
        if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    }
    if (s.size() > max) s = s.substr(0, max) + "...";
    return s;
}

// "./a//b/" -> "a/b"; backslashes folded. A trailing slash never changes the
// level.
std::string normalize_path(std::string path) {
    path = trim(std::move(path));
    std::replace(path.begin(), path.end(), '\\', '/');
    while (starts_with(path, "./")) path.erase(0, 2);
    std::string out;
    out.reserve(path.size());
    const bool absolute = !path.empty() && path.front() == '/';
    for (const char c : path) {
        if (c == '/' && (out.empty() || out.back() == '/')) continue;
        out.push_back(c);
    }
    while (!out.empty() && out.back() == '/') out.pop_back();
    if (absolute) out.insert(out.begin(), '/');
    return out;
}

bool path_under(const std::string& path, const std::string& root) {
    if (root.empty() || root == ".") return true;
    return path == root || starts_with(path, root + "/");
}

// A file-like target has a dot in its last segment ("foo.cpp", "cyberui.h").
bool is_file_like(const std::string& path) {
    const std::string seg = last_segment(path);
    if (seg.empty() || seg == "." || seg == "..") return false;
    return seg.find('.') != std::string::npos;
}

bool looks_like_path(const std::string& scope) {
    return scope.find('/') != std::string::npos || scope.find('.') != std::string::npos ||
           scope == "tests" || scope == "src" || scope == "include" || scope == "gui" ||
           scope == "plans";
}

// "src/gui/render.cpp:Renderer" -> "src/gui/render.cpp"; "gui" -> "".
std::string anchor_of(const std::string& text) {
    const std::size_t colon = text.find(':');
    const std::string candidate = colon == std::string::npos ? text : text.substr(0, colon);
    return looks_like_path(candidate) ? candidate : std::string();
}

/* ---------------------------------------------------------------- tokens */

bool is_stopword(const std::string& token) {
    static const std::set<std::string> kStop = {
        "a",    "an",   "the",  "in",  "on",  "of",  "for",  "to",  "and",  "or",
        "with", "one",  "is",   "it",  "this", "that", "be",  "by",  "at",   "as",
        "from", "into", "per",  "via", "up",  "all",  "any",  "its", "if",   "then"};
    return kStop.count(token) != 0;
}

std::vector<std::string> tokenize(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    for (const unsigned char c : text) {
        if (std::isalnum(c) != 0) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::set<std::string> token_set(const std::string& text, bool drop_stopwords) {
    std::set<std::string> out;
    for (const std::string& token : tokenize(text)) {
        if (drop_stopwords && is_stopword(token)) continue;
        out.insert(token);
    }
    return out;
}

// Most frequent meaningful tokens, deterministic (count desc, token asc).
std::vector<std::string> top_tokens(const std::string& text, std::size_t n) {
    std::map<std::string, std::size_t> counts;
    for (const std::string& token : tokenize(text)) {
        if (is_stopword(token) || token.size() < 4) continue;
        ++counts[token];
    }
    std::vector<std::pair<std::string, std::size_t>> ranked(counts.begin(), counts.end());
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });
    std::vector<std::string> out;
    for (const auto& [token, count] : ranked) {
        (void)count;
        if (out.size() >= n) break;
        out.push_back(token);
    }
    return out;
}

/* ---------------------------------------------------------------- filesystem */

bool is_ignored_dir(const std::string& name) {
    static const std::set<std::string> kIgnored = {
        "build", "bin", "obj", ".git", ".cache", "node_modules", "__pycache__", ".cyber",
        "out", "dist"};
    return kIgnored.count(name) != 0;
}

bool path_exists(const std::string& rel, const RouterConfig& config, std::string* nodata) {
    std::error_code ec;
    const bool exists = fs::exists(fs::path(config.repo_root) / rel, ec);
    if (ec) {
        if (nodata != nullptr) *nodata = "NODATA:filesystem-unavailable:" + rel;
        return false;
    }
    return exists;
}

bool is_directory(const std::string& rel, const RouterConfig& config) {
    if (!config.probe_filesystem) return false;
    std::error_code ec;
    return fs::is_directory(fs::path(config.repo_root) / rel, ec) && !ec;
}

// Immediate subdirectories, excluding build/output directories. `include` and
// `tests` are excluded here because the capability and test-surface discovery
// passes handle them explicitly.
std::vector<std::string> list_subdirs(const std::string& rel, const RouterConfig& config) {
    std::vector<std::string> out;
    if (!config.probe_filesystem) return out;
    std::error_code ec;
    const fs::path dir = fs::path(config.repo_root) / (rel.empty() ? "." : rel);
    if (!fs::is_directory(dir, ec) || ec) return out;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code entry_ec;
        if (!it->is_directory(entry_ec) || entry_ec) continue;
        const std::string name = it->path().filename().string();
        if (is_ignored_dir(name) || name == "include" || name == "tests") continue;
        out.push_back(child_path(rel, name));
    }
    return sorted_unique(std::move(out));
}

std::vector<std::string> list_files(const std::string& rel, const RouterConfig& config) {
    std::vector<std::string> out;
    if (!config.probe_filesystem) return out;
    std::error_code ec;
    const fs::path dir = fs::path(config.repo_root) / (rel.empty() ? "." : rel);
    if (!fs::is_directory(dir, ec) || ec) return out;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code entry_ec;
        if (!it->is_regular_file(entry_ec) || entry_ec) continue;
        out.push_back(child_path(rel, it->path().filename().string()));
    }
    return sorted_unique(std::move(out));
}

std::string read_text_file(const std::string& rel, const RouterConfig& config,
                           std::vector<std::string>* nodata) {
    if (!config.probe_filesystem) return {};
    std::ifstream in(fs::path(config.repo_root) / rel, std::ios::binary);
    if (!in) {
        if (nodata != nullptr) nodata->push_back("NODATA:file-unreadable:" + rel);
        return {};
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

// Bounded read of an arbitrary path (not rooted at repo_root). Sets `truncated`
// when the file is larger than max_bytes.
std::string read_any_file(const std::string& path, std::size_t max_bytes, bool* truncated,
                          bool* ok) {
    if (truncated != nullptr) *truncated = false;
    if (ok != nullptr) *ok = false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string out(max_bytes, '\0');
    in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    out.resize(static_cast<std::size_t>(in.gcount()));
    if (truncated != nullptr && in.peek() != std::char_traits<char>::eof()) *truncated = true;
    if (ok != nullptr) *ok = true;
    return out;
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::string cur;
    for (const char c : text) {
        if (c == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

/* ---------------------------------------------------------------- planes */

struct PlanePrefix {
    const char* prefix;
    const char* plane;
};

constexpr PlanePrefix kPlanePrefixes[] = {
    {"gui/cyberui", "gui"},        {"gui/avalonia", "gui"},     {"gui", "gui"},
    {"src/control", "control"},    {"src/kg", "kg"},            {"src/storage", "storage"},
    {"src/metrology", "metrology"}, {"src/fleet", "fleet"},     {"src/fortress", "fortress"},
    {"src/sandbox", "sandbox"},    {"src/adapter", "adapter"},  {"src/surfaces", "surfaces"},
    {"src/upgrade", "upgrade"},    {"src/cognitive", "cognitive"},
    {"src/net_search", "net_search"}, {"src/license", "license"},
    {"include/cyber", "include"},  {"tests", "tests"},          {"plans", "plans"},
    {"scripts", "scripts"},       {"config", "config"},        {"oracles", "oracles"},
    {"benchmarks", "benchmarks"}, {"fuzz", "fuzz"}};

std::string plane_for_path(const std::string& path) {
    for (const PlanePrefix& entry : kPlanePrefixes) {
        if (path_under(path, entry.prefix)) return entry.plane;
    }
    const std::string seg = first_segment(path);
    return seg.empty() ? "root" : seg;
}

/* ---------------------------------------------------------------- subsystems */

constexpr const char* kSubsystemRoots[] = {
    "gui/cyberui", "gui/avalonia", "gui",         "src/kg",       "src/control",
    "src/storage", "src/metrology", "src/fleet",  "src/fortress", "src/sandbox",
    "src/adapter", "src/surfaces",  "src/upgrade", "src/cognitive",
    "src/net_search", "src/license"};

std::string known_subsystem_root(const std::string& path) {
    std::string best;
    for (const char* root : kSubsystemRoots) {
        if (path_under(path, root) && std::string(root).size() > best.size()) best = root;
    }
    return best;
}

/* ---------------------------------------------------------------- concerns */

// One child plan. `title` is the concern, `scope` is the path prefix (real, or
// a documented planned scope for a target that does not exist yet), `area` is
// the subsystem area used to derive wiring, and `derived_from` names the
// evidence source(s).
struct Concern {
    std::string              title;
    std::string              scope;
    std::string              owner;
    std::string              area;
    std::string              derived_from;
    std::vector<std::string> acceptance;
    std::vector<std::string> proof;
};

std::vector<std::string> generic_acceptance(const std::string& scope,
                                            const std::string& title) {
    return {
        "every C++ TU touched under " + scope +
            " builds -Werror clean with the project flags",
        "the " + title + " tests for " + scope + " pass and are registered in the test surface",
        "the " + title + " capability is Exercised and Observed with a persisted receipt"};
}

std::vector<std::string> generic_proof(const std::string& scope, const std::string& title) {
    return {
        "receipt: SHA-bound build+test log for " + scope +
            " (no NODATA promoted to pass)",
        "control: matched baseline for " + title + "; the canary fires and the cut-wire fails",
        "review: producer != judge - the verifier signs, not the author"};
}

Concern make_concern(std::string title, std::string scope, std::string owner,
                     std::string derived_from, std::string area) {
    Concern concern;
    concern.title = std::move(title);
    concern.scope = std::move(scope);
    concern.owner = std::move(owner);
    concern.derived_from = std::move(derived_from);
    concern.area = std::move(area);
    concern.acceptance = generic_acceptance(concern.scope, concern.title);
    concern.proof = generic_proof(concern.scope, concern.title);
    return concern;
}

// The GUI's own concern catalog, derived from the shipped layout
// (gui/cyberui/{src/core,src/backends,tests}, gui/avalonia/{Views,VisionQa}).
std::vector<Concern> gui_concerns() {
    std::vector<Concern> out;
    auto add = [&out](std::string title, std::string scope, std::vector<std::string> acceptance,
                      std::vector<std::string> proof) {
        Concern c;
        c.title = std::move(title);
        c.scope = std::move(scope);
        c.owner = "gui";
        c.area = "gui";
        c.derived_from = "gui-catalog:" + c.scope;
        c.acceptance = std::move(acceptance);
        c.proof = std::move(proof);
        out.push_back(std::move(c));
    };
    add("design system", "gui/cyberui/src/core",
        {"design tokens, geometry and color are single-sourced in the cyberui headers",
         "golden hashes for layout and render are stable across a rebuild",
         "gui/cyberui/DESIGN.md matches the shipped headers"},
        {"receipt: cyberui golden tests (layout/render/geometry) pass with SHA-bound logs",
         "control: AVX2 span kernels agree bit-for-bit with the scalar oracle",
         "cut-wire: removing a token changes a golden hash"});
    add("layout/cockpit", "gui/avalonia/Views",
        {"layout tests pass for every view",
         "the cockpit binds to the harness only through the C ABI",
         "the golden scene renders byte-identically"},
        {"receipt: Avalonia build + layout tests with SHA-bound logs",
         "control: the offscreen reference scene matches the cockpit projection",
         "cut-wire: a broken binding fails a layout test"});
    add("backend bridge", "gui/cyberui/src/backends",
        {"the C ABI round-trip test passes",
         "the offscreen backend matches its golden",
         "every unimplemented backend reports NODATA:backend-not-implemented:<name>"},
        {"receipt: backend conformance tests for offscreen and X11",
         "control: the same scene through each backend yields the same golden hash",
         "cut-wire: a backend that returns success without a surface fails"});
    add("qa", "gui/cyberui/tests",
        {"all GUI test binaries pass (cyberui and Avalonia VisionQa)",
         "no backend is claimed without a test",
         "vision QA golden diffs are reviewed"},
        {"receipt: aggregated GUI test log with SHA",
         "control: a known-bad frame is rejected by the golden diff",
         "cut-wire: deleting a test drops the covered capability from the report"});
    return out;
}

// Ensure a decision with children has at least `min_n` concerns by appending
// lifecycle defaults that are not already present.
void topup_concerns(std::vector<Concern>& concerns, const std::string& anchor,
                    std::size_t min_n) {
    static const char* kDefaults[] = {"interface", "implementation", "tests", "docs"};
    for (const char* name : kDefaults) {
        if (concerns.size() >= min_n) break;
        bool present = false;
        for (const Concern& concern : concerns) {
            if (concern.title == name) present = true;
        }
        if (present) continue;
        const std::string scope = child_path(anchor, name);
        concerns.push_back(make_concern(name, scope, anchor, std::string("default-lifecycle:") + name,
                                        "subsystem"));
    }
}

// Concerns for a subsystem that does not exist yet: meaningful goal tokens,
// then lifecycle defaults, never fewer than three.
std::vector<Concern> new_subsystem_concerns(const std::string& path,
                                           const std::string& goal) {
    static const std::set<std::string> kUnitWords = {
        "subsystem", "module", "service", "engine", "layer", "component",
        "build",     "create", "add",     "make",  "plan",  "architecture",
        "macro",     "subplan", "new",    "greenfield", "scratch",
        "src",       "include", "tests",  "gui"};
    std::set<std::string> tokens = token_set(goal, true);
    for (const std::string& token : tokenize(path)) tokens.erase(token);
    std::vector<Concern> out;
    for (const std::string& token : tokens) {
        if (kUnitWords.count(token) != 0 || token.size() <= 2) continue;
        out.push_back(make_concern(token, child_path(path, token), path,
                                   "goal-token:" + token, "subsystem"));
    }
    topup_concerns(out, path, 3);
    return out;
}

std::vector<Concern> goal_concerns(const std::string& goal) {
    static const std::set<std::string> kUnitWords = {
        "subsystem", "module", "service", "engine", "layer", "component",
        "new",       "greenfield", "scratch", "build", "create", "add", "make"};
    std::vector<Concern> out;
    for (const std::string& token : token_set(goal, true)) {
        if (kUnitWords.count(token) != 0 || token.size() <= 2) continue;
        out.push_back(make_concern(token, token, "unassigned", "goal-token:" + token,
                                   "subsystem"));
    }
    topup_concerns(out, "new-subsystem", 3);
    return out;
}

// --- build target discovery ------------------------------------------------

std::vector<std::string> parse_makefile_targets(const std::string& text) {
    static const std::set<std::string> kMeta = {
        "all", "test", "clean", "install", "check", "help", "distclean", "uninstall"};
    std::vector<std::string> out;
    for (std::string line : split_lines(text)) {
        const std::size_t comment = line.find('#');
        if (comment != std::string::npos) line.erase(comment);
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        // `VAR := value` is an assignment, not a target.
        if (colon + 1 < line.size() && line[colon + 1] == '=') continue;
        const std::size_t equals = line.find('=');
        if (equals != std::string::npos && equals < colon) continue; // variable
        std::istringstream left(line.substr(0, colon));
        std::string token;
        while (left >> token) {
            if (token.empty() || token.front() == '.') continue;
            if (token.find_first_of("$%()") != std::string::npos) continue;
            if (token.find('/') != std::string::npos) continue;
            if (kMeta.count(token) != 0) continue;
            out.push_back(token);
        }
    }
    return sorted_unique(std::move(out));
}

std::string first_token_after(const std::string& text, std::size_t pos) {
    while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos])) != 0) ++pos;
    std::size_t end = pos;
    while (end < text.size() && std::isspace(static_cast<unsigned char>(text[end])) == 0 &&
           text[end] != ')' && text[end] != ',') {
        ++end;
    }
    return text.substr(pos, end - pos);
}

std::vector<std::string> parse_cmake_targets(const std::string& text) {
    std::vector<std::string> out;
    for (const std::string& line : split_lines(text)) {
        for (const char* prefix : {"add_library(", "add_executable("}) {
            const std::size_t pos = line.find(prefix);
            if (pos == std::string::npos) continue;
            const std::string name =
                first_token_after(line, pos + std::char_traits<char>::length(prefix));
            if (!name.empty() && name.find("${") == std::string::npos) out.push_back(name);
        }
        const std::size_t test_pos = line.find("add_test(");
        if (test_pos != std::string::npos) {
            const std::size_t name_pos = line.find("NAME", test_pos);
            if (name_pos != std::string::npos) {
                const std::string name = first_token_after(
                    line, name_pos + std::char_traits<char>::length("NAME"));
                if (!name.empty() && name.find("${") == std::string::npos) out.push_back(name);
            }
        }
    }
    return sorted_unique(std::move(out));
}

std::vector<std::string> build_targets(const std::string& dir, const RouterConfig& config,
                                       std::vector<std::string>* nodata) {
    std::vector<std::string> out;
    if (!config.probe_filesystem) return out;
    for (const char* name : {"Makefile", "makefile", "GNUmakefile"}) {
        const std::string rel = child_path(dir, name);
        if (!path_exists(rel, config, nullptr)) continue;
        std::vector<std::string> more =
            parse_makefile_targets(read_text_file(rel, config, nodata));
        out.insert(out.end(), std::make_move_iterator(more.begin()),
                   std::make_move_iterator(more.end()));
    }
    const std::string cmake = child_path(dir, "CMakeLists.txt");
    if (path_exists(cmake, config, nullptr)) {
        std::vector<std::string> more =
            parse_cmake_targets(read_text_file(cmake, config, nodata));
        out.insert(out.end(), std::make_move_iterator(more.begin()),
                   std::make_move_iterator(more.end()));
    }
    return sorted_unique(std::move(out));
}

// --- per-target discovery ---------------------------------------------------

std::vector<Concern> capability_concerns(const std::string& target,
                                        const RouterConfig& config) {
    std::vector<Concern> out;
    const std::string name = last_segment(target);
    const std::string header = "include/cyber/" + name + ".hpp";
    if (!name.empty() && path_exists(header, config, nullptr)) {
        out.push_back(make_concern("capability:" + name, header, target,
                                   "capability-manifest:" + header, "capability"));
    }
    const std::string inc = child_path(target, "include");
    for (const std::string& sub : list_subdirs(inc, config)) {
        out.push_back(make_concern("capability:" + last_segment(sub), sub, target,
                                   "capability-manifest:" + sub, "capability"));
    }
    return out;
}

std::vector<Concern> test_concerns(const std::string& target,
                                  const RouterConfig& config) {
    std::vector<Concern> out;
    const std::string name = last_segment(target);
    const std::string own_tests = child_path(target, "tests");
    if (is_directory(own_tests, config)) {
        out.push_back(make_concern("qa", own_tests, target, "test-surface:" + own_tests,
                                   "verification"));
        return out;
    }
    if (name.empty()) return out;
    for (const std::string& file : list_files("tests", config)) {
        if (file.find(name) != std::string::npos) {
            out.push_back(make_concern("qa", "tests", target, "test-surface:tests", "verification"));
            break;
        }
    }
    return out;
}

std::vector<Concern> discover_directory_concerns(const std::vector<std::string>& dirs,
                                                const RouterConfig& config,
                                                std::vector<std::string>* nodata) {
    std::vector<Concern> out;
    for (const std::string& dir : dirs) {
        if (!is_directory(dir, config)) continue;
        const std::vector<std::string> subs = list_subdirs(dir, config);
        for (const std::string& sub : subs) {
            out.push_back(make_concern(last_segment(sub), sub, dir, "directory:" + sub,
                                       "subsystem"));
        }
        if (subs.empty()) {
            out.push_back(make_concern("implementation", dir, dir, "directory:" + dir,
                                       "subsystem"));
        }
        for (const std::string& target : build_targets(dir, config, nodata)) {
            Concern concern;
            concern.title = "build:" + target;
            concern.scope = dir;
            concern.owner = dir;
            concern.area = "build";
            concern.derived_from = "build-target:" + dir + "/" + target;
            concern.acceptance = {"the " + target + " build target succeeds from " + dir,
                                  "the " + target + " artifacts are Exercised and Observed"};
            concern.proof = {"receipt: SHA-bound build log for " + target,
                             "cut-wire: breaking " + target + " fails the build"};
            out.push_back(std::move(concern));
        }
        std::vector<Concern> caps = capability_concerns(dir, config);
        out.insert(out.end(), std::make_move_iterator(caps.begin()),
                   std::make_move_iterator(caps.end()));
        std::vector<Concern> qa = test_concerns(dir, config);
        out.insert(out.end(), std::make_move_iterator(qa.begin()),
                   std::make_move_iterator(qa.end()));
    }
    return out;
}

/* ---------------------------------------------------------------- area classification */

struct AreaSpec {
    const char*              area;
    std::vector<const char*> keywords;
};

const std::vector<AreaSpec>& area_specs() {
    static const std::vector<AreaSpec> kAreas = {
        {"gui",
         {"gui", "ui", "avalonia", "cyberui", "cockpit", "view", "views", "viewmodels",
          "layout", "render", "rendering", "design", "widget", "window", "frame", "golden"}},
        {"memory",
         {"memory", "arena", "cache", "context", "kg", "knowledge", "graph", "storage", "wal",
          "chunk", "hnsw", "embedding", "embeddings", "cognitive", "index", "pcsr", "tower"}},
        {"verification",
         {"verification", "verifier", "verify", "test", "tests", "proof", "assurance", "oracle",
          "fuzz", "tost", "mutation", "honeypot", "gate", "audit", "check", "ratchet"}},
        {"physics-math",
         {"physics", "math", "mathematics", "tensor", "tesseract", "quantum", "hdc", "vector",
          "geometry", "metrology", "statistics", "minimax", "gan", "calibration", "roofline",
          "kernel", "kernels", "invariant"}},
        {"fleet-provider",
         {"fleet", "provider", "providers", "subq", "lmstudio", "model", "models", "agent",
          "agents", "lsp", "mcp", "net", "network", "search", "upgrade"}},
        {"control",
         {"control", "conductor", "meta", "orchestrator", "pipeline", "scheduler", "governor",
          "plan", "planning", "phase", "lease", "leases", "freedom", "mission", "clause",
          "clauses", "command", "commands", "session", "bus"}},
        {"adapter-workspace",
         {"workspace", "project", "corpus", "brief", "rdf", "conversation", "indexer",
          "ingestor"}},
        {"security",
         {"fortress", "sandbox", "license", "rights", "quarantine", "airlock", "secret",
          "secrets", "guard", "instruction", "clearance", "privacy"}},
    };
    return kAreas;
}

// Classifies a text (a path's last segment, a module name, a theme) into one
// advanced subsystem area. Ties go to the earlier area, deterministically.
std::string classify_area(const std::string& text) {
    const std::string subject = text.find('/') != std::string::npos ? last_segment(text) : text;
    const std::set<std::string> tokens = token_set(subject, false);
    std::string best;
    std::size_t best_hits = 0;
    for (const AreaSpec& spec : area_specs()) {
        std::size_t hits = 0;
        for (const char* word : spec.keywords) {
            if (tokens.count(word) != 0) ++hits;
        }
        if (hits > best_hits) {
            best_hits = hits;
            best = spec.area;
        }
    }
    return best;
}

std::string plane_for_area(const std::string& area, const std::string& scope) {
    static const std::map<std::string, std::string> kAreaPlane = {
        {"gui", "gui"},           {"memory", "kg"},      {"verification", "tests"},
        {"physics-math", "metrology"}, {"fleet-provider", "fleet"}, {"control", "control"},
        {"adapter-workspace", "adapter"}, {"security", "fortress"}, {"build", "control"},
        {"capability", "include"}};
    const auto it = kAreaPlane.find(area);
    if (it != kAreaPlane.end()) return it->second;
    return plane_for_path(scope);
}

std::vector<std::string> harness_modules_for(const std::string& plane) {
    static const std::map<std::string, std::vector<std::string>> kModules = {
        {"gui", {"gui/cyberui", "gui/avalonia"}},
        {"control", {"src/control", "cyberd"}},
        {"kg", {"src/kg"}},
        {"storage", {"src/storage"}},
        {"metrology", {"src/metrology"}},
        {"fleet", {"src/fleet"}},
        {"fortress", {"src/fortress"}},
        {"sandbox", {"src/sandbox"}},
        {"adapter", {"src/adapter"}},
        {"surfaces", {"src/surfaces"}},
        {"upgrade", {"src/upgrade"}},
        {"cognitive", {"src/cognitive"}},
        {"include", {"include/cyber"}},
        {"tests", {"tests"}},
        {"plans", {"plans"}},
    };
    const auto it = kModules.find(plane);
    if (it != kModules.end()) return it->second;
    return {"include/cyber"};
}

/* ---------------------------------------------------------------- integration */

std::vector<std::string> integration_paths_for(const Concern& concern) {
    const std::string plane = plane_for_area(concern.area, concern.scope);
    std::string exposes;
    std::string consumes = "cyber-core";
    std::string hands = "receipt";
    std::string takes = "work-item";
    const std::string& area = concern.area;
    if (area == "gui") {
        exposes = "cyberui-c-abi";
        consumes = "cockpit-bridge";
        hands = "rendered-frame+input-events";
        takes = "session+telemetry-snapshot";
    } else if (area == "memory") {
        exposes = "kg-query+context-window";
        consumes = "storage-wal";
        hands = "context-window";
        takes = "observations";
    } else if (area == "verification") {
        exposes = "verdict+receipt";
        consumes = "oracle+artifact";
        hands = "gate-report";
        takes = "candidate-change";
    } else if (area == "physics-math") {
        exposes = "kernel-result+invariant";
        consumes = "metrology-probe";
        hands = "measured-invariant";
        takes = "workload-spec";
    } else if (area == "fleet-provider") {
        exposes = "provider-adapter";
        consumes = "subq+lmstudio-api";
        hands = "model-response";
        takes = "prompt+budget";
    } else if (area == "control") {
        exposes = "signed-command-path";
        consumes = "mission-clauses";
        hands = "work-item";
        takes = "receipt";
    } else if (area == "adapter-workspace") {
        exposes = "workspace-index";
        consumes = "repo-filesystem";
        hands = "symbol+edge";
        takes = "index-request";
    } else if (area == "security") {
        exposes = "rights-gate";
        consumes = "quarantine-manifest";
        hands = "clearance-decision";
        takes = "transfer-request";
    } else if (area == "build") {
        exposes = "build-target:" + concern.title;
        consumes = "toolchain";
        hands = "artifact";
        takes = "source";
    } else if (area == "capability") {
        exposes = "capability:" + concern.title;
        hands = "public-header";
        takes = "consumer";
    } else {
        exposes = "subsystem:" + concern.title;
    }
    return {"plane:" + plane,
            "exposes:" + exposes,
            "consumes:" + consumes,
            "hands:" + hands,
            "takes:" + takes};
}

std::string tag_value(const std::vector<std::string>& tags, const std::string& key) {
    for (const std::string& tag : tags) {
        if (starts_with(tag, key + ":")) return tag.substr(key.size() + 1);
    }
    return {};
}

Unification build_unification(const std::vector<SubplanRequest>& children) {
    Unification unification;
    std::set<std::string> planes;
    for (const SubplanRequest& child : children) {
        const std::string plane = tag_value(child.integration_paths, "plane");
        if (!plane.empty()) planes.insert(plane);
    }
    unification.planes.assign(planes.begin(), planes.end());
    for (const std::string& plane : unification.planes) {
        for (const std::string& module : harness_modules_for(plane)) {
            unification.harness_modules.push_back(module);
        }
    }
    unification.harness_modules = sorted_unique(std::move(unification.harness_modules));

    for (const SubplanRequest& child : children) {
        const std::string plane = tag_value(child.integration_paths, "plane");
        std::string exposed = tag_value(child.integration_paths, "exposes");
        if (exposed.empty()) exposed = child.title;
        for (const std::string& module : harness_modules_for(plane)) {
            unification.links.push_back(
                {child.title, "harness:" + module, exposed, "receipt+work-item"});
        }
    }
    // Same-plane children are wired to each other: producer hands data to the
    // consumer that declares it takes that kind of data.
    for (std::size_t i = 0; i < children.size(); ++i) {
        const std::string plane_i = tag_value(children[i].integration_paths, "plane");
        for (std::size_t j = i + 1; j < children.size(); ++j) {
            if (plane_i != tag_value(children[j].integration_paths, "plane")) continue;
            const std::string hand = tag_value(children[i].integration_paths, "hands");
            const std::string take = tag_value(children[j].integration_paths, "takes");
            unification.links.push_back({children[i].title, children[j].title,
                                         "subsystem-boundary", hand + "->" + take});
        }
    }
    unification.summary = "children=" + std::to_string(children.size()) + " planes=[" +
                          join(unification.planes, ",") + "] links=" +
                          std::to_string(unification.links.size()) + " harness=[" +
                          join(unification.harness_modules, ",") + "]";
    return unification;
}

/* ---------------------------------------------------------------- request */

struct NormalizedRequest {
    std::string              goal;
    std::vector<std::string> paths; // normalized, sorted, unique
    std::vector<std::string> planes;
    std::vector<std::string> existing_plan_ids;
    std::vector<std::string> constraints;
    std::string              seed;
};

NormalizedRequest normalize(const PlanRequest& request) {
    NormalizedRequest out;
    out.goal = request.goal;
    std::vector<std::string> paths;
    for (const std::string& raw : request.target_paths) {
        const std::string path = normalize_path(raw);
        if (!path.empty()) paths.push_back(path);
    }
    out.paths = sorted_unique(std::move(paths));
    std::vector<std::string> planes;
    for (const std::string& path : out.paths) planes.push_back(plane_for_path(path));
    out.planes = sorted_unique(std::move(planes));
    out.existing_plan_ids = sorted_unique(request.existing_plan_ids);
    out.constraints = request.constraints;
    out.seed = request.seed;
    return out;
}

bool goal_declares_new_subsystem(const std::string& goal) {
    const std::set<std::string> tokens = token_set(goal, true);
    const bool has_new = tokens.count("new") != 0 || tokens.count("greenfield") != 0 ||
                         (tokens.count("from") != 0 && tokens.count("scratch") != 0);
    const bool has_unit = tokens.count("subsystem") != 0 || tokens.count("module") != 0 ||
                          tokens.count("service") != 0 || tokens.count("engine") != 0 ||
                          tokens.count("layer") != 0 || tokens.count("component") != 0;
    return has_new && has_unit;
}

void add_overlap_reasons(const std::vector<std::string>& existing_ids,
                         const std::string& goal, PlanDecision& decision) {
    const std::set<std::string> goal_tokens = token_set(goal, true);
    if (goal_tokens.empty()) return;
    for (const std::string& id : existing_ids) {
        const std::set<std::string> id_tokens = token_set(id, true);
        std::vector<std::string> common;
        std::set_intersection(goal_tokens.begin(), goal_tokens.end(), id_tokens.begin(),
                              id_tokens.end(), std::back_inserter(common));
        if (common.empty()) continue;
        decision.reasons.push_back("overlap:" + id + ":" + join(common, ","));
        decision.reasons.push_back("extend:" + id);
    }
}

/* ---------------------------------------------------------------- sqlite */

class Db {
public:
    Db() = default;
    ~Db() { close(); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    bool open(const std::string& path, bool readonly, std::string* err) {
        try {
            const auto& api = sqlite::Api::get();
            const int flags = readonly ? SQLITE_OPEN_READONLY
                                       : (SQLITE_OPEN_READWRITE |
                                          SQLITE_OPEN_CREATE);
            if (api.open_v2(path.c_str(), &handle_, flags, nullptr) != SQLITE_OK) {
                if (err != nullptr) {
                    *err = handle_ != nullptr ? api.errmsg(handle_) : "open-failed";
                }
                if (handle_ != nullptr) api.close_v2(handle_);
                handle_ = nullptr;
                return false;
            }
            api.busy_timeout(handle_, 1000);
            return true;
        } catch (const std::exception& e) {
            if (err != nullptr) *err = e.what();
            return false;
        }
    }

    void close() noexcept {
        if (handle_ == nullptr) return;
        try {
            sqlite::Api::get().close_v2(handle_);
        } catch (...) {
            // The SQLite handle cannot be released without the dynamic API;
            // leaking at process exit is the only honest fallback.
        }
        handle_ = nullptr;
    }

    bool rows(const std::string& sql, int ncols, std::size_t cap,
              std::vector<std::vector<std::string>>* out, bool* truncated,
              std::string* err) const {
        out->clear();
        if (truncated != nullptr) *truncated = false;
        try {
            const auto& api = sqlite::Api::get();
            sqlite3_stmt* stmt = nullptr;
            if (api.prepare_v2(handle_, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
                if (err != nullptr) *err = api.errmsg(handle_);
                return false;
            }
            int rc = api.step(stmt);
            while (rc == SQLITE_ROW && out->size() < cap) {
                std::vector<std::string> row;
                for (int i = 0; i < ncols; ++i) {
                    const unsigned char* text = api.column_text(stmt, i);
                    row.emplace_back(text != nullptr ? reinterpret_cast<const char*>(text) : "");
                }
                out->push_back(std::move(row));
                rc = api.step(stmt);
            }
            if (truncated != nullptr && rc == SQLITE_ROW) *truncated = true;
            api.finalize(stmt);
            return true;
        } catch (const std::exception& e) {
            if (err != nullptr) *err = e.what();
            return false;
        }
    }

private:
    sqlite3* handle_ = nullptr;
};

/* ---------------------------------------------------------------- evidence */

struct EvidenceItem {
    std::string source;
    std::string text;
};

struct Evidence {
    std::vector<std::string>  facts;
    std::vector<EvidenceItem> items;
};

std::string pairs_text(const std::vector<std::vector<std::string>>& rows) {
    std::vector<std::string> parts;
    for (const auto& row : rows) {
        if (row.size() < 2) continue;
        parts.push_back(row[0] + ":" + row[1]);
    }
    return join(parts, ",");
}

void workspace_evidence(const std::string& path, const RouterConfig& config, Evidence& evidence,
                        std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:workspace-db:not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || ec) {
        nodata.push_back("NODATA:workspace-db:path-missing:" + path);
        return;
    }
    Db db;
    std::string err;
    if (!db.open(path, true, &err)) {
        nodata.push_back("NODATA:workspace-db:unreadable:" + one_line(err));
        return;
    }
    std::vector<std::vector<std::string>> rows;
    bool truncated = false;

    if (!db.rows("SELECT root_path FROM repos ORDER BY root_path", 1, config.max_repos, &rows,
                 &truncated, &err)) {
        nodata.push_back("NODATA:workspace-db:query:repos:" + one_line(err));
    } else {
        std::vector<std::string> names;
        for (const auto& row : rows) {
            const std::string root = row[0];
            std::string name = last_segment(normalize_path(root));
            if (name.empty()) name = root;
            names.push_back(name);
            evidence.items.push_back({"workspace-db", root.empty() ? name : root});
        }
        evidence.facts.push_back("workspace-db:repos=" + std::to_string(rows.size()) + ":[" +
                                 join(names, ",") + "]");
        if (truncated) {
            nodata.push_back("NODATA:workspace-db:truncated:repos@" +
                             std::to_string(config.max_repos));
        }
    }

    if (!db.rows("SELECT language, COUNT(*) FROM files GROUP BY language ORDER BY language", 2,
                 config.max_rows, &rows, &truncated, &err)) {
        nodata.push_back("NODATA:workspace-db:query:languages:" + one_line(err));
    } else {
        evidence.facts.push_back("workspace-db:languages=[" + pairs_text(rows) + "]");
        if (truncated) {
            nodata.push_back("NODATA:workspace-db:truncated:languages@" +
                             std::to_string(config.max_rows));
        }
    }

    if (!db.rows("SELECT rel_path FROM files ORDER BY repo_uid, rel_path", 1, config.max_rows,
                 &rows, &truncated, &err)) {
        nodata.push_back("NODATA:workspace-db:query:modules:" + one_line(err));
    } else {
        std::set<std::string> modules;
        for (const auto& row : rows) {
            const std::string module = first_segment(normalize_path(row[0]));
            if (!module.empty()) modules.insert(module);
        }
        for (const std::string& module : modules) {
            evidence.items.push_back({"workspace-db", module});
        }
        evidence.facts.push_back("workspace-db:modules=[" + join_set(modules, ",") + "]");
        if (truncated) {
            nodata.push_back("NODATA:workspace-db:truncated:modules@" +
                             std::to_string(config.max_rows));
        }
    }

    if (!db.rows("SELECT kind, COUNT(*) FROM symbols GROUP BY kind ORDER BY kind", 2,
                 config.max_rows, &rows, &truncated, &err)) {
        nodata.push_back("NODATA:workspace-db:query:symbols:" + one_line(err));
    } else {
        evidence.facts.push_back("workspace-db:symbol-kinds=[" + pairs_text(rows) + "]");
        if (truncated) {
            nodata.push_back("NODATA:workspace-db:truncated:symbols@" +
                             std::to_string(config.max_rows));
        }
    }
}

void project_memory_evidence(const std::string& path, const RouterConfig& config,
                             Evidence& evidence, std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:project-memory:not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || ec) {
        nodata.push_back("NODATA:project-memory:path-missing:" + path);
        return;
    }
    std::vector<std::string> files;
    bool truncated = false;
    if (fs::is_regular_file(path, ec)) {
        files.push_back(path);
    } else if (fs::is_directory(path, ec)) {
        for (fs::directory_iterator it(path, ec), end; !ec && it != end; it.increment(ec)) {
            std::error_code entry_ec;
            if (!it->is_regular_file(entry_ec) || entry_ec) continue;
            if (files.size() >= config.max_rows) {
                truncated = true;
                break;
            }
            files.push_back(it->path().string());
        }
        std::sort(files.begin(), files.end());
    } else {
        nodata.push_back("NODATA:project-memory:not-a-file-or-dir:" + path);
        return;
    }
    std::string text;
    std::size_t lines = 0;
    for (const std::string& file : files) {
        bool read_truncated = false;
        bool ok = false;
        const std::string chunk =
            read_any_file(file, kMaxReadBytes, &read_truncated, &ok);
        if (!ok) {
            nodata.push_back("NODATA:project-memory:unreadable:" + file);
            continue;
        }
        if (read_truncated) {
            nodata.push_back("NODATA:project-memory:truncated-bytes:" + file);
        }
        lines += static_cast<std::size_t>(
            std::count(chunk.begin(), chunk.end(), '\n'));
        text += chunk;
        text.push_back('\n');
    }
    const std::vector<std::string> themes = top_tokens(text, 8);
    evidence.facts.push_back("project-memory:files=" + std::to_string(files.size()) +
                             ":lines=" + std::to_string(lines) + ":themes=[" +
                             join(themes, ",") + "]");
    for (const std::string& theme : themes) evidence.items.push_back({"project-memory", theme});
    if (truncated) {
        nodata.push_back("NODATA:project-memory:truncated:files@" +
                         std::to_string(config.max_rows));
    }
}

void session_bus_evidence(const std::string& path, const RouterConfig& config,
                          Evidence& evidence, std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:session-bus:not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || ec) {
        nodata.push_back("NODATA:session-bus:path-missing:" + path);
        return;
    }
    Db db;
    std::string err;
    if (!db.open(path, true, &err)) {
        nodata.push_back("NODATA:session-bus:unreadable:" + one_line(err));
        return;
    }
    std::vector<std::vector<std::string>> rows;
    bool truncated = false;
    if (!db.rows("SELECT project, topic, tags FROM bus_findings ORDER BY created_ns", 3,
                 config.max_rows, &rows, &truncated, &err)) {
        nodata.push_back("NODATA:session-bus:query:" + one_line(err));
        return;
    }
    std::set<std::string> projects;
    std::set<std::string> topics;
    for (const auto& row : rows) {
        if (!row[0].empty()) projects.insert(row[0]);
        if (!row[1].empty()) topics.insert(row[1]);
        evidence.items.push_back({"session-bus", row[0]});
        evidence.items.push_back({"session-bus", row[1]});
        for (const std::string& token : token_set(row[2], true)) {
            evidence.items.push_back({"session-bus", token});
        }
    }
    evidence.facts.push_back(
        "session-bus:findings=" + std::to_string(rows.size()) + ":projects=[" +
        join_set(projects, ",") + "]:topics=[" +
        join_set(topics, ",") + "]");
    if (truncated) {
        nodata.push_back("NODATA:session-bus:truncated:findings@" +
                         std::to_string(config.max_rows));
    }
}

void universal_memory_evidence(const std::string& path, const RouterConfig& config,
                               Evidence& evidence, std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:universal-memory:not-supplied");
        return;
    }
    std::error_code ec;
    if (!fs::exists(path, ec) || ec) {
        nodata.push_back("NODATA:universal-memory:path-missing:" + path);
        return;
    }
    Db db;
    std::string err;
    if (!db.open(path, true, &err)) {
        nodata.push_back("NODATA:universal-memory:unreadable:" + one_line(err));
        return;
    }
    std::vector<std::vector<std::string>> rows;
    bool truncated = false;
    if (!db.rows("SELECT project, problem, tags, state FROM solved_units ORDER BY created_ns", 4,
                 config.max_rows, &rows, &truncated, &err)) {
        nodata.push_back("NODATA:universal-memory:query:" + one_line(err));
        return;
    }
    std::set<std::string> projects;
    for (const auto& row : rows) {
        if (!row[0].empty()) projects.insert(row[0]);
        evidence.items.push_back({"universal-memory", row[0]});
        for (const std::string& token : token_set(row[2], true)) {
            evidence.items.push_back({"universal-memory", token});
        }
        for (const std::string& token : top_tokens(row[1], 4)) {
            evidence.items.push_back({"universal-memory", token});
        }
    }
    evidence.facts.push_back("universal-memory:units=" + std::to_string(rows.size()) +
                             ":projects=[" + join_set(projects, ",") +
                             "]");
    if (truncated) {
        nodata.push_back("NODATA:universal-memory:truncated:units@" +
                         std::to_string(config.max_rows));
    }
}

void accounting_evidence(const NormalizedRequest& req, const RouterConfig& config,
                         Evidence& evidence, std::vector<std::string>& nodata) {
    std::vector<std::string> roots = config.source_roots;
    if (roots.empty()) {
        for (const std::string& path : req.paths) {
            if (!is_file_like(path) && is_directory(path, config)) roots.push_back(path);
        }
    }
    if (roots.empty()) roots = {"include/cyber", "src"};
    std::vector<std::string> usable;
    for (std::string root : roots) {
        root = normalize_path(std::move(root));
        if (is_directory(root, config)) usable.push_back(root);
    }
    usable = sorted_unique(std::move(usable));
    if (usable.empty()) {
        nodata.push_back("NODATA:accounting:no-source-roots");
    } else {
        acct::AccountingConfig ac;
        ac.roots = usable;
        ac.max_files = config.max_rows;
        ac.excludes = {"build", ".git", "node_modules", "obj", "bin", "out"};
        ac.include_headers = true;
        std::string err;
        const acct::AccountingReport report = acct::account(ac, &err);
        if (!err.empty()) nodata.push_back("NODATA:accounting:" + one_line(err));
        std::vector<std::string> kinds;
        for (const auto& [kind, count] : report.by_kind) {
            kinds.push_back(kind + ":" + std::to_string(count));
        }
        evidence.facts.push_back(
            "accounting:roots=[" + join(usable, ",") + "]:entities=" +
            std::to_string(report.entities.size()) + ":unaccounted=" +
            std::to_string(report.unaccounted.size()) + ":kinds=[" + join(kinds, ",") + "]");
        std::size_t taken = 0;
        for (const acct::Entity& entity : report.entities) {
            if (taken >= config.max_rows) break;
            ++taken;
            const std::string text =
                entity.file.empty() ? entity.name : entity.file + ":" + entity.name;
            evidence.items.push_back({"accounting", text});
        }
        if (report.entities.size() > config.max_rows) {
            nodata.push_back("NODATA:accounting:truncated:entities@" +
                             std::to_string(config.max_rows));
        }
        if (!report.nodata.empty()) {
            nodata.push_back("NODATA:accounting:partial:" +
                             std::to_string(report.nodata.size()));
        }
    }

    const std::vector<std::string> headers = list_files("include/cyber", config);
    if (headers.empty()) {
        nodata.push_back("NODATA:capability-manifest:empty-or-unreadable");
    } else {
        evidence.facts.push_back("capability-manifest:headers=" +
                                 std::to_string(headers.size()));
        std::size_t taken = 0;
        for (const std::string& header : headers) {
            if (taken >= config.max_rows) break;
            ++taken;
            evidence.items.push_back({"capability-manifest", last_segment(header)});
        }
    }

    if (!req.existing_plan_ids.empty()) {
        evidence.facts.push_back("plans:existing=" +
                                 std::to_string(req.existing_plan_ids.size()) + ":[" +
                                 join(req.existing_plan_ids, ",") + "]");
        for (const std::string& id : req.existing_plan_ids) {
            evidence.items.push_back({"existing-plan", id});
        }
    }
}

Evidence gather_evidence(const NormalizedRequest& req, const RouterConfig& config,
                         std::vector<std::string>& nodata) {
    Evidence evidence;
    workspace_evidence(config.workspace_db, config, evidence, nodata);
    project_memory_evidence(config.project_memory_path, config, evidence, nodata);
    session_bus_evidence(config.session_bus_db, config, evidence, nodata);
    universal_memory_evidence(config.universal_memory_db, config, evidence, nodata);
    accounting_evidence(req, config, evidence, nodata);
    return evidence;
}

std::vector<std::string> evidence_acceptance(const std::string& area) {
    std::string first;
    if (area == "gui") {
        first = "the GUI renders the golden scene byte-identically through the C ABI";
    } else if (area == "memory") {
        first = "the memory subsystem's store/replay invariants hold under the WAL";
    } else if (area == "verification") {
        first =
            "the verification subsystem rejects a known-bad artifact (mutation kill rate > 0)";
    } else if (area == "physics-math") {
        first = "the math kernels agree with their scalar oracle and a matched control";
    } else if (area == "fleet-provider") {
        first = "the provider adapters round-trip and report typed NODATA when offline";
    } else if (area == "control") {
        first = "the control plane's signed-command path is the only writer";
    } else if (area == "adapter-workspace") {
        first = "the workspace index is read-only and reproducible";
    } else if (area == "security") {
        first = "rights default-deny: no quarantined material is exported";
    } else {
        first = "the " + area + " subsystem has a documented interface";
    }
    return {first,
            "the " + area + " subsystem is Exercised and Observed with a persisted receipt",
            "every " + area + " entity from the evidence is accounted for (no orphan)"};
}

std::vector<std::string> evidence_proof(const std::string& area) {
    return {"receipt: build+test+accounting ledger for " + area,
            "control: matched baseline for " + area + "; canary fires and cut-wire fails",
            "review: producer != judge"};
}

std::vector<Concern> evidence_concerns(const Evidence& evidence) {
    std::map<std::string, std::vector<std::string>> sources;
    std::map<std::string, std::string> anchors;
    for (const EvidenceItem& item : evidence.items) {
        if (item.text.empty()) continue;
        const std::string area = classify_area(item.text);
        if (area.empty()) continue;
        sources[area].push_back(item.source + ":" + item.text);
        if (anchors[area].empty()) anchors[area] = anchor_of(item.text);
    }
    std::vector<Concern> out;
    for (auto& [area, list] : sources) {
        list = sorted_unique(std::move(list));
        const std::size_t kept_n = std::min(kMaxDerivedFrom, list.size());
        std::string derived = join(std::vector<std::string>(list.begin(), list.begin() + kept_n),
                                   ";");
        if (list.size() > kept_n) {
            derived += ";+" + std::to_string(list.size() - kept_n) + " more";
        }
        Concern concern;
        concern.title = area + " subsystem";
        concern.scope = anchors[area].empty() ? area : anchors[area];
        concern.owner = "unassigned";
        concern.area = area;
        concern.derived_from = std::move(derived);
        concern.acceptance = evidence_acceptance(area);
        concern.proof = evidence_proof(area);
        out.push_back(std::move(concern));
    }
    return out;
}

/* ---------------------------------------------------------------- prerequisites */

std::string normalize_capability(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (c == '_') c = '-';
    }
    return s;
}

// Maps a capability-manifest header stem to the capability it proves.
std::string manifest_capability(const std::string& stem) {
    static const std::map<std::string, std::string> kMap = {
        {"kg", "memory-store"},          {"hyper-kg", "memory-store"},
        {"live-kg", "memory-store"},     {"universal-memory", "memory-store"},
        {"storage", "memory-store"},     {"verifier", "verifier"},
        {"tost-pmu", "verifier"},        {"provider-registry", "provider"},
        {"subq-client", "provider"},     {"lmstudio", "provider"},
        {"meta-orchestrator", "conductor"}, {"phase-scheduler", "conductor"},
        {"project-context", "workspace-index"}, {"research-workflow", "research-workflow"},
        {"fortress", "rights-gate"},     {"sandbox", "rights-gate"},
        {"license", "rights-gate"},      {"physics", "math-kernel"},
        {"metrology", "math-kernel"},    {"tesseract", "math-kernel"}};
    const auto it = kMap.find(stem);
    return it == kMap.end() ? std::string() : it->second;
}

// The declared capability set, or the manifest-derived one when the caller
// passes nothing. Every name is normalised to lower-case with '-' separators.
std::set<std::string> available_capabilities(const RouterConfig& config) {
    std::set<std::string> out;
    if (!config.available_capabilities.empty()) {
        for (const std::string& cap : config.available_capabilities) {
            out.insert(normalize_capability(cap));
        }
        return out;
    }
    for (const std::string& header : list_files("include/cyber", config)) {
        std::string stem = last_segment(header);
        const std::size_t dot = stem.find('.');
        if (dot != std::string::npos) stem.erase(dot);
        stem = normalize_capability(stem);
        out.insert(stem);
        const std::string mapped = manifest_capability(stem);
        if (!mapped.empty()) out.insert(mapped);
    }
    for (const char* root : kSubsystemRoots) {
        if (is_directory(root, config)) {
            out.insert(normalize_capability(last_segment(root)));
        }
    }
    if (is_directory("gui/cyberui", config)) out.insert("cyberui");
    return out;
}

// The harness capability a piece of work depends on, if any. The first rule
// that matches wins, deterministically.
std::string required_capability(const Concern& concern) {
    const std::string subject =
        concern.scope + " " + concern.title + " " + concern.derived_from + " " + concern.area;
    const std::set<std::string> tokens = token_set(subject, true);
    auto has = [&tokens](const char* token) { return tokens.count(token) != 0; };
    if (has("research") || has("workflow")) return "research-workflow";
    if (has("provider") || has("subq") || has("lmstudio") || has("fleet")) return "provider";
    if (has("verifier") || has("verif") || has("tost") || has("oracle") || has("proof") ||
        has("test") || has("tests")) {
        return "verifier";
    }
    if (has("memory") || has("kg") || has("knowledge") || has("storage") || has("wal") ||
        has("hnsw")) {
        return "memory-store";
    }
    if (has("gui") || has("cyberui") || has("avalonia") || has("cockpit") || has("render")) {
        return "cyberui";
    }
    if (has("control") || has("conductor") || has("orchestrator") || has("pipeline") ||
        has("scheduler")) {
        return "conductor";
    }
    if (has("workspace") || has("adapter") || has("index")) return "workspace-index";
    if (has("fortress") || has("sandbox") || has("rights") || has("quarantine") ||
        has("license")) {
        return "rights-gate";
    }
    if (has("physics") || has("math") || has("tensor") || has("tesseract") ||
        has("kernel") || has("metrology")) {
        return "math-kernel";
    }
    return {};
}

std::string module_for_capability(const std::string& capability) {
    static const std::map<std::string, std::string> kModules = {
        {"research-workflow", "src/control/research_workflow.cpp"},
        {"provider", "src/fleet/provider_registry.cpp"},
        {"verifier", "src/metrology/verifier.cpp"},
        {"memory-store", "src/kg/hyper_kg.cpp"},
        {"cyberui", "gui/cyberui"},
        {"conductor", "src/control/meta_orchestrator.cpp"},
        {"workspace-index", "src/adapter/workspace_index.cpp"},
        {"rights-gate", "src/fortress"},
        {"math-kernel", "src/metrology"}};
    const auto it = kModules.find(capability);
    return it == kModules.end() ? "include/cyber" : it->second;
}

SubplanRequest prerequisite_child(const PrerequisiteUpgrade& upgrade,
                                  const RouterConfig& config) {
    SubplanRequest child;
    child.level = PlanLevel::Subsystem;
    child.scope = upgrade.module;
    child.title = "upgrade:" + upgrade.capability;
    child.owner_hint = "harness";
    child.derived_from = "prerequisite:" + upgrade.capability;
    if (!config.omit_integration_for_cutwire) {
        child.integration_paths = {
            "plane:" + plane_for_path(upgrade.module), "exposes:" + upgrade.capability,
            "consumes:capability-manifest", "hands:" + upgrade.capability,
            "takes:work-item"};
    }
    child.acceptance = {upgrade.acceptance,
                        "the capability is registered in the capability manifest",
                        "the deferred work is replanned once it is available"};
    child.proof_bar = {"receipt: capability build+test with SHA",
                       "control: the absent capability reproduces the gate",
                       "cut-wire: removing the capability re-opens the prerequisite"};
    return child;
}

SubplanRequest replan_child() {
    SubplanRequest child;
    child.level = PlanLevel::Subsystem;
    child.scope = "plans";
    child.title = "replan-after-upgrade";
    child.owner_hint = "conductor";
    child.derived_from = "prerequisite-upgrade";
    child.integration_paths = {"plane:control", "exposes:signed-command-path",
                               "consumes:receipt", "hands:work-item", "takes:capability"};
    child.acceptance = {"re-run route() with the upgraded capability available",
                        "the deferred concerns are emitted with acceptance and integration"};
    child.proof_bar = {"receipt: the replanned digest differs and is reproducible",
                       "control: the gated digest is deterministic"};
    return child;
}


/* ---------------------------------------------------------------- children */

// Convert concerns to children, dedupe, enforce acceptance, integration and
// prerequisites, cap, and type every truncation. Then build unification.
void append_children(PlanDecision& decision, const std::vector<Concern>& concerns,
                     PlanLevel child_level, bool promote_subsystems,
                     const RouterConfig& config) {
    const std::size_t cap = std::max(config.max_children, kMinChildren);
    if (config.max_children < kMinChildren) {
        decision.nodata.push_back("NODATA:max-children-clamped:" + std::to_string(cap));
    }
    const std::set<std::string> available = available_capabilities(config);
    std::set<std::string> gated;
    std::vector<SubplanRequest> prerequisites;
    std::set<std::string> seen;
    std::set<std::string> seen_scopes;
    std::size_t dropped = 0;
    for (const Concern& concern : concerns) {
        const std::string key = concern.title + kUnitSep + concern.scope;
        if (!seen.insert(key).second) continue;
        // Build targets legitimately share their directory scope; every other
        // concern is deduped by scope so a catalog entry wins over a generic
        // directory walk of the same path.
        if (!starts_with(concern.title, "build:") &&
            !seen_scopes.insert(concern.scope).second) {
            continue;
        }
        SubplanRequest child;
        child.level = child_level;
        if (promote_subsystems && !known_subsystem_root(concern.scope).empty()) {
            child.level = PlanLevel::Subsystem;
        }
        child.scope = concern.scope;
        child.title = concern.title;
        child.owner_hint = concern.owner;
        child.derived_from = concern.derived_from;
        if (!config.omit_integration_for_cutwire) {
            child.integration_paths = integration_paths_for(concern);
        }
        const bool grounded =
            !config.probe_filesystem || path_exists(concern.scope, config, nullptr);
        if (grounded || !config.emit_ungrounded_for_cutwire) {
            child.acceptance = concern.acceptance;
            child.proof_bar = concern.proof;
        }
        if ((child.acceptance.empty() || child.proof_bar.empty()) &&
            !config.emit_ungrounded_for_cutwire) {
            decision.nodata.push_back("NODATA:missing-acceptance:" + concern.scope);
            continue;
        }
        if (child.integration_paths.empty()) {
            decision.nodata.push_back("NODATA:orphan-subsystem:" + concern.scope);
            continue;
        }
        // A capability the work depends on must exist first. The dependent
        // work is deferred, not planned around: one harness upgrade node per
        // missing capability and a replan marker are emitted instead.
        const std::string capability = required_capability(concern);
        if (!capability.empty() && available.count(capability) == 0) {
            decision.replan_after = true;
            if (gated.insert(capability).second) {
                PrerequisiteUpgrade upgrade;
                upgrade.capability = capability;
                upgrade.module = module_for_capability(capability);
                upgrade.reason = "required by " + concern.title + " (" + concern.scope + ")";
                if (config.omit_prerequisite_acceptance_for_cutwire) {
                    decision.nodata.push_back("NODATA:prerequisite-missing-acceptance:" +
                                              capability);
                } else {
                    upgrade.acceptance = "the " + capability +
                                         " capability is Exercised and Observed with a "
                                         "persisted receipt";
                    prerequisites.push_back(prerequisite_child(upgrade, config));
                    decision.prerequisite_upgrades.push_back(std::move(upgrade));
                }
            }
            continue;
        }
        if (decision.children.size() >= cap) {
            ++dropped;
            continue;
        }
        decision.children.push_back(std::move(child));
    }
    if (decision.replan_after) prerequisites.push_back(replan_child());
    // Prerequisites go FIRST, before any dependent work.
    std::size_t prefix = 0;
    for (SubplanRequest& upgrade : prerequisites) {
        if (decision.children.size() >= cap) {
            ++dropped;
            continue;
        }
        decision.children.insert(decision.children.begin() +
                                     static_cast<std::ptrdiff_t>(prefix),
                                 std::move(upgrade));
        ++prefix;
    }
    if (dropped != 0) {
        decision.nodata.push_back("NODATA:children-truncated:" + std::to_string(dropped) +
                                  "@max:" + std::to_string(cap));
    }
    if (!decision.children.empty()) {
        decision.unification = build_unification(decision.children);
    }
}

// The routing core. `depth_reason` is engaged only by expand(), which
// annotates the decision so the depth cap is auditable.
PlanDecision route_impl(const PlanRequest& request, const RouterConfig& config,
                        std::string* depth_reason) {
    const NormalizedRequest req = normalize(request);
    PlanDecision decision;

    if (!req.paths.empty()) {
        decision.reasons.push_back("paths:[" + join(req.paths, ",") + "]");
        decision.reasons.push_back("path-count:" + std::to_string(req.paths.size()));
    }
    if (!req.planes.empty()) {
        decision.reasons.push_back("planes:" + std::to_string(req.planes.size()) + ":[" +
                                   join(req.planes, ",") + "]");
    }

    std::vector<std::string> dir_targets;
    std::vector<std::string> new_paths;
    std::vector<std::string> subsystem_hits;
    for (const std::string& path : req.paths) {
        if (is_file_like(path)) continue;
        dir_targets.push_back(path);
        const std::string root = known_subsystem_root(path);
        if (!root.empty()) {
            subsystem_hits.push_back(root);
            continue;
        }
        if (!config.probe_filesystem) {
            new_paths.push_back(path);
            decision.nodata.push_back("NODATA:path-existence-unprobed:" + path);
            continue;
        }
        std::string nodata;
        if (!path_exists(path, config, &nodata)) {
            if (!nodata.empty()) decision.nodata.push_back(std::move(nodata));
            new_paths.push_back(path);
        }
    }
    dir_targets = sorted_unique(std::move(dir_targets));
    new_paths = sorted_unique(std::move(new_paths));
    subsystem_hits = sorted_unique(std::move(subsystem_hits));

    const bool declares_new =
        goal_declares_new_subsystem(req.goal) && subsystem_hits.empty();

    std::vector<Concern> concerns;
    PlanLevel child_level = PlanLevel::Module;
    bool promote_subsystems = false;
    bool macro = false;
    bool has_children = false;

    if (!new_paths.empty()) {
        decision.level = PlanLevel::Macro;
        decision.needs_subplan = true;
        macro = true;
        has_children = true;
        child_level = PlanLevel::Subsystem;
        for (const std::string& path : new_paths) {
            decision.reasons.push_back("new-subsystem:" + path);
            std::vector<Concern> more = new_subsystem_concerns(path, req.goal);
            concerns.insert(concerns.end(), std::make_move_iterator(more.begin()),
                            std::make_move_iterator(more.end()));
        }
    } else if (declares_new && dir_targets.empty()) {
        decision.level = PlanLevel::Macro;
        decision.needs_subplan = true;
        macro = true;
        has_children = true;
        child_level = PlanLevel::Subsystem;
        decision.reasons.push_back("goal-declares-new-subsystem");
        concerns = goal_concerns(req.goal);
    } else if (req.planes.size() > config.macro_min_planes) {
        decision.level = PlanLevel::Macro;
        decision.needs_subplan = true;
        macro = true;
        has_children = true;
        child_level = PlanLevel::Subsystem;
        decision.reasons.push_back("cross-plane:" + std::to_string(req.planes.size()) +
                                   ">" + std::to_string(config.macro_min_planes));
        for (const std::string& plane : req.planes) {
            std::string anchor;
            for (const std::string& path : req.paths) {
                if (plane_for_path(path) == plane) {
                    anchor = path;
                    break;
                }
            }
            if (anchor.empty()) anchor = plane;
            std::vector<std::string> acceptance;
            std::vector<std::string> proof;
            for (const std::string& other : req.planes) {
                if (other == plane) continue;
                acceptance.push_back("the " + plane + " <-> " + other +
                                     " contract is exercised by an integration test");
            }
            acceptance.push_back("the " + plane + " plane builds and its tests pass");
            acceptance.push_back("no " + plane +
                                 " capability is exported without an Observed receipt");
            proof.push_back("receipt: per-plane build+test for " + plane +
                            " with SHA-bound logs");
            proof.push_back(
                "control: the cross-plane integration test fails when any plane is stubbed");
            proof.push_back("review: producer != judge across planes");
            Concern concern;
            concern.title = plane + " subsystem";
            concern.scope = anchor;
            concern.owner = plane;
            concern.area = plane;
            concern.derived_from = "architecture-plane:" + plane;
            concern.acceptance = std::move(acceptance);
            concern.proof = std::move(proof);
            concerns.push_back(std::move(concern));
        }
    } else if (!dir_targets.empty() || req.paths.size() > config.subsystem_min_paths) {
        decision.level = PlanLevel::Subsystem;
        decision.needs_subplan = true;
        has_children = true;
        for (const std::string& root : subsystem_hits) {
            decision.reasons.push_back("subsystem-surface:" + root);
        }
        if (req.paths.size() > config.subsystem_min_paths) {
            decision.reasons.push_back("spans-paths:" + std::to_string(req.paths.size()) +
                                       ">" + std::to_string(config.subsystem_min_paths));
        }
        std::vector<std::string> anchors = dir_targets;
        if (anchors.empty()) {
            for (const std::string& path : req.paths) {
                anchors.push_back(is_file_like(path)
                                      ? fs::path(path).parent_path().string()
                                      : path);
            }
        }
        anchors = sorted_unique(std::move(anchors));
        concerns = discover_directory_concerns(anchors, config, &decision.nodata);
        const bool gui =
            std::find(req.planes.begin(), req.planes.end(), "gui") != req.planes.end();
        if (gui) {
            std::vector<Concern> catalog = gui_concerns();
            catalog.insert(catalog.end(), std::make_move_iterator(concerns.begin()),
                           std::make_move_iterator(concerns.end()));
            concerns = std::move(catalog);
        }
        topup_concerns(concerns, anchors.empty() ? "unknown" : anchors.front(), kMinChildren);
        promote_subsystems = true;
    } else if (req.paths.size() == 1 && is_file_like(req.paths[0])) {
        decision.level = PlanLevel::Task;
        decision.needs_subplan = false;
        decision.reasons.push_back("single-file:" + req.paths[0]);
    } else if (req.paths.empty()) {
        decision.level = PlanLevel::Module;
        decision.needs_subplan = false;
        decision.reasons.push_back("no-target-paths");
        decision.nodata.push_back("NODATA:no-target-paths");
    } else {
        decision.level = PlanLevel::Module;
        decision.needs_subplan = false;
        decision.reasons.push_back("module-scope:" + std::to_string(req.paths.size()) +
                                   " path(s) in " + std::to_string(req.planes.size()) +
                                   " plane(s)");
    }

    if (macro) {
        const Evidence evidence = gather_evidence(req, config, decision.nodata);
        for (const std::string& fact : evidence.facts) {
            decision.reasons.push_back("evidence:" + fact);
        }
        std::vector<Concern> more = evidence_concerns(evidence);
        concerns.insert(concerns.end(), std::make_move_iterator(more.begin()),
                        std::make_move_iterator(more.end()));
    }
    if (has_children) {
        append_children(decision, concerns, child_level, promote_subsystems, config);
    }

    add_overlap_reasons(req.existing_plan_ids, req.goal, decision);
    for (const std::string& constraint : req.constraints) {
        decision.reasons.push_back("constraint:" + constraint);
    }
    if (!req.seed.empty()) decision.reasons.push_back("seed:" + req.seed);

    decision.reasons = sorted_unique(std::move(decision.reasons));
    decision.nodata = sorted_unique(std::move(decision.nodata));
    if (depth_reason != nullptr) decision.reasons.push_back(*depth_reason);
    decision.sha256 = canonical_sha(decision);
    return decision;
}

PlanRequest child_request(const SubplanRequest& child, const PlanRequest& parent) {
    PlanRequest request;
    request.goal = child.title + " (" + child.scope + ")";
    if (looks_like_path(child.scope)) request.target_paths.push_back(child.scope);
    request.constraints = parent.constraints;
    request.existing_plan_ids = parent.existing_plan_ids;
    request.seed = parent.seed.empty() ? child.scope : parent.seed + "/" + child.scope;
    return request;
}

} // namespace

const char* to_string(PlanLevel level) noexcept {
    switch (level) {
        case PlanLevel::Macro: return "Macro";
        case PlanLevel::Subsystem: return "Subsystem";
        case PlanLevel::Module: return "Module";
        case PlanLevel::Task: return "Task";
        case PlanLevel::Count: return "Count";
    }
    return "Count";
}

PlanDecision route(const PlanRequest& request, const RouterConfig& config) {
    return route_impl(request, config, nullptr);
}

std::vector<PlanDecision> expand(const PlanRequest& request, std::size_t max_depth) {
    return expand_with(request, RouterConfig{}, max_depth);
}

std::vector<PlanDecision> expand_with(const PlanRequest& request, const RouterConfig& config,
                                      std::size_t max_depth) {
    std::vector<PlanDecision> out;
    std::string root_depth = "depth:0";
    out.push_back(route_impl(request, config, &root_depth));

    struct Frame {
        std::size_t index;
        std::size_t depth;
        std::size_t next_child;
    };
    std::vector<Frame> stack;
    stack.push_back({0, 0, 0});
    while (!stack.empty()) {
        const std::size_t index = stack.back().index;
        const std::size_t depth = stack.back().depth;
        if (depth >= max_depth || stack.back().next_child >= out[index].children.size()) {
            stack.pop_back();
            continue;
        }
        const std::size_t child_index = stack.back().next_child++;
        const SubplanRequest child = out[index].children[child_index];
        if (child.acceptance.empty() || child.proof_bar.empty()) {
            out[index].nodata.push_back("NODATA:missing-acceptance:" + child.scope);
            out[index].nodata = sorted_unique(std::move(out[index].nodata));
            out[index].sha256 = canonical_sha(out[index]);
            continue;
        }
        if (child.integration_paths.empty()) {
            out[index].nodata.push_back("NODATA:orphan-subsystem:" + child.scope);
            out[index].nodata = sorted_unique(std::move(out[index].nodata));
            out[index].sha256 = canonical_sha(out[index]);
            continue;
        }
        if (child.level == PlanLevel::Task) continue;
        const PlanRequest child_req = child_request(child, request);
        std::string depth_reason = "depth:" + std::to_string(depth + 1);
        out.push_back(route_impl(child_req, config, &depth_reason));
        stack.push_back({out.size() - 1, depth + 1, 0});
    }
    return out;
}

std::string canonical_sha(const PlanDecision& decision) {
    std::string material;
    auto field = [&material](std::string_view key, std::string_view value) {
        material.append(key);
        material.push_back(kUnitSep);
        material.append(value);
        material.push_back(kRecordSep);
    };
    field("level", to_string(decision.level));
    field("needs_subplan", decision.needs_subplan ? "1" : "0");
    std::vector<std::string> reasons = decision.reasons;
    std::sort(reasons.begin(), reasons.end());
    for (const std::string& reason : reasons) field("reason", reason);
    std::vector<std::string> nodata = decision.nodata;
    std::sort(nodata.begin(), nodata.end());
    for (const std::string& entry : nodata) field("nodata", entry);
    for (const std::string& plane : decision.unification.planes) field("unify.plane", plane);
    for (const std::string& module : decision.unification.harness_modules) {
        field("unify.harness", module);
    }
    for (const UnificationLink& link : decision.unification.links) {
        field("unify.from", link.from);
        field("unify.to", link.to);
        field("unify.interface", link.interface_name);
        field("unify.data", link.data);
    }
    field("unify.summary", decision.unification.summary);
    field("replan_after", decision.replan_after ? "1" : "0");
    for (const PrerequisiteUpgrade& upgrade : decision.prerequisite_upgrades) {
        field("prereq.capability", upgrade.capability);
        field("prereq.module", upgrade.module);
        field("prereq.reason", upgrade.reason);
        field("prereq.acceptance", upgrade.acceptance);
    }
    for (const SubplanRequest& child : decision.children) {
        field("child.level", to_string(child.level));
        field("child.scope", child.scope);
        field("child.title", child.title);
        field("child.owner", child.owner_hint);
        field("child.derived", child.derived_from);
        for (const std::string& item : child.integration_paths) field("child.integration", item);
        for (const std::string& item : child.acceptance) field("child.acceptance", item);
        for (const std::string& item : child.proof_bar) field("child.proof", item);
    }
    return core::sha256_hex(std::string_view(material));
}

std::string to_markdown(const PlanDecision& decision) {
    std::ostringstream out;
    out << "# Plan decision: " << to_string(decision.level) << "\n\n";
    out << "- needs_subplan: " << (decision.needs_subplan ? "true" : "false") << "\n";
    out << "- sha256: " << decision.sha256 << "\n";
    out << "\n## Reasons\n";
    for (const std::string& reason : decision.reasons) out << "- " << reason << "\n";
    if (!decision.nodata.empty()) {
        out << "\n## NODATA\n";
        for (const std::string& entry : decision.nodata) out << "- " << entry << "\n";
    }
    if (!decision.children.empty()) {
        out << "\n## Children (" << decision.children.size() << ")\n";
        for (std::size_t i = 0; i < decision.children.size(); ++i) {
            const SubplanRequest& child = decision.children[i];
            out << "\n### " << (i + 1) << ". [" << to_string(child.level) << "] "
                << child.title << "\n\n";
            out << "- scope: " << child.scope << "\n";
            out << "- owner hint: " << child.owner_hint << "\n";
            out << "- derived_from: " << child.derived_from << "\n";
            out << "- integration: " << join(child.integration_paths, "; ") << "\n";
            out << "- acceptance (" << child.acceptance.size() << "):\n";
            for (const std::string& item : child.acceptance) out << "  - [ ] " << item << "\n";
            out << "- proof bar (" << child.proof_bar.size() << "):\n";
            for (const std::string& item : child.proof_bar) out << "  - [ ] " << item << "\n";
        }
    }
    if (!decision.prerequisite_upgrades.empty() || decision.replan_after) {
        out << "\n## Prerequisites\n\n";
        out << "- replan_after: " << (decision.replan_after ? "true" : "false") << "\n";
        for (const PrerequisiteUpgrade& upgrade : decision.prerequisite_upgrades) {
            out << "- " << upgrade.capability << " @ " << upgrade.module << " - "
                << upgrade.reason << "\n";
            out << "  - acceptance: " << upgrade.acceptance << "\n";
        }
    }
    if (!decision.unification.summary.empty()) {
        out << "\n## Unification\n\n";
        out << "- summary: " << decision.unification.summary << "\n";
        out << "- planes: [" << join(decision.unification.planes, ",") << "]\n";
        out << "- harness modules: [" << join(decision.unification.harness_modules, ",")
            << "]\n";
        out << "- links (" << decision.unification.links.size() << "):\n";
        for (const UnificationLink& link : decision.unification.links) {
            out << "  - " << link.from << " -> " << link.to << " via "
                << link.interface_name << " [" << link.data << "]\n";
        }
    }
    return out.str();
}

/* ============================================================================
 * Work-item routing to owning plans (CW_R20_NO_ORPHAN_WORK)
 * ========================================================================== */

PlanRouter::PlanRouter(std::vector<PlanDecl> plans) : plans_(std::move(plans)) {
    std::sort(plans_.begin(), plans_.end(),
              [](const PlanDecl& a, const PlanDecl& b) { return a.id < b.id; });
    for (std::size_t i = 0; i < plans_.size(); ++i) {
        if (i > 0 && plans_[i].id == plans_[i - 1].id) {
            error_ = "NODATA:duplicate-plan:" + plans_[i].id;
            return;
        }
        if (plans_[i].id.empty()) {
            error_ = "NODATA:plan-without-id";
            return;
        }
        if (plans_[i].master_plane.empty()) {
            error_ = "NODATA:plan-without-plane:" + plans_[i].id;
            return;
        }
    }
}

bool PlanRouter::route(const WorkItemRef& item, RoutedWork* out,
                       std::string* err) const {
    if (!ok()) {
        if (err != nullptr) *err = error_;
        return false;
    }
    const auto it = std::lower_bound(
        plans_.begin(), plans_.end(), item.plan_id,
        [](const PlanDecl& plan, const std::string& id) { return plan.id < id; });
    if (it == plans_.end() || it->id != item.plan_id) {
        if (err != nullptr) {
            *err = "NODATA:no-owning-plan:" + item.work_id + ":" + item.plan_id;
        }
        return false;
    }
    if (out != nullptr) {
        out->work_id = item.work_id;
        out->owning_plan = it->id;
        out->master_plane = it->master_plane;
    }
    if (err != nullptr) err->clear();
    return true;
}

PlanRouter::Report PlanRouter::route_all(
    const std::vector<WorkItemRef>& items) const {
    Report report;
    for (const WorkItemRef& item : items) {
        RoutedWork routed;
        std::string err;
        if (route(item, &routed, &err)) {
            report.routed.push_back(std::move(routed));
        } else {
            report.refused.push_back(std::move(err));
        }
    }
    return report;
}

} // namespace cyber::plan
