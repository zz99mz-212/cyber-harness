#include "cyber/capability_adoption.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

namespace cyber::adopt {
namespace {

namespace fs = std::filesystem;

void set_err(std::string* err, std::string message) {
    if (err != nullptr) *err = std::move(message);
}

std::string trim(const std::string& s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool starts_with(const std::string& s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool ends_with(const std::string& s, std::string_view suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Remove markdown emphasis and backticks, then trim.
std::string strip_markup(std::string s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        if (s[i] == '*' && i + 1 < s.size() && s[i + 1] == '*') {
            i += 2;
            continue;
        }
        if (s[i] == '`') {
            ++i;
            continue;
        }
        out.push_back(s[i]);
        ++i;
    }
    return trim(out);
}

std::string collapse_ws(const std::string& s) {
    std::string out;
    bool space = false;
    for (const char c : s) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            space = true;
        } else {
            if (space && !out.empty()) out.push_back(' ');
            space = false;
            out.push_back(c);
        }
    }
    return out;
}

std::vector<std::string> split_cells(const std::string& line) {
    std::vector<std::string> cells;
    std::string cur;
    for (const char c : line) {
        if (c == '|') {
            cells.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    cells.push_back(trim(cur));
    if (!cells.empty() && cells.front().empty()) cells.erase(cells.begin());
    if (!cells.empty() && cells.back().empty()) cells.pop_back();
    return cells;
}

bool is_separator_row(const std::vector<std::string>& cells) {
    if (cells.empty()) return false;
    for (const std::string& cell : cells) {
        if (cell.empty()) return false;
        for (const char c : cell) {
            if (c != '-' && c != ':' && c != ' ') return false;
        }
    }
    return true;
}

bool all_digits(const std::string& s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

bool is_upper(char c) { return c >= 'A' && c <= 'Z'; }

// Id grammar: 1-4 uppercase letters, optional '-', 1-4 digits, optional '-'
// and 1-4 digits. Accepts T07, NH-03, A11, S06, D-04, R34-01, P1, G1, N01.
bool is_id_token(const std::string& t) {
    std::size_t i = 0;
    std::size_t letters = 0;
    while (i < t.size() && is_upper(t[i])) {
        ++i;
        ++letters;
    }
    if (letters == 0 || letters > 4) return false;
    if (i < t.size() && t[i] == '-') ++i;
    std::size_t digits = 0;
    while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i]))) {
        ++i;
        ++digits;
    }
    if (digits == 0 || digits > 4) return false;
    if (i < t.size() && t[i] == '-') {
        ++i;
        std::size_t tail = 0;
        while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i]))) {
            ++i;
            ++tail;
        }
        if (tail == 0 || tail > 4) return false;
    }
    return i == t.size();
}

// A short heading token that looks like it meant to be an id but is malformed
// (NH-, A-). Ordinary table cells are never treated as malformed.
bool is_id_prefix(const std::string& t) {
    if (t.empty() || t.size() > 6 || !is_upper(t[0])) return false;
    bool signal = false;
    for (const char c : t) {
        if (is_upper(c)) continue;
        if (std::isdigit(static_cast<unsigned char>(c))) {
            signal = true;
            continue;
        }
        if (c == '-') {
            signal = true;
            continue;
        }
        return false;
    }
    return signal;
}

std::string strip_leading_separators(std::string s) {
    s = trim(s);
    while (!s.empty() && (s.front() == '\xC2' || s.front() == '\xB7' || s.front() == '-' ||
                          s.front() == '\xE2' || s.front() == '\x80' || s.front() == '\x94' ||
                          s.front() == ':' || s.front() == ' ')) {
        s.erase(s.begin());
    }
    return trim(s);
}

std::string strip_id_separators(std::string t) {
    while (!t.empty() && (t.back() == ':' || t.back() == ',' || t.back() == '.')) t.pop_back();
    return t;
}

struct Header {
    bool candidate = false;
    bool malformed = false;
    bool table = false;
    std::size_t id_index = 0;
    std::string id;
    std::string title;
    std::vector<std::string> cells;
};

Header detect_header(const std::string& line) {
    Header h;
    const std::string t = trim(line);
    if (t.empty()) return h;

    if (t[0] == '#') {
        std::size_t hashes = 0;
        while (hashes < t.size() && t[hashes] == '#') ++hashes;
        if (hashes < 2 || hashes > 4 || hashes >= t.size() || t[hashes] != ' ') return h;
        const std::string rest = trim(t.substr(hashes + 1));
        std::size_t end = 0;
        while (end < rest.size() && !std::isspace(static_cast<unsigned char>(rest[end]))) ++end;
        const std::string tok = strip_id_separators(rest.substr(0, end));
        if (is_id_token(tok)) {
            h.candidate = true;
            h.id = tok;
            h.title = strip_leading_separators(rest.substr(end));
            h.title = collapse_ws(strip_markup(h.title));
            return h;
        }
        if (is_id_prefix(tok)) {
            h.malformed = true;
            h.id = tok;
            return h;
        }
        return h;
    }

    if (t[0] == '|') {
        h.cells = split_cells(t);
        if (h.cells.empty() || is_separator_row(h.cells)) {
            h.cells.clear();
            return h;
        }
        h.table = true;
        const std::string first = strip_markup(h.cells[0]);
        if (is_id_token(first)) {
            h.candidate = true;
            h.id = first;
            h.id_index = 0;
            return h;
        }
        if (h.cells.size() >= 2 && all_digits(trim(h.cells[0]))) {
            const std::string second = strip_markup(h.cells[1]);
            if (is_id_token(second)) {
                h.candidate = true;
                h.id = second;
                h.id_index = 1;
                return h;
            }
        }
        h.table = false;
        h.cells.clear();
        return h;
    }

    if (t.rfind("**", 0) == 0) {
        const std::size_t close = t.find("**", 2);
        const std::string inside = trim(close == std::string::npos ? t.substr(2) : t.substr(2, close - 2));
        std::size_t end = 0;
        while (end < inside.size() && !std::isspace(static_cast<unsigned char>(inside[end]))) ++end;
        const std::string tok = strip_id_separators(inside.substr(0, end));
        if (is_id_token(tok)) {
            h.candidate = true;
            h.id = tok;
            h.title = collapse_ws(strip_markup(strip_leading_separators(trim(inside.substr(end)))));
            return h;
        }
        if (is_id_prefix(tok)) {
            h.malformed = true;
            h.id = tok;
            return h;
        }
    }
    return h;
}

struct Fields {
    std::string source;
    std::string target;
    std::string acceptance;
    std::string maturity;
    std::string rights;
    std::string effort;
};

void append_field(std::string& dst, const std::string& value) {
    const std::string v = trim(value);
    if (v.empty()) return;
    if (!dst.empty()) dst += " ";
    dst += v;
}

std::vector<std::string> words_of(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') {
            cur.push_back(c);
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::string first_of(const std::string& text, const std::vector<std::string>& options) {
    const std::vector<std::string> words = words_of(text);
    for (const std::string& w : words) {
        for (const std::string& o : options) {
            if (lower(w) == lower(o)) return o;
        }
    }
    return {};
}

std::string first_effort(const std::string& text) {
    const std::vector<std::string> words = words_of(text);
    for (const std::string& w : words) {
        const std::string l = lower(w);
        if (l == "s") return "S";
        if (l == "m") return "M";
        if (l == "l") return "L";
    }
    return {};
}

// Scan "Effort S. Kind Established." style prose for embedded labels.
void scan_embedded(const std::string& text, Fields& f) {
    const std::vector<std::string> words = words_of(text);
    for (std::size_t i = 0; i < words.size(); ++i) {
        const std::string w = lower(words[i]);
        if (w == "effort" && f.effort.empty()) {
            for (std::size_t j = i + 1; j < words.size() && j <= i + 3; ++j) {
                const std::string e = lower(words[j]);
                if (e == "s" || e == "m" || e == "l") {
                    f.effort = (e == "s" ? "S" : (e == "m" ? "M" : "L"));
                    break;
                }
            }
        }
        if (w == "kind" && f.maturity.empty()) {
            for (std::size_t j = i + 1; j < words.size() && j <= i + 3; ++j) {
                const std::string m = lower(words[j]);
                if (m == "established") {
                    f.maturity = "Established";
                    break;
                }
                if (m == "bet") {
                    f.maturity = "Bet";
                    break;
                }
            }
        }
    }
}

// Parse "CR · Established · M" style combined cells.
void parse_meta_tokens(const std::string& value, Fields& f) {
    std::string cur;
    auto flush = [&]() {
        const std::string t = strip_markup(cur);
        cur.clear();
        if (t.empty()) return;
        if (t == "Established" || t == "Bet") {
            if (f.maturity.empty()) f.maturity = t;
            return;
        }
        if (t == "S" || t == "M" || t == "L") {
            if (f.effort.empty()) f.effort = t;
            return;
        }
        if (t == "CR" || t == "MBZ" || t == "MIT" || t == "owner-authorized" || t == "quarantine") {
            append_field(f.rights, t);
            return;
        }
        append_field(f.rights, t);
    };
    for (const char c : value) {
        if (c == '\xC2') continue; // first byte of UTF-8 middle dot
        if (c == '\xB7' || c == ';' || c == ',') {
            flush();
        } else {
            cur.push_back(c);
        }
    }
    flush();
}

void apply_label(const std::string& raw_label, const std::string& raw_value, Fields& f) {
    std::string label = lower(strip_markup(raw_label));
    while (!label.empty() && (label.back() == ':' || label.back() == ' ')) label.pop_back();
    const std::string value = trim(raw_value);

    if (starts_with(label, "source") || label == "locus") {
        append_field(f.source, value);
    } else if (label.find("existing component") != std::string::npos ||
               starts_with(label, "extend") || starts_with(label, "upgrade") ||
               starts_with(label, "refactor")) {
        append_field(f.target, value);
    } else if (starts_with(label, "falsifiable") || starts_with(label, "adoption") ||
               label.find("adoption test") != std::string::npos || label == "test") {
        append_field(f.acceptance, value);
    } else if (starts_with(label, "kind") || starts_with(label, "maturity")) {
        const std::string m = first_of(value, {"Established", "Bet"});
        if (!m.empty() && f.maturity.empty()) f.maturity = m;
        scan_embedded(label + " " + value, f);
    } else if (starts_with(label, "rights")) {
        const bool combined = value.find(';') != std::string::npos ||
                              value.find(',') != std::string::npos ||
                              value.find("\xC2\xB7") != std::string::npos;
        if (combined) {
            parse_meta_tokens(value, f);
        } else {
            append_field(f.rights, value);
        }
        scan_embedded(value, f);
    } else if (starts_with(label, "effort")) {
        const std::string e = first_effort(value);
        if (!e.empty() && f.effort.empty()) f.effort = e;
        scan_embedded(label + " " + value, f);
    }
}

void parse_block_line(const std::string& line, Fields& f) {
    const std::string t = trim(line);
    if (t.empty()) return;

    if (t[0] == '|') {
        const std::vector<std::string> cells = split_cells(t);
        if (cells.size() < 2 || is_separator_row(cells)) return;
        std::string value = cells[1];
        for (std::size_t i = 2; i < cells.size(); ++i) value += " | " + cells[i];
        apply_label(cells[0], value, f);
        return;
    }

    // Bold labels: **Label:** value, **Label** value.
    std::size_t pos = 0;
    while ((pos = t.find("**", pos)) != std::string::npos) {
        const std::size_t close = t.find("**", pos + 2);
        if (close == std::string::npos) break;
        const std::string label = t.substr(pos + 2, close - pos - 2);
        std::size_t value_start = close + 2;
        while (value_start < t.size() &&
               (t[value_start] == ':' || t[value_start] == ' ' || t[value_start] == '\t')) {
            ++value_start;
        }
        std::size_t value_end = t.find("**", value_start);
        const std::string value =
            t.substr(value_start, value_end == std::string::npos ? std::string::npos
                                                                 : value_end - value_start);
        apply_label(label, value, f);
        if (value_end == std::string::npos) break;
        pos = value_end;
    }
}

bool path_like(const std::string& t) {
    if (t == "Makefile" || t == "CMakeLists.txt") return true;
    if (ends_with(t, ".hpp") || ends_with(t, ".cpp") || ends_with(t, ".h") ||
        ends_with(t, ".md") || ends_with(t, ".txt") || ends_with(t, ".tsv") ||
        ends_with(t, ".json") || ends_with(t, ".py") || ends_with(t, ".rs")) {
        return true;
    }
    if (t.find('/') == std::string::npos) return false;
    return t.find('.') != std::string::npos || starts_with(t, "include/") ||
           starts_with(t, "src/") || starts_with(t, "tests/") || starts_with(t, "plans/") ||
           starts_with(t, "benchmarks/") || starts_with(t, "fuzz/") || starts_with(t, "gui/") ||
           starts_with(t, "scripts/");
}

void collect_path_tokens(const std::string& text, std::vector<std::string>* out) {
    std::string cur;
    auto flush = [&]() {
        std::string t = cur;
        cur.clear();
        while (!t.empty() && (t.back() == '.' || t.back() == ',' || t.back() == ')')) {
            if (t.back() == '.' && (ends_with(t, ".hpp") || ends_with(t, ".cpp") ||
                                   ends_with(t, ".h") || ends_with(t, ".md") ||
                                   ends_with(t, ".txt") || ends_with(t, ".json"))) {
                break;
            }
            t.pop_back();
        }
        if (path_like(t)) out->push_back(t);
    };
    for (const char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '/' || c == '.' ||
            c == '-') {
            cur.push_back(c);
        } else {
            flush();
        }
    }
    flush();
}

std::vector<std::string> backtick_tokens(const std::string& text) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while ((pos = text.find('`', pos)) != std::string::npos) {
        const std::size_t close = text.find('`', pos + 1);
        if (close == std::string::npos) break;
        out.push_back(trim(text.substr(pos + 1, close - pos - 1)));
        pos = close + 1;
    }
    return out;
}

bool is_identifier(const std::string& t) {
    if (t.empty() || t.find('/') != std::string::npos || t.find('.') != std::string::npos) return false;
    if (!std::isalpha(static_cast<unsigned char>(t[0])) && t[0] != '_') return false;
    for (const char c : t) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') return false;
    }
    return true;
}

std::string choose_table_mechanism(const Header& h) {
    const std::size_t n = h.cells.size();
    if (n <= h.id_index + 1) return h.id;
    const std::size_t last = n - 1;
    std::size_t best = h.id_index + 1;
    std::size_t best_len = 0;
    for (std::size_t i = h.id_index + 1; i < n && i < last + (n >= 3 ? 1 : 0); ++i) {
        if (n >= 3 && i == last) break;
        const std::string cell = strip_markup(h.cells[i]);
        if (cell.size() > best_len) {
            best_len = cell.size();
            best = i;
        }
    }
    return strip_markup(h.cells[best]);
}

bool has_acceptance_keyword(const std::string& text) {
    const std::string l = lower(text);
    static const char* kWords[] = {"test",  "must",   "threshold", "assert", "retire",
                                   "compile", "green", "metric",  "verified", "gate",
                                   "diff",  "replay", "receipt",  "fails",  "passes"};
    for (const char* w : kWords) {
        if (l.find(w) != std::string::npos) return true;
    }
    return false;
}

std::string recon_id_from_path(const std::string& path) {
    const std::string stem = fs::path(path).filename().string();
    const std::size_t dash = stem.find('-');
    if (dash != std::string::npos) return stem.substr(0, dash);
    return stem;
}

std::string repo_of(const std::string& source) {
    struct Prefix {
        const char* prefix;
        const char* repo;
    };
    static const Prefix kMap[] = {
        {"Anvil/", "Anvil"},
        {"opencode-New-Horizons/", "opencode-New-Horizons"},
        {"packages/", "opencode"},
        {"worldmodel/", "opencode"},
        {"crates/", "tessera-nx"},
        /* The legacy tools harness is deliberately NOT named by a literal here:
         * its name is a commercial-spinout strip token (CW_SPINOUT_LEAK).
         * Attribution comes from operator workspace configuration, or is
         * honestly reported as unattributed. */
        {"Saguaro", "Anvil"},
        {"saguaro", "Anvil"},
        {"Tessera-EHD", "Tessera-EHD"},
        {"tessera-pro", "tessera-pro"},
        {"avalonia_community_mcp", "avalonia_community_mcp"},
    };
    for (const Prefix& p : kMap) {
        if (source.find(p.prefix) != std::string::npos) return p.repo;
    }
    return "NODATA:repo-unattributed";
}

Fields parse_table_row(const Header& h) {
    Fields f;
    std::string joined;
    for (const std::string& cell : h.cells) joined += cell + " ";
    std::vector<std::string> paths;
    collect_path_tokens(joined, &paths);
    std::string target;
    for (const std::string& p : paths) {
        if (!target.empty()) target += ", ";
        target += p;
    }
    f.target = target;
    if (h.cells.size() >= 2) {
        const std::string last = strip_markup(h.cells.back());
        if (has_acceptance_keyword(last)) f.acceptance = last;
    }
    return f;
}

// A table row is a transfer candidate only when it carries mechanism signal:
// a path-like token, a backticked identifier, or an acceptance keyword in its
// last cell. Plain metric/legend matrices are therefore not misread as
// candidates.
bool table_row_has_signal(const Header& h) {
    std::string joined;
    for (const std::string& cell : h.cells) joined += cell + " ";
    std::vector<std::string> paths;
    collect_path_tokens(joined, &paths);
    if (!paths.empty()) return true;
    for (const std::string& b : backtick_tokens(joined)) {
        if (is_identifier(b) && b.size() >= 3) return true;
    }
    return !h.cells.empty() && has_acceptance_keyword(strip_markup(h.cells.back()));
}

} // namespace

std::string normalize_mechanism(const std::string& mechanism) {
    static const std::set<std::string> kStop = {
        "with",   "from",   "into",   "that",   "this",   "then",    "than",   "only",
        "over",   "under",  "when",   "must",   "each",   "every",   "same",   "more",
        "less",   "byte",   "file",   "data",   "type",   "line",    "name",   "code",
        "test",   "using",  "make",   "does",   "what",   "will",    "have",   "been",
        "they",   "their",  "there",  "which",  "while",  "where",   "after",  "before",
        "between", "within", "without", "also",  "such",   "some",    "most",   "part"};
    std::string out;
    for (const std::string& w : words_of(lower(mechanism))) {
        if (w.size() < 3 || kStop.count(w) != 0) continue;
        if (!out.empty()) out.push_back(' ');
        out += w;
    }
    return out;
}

bool parse_recon_doc(const std::string& path, std::vector<TransferCandidate>* out,
                     std::string* err) {
    if (out == nullptr) {
        set_err(err, "NODATA:null-output");
        return false;
    }
    std::ifstream in(path);
    if (!in) {
        set_err(err, "NODATA:recon-unreadable:" + path);
        return false;
    }
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
    }
    const std::string recon = recon_id_from_path(path);
    std::vector<TransferCandidate> parsed;

    for (std::size_t i = 0; i < lines.size(); ++i) {
        const Header h = detect_header(lines[i]);
        if (h.malformed) {
            set_err(err, "NODATA:malformed-candidate:" + std::to_string(i + 1) + ":" +
                             trim(lines[i]));
            return false;
        }
        if (!h.candidate) continue;
        if (h.table && !table_row_has_signal(h)) continue;

        Fields f;
        std::string mechanism;
        if (h.table) {
            f = parse_table_row(h);
            mechanism = choose_table_mechanism(h);
        } else {
            mechanism = h.title;
            std::size_t j = i + 1;
            for (; j < lines.size(); ++j) {
                const std::string t = trim(lines[j]);
                if (t.empty()) continue;
                if (t[0] == '#') break;
                if (t == "---") break;
                const Header next = detect_header(lines[j]);
                if (next.candidate || next.malformed) break;
                parse_block_line(lines[j], f);
            }
            i = j - 1;
        }
        if (mechanism.empty()) mechanism = h.id;

        TransferCandidate c;
        c.id = h.id;
        c.source_recon = recon;
        c.source_repo = repo_of(f.source);
        c.mechanism = collapse_ws(strip_markup(mechanism));
        c.target_component = trim(f.target);
        c.acceptance_test = trim(f.acceptance);
        c.maturity = f.maturity;
        c.rights = f.rights;
        c.effort = f.effort;
        parsed.push_back(std::move(c));
    }

    *out = std::move(parsed);
    if (out->empty()) {
        set_err(err, "NODATA:no-candidates");
    } else {
        set_err(err, "");
    }
    return true;
}

namespace {

struct RepoProbe {
    fs::path root;
    std::map<std::string, std::string> header_includer;
    std::vector<std::string> headers;
    mutable std::map<std::string, std::string> contents;

    explicit RepoProbe(fs::path r) : root(std::move(r)) {
        std::error_code ec;
        const fs::path inc = root / "include" / "cyber";
        if (fs::is_directory(inc, ec)) {
            for (const fs::directory_entry& e : fs::directory_iterator(inc, ec)) {
                if (!e.is_regular_file(ec)) continue;
                const std::string name = e.path().filename().string();
                if (ends_with(name, ".hpp")) headers.push_back(name);
            }
        }
        std::sort(headers.begin(), headers.end());
        const fs::path src = root / "src";
        if (fs::is_directory(src, ec)) {
            for (const fs::directory_entry& e : fs::recursive_directory_iterator(src, ec)) {
                if (!e.is_regular_file(ec)) continue;
                if (!ends_with(e.path().filename().string(), ".cpp")) continue;
                std::ifstream in(e.path());
                std::string l;
                while (std::getline(in, l)) {
                    const std::size_t p = l.find("#include \"cyber/");
                    if (p == std::string::npos) continue;
                    const std::size_t start = p + std::string("#include \"cyber/").size();
                    const std::size_t close = l.find('"', start);
                    if (close == std::string::npos) continue;
                    const std::string name = l.substr(start, close - start);
                    if (header_includer.count(name) == 0) {
                        header_includer[name] =
                            fs::relative(e.path(), root, ec).parent_path().string();
                    }
                }
            }
        }
    }

    std::string read(const std::string& rel) const {
        const auto it = contents.find(rel);
        if (it != contents.end()) return it->second;
        std::ifstream in(root / rel);
        std::string text;
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            text = ss.str();
        }
        contents[rel] = text;
        return text;
    }

    std::string resolve(const std::string& target) const {
        std::vector<std::string> paths;
        collect_path_tokens(target, &paths);
        std::error_code ec;
        for (const std::string& p : paths) {
            std::string rel = p;
            while (starts_with(rel, "./")) rel = rel.substr(2);
            if (fs::is_regular_file(root / rel, ec)) return rel;
        }
        for (const std::string& b : backtick_tokens(target)) {
            if (!is_identifier(b)) continue;
            for (const std::string& header : headers) {
                const std::string rel = "include/cyber/" + header;
                if (read(rel).find(b) != std::string::npos) return rel;
            }
        }
        return {};
    }
};

std::vector<std::string> significant_words(const std::string& mechanism) {
    static const std::set<std::string> kStop = {
        "with",   "from",   "into",   "that",   "this",   "then",   "than",  "only",
        "over",   "under",  "when",   "must",   "each",   "every",  "same",  "more",
        "less",   "byte",   "file",   "data",   "type",   "line",   "name",  "code",
        "test",   "using",  "make",   "does",   "what",   "will",   "have",  "been",
        "they",   "their",  "there",  "which",  "while",  "where",  "after", "before",
        "between", "within", "without", "also", "such",   "some",   "most",  "part"};
    std::set<std::string> seen;
    std::vector<std::string> out;
    for (const std::string& w : words_of(lower(mechanism))) {
        if (w.size() < 4 || kStop.count(w) != 0) continue;
        if (seen.insert(w).second) out.push_back(w);
    }
    return out;
}

std::string classify_impl(const RepoProbe& probe, const std::string& file,
                          const std::string& mechanism) {
    const std::string content = lower(probe.read(file));
    if (content.empty()) return "missing";
    const std::vector<std::string> words = significant_words(mechanism);
    if (words.empty()) return "missing";
    std::size_t matched = 0;
    for (const std::string& w : words) {
        if (content.find(w) != std::string::npos) ++matched;
    }
    const double ratio = static_cast<double>(matched) / static_cast<double>(words.size());
    if (ratio >= 0.7) return "already-implemented";
    if (matched > 0) return "partial";
    return "missing";
}

int value_weight(const std::string& mechanism) {
    const std::string m = lower(mechanism);
    auto has = [&m](std::initializer_list<const char*> needles) {
        for (const char* n : needles) {
            if (m.find(n) != std::string::npos) return true;
        }
        return false;
    };
    if (has({"verif", "assurance", "security", "proof", "receipt", "merkle", "attest",
             "audit", "certif", "invariant", "admission", "rights", "compliance",
             "provenance", "gate", "witness", "contract", "authority"})) {
        return 4;
    }
    if (has({"bench", "performance", "avx", "simd", "fft", "latency", "throughput",
             "speed", "optimi", "parallel", "vector", "kernel", "scheduler"})) {
        return 3;
    }
    if (has({"memory", "storage", "cache", "compress", "disk", "mmap", "arena", "tier",
             "codec", "quant", "index", "database", "sqlite"})) {
        return 2;
    }
    if (has({"ui", "ux", "cockpit", "dashboard", "view", "render", "avalonia", "gallery"})) {
        return 1;
    }
    return 2;
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s) {
        if (c == ',') {
            const std::string t = trim(cur);
            if (!t.empty()) out.push_back(t);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    const std::string t = trim(cur);
    if (!t.empty()) out.push_back(t);
    return out;
}

std::string merge_csv(const std::string& a, const std::string& b) {
    std::set<std::string> items;
    for (const std::string& x : split_csv(a)) {
        if (!starts_with(x, "NODATA")) items.insert(x);
    }
    for (const std::string& x : split_csv(b)) {
        if (!starts_with(x, "NODATA")) items.insert(x);
    }
    std::string out;
    for (const std::string& x : items) {
        if (!out.empty()) out += ",";
        out += x;
    }
    return out;
}

std::size_t breadth_of(const TransferCandidate& c) {
    std::set<std::string> items;
    for (const std::string& x : split_csv(c.source_recon)) items.insert(x);
    for (const std::string& x : split_csv(c.source_repo)) items.insert(x);
    return items.size();
}

int feasibility_of(const TransferCandidate& c) {
    int s = 0;
    if (!starts_with(c.status, "NODATA:component-unresolved")) s += 2;
    if (c.effort == "S") {
        s += 3;
    } else if (c.effort == "M") {
        s += 2;
    } else if (c.effort == "L") {
        s += 1;
    } else {
        s += 1;
    }
    return s;
}

long score_of(const TransferCandidate& c) {
    return static_cast<long>(value_weight(c.mechanism)) * 1000 +
           static_cast<long>(breadth_of(c)) * 10 + feasibility_of(c);
}

void merge_into(TransferCandidate& dst, const TransferCandidate& src) {
    dst.source_recon = merge_csv(dst.source_recon, src.source_recon);
    dst.source_repo = merge_csv(dst.source_repo, src.source_repo);
    if (dst.target_component.empty()) dst.target_component = src.target_component;
    if (dst.acceptance_test.empty()) dst.acceptance_test = src.acceptance_test;
    if (dst.maturity.empty()) dst.maturity = src.maturity;
    if (dst.rights.empty()) dst.rights = src.rights;
    if (dst.effort.empty()) dst.effort = src.effort;
    if (dst.status.empty()) dst.status = src.status;
}

} // namespace

void resolve_and_classify(const std::string& repo_root,
                          std::vector<TransferCandidate>* candidates) {
    if (candidates == nullptr) return;
    const RepoProbe probe{fs::path(repo_root)};
    for (TransferCandidate& c : *candidates) {
        std::string file = probe.resolve(c.target_component);
        if (file.empty() && !c.mechanism.empty()) file = probe.resolve(c.mechanism);
        if (file.empty()) {
            c.status = "NODATA:component-unresolved";
            continue;
        }
        if (c.acceptance_test.empty()) {
            c.status = "NODATA:no-acceptance-test";
            continue;
        }
        c.status = classify_impl(probe, file, c.mechanism);
    }
}

void rank_candidates(std::vector<TransferCandidate>* candidates) {
    if (candidates == nullptr) return;
    std::vector<TransferCandidate> sorted = *candidates;
    std::sort(sorted.begin(), sorted.end(), [](const TransferCandidate& a,
                                               const TransferCandidate& b) {
        if (a.id != b.id) return a.id < b.id;
        return a.source_recon < b.source_recon;
    });

    std::vector<TransferCandidate> unique;
    std::map<std::string, std::size_t> index;
    for (const TransferCandidate& c : sorted) {
        std::string key = normalize_mechanism(c.mechanism);
        if (key.empty()) key = "id:" + c.id;
        const auto it = index.find(key);
        if (it == index.end()) {
            index[key] = unique.size();
            unique.push_back(c);
        } else {
            merge_into(unique[it->second], c);
        }
    }

    std::sort(unique.begin(), unique.end(), [](const TransferCandidate& a,
                                               const TransferCandidate& b) {
        const long sa = score_of(a);
        const long sb = score_of(b);
        if (sa != sb) return sa > sb;
        if (a.id != b.id) return a.id < b.id;
        if (a.source_recon != b.source_recon) return a.source_recon < b.source_recon;
        return a.mechanism < b.mechanism;
    });
    *candidates = std::move(unique);
}

namespace {

fs::path repo_root() {
    if (const char* env = std::getenv("CYBER_HARNESS_ROOT"); env != nullptr && env[0] != '\0') {
        return fs::path(env);
    }
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    if (!ec) {
        for (;;) {
            if (fs::exists(dir / "CMakeLists.txt", ec) &&
                fs::is_directory(dir / "include" / "cyber", ec)) {
                return dir;
            }
            const fs::path parent = dir.parent_path();
            if (parent.empty() || parent == dir) break;
            dir = parent;
        }
    }
    return fs::path(".");
}

std::vector<std::string> read_makefile_list(const fs::path& root, const std::string& var) {
    std::ifstream in(root / "Makefile");
    if (!in) return {};
    std::vector<std::string> out;
    std::string line;
    bool active = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!active) {
            const std::string t = trim(line);
            const std::string assign_eq = var + " :=";
            const std::string assign_plain = var + "=";
            std::size_t eq = std::string::npos;
            if (t.rfind(assign_eq, 0) == 0) {
                eq = t.find('=');
            } else if (t.rfind(assign_plain, 0) == 0) {
                eq = t.find('=');
            }
            if (eq == std::string::npos) continue;
            active = true;
            line = t.substr(eq + 1);
        }
        const bool continued = !line.empty() && line.back() == '\\';
        std::string body = line;
        if (continued) body.pop_back();
        std::istringstream iss(body);
        std::string token;
        while (iss >> token) {
            const std::size_t slash = token.find_last_of('/');
            if (slash != std::string::npos) token = token.substr(slash + 1);
            if (!token.empty()) out.push_back(token);
        }
        if (!continued) break;
    }
    return out;
}

std::vector<std::string> tokens_of(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::size_t common_prefix(const std::string& a, const std::string& b) {
    std::size_t n = 0;
    while (n < a.size() && n < b.size() && a[n] == b[n]) ++n;
    return n;
}

std::string nearest_test(const std::string& target, const std::vector<std::string>& tests) {
    if (tests.empty()) return {};
    const std::string stem = fs::path(target).stem().string();
    std::vector<std::string> target_tokens = tokens_of(stem);
    for (const auto& part : fs::path(target).parent_path()) {
        for (const std::string& token : tokens_of(part.string())) target_tokens.push_back(token);
    }
    std::string best;
    long best_score = -1;
    std::size_t best_prefix = 0;
    std::size_t best_len = static_cast<std::size_t>(-1);
    for (const std::string& test : tests) {
        std::string test_stem = test;
        if (starts_with(test_stem, "test_")) test_stem = test_stem.substr(5);
        const std::vector<std::string> test_tokens = tokens_of(test_stem);
        long score = 0;
        for (const std::string& a : target_tokens) {
            for (const std::string& b : test_tokens) {
                if (a == b) score += (a.size() >= 4 ? 2 : 1);
            }
        }
        const std::size_t prefix = common_prefix(stem, test_stem);
        const bool better = score > best_score ||
                            (score == best_score && prefix > best_prefix) ||
                            (score == best_score && prefix == best_prefix && test.size() < best_len) ||
                            (score == best_score && prefix == best_prefix &&
                             test.size() == best_len && test < best);
        if (better) {
            best = test;
            best_score = score;
            best_prefix = prefix;
            best_len = test.size();
        }
    }
    return best.empty() ? std::string{} : "build/" + best;
}

std::string compile_command(const std::string& file) {
    const std::string ext = fs::path(file).extension().string();
    const std::string base =
        "g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
        "-Wall -Wextra -Werror -fPIC -Iinclude -fsyntax-only ";
    if (ext == ".hpp" || ext == ".h" || ext == ".hxx") return base + "-x c++-header " + file;
    if (ext == ".cpp" || ext == ".cc" || ext == ".cxx") return base + file;
    return "NODATA:not-cpp:" + file;
}

struct Plane {
    std::string plane;
    std::string plan;
};

Plane plane_for(const std::string& file, const std::map<std::string, std::string>& includer) {
    struct Entry {
        const char* dir;
        const char* plane;
        const char* plan;
    };
    static const Entry kMap[] = {
        {"src/core", "L1", "00"},       {"src/control", "L2", "02"},
        {"src/storage", "L0", "03"},     {"src/adapter", "L0", "01"},
        {"src/kg", "L0", "04"},          {"src/cognitive", "L6", "26"},
        {"src/metrology", "L7", "07"},   {"src/fleet", "L5", "05"},
        {"src/fortress", "L5", "06"},    {"src/surfaces", "L8", "23"},
        {"src/upgrade", "L7", "09"},     {"src/license", "L10", "00"},
        {"src/sandbox", "L2", "02"},     {"src/net_search", "L4", "08"},
    };
    std::string dir = fs::path(file).parent_path().string();
    auto lookup = [&](const std::string& d) -> Plane {
        for (const Entry& e : kMap) {
            if (d == e.dir) return {e.plane, e.plan};
        }
        return {"NODATA:plane-unmapped", "NODATA:plane-unmapped"};
    };
    if (starts_with(dir, "include/cyber")) {
        const std::string name = fs::path(file).filename().string();
        const auto it = includer.find(name);
        if (it != includer.end()) return lookup(it->second);
        return {"NODATA:plane-unmapped", "NODATA:plane-unmapped"};
    }
    return lookup(dir);
}

std::string target_symbol(const std::string& target_component) {
    for (const std::string& b : backtick_tokens(target_component)) {
        if (is_identifier(b) && b.size() >= 3) return b;
    }
    return "NODATA:no-symbol";
}

std::string sanitize(std::string s) {
    for (char& c : s) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.')) {
            c = '-';
        }
    }
    return s;
}

std::string sanitize_tsv(std::string s) {
    for (char& c : s) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return s;
}

} // namespace

std::string to_tsv(const std::vector<TransferCandidate>& candidates, std::size_t max_n) {
    const fs::path root = repo_root();
    const std::vector<std::string> tests = read_makefile_list(root, "TEST_BINS");
    const std::vector<std::string> bench_syms = read_makefile_list(root, "BENCH_SYMS");
    const RepoProbe probe{root};

    std::string out;
    std::size_t n = 0;
    for (const TransferCandidate& c : candidates) {
        if (n >= max_n) break;
        ++n;
        const std::string file = [&]() {
            std::string f = probe.resolve(c.target_component);
            if (f.empty() && !c.mechanism.empty()) f = probe.resolve(c.mechanism);
            return f;
        }();
        Plane plane{"NODATA:plane-unmapped", "NODATA:plane-unmapped"};
        if (!file.empty()) plane = plane_for(file, probe.header_includer);
        const std::string symbol = target_symbol(c.target_component);
        const std::string compile =
            file.empty() ? std::string("NODATA:component-unresolved") : compile_command(file);
        std::string test = file.empty() ? std::string{} : nearest_test(file, tests);
        if (test.empty()) test = "NODATA:no-test-binary";
        const bool bench_registered =
            !starts_with(symbol, "NODATA") &&
            std::find(bench_syms.begin(), bench_syms.end(), symbol) != bench_syms.end();
        const std::string bench =
            bench_registered ? "build/bench_roofline --bench " + symbol
                             : "NODATA:no-registered-bench";
        const std::string goal =
            "adopt:" + sanitize(lower(c.source_recon)) + "-" + sanitize(c.id);

        const std::string fields[9] = {
            goal,
            plane.plane,
            plane.plan,
            file.empty() ? std::string("NODATA:component-unresolved") : file,
            symbol,
            c.mechanism,
            compile,
            test,
            bench,
        };
        for (int i = 0; i < 9; ++i) {
            if (i != 0) out.push_back('\t');
            out += sanitize_tsv(fields[i]);
        }
        out.push_back('\n');
    }
    return out;
}

namespace {

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

// A capability id is a file name component: keep it inside the receipt dir.
std::string receipt_file_name(const std::string& capability_id) {
    std::string safe;
    for (const char c : capability_id) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.') {
            safe.push_back(c);
        } else {
            safe.push_back('-');
        }
    }
    if (safe.empty() || safe == "." || safe == "..") safe = "unnamed";
    return safe + ".receipt";
}

fs::path receipt_path(const std::string& receipt_dir, const std::string& capability_id) {
    return fs::path(receipt_dir) / receipt_file_name(capability_id);
}

} // namespace

bool persist_adoption_receipt(const std::string& receipt_dir,
                              const AdoptionReceipt& receipt, std::string* err) {
    if (receipt.capability_id.empty()) {
        set_err(err, "NODATA:capability-id-missing");
        return false;
    }
    std::error_code ec;
    const fs::path dir(receipt_dir);
    fs::create_directories(dir, ec);
    if (ec) {
        set_err(err, "NODATA:receipt-dir-unwritable:" + dir.string());
        return false;
    }
    const fs::path path = receipt_path(receipt_dir, receipt.capability_id);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        set_err(err, "NODATA:receipt-unwritable:" + path.string());
        return false;
    }
    out << "capability_id=" << receipt.capability_id << '\n'
        << "binary_sha=" << receipt.binary_sha << '\n'
        << "receipt_sha=" << receipt.receipt_sha << '\n';
    if (!out) {
        set_err(err, "NODATA:receipt-write-failed:" + path.string());
        return false;
    }
    set_err(err, "");
    return true;
}

bool load_adoption_receipt(const std::string& receipt_dir,
                           const std::string& capability_id,
                           AdoptionReceipt* out, std::string* err) {
    if (out == nullptr) {
        set_err(err, "NODATA:null-output");
        return false;
    }
    std::ifstream in(receipt_path(receipt_dir, capability_id));
    if (!in) {
        set_err(err, "NODATA:receipt-missing");
        return false;
    }
    std::map<std::string, std::string> fields;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos) {
            set_err(err, "NODATA:receipt-unreadable");
            return false;
        }
        fields[trim(line.substr(0, eq))] = trim(line.substr(eq + 1));
    }
    AdoptionReceipt receipt;
    receipt.capability_id = fields["capability_id"];
    receipt.binary_sha = fields["binary_sha"];
    receipt.receipt_sha = fields["receipt_sha"];
    if (receipt.capability_id.empty() || receipt.binary_sha.empty() ||
        receipt.receipt_sha.empty()) {
        set_err(err, "NODATA:receipt-unreadable");
        return false;
    }
    *out = std::move(receipt);
    set_err(err, "");
    return true;
}

AdoptionVerdict check_adoption(const std::string& receipt_dir,
                               const std::string& capability_id,
                               const std::string& binary_sha) {
    AdoptionVerdict verdict;
    if (!is_hex64(binary_sha)) {
        verdict.reason = "NODATA:binary-sha-unmeasured";
        return verdict;
    }
    std::string err;
    AdoptionReceipt receipt;
    if (!load_adoption_receipt(receipt_dir, capability_id, &receipt, &err)) {
        verdict.reason = err.empty() ? "NODATA:receipt-missing" : err;
        return verdict;
    }
    if (!is_hex64(receipt.binary_sha) || !is_hex64(receipt.receipt_sha)) {
        verdict.reason = "RED:receipt-not-hex";
        return verdict;
    }
    if (receipt.capability_id != capability_id) {
        verdict.reason = "RED:receipt-capability-mismatch";
        return verdict;
    }
    if (receipt.binary_sha != binary_sha) {
        verdict.reason = "RED:receipt-binary-sha-mismatch";
        return verdict;
    }
    verdict.accepted = true;
    verdict.reason = "ACCEPTED";
    return verdict;
}

} // namespace cyber::adopt
