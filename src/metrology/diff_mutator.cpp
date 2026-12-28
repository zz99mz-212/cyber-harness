#include "cyber/metrology.hpp"

#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/diff_mutator.hpp"
#include "cyber/secret_scan.hpp"
#include "cyber/shell_spawn.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>

namespace cyber::metrology {

namespace {

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

int run_shell_cmd(const std::string& cmd) {
    /* posix_spawn with ChildEnv instead of a shell system: no parent SKIP_* reaches the child. */
    const int status = cyber::childenv::run_shell(cmd, /*capture_stdout=*/false).status;
    if (status == -1) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128;
}

/* Single-quote for /bin/sh. */
std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    out += "'";
    return out;
}

int run_shell_cmd_in(const std::string& dir, const std::string& cmd) {
    return run_shell_cmd("cd " + shell_quote(dir) + " && " + cmd);
}

/* Run a command, capture stdout and its exit code (stderr discarded). */
std::string run_capture(const std::string& cmd, int& rc) {
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(cmd + " 2>/dev/null", /*capture_stdout=*/true);
    rc = (run.status != -1 && WIFEXITED(run.status)) ? WEXITSTATUS(run.status) : 128;
    return run.output;
}

std::string trim_copy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

/* Debug-only rendering of one source line: secrets are redacted BEFORE the
 * 200-byte cap (so truncation can never hide a secret shape), and every
 * control character becomes a space so the result stays on one line. */
std::string debug_line_text(const std::string& line) {
    constexpr size_t kDebugLineCap = 200;
    const std::string redacted = cyber::fortress::redact_secrets(line);
    std::string out;
    out.reserve(std::min(redacted.size(), kDebugLineCap) + 3);
    for (const char c : redacted) {
        if (out.size() >= kDebugLineCap) {
            out += "...";
            break;
        }
        out.push_back((c == '\n' || c == '\r' || c == '\t') ? ' ' : c);
    }
    return out;
}

/* Debug-only: the smallest changed span between a mutant and its source line,
 * i.e. the operator the mutation applied ("+ -> -", "== -> !=", ...). */
std::string mutation_operator(const std::string& before, const std::string& after) {
    const size_t common = std::min(before.size(), after.size());
    size_t prefix = 0;
    while (prefix < common && before[prefix] == after[prefix]) ++prefix;
    size_t suffix = 0;
    while (suffix < common - prefix &&
           before[before.size() - 1 - suffix] == after[after.size() - 1 - suffix]) {
        ++suffix;
    }
    return debug_line_text(before.substr(prefix, before.size() - prefix - suffix)) + " -> " +
           debug_line_text(after.substr(prefix, after.size() - prefix - suffix));
}

/* Documented default coverage build: the same command as the normal build with
 * "--coverage" (== -fprofile-arcs -ftest-coverage) after the compiler token. */
std::string with_coverage_flag(const std::string& cmd) {
    size_t sp = cmd.find_first_of(" \t");
    if (sp == std::string::npos) return cmd + " --coverage";
    return cmd.substr(0, sp) + " --coverage" + cmd.substr(sp);
}

struct LineMutation {
    std::string kind;
    std::string mutated_line;
};

bool is_comment_or_preproc(const std::string& line) {
    size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    if (i >= line.size()) return true;
    if (line[i] == '#') return true;
    if (i + 1 < line.size() && line[i] == '/' && (line[i + 1] == '/' || line[i + 1] == '*')) return true;
    return false;
}

std::vector<LineMutation> generate_line_mutations(const std::string& line) {
    std::vector<LineMutation> out;
    if (is_comment_or_preproc(line)) return out;

    auto try_replace_first = [&](const std::string& from, const std::string& to, const std::string& kind) {
        size_t pos = line.find(from);
        if (pos != std::string::npos) {
            std::string m = line;
            m.replace(pos, from.size(), to);
            if (m != line) {
                out.push_back({kind, std::move(m)});
            }
        }
    };

    // Relational mutations
    if (line.find(" <= ") != std::string::npos) {
        try_replace_first(" <= ", " < ", "relational");
    } else if (line.find(" < ") != std::string::npos) {
        try_replace_first(" < ", " <= ", "relational");
    }
    if (line.find(" >= ") != std::string::npos) {
        try_replace_first(" >= ", " > ", "relational");
    } else if (line.find(" > ") != std::string::npos) {
        try_replace_first(" > ", " >= ", "relational");
    }
    if (line.find(" == ") != std::string::npos) {
        try_replace_first(" == ", " != ", "relational");
    } else if (line.find(" != ") != std::string::npos) {
        try_replace_first(" != ", " == ", "relational");
    }

    // Arithmetic mutations
    if (line.find(" + ") != std::string::npos) {
        try_replace_first(" + ", " - ", "arithmetic");
    } else if (line.find(" - ") != std::string::npos) {
        try_replace_first(" - ", " + ", "arithmetic");
    }
    if (line.find(" * ") != std::string::npos) {
        try_replace_first(" * ", " + ", "arithmetic");
    }

    // Logical mutations
    if (line.find(" && ") != std::string::npos) {
        try_replace_first(" && ", " || ", "logical");
    } else if (line.find(" || ") != std::string::npos) {
        try_replace_first(" || ", " && ", "logical");
    }

    // Constant mutations
    if (line.find("true") != std::string::npos) {
        try_replace_first("true", "false", "constant");
    } else if (line.find("false") != std::string::npos) {
        try_replace_first("false", "true", "constant");
    }

    // Return mutations. Everything after the statement's ';' is preserved so a
    // return on the same line as its enclosing brace stays syntactically valid.
    size_t rpos = line.find("return ");
    if (rpos != std::string::npos && line.find("return 0;") == std::string::npos &&
        line.find("return;") == std::string::npos) {
        const size_t semi = line.find(';', rpos);
        const std::string tail = semi == std::string::npos ? std::string{} : line.substr(semi + 1);
        std::string m = line.substr(0, rpos) + "return 0;" + tail;
        out.push_back({"return", std::move(m)});
    } else if (line.find("return 0;") != std::string::npos) {
        try_replace_first("return 0;", "return 1;", "return");
    }

    return out;
}

/* ------------------------------------------------------------------ */
/* Coverage probe                                                      */
/* ------------------------------------------------------------------ */

struct CoverageProbe {
    bool                    measured = false;
    std::string             status = "NODATA:coverage-unmeasurable:not-attempted";
    std::unordered_set<int> covered_lines;        // numeric count > 0
    std::unordered_set<int> executed_false_lines; // ##### / ===== / numeric 0
    std::unordered_set<int> no_code_lines;        // '-' rows: no code attributed
    std::string             baseline_bin; // instrumented baseline (usable as oracle)
};

/* Classify every line row of one .gcov stream into the probe's three sets.
 * A '-' row says "no code is attributed to this line" (normal under
 * optimization); it is NOT evidence of non-execution. Only '#####'/'====='
 * (and a numeric 0) are that evidence. */
void parse_gcov_stream(std::istream& in, CoverageProbe& probe) {
    std::string line;
    while (std::getline(in, line)) {
        size_t c1 = line.find(':');
        if (c1 == std::string::npos) continue;
        size_t c2 = line.find(':', c1 + 1);
        if (c2 == std::string::npos) continue;
        const std::string count = trim_copy(line.substr(0, c1));
        const std::string num = trim_copy(line.substr(c1 + 1, c2 - c1 - 1));
        if (num.empty()) continue;
        char* end = nullptr;
        long lineno = std::strtol(num.c_str(), &end, 10);
        if (end == num.c_str() || lineno <= 0) continue; // header / metadata row
        const int ln = static_cast<int>(lineno);
        if (count == "-") {
            probe.no_code_lines.insert(ln);
        } else if (count == "#####" || count == "=====") {
            probe.executed_false_lines.insert(ln);
        } else {
            /* Counts may carry a '*' (partial blocks) or an SI suffix; the
             * leading integer decides execution. */
            unsigned long long hits = std::strtoull(count.c_str(), nullptr, 10);
            if (hits > 0) {
                probe.covered_lines.insert(ln);
            } else {
                probe.executed_false_lines.insert(ln);
            }
        }
    }
}

void parse_gcov_file(const std::filesystem::path& gcov_path, CoverageProbe& probe) {
    std::ifstream ifs(gcov_path);
    if (!ifs.is_open()) return;
    parse_gcov_stream(ifs, probe);
}

CoverageProbe measure_changed_line_coverage(const MutationGateConfig& cfg,
                                            const std::string& coverage_dir_in) {
    namespace fs = std::filesystem;
    CoverageProbe probe;

    std::error_code ec;
    /* The coverage commands are the project's own compile/test commands: they
     * are written to run from the project root and may name sources, include
     * dirs or test binaries relatively. They therefore keep the process cwd;
     * only the artefacts they produce are redirected into coverage_dir through
     * the absolute {BIN}. gcov itself runs in coverage_dir because that is
     * where the .gcda/.gcno pairs land next to {BIN}. */
    const std::string coverage_dir = fs::absolute(coverage_dir_in, ec).string();
    const std::string source_abs = fs::absolute(cfg.source_file, ec).string();

    fs::remove_all(coverage_dir, ec);
    fs::create_directories(coverage_dir, ec);
    if (ec) {
        probe.status = "NODATA:coverage-unmeasurable:workdir-unusable";
        return probe;
    }

    if (run_shell_cmd("command -v gcov >/dev/null 2>&1") != 0) {
        probe.status = "NODATA:coverage-unmeasurable:gcov-missing";
        return probe;
    }

    std::string compile_tpl = cfg.coverage_compile_cmd_template;
    if (compile_tpl.empty()) compile_tpl = with_coverage_flag(cfg.compile_cmd_template);
    if (compile_tpl.empty()) {
        probe.status = "NODATA:coverage-unmeasurable:no-compile-command";
        return probe;
    }

    fs::path cov_bin = fs::path(coverage_dir) / "baseline.bin";
    std::string compile_cmd = replace_all(compile_tpl, "{SRC}", source_abs);
    compile_cmd = replace_all(compile_cmd, "{BIN}", cov_bin.string());
    compile_cmd += " >/dev/null 2>&1";
    /* Keep the project cwd (see above): relative paths in the command resolve
     * exactly as they do in a normal build. */
    int crc = run_shell_cmd(compile_cmd);
    if (crc != 0) {
        probe.status = "NODATA:coverage-unmeasurable:coverage-build-failed:rc=" + std::to_string(crc);
        return probe;
    }

    std::string test_tpl =
        cfg.coverage_test_cmd_template.empty() ? cfg.test_cmd_template : cfg.coverage_test_cmd_template;
    std::string test_cmd = replace_all(test_tpl, "{BIN}", cov_bin.string());
    test_cmd += " >/dev/null 2>&1";
    (void)run_shell_cmd(test_cmd); // gcda is written on normal exit

    std::vector<fs::path> gcda;
    for (const auto& entry : fs::directory_iterator(coverage_dir, ec)) {
        if (entry.path().extension() == ".gcda") gcda.push_back(entry.path());
    }
    if (gcda.empty()) {
        probe.status = "NODATA:coverage-unmeasurable:no-gcda";
        return probe;
    }
    for (const auto& g : gcda) {
        (void)run_shell_cmd_in(coverage_dir,
                               "gcov " + shell_quote(g.filename().string()) + " >/dev/null 2>&1");
    }

    /* Match the gcov row's Source against the WHOLE target path, not its
     * basename suffix: "tests/test_core.cpp" ends with "core.cpp" and would
     * otherwise be parsed as the coverage of "src/core/core.cpp". A relative
     * Source is resolved against the project cwd (the cwd the coverage build
     * ran in) before comparing. */
    const std::string src_norm = fs::path(source_abs).lexically_normal().string();
    bool parsed = false;
    for (const auto& entry : fs::directory_iterator(coverage_dir, ec)) {
        if (entry.path().extension() != ".gcov") continue;
        std::ifstream ifs(entry.path());
        std::string first;
        bool matches = false;
        while (std::getline(ifs, first)) {
            size_t p = first.find("Source:");
            if (p == std::string::npos) continue;
            const std::string source = trim_copy(first.substr(p + 7));
            std::error_code row_ec;
            const std::string row_norm =
                fs::path(fs::absolute(source, row_ec)).lexically_normal().string();
            matches = !row_ec && row_norm == src_norm;
            break;
        }
        if (matches) {
            parse_gcov_file(entry.path(), probe);
            parsed = true;
            break;
        }
    }
    if (!parsed) {
        probe.status = "NODATA:coverage-unmeasurable:no-gcov-for-source";
        return probe;
    }

    probe.measured = true;
    probe.status = "OK";
    probe.baseline_bin = cov_bin.string();
    return probe;
}

/* ------------------------------------------------------------------ */
/* Equivalent-mutant suspicion                                         */
/* ------------------------------------------------------------------ */

struct EquivVerdict {
    /* True only when a differential corpus was actually run and no input
     * distinguished the mutant. A missing baseline or corpus is typed absence,
     * not a suspicion: it must never be reported as equivalence evidence. */
    bool        suspected = false;
    std::string evidence;
};

std::string corpus_cmd(const std::string& test_tpl, const std::string& bin,
                       const std::string& input) {
    std::string cmd = replace_all(test_tpl, "{BIN}", bin);
    if (cmd.find("{INPUT}") != std::string::npos) {
        return replace_all(cmd, "{INPUT}", shell_quote(input));
    }
    return "printf %s " + shell_quote(input) + " | " + cmd;
}

EquivVerdict check_equivalent(const MutationGateConfig& cfg, const std::string& baseline_bin,
                              const std::string& mutant_bin) {
    EquivVerdict verdict;
    if (baseline_bin.empty()) {
        verdict.evidence = "NODATA:no-baseline";
        return verdict;
    }
    if (cfg.corpus_inputs.empty()) {
        verdict.evidence = "NODATA:no-corpus";
        return verdict;
    }
    int tries = 0;
    for (const auto& input : cfg.corpus_inputs) {
        ++tries;
        int brc = 0;
        int mrc = 0;
        std::string bout = run_capture(corpus_cmd(cfg.test_cmd_template, baseline_bin, input), brc);
        std::string mout = run_capture(corpus_cmd(cfg.test_cmd_template, mutant_bin, input), mrc);
        if (brc != mrc || bout != mout) {
            verdict.suspected = false;
            verdict.evidence = "distinguished-by-corpus-input:" + std::to_string(tries);
            return verdict;
        }
    }
    verdict.suspected = true;
    verdict.evidence = "SUSPECTED_EQUIVALENT:no-distinguishing-input:" + std::to_string(tries) + " tries";
    return verdict;
}


/* ------------------------------------------------------------------ */
/* U02 verifier calibration helpers                                    */
/* ------------------------------------------------------------------ */

std::string read_whole_file(const std::filesystem::path& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool write_whole_file(const std::filesystem::path& path, std::string_view text) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return ofs.good();
}

/* Copy of `src` with string/char literal and comment contents blanked out.
 * Offsets are preserved, so positions found in the mask are valid in `src`. */
std::string mask_noncode(std::string_view src) {
    std::string m(src);
    bool line_comment = false;
    bool block_comment = false;
    bool in_string = false;
    bool in_char = false;
    for (size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        const char next = i + 1 < src.size() ? src[i + 1] : '\0';
        if (line_comment) {
            if (c == '\n') {
                line_comment = false;
            } else {
                m[i] = ' ';
            }
            continue;
        }
        if (block_comment) {
            m[i] = ' ';
            if (c == '*' && next == '/') {
                m[i + 1] = ' ';
                ++i;
                block_comment = false;
            }
            continue;
        }
        if (in_string || in_char) {
            if (c == '\\' && i + 1 < src.size()) {
                m[i] = ' ';
                m[i + 1] = ' ';
                ++i;
                continue;
            }
            if ((in_string && c == '"') || (in_char && c == '\'')) {
                in_string = false;
                in_char = false;
                continue;
            }
            m[i] = ' ';
            continue;
        }
        if (c == '/' && next == '/') {
            line_comment = true;
            m[i] = ' ';
            m[i + 1] = ' ';
            ++i;
            continue;
        }
        if (c == '/' && next == '*') {
            block_comment = true;
            m[i] = ' ';
            m[i + 1] = ' ';
            ++i;
            continue;
        }
        if (c == '"') {
            in_string = true;
            continue;
        }
        if (c == '\'') {
            in_char = true;
            continue;
        }
    }
    return m;
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

/* First whole-word occurrence of `word` in `masked`, starting at `from`. */
size_t find_word(std::string_view masked, std::string_view word, size_t from = 0) {
    if (word.empty()) return std::string_view::npos;
    size_t pos = from;
    while ((pos = masked.find(word, pos)) != std::string_view::npos) {
        const bool left_ok = pos == 0 || !is_ident_char(masked[pos - 1]);
        const size_t end = pos + word.size();
        const bool right_ok = end >= masked.size() || !is_ident_char(masked[end]);
        if (left_ok && right_ok) return pos;
        pos = end;
    }
    return std::string_view::npos;
}

/* Range of the braces-delimited body that follows `symbol_pos`. */
bool find_symbol_body(std::string_view masked, size_t symbol_pos,
                      size_t& open_brace, size_t& close_brace) {
    const size_t open = masked.find('{', symbol_pos);
    if (open == std::string_view::npos) return false;
    int depth = 0;
    for (size_t i = open; i < masked.size(); ++i) {
        if (masked[i] == '{') ++depth;
        else if (masked[i] == '}') {
            if (--depth == 0) {
                open_brace = open;
                close_brace = i;
                return true;
            }
        }
    }
    return false;
}

/* True when `prefix` (masked source up to an opening brace) looks like the
 * header of a function rather than a control block. */
bool looks_like_function_open(std::string_view prefix) {
    const size_t open = prefix.rfind('(');
    if (open == std::string_view::npos) return false;
    size_t e = open;
    while (e > 0 && std::isspace(static_cast<unsigned char>(prefix[e - 1]))) --e;
    size_t b = e;
    while (b > 0 && is_ident_char(prefix[b - 1])) --b;
    const std::string_view word = prefix.substr(b, e - b);
    for (const char* ctl : {"if", "for", "while", "switch", "catch"}) {
        if (word == ctl) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Provable equivalence                                                */
/* ------------------------------------------------------------------ */

/* Value of a constant integer expression as written in a return statement:
 * the bool literals or an integer literal (optional u/l suffix). Anything whose
 * value is not manifestly constant is refused. */
bool const_int_value(const std::string& expr, long long& out) {
    std::string s = trim_copy(expr);
    if (s == "true") {
        out = 1;
        return true;
    }
    if (s == "false") {
        out = 0;
        return true;
    }
    while (!s.empty() &&
           (s.back() == 'u' || s.back() == 'U' || s.back() == 'l' || s.back() == 'L')) {
        s.pop_back();
    }
    if (s.empty()) return false;
    errno = 0;
    char* end = nullptr;
    const long long v = std::strtoll(s.c_str(), &end, 0);
    if (errno != 0 || end == s.c_str() || end == nullptr || *end != '\0') return false;
    out = v;
    return true;
}

/* The expression of the first `return` statement on `line`, without its
 * semicolon. Empty when the line carries none. */
std::string return_expression(const std::string& line) {
    const size_t rpos = line.find("return ");
    if (rpos == std::string::npos) return {};
    const size_t start = rpos + std::string("return ").size();
    const size_t semi = line.find(';', start);
    if (semi == std::string::npos) return trim_copy(line.substr(start));
    return trim_copy(line.substr(start, semi - start));
}

/* True when a brace prefix starts with a control keyword (`if (...)`,
 * `for (...)`, ...), which the one-line function heuristic can otherwise
 * mistake for a function header when the condition contains a call. */
bool is_control_block(std::string_view prefix) {
    size_t i = 0;
    while (i < prefix.size() && std::isspace(static_cast<unsigned char>(prefix[i]))) ++i;
    size_t j = i;
    while (j < prefix.size() && is_ident_char(prefix[j])) ++j;
    const std::string_view word = prefix.substr(i, j - i);
    for (const char* ctl : {"if", "for", "while", "switch", "catch", "else", "do", "try",
                            "case", "default"}) {
        if (word == ctl) return true;
    }
    return false;
}

/* Return-type word of the innermost function-like brace span containing
 * `line_index`: the identifier immediately before the function name in its
 * header (e.g. "bool" for `bool f(...) {`). Empty when no enclosing function
 * header can be parsed, which keeps every caller conservative. */
std::string enclosing_function_return_type(const std::vector<std::string>& lines,
                                           size_t line_index) {
    std::string src;
    for (const auto& l : lines) {
        src += l;
        src += '\n';
    }
    const std::string masked = mask_noncode(src);
    size_t target_start = 0;
    for (size_t i = 0; i < line_index && i < lines.size(); ++i) target_start += lines[i].size() + 1;
    const size_t target_end =
        target_start + (line_index < lines.size() ? lines[line_index].size() : 0);

    struct Open {
        size_t pos;
        bool   function;
    };
    std::vector<Open> stack;
    std::vector<std::pair<size_t, size_t>> spans; // function body (open, close)
    size_t line_start = 0;
    for (size_t i = 0; i < masked.size(); ++i) {
        if (masked[i] == '\n') {
            line_start = i + 1;
            continue;
        }
        if (masked[i] == '{') {
            const std::string_view prefix(masked.data() + line_start, i - line_start);
            /* A control block is never a function scope, whatever its
             * condition contains. */
            stack.push_back({i, looks_like_function_open(prefix) && !is_control_block(prefix)});
        } else if (masked[i] == '}' && !stack.empty()) {
            if (stack.back().function) spans.push_back({stack.back().pos, i});
            stack.pop_back();
        }
    }

    size_t best_open = std::string::npos;
    for (const auto& s : spans) {
        /* Interval overlap with the target LINE: a one-line function body
         * opens after the line start and must still contain its statements. */
        if (s.first < target_end && target_start < s.second &&
            (best_open == std::string::npos || s.first > best_open)) {
            best_open = s.first;
        }
    }
    if (best_open == std::string::npos) return {};

    size_t boundary = 0;
    for (const char c : {';', '}'}) {
        const size_t p = masked.rfind(c, best_open);
        if (p != std::string::npos && p + 1 > boundary) boundary = p + 1;
    }
    const std::string header = masked.substr(boundary, best_open - boundary);
    const size_t open_paren = header.rfind('(');

    /* Trailing return type (`auto f(...) -> T {`): read the word after the
     * last arrow when it follows the parameter list. */
    const size_t arrow = header.rfind("->");
    if (arrow != std::string::npos && (open_paren == std::string::npos || arrow > open_paren)) {
        size_t e = arrow + 2;
        while (e < header.size() && std::isspace(static_cast<unsigned char>(header[e]))) ++e;
        size_t b = e;
        while (e < header.size() && is_ident_char(header[e])) ++e;
        return header.substr(b, e - b);
    }

    if (open_paren == std::string::npos) return {};
    size_t name_end = open_paren;
    while (name_end > 0 && std::isspace(static_cast<unsigned char>(header[name_end - 1]))) {
        --name_end;
    }
    size_t name_begin = name_end;
    while (name_begin > 0 && is_ident_char(header[name_begin - 1])) --name_begin;
    /* No name before '(': a lambda introducer or an unparseable header. It is
     * opaque - never read through to an outer function. */
    if (name_begin == name_end) return {};
    size_t type_end = name_begin;
    while (type_end > 0 && std::isspace(static_cast<unsigned char>(header[type_end - 1]))) {
        --type_end;
    }
    size_t type_begin = type_end;
    while (type_begin > 0 && is_ident_char(header[type_begin - 1])) --type_begin;
    return header.substr(type_begin, type_end - type_begin);
}

/* A survivor is PROVEN_EQUIVALENT only when the receipt can carry an argument
 * that no input can tell it apart from the baseline. Currently proven:
 *   - a `return` mutation in a function whose return type is exactly `bool`,
 *     where both the original and the mutated expressions are constant integer
 *     expressions converting to the same bool ([conv.bool]: 0 is false, every
 *     other value is true). The converted prvalue is identical, so the
 *     observable result and every side effect are unchanged.
 * A corpus that merely failed to distinguish the mutant is NOT a proof and is
 * never accepted here. */
bool prove_equivalent(const std::vector<std::string>& lines, size_t line_index,
                      const LineMutation& m, std::string& proof) {
    if (m.kind != "return") return false;
    if (enclosing_function_return_type(lines, line_index) != "bool") return false;
    const std::string before_expr = return_expression(lines[line_index]);
    const std::string after_expr = return_expression(m.mutated_line);
    long long bv = 0;
    long long av = 0;
    if (!const_int_value(before_expr, bv) || !const_int_value(after_expr, av)) return false;
    if ((bv != 0) != (av != 0)) return false;
    proof = std::string("PROVEN_EQUIVALENT:bool-return:") + before_expr + "==" + after_expr +
            ":both-convert-to-" + (bv != 0 ? "true" : "false");
    return true;
}

/* Optimized-attribution pathology: under optimization gcov can attribute a
 * whole function body to the entry line and mark every other line '-'. Such a
 * line has no code attributed to it - it is not evidence of non-execution -
 * and a changed line inside such a function must not be read as unreachable or
 * produce an adjusted denominator of zero. Function spans come from brace
 * depth in the masked source; a span qualifies when it touches a target line
 * and its gcov rows are all '-' except the first attributed row. */
bool has_optimized_attribution(const std::vector<std::string>& lines,
                               const CoverageProbe& cov,
                               const std::unordered_set<int>& target_lines) {
    std::string src;
    for (const auto& l : lines) {
        src += l;
        src += '\n';
    }
    const std::string masked = mask_noncode(src);

    struct Span {
        int base_depth;
        int entry_line;
    };
    std::vector<Span> stack;
    bool optimized = false;

    auto close_span = [&](const Span& span, int end_line) {
        int rows = 0;
        int attributed = 0;
        int no_code = 0;
        bool first_row_attributed = false;
        bool touches_target = false;
        for (int ln = span.entry_line; ln <= end_line; ++ln) {
            if (target_lines.count(ln) != 0) touches_target = true;
            const bool att = cov.covered_lines.count(ln) != 0 ||
                             cov.executed_false_lines.count(ln) != 0;
            if (att) {
                if (rows == 0) first_row_attributed = true;
                ++rows;
                ++attributed;
            } else if (cov.no_code_lines.count(ln) != 0) {
                ++rows;
                ++no_code;
            }
        }
        if (touches_target && rows >= 3 && attributed == 1 && first_row_attributed &&
            no_code >= 2) {
            optimized = true;
        }
    };

    int depth = 0;
    size_t offset = 0;
    for (size_t i = 0; i < lines.size(); ++i) {
        const std::string_view mline(masked.data() + offset, lines[i].size());
        bool opened_on_line = false;
        for (size_t p = 0; p < mline.size(); ++p) {
            if (mline[p] == '{') {
                ++depth;
                if (!opened_on_line && looks_like_function_open(mline.substr(0, p))) {
                    stack.push_back({depth, static_cast<int>(i) + 1});
                    opened_on_line = true;
                }
            } else if (mline[p] == '}') {
                --depth;
                while (!stack.empty() && stack.back().base_depth > depth) {
                    close_span(stack.back(), static_cast<int>(i) + 1);
                    stack.pop_back();
                }
            }
        }
        offset += lines[i].size() + 1;
    }
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        close_span(*it, static_cast<int>(lines.size()));
    }
    return optimized;
}

struct PerturbedSource {
    bool        generated = false;
    std::string source;
    std::string evidence;
};

/* P1: boundary / sign flip of the first relational, arithmetic or signed
 * literal token inside the body. */
PerturbedSource perturb_boundary_or_sign(const std::string& src, size_t open, size_t close) {
    PerturbedSource out;
    const std::string masked = mask_noncode(src);
    const std::string_view body(masked.data() + open, close - open);

    struct Flip {
        const char* from;
        const char* to;
        const char* kind;
    };
    static const Flip kFlips[] = {
        {" <= ", " < ", "relational <="},
        {" >= ", " > ", "relational >="},
        {" < ", " <= ", "relational <"},
        {" > ", " >= ", "relational >"},
        {" == ", " != ", "relational =="},
        {" != ", " == ", "relational !="},
        {" + ", " - ", "arithmetic +"},
        {" - ", " + ", "arithmetic -"},
    };
    for (const auto& flip : kFlips) {
        size_t pos = body.find(flip.from);
        if (pos == std::string_view::npos) continue;
        out.source = src;
        out.source.replace(open + pos, std::string_view(flip.from).size(), flip.to);
        out.generated = out.source != src;
        out.evidence = std::string("P1:") + flip.kind;
        return out;
    }

    /* Fallback: strip the sign of the first negative numeric literal. */
    for (size_t i = open; i + 1 < close; ++i) {
        if (masked[i] == '-' && std::isdigit(static_cast<unsigned char>(masked[i + 1])) &&
            (i == 0 || (!is_ident_char(masked[i - 1]) && masked[i - 1] != '-' && masked[i - 1] != '>'))) {
            out.source = src;
            out.source.erase(i, 1);
            out.generated = true;
            out.evidence = "P1:sign-flip";
            return out;
        }
    }
    return out;
}

/* True when the text after `return` already denotes the type's default value,
 * so replacing it with one would be an equivalent mutant, not a measurement. */
bool is_default_return_expr(const std::string& expr) {
    const std::string s = trim_copy(expr);
    if (s.empty() || s == "{}" || s == "false" || s == "nullptr" || s == "NULL") return true;
    char* end = nullptr;
    const double value = std::strtod(s.c_str(), &end);
    return end != s.c_str() && end != nullptr && *end == '\0' && value == 0.0;
}

/* P2: short-circuit the body by hoisting its first return to the top, or
 * inject a default return when the body has none.  When the body already opens
 * with that return, hoisting it is a no-op equivalent mutant (it can never be
 * killed, so it drags the power estimate down without measuring the verifier);
 * the return is replaced by a default return instead. */
PerturbedSource perturb_early_return(const std::string& src, size_t open, size_t close,
                                     bool returns_void) {
    PerturbedSource out;
    const std::string masked = mask_noncode(src);
    const size_t ret = find_word(masked, "return", open + 1);
    std::string statement;
    size_t semi = std::string::npos;
    if (ret != std::string::npos && ret < close) {
        semi = masked.find(';', ret);
        if (semi != std::string::npos && semi < close) {
            statement = src.substr(ret, semi - ret + 1);
        }
    }
    if (statement.empty()) {
        statement = returns_void ? "return;" : "return {};";
        out.source = src;
        out.source.insert(open + 1, "\n    " + statement);
        out.generated = true;
        out.evidence = "P2:early-return:" + statement;
        return out;
    }

    /* Executable code between the opening brace and the return?  Comments and
     * string/char literals are masked to '\0' and are not code. */
    bool code_before = false;
    for (size_t i = open + 1; i < ret; ++i) {
        if (masked[i] != '\0' && !std::isspace(static_cast<unsigned char>(masked[i]))) {
            code_before = true;
            break;
        }
    }
    if (code_before) {
        out.source = src;
        out.source.insert(open + 1, "\n    " + statement);
        out.generated = true;
        out.evidence = "P2:early-return:" + statement;
        return out;
    }

    /* The body opens with its return.  A default return is a real
     * control-flow change; if the return already yields the default the
     * perturbation is not generated (typed NODATA downstream, never a fake
     * survivor counted against the verifier). */
    const std::string replacement = returns_void ? "return;" : "return {};";
    const std::string expr = statement.substr(
        std::string("return").size(), statement.size() - std::string("return").size() - 1);
    if (is_default_return_expr(expr)) return out;
    out.source = src;
    out.source.replace(ret, semi - ret + 1, replacement);
    out.generated = out.source != src;
    out.evidence = "P2:default-return:" + replacement;
    return out;
}

/* P3: tamper exactly one field/invariant - the first numeric literal, else a
 * boolean literal, else a logical operator. */
PerturbedSource perturb_single_field(const std::string& src, size_t open, size_t close) {
    PerturbedSource out;
    const std::string masked = mask_noncode(src);

    for (size_t i = open + 1; i < close; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(masked[i]))) continue;
        if (i > 0 && is_ident_char(masked[i - 1])) continue; // part of an identifier
        size_t end = i;
        while (end < close && std::isdigit(static_cast<unsigned char>(masked[end]))) ++end;
        const long long value = std::strtoll(src.substr(i, end - i).c_str(), nullptr, 10);
        out.source = src;
        out.source.replace(i, end - i, std::to_string(value + 1));
        out.generated = true;
        out.evidence = "P3:numeric-literal:" + std::to_string(value) + "->" + std::to_string(value + 1);
        return out;
    }

    for (const char* literal : {"true", "false"}) {
        const size_t pos = find_word(masked, literal, open + 1);
        if (pos != std::string::npos && pos < close) {
            out.source = src;
            const std::string replacement = std::string(literal) == "true" ? "false" : "true";
            out.source.replace(pos, std::string(literal).size(), replacement);
            out.generated = true;
            out.evidence = std::string("P3:boolean-literal:") + literal + "->" + replacement;
            return out;
        }
    }

    for (const char* op : {"&&", "||"}) {
        const size_t pos = masked.find(op, open + 1);
        if (pos != std::string::npos && pos < close) {
            out.source = src;
            out.source.replace(pos, 2, std::string(op) == "&&" ? "||" : "&&");
            out.generated = true;
            out.evidence = std::string("P3:logical-operator:") + op;
            return out;
        }
    }
    return out;
}

std::string calibration_preimage(const VerifierCalibrationResult& r) {
    std::string s = "cyber.u02.calibration.v1|";
    s += "target=" + r.target_file + "|";
    s += "symbol=" + r.target_symbol + "|";
    s += "mask=" + std::to_string(r.killed_mask) + "|";
    s += "power=" + std::to_string(std::bit_cast<uint64_t>(r.power_score)) + "|";
    s += "generic=" + std::to_string(r.generic_argv_rejected ? 1 : 0) + "|";
    s += "verdict=" + r.verdict;
    return s;
}

/* ------------------------------------------------------------------ */
/* Mull/LLVM-IR presence probe (CW_MULL_BINARY_PRESENT)                */
/* ------------------------------------------------------------------ */

bool is_executable_file(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) return false;
    return ::access(path.c_str(), X_OK) == 0;
}

/* Left-to-right PATH scan over fixed candidate names; the first executable
 * component wins, so the result depends only on PATH and the filesystem. Empty
 * PATH components are skipped (the cwd is never searched implicitly). */
std::string find_executable_on_path(const std::vector<std::string>& names) {
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr || *path_env == '\0') return {};
    const std::string path(path_env);
    size_t begin = 0;
    while (begin <= path.size()) {
        const size_t sep = path.find(':', begin);
        const std::string dir =
            path.substr(begin, sep == std::string::npos ? std::string::npos : sep - begin);
        if (!dir.empty()) {
            for (const auto& name : names) {
                const std::filesystem::path candidate = std::filesystem::path(dir) / name;
                if (is_executable_file(candidate)) return candidate.string();
            }
        }
        if (sep == std::string::npos) break;
        begin = sep + 1;
    }
    return {};
}

std::string first_line_capped(std::string text, size_t cap = 200) {
    const size_t nl = text.find('\n');
    if (nl != std::string::npos) text.resize(nl);
    text = trim_copy(text);
    if (text.size() > cap) text.resize(cap);
    return text;
}

/* Best-effort `--version` line. `timeout` bounds a hung binary; when it is not
 * installed the command fails and the version stays "unknown" - the resolved
 * path is already evidence of presence.
 */
std::string probe_binary_version(const std::string& binary) {
    int rc = 0;
    const std::string out = run_capture("timeout 5 " + shell_quote(binary) + " --version", rc);
    (void)rc;
    std::string line = first_line_capped(out);
    return line.empty() ? std::string("unknown") : line;
}

std::string file_sha256(const std::string& path, bool& readable) {
    std::ifstream ifs(path, std::ios::binary);
    readable = ifs.is_open();
    if (!readable) return {};
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return cyber::core::sha256_hex(ss.str());
}

/* ------------------------------------------------------------------ */
/* LLVM-IR mutation helpers                                            */
/* ------------------------------------------------------------------ */

/* Logical inverse of an integer comparison predicate. Empty for an unknown
 * predicate: an unparsed instruction is never mutated by guess. */
std::string swap_icmp_predicate(std::string_view pred) {
    static const std::pair<const char*, const char*> kMap[] = {
        {"eq", "ne"},   {"ne", "eq"},   {"sgt", "sle"}, {"sle", "sgt"},
        {"sge", "slt"}, {"slt", "sge"}, {"ugt", "ule"}, {"ule", "ugt"},
        {"uge", "ult"}, {"ult", "uge"},
    };
    for (const auto& [from, to] : kMap) {
        if (pred == from) return to;
    }
    return {};
}

/* Logical inverse of a floating comparison predicate (ordered <-> its
 * unordered complement, so NaN behaviour flips too). */
std::string swap_fcmp_predicate(std::string_view pred) {
    static const std::pair<const char*, const char*> kMap[] = {
        {"false", "true"}, {"true", "false"}, {"oeq", "une"}, {"une", "oeq"},
        {"ogt", "ule"},   {"ule", "ogt"},   {"oge", "ult"}, {"ult", "oge"},
        {"olt", "uge"},   {"uge", "olt"},   {"ole", "ugt"}, {"ugt", "ole"},
        {"one", "ueq"},   {"ueq", "one"},   {"ord", "uno"}, {"uno", "ord"},
    };
    for (const auto& [from, to] : kMap) {
        if (pred == from) return to;
    }
    return {};
}

/* Same-signature replacement for an arithmetic/bitwise binary operator. The
 * operand and result types are unchanged, so the mutant is always well typed.
 * Empty means "not a mutated operator". */
std::string swap_binary_op(std::string_view op) {
    static const std::pair<const char*, const char*> kMap[] = {
        {"add", "sub"},   {"sub", "add"},   {"mul", "add"},   {"sdiv", "mul"},
        {"udiv", "mul"},  {"srem", "mul"},  {"urem", "mul"},  {"and", "or"},
        {"or", "and"},    {"xor", "or"},    {"shl", "lshr"},  {"lshr", "shl"},
        {"ashr", "shl"},  {"fadd", "fsub"}, {"fsub", "fadd"}, {"fmul", "fadd"},
        {"fdiv", "fmul"},
    };
    for (const auto& [from, to] : kMap) {
        if (op == from) return to;
    }
    return {};
}

/* `define ... @name(` -> "name". "?" when the header cannot be parsed, which
 * keeps the mutation attributed to an honest unknown rather than to the
 * previous function.
 */
std::string defined_function_name(const std::string& header) {
    const size_t at = header.find('@');
    if (at == std::string::npos) return "?";
    size_t end = at + 1;
    while (end < header.size()) {
        const char c = header[end];
        if (!(std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '.' ||
              c == '$' || c == '-')) {
            break;
        }
        ++end;
    }
    return header.substr(at + 1, end - at - 1);
}

/* Replace the [begin, end) byte range of `line`. */
std::string replace_range(const std::string& line, size_t begin, size_t end,
                          std::string_view replacement) {
    std::string out = line;
    out.replace(begin, end - begin, replacement);
    return out;
}

/* The line `line_number` (1-based) of `text` replaced by `replacement`.
 * Empty when the line does not exist. */
std::string replace_ir_line(std::string_view text, int line_number,
                            std::string_view replacement) {
    size_t start = 0;
    int current = 1;
    while (current < line_number) {
        const size_t nl = text.find('\n', start);
        if (nl == std::string_view::npos) return {};
        start = nl + 1;
        ++current;
    }
    const size_t end = text.find('\n', start);
    std::string out(text.substr(0, start));
    out += replacement;
    if (end != std::string_view::npos) out += text.substr(end);
    return out;
}

/* Canonical preimage of one IR-mutation report. Every judged mutant
 * contributes its line, kind, classification and both line hashes, so a
 * changed mutation or verdict can never keep an old receipt. */
std::string ir_mutation_preimage(const IrMutationGateReport& r) {
    std::string s = "cyber.ir_mutation.v1|";
    s += "verdict=" + r.verdict + "|";
    s += "source_sha256=" + r.source_sha256 + "|";
    s += "ir_sha256=" + r.ir_sha256 + "|";
    s += "generated=" + std::to_string(r.generated_mutants) + "|";
    s += "total=" + std::to_string(r.total_mutants) + "|";
    s += "valid=" + std::to_string(r.valid_mutants) + "|";
    s += "compiled=" + std::to_string(r.compiled_mutants) + "|";
    s += "killed=" + std::to_string(r.killed_mutants) + "|";
    s += "survived=" + std::to_string(r.survived_mutants) + "|";
    s += "kill_rate_bits=" + std::to_string(std::bit_cast<uint64_t>(r.kill_rate));
    for (const auto& m : r.mutants) {
        s += "|m:" + std::to_string(m.mutant_id) + ":" + std::to_string(m.line_number) + ":" +
             m.kind + ":" + m.classification + ":" +
             cyber::core::sha256_hex(m.before).substr(0, 16) + ":" +
             cyber::core::sha256_hex(m.after).substr(0, 16);
    }
    return s;
}

/* Environment variable or PATH resolution for one LLVM tool. An explicit
 * path is authoritative even when unusable (no PATH fallback). */
std::string resolve_llvm_tool(std::string_view explicit_path, std::string_view env_name,
                              const char* tool_name) {
    if (!explicit_path.empty()) return std::string(explicit_path);
    const char* env = std::getenv(std::string(env_name).c_str());
    if (env != nullptr && *env != '\0') return std::string(env);
    return find_executable_on_path({tool_name});
}

} // namespace

/* Exact one-sided Clopper-Pearson lower bound for an adjusted mutation rate,
 * i.e. `killed` successes among `reachable` viable mutants at `confidence`.
 * It is the p solving P(Bin(reachable, p) >= killed) == 1 - confidence:
 *   killed == 0          -> 0
 *   killed == reachable  -> (1-confidence)^(1/reachable)
 *   otherwise            -> Beta^-1(1-confidence; killed, reachable-killed+1)
 * Degenerate input (reachable <= 0, killed > reachable, bad confidence) is 0.
 * The point estimate is the bar for F02; this bound is what a TOST waiver
 * consumes, so it is exposed here next to the counts that produced it. */
double adjusted_kill_rate_cp_lower_bound(int killed, int reachable, double confidence) {
    if (reachable <= 0 || killed < 0 || killed > reachable) return 0.0;
    if (killed == 0) return 0.0;
    /* A one-sided (1 - alpha) lower bound is the lower end of the two-sided
     * interval at confidence 1 - 2*alpha, which is what the shared exact
     * Clopper-Pearson interval computes. */
    const double two_sided = 1.0 - 2.0 * (1.0 - confidence);
    const cyber::stats::Interval ci = cyber::stats::clopper_pearson(
        static_cast<uint64_t>(killed), static_cast<uint64_t>(reachable), two_sided);
    return ci.valid ? ci.lo : 0.0;
}

/* The F02 0.85 bar on the adjusted rate. The epsilon only absorbs the binary
 * representation of an exact ratio such as 17/20 == 0.85; 0.849 is refused. */
bool mutation_rate_meets_bar(double adjusted_rate, double min_kill_rate) {
    return adjusted_rate + 1e-12 >= min_kill_rate;
}

MutationGateReport run_diff_scoped_mutation_gate(const MutationGateConfig& cfg) {
    MutationGateReport report;

    // Strict producer_plane != judge_plane check (CW_PRODUCER_EQ_JUDGE)
    if (cfg.producer_plane.empty() || cfg.judge_plane.empty() ||
        cfg.producer_plane == cfg.judge_plane) {
        report.passed = false;
        report.verdict = "RED:SELF_GRADING";
        return report;
    }

    /* Without a test command every mutant survives by construction. Report
     * that as typed NODATA instead of a fake 0% kill rate. */
    if (cfg.test_cmd_template.empty()) {
        report.passed = false;
        report.verdict = "NODATA:no-test-command";
        return report;
    }

    // Read target source file
    std::ifstream ifs(cfg.source_file);
    if (!ifs.is_open()) {
        /* Unreadable is absence of data, never "the diff had no mutants". */
        report.passed = false;
        report.verdict = "NODATA:source-unreadable:" + cfg.source_file;
        return report;
    }
    std::vector<std::string> lines;
    std::string ln;
    while (std::getline(ifs, ln)) {
        lines.push_back(ln);
    }

    std::unordered_set<int> target_lines(cfg.changed_lines.begin(), cfg.changed_lines.end());
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(cfg.work_dir, ec);
    if (std::getenv("CYBER_MUT_DEBUG") != nullptr) {
        std::fprintf(stderr, "[mut] scope_lines=%zu file_lines=%zu compile_tpl=%s test_tpl=%s\n",
                     target_lines.size(), lines.size(), cfg.compile_cmd_template.c_str(),
                     cfg.test_cmd_template.c_str());
    }

    /* Baseline line coverage of the changed lines. Measured once, before any
     * mutant is built; a mutant is only excluded when its line was never
     * executed by the oracle. */
    CoverageProbe coverage;
    if (cfg.measure_coverage) {
        coverage = measure_changed_line_coverage(cfg, (fs::path(cfg.work_dir) / "coverage").string());
    } else {
        coverage.status = "NODATA:coverage-unmeasurable:disabled";
    }
    /* Classify the changed lines against the gcov rows. A '-' row is no-code
     * (excluded from BOTH covered and unreachable); only #####/=====/a numeric
     * 0 is evidence of non-execution; a changed line absent from the file is a
     * typed NODATA, never silently unreachable. */
    std::vector<int> coverage_missing_lines;
    int no_code_changed_lines = 0;
    bool optimized_attribution = false;
    if (coverage.measured) {
        for (int ln : target_lines) {
            if (coverage.covered_lines.count(ln) != 0) continue;
            if (coverage.executed_false_lines.count(ln) != 0) continue;
            if (coverage.no_code_lines.count(ln) != 0) {
                ++no_code_changed_lines;
                continue;
            }
            coverage_missing_lines.push_back(ln);
        }
        std::sort(coverage_missing_lines.begin(), coverage_missing_lines.end());
        optimized_attribution = has_optimized_attribution(lines, coverage, target_lines);
    }
    report.coverage_status = coverage.status;
    if (coverage.measured) {
        if (optimized_attribution) {
            report.coverage_status = "NODATA:coverage-optimized";
        } else if (!coverage_missing_lines.empty()) {
            std::string joined;
            for (int ln : coverage_missing_lines) {
                if (!joined.empty()) joined += ",";
                joined += std::to_string(ln);
            }
            report.coverage_status = "NODATA:coverage-line-missing:lines=" + joined;
        } else if (no_code_changed_lines > 0) {
            report.coverage_status = "OK:no-code-lines=" + std::to_string(no_code_changed_lines);
        }
    }
    if (std::getenv("CYBER_MUT_DEBUG") != nullptr) {
        std::fprintf(stderr,
                     "[mut] coverage=%s covered_lines=%zu executed_false=%zu no_code=%zu "
                     "no_code_changed=%d missing_changed=%zu optimized=%d\n",
                     report.coverage_status.c_str(), coverage.covered_lines.size(),
                     coverage.executed_false_lines.size(), coverage.no_code_lines.size(),
                     no_code_changed_lines, coverage_missing_lines.size(),
                     optimized_attribution ? 1 : 0);
    }

    /* Baseline binary for equivalent-mutant comparison: the instrumented
     * baseline when coverage was measured, else a plain baseline built lazily
     * only when a corpus was supplied. */
    std::string corpus_baseline = coverage.measured ? coverage.baseline_bin : std::string{};
    if (!coverage.measured && !cfg.corpus_inputs.empty() && !cfg.compile_cmd_template.empty()) {
        fs::path plain_bin = fs::path(cfg.work_dir) / "baseline.bin";
        std::string cc = replace_all(cfg.compile_cmd_template, "{SRC}", cfg.source_file);
        cc = replace_all(cc, "{BIN}", plain_bin.string());
        cc += " >/dev/null 2>&1";
        if (run_shell_cmd(cc) == 0) corpus_baseline = plain_bin.string();
    }

    int next_id = 1;
    for (size_t i = 0; i < lines.size(); ++i) {
        const int lineno = static_cast<int>(i) + 1;
        if (!target_lines.empty() && target_lines.find(lineno) == target_lines.end()) {
            continue;
        }
        ++report.scope_lines;
        /* Reachability is a property of the line, decided by the baseline
         * oracle's coverage before any mutant of it is judged. With no coverage
         * measurement every line is treated as reachable (legacy behaviour),
         * and the report says so through coverage_status. */
        const bool line_covered =
            coverage.measured && coverage.covered_lines.count(lineno) != 0;
        const bool line_executed_false =
            coverage.measured && coverage.executed_false_lines.count(lineno) != 0;
        const bool line_no_code =
            coverage.measured && coverage.no_code_lines.count(lineno) != 0;
        const bool line_missing = coverage.measured && !line_covered &&
                                  !line_executed_false && !line_no_code;
        const bool line_reachable = !coverage.measured || line_covered;

        auto muts = generate_line_mutations(lines[i]);
        if (!muts.empty()) ++report.mutable_lines;
        for (const auto& m : muts) {
            MutantResult mr;
            /* Ids are assigned in (source line, generator order) order, so the
             * same source always yields the same id for the same mutant even
             * when changed_lines is passed in a different order. */
            mr.mutant_id = next_id++;
            mr.line_number = lineno;
            mr.mutation_kind = m.kind;
            mr.before_line = lines[i];
            mr.after_line = m.mutated_line;
            mr.line_covered = line_covered;

            fs::path mut_src = fs::path(cfg.work_dir) / ("mutant_" + std::to_string(mr.mutant_id) + ".cpp");
            fs::path mut_bin = fs::path(cfg.work_dir) / ("mutant_" + std::to_string(mr.mutant_id) + ".bin");

            {
                std::ofstream ofs(mut_src);
                for (size_t k = 0; k < lines.size(); ++k) {
                    ofs << (k == i ? m.mutated_line : lines[k]) << '\n';
                }
            }

            std::string compile_cmd = replace_all(cfg.compile_cmd_template, "{SRC}", mut_src.string());
            compile_cmd = replace_all(compile_cmd, "{BIN}", mut_bin.string());
            compile_cmd += " >/dev/null 2>&1";

            int crc = run_shell_cmd(compile_cmd);
            if (std::getenv("CYBER_MUT_DEBUG") != nullptr) {
                const std::string op = mutation_operator(mr.before_line, mr.after_line);
                std::fprintf(stderr,
                             "[mut] line=%d kind=%s compile_rc=%d op=\"%s\" src=\"%s\"\n"
                             "  before: %s\n  after : %s\n",
                             mr.line_number, mr.mutation_kind.c_str(), crc, op.c_str(),
                             debug_line_text(mr.before_line).c_str(),
                             debug_line_text(mr.before_line).c_str(),
                             debug_line_text(mr.after_line).c_str());
            }
            if (line_missing) {
                /* The gcov file has no row for this changed line: the coverage
                 * oracle said nothing about it. Never silently unreachable. */
                if (crc == 0) {
                    mr.compiled = true;
                    ++report.compiled_mutants;
                }
                mr.classification = "COVERAGE_MISSING";
                mr.evidence = "NODATA:coverage-line-missing";
                ++report.excluded_mutants;
            } else if (line_no_code) {
                /* '-' row: no code attributed to the line. Excluded from BOTH
                 * the covered and the unreachable set, never judged. */
                if (crc == 0) {
                    mr.compiled = true;
                    ++report.compiled_mutants;
                }
                mr.classification = "NO_CODE";
                mr.evidence = "NODATA:no-code-attributed";
                ++report.excluded_mutants;
            } else if (!line_reachable) {
                /* Compile is still attempted so the RAW denominator
                 * (killed / compiled) stays comparable, but the mutant is
                 * never tested and never judged: a failure there cannot be
                 * evidence of a kill. It is excluded from the adjusted rate. */
                if (crc == 0) {
                    mr.compiled = true;
                    ++report.compiled_mutants;
                }
                mr.classification = "UNREACHABLE";
                mr.evidence = "NODATA:line-not-covered";
                ++report.unreachable_mutants;
                ++report.excluded_mutants;
            } else if (crc == 0) {
                mr.compiled = true;
                ++report.compiled_mutants;

                std::string test_cmd = replace_all(cfg.test_cmd_template, "{BIN}", mut_bin.string());
                test_cmd += " >/dev/null 2>&1";
                int trc = run_shell_cmd(test_cmd);
                if (trc != 0) {
                    mr.killed = true;
                    mr.classification = "KILLED";
                    mr.evidence = "test-failed";
                    ++report.killed_mutants;
                } else {
                    ++report.survived_mutants;
                    EquivVerdict eq = check_equivalent(cfg, corpus_baseline, mut_bin.string());
                    std::string proof;
                    if (prove_equivalent(lines, i, m, proof)) {
                        /* Provably equivalent: not evidence against the
                         * oracle. It leaves the adjusted denominator with its
                         * proof recorded - never silently counted as killed,
                         * never left in as an unkillable survivor. */
                        mr.proven_equivalent = true;
                        mr.classification = "PROVEN_EQUIVALENT";
                        mr.evidence = proof;
                        ++report.proven_equivalent_mutants;
                        ++report.excluded_mutants;
                    } else {
                        ++report.survived_covered_mutants;
                        mr.suspected_equivalent = eq.suspected;
                        mr.classification = eq.suspected ? "SUSPECTED_EQUIVALENT" : "SURVIVED_COVERED";
                        mr.evidence = eq.evidence;
                        if (eq.suspected) ++report.suspected_equivalent_mutants;
                    }
                }
                if (std::getenv("CYBER_MUT_DEBUG") != nullptr) {
                    const std::string op = mutation_operator(mr.before_line, mr.after_line);
                    std::fprintf(stderr,
                                 "[mut] line=%d kind=%s test_rc=%d killed=%d class=%s "
                                 "evidence=%s op=\"%s\" src=\"%s\"\n"
                                 "  before: %s\n  after : %s\n",
                                 mr.line_number, mr.mutation_kind.c_str(), trc,
                                 mr.killed ? 1 : 0, mr.classification.c_str(),
                                 mr.evidence.c_str(), op.c_str(),
                                 debug_line_text(mr.before_line).c_str(),
                                 debug_line_text(mr.before_line).c_str(),
                                 debug_line_text(mr.after_line).c_str());
                }
            } else {
                mr.classification = "NOT_COMPILED";
                mr.evidence = "NODATA:compile-failed:rc=" + std::to_string(crc);
            }

            fs::remove(mut_src, ec);
            fs::remove(mut_bin, ec);
            report.mutants.push_back(std::move(mr));
        }
    }

    report.total_mutants = static_cast<int>(report.mutants.size());
    if (std::getenv("CYBER_MUT_DEBUG") != nullptr) {
        std::fprintf(stderr, "[mut] total=%d compiled=%d killed=%d survived=%d covered_surv=%d "
                             "unreachable=%d suspected_eq=%d proven_eq=%d\n",
                     report.total_mutants, report.compiled_mutants, report.killed_mutants,
                     report.survived_mutants, report.survived_covered_mutants,
                     report.unreachable_mutants, report.suspected_equivalent_mutants,
                     report.proven_equivalent_mutants);
    }
    if (report.compiled_mutants == 0) {
        report.passed = false;
        /* Both cases stay RED - neither is a pass - but they have different
         * causes: a scope with no mutable line is a non-substantive diff and
         * belongs to the change, while generated-but-uncompilable mutants are a
         * verifier/build problem. */
        report.verdict = report.total_mutants == 0
                             ? "RED:NO_MUTANTS:no-mutable-lines"
                             : "RED:NO_MUTANTS:no-compiled-mutants";
        return report;
    }

    /* Raw rate is always reported. The pass bar applies to the adjusted rate,
     * whose denominator drops unreachable mutants and mutants proven
     * equivalent (a suspicion is never enough to drop one). */
    report.kill_rate = static_cast<double>(report.killed_mutants) /
                       static_cast<double>(report.compiled_mutants);
    const int adjusted_denominator = report.killed_mutants + report.survived_covered_mutants;
    report.adjusted_kill_rate =
        adjusted_denominator > 0
            ? static_cast<double>(report.killed_mutants) / static_cast<double>(adjusted_denominator)
            : 0.0;

    if (adjusted_denominator == 0) {
        report.passed = false;
        if (coverage.measured && optimized_attribution) {
            report.verdict = "NODATA:coverage-optimized";
        } else if (!coverage_missing_lines.empty()) {
            report.verdict = "NODATA:coverage-line-missing";
        } else if (no_code_changed_lines > 0 && report.unreachable_mutants == 0) {
            report.verdict = "NODATA:no-code-attributed";
        } else if (report.proven_equivalent_mutants > 0) {
            /* Nothing killed and every survivor is provably equivalent: the
             * oracle was never measured, so this is absence of evidence. */
            report.verdict = "NODATA:no-viable-mutants";
        } else {
            report.verdict = "NODATA:no-covered-mutants";
        }
    } else if (!mutation_rate_meets_bar(report.adjusted_kill_rate, cfg.min_kill_rate)) {
        report.passed = false;
        report.verdict = "RED:MUTATION_BELOW_85PCT";
    } else {
        report.passed = true;
        report.verdict = "GREEN";
    }
    return report;
}

/* Preserve the exact candidate the P5 gate judged (and its baseline) for
 * post-mortem, under <root>/pipeline_cycle_mut/<run_id>/. The run id is the
 * digest of (symbol, candidate, baseline), so re-running the same gate is
 * idempotent and never grows the tree without bound.
 *
 * Safety: every text is screened by the existing secret scanner; a copy with
 * hits is written redacted (the original bytes never reach disk) and both
 * digests are recorded. Sources above the cap are refused with a typed
 * manifest status rather than truncated (a truncated copy would be a lie).
 * Returns the directory when a manifest was written, empty otherwise. */
std::string preserve_mutation_candidate(const MutationGateConfig& cfg,
                                        const MutationGateReport& report,
                                        std::string_view target_symbol,
                                        std::string_view candidate_source,
                                        std::string_view baseline_source,
                                        const std::string& destination_root) {
    namespace fs = std::filesystem;
    const std::string root = destination_root.empty() ? cfg.work_dir : destination_root;
    if (root.empty()) return {};

    /* One-line, secret-free rendering of a scalar manifest field. */
    auto field = [](std::string_view value) {
        std::string s = cyber::fortress::redact_secrets(value);
        for (char& c : s) {
            if (c == '\n' || c == '\r') c = ' ';
        }
        return s;
    };

    const std::string cand_sha = cyber::core::sha256_hex(candidate_source);
    const std::string base_sha = cyber::core::sha256_hex(baseline_source);
    const std::string run_id =
        cyber::core::sha256_hex(field(target_symbol) + "|" + cand_sha + "|" + base_sha)
            .substr(0, 16);
    const fs::path dir = fs::path(root) / "pipeline_cycle_mut" / run_id;
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return {};

    const cyber::fortress::SecretScanReport cand_scan =
        cyber::fortress::scan_secrets(candidate_source);
    const cyber::fortress::SecretScanReport base_scan =
        cyber::fortress::scan_secrets(baseline_source);

    constexpr size_t kMaxPreservedSourceBytes = 1u << 20; // 1 MiB
    std::string status = "PRESERVED";
    std::string cand_written_sha;
    std::string base_written_sha;
    if (candidate_source.size() > kMaxPreservedSourceBytes ||
        baseline_source.size() > kMaxPreservedSourceBytes) {
        status = "NODATA:source-exceeds-cap";
    } else {
        const std::string cand_text = cand_scan.hits == 0
                                          ? std::string(candidate_source)
                                          : cyber::fortress::redact_secrets(candidate_source);
        const std::string base_text = base_scan.hits == 0
                                          ? std::string(baseline_source)
                                          : cyber::fortress::redact_secrets(baseline_source);
        cand_written_sha = cyber::core::sha256_hex(cand_text);
        base_written_sha = cyber::core::sha256_hex(base_text);
        if (!write_whole_file(dir / "candidate.cpp", cand_text) ||
            !write_whole_file(dir / "baseline.cpp", base_text)) {
            status = "NODATA:write-failed";
        }
    }

    std::vector<int> survivor_lines;
    for (const auto& m : report.mutants) {
        if (m.killed || !m.compiled) continue;
        if (m.classification == "SURVIVED_COVERED" ||
            m.classification == "SUSPECTED_EQUIVALENT") {
            survivor_lines.push_back(m.line_number);
        }
    }
    std::sort(survivor_lines.begin(), survivor_lines.end());
    survivor_lines.erase(std::unique(survivor_lines.begin(), survivor_lines.end()),
                         survivor_lines.end());

    std::ostringstream manifest;
    manifest << "format=cyber.pipeline_cycle_mut.v1\n"
             << "mutation_engine=" << kSourceLevelMutator << "\n"
             << "run_id=" << run_id << "\n"
             << "target_symbol=" << field(target_symbol) << "\n"
             << "source_file=" << field(cfg.source_file) << "\n"
             << "verdict=" << field(report.verdict) << "\n"
             << "adjusted_kill_rate=" << std::to_string(report.adjusted_kill_rate) << "\n"
             << "killed=" << report.killed_mutants << "\n"
             << "survived_covered=" << report.survived_covered_mutants << "\n"
             << "suspected_equivalent=" << report.suspected_equivalent_mutants << "\n"
             << "proven_equivalent=" << report.proven_equivalent_mutants << "\n"
             << "candidate_sha256=" << cand_sha << "\n"
             << "baseline_sha256=" << base_sha << "\n"
             << "candidate_bytes=" << candidate_source.size() << "\n"
             << "baseline_bytes=" << baseline_source.size() << "\n"
             << "candidate_secret_hits=" << cand_scan.hits << "\n"
             << "baseline_secret_hits=" << base_scan.hits << "\n";
    if (!cand_written_sha.empty()) {
        manifest << "candidate_preserved_sha256=" << cand_written_sha << "\n"
                 << "baseline_preserved_sha256=" << base_written_sha << "\n";
    }
    for (const int ln : survivor_lines) manifest << "survivor_line=" << ln << "\n";
    manifest << "status=" << status << "\n";

    if (!write_whole_file(dir / "manifest.txt", cyber::fortress::redact_secrets(manifest.str()))) {
        return {};
    }
    return dir.string();
}

/* ------------------------------------------------------------------ */
/* U02 "Verifier of the Verifier" calibration + argv smokescreen check */
/* ------------------------------------------------------------------ */

bool is_generic_test_argv(std::string_view test_cmd) {
    const std::string cmd = trim_copy(std::string(test_cmd));
    if (cmd.empty()) return true;

    std::vector<std::string> tokens;
    std::string current;
    for (char c : cmd) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == ';' || c == '|' || c == '&' ||
            c == '(' || c == ')') {
            if (!current.empty()) {
                tokens.push_back(current);
                current.clear();
            }
        } else {
            current.push_back(c);
        }
    }
    if (!current.empty()) tokens.push_back(current);

    auto strip_quotes = [](std::string t) {
        while (!t.empty() && (t.front() == '"' || t.front() == '\'')) t.erase(t.begin());
        while (!t.empty() && (t.back() == '"' || t.back() == '\'')) t.pop_back();
        return t;
    };

    /* Flags that only parse/collect/list, never execute the built artifact. */
    static const char* const kGenericFlags[] = {
        "-fsyntax-only", "--version", "--collect-only", "--collect",
        "--dry-run", "--list-tests", "--list", "py_compile", "--py-compile",
        "doctor", "--doctor",
        "--help", "-h",  /* never executes the built artifact */
    };
    for (const auto& raw : tokens) {
        const std::string tok = strip_quotes(raw);
        for (const char* flag : kGenericFlags) {
            if (tok == flag) return true;
        }
    }

    /* No-op commands are generic only as the executed command itself. */
    if (!tokens.empty()) {
        const std::string first = strip_quotes(tokens.front());
        const std::string base = std::filesystem::path(first).filename().string();
        if (base == "true" || base == "echo" || first == ":") return true;
    }

    /* A prebuilt test binary (or a self-check probe) that never runs the
     * {BIN} built from the candidate mutation is a smokescreen. */
    if (cmd.find("{BIN}") == std::string::npos && !tokens.empty()) {
        const std::string first = strip_quotes(tokens.front());
        if (first.find("build/test_") != std::string::npos) return true;
        if (first.find("/cyber") != std::string::npos && cmd.find("self-check") != std::string::npos) {
            return true;
        }
    }
    return false;
}

VerifierCalibrationResult calibrate_verifier(const std::filesystem::path& scratch_root,
                                             std::string_view target_file,
                                             std::string_view target_symbol,
                                             std::string_view compile_cmd_tpl,
                                             std::string_view test_cmd_tpl) {
    VerifierCalibrationResult result;
    result.target_file = std::string(target_file);
    result.target_symbol = std::string(target_symbol);

    auto finish = [&result]() {
        int killed = 0;
        for (int bit = 0; bit < 3; ++bit) {
            if ((result.killed_mask & static_cast<uint8_t>(1u << bit)) != 0) ++killed;
        }
        result.power_score = static_cast<double>(killed) / 3.0;
        result.receipt_sha256 = cyber::core::sha256_hex(calibration_preimage(result));
        return result;
    };

    if (is_generic_test_argv(test_cmd_tpl)) {
        result.generic_argv_rejected = true;
        result.verdict = "RED:CW_TEST_NOT_PRIMARY";
        return finish();
    }
    if (compile_cmd_tpl.empty() || test_cmd_tpl.empty()) {
        result.verdict = "NODATA:missing-oracle-command";
        return finish();
    }

    const std::string source = read_whole_file(target_file);
    if (source.empty()) {
        result.verdict = "NODATA:target-unreadable";
        return finish();
    }
    const std::string masked = mask_noncode(source);
    const size_t symbol_pos = find_word(masked, target_symbol);
    size_t open = 0, close = 0;
    if (symbol_pos == std::string::npos ||
        !find_symbol_body(masked, symbol_pos, open, close)) {
        result.verdict = "NODATA:symbol-body-not-found";
        return finish();
    }

    /* Return type: the last `void` word before the symbol in its declaration. */
    const size_t boundary = masked.rfind(';', symbol_pos);
    const size_t brace_boundary = masked.rfind('}', symbol_pos);
    const size_t decl_start =
        (boundary == std::string::npos ? 0 : boundary + 1);
    const size_t decl_begin =
        (brace_boundary != std::string::npos && brace_boundary > decl_start)
            ? brace_boundary + 1
            : decl_start;
    bool returns_void = false;
    for (size_t p = decl_begin; p < symbol_pos;) {
        const size_t found = find_word(masked, "void", p);
        if (found == std::string::npos || found >= symbol_pos) break;
        returns_void = true;
        p = found + 4;
    }

    std::error_code ec;
    std::filesystem::create_directories(scratch_root, ec);
    if (ec) {
        result.verdict = "NODATA:scratch-unusable";
        return finish();
    }

    std::string tag;
    for (char c : target_symbol) tag.push_back(is_ident_char(c) ? c : '_');
    if (tag.empty()) tag = "target";

    /* Compiles `src_text` in scratch and runs the oracle on it.  Returns the
     * compile rc; test_rc receives the oracle rc (-1 when not run). */
    auto compile_and_run = [&](std::string_view src_text, const std::string& suffix,
                               int& test_rc) -> int {
        const std::filesystem::path src_path =
            std::filesystem::path(scratch_root) / ("u02_" + tag + "_" + suffix + ".cpp");
        const std::filesystem::path bin_path =
            std::filesystem::path(scratch_root) / ("u02_" + tag + "_" + suffix + ".bin");
        test_rc = -1;
        if (!write_whole_file(src_path, src_text)) return -1;
        std::string compile_cmd = replace_all(std::string(compile_cmd_tpl), "{SRC}",
                                              src_path.string());
        compile_cmd = replace_all(compile_cmd, "{BIN}", bin_path.string());
        const int compile_rc = run_shell_cmd(compile_cmd + " >/dev/null 2>&1");
        if (compile_rc != 0) return compile_rc;
        std::string test_cmd = replace_all(std::string(test_cmd_tpl), "{BIN}",
                                           bin_path.string());
        test_rc = run_shell_cmd(test_cmd + " >/dev/null 2>&1");
        return 0;
    };

    /* The clean baseline must pass, otherwise a permanently failing oracle
     * would "kill" every perturbation and fake a perfect power score. */
    int baseline_test_rc = -1;
    if (compile_and_run(source, "baseline", baseline_test_rc) != 0) {
        result.verdict = "NODATA:baseline-compile-failed";
        return finish();
    }
    if (baseline_test_rc != 0) {
        result.verdict = "RED:baseline-fails";
        return finish();
    }

    const std::array<PerturbedSource, 3> perturbed = {
        perturb_boundary_or_sign(source, open, close),
        perturb_early_return(source, open, close, returns_void),
        perturb_single_field(source, open, close),
    };

    uint8_t killed_mask = 0;
    int generated = 0;
    int compiled = 0;
    for (size_t i = 0; i < perturbed.size(); ++i) {
        result.perturbation_evidence[i] = perturbed[i].evidence;
        if (!perturbed[i].generated) continue;
        ++generated;
        int test_rc = -1;
        if (compile_and_run(perturbed[i].source, "p" + std::to_string(i + 1), test_rc) != 0) {
            result.perturbation_evidence[i] += ":compile-failed";
            continue;
        }
        ++compiled;
        if (test_rc != 0) {
            killed_mask |= static_cast<uint8_t>(1u << i);
        }
    }
    result.killed_mask = killed_mask;

    /* Absence is typed: a perturbation the mutator could not generate, or one
     * that did not compile, produced no outcome to judge. The power score is
     * still killed/3 (never inflated over a smaller denominator), but the
     * verdict is NODATA - blaming the measurement, not the verifier - and it
     * can never be CALIBRATED. */
    if (generated < static_cast<int>(perturbed.size())) {
        result.verdict = "NODATA:insufficient-perturbations:" +
                         std::to_string(generated) + "/" +
                         std::to_string(perturbed.size());
        return finish();
    }
    if (compiled < generated) {
        result.verdict = "NODATA:perturbation-compile-failed:" +
                         std::to_string(compiled) + "/" + std::to_string(generated);
        return finish();
    }

    int killed = 0;
    for (int bit = 0; bit < 3; ++bit) {
        if ((killed_mask & static_cast<uint8_t>(1u << bit)) != 0) ++killed;
    }
    /* 2/3 == 0.6667 is below the 0.67 floor: only a full 3/3 is calibrated. */
    result.verdict = (static_cast<double>(killed) / 3.0 + 1e-12 < kVerifierPowerFloor)
                         ? "RED:weak-verifier"
                         : "CALIBRATED";
    return finish();
}

bool verify_verifier_calibration(const VerifierCalibrationResult& result) {
    if (result.killed_mask > 0x7) return false;
    int killed = 0;
    for (int bit = 0; bit < 3; ++bit) {
        if ((result.killed_mask & static_cast<uint8_t>(1u << bit)) != 0) ++killed;
    }
    const double expected_power = static_cast<double>(killed) / 3.0;
    if (result.power_score < expected_power - 1e-12 ||
        result.power_score > expected_power + 1e-12) {
        return false;
    }
    if (result.generic_argv_rejected != (result.verdict == "RED:CW_TEST_NOT_PRIMARY")) {
        return false;
    }
    return cyber::core::sha256_hex(calibration_preimage(result)) == result.receipt_sha256;
}

MullProbeResult probe_mull_binary(std::string_view explicit_mull_path,
                                  std::string_view explicit_llvm_lit_path) {
    MullProbeResult result;

    /* An explicit path (argument or its env variable) is authoritative: when
     * it is set the PATH is NOT consulted, so a broken explicit path can never
     * be masked by some other binary later on PATH. */
    const auto resolve = [](std::string_view explicit_path, std::string_view env_name,
                            const std::vector<std::string>& names) -> std::string {
        if (!explicit_path.empty()) return std::string(explicit_path);
        const char* env = std::getenv(std::string(env_name).c_str());
        if (env != nullptr && *env != '\0') return std::string(env);
        return find_executable_on_path(names);
    };

    const std::string mull = resolve(explicit_mull_path, kMullBinaryEnv, {"mull", "mull-runner"});
    const std::string lit  = resolve(explicit_llvm_lit_path, kLlvmLitEnv, {"llvm-lit"});
    if (!lit.empty() && is_executable_file(lit)) result.llvm_lit_path = lit;

    if (mull.empty()) {
        result.status = std::string(kMullNotInstalled);
        return result;
    }
    if (!is_executable_file(mull)) {
        result.status = std::string(kMullNotInstalled);
        /* Only an explicit path/env can be non-executable here: PATH entries
         * are already filtered by is_executable_file(). */
        result.detail = "explicit-path-not-executable";
        return result;
    }

    result.found       = true;
    result.binary_path = mull;
    result.version     = probe_binary_version(mull);
    bool readable      = false;
    result.binary_sha256 = file_sha256(mull, readable);
    if (!readable) result.detail = "binary-unreadable";
    result.status = "OK:mull-binary-present";
    return result;
}

/* ------------------------------------------------------------------ */
/* LLVM-IR semantic mutation engine                                    */
/* ------------------------------------------------------------------ */

std::vector<IrMutation> generate_ir_mutations(std::string_view ir_text) {
    std::vector<IrMutation> out;
    int next_id = 1;
    int line_number = 0;
    size_t line_start = 0;
    bool in_function = false;
    std::string function;

    while (line_start <= ir_text.size()) {
        const size_t nl = ir_text.find('\n', line_start);
        const std::string line(ir_text.substr(
            line_start,
            nl == std::string_view::npos ? std::string_view::npos : nl - line_start));
        ++line_number;
        const std::string trimmed = trim_copy(line);

        if (!in_function) {
            if (trimmed.rfind("define ", 0) == 0) {
                in_function = true;
                function = defined_function_name(trimmed);
            }
        } else if (trimmed == "}") {
            in_function = false;
            function.clear();
        } else if (!trimmed.empty()) {
            auto push = [&](std::string mutated, std::string kind, std::string evidence) {
                if (mutated == line) return;
                IrMutation m;
                m.id = next_id++;
                m.line_number = line_number;
                m.kind = std::move(kind);
                m.function = function;
                m.before = line;
                m.after = std::move(mutated);
                m.evidence = std::move(evidence);
                out.push_back(std::move(m));
            };

            const size_t eq = line.find(" = ");
            if (eq != std::string::npos) {
                size_t op_begin = eq + 3;
                while (op_begin < line.size() && line[op_begin] == ' ') ++op_begin;
                size_t op_end = op_begin;
                while (op_end < line.size() && !std::isspace(static_cast<unsigned char>(line[op_end]))) {
                    ++op_end;
                }
                const std::string op = line.substr(op_begin, op_end - op_begin);
                if (op == "icmp" || op == "fcmp") {
                    size_t pred_begin = op_end;
                    while (pred_begin < line.size() &&
                           std::isspace(static_cast<unsigned char>(line[pred_begin]))) {
                        ++pred_begin;
                    }
                    size_t pred_end = pred_begin;
                    while (pred_end < line.size() &&
                           !std::isspace(static_cast<unsigned char>(line[pred_end]))) {
                        ++pred_end;
                    }
                    const std::string pred = line.substr(pred_begin, pred_end - pred_begin);
                    const std::string swapped = op == "icmp" ? swap_icmp_predicate(pred)
                                                             : swap_fcmp_predicate(pred);
                    if (!swapped.empty() && swapped != pred) {
                        push(replace_range(line, pred_begin, pred_end, swapped),
                             op + "-predicate", pred + " -> " + swapped);
                    }
                } else {
                    const std::string swapped = swap_binary_op(op);
                    if (!swapped.empty()) {
                        push(replace_range(line, op_begin, op_end, swapped), "binary-op",
                             op + " -> " + swapped);
                    }
                }
            } else if (trimmed.rfind("br i1 ", 0) == 0) {
                /* Exchange the two successors: the branch decision is negated
                 * without touching its condition. Metadata after the second
                 * label is left alone by refusing the line. */
                const size_t first = line.find(", label ");
                const size_t second =
                    first == std::string::npos ? std::string::npos : line.find(", label ", first + 1);
                if (second != std::string::npos) {
                    const size_t first_comma = line.find(',', first + 2);
                    if (first_comma != std::string::npos) {
                        const std::string l1 =
                            trim_copy(line.substr(first + 2, first_comma - (first + 2)));
                        const std::string l2 = trim_copy(line.substr(second + 2));
                        if (!l1.empty() && !l2.empty() && l2.find('!') == std::string::npos) {
                            push(line.substr(0, first) + ", " + l2 + ", " + l1, "branch-swap",
                                 l1 + " <-> " + l2);
                        }
                    }
                }
            } else if (trimmed.rfind("ret i", 0) == 0) {
                const size_t type_begin = line.find('i');
                size_t type_end = type_begin;
                while (type_end < line.size() &&
                       !std::isspace(static_cast<unsigned char>(line[type_end]))) {
                    ++type_end;
                }
                const std::string type = line.substr(type_begin, type_end - type_begin);
                const std::string operand = trim_copy(line.substr(type_end));
                if (!operand.empty() && operand != "0" && operand.rfind("undef", 0) != 0 &&
                    operand.rfind("poison", 0) != 0) {
                    push(line.substr(0, type_end) + " 0", "return-zero",
                         "ret " + type + " " + operand + " -> 0");
                }
            }
        }

        if (nl == std::string_view::npos) break;
        line_start = nl + 1;
    }
    return out;
}

IrToolchain probe_ir_toolchain(std::string_view explicit_clang_path,
                               std::string_view explicit_opt_path,
                               std::string_view explicit_llc_path) {
    IrToolchain r;
    r.clang_path = resolve_llvm_tool(explicit_clang_path, kClangBinaryEnv, "clang");
    r.opt_path   = resolve_llvm_tool(explicit_opt_path, kOptBinaryEnv, "opt");
    r.llc_path   = resolve_llvm_tool(explicit_llc_path, kLlcBinaryEnv, "llc");

    std::string missing;
    auto require = [&missing](const std::string& path, const char* name) {
        if (!path.empty() && is_executable_file(path)) return true;
        if (!missing.empty()) missing += ",";
        missing += name;
        return false;
    };
    const bool have_clang = require(r.clang_path, "clang");
    const bool have_opt   = require(r.opt_path, "opt");
    const bool have_llc   = require(r.llc_path, "llc");
    if (!(have_clang && have_opt && have_llc)) {
        r.status = std::string(kLlvmToolsNotInstalled) + ":missing=" + missing;
        return r;
    }

    r.available = true;
    r.status = "OK:llvm-toolchain";
    r.clang_version = first_line_capped(probe_binary_version(r.clang_path));
    return r;
}

IrMutationGateReport run_ir_mutation_gate(const IrMutationGateConfig& cfg) {
    namespace fs = std::filesystem;
    IrMutationGateReport report;

    /* Same producer != judge law as the source-level gate. */
    if (cfg.producer_plane.empty() || cfg.judge_plane.empty() ||
        cfg.producer_plane == cfg.judge_plane) {
        report.verdict = "RED:SELF_GRADING";
        return report;
    }
    if (cfg.test_cmd_template.empty()) {
        report.verdict = "NODATA:no-test-command";
        return report;
    }

    const IrToolchain tc = probe_ir_toolchain(cfg.clang_path, cfg.opt_path, cfg.llc_path);
    report.toolchain_status = tc.status;
    if (!tc.available) {
        /* Typed absence: no IR is produced, no mutant is invented and the
         * source-level mutator is never passed off as IR mutation. */
        report.verdict = tc.status;
        return report;
    }

    if (cfg.source_file.empty()) {
        report.verdict = "NODATA:source-unreadable:empty-path";
        return report;
    }
    std::error_code ec;
    fs::create_directories(cfg.work_dir, ec);
    if (ec) {
        report.verdict = "NODATA:workdir-unusable";
        return report;
    }

    std::error_code abs_ec;
    const fs::path work = fs::absolute(cfg.work_dir, abs_ec);
    if (abs_ec) {
        report.verdict = "NODATA:workdir-unusable";
        return report;
    }
    const fs::path abs_source = fs::absolute(cfg.source_file, abs_ec);
    if (abs_ec) {
        report.verdict = "NODATA:source-unreadable:path";
        return report;
    }
    const fs::path baseline_ll = work / "baseline.ll";
    const std::string clang = shell_quote(tc.clang_path);
    const std::string opt   = shell_quote(tc.opt_path);
    const std::string llc   = shell_quote(tc.llc_path);
    const std::string flags = cfg.compile_flags;

    /* Path-hermetic IR: compile from the fixture's own directory with its
     * basename, so `ModuleID`/`source_filename` carry only the name and the
     * IR hash depends on the source content, never on the scratch path.
     * (Relative -I entries in compile_flags therefore resolve against the
     * fixture directory; pass absolute include paths for out-of-tree
     * headers.) */
    const int gen_rc = run_shell_cmd_in(
        abs_source.parent_path().string(),
        clang + " -S -emit-llvm " + flags + " " +
            shell_quote(abs_source.filename().string()) + " -o " +
            shell_quote(baseline_ll.string()) + " >/dev/null 2>&1");
    if (gen_rc != 0) {
        report.verdict = "NODATA:ir-generation-failed:rc=" + std::to_string(gen_rc);
        return report;
    }
    const std::string source_text = read_whole_file(abs_source);
    report.source_sha256 = cyber::core::sha256_hex(source_text);
    const std::string ir_text = read_whole_file(baseline_ll);
    if (ir_text.empty()) {
        report.verdict = "NODATA:ir-empty";
        return report;
    }
    report.ir_sha256 = cyber::core::sha256_hex(ir_text);

    /* Oracle object (optional: the fixture may carry its own main). */
    fs::path oracle_obj;
    if (!cfg.oracle_file.empty()) {
        oracle_obj = work / "oracle.o";
        const int orc = run_shell_cmd(clang + " " + flags + " -c " +
                                      shell_quote(cfg.oracle_file) + " -o " +
                                      shell_quote(oracle_obj.string()) + " >/dev/null 2>&1");
        if (orc != 0) {
            report.verdict = "NODATA:oracle-compile-failed:rc=" + std::to_string(orc);
            return report;
        }
    }

    /* Baseline: the unmutated IR must build and the oracle must PASS. A
     * permanently failing oracle would "kill" every mutant. */
    const fs::path baseline_o = work / "baseline.o";
    const fs::path baseline_bin = work / "baseline.bin";
    int rc = run_shell_cmd(llc + " -filetype=obj " + shell_quote(baseline_ll.string()) +
                           " -o " + shell_quote(baseline_o.string()) + " >/dev/null 2>&1");
    if (rc != 0) {
        report.verdict = "NODATA:baseline-codegen-failed:rc=" + std::to_string(rc);
        return report;
    }
    std::string link = clang + " " + shell_quote(baseline_o.string());
    if (!oracle_obj.empty()) link += " " + shell_quote(oracle_obj.string());
    link += " -o " + shell_quote(baseline_bin.string()) + " >/dev/null 2>&1";
    rc = run_shell_cmd(link);
    if (rc != 0) {
        report.verdict = "NODATA:baseline-link-failed:rc=" + std::to_string(rc);
        return report;
    }
    {
        std::string test_cmd = replace_all(cfg.test_cmd_template, "{BIN}",
                                           baseline_bin.string());
        test_cmd += " >/dev/null 2>&1";
        const int trc = run_shell_cmd(test_cmd);
        if (trc != 0) {
            report.verdict = "RED:baseline-oracle-fails:rc=" + std::to_string(trc);
            return report;
        }
    }

    std::vector<IrMutation> mutations = generate_ir_mutations(ir_text);
    report.generated_mutants = static_cast<int>(mutations.size());
    if (mutations.empty()) {
        report.verdict = "RED:NO_MUTANTS:no-mutable-ir";
        return report;
    }
    if (cfg.max_mutants > 0 && mutations.size() > static_cast<size_t>(cfg.max_mutants)) {
        mutations.resize(static_cast<size_t>(cfg.max_mutants));
    }
    report.total_mutants = static_cast<int>(mutations.size());

    const bool have_timeout = !find_executable_on_path({"timeout"}).empty();
    for (const IrMutation& m : mutations) {
        IrMutantResult mr;
        mr.mutant_id = m.id;
        mr.line_number = m.line_number;
        mr.kind = m.kind;
        mr.function = m.function;
        mr.before = m.before;
        mr.after = m.after;
        mr.evidence = m.evidence;

        const fs::path mut_ll = work / ("mutant_" + std::to_string(m.id) + ".ll");
        const fs::path mut_o = work / ("mutant_" + std::to_string(m.id) + ".o");
        const fs::path mut_bin = work / ("mutant_" + std::to_string(m.id) + ".bin");
        const std::string mutated_text = replace_ir_line(ir_text, m.line_number, m.after);
        if (mutated_text.empty() || !write_whole_file(mut_ll, mutated_text)) {
            mr.classification = "NOT_COMPILED";
            mr.evidence = "NODATA:mutant-write-failed";
            report.mutants.push_back(std::move(mr));
            continue;
        }

        const int vrc = run_shell_cmd(opt + " -passes=verify -disable-output " +
                                      shell_quote(mut_ll.string()) + " >/dev/null 2>&1");
        if (vrc != 0) {
            mr.classification = "IR_INVALID";
            mr.evidence = "opt-verify-failed:rc=" + std::to_string(vrc);
        } else {
            mr.ir_valid = true;
            ++report.valid_mutants;
            const int lrc = run_shell_cmd(llc + " -filetype=obj " + shell_quote(mut_ll.string()) +
                                          " -o " + shell_quote(mut_o.string()) +
                                          " >/dev/null 2>&1");
            if (lrc != 0) {
                mr.classification = "NOT_COMPILED";
                mr.evidence = "llc-failed:rc=" + std::to_string(lrc);
            } else {
                std::string mlink = clang + " " + shell_quote(mut_o.string());
                if (!oracle_obj.empty()) mlink += " " + shell_quote(oracle_obj.string());
                mlink += " -o " + shell_quote(mut_bin.string()) + " >/dev/null 2>&1";
                const int mrc = run_shell_cmd(mlink);
                if (mrc != 0) {
                    mr.classification = "NOT_COMPILED";
                    mr.evidence = "link-failed:rc=" + std::to_string(mrc);
                } else {
                    mr.compiled = true;
                    ++report.compiled_mutants;
                    std::string test_cmd =
                        replace_all(cfg.test_cmd_template, "{BIN}", mut_bin.string());
                    if (have_timeout && cfg.test_timeout_seconds > 0) {
                        test_cmd = "timeout " + std::to_string(cfg.test_timeout_seconds) + " " +
                                   test_cmd;
                    }
                    test_cmd += " >/dev/null 2>&1";
                    const int trc = run_shell_cmd(test_cmd);
                    if (trc != 0) {
                        mr.killed = true;
                        mr.classification = "KILLED";
                        mr.evidence += ":oracle-rc=" + std::to_string(trc);
                        ++report.killed_mutants;
                    } else {
                        mr.classification = "SURVIVED";
                        ++report.survived_mutants;
                    }
                }
            }
        }

        fs::remove(mut_ll, ec);
        fs::remove(mut_o, ec);
        fs::remove(mut_bin, ec);
        report.mutants.push_back(std::move(mr));
    }

    const int viable = report.killed_mutants + report.survived_mutants;
    if (report.compiled_mutants == 0) {
        report.verdict = "RED:NO_MUTANTS:no-compiled-mutants";
    } else if (viable == 0) {
        report.verdict = "NODATA:no-viable-mutants";
    } else {
        report.kill_rate = static_cast<double>(report.killed_mutants) /
                           static_cast<double>(viable);
        if (!mutation_rate_meets_bar(report.kill_rate, cfg.min_kill_rate)) {
            report.verdict = "RED:MUTATION_BELOW_85PCT";
        } else {
            report.passed = true;
            report.verdict = "GREEN";
        }
    }
    report.receipt_sha256 = cyber::core::sha256_hex(ir_mutation_preimage(report));
    return report;
}

MullAdapterPlan plan_mull_mutation(const MullAdapterConfig& cfg) {
    MullAdapterPlan plan;
    const MullProbeResult probe = probe_mull_binary(cfg.mull_path);
    if (!probe.found) {
        /* Fail closed: no Mull on this host is typed absence, and the argv is
         * empty so nothing can mistake the plan for a runnable command. */
        plan.status = std::string(kMullNotInstalled);
        plan.detail = probe.detail;
        return plan;
    }
    plan.available    = true;
    plan.status       = "OK:mull-plan";
    plan.binary_path  = probe.binary_path;
    plan.version      = probe.version;
    plan.binary_sha256 = probe.binary_sha256;
    plan.detail       = "plan-only:not-an-execution-receipt";

    plan.argv.push_back(probe.binary_path);
    if (!cfg.report_dir.empty()) plan.argv.push_back("--report-dir=" + cfg.report_dir);
    if (!cfg.mutators.empty()) plan.argv.push_back("--mutators=" + cfg.mutators);
    plan.argv.push_back(cfg.test_binary);
    return plan;
}

} // namespace cyber::metrology
