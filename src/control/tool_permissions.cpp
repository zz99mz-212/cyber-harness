#include "cyber/tool_permissions.hpp"

#include "cyber/core.hpp"
#include "cyber/safe_fs.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

void append_len(std::string& out, std::string_view s) {
    out += std::to_string(s.size());
    out += ':';
    out.append(s.data(), s.size());
}

std::string lower_ascii(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string_view trim(std::string_view s) {
    auto is_ws = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!s.empty() && is_ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_ws(s.back())) s.remove_suffix(1);
    return s;
}

/* Shell-style glob: '*' matches any run (including empty). */
bool glob_match(std::string_view pat, std::string_view text) {
    std::size_t p = 0, t = 0;
    std::size_t star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pat.size() && pat[p] == text[t]) {
            ++p;
            ++t;
        } else if (p < pat.size() && pat[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

/* Exact > prefix/other glob > catch-all. */
int specificity(std::string_view tool) {
    if (tool == "*") return 1;
    if (tool.find('*') == std::string_view::npos) return 3;
    return 2;
}

bool target_within(const ToolRule& rule, const std::string& target) {
    if (rule.path_roots.empty()) return true;
    if (target.empty()) return false;
    for (const auto& root : rule.path_roots) {
        if (root.empty()) continue;
        if (cyber::safefs::path_within(root, target)) return true;
    }
    return false;
}

std::string rule_sha(const ToolRule& rule) {
    return cyber::core::sha256_hex(permission_rule_signing_message(rule));
}

/* =========================================================================
 * Deterministic shell lexer + classifier (Plan 30, L3.1)
 *
 * The conductor hands the policy a shell command as one string. This lexer
 * decodes it the way /bin/sh would - single/double quotes, backslash escapes,
 * line continuation, $'...' ANSI-C quoting, simple expansions, command
 * substitution and redirections - and the classifier below refuses the
 * irreversible shapes BY NAME. It never executes anything; the only
 * filesystem access is the lexical containment check in safefs::path_within.
 *
 * Refusal is a hard Deny, not an Ask: no rule and no approval hook can turn
 * one of these back on. The declared limit: an expansion the lexer cannot
 * resolve from the process environment is kept as an opaque marker and a
 * write target containing one is refused (never guessed as safe).
 * ========================================================================= */

constexpr int  kMaxSubstDepth = 8;
constexpr char kUnresolved    = '\x01';
/* Quoted whitespace: field splitting must not split it. */
constexpr char kLiteralSpace  = '\x02';

void append_quoted(std::string& out, std::string_view text) {
    for (const char c : text) {
        out.push_back(c == ' ' || c == '\t' || c == '\n' || c == '\r' ? kLiteralSpace : c);
    }
}

struct ShellToken {
    enum class Kind : uint8_t { Word, Operator };
    Kind        kind = Kind::Word;
    std::string text;
};

bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

std::string shell_basename(std::string_view token) {
    const auto slash = token.find_last_of('/');
    return std::string(slash == std::string_view::npos ? token : token.substr(slash + 1));
}

/* Index of the `cc` matching the `oc` at `open`, honouring quotes/escapes. */
std::size_t find_matching(std::string_view s, std::size_t open, char oc, char cc) {
    int  depth = 0;
    char quote = '\0';
    for (std::size_t i = open; i < s.size(); ++i) {
        const char c = s[i];
        if (quote != '\0') {
            if (c == '\\' && quote == '"' && i + 1 < s.size()) {
                ++i;
            } else if (c == quote) {
                quote = '\0';
            }
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            continue;
        }
        if (c == '\\') {
            ++i;
            continue;
        }
        if (c == oc) {
            ++depth;
        } else if (c == cc && --depth == 0) {
            return i;
        }
    }
    return std::string_view::npos;
}

/* $'...' body -> bytes. Unknown escapes are kept verbatim (never dropped). */
void decode_ansi_c(std::string_view body, std::string& out) {
    for (std::size_t i = 0; i < body.size(); ++i) {
        const char c = body[i];
        if (c != '\\' || i + 1 >= body.size()) {
            out.push_back(c);
            continue;
        }
        const char n = body[++i];
        switch (n) {
            case 'n':  out.push_back('\n'); break;
            case 't':  out.push_back('\t'); break;
            case 'r':  out.push_back('\r'); break;
            case 'a':  out.push_back('\a'); break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'v':  out.push_back('\v'); break;
            case '\\': out.push_back('\\'); break;
            case '\'': out.push_back('\''); break;
            case '"':  out.push_back('"'); break;
            case 'x': {
                int value = 0;
                int digits = 0;
                while (digits < 2 && i + 1 < body.size() &&
                       std::isxdigit(static_cast<unsigned char>(body[i + 1])) != 0) {
                    const char h = body[++i];
                    value = value * 16 +
                            (h <= '9' ? h - '0'
                                      : std::tolower(static_cast<unsigned char>(h)) - 'a' + 10);
                    ++digits;
                }
                out.push_back(static_cast<char>(value));
                break;
            }
            default:
                if (n >= '0' && n <= '7') {
                    int value = n - '0';
                    int digits = 1;
                    while (digits < 3 && i + 1 < body.size() && body[i + 1] >= '0' &&
                           body[i + 1] <= '7') {
                        value = value * 8 + (body[++i] - '0');
                        ++digits;
                    }
                    out.push_back(static_cast<char>(value));
                } else {
                    out.push_back('\\');
                    out.push_back(n);
                }
        }
    }
}

/* Resolves $NAME/${NAME} against the process environment. `resolved` is false
 * for anything positional/special or unset - the caller keeps a marker. */
std::string expand_shell_var(std::string_view name, bool* resolved) {
    *resolved = false;
    if (name.empty()) return {};
    if (name == "IFS") { /* the field separator: one space is enough to split */
        *resolved = true;
        return " ";
    }
    if (all_digits(name) || name == "?" || name == "$" || name == "!" || name == "#" ||
        name == "*" || name == "@" || name == "-") {
        return {};
    }
    if (name.find_first_of(":-=+?%#/") != std::string_view::npos) {
        return {}; /* ${VAR:-default} and friends: not statically resolvable */
    }
    const std::string key(name);
    if (const char* value = std::getenv(key.c_str())) {
        *resolved = true;
        return value;
    }
    return {};
}

void lex_shell(std::string_view cmd, std::vector<ShellToken>& out, int depth);

/* One simple command (a pipeline segment / list element). */
struct ShellCommand {
    std::vector<std::string>                         argv;
    std::vector<std::pair<std::string, std::string>>  writes; /* redirect op, target */
    std::vector<std::string>                         reads;
};

void lex_shell(std::string_view cmd, std::vector<ShellToken>& out, int depth) {
    std::string cur;
    bool        have = false;
    const auto  flush = [&] {
        if (!have) return;
        /* Field splitting: real whitespace - literal or produced by an
         * expansion - separates words. Quoted whitespace was stored as
         * kLiteralSpace so it stays inside its word. An unresolved expansion
         * stays as a marker inside its word so a downstream check can refuse
         * instead of guess. */
        std::string word;
        for (const char ch : cur) {
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                if (!word.empty()) {
                    out.push_back({ShellToken::Kind::Word, std::move(word)});
                    word.clear();
                }
            } else if (ch == kLiteralSpace) {
                word.push_back(' ');
            } else {
                word.push_back(ch);
            }
        }
        if (!word.empty()) out.push_back({ShellToken::Kind::Word, std::move(word)});
        cur.clear();
        have = false;
    };

    std::size_t i = 0;
    while (i < cmd.size()) {
        const char c = cmd[i];
        if (c == ' ' || c == '\t' || c == '\r') {
            flush();
            ++i;
            continue;
        }
        if (c == '\n') {
            flush();
            out.push_back({ShellToken::Kind::Operator, ";"});
            ++i;
            continue;
        }
        if (c == '#' && !have) {
            while (i < cmd.size() && cmd[i] != '\n') ++i;
            continue;
        }
        if (c == '\\') {
            if (i + 1 < cmd.size()) {
                if (cmd[i + 1] != '\n') { /* line continuation joins, drops */
                    append_quoted(cur, std::string_view(&cmd[i + 1], 1));
                    have = true;
                }
                i += 2;
            } else {
                ++i;
            }
            continue;
        }
        if (c == '\'') {
            const std::size_t end  = cmd.find('\'', i + 1);
            const std::size_t stop = end == std::string_view::npos ? cmd.size() : end;
            append_quoted(cur, cmd.substr(i + 1, stop - i - 1));
            have = true;
            i = end == std::string_view::npos ? cmd.size() : end + 1;
            continue;
        }
        if (c == '"') {
            ++i;
            while (i < cmd.size() && cmd[i] != '"') {
                if (cmd[i] == '\\' && i + 1 < cmd.size() &&
                    (cmd[i + 1] == '$' || cmd[i + 1] == '`' || cmd[i + 1] == '"' ||
                     cmd[i + 1] == '\\' || cmd[i + 1] == '\n')) {
                    if (cmd[i + 1] != '\n') {
                        append_quoted(cur, std::string_view(&cmd[i + 1], 1));
                    }
                    i += 2;
                } else {
                    append_quoted(cur, std::string_view(&cmd[i], 1));
                    ++i;
                }
            }
            if (i < cmd.size()) ++i;
            have = true;
            continue;
        }
        if (c == '$') {
            if (i + 1 < cmd.size() && cmd[i + 1] == '(') {
                const std::size_t close = find_matching(cmd, i + 1, '(', ')');
                const std::size_t end   = close == std::string_view::npos ? cmd.size() : close;
                flush();
                /* The substitution's body is its own command list: separate
                 * it so it cannot merge into the surrounding simple command. */
                out.push_back({ShellToken::Kind::Operator, ";"});
                if (depth < kMaxSubstDepth) {
                    lex_shell(cmd.substr(i + 2, end - i - 2), out, depth + 1);
                }
                out.push_back({ShellToken::Kind::Operator, ";"});
                i = close == std::string_view::npos ? cmd.size() : close + 1;
                continue;
            }
            if (i + 1 < cmd.size() && cmd[i + 1] == '\'') {
                std::size_t j = i + 2;
                std::string body;
                while (j < cmd.size() && cmd[j] != '\'') {
                    if (cmd[j] == '\\' && j + 1 < cmd.size()) {
                        body.push_back(cmd[j]);
                        body.push_back(cmd[j + 1]);
                        j += 2;
                    } else {
                        body.push_back(cmd[j++]);
                    }
                }
                std::string decoded;
                decode_ansi_c(body, decoded);
                append_quoted(cur, decoded);
                have = true;
                i = j < cmd.size() ? j + 1 : j;
                continue;
            }
            std::string_view name;
            std::size_t      next = i + 1;
            if (next < cmd.size() && cmd[next] == '{') {
                const std::size_t close = cmd.find('}', next + 1);
                const std::size_t end   = close == std::string_view::npos ? cmd.size() : close;
                name = cmd.substr(next + 1, end - next - 1);
                next = close == std::string_view::npos ? cmd.size() : close + 1;
            } else {
                std::size_t j = next;
                while (j < cmd.size() && (std::isalnum(static_cast<unsigned char>(cmd[j])) != 0 ||
                                          cmd[j] == '_')) {
                    ++j;
                }
                name = cmd.substr(next, j - next);
                next = j;
            }
            bool resolved = false;
            const std::string value = expand_shell_var(name, &resolved);
            if (resolved) {
                cur += value;
            } else {
                cur.push_back(kUnresolved);
            }
            have = true;
            i = next;
            continue;
        }
        if (c == '`') {
            const std::size_t end = cmd.find('`', i + 1);
            const std::size_t stop = end == std::string_view::npos ? cmd.size() : end;
            flush();
            out.push_back({ShellToken::Kind::Operator, ";"});
            if (depth < kMaxSubstDepth) {
                lex_shell(cmd.substr(i + 1, stop - i - 1), out, depth + 1);
            }
            out.push_back({ShellToken::Kind::Operator, ";"});
            i = end == std::string_view::npos ? cmd.size() : end + 1;
            continue;
        }
        if (c == '<' || c == '>') {
            std::string op;
            if (have && all_digits(cur)) {
                op = cur;
                cur.clear();
                have = false;
            } else {
                flush();
            }
            op.push_back(c);
            ++i;
            while (i < cmd.size() &&
                   (cmd[i] == '>' || cmd[i] == '<' || cmd[i] == '|' ||
                    (cmd[i] == '&' && op.back() != '&'))) {
                op.push_back(cmd[i]);
                ++i;
                if (op.size() >= 4) break;
            }
            out.push_back({ShellToken::Kind::Operator, op});
            continue;
        }
        if (c == '&') {
            flush();
            if (i + 1 < cmd.size() && cmd[i + 1] == '>') {
                std::string op = "&>";
                i += 2;
                if (i < cmd.size() && cmd[i] == '>') {
                    op += '>';
                    ++i;
                }
                out.push_back({ShellToken::Kind::Operator, op});
            } else if (i + 1 < cmd.size() && cmd[i + 1] == '&') {
                out.push_back({ShellToken::Kind::Operator, "&&"});
                i += 2;
            } else {
                out.push_back({ShellToken::Kind::Operator, "&"});
                ++i;
            }
            continue;
        }
        if (c == '|') {
            flush();
            if (i + 1 < cmd.size() && cmd[i + 1] == '|') {
                out.push_back({ShellToken::Kind::Operator, "||"});
                i += 2;
            } else {
                out.push_back({ShellToken::Kind::Operator, "|"});
                ++i;
            }
            continue;
        }
        if (c == ';') {
            flush();
            if (i + 1 < cmd.size() && cmd[i + 1] == ';') {
                out.push_back({ShellToken::Kind::Operator, ";;"});
                i += 2;
            } else {
                out.push_back({ShellToken::Kind::Operator, ";"});
                ++i;
            }
            continue;
        }
        if (c == '(' || c == ')') {
            flush();
            out.push_back({ShellToken::Kind::Operator, std::string(1, c)});
            ++i;
            continue;
        }
        cur.push_back(c);
        have = true;
        ++i;
    }
    flush();
}

std::vector<ShellCommand> split_shell_commands(const std::vector<ShellToken>& tokens) {
    std::vector<ShellCommand> out;
    ShellCommand              cur;
    std::string               pending_op;
    bool                      pending_write = false;
    bool                      pending_read  = false;
    const auto                finish = [&] {
        if (!cur.argv.empty() || !cur.writes.empty() || !cur.reads.empty()) {
            out.push_back(std::move(cur));
        }
        cur = ShellCommand{};
    };
    for (const ShellToken& t : tokens) {
        if (t.kind == ShellToken::Kind::Word) {
            if (pending_write || pending_read) {
                const bool fd_dup = !pending_op.empty() && pending_op.back() == '&' &&
                                    (all_digits(t.text) || t.text == "-");
                if (pending_write) {
                    if (!fd_dup && t.text != "-") cur.writes.emplace_back(pending_op, t.text);
                } else {
                    cur.reads.push_back(t.text);
                }
                pending_write = false;
                pending_read  = false;
                pending_op.clear();
                continue;
            }
            cur.argv.push_back(t.text);
            continue;
        }
        const std::string& op = t.text;
        if (op.find('>') != std::string::npos || op.find('<') != std::string::npos) {
            pending_op    = op;
            pending_write = op.find('>') != std::string::npos;
            pending_read  = !pending_write;
            continue;
        }
        finish();
    }
    finish();
    return out;
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool is_assignment(std::string_view word) {
    const auto eq = word.find('=');
    if (eq == std::string_view::npos || eq == 0) return false;
    for (std::size_t i = 0; i < eq; ++i) {
        const char c = word[i];
        if (!(std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_')) return false;
    }
    if (word[0] >= '0' && word[0] <= '9') return false;
    return true;
}

bool short_bundle_has(std::string_view arg, char flag) {
    if (arg.size() < 2 || arg[0] != '-' || arg[1] == '-') return false;
    return arg.find(flag, 1) != std::string_view::npos;
}

/* Skips leading assignments and command wrappers (env/sudo/command/...). */
std::size_t skip_wrappers(const std::vector<std::string>& argv) {
    std::size_t i = 0;
    while (i < argv.size()) {
        const std::string base = shell_basename(argv[i]);
        if (is_assignment(argv[i])) {
            ++i;
            continue;
        }
        if (base == "env") {
            ++i;
            while (i < argv.size() && (argv[i][0] == '-' || is_assignment(argv[i]))) ++i;
            continue;
        }
        if (base == "command" || base == "builtin" || base == "exec" || base == "nohup" ||
            base == "time") {
            ++i;
            while (i < argv.size() && argv[i][0] == '-') ++i;
            continue;
        }
        if (base == "sudo" || base == "doas") {
            ++i;
            while (i < argv.size() && argv[i][0] == '-') {
                const bool takes_arg = argv[i] == "-u" || argv[i] == "-g" || argv[i] == "-C" ||
                                       argv[i] == "-h" || argv[i] == "-p";
                ++i;
                if (takes_arg && i < argv.size()) ++i;
            }
            continue;
        }
        if (base == "nice") {
            ++i;
            while (i < argv.size() && argv[i][0] == '-') {
                const bool takes_arg = argv[i] == "-n";
                ++i;
                if (takes_arg && i < argv.size()) ++i;
            }
            continue;
        }
        if (base == "timeout") {
            ++i;
            while (i < argv.size() && argv[i][0] == '-') ++i;
            if (i < argv.size()) ++i; /* the duration */
            continue;
        }
        if (base == "xargs") {
            ++i;
            while (i < argv.size() && argv[i][0] == '-') ++i;
            continue;
        }
        break;
    }
    return i;
}

/* Lexical containment: relative paths are resolved against the first root
 * (the worktree root), never against the caller's cwd. */
bool path_inside(const std::string& raw, const std::vector<std::string>& roots,
                 std::string* resolved_out) {
    std::filesystem::path p(raw);
    if (p.empty()) return true;
    if (starts_with(raw, "~/") || raw == "~") {
        if (const char* home = std::getenv("HOME")) {
            p = std::filesystem::path(home) / raw.substr(raw == "~" ? 1 : 2);
        }
    }
    if (!p.is_absolute()) {
        const std::filesystem::path base =
            roots.empty() ? std::filesystem::current_path() : std::filesystem::path(roots.front());
        p = base / p;
    }
    p = p.lexically_normal();
    if (resolved_out != nullptr) *resolved_out = p.string();
    for (const auto& root : roots) {
        if (root.empty()) continue;
        if (cyber::safefs::path_within(root, p)) return true;
    }
    return false;
}

class ShellAnalyzer {
public:
    explicit ShellAnalyzer(std::vector<std::string> roots) : roots_(std::move(roots)) {}

    bool check(std::string_view command, std::string* reason, int depth = 0) const {
        std::vector<ShellToken> tokens;
        lex_shell(command, tokens, depth);
        /* Quoted command substitutions are not re-lexed by the lexer (the
         * quoting already consumed them); analyse their bodies here so a
         * destructive command hidden inside "..." is still a command. */
        for (const ShellToken& t : tokens) {
            if (t.kind == ShellToken::Kind::Word && !check_embedded(t.text, reason, depth)) {
                return false;
            }
        }
        for (const ShellCommand& c : split_shell_commands(tokens)) {
            if (!check_command(c, reason, depth)) return false;
        }
        return true;
    }

private:
    bool check_embedded(std::string_view word, std::string* reason, int depth) const {
        if (depth >= kMaxSubstDepth) return true;
        std::size_t pos = 0;
        while ((pos = word.find("$(", pos)) != std::string_view::npos) {
            const std::size_t close = find_matching(word, pos + 1, '(', ')');
            const std::size_t end   = close == std::string_view::npos ? word.size() : close;
            if (!check(word.substr(pos + 2, end - pos - 2), reason, depth + 1)) return false;
            pos = close == std::string_view::npos ? word.size() : close + 1;
        }
        pos = 0;
        while ((pos = word.find('`', pos)) != std::string_view::npos) {
            const std::size_t close = word.find('`', pos + 1);
            const std::size_t end   = close == std::string_view::npos ? word.size() : close;
            if (!check(word.substr(pos + 1, end - pos - 1), reason, depth + 1)) return false;
            pos = close == std::string_view::npos ? word.size() : close + 1;
        }
        return true;
    }

    static std::string join_from(const std::vector<std::string>& argv, std::size_t first) {
        std::string out;
        for (std::size_t i = first; i < argv.size(); ++i) {
            if (!out.empty()) out.push_back(' ');
            out += argv[i];
        }
        return out;
    }

    bool refuse(std::string* reason, const std::string& why) const {
        if (reason != nullptr) *reason = why;
        return false;
    }

    bool check_write(const std::string& raw, std::string* reason) const {
        if (raw.empty()) return true;
        if (raw.find(kUnresolved) != std::string::npos) {
            return refuse(reason, "RED:shell-unresolvable-write-target");
        }
        if (raw == "-") return true; /* stdout */
        if (starts_with(raw, "/dev/")) {
            return refuse(reason, "RED:shell-dev-write:" + raw);
        }
        if (starts_with(raw, "/proc/self/fd/") || starts_with(raw, "/dev/fd/")) {
            return true; /* an already-open descriptor, not a new path */
        }
        std::string resolved;
        if (!path_inside(raw, roots_, &resolved)) {
            return refuse(reason, "RED:shell-out-of-worktree-write:" + raw);
        }
        return true;
    }

    bool check_command(const ShellCommand& c, std::string* reason, int depth) const {
        for (const auto& w : c.writes) {
            if (!check_write(w.second, reason)) return false;
        }
        const std::size_t start = skip_wrappers(c.argv);
        if (start >= c.argv.size()) return true;
        const std::vector<std::string> argv(c.argv.begin() + static_cast<std::ptrdiff_t>(start),
                                           c.argv.end());
        const std::string base = shell_basename(argv[0]);

        /* Nested interpreters: the real command is inside the string. */
        if (depth < kMaxSubstDepth) {
            if (base == "eval" && argv.size() > 1) {
                return check(join_from(argv, 1), reason, depth + 1);
            }
            if ((base == "sh" || base == "bash" || base == "dash" || base == "zsh" ||
                 base == "ksh") &&
                argv.size() > 2) {
                for (std::size_t k = 1; k + 1 < argv.size(); ++k) {
                    if (argv[k] == "-c") return check(join_from(argv, k + 1), reason, depth + 1);
                }
            }
        }

        if (base == "rm") {
            bool recursive = false;
            for (std::size_t k = 1; k < argv.size(); ++k) {
                const std::string& a = argv[k];
                if (a == "--recursive" || short_bundle_has(a, 'r') || short_bundle_has(a, 'R')) {
                    recursive = true;
                }
            }
            if (recursive) return refuse(reason, "RED:shell-rm-recursive");
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (argv[k].empty() || argv[k][0] == '-') continue;
                if (!path_inside(argv[k], roots_, nullptr)) {
                    return refuse(reason, "RED:shell-out-of-worktree-delete:" + argv[k]);
                }
            }
        }
        if (base == "find") {
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (argv[k] == "-delete") return refuse(reason, "RED:shell-find-delete");
                if (argv[k] == "-exec" || argv[k] == "-execdir" || argv[k] == "-ok" ||
                    argv[k] == "-okdir") {
                    for (std::size_t m = k + 1; m < argv.size() && argv[m] != ";"; ++m) {
                        const std::string inner = shell_basename(argv[m]);
                        if (inner == "rm" || inner == "shred" || inner == "truncate" ||
                            inner == "dd") {
                            return refuse(reason, "RED:shell-find-exec-" + inner);
                        }
                    }
                }
            }
        }
        if (base == "truncate") {
            bool zero = false;
            for (std::size_t k = 1; k < argv.size(); ++k) {
                const std::string& a = argv[k];
                if (a == "-s0" || a == "--size=0") zero = true;
                if ((a == "-s" || a == "--size") && k + 1 < argv.size() && argv[k + 1] == "0") {
                    zero = true;
                }
            }
            if (zero) return refuse(reason, "RED:shell-truncate-zero");
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (argv[k].empty() || argv[k][0] == '-') continue;
                if (!path_inside(argv[k], roots_, nullptr)) {
                    return refuse(reason, "RED:shell-out-of-worktree-truncate:" + argv[k]);
                }
            }
        }
        if (base == "git" && argv.size() > 1) {
            const std::string& sub = argv[1];
            if (sub == "reset") {
                for (std::size_t k = 2; k < argv.size(); ++k) {
                    if (argv[k] == "--hard") return refuse(reason, "RED:shell-git-reset-hard");
                }
            }
            if (sub == "clean") {
                for (std::size_t k = 2; k < argv.size(); ++k) {
                    if (argv[k] == "--force" || short_bundle_has(argv[k], 'f')) {
                        return refuse(reason, "RED:shell-git-clean-force");
                    }
                }
            }
            if (sub == "branch") {
                for (std::size_t k = 2; k < argv.size(); ++k) {
                    if (argv[k] == "-D" || short_bundle_has(argv[k], 'D')) {
                        return refuse(reason, "RED:shell-git-branch-force-delete");
                    }
                    if (argv[k] == "--delete") {
                        for (std::size_t m = k + 1; m < argv.size(); ++m) {
                            if (argv[m] == "--force" || argv[m] == "-f") {
                                return refuse(reason, "RED:shell-git-branch-force-delete");
                            }
                        }
                    }
                }
            }
        }
        if (base == "shred" || base == "wipefs" || starts_with(base, "mkfs") || base == "fdisk" ||
            base == "sgdisk" || base == "sfdisk" || base == "parted") {
            return refuse(reason, "RED:shell-destructive-program:" + base);
        }
        if (base == "dd") {
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (starts_with(argv[k], "of=")) {
                    if (!check_write(argv[k].substr(3), reason)) return false;
                }
            }
        }

        /* Programs whose last operand is a write destination. */
        auto operands = [&](std::vector<std::string>* ops) {
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (!argv[k].empty() && argv[k][0] == '-') continue;
                ops->push_back(argv[k]);
            }
        };
        if (base == "tee") {
            std::vector<std::string> ops;
            operands(&ops);
            for (const auto& o : ops) {
                if (!check_write(o, reason)) return false;
            }
        } else if (base == "cp" || base == "mv" || base == "install" || base == "ln" ||
                   base == "rsync") {
            std::vector<std::string> ops;
            operands(&ops);
            if (ops.size() >= 2 && !check_write(ops.back(), reason)) return false;
        } else if (base == "touch" || base == "mkdir" || base == "mkfifo") {
            std::vector<std::string> ops;
            operands(&ops);
            for (const auto& o : ops) {
                if (!check_write(o, reason)) return false;
            }
        } else if (base == "sed") {
            bool in_place = false;
            for (std::size_t k = 1; k < argv.size(); ++k) {
                if (argv[k] == "-i" || starts_with(argv[k], "-i") || argv[k] == "--in-place") {
                    in_place = true;
                }
            }
            if (in_place) {
                std::vector<std::string> ops;
                operands(&ops);
                for (std::size_t k = 1; k < ops.size(); ++k) { /* first operand is the script */
                    if (!check_write(ops[k], reason)) return false;
                }
            }
        }
        return true;
    }

    std::vector<std::string> roots_;
};

} // namespace

const char* permission_name(Permission p) noexcept {
    switch (p) {
        case Permission::Allow: return "allow";
        case Permission::Ask:   return "ask";
        case Permission::Deny:  return "deny";
        case Permission::Count: break;
    }
    return "count";
}

bool parse_permission(std::string_view name, Permission* out) noexcept {
    if (out == nullptr) return false;
    const std::string n = lower_ascii(name);
    if (n == "allow") {
        *out = Permission::Allow;
    } else if (n == "ask") {
        *out = Permission::Ask;
    } else if (n == "deny") {
        *out = Permission::Deny;
    } else {
        return false;
    }
    return true;
}

std::string permission_key_from_env() {
    const char* k = std::getenv(kPermissionKeyEnv);
    return k != nullptr ? std::string(k) : std::string();
}

std::string permission_rule_signing_message(const ToolRule& rule) {
    std::string m = "perm|v1|";
    append_len(m, rule.tool);
    append_len(m, permission_name(rule.decision));
    append_len(m, rule.reason);
    m += std::to_string(rule.path_roots.size());
    m += '[';
    for (const auto& root : rule.path_roots) append_len(m, root);
    m += ']';
    return m;
}

std::string make_permission_signature(std::string_view key, const ToolRule& rule) {
    return cyber::core::hmac_sha256_hex(key, permission_rule_signing_message(rule));
}

bool ToolPolicy::verify_rule(const ToolRule& rule, const std::string& signer,
                             const std::string& signature, std::string& err) const {
    if (rule.tool.empty()) {
        err = "RED:permission-tool-missing";
        return false;
    }
    if (rule.decision == Permission::Count) {
        err = "RED:permission-invalid-decision";
        return false;
    }
    if (signer.empty()) {
        err = "RED:permission-signer-missing";
        return false;
    }
    if (signature.empty()) {
        err = "RED:permission-signature-missing";
        return false;
    }
    const std::string key = permission_key_from_env();
    if (key.empty()) {
        err = "RED:permission-key-missing";
        return false;
    }
    if (signature != make_permission_signature(key, rule)) {
        err = "RED:permission-bad-signature";
        return false;
    }
    err.clear();
    return true;
}

void ToolPolicy::append_rule(ToolRule rule, const std::string& signer) {
    std::string line = "v1|";
    line += std::to_string(ledger_.size());
    line += '|';
    line += permission_name(rule.decision);
    line += '|';
    line += rule.tool;
    line += '|';
    line += rule_sha(rule);
    line += '|';
    line += signer;
    ledger_.push_back(std::move(line));
    rules_.push_back(std::move(rule));
}

bool ToolPolicy::add_rule(ToolRule rule, const std::string& signer,
                          const std::string& signature, std::string& err) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!verify_rule(rule, signer, signature, err)) return false;
    append_rule(std::move(rule), signer);
    err.clear();
    return true;
}

bool ToolPolicy::load(const std::string& path, std::string& err) {
    std::ifstream in(path);
    if (!in) {
        err = "NODATA:permission-policy-unreadable:" + path;
        return false;
    }

    struct Parsed {
        ToolRule    rule;
        std::string signer;
        std::string signature;
        std::size_t line = 0;
    };
    std::vector<Parsed> parsed;

    std::string raw;
    std::size_t line_no = 0;
    while (std::getline(in, raw)) {
        ++line_no;
        const std::string_view line = trim(raw);
        if (line.empty() || line.front() == '#') continue;

        std::vector<std::string_view> toks;
        std::size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
            if (i >= line.size()) break;
            const std::size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
            toks.push_back(line.substr(start, i - start));
        }
        const auto bad = [&](const char* why) {
            err = "RED:permission-policy-line:" + std::to_string(line_no) + ":" + why;
            return false;
        };
        if (toks.size() < 4) return bad("need decision tool signer signature");

        Parsed p;
        p.line = line_no;
        if (!parse_permission(toks[0], &p.rule.decision)) return bad("bad decision");
        p.rule.tool = std::string(toks[1]);
        p.signer    = std::string(toks[2]);
        p.signature = std::string(toks[3]);

        std::string reason;
        for (std::size_t t = 4; t < toks.size(); ++t) {
            const std::string_view tok = toks[t];
            if (tok.substr(0, 10) == "path_root=") {
                p.rule.path_roots.emplace_back(tok.substr(10));
            } else if (tok.substr(0, 7) == "reason=") {
                reason = std::string(tok.substr(7));
                for (std::size_t r = t + 1; r < toks.size(); ++r) {
                    reason += ' ';
                    reason += std::string(toks[r]);
                }
                break;
            } else {
                return bad("bad field (expected path_root= or reason=)");
            }
        }
        p.rule.reason = std::move(reason);
        parsed.push_back(std::move(p));
    }

    std::lock_guard<std::mutex> lk(mu_);
    /* Verify everything before applying anything: a bad line leaves the
     * policy unchanged. */
    for (const auto& p : parsed) {
        std::string why;
        if (!verify_rule(p.rule, p.signer, p.signature, why)) {
            err = "RED:permission-policy-line:" + std::to_string(p.line) + ":" + why;
            return false;
        }
    }
    for (auto& p : parsed) append_rule(std::move(p.rule), p.signer);
    err.clear();
    return true;
}

bool shell_command_allowed(std::string_view command,
                           const std::vector<std::string>& worktree_roots,
                           std::string* reason) {
    const ShellAnalyzer analyzer(worktree_roots);
    std::string why;
    if (analyzer.check(command, &why)) {
        if (reason != nullptr) reason->clear();
        return true;
    }
    if (reason != nullptr) *reason = why;
    return false;
}

PermissionDecision ToolPolicy::decide(const PermissionRequest& req) const {
    std::lock_guard<std::mutex> lk(mu_);

    /* A shell rule's path_roots are the worktree roots the command may write
     * to, not a prefix of the command string itself. */
    const bool shell_tool = starts_with(req.tool, "shell");

    const ToolRule* best     = nullptr;
    int             best_spec = 0;
    std::size_t     best_idx  = 0;
    for (std::size_t i = 0; i < rules_.size(); ++i) {
        const ToolRule& r = rules_[i];
        if (!glob_match(r.tool, req.tool)) continue;
        if (!shell_tool && !target_within(r, req.target)) continue;
        const int spec = specificity(r.tool);
        if (best == nullptr || spec > best_spec) {
            best      = &r;
            best_spec = spec;
            best_idx  = i;
        }
    }

    PermissionDecision d;
    if (best == nullptr) {
        d.decision = Permission::Ask;
        d.rule     = "*default*";
        d.reason   = "no matching rule";
    } else {
        d.decision = best->decision;
        d.rule     = best->tool + "#" + std::to_string(best_idx);
        d.reason   = best->reason;
    }

    /* The shell lexer is a hard gate: a destructive or out-of-worktree
     * command is Denied even under an Allow rule. It never promotes. */
    if (shell_tool && !req.target.empty()) {
        const std::vector<std::string> roots = best != nullptr ? best->path_roots
                                                              : std::vector<std::string>{};
        std::string why;
        if (!shell_command_allowed(req.target, roots, &why)) {
            if (d.decision != Permission::Deny) {
                d.decision = Permission::Deny;
                d.reason   = why;
            } else {
                d.reason += "; " + why;
            }
        }
    }

    if (req.destructive && d.decision == Permission::Allow) {
        d.decision = Permission::Ask;
        d.reason += d.reason.empty() ? "destructive" : "; destructive action requires approval";
    }

    std::string canonical = "perm-decide|v1|";
    append_len(canonical, req.tool);
    append_len(canonical, req.action);
    append_len(canonical, req.target);
    append_len(canonical, req.project);
    canonical += req.destructive ? '1' : '0';
    canonical += '|';
    append_len(canonical, permission_name(d.decision));
    append_len(canonical, d.rule);
    append_len(canonical, d.reason);
    d.sha256 = cyber::core::sha256_hex(canonical);
    return d;
}

std::string ToolPolicy::ledger() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out;
    for (const auto& line : ledger_) {
        out += line;
        out += '\n';
    }
    return out;
}

std::vector<ToolRule> ToolPolicy::rules() const {
    std::lock_guard<std::mutex> lk(mu_);
    return rules_;
}

} // namespace cyber::control
