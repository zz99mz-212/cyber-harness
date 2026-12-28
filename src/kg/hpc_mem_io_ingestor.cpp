#include "cyber/hpc_kg.hpp"

#include "cyber/child_env.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <queue>
#include <spawn.h>
#include <sstream>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_set>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sys/syscall.h>
#endif

extern char** environ;

namespace cyber::hpc {

namespace {

/* ============================================================================
 * Zero-Regex String Helpers
 * ========================================================================== */

inline bool is_ident_start(char c) noexcept {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isalpha(uc) != 0 || c == '_';
}

inline bool is_ident_char(char c) noexcept {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) != 0 || c == '_';
}

inline std::string_view trim_sv(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return sv;
}

inline std::string_view basename_sv(std::string_view path) noexcept {
    size_t pos = path.find_last_of("/\\");
    return (pos == std::string_view::npos) ? path : path.substr(pos + 1);
}

inline bool has_suffix(std::string_view s, std::string_view suffix) noexcept {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

inline bool has_prefix(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

inline bool is_header_path(std::string_view path) noexcept {
    return has_suffix(path, ".h") || has_suffix(path, ".hpp") ||
           has_suffix(path, ".hh") || has_suffix(path, ".hxx");
}

inline bool is_cpp_source_path(std::string_view path) noexcept {
    return has_suffix(path, ".cpp") || has_suffix(path, ".cc") ||
           has_suffix(path, ".cxx") || has_suffix(path, ".c");
}

bool parse_u64(std::string_view sv, uint64_t& out, int base = 10) noexcept {
    sv = trim_sv(sv);
    if (sv.empty()) return false;
    uint64_t val = 0;
    for (char c : sv) {
        if (c == '\'') continue;
        unsigned d = 0;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
        else return false;
        if (d >= static_cast<unsigned>(base)) return false;
        val = val * static_cast<uint64_t>(base) + d;
    }
    out = val;
    return true;
}

/* ============================================================================
 * Zero-Regex C/C++23 Lexer
 * ========================================================================== */

enum class LexKind : uint8_t {
    Ident,
    Number,
    StringLit,
    CharLit,
    PPInclude,
    PPDefine,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Semicolon,
    Colon,
    DoubleColon,
    Comma,
    Dot,
    Arrow,
    Equals,
    PlusEquals,
    Star,
    Amp,
    Tilde,
    Question,
    LogicAnd,
    LogicOr,
    Plus,
    Other,
    Eof
};

struct LexToken {
    LexKind     kind = LexKind::Eof;
    std::string text;
    std::string extra; // for PPInclude: header path; for PPDefine: macro name
    uint32_t    line = 1;
};

std::vector<LexToken> lex_cpp23(std::string_view src) {
    std::vector<LexToken> out;
    out.reserve(src.size() / 6 + 16);

    const size_t n = src.size();
    size_t i = 0;
    uint32_t line = 1;
    bool at_line_start = true;

    while (i < n) {
        char c = src[i];

        if (c == '\n') {
            ++line;
            ++i;
            at_line_start = true;
            continue;
        }
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') {
            ++i;
            continue;
        }

        // Line comment
        if (c == '/' && i + 1 < n && src[i + 1] == '/') {
            i += 2;
            while (i < n && src[i] != '\n') ++i;
            continue;
        }
        // Block comment
        if (c == '/' && i + 1 < n && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) {
                if (src[i] == '\n') ++line;
                ++i;
            }
            if (i + 1 < n) i += 2;
            continue;
        }

        // Preprocessor directive
        if (c == '#' && at_line_start) {
            uint32_t pp_line = line;
            ++i;
            while (i < n && (src[i] == ' ' || src[i] == '\t')) ++i;
            size_t dir_start = i;
            while (i < n && is_ident_char(src[i])) ++i;
            std::string_view dir = src.substr(dir_start, i - dir_start);

            // Collect full logical line (handling backslash continuations)
            size_t body_start = i;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n && src[i + 1] == '\n') {
                    ++line;
                    i += 2;
                    continue;
                }
                if (src[i] == '\n') break;
                ++i;
            }
            std::string_view body = trim_sv(src.substr(body_start, i - body_start));

            if (dir == "include") {
                std::string inc_path;
                if (!body.empty() && (body.front() == '"' || body.front() == '<')) {
                    char close_ch = (body.front() == '"') ? '"' : '>';
                    size_t end_pos = body.find(close_ch, 1);
                    if (end_pos != std::string_view::npos && end_pos > 1) {
                        inc_path = std::string(body.substr(1, end_pos - 1));
                    }
                }
                if (!inc_path.empty()) {
                    LexToken tok;
                    tok.kind = LexKind::PPInclude;
                    tok.text = "#include";
                    tok.extra = std::move(inc_path);
                    tok.line = pp_line;
                    out.push_back(std::move(tok));
                }
            } else if (dir == "define") {
                size_t k = 0;
                while (k < body.size() && (body[k] == ' ' || body[k] == '\t')) ++k;
                size_t m_start = k;
                while (k < body.size() && is_ident_char(body[k])) ++k;
                if (k > m_start) {
                    LexToken tok;
                    tok.kind = LexKind::PPDefine;
                    tok.text = std::string(body.substr(m_start, k - m_start));
                    tok.extra = std::string(trim_sv(body.substr(k)));
                    tok.line = pp_line;
                    out.push_back(std::move(tok));
                }
            }
            at_line_start = false;
            continue;
        }

        at_line_start = false;

        // Raw string literal R"delim(...)delim"
        if (c == 'R' && i + 1 < n && src[i + 1] == '"') {
            uint32_t tok_line = line;
            size_t start = i;
            i += 2;
            size_t d_start = i;
            while (i < n && src[i] != '(' && src[i] != '\n' && (i - d_start) < 20) ++i;
            if (i < n && src[i] == '(') {
                std::string delim = ")" + std::string(src.substr(d_start, i - d_start)) + "\"";
                ++i;
                while (i < n) {
                    if (src[i] == '\n') ++line;
                    if (src[i] == ')' && i + delim.size() <= n &&
                        src.substr(i, delim.size()) == delim) {
                        i += delim.size();
                        break;
                    }
                    ++i;
                }
                LexToken tok{LexKind::StringLit, std::string(src.substr(start, std::min<size_t>(i - start, 64))), "", tok_line};
                out.push_back(std::move(tok));
                continue;
            }
            i = start; // fallthrough as ident
        }

        // String literal
        if (c == '"') {
            uint32_t tok_line = line;
            size_t start = i++;
            while (i < n && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < n) {
                    if (src[i + 1] == '\n') ++line;
                    i += 2;
                    continue;
                }
                if (src[i] == '\n') ++line;
                ++i;
            }
            if (i < n) ++i;
            LexToken tok{LexKind::StringLit, std::string(src.substr(start, std::min<size_t>(i - start, 64))), "", tok_line};
            out.push_back(std::move(tok));
            continue;
        }

        // Char literal
        if (c == '\'') {
            uint32_t tok_line = line;
            size_t start = i++;
            while (i < n && src[i] != '\'') {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                ++i;
            }
            if (i < n) ++i;
            out.push_back({LexKind::CharLit, std::string(src.substr(start, i - start)), "", tok_line});
            continue;
        }

        // Identifier
        if (is_ident_start(c)) {
            uint32_t tok_line = line;
            size_t start = i++;
            while (i < n && is_ident_char(src[i])) ++i;
            out.push_back({LexKind::Ident, std::string(src.substr(start, i - start)), "", tok_line});
            continue;
        }

        // Number
        if (std::isdigit(static_cast<unsigned char>(c)) != 0) {
            uint32_t tok_line = line;
            size_t start = i++;
            while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) != 0 ||
                             src[i] == '_' || src[i] == '.' || src[i] == '\'')) {
                ++i;
            }
            out.push_back({LexKind::Number, std::string(src.substr(start, i - start)), "", tok_line});
            continue;
        }

        // Two-char operators
        if (i + 1 < n) {
            char c2 = src[i + 1];
            if (c == ':' && c2 == ':') { out.push_back({LexKind::DoubleColon, "::", "", line}); i += 2; continue; }
            if (c == '-' && c2 == '>') { out.push_back({LexKind::Arrow, "->", "", line}); i += 2; continue; }
            if (c == '+' && c2 == '=') { out.push_back({LexKind::PlusEquals, "+=", "", line}); i += 2; continue; }
            if (c == '&' && c2 == '&') { out.push_back({LexKind::LogicAnd, "&&", "", line}); i += 2; continue; }
            if (c == '|' && c2 == '|') { out.push_back({LexKind::LogicOr, "||", "", line}); i += 2; continue; }
            if ((c == '=' || c == '!' || c == '<' || c == '>' || c == '-' || c == '*' || c == '/') && c2 == '=') {
                out.push_back({LexKind::Other, std::string(src.substr(i, 2)), "", line});
                i += 2;
                continue;
            }
            if ((c == '<' && c2 == '<') || (c == '>' && c2 == '>') || (c == '+' && c2 == '+') || (c == '-' && c2 == '-')) {
                out.push_back({LexKind::Other, std::string(src.substr(i, 2)), "", line});
                i += 2;
                continue;
            }
        }

        // Single-char punctuators
        LexKind pk = LexKind::Other;
        switch (c) {
            case '{': pk = LexKind::LBrace; break;
            case '}': pk = LexKind::RBrace; break;
            case '(': pk = LexKind::LParen; break;
            case ')': pk = LexKind::RParen; break;
            case '[': pk = LexKind::LBracket; break;
            case ']': pk = LexKind::RBracket; break;
            case '<': pk = LexKind::LAngle; break;
            case '>': pk = LexKind::RAngle; break;
            case ';': pk = LexKind::Semicolon; break;
            case ':': pk = LexKind::Colon; break;
            case ',': pk = LexKind::Comma; break;
            case '.': pk = LexKind::Dot; break;
            case '=': pk = LexKind::Equals; break;
            case '*': pk = LexKind::Star; break;
            case '&': pk = LexKind::Amp; break;
            case '~': pk = LexKind::Tilde; break;
            case '?': pk = LexKind::Question; break;
            case '+': pk = LexKind::Plus; break;
            default: pk = LexKind::Other; break;
        }
        out.push_back({pk, std::string(1, c), "", line});
        ++i;
    }

    out.push_back({LexKind::Eof, "", "", line});
    return out;
}

/* ============================================================================
 * Type Size & Alignment Estimator (x86-64 System V ABI)
 * ========================================================================== */

struct SizeAlign {
    uint32_t size  = 8;
    uint32_t align = 8;
    bool     is_atomic_or_mutex = false;
    bool     is_pointer_or_ref  = false;
};

SizeAlign estimate_type_size_align(std::string_view type_str,
                                   const DeepSymbolGraph& graph) {
    type_str = trim_sv(type_str);
    SizeAlign sa{8, 8, false, false};

    if (type_str.empty()) return sa;

    // Check pointer or reference
    if (type_str.find('*') != std::string_view::npos ||
        type_str.find('&') != std::string_view::npos) {
        sa.size = 8;
        sa.align = 8;
        sa.is_pointer_or_ref = true;
        return sa;
    }

    // Check atomic / mutex
    if (type_str.find("atomic") != std::string_view::npos) {
        sa.is_atomic_or_mutex = true;
        size_t lt = type_str.find('<');
        size_t gt = type_str.rfind('>');
        if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt + 1) {
            auto inner = estimate_type_size_align(type_str.substr(lt + 1, gt - lt - 1), graph);
            sa.size = inner.size;
            sa.align = inner.align;
        } else {
            sa.size = 8;
            sa.align = 8;
        }
        return sa;
    }
    if (type_str.find("shared_mutex") != std::string_view::npos) {
        return {56, 8, true, false};
    }
    if (type_str.find("mutex") != std::string_view::npos) {
        return {40, 8, true, false};
    }

    // Check std::array<T, N>
    if (type_str.find("array<") != std::string_view::npos) {
        size_t lt = type_str.find('<');
        size_t gt = type_str.rfind('>');
        if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt + 1) {
            std::string_view inner = type_str.substr(lt + 1, gt - lt - 1);
            size_t comma = inner.rfind(',');
            if (comma != std::string_view::npos) {
                auto elem = estimate_type_size_align(inner.substr(0, comma), graph);
                uint64_t count = 1;
                if (parse_u64(inner.substr(comma + 1), count) && count > 0 && count <= 1048576) {
                    sa.size = static_cast<uint32_t>(elem.size * count);
                    sa.align = elem.align;
                    return sa;
                }
            }
        }
    }

    // Standard library containers
    if (type_str.find("unordered_map") != std::string_view::npos ||
        type_str.find("unordered_set") != std::string_view::npos) {
        return {56, 8, false, false};
    }
    if (type_str.find("map<") != std::string_view::npos ||
        type_str.find("set<") != std::string_view::npos) {
        return {48, 8, false, false};
    }
    if (type_str.find("string_view") != std::string_view::npos) {
        return {16, 8, false, false};
    }
    if (type_str.find("string") != std::string_view::npos) {
        return {32, 8, false, false};
    }
    if (type_str.find("vector") != std::string_view::npos) {
        return {24, 8, false, false};
    }
    if (type_str.find("function") != std::string_view::npos) {
        return {32, 8, false, false};
    }
    if (type_str.find("shared_ptr") != std::string_view::npos) {
        return {16, 8, false, true};
    }
    if (type_str.find("unique_ptr") != std::string_view::npos) {
        return {8, 8, false, true};
    }

    // SIMD vectors
    if (type_str.find("__m512") != std::string_view::npos) return {64, 64, false, false};
    if (type_str.find("__m256") != std::string_view::npos) return {32, 32, false, false};
    if (type_str.find("__m128") != std::string_view::npos) return {16, 16, false, false};

    // Primitive types
    auto has_tok = [&](std::string_view needle) {
        size_t pos = type_str.find(needle);
        while (pos != std::string_view::npos) {
            bool left_ok = (pos == 0) || !is_ident_char(type_str[pos - 1]);
            bool right_ok = (pos + needle.size() == type_str.size()) || !is_ident_char(type_str[pos + needle.size()]);
            if (left_ok && right_ok) return true;
            pos = type_str.find(needle, pos + 1);
        }
        return false;
    };

    if (has_tok("bool") || has_tok("char") || has_tok("int8_t") || has_tok("uint8_t") || has_tok("byte")) {
        return {1, 1, false, false};
    }
    if (has_tok("short") || has_tok("int16_t") || has_tok("uint16_t")) {
        return {2, 2, false, false};
    }
    if (has_tok("float") || has_tok("int32_t") || has_tok("uint32_t") || has_tok("int")) {
        if (!has_tok("long")) return {4, 4, false, false};
    }
    if (has_tok("double") || has_tok("int64_t") || has_tok("uint64_t") ||
        has_tok("size_t") || has_tok("ssize_t") || has_tok("ptrdiff_t") ||
        has_tok("intptr_t") || has_tok("uintptr_t") || has_tok("long")) {
        return {8, 8, false, false};
    }

    // Look up known struct/class in graph
    std::string lookup(type_str);
    // Strip leading cv/storage qualifiers
    auto strip_prefix_word = [&](std::string_view w) {
        if (has_prefix(lookup, w) && lookup.size() > w.size() && lookup[w.size()] == ' ') {
            lookup = std::string(trim_sv(std::string_view(lookup).substr(w.size() + 1)));
        }
    };
    strip_prefix_word("const");
    strip_prefix_word("volatile");
    strip_prefix_word("mutable");
    strip_prefix_word("struct");
    strip_prefix_word("class");

    if (auto id = graph.find_by_qname(lookup); id.has_value()) {
        const auto& nd = graph.nodes[*id];
        if (nd.layout.total_size_bytes > 0) {
            return {nd.layout.total_size_bytes, std::max(1u, nd.layout.max_align_bytes), false, false};
        }
    }
    // Try matching by simple name
    for (const auto& nd : graph.nodes) {
        if ((nd.kind == SymbolKind::Struct || nd.kind == SymbolKind::Class || nd.kind == SymbolKind::Union) &&
            nd.name == lookup && nd.layout.total_size_bytes > 0) {
            return {nd.layout.total_size_bytes, std::max(1u, nd.layout.max_align_bytes), false, false};
        }
    }

    return sa;
}

bool is_keyword_non_call(std::string_view s) noexcept {
    static constexpr std::array<std::string_view, 28> kNonCalls = {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof",
        "alignas", "decltype", "static_assert", "noexcept", "typeid", "const_cast",
        "static_cast", "reinterpret_cast", "dynamic_cast", "else", "do", "case",
        "default", "break", "continue", "goto", "throw", "co_await", "co_return", "co_yield"
    };
    for (auto kw : kNonCalls) {
        if (s == kw) return true;
    }
    return false;
}

bool is_io_syscall_name(std::string_view s) noexcept {
    static constexpr std::array<std::string_view, 20> kSyscalls = {
        "read", "write", "open", "openat", "close", "stat", "fstat", "lstat",
        "fsync", "fdatasync", "pread", "pwrite", "fopen", "fwrite", "fread",
        "fflush", "printf", "fprintf", "puts", "fputs"
    };
    for (auto sc : kSyscalls) {
        if (s == sc) return true;
    }
    return false;
}

bool is_heap_alloc_name(std::string_view s) noexcept {
    return s == "malloc" || s == "calloc" || s == "realloc" || s == "aligned_alloc" || s == "posix_memalign";
}

bool is_lock_token(std::string_view s) noexcept {
    return s == "lock_guard" || s == "unique_lock" || s == "scoped_lock" ||
           s == "shared_lock" || s == "mutex" || s == "pthread_mutex_lock" || s == "lock";
}

/* ============================================================================
 * Recursive-Descent C/C++23 Structural Parser & Hot-Loop Analyzer
 * ========================================================================== */

class CppStructuralParser {
public:
    CppStructuralParser(DeepSymbolGraph& graph,
                        std::string_view file_path,
                        uint32_t file_node_id,
                        const std::vector<LexToken>& toks)
        : graph_(graph),
          file_path_(file_path),
          file_node_id_(file_node_id),
          toks_(toks) {}

    void parse_translation_unit() {
        while (!eof()) {
            parse_top_level_item();
        }
    }

private:
    DeepSymbolGraph&             graph_;
    std::string                  file_path_;
    uint32_t                     file_node_id_;
    const std::vector<LexToken>& toks_;
    size_t                       pos_ = 0;
    std::vector<std::string>     scope_stack_;
    bool                         pending_template_ = false;
    uint32_t                     pending_alignas_  = 0;

    bool eof() const noexcept { return pos_ >= toks_.size() || toks_[pos_].kind == LexKind::Eof; }
    const LexToken& peek(size_t offset = 0) const noexcept {
        size_t idx = std::min(pos_ + offset, toks_.size() - 1);
        return toks_[idx];
    }
    const LexToken& advance() noexcept {
        const LexToken& t = peek();
        if (pos_ + 1 < toks_.size()) ++pos_;
        return t;
    }

    std::string qualify(std::string_view name) const {
        if (scope_stack_.empty()) return std::string(name);
        std::string res;
        for (const auto& s : scope_stack_) {
            if (!res.empty()) res += "::";
            res += s;
        }
        if (!res.empty()) res += "::";
        res += name;
        return res;
    }

    void skip_balanced(LexKind open_k, LexKind close_k) {
        if (peek().kind != open_k) return;
        int depth = 0;
        while (!eof()) {
            LexKind k = peek().kind;
            advance();
            if (k == open_k) ++depth;
            else if (k == close_k) {
                --depth;
                if (depth <= 0) break;
            }
        }
    }

    void skip_to_semicolon_or_rbrace() {
        while (!eof()) {
            if (peek().kind == LexKind::Semicolon) {
                advance();
                return;
            }
            if (peek().kind == LexKind::LBrace) {
                skip_balanced(LexKind::LBrace, LexKind::RBrace);
                return;
            }
            if (peek().kind == LexKind::RBrace) {
                return;
            }
            advance();
        }
    }

    uint32_t try_parse_alignas() {
        if (peek().kind == LexKind::Ident && peek().text == "alignas") {
            advance();
            if (peek().kind == LexKind::LParen) {
                advance();
                uint64_t val = 0;
                if (peek().kind == LexKind::Number) {
                    parse_u64(peek().text, val);
                }
                while (!eof() && peek().kind != LexKind::RParen) advance();
                if (peek().kind == LexKind::RParen) advance();
                return static_cast<uint32_t>(val);
            }
        }
        return 0;
    }

    void parse_top_level_item() {
        const LexToken& t = peek();

        if (t.kind == LexKind::PPInclude) {
            std::string inc_target = t.extra;
            uint32_t ln = t.line;
            advance();
            DeepSymbolNode hdr;
            hdr.kind = SymbolKind::Header;
            hdr.name = std::string(basename_sv(inc_target));
            hdr.qname = "header:" + inc_target;
            hdr.file_path = inc_target;
            hdr.is_header = true;
            uint32_t dst_id = graph_.add_or_get_node(hdr);
            graph_.add_edge(file_node_id_, dst_id, EdgeKind::Includes, 1.0f, ln);
            return;
        }

        if (t.kind == LexKind::PPDefine) {
            DeepSymbolNode mac;
            mac.kind = SymbolKind::Macro;
            mac.name = t.text;
            mac.qname = "macro:" + t.text;
            mac.file_path = file_path_;
            mac.start_line = t.line;
            mac.end_line = t.line;
            mac.is_header = is_header_path(file_path_);
            mac.extra_detail = t.extra;
            uint32_t mid = graph_.add_or_get_node(mac);
            graph_.add_edge(file_node_id_, mid, EdgeKind::Contains, 1.0f, t.line);
            advance();
            return;
        }

        if (t.kind == LexKind::RBrace || t.kind == LexKind::Semicolon) {
            advance();
            pending_template_ = false;
            pending_alignas_ = 0;
            return;
        }

        if (t.kind == LexKind::Ident && t.text == "template") {
            uint32_t ln = t.line;
            advance();
            if (peek().kind == LexKind::LAngle) {
                skip_balanced(LexKind::LAngle, LexKind::RAngle);
            }
            pending_template_ = true;
            (void)ln;
            return;
        }

        if (t.kind == LexKind::Ident && t.text == "alignas") {
            pending_alignas_ = try_parse_alignas();
            return;
        }

        if (t.kind == LexKind::Ident && t.text == "namespace") {
            parse_namespace();
            return;
        }

        if (t.kind == LexKind::Ident && t.text == "extern") {
            advance();
            if (peek().kind == LexKind::StringLit) {
                advance();
                if (peek().kind == LexKind::LBrace) {
                    advance();
                    while (!eof() && peek().kind != LexKind::RBrace) {
                        parse_top_level_item();
                    }
                    if (peek().kind == LexKind::RBrace) advance();
                }
            }
            return;
        }

        if (t.kind == LexKind::Ident && (t.text == "class" || t.text == "struct" || t.text == "union")) {
            parse_record(UINT32_MAX);
            return;
        }

        if (t.kind == LexKind::Ident && t.text == "enum") {
            parse_enum(UINT32_MAX);
            return;
        }

        if (t.kind == LexKind::Ident && (t.text == "using" || t.text == "typedef")) {
            parse_alias(UINT32_MAX);
            return;
        }

        // Otherwise attempt function or variable declaration
        parse_decl_or_function(UINT32_MAX);
    }

    void parse_namespace() {
        uint32_t start_line = advance().line; // consume 'namespace'
        std::vector<std::string> pushed;
        if (peek().kind == LexKind::Ident) {
            while (!eof()) {
                if (peek().kind == LexKind::Ident) {
                    pushed.push_back(advance().text);
                }
                if (peek().kind == LexKind::DoubleColon) {
                    advance();
                } else {
                    break;
                }
            }
        }
        // Namespace alias: namespace foo = bar;
        if (peek().kind == LexKind::Equals) {
            skip_to_semicolon_or_rbrace();
            return;
        }
        if (peek().kind != LexKind::LBrace) {
            skip_to_semicolon_or_rbrace();
            return;
        }
        advance(); // '{'

        std::string ns_name;
        for (const auto& p : pushed) {
            scope_stack_.push_back(p);
            if (!ns_name.empty()) ns_name += "::";
            ns_name += p;
        }
        if (pushed.empty()) {
            scope_stack_.push_back("<anon>");
            ns_name = "<anon>";
        }

        DeepSymbolNode ns_node;
        ns_node.kind = SymbolKind::Namespace;
        ns_node.name = ns_name;
        ns_node.qname = qualify("");
        if (has_suffix(ns_node.qname, "::")) {
            ns_node.qname.resize(ns_node.qname.size() - 2);
        }
        ns_node.file_path = file_path_;
        ns_node.start_line = start_line;
        ns_node.is_header = is_header_path(file_path_);
        uint32_t ns_id = graph_.add_or_get_node(ns_node);
        graph_.add_edge(file_node_id_, ns_id, EdgeKind::Contains, 1.0f, start_line);

        while (!eof() && peek().kind != LexKind::RBrace) {
            parse_top_level_item();
        }
        uint32_t end_line = peek().line;
        if (peek().kind == LexKind::RBrace) advance();
        graph_.nodes[ns_id].end_line = std::max(graph_.nodes[ns_id].end_line, end_line);

        size_t pop_cnt = pushed.empty() ? 1 : pushed.size();
        for (size_t k = 0; k < pop_cnt && !scope_stack_.empty(); ++k) {
            scope_stack_.pop_back();
        }
    }

    void parse_enum(uint32_t parent_record_id) {
        uint32_t start_line = advance().line; // 'enum'
        if (peek().kind == LexKind::Ident && (peek().text == "class" || peek().text == "struct")) {
            advance();
        }
        std::string name = "<anon_enum>";
        if (peek().kind == LexKind::Ident) {
            name = advance().text;
        }
        while (!eof() && peek().kind != LexKind::LBrace && peek().kind != LexKind::Semicolon) {
            advance();
        }
        uint32_t end_line = peek().line;
        if (peek().kind == LexKind::LBrace) {
            skip_balanced(LexKind::LBrace, LexKind::RBrace);
            end_line = toks_[pos_ > 0 ? pos_ - 1 : 0].line;
        }
        if (peek().kind == LexKind::Semicolon) advance();

        DeepSymbolNode en;
        en.kind = SymbolKind::Enum;
        en.name = name;
        en.qname = qualify(name);
        en.file_path = file_path_;
        en.start_line = start_line;
        en.end_line = end_line;
        en.is_header = is_header_path(file_path_);
        uint32_t eid = graph_.add_or_get_node(en);
        graph_.add_edge(parent_record_id != UINT32_MAX ? parent_record_id : file_node_id_,
                        eid, EdgeKind::Contains, 1.0f, start_line);
        pending_template_ = false;
        pending_alignas_ = 0;
    }

    void parse_alias(uint32_t parent_record_id) {
        uint32_t start_line = peek().line;
        bool is_using = (advance().text == "using");
        bool is_tmpl = pending_template_;
        pending_template_ = false;

        if (is_using) {
            if (peek().kind == LexKind::Ident && peek().text == "namespace") {
                skip_to_semicolon_or_rbrace();
                return;
            }
            std::string alias_name;
            if (peek().kind == LexKind::Ident) {
                alias_name = advance().text;
            }
            if (peek().kind == LexKind::Equals) {
                advance();
                std::string rhs;
                while (!eof() && peek().kind != LexKind::Semicolon) {
                    if (!rhs.empty()) rhs += ' ';
                    rhs += advance().text;
                }
                uint32_t end_line = peek().line;
                if (peek().kind == LexKind::Semicolon) advance();
                if (!alias_name.empty()) {
                    DeepSymbolNode al;
                    al.kind = SymbolKind::TypeAlias;
                    al.name = alias_name;
                    al.qname = qualify(alias_name);
                    al.file_path = file_path_;
                    al.start_line = start_line;
                    al.end_line = end_line;
                    al.is_header = is_header_path(file_path_);
                    al.is_template = is_tmpl;
                    al.extra_detail = rhs;
                    uint32_t aid = graph_.add_or_get_node(al);
                    graph_.add_edge(parent_record_id != UINT32_MAX ? parent_record_id : file_node_id_,
                                    aid, EdgeKind::Contains, 1.0f, start_line);
                }
                return;
            }
            skip_to_semicolon_or_rbrace();
            return;
        } else {
            // typedef <type...> <name>;
            std::vector<std::string> parts;
            while (!eof() && peek().kind != LexKind::Semicolon) {
                parts.push_back(advance().text);
            }
            uint32_t end_line = peek().line;
            if (peek().kind == LexKind::Semicolon) advance();
            if (parts.size() >= 2) {
                std::string alias_name = parts.back();
                if (is_ident_start(alias_name[0])) {
                    DeepSymbolNode al;
                    al.kind = SymbolKind::TypeAlias;
                    al.name = alias_name;
                    al.qname = qualify(alias_name);
                    al.file_path = file_path_;
                    al.start_line = start_line;
                    al.end_line = end_line;
                    al.is_header = is_header_path(file_path_);
                    al.extra_detail = parts[0];
                    uint32_t aid = graph_.add_or_get_node(al);
                    graph_.add_edge(parent_record_id != UINT32_MAX ? parent_record_id : file_node_id_,
                                    aid, EdgeKind::Contains, 1.0f, start_line);
                }
            }
        }
    }

    void parse_record(uint32_t parent_record_id) {
        LexToken kw = advance(); // class / struct / union
        SymbolKind sk = SymbolKind::Struct;
        if (kw.text == "class") sk = SymbolKind::Class;
        else if (kw.text == "union") sk = SymbolKind::Union;

        uint32_t explicit_align = pending_alignas_;
        bool is_tmpl = pending_template_;
        pending_alignas_ = 0;
        pending_template_ = false;

        // Handle alignas(N) right after class/struct keyword
        if (peek().kind == LexKind::Ident && peek().text == "alignas") {
            uint32_t a = try_parse_alignas();
            if (a > explicit_align) explicit_align = a;
        }
        // Skip [[...]] attributes
        while (peek().kind == LexKind::LBracket && peek(1).kind == LexKind::LBracket) {
            skip_balanced(LexKind::LBracket, LexKind::RBracket);
        }

        if (peek().kind != LexKind::Ident) {
            // Anonymous struct/union
            if (peek().kind == LexKind::LBrace) {
                skip_balanced(LexKind::LBrace, LexKind::RBrace);
            }
            if (peek().kind == LexKind::Semicolon) advance();
            return;
        }

        std::string rec_name = advance().text;
        // Skip optional 'final'
        if (peek().kind == LexKind::Ident && peek().text == "final") advance();

        // Forward declaration check: `struct Foo;`
        if (peek().kind == LexKind::Semicolon) {
            advance();
            DeepSymbolNode fwd;
            fwd.kind = sk;
            fwd.name = rec_name;
            fwd.qname = qualify(rec_name);
            fwd.file_path = file_path_;
            fwd.start_line = kw.line;
            fwd.end_line = kw.line;
            fwd.is_header = is_header_path(file_path_);
            fwd.is_template = is_tmpl;
            graph_.add_or_get_node(fwd);
            return;
        }

        // Parse base classes `: public Base1, Base2`
        std::vector<std::string> base_names;
        if (peek().kind == LexKind::Colon) {
            advance();
            while (!eof() && peek().kind != LexKind::LBrace && peek().kind != LexKind::Semicolon) {
                if (peek().kind == LexKind::Ident &&
                    (peek().text == "public" || peek().text == "private" ||
                     peek().text == "protected" || peek().text == "virtual")) {
                    advance();
                    continue;
                }
                if (peek().kind == LexKind::Ident) {
                    std::string bname = advance().text;
                    while (peek().kind == LexKind::DoubleColon) {
                        bname += advance().text;
                        if (peek().kind == LexKind::Ident) bname += advance().text;
                    }
                    if (peek().kind == LexKind::LAngle) {
                        skip_balanced(LexKind::LAngle, LexKind::RAngle);
                    }
                    base_names.push_back(std::move(bname));
                }
                if (peek().kind == LexKind::Comma) advance();
                else if (peek().kind != LexKind::LBrace && peek().kind != LexKind::Semicolon) advance();
            }
        }

        if (peek().kind != LexKind::LBrace) {
            // Possibly a variable of `struct Foo x;`
            skip_to_semicolon_or_rbrace();
            return;
        }

        DeepSymbolNode rec;
        rec.kind = sk;
        rec.name = rec_name;
        rec.qname = qualify(rec_name);
        rec.file_path = file_path_;
        rec.start_line = kw.line;
        rec.is_header = is_header_path(file_path_);
        rec.is_template = is_tmpl;
        rec.layout.explicit_alignas = explicit_align;
        uint32_t rec_id = graph_.add_or_get_node(rec);
        graph_.add_edge(parent_record_id != UINT32_MAX ? parent_record_id : file_node_id_,
                        rec_id, EdgeKind::Contains, 1.0f, kw.line);

        for (const auto& bname : base_names) {
            DeepSymbolNode base_stub;
            base_stub.kind = SymbolKind::Class;
            base_stub.name = bname;
            base_stub.qname = bname;
            uint32_t bid = graph_.add_or_get_node(base_stub);
            graph_.add_edge(rec_id, bid, EdgeKind::Inherits, 1.0f, kw.line);
        }

        advance(); // consume '{'
        scope_stack_.push_back(rec_name);

        TypeLayoutInfo layout;
        layout.explicit_alignas = explicit_align;
        uint32_t cur_offset = 0;
        uint32_t max_align = std::max(1u, explicit_align);
        uint32_t max_union_size = 0;

        while (!eof() && peek().kind != LexKind::RBrace) {
            // Skip access specifiers `public:` / `private:` / `protected:`
            if (peek().kind == LexKind::Ident &&
                (peek().text == "public" || peek().text == "private" || peek().text == "protected") &&
                peek(1).kind == LexKind::Colon) {
                advance();
                advance();
                continue;
            }
            if (peek().kind == LexKind::Semicolon) {
                advance();
                continue;
            }
            if (peek().kind == LexKind::PPDefine || peek().kind == LexKind::PPInclude) {
                parse_top_level_item();
                continue;
            }
            if (peek().kind == LexKind::Ident && peek().text == "template") {
                advance();
                if (peek().kind == LexKind::LAngle) skip_balanced(LexKind::LAngle, LexKind::RAngle);
                pending_template_ = true;
                continue;
            }
            if (peek().kind == LexKind::Ident && peek().text == "friend") {
                skip_to_semicolon_or_rbrace();
                continue;
            }
            if (peek().kind == LexKind::Ident && (peek().text == "class" || peek().text == "struct" || peek().text == "union")) {
                parse_record(rec_id);
                continue;
            }
            if (peek().kind == LexKind::Ident && peek().text == "enum") {
                parse_enum(rec_id);
                continue;
            }
            if (peek().kind == LexKind::Ident && (peek().text == "using" || peek().text == "typedef")) {
                parse_alias(rec_id);
                continue;
            }
            if (peek().kind == LexKind::Ident && peek().text == "static_assert") {
                skip_to_semicolon_or_rbrace();
                continue;
            }

            // Member field or method
            parse_record_member(rec_id, sk == SymbolKind::Union, layout, cur_offset, max_align, max_union_size);
        }

        uint32_t end_line = peek().line;
        if (peek().kind == LexKind::RBrace) advance();
        if (peek().kind == LexKind::Semicolon) advance();
        scope_stack_.pop_back();

        // Finalize struct/class/union layout, tail padding & false-sharing analysis
        uint32_t raw_size = (sk == SymbolKind::Union) ? max_union_size : cur_offset;
        if (raw_size == 0) raw_size = 1;
        uint32_t rem = raw_size % max_align;
        uint32_t tail_pad = (rem == 0) ? 0 : (max_align - rem);
        layout.max_align_bytes = max_align;
        layout.tail_padding_bytes = tail_pad;
        layout.total_size_bytes = raw_size + tail_pad;
        layout.cache_line_span = (layout.total_size_bytes + 63u) / 64u;

        // Detect cache-line straddle and false sharing
        uint32_t atomic_fields_in_same_line = 0;
        std::unordered_map<uint32_t, uint32_t> line_atomic_cnt;
        std::unordered_map<uint32_t, uint32_t> line_total_cnt;
        for (auto& f : layout.fields) {
            if (f.size_bytes > 0) {
                uint32_t start_cl = f.byte_offset / 64u;
                uint32_t end_cl = (f.byte_offset + f.size_bytes - 1u) / 64u;
                if (start_cl != end_cl && f.size_bytes <= 64u) {
                    f.straddles_cache_line = true;
                    ++layout.straddle_field_count;
                    graph_.antipatterns.push_back({
                        AntiPatternKind::CacheLineStraddle,
                        rec_id,
                        file_path_,
                        graph_.nodes[rec_id].qname + "::" + f.name,
                        f.line,
                        0,
                        "field '" + f.name + "' (" + std::to_string(f.size_bytes) + "B at offset " +
                            std::to_string(f.byte_offset) + ") straddles 64B cache line boundary"
                    });
                }
                line_total_cnt[start_cl]++;
                if (f.is_atomic_or_mutex) {
                    line_atomic_cnt[start_cl]++;
                }
            }
        }
        for (const auto& [cl, acnt] : line_atomic_cnt) {
            if (acnt >= 2 || (acnt >= 1 && line_total_cnt[cl] >= 2)) {
                atomic_fields_in_same_line += acnt;
            }
        }
        if (atomic_fields_in_same_line > 0) {
            layout.has_false_sharing_risk = true;
            graph_.antipatterns.push_back({
                AntiPatternKind::FalseSharingRisk,
                rec_id,
                file_path_,
                graph_.nodes[rec_id].qname,
                kw.line,
                0,
                "atomic/mutex field shares 64B cache line with sibling field(s) without alignas(64)"
            });
        }

        graph_.nodes[rec_id].end_line = end_line;
        graph_.nodes[rec_id].layout = std::move(layout);
    }

    void parse_record_member(uint32_t rec_id,
                             bool is_union,
                             TypeLayoutInfo& layout,
                             uint32_t& cur_offset,
                             uint32_t& max_align,
                             uint32_t& max_union_size) {
        size_t save_pos = pos_;
        uint32_t start_line = peek().line;
        uint32_t field_alignas = 0;

        // Quick scan ahead to decide whether this member is a method (has '(' before ';'/'=' at angle/bracket depth 0)
        // or a member field.
        bool is_method = false;
        bool is_static_member = false;
        int angle = 0;
        int bracket = 0;
        size_t scan = pos_;
        while (scan < toks_.size() && toks_[scan].kind != LexKind::Eof) {
            const auto& tk = toks_[scan];
            if (tk.kind == LexKind::Ident && tk.text == "alignas") {
                // skip alignas(...)
                ++scan;
                if (scan < toks_.size() && toks_[scan].kind == LexKind::LParen) {
                    int p = 0;
                    while (scan < toks_.size()) {
                        if (toks_[scan].kind == LexKind::LParen) ++p;
                        else if (toks_[scan].kind == LexKind::RParen) { --p; if (p <= 0) { ++scan; break; } }
                        ++scan;
                    }
                }
                continue;
            }
            if (tk.kind == LexKind::Ident && tk.text == "static" && angle == 0 && bracket == 0) {
                is_static_member = true;
            }
            if (tk.kind == LexKind::LAngle) ++angle;
            else if (tk.kind == LexKind::RAngle && angle > 0) --angle;
            else if (tk.kind == LexKind::LBracket) ++bracket;
            else if (tk.kind == LexKind::RBracket && bracket > 0) --bracket;
            else if (angle == 0 && bracket == 0) {
                if (tk.kind == LexKind::LParen) {
                    is_method = true;
                    break;
                }
                if (tk.kind == LexKind::Semicolon || tk.kind == LexKind::Equals ||
                    tk.kind == LexKind::LBrace || tk.kind == LexKind::RBrace) {
                    is_method = false;
                    break;
                }
            }
            ++scan;
        }

        if (is_method) {
            pos_ = save_pos;
            parse_decl_or_function(rec_id);
            return;
        }

        // Parse member field
        pos_ = save_pos;
        if (peek().kind == LexKind::Ident && peek().text == "alignas") {
            field_alignas = try_parse_alignas();
        }

        std::vector<LexToken> decl_toks;
        while (!eof() && peek().kind != LexKind::Semicolon &&
               peek().kind != LexKind::Equals && peek().kind != LexKind::LBrace &&
               peek().kind != LexKind::RBrace) {
            decl_toks.push_back(advance());
        }
        // Skip initializer (`= ...` or `{ ... }`)
        if (peek().kind == LexKind::Equals) {
            while (!eof() && peek().kind != LexKind::Semicolon && peek().kind != LexKind::RBrace) {
                if (peek().kind == LexKind::LBrace) skip_balanced(LexKind::LBrace, LexKind::RBrace);
                else advance();
            }
        } else if (peek().kind == LexKind::LBrace) {
            skip_balanced(LexKind::LBrace, LexKind::RBrace);
        }
        if (peek().kind == LexKind::Semicolon) advance();
        pending_template_ = false;

        if (decl_toks.size() < 2 || is_static_member) return;

        // Handle optional C array suffix `name[N]`
        uint64_t array_count = 1;
        size_t name_idx = decl_toks.size() - 1;
        if (decl_toks.back().kind == LexKind::RBracket) {
            // Find matching '['
            size_t k = decl_toks.size() - 1;
            while (k > 0 && decl_toks[k].kind != LexKind::LBracket) --k;
            if (k > 0 && decl_toks[k].kind == LexKind::LBracket) {
                if (k + 1 < decl_toks.size() - 1 && decl_toks[k + 1].kind == LexKind::Number) {
                    uint64_t cnt = 1;
                    if (parse_u64(decl_toks[k + 1].text, cnt) && cnt > 0 && cnt <= 1048576) {
                        array_count = cnt;
                    }
                }
                name_idx = k - 1;
            }
        }
        if (name_idx == 0 || decl_toks[name_idx].kind != LexKind::Ident) return;

        std::string field_name = decl_toks[name_idx].text;
        std::string type_name;
        for (size_t k = 0; k < name_idx; ++k) {
            const auto& tk = decl_toks[k];
            if (!type_name.empty() && tk.kind != LexKind::DoubleColon &&
                tk.kind != LexKind::LAngle && tk.kind != LexKind::RAngle &&
                tk.kind != LexKind::Comma &&
                type_name.back() != ':' && type_name.back() != '<') {
                type_name += ' ';
            }
            type_name += tk.text;
        }

        auto sa = estimate_type_size_align(type_name, graph_);
        uint32_t f_size = static_cast<uint32_t>(sa.size * array_count);
        uint32_t f_align = std::max(sa.align, field_alignas);
        if (f_align == 0) f_align = 1;

        FieldLayout fl;
        fl.name = field_name;
        fl.type_name = type_name;
        fl.line = start_line;
        fl.size_bytes = f_size;
        fl.align_bytes = f_align;
        fl.is_atomic_or_mutex = sa.is_atomic_or_mutex;
        fl.is_pointer_or_ref = sa.is_pointer_or_ref;

        if (is_union) {
            fl.byte_offset = 0;
            fl.padding_before = 0;
            if (f_size > max_union_size) max_union_size = f_size;
        } else {
            uint32_t rem = cur_offset % f_align;
            uint32_t pad = (rem == 0) ? 0 : (f_align - rem);
            fl.padding_before = pad;
            fl.byte_offset = cur_offset + pad;
            layout.internal_padding_bytes += pad;
            cur_offset = fl.byte_offset + f_size;
        }
        if (f_align > max_align) max_align = f_align;
        layout.fields.push_back(fl);

        DeepSymbolNode fnode;
        fnode.kind = SymbolKind::Field;
        fnode.name = field_name;
        fnode.qname = qualify(field_name);
        fnode.file_path = file_path_;
        fnode.start_line = start_line;
        fnode.end_line = start_line;
        fnode.is_header = is_header_path(file_path_);
        fnode.extra_detail = type_name;
        uint32_t fid = graph_.add_or_get_node(fnode);
        graph_.add_edge(rec_id, fid, EdgeKind::HasField, 1.0f, start_line);

        // USES_TYPE edge if referenced type exists in graph
        if (auto tid = graph_.find_by_qname(type_name); tid.has_value()) {
            graph_.add_edge(rec_id, *tid, EdgeKind::UsesType, 1.0f, start_line);
        }
    }

    void parse_decl_or_function(uint32_t parent_record_id) {
        uint32_t start_line = peek().line;
        bool is_tmpl = pending_template_;
        pending_template_ = false;
        pending_alignas_ = 0;

        FunctionMetrics fm;
        std::vector<LexToken> prefix_toks;

        // Collect tokens up to '(' or ';' or '{' or '='
        int angle = 0;
        while (!eof()) {
            const LexToken& tk = peek();
            if (tk.kind == LexKind::LAngle) ++angle;
            else if (tk.kind == LexKind::RAngle && angle > 0) --angle;
            else if (angle == 0) {
                if (tk.kind == LexKind::LParen || tk.kind == LexKind::Semicolon ||
                    tk.kind == LexKind::LBrace || tk.kind == LexKind::RBrace ||
                    tk.kind == LexKind::Equals) {
                    break;
                }
            }
            if (tk.kind == LexKind::Ident) {
                if (tk.text == "inline") fm.is_inline = true;
                else if (tk.text == "constexpr" || tk.text == "consteval") fm.is_constexpr = true;
                else if (tk.text == "virtual") fm.is_virtual = true;
                else if (tk.text == "static") fm.is_static = true;
            }
            prefix_toks.push_back(advance());
        }

        if (peek().kind != LexKind::LParen) {
            skip_to_semicolon_or_rbrace();
            return;
        }

        // Must have a valid function name before '('
        if (prefix_toks.empty()) {
            skip_balanced(LexKind::LParen, LexKind::RParen);
            skip_to_semicolon_or_rbrace();
            return;
        }

        // Extract function name (could be `Class::method`, `~Class`, `operator+`, or simple ident)
        std::string fn_name;
        size_t name_start = prefix_toks.size() - 1;
        if (prefix_toks[name_start].kind == LexKind::Ident) {
            fn_name = prefix_toks[name_start].text;
            while (name_start >= 2 &&
                   prefix_toks[name_start - 1].kind == LexKind::DoubleColon &&
                   prefix_toks[name_start - 2].kind == LexKind::Ident) {
                fn_name = prefix_toks[name_start - 2].text + "::" + fn_name;
                name_start -= 2;
            }
            if (name_start >= 1 && prefix_toks[name_start - 1].kind == LexKind::Tilde) {
                fn_name = "~" + fn_name;
                --name_start;
            }
        } else {
            skip_balanced(LexKind::LParen, LexKind::RParen);
            skip_to_semicolon_or_rbrace();
            return;
        }

        if (is_keyword_non_call(fn_name)) {
            skip_balanced(LexKind::LParen, LexKind::RParen);
            skip_to_semicolon_or_rbrace();
            return;
        }

        // Return type from tokens before name_start
        for (size_t k = 0; k < name_start; ++k) {
            const auto& tk = prefix_toks[k];
            if (tk.text == "inline" || tk.text == "constexpr" || tk.text == "virtual" ||
                tk.text == "static" || tk.text == "explicit") {
                continue;
            }
            if (!fm.return_type.empty()) fm.return_type += ' ';
            fm.return_type += tk.text;
        }

        // Parse parameter list to count parameters and referenced types
        advance(); // '('
        int pdepth = 1;
        uint32_t commas = 0;
        bool has_param_tokens = false;
        std::vector<std::string> param_idents;
        while (!eof() && pdepth > 0) {
            const LexToken& tk = advance();
            if (tk.kind == LexKind::LParen) ++pdepth;
            else if (tk.kind == LexKind::RParen) {
                --pdepth;
                if (pdepth == 0) break;
            } else if (pdepth == 1) {
                has_param_tokens = true;
                if (tk.kind == LexKind::Comma) ++commas;
                else if (tk.kind == LexKind::Ident) param_idents.push_back(tk.text);
            }
        }
        fm.param_count = has_param_tokens ? (commas + 1u) : 0u;
        if (fm.param_count == 1 && param_idents.size() == 1 && param_idents[0] == "void") {
            fm.param_count = 0;
        }

        // Parse trailing qualifiers (`const`, `noexcept`, `override`, `final`, `-> RetType`, `: member_init(...)`)
        while (!eof() && peek().kind != LexKind::LBrace && peek().kind != LexKind::Semicolon) {
            if (peek().kind == LexKind::Ident && peek().text == "noexcept") {
                fm.is_noexcept = true;
                advance();
                if (peek().kind == LexKind::LParen) skip_balanced(LexKind::LParen, LexKind::RParen);
                continue;
            }
            if (peek().kind == LexKind::Equals) {
                // `= default;` or `= delete;` or `= 0;`
                advance();
                while (!eof() && peek().kind != LexKind::Semicolon) advance();
                break;
            }
            if (peek().kind == LexKind::LParen) {
                skip_balanced(LexKind::LParen, LexKind::RParen);
                continue;
            }
            advance();
        }

        bool is_method = (parent_record_id != UINT32_MAX) || (fn_name.find("::") != std::string::npos);
        DeepSymbolNode fnode;
        fnode.kind = is_method ? SymbolKind::Method : SymbolKind::Function;
        size_t dc = fn_name.rfind("::");
        fnode.name = (dc == std::string::npos) ? fn_name : fn_name.substr(dc + 2);
        fnode.qname = qualify(fn_name);
        fnode.file_path = file_path_;
        fnode.start_line = start_line;
        fnode.end_line = peek().line;
        fnode.is_header = is_header_path(file_path_);
        fnode.is_template = is_tmpl;
        fnode.fn = fm;

        size_t body_start = pos_;
        size_t body_end = pos_;
        if (peek().kind == LexKind::LBrace) {
            body_start = pos_;
            skip_balanced(LexKind::LBrace, LexKind::RBrace);
            body_end = pos_;
            fnode.end_line = toks_[body_end > 0 ? body_end - 1 : 0].line;
        } else if (peek().kind == LexKind::Semicolon) {
            advance();
        }

        uint32_t fn_id = graph_.add_or_get_node(fnode);
        if (parent_record_id != UINT32_MAX) {
            graph_.add_edge(parent_record_id, fn_id, EdgeKind::HasMethod, 1.0f, start_line);
        } else {
            graph_.add_edge(file_node_id_, fn_id, EdgeKind::Contains, 1.0f, start_line);
            if (dc != std::string::npos) {
                std::string owner_qname = qualify(fn_name.substr(0, dc));
                if (auto oid = graph_.find_by_qname(owner_qname); oid.has_value()) {
                    graph_.add_edge(*oid, fn_id, EdgeKind::HasMethod, 1.0f, start_line);
                }
            }
        }

        // Link USES_TYPE for return type & params if present in graph
        if (!fm.return_type.empty()) {
            if (auto tid = graph_.find_by_qname(fm.return_type); tid.has_value()) {
                graph_.add_edge(fn_id, *tid, EdgeKind::UsesType, 1.0f, start_line);
            }
        }

        // Analyze function body for loop depth, branches, calls, and HPC/Memory/IO anti-patterns
        if (body_end > body_start) {
            analyze_function_body(fn_id, body_start, body_end);
        }
    }

    void analyze_function_body(uint32_t fn_id, size_t start_idx, size_t end_idx) {
        auto& fn = graph_.nodes[fn_id].fn;
        const std::string fn_qname = graph_.nodes[fn_id].qname;

        // First pass: detect whether reserve() is called and collect local string variable names
        bool has_reserve_call = false;
        std::unordered_set<std::string> string_vars;
        for (size_t i = start_idx; i < end_idx; ++i) {
            const auto& tk = toks_[i];
            if (tk.kind == LexKind::Ident && tk.text == "reserve" &&
                i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen) {
                has_reserve_call = true;
            }
            if (tk.kind == LexKind::Ident && tk.text == "string" &&
                i + 1 < end_idx && toks_[i + 1].kind == LexKind::Ident) {
                string_vars.insert(toks_[i + 1].text);
            }
            // Local fixed-size stack array detection: `Type name[N]`
            if (tk.kind == LexKind::Ident && i + 3 < end_idx &&
                toks_[i + 1].kind == LexKind::LBracket &&
                toks_[i + 2].kind == LexKind::Number &&
                toks_[i + 3].kind == LexKind::RBracket &&
                i > start_idx && toks_[i - 1].kind == LexKind::Ident) {
                uint64_t arr_n = 0;
                if (parse_u64(toks_[i + 2].text, arr_n) && arr_n > 0 && arr_n <= 1048576) {
                    auto sa = estimate_type_size_align(toks_[i - 1].text, graph_);
                    uint64_t bytes = static_cast<uint64_t>(sa.size) * arr_n;
                    fn.estimated_stack_bytes += static_cast<uint32_t>(std::min<uint64_t>(bytes, 1u << 24));
                }
            }
        }

        if (fn.estimated_stack_bytes >= 4096u) {
            graph_.antipatterns.push_back({
                AntiPatternKind::LargeStackFrame,
                fn_id,
                file_path_,
                fn_qname,
                graph_.nodes[fn_id].start_line,
                0,
                "estimated local stack frame " + std::to_string(fn.estimated_stack_bytes) + " bytes (>= 4096B)"
            });
        }

        // Second pass: brace-tracked loop depth, branch count, calls, and hot-loop anti-patterns
        std::vector<bool> brace_is_loop;
        bool pending_loop_body = false;
        uint32_t loop_depth = 0;
        std::unordered_set<std::string> emitted_calls;

        for (size_t i = start_idx; i < end_idx; ++i) {
            const auto& tk = toks_[i];

            if (tk.kind == LexKind::LBrace) {
                brace_is_loop.push_back(pending_loop_body);
                if (pending_loop_body) {
                    ++loop_depth;
                    if (loop_depth > fn.max_loop_depth) fn.max_loop_depth = loop_depth;
                    pending_loop_body = false;
                }
                continue;
            }
            if (tk.kind == LexKind::RBrace) {
                if (!brace_is_loop.empty()) {
                    if (brace_is_loop.back() && loop_depth > 0) --loop_depth;
                    brace_is_loop.pop_back();
                }
                continue;
            }

            if (tk.kind == LexKind::Ident && (tk.text == "for" || tk.text == "while")) {
                // Advance past loop header `(...)`
                size_t j = i + 1;
                if (j < end_idx && toks_[j].kind == LexKind::LParen) {
                    int p = 0;
                    while (j < end_idx) {
                        if (toks_[j].kind == LexKind::LParen) ++p;
                        else if (toks_[j].kind == LexKind::RParen) { --p; if (p <= 0) { ++j; break; } }
                        ++j;
                    }
                }
                if (j < end_idx && toks_[j].kind == LexKind::LBrace) {
                    pending_loop_body = true;
                } else {
                    // Single-statement loop still contributes depth >= 1
                    if (loop_depth + 1 > fn.max_loop_depth) fn.max_loop_depth = loop_depth + 1;
                }
                continue;
            }
            if (tk.kind == LexKind::Ident && tk.text == "do") {
                pending_loop_body = true;
                continue;
            }

            // Branch counting
            if ((tk.kind == LexKind::Ident && (tk.text == "if" || tk.text == "switch" || tk.text == "case")) ||
                tk.kind == LexKind::Question || tk.kind == LexKind::LogicAnd || tk.kind == LexKind::LogicOr) {
                ++fn.branch_count;
            }

            // Outgoing CALLS edges
            if (tk.kind == LexKind::Ident && i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen &&
                !is_keyword_non_call(tk.text)) {
                if (emitted_calls.insert(tk.text).second) {
                    if (auto cid = graph_.find_by_qname(tk.text); cid.has_value() && *cid != fn_id) {
                        graph_.add_edge(fn_id, *cid, EdgeKind::Calls, 1.0f, tk.line);
                    } else if (auto cid2 = graph_.find_by_qname(qualify(tk.text)); cid2.has_value() && *cid2 != fn_id) {
                        graph_.add_edge(fn_id, *cid2, EdgeKind::Calls, 1.0f, tk.line);
                    }
                }
            }

            // Hot-loop anti-patterns (loop_depth > 0)
            if (loop_depth > 0) {
                // 1. Heap allocation: `new`, `malloc`, `calloc`, `realloc`
                if (tk.kind == LexKind::Ident &&
                    (tk.text == "new" || (is_heap_alloc_name(tk.text) && i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen))) {
                    ++fn.loop_alloc_count;
                    graph_.antipatterns.push_back({
                        AntiPatternKind::LoopHeapAlloc,
                        fn_id,
                        file_path_,
                        fn_qname,
                        tk.line,
                        loop_depth,
                        "heap allocation '" + tk.text + "' inside loop (depth " + std::to_string(loop_depth) + ")"
                    });
                }

                // 2. Unreserved vector/container growth: push_back / emplace_back without reserve()
                if (tk.kind == LexKind::Ident &&
                    (tk.text == "push_back" || tk.text == "emplace_back") &&
                    !has_reserve_call &&
                    i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen) {
                    ++fn.loop_alloc_count;
                    graph_.antipatterns.push_back({
                        AntiPatternKind::LoopUnreservedGrow,
                        fn_id,
                        file_path_,
                        fn_qname,
                        tk.line,
                        loop_depth,
                        "'" + tk.text + "' inside loop without prior reserve()"
                    });
                }

                // 3. String concatenation in loop
                if (tk.kind == LexKind::PlusEquals && i > start_idx && toks_[i - 1].kind == LexKind::Ident) {
                    bool lhs_is_str = string_vars.count(toks_[i - 1].text) > 0;
                    bool rhs_is_str = (i + 1 < end_idx) &&
                                      (toks_[i + 1].kind == LexKind::StringLit ||
                                       (toks_[i + 1].kind == LexKind::Ident && string_vars.count(toks_[i + 1].text) > 0));
                    if (lhs_is_str || rhs_is_str) {
                        ++fn.loop_alloc_count;
                        graph_.antipatterns.push_back({
                            AntiPatternKind::LoopStringConcat,
                            fn_id,
                            file_path_,
                            fn_qname,
                            tk.line,
                            loop_depth,
                            "string concatenation '+=' on '" + toks_[i - 1].text + "' inside loop"
                        });
                    }
                }

                // 4. Syscalls / unbuffered I/O in loop
                if (tk.kind == LexKind::Ident && is_io_syscall_name(tk.text) &&
                    i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen) {
                    bool is_member_call = (i > start_idx && (toks_[i - 1].kind == LexKind::Dot || toks_[i - 1].kind == LexKind::Arrow));
                    if (!is_member_call || tk.text == "read" || tk.text == "write") {
                        ++fn.loop_io_syscall_count;
                        graph_.antipatterns.push_back({
                            AntiPatternKind::LoopSyscallIo,
                            fn_id,
                            file_path_,
                            fn_qname,
                            tk.line,
                            loop_depth,
                            "syscall/unbuffered I/O '" + tk.text + "()' inside loop (depth " + std::to_string(loop_depth) + ")"
                        });
                    }
                }

                // 5. Lock acquisition in loop
                if (tk.kind == LexKind::Ident && is_lock_token(tk.text)) {
                    bool is_lock_use = (tk.text != "lock") ||
                                       (i > start_idx && (toks_[i - 1].kind == LexKind::Dot || toks_[i - 1].kind == LexKind::Arrow) &&
                                        i + 1 < end_idx && toks_[i + 1].kind == LexKind::LParen);
                    if (is_lock_use) {
                        ++fn.loop_lock_count;
                        graph_.antipatterns.push_back({
                            AntiPatternKind::LoopLockAcquire,
                            fn_id,
                            file_path_,
                            fn_qname,
                            tk.line,
                            loop_depth,
                            "lock/mutex '" + tk.text + "' acquired inside loop (depth " + std::to_string(loop_depth) + ")"
                        });
                    }
                }

                // 6. Pointer-chasing (`a->b->c` or `->next`)
                if (tk.kind == LexKind::Arrow && i + 1 < end_idx && toks_[i + 1].kind == LexKind::Ident) {
                    bool chained = (i + 2 < end_idx && toks_[i + 2].kind == LexKind::Arrow);
                    bool linked_step = (toks_[i + 1].text == "next" || toks_[i + 1].text == "prev" ||
                                        toks_[i + 1].text == "parent" || toks_[i + 1].text == "left" ||
                                        toks_[i + 1].text == "right");
                    if (chained || linked_step) {
                        ++fn.pointer_chase_count;
                        graph_.antipatterns.push_back({
                            AntiPatternKind::PointerChaseAos,
                            fn_id,
                            file_path_,
                            fn_qname,
                            tk.line,
                            loop_depth,
                            "pointer-chasing dereference '->" + toks_[i + 1].text + "' inside loop"
                        });
                    }
                }
            }
        }
    }
};

/* ============================================================================
 * Safe fork/execvp Pipe Capture (Zero Shell Injection)
 * ========================================================================== */

struct ProcResult {
    bool        spawned   = false;
    int         exit_code = -1;
    std::string output;
    std::string error;
};

ProcResult run_process_capture(const std::vector<std::string>& args,
                               bool capture_stderr,
                               size_t max_bytes = 32u * 1024u * 1024u) {
    ProcResult res;
    if (args.empty()) {
        res.error = "empty_argv";
        return res;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        res.error = "pipe_failed";
        return res;
    }

    std::vector<char*> c_args;
    c_args.reserve(args.size() + 1);
    for (const auto& s : args) {
        c_args.push_back(const_cast<char*>(s.c_str()));
    }
    c_args.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        res.error = "spawn_file_actions_failed";
        return res;
    }
    if (capture_stderr) {
        (void)posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
        (void)posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null",
                                              O_WRONLY, 0);
    } else {
        (void)posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
        (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null",
                                              O_WRONLY, 0);
    }
    (void)posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    (void)posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    pid_t pid = -1;
    /* Zero-trust child environment: no inherited SKIP_* hatch. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawnp(&pid, c_args[0], &actions, nullptr, c_args.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        res.error = std::string("spawn_failed:") + std::strerror(spawn_rc);
        return res;
    }

    // Parent process
    close(pipefd[1]);
    res.spawned = true;
    char buf[8192];
    for (;;) {
        ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
        if (n > 0) {
            if (res.output.size() < max_bytes) {
                size_t to_add = std::min<size_t>(static_cast<size_t>(n), max_bytes - res.output.size());
                res.output.append(buf, to_add);
            }
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            break;
        }
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.exit_code = -1;
    }
    return res;
}

bool is_avx2_fma_mnemonic(std::string_view m) noexcept {
    static constexpr std::array<std::string_view, 28> kPrefixes = {
        "vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vadd", "vsub", "vmul", "vdiv",
        "vpadd", "vpsub", "vpmul", "vmovdqu", "vmovdqa", "vmovapd", "vmovaps",
        "vmovupd", "vmovups", "vperm", "vshuf", "vpbroadcast", "vbroadcast",
        "vpand", "vpor", "vpxor", "vextract", "vinsert", "vmax", "vmin"
    };
    for (auto p : kPrefixes) {
        if (has_prefix(m, p)) return true;
    }
    return false;
}

std::string strip_demangled_params(std::string_view demangled) {
    size_t lp = demangled.find('(');
    std::string_view base = (lp == std::string_view::npos) ? demangled : demangled.substr(0, lp);
    // Strip leading return type if present (last space before '(')
    size_t sp = base.rfind(' ');
    if (sp != std::string_view::npos && sp + 1 < base.size()) {
        base = base.substr(sp + 1);
    }
    return std::string(base);
}

} // namespace

/* ============================================================================
 * String Name Helpers
 * ========================================================================== */

std::string_view symbol_kind_name(SymbolKind k) noexcept {
    switch (k) {
        case SymbolKind::File:      return "file";
        case SymbolKind::Header:    return "header";
        case SymbolKind::Namespace: return "namespace";
        case SymbolKind::Class:     return "class";
        case SymbolKind::Struct:    return "struct";
        case SymbolKind::Union:     return "union";
        case SymbolKind::Enum:      return "enum";
        case SymbolKind::Field:     return "field";
        case SymbolKind::Method:    return "method";
        case SymbolKind::Function:  return "function";
        case SymbolKind::Template:  return "template";
        case SymbolKind::Macro:     return "macro";
        case SymbolKind::TypeAlias: return "type_alias";
    }
    return "unknown";
}

std::string_view edge_kind_name(EdgeKind k) noexcept {
    switch (k) {
        case EdgeKind::Includes:  return "INCLUDES";
        case EdgeKind::Inherits:  return "INHERITS";
        case EdgeKind::HasField:  return "HAS_FIELD";
        case EdgeKind::HasMethod: return "HAS_METHOD";
        case EdgeKind::Calls:     return "CALLS";
        case EdgeKind::UsesType:  return "USES_TYPE";
        case EdgeKind::DefinedIn: return "DEFINED_IN";
        case EdgeKind::Contains:  return "CONTAINS";
    }
    return "UNKNOWN";
}

std::string_view antipattern_kind_name(AntiPatternKind k) noexcept {
    switch (k) {
        case AntiPatternKind::LoopHeapAlloc:      return "loop_heap_alloc";
        case AntiPatternKind::LoopUnreservedGrow: return "loop_unreserved_grow";
        case AntiPatternKind::LoopStringConcat:   return "loop_string_concat";
        case AntiPatternKind::LoopSyscallIo:      return "loop_syscall_io";
        case AntiPatternKind::LoopLockAcquire:    return "loop_lock_acquire";
        case AntiPatternKind::PointerChaseAos:    return "pointer_chase_aos";
        case AntiPatternKind::LargeStackFrame:    return "large_stack_frame";
        case AntiPatternKind::CacheLineStraddle:  return "cache_line_straddle";
        case AntiPatternKind::FalseSharingRisk:   return "false_sharing_risk";
    }
    return "unknown";
}

std::string_view severity_name(Severity s) noexcept {
    switch (s) {
        case Severity::Info:     return "INFO";
        case Severity::Low:      return "LOW";
        case Severity::Medium:   return "MEDIUM";
        case Severity::High:     return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    return "INFO";
}

/* ============================================================================
 * DeepSymbolGraph Methods
 * ========================================================================== */

uint32_t DeepSymbolGraph::add_or_get_node(const DeepSymbolNode& node) {
    if (!node.qname.empty()) {
        auto it = qname_to_id.find(node.qname);
        if (it != qname_to_id.end()) {
            auto& existing = nodes[it->second];
            // Merge richer definition info into an earlier forward decl / stub
            if (existing.start_line == 0 && node.start_line > 0) {
                existing.file_path = node.file_path;
                existing.start_line = node.start_line;
                existing.end_line = node.end_line;
                existing.is_header = node.is_header;
            }
            if (node.end_line > existing.end_line && existing.file_path == node.file_path) {
                existing.end_line = node.end_line;
            }
            if (existing.layout.fields.empty() && !node.layout.fields.empty()) {
                existing.layout = node.layout;
            }
            if (existing.fn.return_type.empty() && !node.fn.return_type.empty()) {
                existing.fn = node.fn;
            }
            if (node.is_template) existing.is_template = true;
            return it->second;
        }
    }

    uint32_t id = static_cast<uint32_t>(nodes.size());
    DeepSymbolNode copy = node;
    copy.id = id;
    nodes.push_back(std::move(copy));
    if (!nodes[id].qname.empty()) {
        qname_to_id[nodes[id].qname] = id;
    }
    if ((nodes[id].kind == SymbolKind::File || nodes[id].kind == SymbolKind::Header) &&
        !nodes[id].file_path.empty()) {
        file_to_id[nodes[id].file_path] = id;
    }
    return id;
}

void DeepSymbolGraph::add_edge(uint32_t src, uint32_t dst, EdgeKind kind, float weight, uint32_t line) {
    if (src >= nodes.size() || dst >= nodes.size()) return;
    edges.push_back({src, dst, kind, weight, line});
}

std::optional<uint32_t> DeepSymbolGraph::find_by_qname(std::string_view qname) const {
    auto it = qname_to_id.find(std::string(qname));
    if (it == qname_to_id.end()) return std::nullopt;
    return it->second;
}

std::optional<uint32_t> DeepSymbolGraph::find_enclosing_function(std::string_view file_path,
                                                                 uint32_t line) const {
    std::string_view target_base = basename_sv(file_path);
    uint32_t best_id = UINT32_MAX;
    uint32_t best_span = UINT32_MAX;

    for (const auto& nd : nodes) {
        if (nd.kind != SymbolKind::Function && nd.kind != SymbolKind::Method) continue;
        if (nd.start_line == 0 || nd.end_line < nd.start_line) continue;
        if (line < nd.start_line || line > nd.end_line) continue;

        bool path_match = (nd.file_path == file_path) ||
                          (basename_sv(nd.file_path) == target_base) ||
                          has_suffix(file_path, nd.file_path) ||
                          has_suffix(nd.file_path, file_path);
        if (!path_match) continue;

        uint32_t span = nd.end_line - nd.start_line;
        if (span < best_span) {
            best_span = span;
            best_id = nd.id;
        }
    }
    if (best_id == UINT32_MAX) return std::nullopt;
    return best_id;
}

void DeepSymbolGraph::compute_include_fanout() {
    const size_t n = nodes.size();
    std::vector<std::vector<uint32_t>> inc_adj(n);

    // Build header lookup by suffix/basename so `#include "cyber/core.hpp"` links to ingested `include/cyber/core.hpp`
    std::unordered_map<std::string, uint32_t> header_by_base;
    for (const auto& nd : nodes) {
        if (nd.kind == SymbolKind::Header || nd.kind == SymbolKind::File) {
            if (!nd.file_path.empty()) {
                header_by_base[std::string(basename_sv(nd.file_path))] = nd.id;
            }
        }
    }

    for (const auto& e : edges) {
        if (e.kind == EdgeKind::Includes) {
            inc_adj[e.src].push_back(e.dst);
            // Also bridge stub header node `header:cyber/core.hpp` to actual parsed file node
            std::string b = std::string(basename_sv(nodes[e.dst].file_path));
            auto it = header_by_base.find(b);
            if (it != header_by_base.end() && it->second != e.dst) {
                inc_adj[e.dst].push_back(it->second);
            }
        }
    }

    // Count symbols contained per file/header
    std::vector<uint32_t> sym_count(n, 0);
    for (const auto& e : edges) {
        if (e.kind == EdgeKind::Contains && e.src < n) {
            sym_count[e.src]++;
        }
    }

    // BFS transitive include fan-out
    for (size_t i = 0; i < n; ++i) {
        if (nodes[i].kind != SymbolKind::File && nodes[i].kind != SymbolKind::Header) continue;
        std::vector<uint8_t> vis(n, 0);
        std::queue<uint32_t> q;
        vis[i] = 1;
        q.push(static_cast<uint32_t>(i));
        uint32_t reachable_headers = 0;
        uint32_t transitive_syms = 0;
        while (!q.empty()) {
            uint32_t u = q.front();
            q.pop();
            for (uint32_t v : inc_adj[u]) {
                if (!vis[v]) {
                    vis[v] = 1;
                    ++reachable_headers;
                    transitive_syms += sym_count[v];
                    q.push(v);
                }
            }
        }
        nodes[i].include_fanout = reachable_headers;
        // Header bloat score: saturating [0, 1] function of transitive headers + pulled symbols
        float raw = static_cast<float>(reachable_headers) * 0.08f +
                    static_cast<float>(transitive_syms) * 0.004f;
        nodes[i].header_bloat_score = raw / (1.0f + raw);
    }
}

cyber::cognitive::CsrGraphView DeepSymbolGraph::to_csr_view() const {
    cyber::cognitive::CsrGraphView csr;
    const uint32_t n = static_cast<uint32_t>(nodes.size());
    csr.num_nodes = n;
    csr.row_offsets.assign(n + 1, 0);

    for (const auto& e : edges) {
        if (e.src < n && e.dst < n) {
            csr.row_offsets[e.src + 1]++;
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        csr.row_offsets[i + 1] += csr.row_offsets[i];
    }

    const uint32_t m = csr.row_offsets[n];
    csr.col_indices.resize(m);
    csr.edge_family.resize(m);
    csr.edge_dir.assign(m, 0);

    std::vector<uint32_t> cur = csr.row_offsets;
    for (const auto& e : edges) {
        if (e.src < n && e.dst < n) {
            uint32_t idx = cur[e.src]++;
            csr.col_indices[idx] = e.dst;
            csr.edge_family[idx] = static_cast<uint8_t>(static_cast<uint8_t>(e.kind) % cyber::cognitive::kNumFamilies);
        }
    }
    return csr;
}

size_t DeepSymbolGraph::export_to_hyper_kg(cyber::kg::HyperKG& kg, std::string_view repo_name) const {
    std::vector<uint32_t> map_id(nodes.size(), UINT32_MAX);
    size_t added = 0;
    for (const auto& nd : nodes) {
        cyber::kg::KgNode kn;
        kn.kind = std::string(symbol_kind_name(nd.kind));
        kn.name = nd.name;
        kn.qname = nd.qname;
        kn.path = nd.file_path;
        kn.usr = nd.qname;
        kn.cid = cyber::kg::compute_symbol_cid(repo_name, kn.kind, kn.qname, kn.path, kn.usr);
        kn.lang = cyber::kg::SourceLanguage::Cpp;
        kn.span.start_line = nd.start_line;
        kn.span.end_line = nd.end_line;
        uint32_t kid = kg.add_node(kn);
        if (kid != UINT32_MAX) {
            map_id[nd.id] = kid;
            ++added;
        }
    }
    for (const auto& e : edges) {
        if (e.src < map_id.size() && e.dst < map_id.size() &&
            map_id[e.src] != UINT32_MAX && map_id[e.dst] != UINT32_MAX) {
            auto fam = (e.kind == EdgeKind::Calls) ? cyber::kg::RelationFamily::Functional
                                                   : cyber::kg::RelationFamily::Structural;
            kg.add_edge(map_id[e.src], map_id[e.dst], fam, edge_kind_name(e.kind),
                        static_cast<uint16_t>(e.kind), e.weight);
        }
    }
    return added;
}

/* ============================================================================
 * DeepSymbolGraphIngestor Implementation
 * ========================================================================== */

void DeepSymbolGraphIngestor::ingest_source(DeepSymbolGraph& graph,
                                            std::string_view file_path,
                                            std::string_view content) const {
    const bool hdr = is_header_path(file_path);
    DeepSymbolNode fnode;
    fnode.kind = hdr ? SymbolKind::Header : SymbolKind::File;
    fnode.name = std::string(basename_sv(file_path));
    fnode.qname = (hdr ? "file_hdr:" : "file_src:") + std::string(file_path);
    fnode.file_path = std::string(file_path);
    fnode.start_line = 1;
    fnode.is_header = hdr;
    uint32_t fid = graph.add_or_get_node(fnode);

    auto tokens = lex_cpp23(content);
    if (!tokens.empty()) {
        graph.nodes[fid].end_line = tokens.back().line;
    }

    CppStructuralParser parser(graph, file_path, fid, tokens);
    parser.parse_translation_unit();
}

bool DeepSymbolGraphIngestor::ingest_file(DeepSymbolGraph& graph, const std::string& file_path) const {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ingest_source(graph, file_path, oss.str());
    return true;
}

size_t DeepSymbolGraphIngestor::ingest_directory(DeepSymbolGraph& graph,
                                                 const std::string& dir_path,
                                                 bool recursive) const {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(dir_path, ec) || !fs::is_directory(dir_path, ec)) return 0;

    std::vector<std::string> headers;
    std::vector<std::string> sources;

    auto collect = [&](const fs::directory_entry& ent) {
        if (!ent.is_regular_file(ec)) return;
        std::string p = ent.path().string();
        if (is_header_path(p)) headers.push_back(std::move(p));
        else if (is_cpp_source_path(p)) sources.push_back(std::move(p));
    };

    if (recursive) {
        for (const auto& ent : fs::recursive_directory_iterator(dir_path, ec)) {
            collect(ent);
        }
    } else {
        for (const auto& ent : fs::directory_iterator(dir_path, ec)) {
            collect(ent);
        }
    }

    // Sort deterministically; ingest headers before sources so struct layouts are known
    std::sort(headers.begin(), headers.end());
    std::sort(sources.begin(), sources.end());

    size_t count = 0;
    for (const auto& p : headers) {
        if (ingest_file(graph, p)) ++count;
    }
    for (const auto& p : sources) {
        if (ingest_file(graph, p)) ++count;
    }
    return count;
}

CompilerOptInfoResult DeepSymbolGraphIngestor::ingest_compiler_opt_info(
    const std::string& cpp_path,
    const std::string& include_dir,
    DeepSymbolGraph* graph) const {
    CompilerOptInfoResult res;
    res.source_path = cpp_path;

    std::error_code ec;
    if (!std::filesystem::exists(cpp_path, ec)) {
        res.status = "NODATA:source_file_not_found";
        return res;
    }

    std::vector<std::string> argv = {
        "g++",
        "-std=c++23",
        "-O3",
        "-mavx2",
        "-mfma",
        "-fopt-info-vec-optimized",
        "-fopt-info-vec-missed",
        "-S",
        "-o",
        "/dev/null",
        "-I" + include_dir,
        cpp_path
    };

    auto proc = run_process_capture(argv, /*capture_stderr=*/true);
    if (!proc.spawned) {
        res.status = "NODATA:spawn_failed_" + proc.error;
        return res;
    }
    if (proc.exit_code == 127) {
        res.status = "NODATA:compiler_not_found";
        return res;
    }
    if (proc.exit_code != 0) {
        res.status = "NODATA:compiler_exit_" + std::to_string(proc.exit_code);
        return res;
    }

    // Parse zero-regex lines: `<file>:<line>:<col>: optimized: <msg>` or `missed:`
    std::string_view out(proc.output);
    size_t pos = 0;
    while (pos < out.size()) {
        size_t nl = out.find('\n', pos);
        if (nl == std::string_view::npos) nl = out.size();
        std::string_view line_sv = trim_sv(out.substr(pos, nl - pos));
        pos = nl + 1;
        if (line_sv.empty()) continue;

        size_t opt_tag = line_sv.find(": optimized: ");
        size_t mis_tag = line_sv.find(": missed: ");
        bool is_opt = false;
        size_t tag_pos = std::string_view::npos;
        size_t tag_len = 0;

        if (opt_tag != std::string_view::npos) {
            is_opt = true;
            tag_pos = opt_tag;
            tag_len = 13; // ": optimized: "
        } else if (mis_tag != std::string_view::npos) {
            is_opt = false;
            tag_pos = mis_tag;
            tag_len = 10; // ": missed: "
        } else {
            continue;
        }

        std::string_view loc = line_sv.substr(0, tag_pos);
        std::string_view msg = line_sv.substr(tag_pos + tag_len);

        // Parse `<file>:<line>:<col>` from right to left
        size_t c2 = loc.rfind(':');
        if (c2 == std::string_view::npos) continue;
        size_t c1 = loc.rfind(':', c2 - 1);
        if (c1 == std::string_view::npos) continue;

        uint64_t ln = 0;
        uint64_t col = 0;
        if (!parse_u64(loc.substr(c1 + 1, c2 - c1 - 1), ln)) continue;
        if (!parse_u64(loc.substr(c2 + 1), col)) continue;

        CompilerVecEvent ev;
        ev.file_path = std::string(loc.substr(0, c1));
        ev.line = static_cast<uint32_t>(ln);
        ev.col = static_cast<uint32_t>(col);
        ev.optimized = is_opt;
        ev.message = std::string(msg);

        if (graph != nullptr) {
            if (auto enc = graph->find_enclosing_function(ev.file_path, ev.line); enc.has_value()) {
                ev.enclosing_node_id = *enc;
                ev.enclosing_symbol = graph->nodes[*enc].qname;
                if (is_opt) graph->nodes[*enc].vec_optimized_count++;
                else graph->nodes[*enc].vec_missed_count++;
            }
        }

        if (is_opt) res.optimized_count++;
        else res.missed_count++;
        res.events.push_back(std::move(ev));
    }

    res.ok = true;
    res.status = "OK";
    return res;
}

ElfDisasmResult DeepSymbolGraphIngestor::ingest_elf_and_disasm(
    const std::string& binary_path,
    DeepSymbolGraph* graph,
    size_t max_disasm_lines) const {
    ElfDisasmResult res;
    res.binary_path = binary_path;

    std::error_code ec;
    if (!std::filesystem::exists(binary_path, ec)) {
        res.status = "NODATA:binary_not_found";
        return res;
    }

    // 1. Run `nm -C -S --size-sort <binary_path>`
    auto nm_proc = run_process_capture({"nm", "-C", "-S", "--size-sort", binary_path},
                                       /*capture_stderr=*/false, 16u * 1024u * 1024u);
    if (!nm_proc.spawned || nm_proc.exit_code != 0) {
        res.status = "NODATA:nm_failed_exit_" + std::to_string(nm_proc.exit_code);
        return res;
    }

    std::unordered_map<std::string, size_t> sym_index;
    {
        std::string_view out(nm_proc.output);
        size_t pos = 0;
        while (pos < out.size()) {
            size_t nl = out.find('\n', pos);
            if (nl == std::string_view::npos) nl = out.size();
            std::string_view ln = trim_sv(out.substr(pos, nl - pos));
            pos = nl + 1;
            if (ln.empty()) continue;

            // Format: `<addr> <size> <type> <demangled name>`
            size_t s1 = ln.find(' ');
            if (s1 == std::string_view::npos) continue;
            size_t s2 = ln.find(' ', s1 + 1);
            if (s2 == std::string_view::npos) continue;
            size_t s3 = ln.find(' ', s2 + 1);
            if (s3 == std::string_view::npos) continue;

            std::string_view size_sv = trim_sv(ln.substr(s1 + 1, s2 - s1 - 1));
            std::string_view type_sv = trim_sv(ln.substr(s2 + 1, s3 - s2 - 1));
            std::string_view name_sv = trim_sv(ln.substr(s3 + 1));

            if (type_sv.size() != 1) continue;
            char tc = type_sv[0];
            if (tc != 'T' && tc != 't' && tc != 'W' && tc != 'w') continue;

            uint64_t sz = 0;
            if (!parse_u64(size_sv, sz, 16)) continue;

            std::string dname(name_sv);
            auto it = sym_index.find(dname);
            if (it == sym_index.end()) {
                sym_index[dname] = res.symbols.size();
                ElfSymbolIsaStats st;
                st.demangled_name = std::move(dname);
                st.size_bytes = sz;
                res.symbols.push_back(std::move(st));
            } else {
                res.symbols[it->second].size_bytes = std::max(res.symbols[it->second].size_bytes, sz);
            }
        }
    }

    // 2. Run `objdump -d --demangle <binary_path>`
    auto od_proc = run_process_capture({"objdump", "-d", "--demangle", binary_path},
                                       /*capture_stderr=*/false, 48u * 1024u * 1024u);
    if (!od_proc.spawned || od_proc.exit_code != 0) {
        res.status = "NODATA:objdump_failed_exit_" + std::to_string(od_proc.exit_code);
        return res;
    }

    {
        std::string_view out(od_proc.output);
        size_t pos = 0;
        size_t lines_read = 0;
        size_t current_sym_idx = SIZE_MAX;

        while (pos < out.size() && lines_read < max_disasm_lines) {
            size_t nl = out.find('\n', pos);
            if (nl == std::string_view::npos) nl = out.size();
            std::string_view ln = out.substr(pos, nl - pos);
            pos = nl + 1;
            ++lines_read;

            if (ln.empty()) continue;

            // Function header: `0000000000012340 <cyber::core::foo(...)>:`
            if (ln.back() == ':') {
                size_t lt = ln.find('<');
                size_t gt = ln.rfind('>');
                if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt + 1) {
                    std::string dname(ln.substr(lt + 1, gt - lt - 1));
                    auto it = sym_index.find(dname);
                    if (it == sym_index.end()) {
                        current_sym_idx = res.symbols.size();
                        sym_index[dname] = current_sym_idx;
                        ElfSymbolIsaStats st;
                        st.demangled_name = std::move(dname);
                        res.symbols.push_back(std::move(st));
                    } else {
                        current_sym_idx = it->second;
                    }
                    continue;
                }
            }

            if (current_sym_idx == SIZE_MAX) continue;

            // Instruction line: `  12345:\tc5 fc 58 c1          \tvaddps %ymm1,%ymm0,%ymm0`
            size_t tab1 = ln.find('\t');
            if (tab1 == std::string_view::npos) continue;
            size_t tab2 = ln.find('\t', tab1 + 1);
            if (tab2 == std::string_view::npos) continue;

            std::string_view insn_sv = trim_sv(ln.substr(tab2 + 1));
            if (insn_sv.empty()) continue;

            size_t sp = insn_sv.find_first_of(" \t");
            std::string_view mnem = (sp == std::string_view::npos) ? insn_sv : insn_sv.substr(0, sp);
            std::string_view ops  = (sp == std::string_view::npos) ? std::string_view{} : trim_sv(insn_sv.substr(sp + 1));

            // Handle prefixes like `repz`, `lock`, `data16`
            if (mnem == "rep" || mnem == "repz" || mnem == "repne" || mnem == "lock" || mnem == "bnd" || mnem == "notrack") {
                size_t sp2 = ops.find_first_of(" \t");
                mnem = (sp2 == std::string_view::npos) ? ops : ops.substr(0, sp2);
                ops = (sp2 == std::string_view::npos) ? std::string_view{} : trim_sv(ops.substr(sp2 + 1));
            }

            auto& st = res.symbols[current_sym_idx];
            st.total_insns++;

            if (is_avx2_fma_mnemonic(mnem)) {
                st.avx2_fma_insns++;
                res.total_avx2_fma_insns++;
            } else if ((mnem == "call" || mnem == "callq" || mnem == "jmp" || mnem == "jmpq") &&
                       !ops.empty() && ops.front() == '*') {
                st.indirect_branch_insns++;
                res.total_indirect_branches++;
            } else if (mnem != "nop" && mnem != "nopw" && mnem != "nopl" && mnem != "endbr64") {
                st.scalar_fp_int_insns++;
                res.total_scalar_insns++;
            }
        }
    }

    // Finalize SIMD utilization ratio & optionally map back onto DeepSymbolGraph
    for (auto& st : res.symbols) {
        uint32_t denom = st.avx2_fma_insns + st.scalar_fp_int_insns;
        st.simd_utilization_ratio = (denom > 0)
            ? static_cast<float>(st.avx2_fma_insns) / static_cast<float>(denom)
            : 0.0f;

        if (graph != nullptr) {
            std::string base_name = strip_demangled_params(st.demangled_name);
            auto nid = graph->find_by_qname(base_name);
            if (!nid.has_value()) {
                // Try matching suffix `::Class::method` or `function`
                for (const auto& nd : graph->nodes) {
                    if ((nd.kind == SymbolKind::Function || nd.kind == SymbolKind::Method) &&
                        (nd.qname == base_name || has_suffix(base_name, "::" + nd.qname))) {
                        nid = nd.id;
                        break;
                    }
                }
            }
            if (nid.has_value()) {
                auto& nd = graph->nodes[*nid];
                nd.elf_size_bytes = std::max(nd.elf_size_bytes, st.size_bytes);
                nd.avx2_fma_insn_count += st.avx2_fma_insns;
                nd.scalar_insn_count += st.scalar_fp_int_insns;
                nd.indirect_branch_count += st.indirect_branch_insns;
                uint32_t d = nd.avx2_fma_insn_count + nd.scalar_insn_count;
                nd.simd_utilization_ratio = (d > 0)
                    ? static_cast<float>(nd.avx2_fma_insn_count) / static_cast<float>(d)
                    : 0.0f;
            }
        }
    }

    res.total_symbols_parsed = static_cast<uint32_t>(res.symbols.size());
    res.ok = true;
    res.status = "OK";
    return res;
}

LiveProcTelemetry DeepSymbolGraphIngestor::ingest_live_proc_telemetry() {
    LiveProcTelemetry tel;

    // 1. /proc/self/io
    {
        std::ifstream ifs("/proc/self/io");
        if (ifs.is_open()) {
            std::string line;
            while (std::getline(ifs, line)) {
                size_t col = line.find(':');
                if (col == std::string::npos) continue;
                std::string_view key = trim_sv(std::string_view(line).substr(0, col));
                std::string_view val = trim_sv(std::string_view(line).substr(col + 1));
                uint64_t num = 0;
                if (!parse_u64(val, num)) continue;
                if (key == "rchar") tel.rchar = num;
                else if (key == "wchar") tel.wchar = num;
                else if (key == "syscr") tel.syscr = num;
                else if (key == "syscw") tel.syscw = num;
                else if (key == "read_bytes") tel.read_bytes = num;
                else if (key == "write_bytes") tel.write_bytes = num;
            }
            tel.io_ok = true;
        }
    }

    // 2. /proc/self/smaps_rollup
    {
        std::ifstream ifs("/proc/self/smaps_rollup");
        if (ifs.is_open()) {
            std::string line;
            while (std::getline(ifs, line)) {
                size_t col = line.find(':');
                if (col == std::string::npos) continue;
                std::string_view key = trim_sv(std::string_view(line).substr(0, col));
                std::string_view rest = trim_sv(std::string_view(line).substr(col + 1));
                size_t sp = rest.find_first_of(" \t");
                std::string_view num_sv = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
                uint64_t num = 0;
                if (!parse_u64(num_sv, num)) continue;
                if (key == "Rss") tel.rss_kb = num;
                else if (key == "Pss") tel.pss_kb = num;
                else if (key == "Private_Dirty") tel.private_dirty_kb = num;
                else if (key == "Swap") tel.swap_kb = num;
            }
            tel.smaps_ok = true;
        }
    }

    // 3. getrusage(RUSAGE_SELF)
    {
        struct rusage ru{};
        if (getrusage(RUSAGE_SELF, &ru) == 0) {
            tel.ru_minflt = static_cast<int64_t>(ru.ru_minflt);
            tel.ru_majflt = static_cast<int64_t>(ru.ru_majflt);
            tel.ru_nvcsw  = static_cast<int64_t>(ru.ru_nvcsw);
            tel.ru_nivcsw = static_cast<int64_t>(ru.ru_nivcsw);
            tel.rusage_ok = true;
        }
    }

    if (tel.io_ok && tel.smaps_ok && tel.rusage_ok) {
        tel.status = "OK";
    } else {
        tel.status = "PARTIAL";
    }
    return tel;
}

/* ============================================================================
 * Memory/IO measurement, roofline accounting and KG ingestion
 * ========================================================================== */

namespace {

std::string read_text_file(const char* path, bool& ok) {
    ok = false;
    std::ifstream ifs(path);
    if (!ifs.is_open()) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    ok = true;
    return oss.str();
}

uint32_t roofline_cache_level(const hardware::HardwareCaps& caps, uint64_t bytes) noexcept {
    const auto& l1 = caps.cache(hardware::CacheId::L1d);
    const auto& l2 = caps.cache(hardware::CacheId::L2);
    const auto& l3 = caps.cache(hardware::CacheId::L3);
    if (l1.measured && l1.size_bytes != 0 && bytes <= l1.size_bytes) return 1;
    if (l2.measured && l2.size_bytes != 0 && bytes <= l2.size_bytes) return 2;
    if (l3.measured && l3.size_bytes != 0 && bytes <= l3.size_bytes) return 3;
    if (l3.measured && l3.size_bytes != 0) return 4;
    return 0;
}

const char* policy_action_name(MemIoPolicyAction action) noexcept {
    switch (action) {
        case MemIoPolicyAction::Hold:            return "hold";
        case MemIoPolicyAction::ReduceWorkers:   return "reduce_workers";
        case MemIoPolicyAction::ReduceBatchSize: return "reduce_batch_size";
        case MemIoPolicyAction::IncreaseBatchSize: return "increase_batch_size";
    }
    return "hold";
}

bool all_ge_io(const MemIoRawSample& cur, const MemIoRawSample& prev) noexcept {
    return cur.rchar >= prev.rchar && cur.wchar >= prev.wchar &&
           cur.read_bytes >= prev.read_bytes && cur.write_bytes >= prev.write_bytes &&
           cur.syscr >= prev.syscr && cur.syscw >= prev.syscw;
}

} // namespace

bool parse_proc_status(std::string_view text, MemIoRawSample& out) {
    bool any = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view key = trim_sv(line.substr(0, colon));
        std::string_view rest = trim_sv(line.substr(colon + 1));
        size_t sp = rest.find_first_of(" \t");
        std::string_view num_sv = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
        uint64_t v = 0;
        if (!parse_u64(num_sv, v)) continue;
        if (key == "VmRSS") { out.vm_rss_kb = v; any = true; }
        else if (key == "VmHWM") { out.vm_hwm_kb = v; any = true; }
        else if (key == "VmSwap") { out.vm_swap_kb = v; any = true; }
    }
    out.status_ok = any;
    return any;
}

bool parse_proc_io(std::string_view text, MemIoRawSample& out) {
    bool any = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view key = trim_sv(line.substr(0, colon));
        uint64_t v = 0;
        if (!parse_u64(line.substr(colon + 1), v)) continue;
        if (key == "rchar") { out.rchar = v; any = true; }
        else if (key == "wchar") { out.wchar = v; any = true; }
        else if (key == "syscr") { out.syscr = v; any = true; }
        else if (key == "syscw") { out.syscw = v; any = true; }
        else if (key == "read_bytes") { out.read_bytes = v; any = true; }
        else if (key == "write_bytes") { out.write_bytes = v; any = true; }
    }
    out.io_ok = any;
    return any;
}

bool parse_proc_statm(std::string_view text, MemIoRawSample& out) {
    std::vector<uint64_t> nums;
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i])) != 0) ++i;
        size_t j = i;
        while (j < text.size() && std::isspace(static_cast<unsigned char>(text[j])) == 0) ++j;
        if (j > i) {
            uint64_t v = 0;
            if (parse_u64(text.substr(i, j - i), v)) nums.push_back(v);
        }
        i = j;
    }
    if (nums.size() < 3) { out.statm_ok = false; return false; }
    out.statm_size = nums[0];
    out.statm_resident = nums[1];
    out.statm_shared = nums[2];
    out.statm_ok = true;
    return true;
}

bool parse_proc_smaps_rollup(std::string_view text, MemIoRawSample& out) {
    bool any = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view key = trim_sv(line.substr(0, colon));
        std::string_view rest = trim_sv(line.substr(colon + 1));
        size_t sp = rest.find_first_of(" \t");
        std::string_view num_sv = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
        uint64_t v = 0;
        if (!parse_u64(num_sv, v)) continue;
        if (key == "Rss") { out.smaps_rss_kb = v; any = true; }
        else if (key == "Pss") { out.pss_kb = v; any = true; }
        else if (key == "Private_Dirty") { out.private_dirty_kb = v; any = true; }
        else if (key == "Swap") { out.smaps_swap_kb = v; any = true; }
    }
    out.smaps_ok = any;
    return any;
}

bool parse_proc_vmstat(std::string_view text, MemIoRawSample& out) {
    bool any = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        size_t sp = line.find_first_of(" \t");
        if (sp == std::string_view::npos) continue;
        std::string_view key = line.substr(0, sp);
        uint64_t v = 0;
        if (!parse_u64(line.substr(sp + 1), v)) continue;
        if (key == "pgfault") { out.pgfault = v; any = true; }
        else if (key == "pgmajfault") { out.pgmajfault = v; any = true; }
        else if (key == "pswpin") { out.pswpin = v; any = true; }
        else if (key == "pswpout") { out.pswpout = v; any = true; }
    }
    out.vmstat_ok = any;
    return any;
}

PmuCounters read_pmu_counters() {
    PmuCounters pc;
#if defined(__linux__) && defined(SYS_perf_event_open)
    struct perf_event_attr attr{};
    attr.type = PERF_TYPE_HARDWARE;
    attr.size = sizeof(attr);
    attr.disabled = 0;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;

    struct EventSpec {
        uint64_t  config;
        uint64_t* out;
    };
    EventSpec specs[] = {
        {PERF_COUNT_HW_CPU_CYCLES, &pc.cycles},
        {PERF_COUNT_HW_INSTRUCTIONS, &pc.instructions},
        {PERF_COUNT_HW_CACHE_REFERENCES, &pc.cache_references},
        {PERF_COUNT_HW_CACHE_MISSES, &pc.cache_misses},
        {PERF_COUNT_HW_STALLED_CYCLES_BACKEND, &pc.stalled_cycles_mem},
    };
    constexpr size_t kSpecs = sizeof(specs) / sizeof(specs[0]);
    int fds[kSpecs];
    for (size_t i = 0; i < kSpecs; ++i) fds[i] = -1;

    int opened = 0;
    int first_errno = 0;
    for (size_t i = 0; i < kSpecs; ++i) {
        attr.config = specs[i].config;
        const long fd = ::syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
        if (fd < 0) {
            if (first_errno == 0) first_errno = errno;
            continue;
        }
        fds[i] = static_cast<int>(fd);
        ++opened;
    }

    if (opened == 0) {
        if (first_errno == EPERM || first_errno == EACCES) pc.status = "NODATA:pmu-paranoid";
        else if (first_errno == ENOSYS) pc.status = "NODATA:pmu-unsupported";
        else if (first_errno == ENOENT) pc.status = "NODATA:pmu-no-hardware-counter";
        else pc.status = "NODATA:pmu-errno-" + std::to_string(first_errno);
        pc.ok = false;
        return pc;
    }

    for (size_t i = 0; i < kSpecs; ++i) {
        if (fds[i] < 0) continue;
        uint64_t value = 0;
        const ssize_t n = ::read(fds[i], &value, sizeof(value));
        if (n == static_cast<ssize_t>(sizeof(value))) *specs[i].out = value;
        ::close(fds[i]);
    }
    if (opened == static_cast<int>(kSpecs)) {
        pc.ok = true;
        pc.status = "OK";
    } else {
        // Some counters could not be opened: the unread ones stay zero and
        // the status says so instead of claiming a full PMU read.
        pc.ok = false;
        pc.status = "NODATA:pmu-partial-" + std::to_string(opened) + "-of-" +
                    std::to_string(kSpecs);
    }
    return pc;
#else
    pc.status = "NODATA:pmu-unsupported";
    return pc;
#endif
}

MemIoRawSample sample_mem_io_raw(uint64_t ts_ns) {
    MemIoRawSample s;
    s.ts_ns = (ts_ns != 0) ? ts_ns : cyber::core::now_ns();

    {
        bool ok = false;
        std::string text = read_text_file("/proc/self/status", ok);
        if (ok) parse_proc_status(text, s);
    }
    {
        bool ok = false;
        std::string text = read_text_file("/proc/self/io", ok);
        if (ok) parse_proc_io(text, s);
    }
    {
        bool ok = false;
        std::string text = read_text_file("/proc/self/statm", ok);
        if (ok) parse_proc_statm(text, s);
    }
    {
        bool ok = false;
        std::string text = read_text_file("/proc/self/smaps_rollup", ok);
        if (ok) parse_proc_smaps_rollup(text, s);
    }
    {
        bool ok = false;
        std::string text = read_text_file("/proc/vmstat", ok);
        if (ok) parse_proc_vmstat(text, s);
    }

    struct rusage ru{};
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        s.minflt = static_cast<int64_t>(ru.ru_minflt);
        s.majflt = static_cast<int64_t>(ru.ru_majflt);
        s.nvcsw  = static_cast<int64_t>(ru.ru_nvcsw);
        s.nivcsw = static_cast<int64_t>(ru.ru_nivcsw);
        s.cpu_seconds = static_cast<double>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) +
                        static_cast<double>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1.0e6;
        s.rusage_ok = true;
    }

    PmuCounters pmu = read_pmu_counters();
    s.pmu_ok = pmu.ok;
    s.pmu_status = pmu.status;
    s.pmu_cycles = pmu.cycles;
    s.pmu_instructions = pmu.instructions;
    s.pmu_cache_references = pmu.cache_references;
    s.pmu_cache_misses = pmu.cache_misses;
    s.pmu_stalled_cycles_mem = pmu.stalled_cycles_mem;
    return s;
}

MachineBalance derive_machine_balance(const hardware::HardwareCaps& caps,
                                      double measured_peak_gbps) {
    MachineBalance mb;

    double flops_per_cycle = 0.0;
    if (caps.avx2 && caps.fma) flops_per_cycle = 16.0; // 8-wide FMA = 2 ports * 8
    else if (caps.avx2) flops_per_cycle = 8.0;
    else if (caps.sse42) flops_per_cycle = 4.0;

    if (caps.physical_cores > 0 && caps.max_freq_mhz > 0 && flops_per_cycle > 0.0) {
        mb.peak_gflops = static_cast<double>(caps.physical_cores) *
                         static_cast<double>(caps.max_freq_mhz) * 1.0e6 *
                         flops_per_cycle / 1.0e9;
        mb.flops_basis = "MODEL:cores*max_freq*lanes";
    } else {
        mb.flops_basis = "NODATA:flops-envelope-unknown";
    }

    if (measured_peak_gbps > 0.0) {
        mb.peak_gbps = measured_peak_gbps;
        mb.bandwidth_basis = "MEASURED:roofline-probe";
    } else {
        mb.bandwidth_basis = "NODATA:bandwidth-unmeasured";
    }

    if (mb.peak_gflops > 0.0 && mb.peak_gbps > 0.0) {
        mb.balance_flops_per_byte = mb.peak_gflops / mb.peak_gbps;
        mb.state = "OK";
    } else {
        mb.state = "NODATA:machine-balance-incomplete";
    }
    return mb;
}

uint64_t MemIoSnapshot::total_bytes_moved() const noexcept {
    uint64_t total = 0;
    for (const auto& k : kernels) total += k.bytes_moved;
    if (total != 0) return total;
    if (delta.io_valid) return delta.read_bytes + delta.write_bytes;
    return 0;
}

MemIoSnapshot make_mem_io_snapshot(const MemIoRawSample& prev,
                                  const MemIoRawSample& cur,
                                  const std::vector<KernelMemIoCount>& kernels,
                                  const hardware::HardwareCaps& caps,
                                  double measured_peak_gbps) {
    MemIoSnapshot snap;
    snap.ts_ns = cur.ts_ns;
    snap.sample = cur;
    snap.balance = derive_machine_balance(caps, measured_peak_gbps);

    MemIoDelta& d = snap.delta;
    if (cur.ts_ns > prev.ts_ns) {
        d.window_seconds = static_cast<double>(cur.ts_ns - prev.ts_ns) / 1.0e9;
        d.valid = d.window_seconds > 0.0;
    }
    if (!d.valid) {
        d.state = "NODATA:zero-window";
    }

    if (d.valid && prev.io_ok && cur.io_ok && all_ge_io(cur, prev)) {
        d.io_valid = true;
        d.rchar = cur.rchar - prev.rchar;
        d.wchar = cur.wchar - prev.wchar;
        d.read_bytes = cur.read_bytes - prev.read_bytes;
        d.write_bytes = cur.write_bytes - prev.write_bytes;
        d.syscr = cur.syscr - prev.syscr;
        d.syscw = cur.syscw - prev.syscw;
        d.rchar_per_s = static_cast<double>(d.rchar) / d.window_seconds;
        d.wchar_per_s = static_cast<double>(d.wchar) / d.window_seconds;
        d.read_bytes_per_s = static_cast<double>(d.read_bytes) / d.window_seconds;
        d.write_bytes_per_s = static_cast<double>(d.write_bytes) / d.window_seconds;
        d.iops = static_cast<double>(d.syscr + d.syscw) / d.window_seconds;
        d.bytes_per_s = static_cast<double>(d.read_bytes + d.write_bytes) / d.window_seconds;
    }

    if (d.valid && prev.status_ok && cur.status_ok) {
        d.memory_valid = true;
        d.vm_rss_kb = static_cast<int64_t>(cur.vm_rss_kb) - static_cast<int64_t>(prev.vm_rss_kb);
        d.vm_hwm_kb = static_cast<int64_t>(cur.vm_hwm_kb) - static_cast<int64_t>(prev.vm_hwm_kb);
        d.vm_swap_kb = static_cast<int64_t>(cur.vm_swap_kb) - static_cast<int64_t>(prev.vm_swap_kb);
        d.rss_kb_per_s = static_cast<double>(d.vm_rss_kb) / d.window_seconds;
        if (prev.smaps_ok && cur.smaps_ok) {
            d.pss_kb = static_cast<int64_t>(cur.pss_kb) - static_cast<int64_t>(prev.pss_kb);
            d.private_dirty_kb = static_cast<int64_t>(cur.private_dirty_kb) -
                                 static_cast<int64_t>(prev.private_dirty_kb);
        }
    }

    if (d.valid && prev.vmstat_ok && cur.vmstat_ok &&
        cur.pgfault >= prev.pgfault && cur.pgmajfault >= prev.pgmajfault &&
        cur.pswpin >= prev.pswpin && cur.pswpout >= prev.pswpout) {
        d.faults_valid = true;
        d.pgfault = cur.pgfault - prev.pgfault;
        d.pgmajfault = cur.pgmajfault - prev.pgmajfault;
        d.pswpin = cur.pswpin - prev.pswpin;
        d.pswpout = cur.pswpout - prev.pswpout;
    }

    if (d.valid && prev.rusage_ok && cur.rusage_ok && cur.cpu_seconds >= prev.cpu_seconds) {
        d.cpu_valid = true;
        d.cpu_seconds = cur.cpu_seconds - prev.cpu_seconds;
    }

    if (d.valid) {
        d.state = (d.io_valid || d.memory_valid || d.faults_valid || d.cpu_valid)
                      ? "OK" : "NODATA:no-counters";
    }
    snap.state = d.state;

    // Per-kernel roofline accounting over the same window.
    for (const auto& k : kernels) {
        KernelRooflinePoint p;
        p.kernel = k.kernel;
        p.working_set_bytes = k.working_set_bytes;
        p.bytes_moved = k.bytes_moved;
        p.ops = k.ops;
        p.ops_measured = k.ops_measured;
        p.cache_level = roofline_cache_level(caps, k.working_set_bytes);
        p.seconds = d.window_seconds;
        if (p.seconds > 0.0 && p.bytes_moved > 0) {
            p.gbps = static_cast<double>(p.bytes_moved) / p.seconds / 1.0e9;
            if (p.ops_measured && p.ops > 0) {
                p.gops = static_cast<double>(p.ops) / p.seconds / 1.0e9;
                p.arithmetic_intensity = static_cast<double>(p.ops) /
                                         static_cast<double>(p.bytes_moved);
            }
            p.state = "MEASURED";
        } else {
            p.state = "NODATA:unmeasurable";
        }
        snap.kernels.push_back(std::move(p));
    }

    // Arithmetic intensity across kernels that carry measured op counts.
    uint64_t total_bytes = 0;
    uint64_t total_ops = 0;
    for (const auto& k : kernels) {
        if (!k.ops_measured || k.bytes_moved == 0) continue;
        total_bytes += k.bytes_moved;
        total_ops += k.ops;
    }
    MemIoClassification& c = snap.classification;
    c.machine_balance = snap.balance.balance_flops_per_byte;
    if (total_bytes > 0 && total_ops > 0) {
        c.arithmetic_intensity = static_cast<double>(total_ops) / static_cast<double>(total_bytes);
        c.intensity_measured = true;
    }

    if (c.intensity_measured && c.machine_balance > 0.0) {
        if (c.arithmetic_intensity < c.machine_balance) {
            c.cls = MemIoStallClass::MemoryBound;
            c.label = "memory-bound";
            c.reason = "arithmetic intensity " + std::to_string(c.arithmetic_intensity) +
                       " flop/byte < machine balance " + std::to_string(c.machine_balance) +
                       " flop/byte";
        } else {
            c.cls = MemIoStallClass::ComputeBound;
            c.label = "compute-bound";
            c.reason = "arithmetic intensity " + std::to_string(c.arithmetic_intensity) +
                       " flop/byte >= machine balance " + std::to_string(c.machine_balance) +
                       " flop/byte";
        }
    } else {
        // A PMU counter opened and read at one instant is not a window delta,
        // so it cannot classify the sampling window.  Keep the typed NODATA.
        c.cls = MemIoStallClass::Unknown;
        c.label = "NODATA:unclassified";
        c.reason = "NODATA:no measured ops/byte or machine balance";
    }

    // Advisory policy: pressure first, then the roofline classification.
    MemIoRecommendation& r = snap.recommendation;
    const bool ram_pressure =
        caps.total_ram_bytes > 0 &&
        static_cast<uint64_t>(cur.vm_rss_kb) * 1024ull >
            (caps.total_ram_bytes / 10ull) * 8ull;
    const bool swap_pressure = (d.memory_valid && d.vm_swap_kb > 0) ||
                               (d.faults_valid && (d.pswpin > 0 || d.pswpout > 0)) ||
                               cur.vm_swap_kb > 0;
    if (!d.valid) {
        r.action = MemIoPolicyAction::Hold;
        r.reason = "NODATA:no sampling window; no policy change";
    } else if (ram_pressure) {
        r.action = MemIoPolicyAction::ReduceBatchSize;
        r.reason = "resident set " + std::to_string(cur.vm_rss_kb) + " KiB is above 80% of " +
                   std::to_string(caps.total_ram_bytes / 1024ull) + " KiB RAM";
    } else if (swap_pressure) {
        r.action = MemIoPolicyAction::ReduceBatchSize;
        r.reason = "swap activity or swap footprint detected; reduce batch size";
    } else if (c.cls == MemIoStallClass::MemoryBound) {
        r.action = MemIoPolicyAction::ReduceWorkers;
        r.reason = c.reason + "; fewer workers reduce bandwidth contention";
    } else if (c.cls == MemIoStallClass::ComputeBound) {
        if (c.arithmetic_intensity > 2.0 * c.machine_balance) {
            r.action = MemIoPolicyAction::IncreaseBatchSize;
            r.reason = c.reason + "; headroom to amortise per-batch overhead";
        } else {
            r.action = MemIoPolicyAction::Hold;
            r.reason = c.reason + "; keep current configuration";
        }
    } else {
        r.action = MemIoPolicyAction::Hold;
        r.reason = c.reason + "; no policy change";
    }
    r.action_name = policy_action_name(r.action);
    r.advisory_only = true;

    // Deterministic provenance payload -> SHA-256.
    std::ostringstream oss;
    oss << "mem_io|ts=" << snap.ts_ns
        << "|state=" << snap.state
        << "|status_ok=" << cur.status_ok << "|io_ok=" << cur.io_ok
        << "|statm_ok=" << cur.statm_ok << "|smaps_ok=" << cur.smaps_ok
        << "|vmstat_ok=" << cur.vmstat_ok << "|rusage_ok=" << cur.rusage_ok
        << "|pmu=" << cur.pmu_status << "," << cur.pmu_cycles << ","
        << cur.pmu_instructions << "," << cur.pmu_cache_misses << ","
        << cur.pmu_stalled_cycles_mem
        << "|rss_kb=" << cur.vm_rss_kb << "|hwm_kb=" << cur.vm_hwm_kb
        << "|swap_kb=" << cur.vm_swap_kb << "|pss_kb=" << cur.pss_kb
        << "|private_dirty_kb=" << cur.private_dirty_kb
        << "|rchar=" << cur.rchar << "|wchar=" << cur.wchar
        << "|read_bytes=" << cur.read_bytes << "|write_bytes=" << cur.write_bytes
        << "|syscr=" << cur.syscr << "|syscw=" << cur.syscw
        << "|pgfault=" << cur.pgfault << "|pgmajfault=" << cur.pgmajfault
        << "|pswpin=" << cur.pswpin << "|pswpout=" << cur.pswpout
        << "|minflt=" << cur.minflt << "|majflt=" << cur.majflt
        << "|cpu_s=" << d.cpu_seconds
        << "|window_s=" << d.window_seconds
        << "|drchar=" << d.rchar << "|dread_bytes=" << d.read_bytes
        << "|dwrite_bytes=" << d.write_bytes
        << "|drss_kb=" << d.vm_rss_kb << "|dpgfault=" << d.pgfault
        << "|balance=" << snap.balance.state << "," << snap.balance.peak_gflops << ","
        << snap.balance.peak_gbps << "," << snap.balance.balance_flops_per_byte
        << "|class=" << c.label << "," << c.arithmetic_intensity << ","
        << c.machine_balance
        << "|policy=" << r.action_name << "," << r.reason;
    for (const auto& k : snap.kernels) {
        oss << "|kernel=" << k.kernel << "," << k.bytes_moved << "," << k.ops
            << "," << k.ops_measured << "," << k.gbps << "," << k.arithmetic_intensity;
    }
    snap.payload = oss.str();
    snap.sha256 = cyber::core::sha256_hex(snap.payload);
    return snap;
}

MemIoKgResult ingest_mem_io_snapshot(kg::HyperKG& kg,
                                     const MemIoSnapshot& snap,
                                     uint32_t generation,
                                     std::string_view stream_name) {
    MemIoKgResult res;
    const std::string stream(stream_name);

    auto make_node = [](std::string kind, std::string qname, std::string name,
                        std::string extra, uint64_t valid_from_ns) {
        kg::KgNode n;
        n.kind = std::move(kind);
        n.name = std::move(name);
        n.qname = qname;
        n.path = "proc";
        n.usr = qname;
        n.extra_tag = std::move(extra);
        n.valid_from_ns = valid_from_ns;
        n.cid = kg::compute_symbol_cid("hpc_mem_io", n.kind, n.qname, n.path, n.usr);
        return n;
    };

    kg::KgNode stream_node = make_node("mem_io_stream", stream, "mem_io_stream",
                                       "stable memory/IO telemetry stream", 0);
    res.stream_node = kg.add_node(stream_node);

    const std::string snapshot_qname = stream + ":latest";
    const std::string snapshot_extra =
        "ts_ns=" + std::to_string(snap.ts_ns) + ";sha256=" + snap.sha256 +
        ";state=" + snap.state + ";class=" + snap.classification.label +
        ";bytes=" + std::to_string(snap.total_bytes_moved()) +
        ";policy=" + snap.recommendation.action_name;
    kg::KgNode snapshot_node = make_node("mem_io_snapshot", snapshot_qname,
                                         "mem_io_latest", snapshot_extra, snap.ts_ns);
    res.snapshot_node = kg.add_node(snapshot_node);

    const std::string policy_qname = stream + ":policy";
    const std::string policy_extra =
        "action=" + snap.recommendation.action_name + ";reason=" +
        snap.recommendation.reason + ";advisory_only=1;ts_ns=" + std::to_string(snap.ts_ns);
    kg::KgNode policy_node = make_node("mem_io_policy", policy_qname,
                                       "mem_io_policy", policy_extra, snap.ts_ns);
    res.policy_node = kg.add_node(policy_node);

    if (res.stream_node == 0xFFFFFFFFu || res.snapshot_node == 0xFFFFFFFFu ||
        res.policy_node == 0xFFFFFFFFu) {
        res.ok = false;
        return res;
    }

    kg::EdgeAssertion snap_a;
    snap_a.producer = "mem_io_ingestor";
    snap_a.confidence = 65536;
    snap_a.evidence_sha256 = snap.sha256;
    snap_a.generation = generation;

    kg::EdgeAssertion pol_a;
    pol_a.producer = "mem_io_ingestor";
    pol_a.confidence = 65536;
    pol_a.evidence_sha256 = cyber::core::sha256_hex(
        snap.recommendation.action_name + "|" + snap.recommendation.reason + "|" + snap.sha256);
    pol_a.generation = generation;

    res.snapshot_assertion = kg.assert_edge(
        res.stream_node, res.snapshot_node, kg::RelationFamily::Quantitative,
        "MEM_IO_SNAPSHOT", snap_a);
    res.policy_assertion = kg.assert_edge(
        res.stream_node, res.policy_node, kg::RelationFamily::HpcControl,
        "MEM_IO_POLICY", pol_a);

    res.node_count = kg.total_node_count();
    res.edge_count = kg.edge_count();
    res.ok = res.snapshot_assertion.verdict != kg::AssertionVerdict::Rejected &&
             res.policy_assertion.verdict != kg::AssertionVerdict::Rejected;
    return res;
}

} // namespace cyber::hpc
