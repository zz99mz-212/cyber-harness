#include "cyber/tokenizer.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {

namespace {

bool is_continuation(unsigned char c) noexcept { return (c & 0xC0u) == 0x80u; }

/* Length of the UTF-8 sequence starting at `i`, or 1 for an ASCII byte, an
 * invalid lead byte, or a truncated/invalid sequence. Returning 1 on invalid
 * input keeps every byte reachable and never invents bytes. */
std::size_t utf8_seq_len(std::string_view s, std::size_t i) noexcept {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80u) return 1;
    std::size_t n = 0;
    if ((c & 0xE0u) == 0xC0u) n = 2;
    else if ((c & 0xF0u) == 0xE0u) n = 3;
    else if ((c & 0xF8u) == 0xF0u) n = 4;
    else return 1;
    if (i + n > s.size()) return 1;
    for (std::size_t k = 1; k < n; ++k) {
        if (!is_continuation(static_cast<unsigned char>(s[i + k]))) return 1;
    }
    return n;
}

enum class AsciiClass : unsigned char { Word, Space, Punct };

AsciiClass ascii_class(unsigned char c) noexcept {
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') {
        return AsciiClass::Space;
    }
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '_') {
        return AsciiClass::Word;
    }
    return AsciiClass::Punct;
}

std::string_view rstrip_cr(std::string_view line) noexcept {
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    return line;
}

bool unescape_token(std::string_view in, std::string& out) {
    out.clear();
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        const char c = in[i];
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (++i >= in.size()) return false;
        switch (in[i]) {
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'r': out.push_back('\r'); break;
            case 's': out.push_back(' '); break;
            case '\\': out.push_back('\\'); break;
            default: return false;
        }
    }
    return true;
}

/* Splits a merge line into exactly two escaped token fields. */
bool parse_merge_fields(std::string_view rest, std::string& a, std::string& b) {
    while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
        rest.remove_prefix(1);
    }
    const std::size_t sep = rest.find_first_of(" \t");
    if (sep == std::string_view::npos) return false;
    std::string_view left  = rest.substr(0, sep);
    std::string_view right = rest.substr(sep);
    while (!right.empty() && (right.front() == ' ' || right.front() == '\t')) {
        right.remove_prefix(1);
    }
    while (!right.empty() && (right.back() == ' ' || right.back() == '\t')) {
        right.remove_suffix(1);
    }
    if (left.empty() || right.empty()) return false;
    if (right.find_first_of(" \t") != std::string_view::npos) return false;
    return unescape_token(left, a) && unescape_token(right, b);
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Fallback: ASCII class runs + whole UTF-8 code points                       */
/* ------------------------------------------------------------------------- */

std::vector<std::string> Tokenizer::split_fallback(std::string_view text) const {
    std::vector<std::string> out;
    out.reserve(text.size() / 3 + 1);
    std::size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c < 0x80u) {
            const AsciiClass cls = ascii_class(c);
            std::size_t j = i + 1;
            while (j < text.size()) {
                const unsigned char d = static_cast<unsigned char>(text[j]);
                if (d >= 0x80u || ascii_class(d) != cls) break;
                ++j;
            }
            out.emplace_back(text.substr(i, j - i));
            i = j;
        } else {
            const std::size_t n = utf8_seq_len(text, i);
            out.emplace_back(text.substr(i, n));
            i += n;
        }
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* BPE: greedy longest match over vocab + merge closure, bounded             */
/* ------------------------------------------------------------------------- */

std::vector<std::string> Tokenizer::split_bpe(std::string_view text) const {
    std::vector<std::string> out;
    out.reserve(text.size() / 2 + 1);
    const std::size_t n = text.size();
    std::size_t i = 0;
    while (i < n) {
        const std::size_t bound = std::min(max_token_bytes_, n - i);
        std::size_t matched = 0;
        for (std::size_t len = bound; len >= 1; --len) {
            /* Only accept a match that ends on a code-point boundary. */
            if (i + len < n && is_continuation(static_cast<unsigned char>(text[i + len]))) {
                continue;
            }
            if (tokens_.find(std::string(text.substr(i, len))) != tokens_.end()) {
                matched = len;
                break;
            }
        }
        if (matched != 0) {
            out.emplace_back(text.substr(i, matched));
            i += matched;
        } else {
            const std::size_t adv = utf8_seq_len(text, i);
            out.emplace_back(text.substr(i, adv));
            i += adv;
        }
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Vocabulary loading                                                        */
/* ------------------------------------------------------------------------- */

bool Tokenizer::load_vocab(const std::string& path, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "vocab-open-failed:" + path;
        return false;
    }

    std::unordered_set<std::string>             tokens;
    std::vector<std::pair<std::string, std::string>> merges;
    std::string                                 line;
    std::size_t                                 lineno = 0;

    auto add_merge = [&](std::string_view rest) -> bool {
        std::string a;
        std::string b;
        if (!parse_merge_fields(rest, a, b)) return false;
        merges.emplace_back(std::move(a), std::move(b));
        return true;
    };

    while (std::getline(in, line)) {
        ++lineno;
        const std::string_view raw = rstrip_cr(line);
        if (raw.empty() || raw.front() == '#') continue;
        if (raw.size() >= 6 && raw.substr(0, 6) == "merge ") {
            if (!add_merge(raw.substr(6))) {
                err = "vocab-bad-merge-line:" + std::to_string(lineno);
                return false;
            }
            continue;
        }
        std::string token;
        if (!unescape_token(raw, token)) {
            err = "vocab-bad-escape-line:" + std::to_string(lineno);
            return false;
        }
        if (!token.empty() && token.size() <= kMaxTokenBytes) {
            tokens.insert(std::move(token));
        }
    }

    /* Optional sibling merge file. */
    std::ifstream mf(path + ".merges", std::ios::binary);
    if (mf) {
        std::size_t mlineno = 0;
        while (std::getline(mf, line)) {
            ++mlineno;
            const std::string_view raw = rstrip_cr(line);
            if (raw.empty() || raw.front() == '#') continue;
            const std::string_view rest =
                (raw.size() >= 6 && raw.substr(0, 6) == "merge ") ? raw.substr(6) : raw;
            if (!add_merge(rest)) {
                err = "merges-bad-line:" + std::to_string(mlineno);
                return false;
            }
        }
    }

    if (tokens.empty()) {
        err = "vocab-empty:" + path;
        return false;
    }

    /* Merge closure: a merge a+b applies when both sides are known tokens.
     * Iterate to a fixed point, bounded by kMaxTokenBytes and a pass cap. */
    constexpr std::size_t kMaxMergePasses = 256;
    for (std::size_t pass = 0; pass < kMaxMergePasses; ++pass) {
        bool changed = false;
        for (const auto& [a, b] : merges) {
            if (tokens.find(a) == tokens.end() || tokens.find(b) == tokens.end()) continue;
            if (a.size() + b.size() > kMaxTokenBytes) continue;
            std::string ab = a + b;
            if (tokens.insert(std::move(ab)).second) changed = true;
        }
        if (!changed) break;
    }

    tokens_ = std::move(tokens);
    max_token_bytes_ = 0;
    for (const auto& t : tokens_) max_token_bytes_ = std::max(max_token_bytes_, t.size());
    max_token_bytes_ = std::min(max_token_bytes_, kMaxTokenBytes);
    err.clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Public surface                                                            */
/* ------------------------------------------------------------------------- */

std::vector<std::string> Tokenizer::split(std::string_view text) const {
    if (tokens_.empty()) return split_fallback(text);
    return split_bpe(text);
}

TokenStats Tokenizer::count(std::string_view text) const {
    TokenStats stats;
    stats.bytes = text.size();
    for (const char c : text) {
        if (c == '\n') ++stats.lines;
    }
    if (!text.empty() && text.back() != '\n') ++stats.lines;
    stats.tokens = split(text).size();
    return stats;
}

std::string Tokenizer::truncate_to_tokens(std::string_view text, std::size_t max_tokens,
                                          bool keep_head_and_tail) const {
    const std::vector<std::string> tokens = split(text);
    if (tokens.size() <= max_tokens) return std::string(text);

    std::size_t head = 0;
    std::size_t tail = 0;
    if (keep_head_and_tail) {
        head = (max_tokens + 1) / 2;
        tail = max_tokens / 2;
    } else {
        head = max_tokens;
    }

    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < head; ++i) out += tokens[i];
    out.append(kTruncationMarker);
    for (std::size_t i = tokens.size() - tail; i < tokens.size(); ++i) out += tokens[i];
    return out;
}

std::string_view Tokenizer::count_label() const noexcept {
    return tokens_.empty() ? kFallbackLabel : kBpeLabel;
}

} // namespace cyber::control
