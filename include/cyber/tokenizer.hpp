#pragma once

/*
 * Wave 2 (PH2) token accounting: a byte-level BPE-capable tokenizer with a
 * deterministic, documented fallback.
 *
 * Two modes:
 *
 *  1. Fallback (no vocabulary loaded). The text is scanned into ASCII class
 *     runs - word ([A-Za-z0-9_]), whitespace, punctuation - and every non-ASCII
 *     UTF-8 code point is emitted as one token containing its lead byte plus all
 *     continuation bytes. This is an ESTIMATE of a model's token count and is
 *     labelled MODEL (see count_label()).
 *
 *  2. Vocabulary/BPE. When load_vocab() succeeds, tokens are matched greedily,
 *     longest first, over the union of the vocabulary and the tokens produced
 *     by the merge table. Matching is bounded by the longest known token
 *     (capped at 128 bytes) and never ends inside a UTF-8 sequence. Unmatched
 *     bytes fall back to one whole UTF-8 code point at a time, so splitting
 *     then joining is always lossless.
 *
 * Vocabulary file format (one entry per line, binary-safe with escapes):
 *   - blank lines and lines starting with '#' are ignored
 *   - "merge <left> <right>" adds a merge rule
 *   - any other line is a token literal
 *   - escapes: \n \t \r \s (space) \\
 *   - an optional sibling file "<path>.merges" is loaded automatically; each of
 *     its non-comment lines is "<left> <right>"
 *
 * The token count is a model estimate, never a measured billing receipt; a
 * caller that needs an exact number must use the provider's usage field.
 */

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace cyber::control {

struct TokenStats {
    std::size_t tokens = 0;
    std::size_t bytes  = 0;
    std::size_t lines  = 0;
};

class Tokenizer {
public:
    /* Longest token the greedy matcher will consider, in bytes. */
    static constexpr std::size_t kMaxTokenBytes = 128;

    /* Evidence labels: the prefix "MODEL" marks a model-derived estimate. */
    static constexpr std::string_view kFallbackLabel = "MODEL:byte-fallback";
    static constexpr std::string_view kBpeLabel      = "MODEL:bpe";

    /* Inserted by truncate_to_tokens(); ASCII, so it can never split UTF-8. */
    static constexpr std::string_view kTruncationMarker = "[...truncated...]";

    Tokenizer() = default;

    /* Loads a vocabulary (and an optional "<path>.merges"). On failure returns
     * false, sets `err`, and leaves the previous vocabulary untouched. */
    bool load_vocab(const std::string& path, std::string& err);

    bool has_vocab() const noexcept { return !tokens_.empty(); }
    std::size_t vocab_size() const noexcept { return tokens_.size(); }

    /* tokens = split(text).size(); bytes = text.size(); lines = number of line
     * terminators, plus one when the last line is unterminated. */
    TokenStats count(std::string_view text) const;

    std::vector<std::string> split(std::string_view text) const;

    /* Returns `text` unchanged when it fits. Otherwise keeps at most
     * `max_tokens` content tokens (head and tail when keep_head_and_tail, else
     * head only) and joins them with kTruncationMarker. The marker is not
     * charged to the budget. max_tokens == 0 yields exactly the marker. Every
     * returned token is a whole UTF-8 sequence, so the result never splits one. */
    std::string truncate_to_tokens(std::string_view text, std::size_t max_tokens,
                                   bool keep_head_and_tail = true) const;

    /* "MODEL:byte-fallback" or "MODEL:bpe". */
    std::string_view count_label() const noexcept;

private:
    std::vector<std::string> split_fallback(std::string_view text) const;
    std::vector<std::string> split_bpe(std::string_view text) const;

    std::unordered_set<std::string> tokens_;
    std::size_t                    max_token_bytes_ = 0;
};

} // namespace cyber::control
