#pragma once

/* ============================================================================
 * grammar_guard - constrain model output to a grammar before it is compiled
 * ============================================================================
 *
 * A synthesized candidate is only useful if it is structurally valid. This
 * guard validates a byte string against a small, explicit grammar before any
 * compiler, parser or downstream plane sees it.
 *
 * Grammar description
 * -------------------
 *   Grammar { name, rules }
 *   Rule    { lhs, alternatives }
 *
 * Each alternative is a sequence of symbols separated by whitespace:
 *   - `name`      a nonterminal (must appear as some rule's lhs)
 *   - `'literal'` a literal token; escapes: \\ \' \" \n \r \t \0 \xHH
 *   - `[class]`   a byte class; ranges `a-z`, negation `[^...]`,
 *                 escapes as above; `]`, `-` and `^` are escaped when literal
 *
 * The start symbol is the lhs of the first rule. An empty alternative is the
 * epsilon production.
 *
 * Parsing is an Earley recognizer with explicit limits (input bytes, total
 * states, productions, rhs length). Hitting a limit is a typed absence:
 * `NODATA:input-too-large` or `NODATA:state-cap`, never a silent pass/fail.
 * The recognizer is O(n^3) worst case but is bounded by the state cap, so a
 * pathological candidate terminates with a typed NODATA instead of hanging.
 *
 * repair_hint() runs the recognizer first and only then does a structural scan
 * of the text. It names the exact missing closer (innermost open bracket,
 * unterminated literal/comment, unclosed code fence) or, failing that, the
 * furthest byte reached and the terminals the grammar expected there.
 *
 * Constrained decoding
 * --------------------
 * next_token_mask() turns the recognizer into a per-byte sampler mask: at a
 * prefix it marks every next byte that keeps at least one derivation alive
 * (including a byte that continues a multi-byte literal the prefix only
 * partly matched). GrammarPrefixTracker consumes that mask at a text seam.
 * compile_json_schema() compiles a strict JSON-Schema subset into a Grammar
 * plus its GBNF text; an unsupported keyword is a typed refusal, never a
 * permissive grammar. parse_gbnf() reads back the GBNF subset this module
 * emits (llama.cpp grammar syntax without repetition operators).
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace cyber::guard {

struct Rule {
    std::string              lhs;
    std::vector<std::string> alternatives;
};

struct Grammar {
    std::string      name;
    std::vector<Rule> rules;
};

struct GrammarLimits {
    std::size_t max_input       = 1u << 20; /* 1 MiB */
    std::size_t max_states      = 2'000'000;
    std::size_t max_productions = 8192;
    std::size_t max_rhs         = 4096;
};

/* One vocabulary entry for token-level masking. */
struct VocabToken {
    std::uint32_t id   = 0;
    std::string   text;
};

/* One sampler decision: `allowed` is the AND of the grammar mask over every
 * byte of the token and the banned-token filter. */
struct TokenMaskEntry {
    std::uint32_t id      = 0;
    bool          allowed = false;
};

class GrammarGuard {
public:
    explicit GrammarGuard(Grammar grammar, GrammarLimits limits = {});

    /* True iff `input` has a complete derivation from the start symbol.
     * `err` is cleared on success. On failure it holds a diagnostic, or a
     * typed `NODATA:<reason>` when a limit was hit or the grammar is invalid. */
    bool matches(std::string_view input, std::string* err = nullptr) const;

    /* Empty when the input matches. Otherwise what is missing, as precisely as
     * the grammar allows ("missing closing '}' for '{' opened at byte N", ...). */
    std::string repair_hint(std::string_view input) const;

    /* False when the grammar itself was rejected at construction time. */
    bool grammar_ok(std::string* err = nullptr) const;

    /* Next-byte sampling mask for `prefix`. mask_out must hold at least 256
     * entries; mask_out[b] is set to 1 iff appending byte b leaves at least
     * one live derivation (a complete match or a live prefix, including a
     * byte that continues a partially matched multi-byte literal) and 0
     * otherwise. Entries past 255 are zeroed.
     *
     * Returns false with `err` = "NODATA:..." when a limit is hit or the
     * grammar is invalid, and false with an ordinary parse error when the
     * prefix is already dead (no byte can revive it). A true return with an
     * all-zero mask means the prefix is a complete match with no extension. */
    bool next_token_mask(std::span<const std::uint8_t> prefix,
                         std::span<std::uint8_t> mask_out,
                         std::string* err = nullptr) const;
    bool next_token_mask(std::string_view prefix, std::span<std::uint8_t> mask_out,
                         std::string* err = nullptr) const;

    /* Token-level next-token mask over a vocabulary. An entry is allowed iff
     * (1) every byte of its text is allowed by next_token_mask() at the
     * successive prefixes, and (2) no banned token occurs in its text.
     *
     * This is where GrammarEvolutionEngine::banned_tokens() meets the grammar
     * mask: a banned token can never be selected, even when the grammar would
     * otherwise derive it. The ban is a conservative substring filter (a token
     * that merely contains a banned token is forbidden too).
     *
     * Returns false with a typed NODATA when the guard is invalid or a mask
     * step hits a limit; on an ordinary dead prefix the entries are simply all
     * disallowed and the call returns true. Empty token text is never allowed.
     */
    std::vector<TokenMaskEntry> next_token_mask(
        std::string_view prefix, std::span<const VocabToken> vocab,
        std::span<const std::string> banned_tokens,
        std::string* err = nullptr) const;

    std::string_view name() const noexcept { return grammar_.name; }
    std::size_t      last_state_count() const noexcept { return last_states_; }

private:
    struct Symbol {
        bool          terminal = false;
        std::uint32_t index    = 0;
    };
    struct Production {
        std::uint32_t        lhs = 0;
        std::vector<Symbol>  rhs;
    };
    struct Terminal {
        bool                 literal = false;
        std::string          text; /* literal bytes, or class source text */
        std::array<bool, 256> bytes{};
    };
    struct State {
        std::uint32_t prod   = 0;
        std::uint32_t dot    = 0;
        std::uint32_t origin = 0;
    };
    struct StateHash {
        std::size_t operator()(const State& s) const noexcept;
    };
    struct StateEq {
        bool operator()(const State& a, const State& b) const noexcept;
    };

    bool compile(std::string* err);
    bool parse_symbol(std::string_view tok, Symbol* out, std::string* err);
    std::uint32_t intern_terminal(const std::string& key, bool literal,
                                  const std::string& text,
                                  const std::array<bool, 256>& bytes);
    bool parse_earley(std::string_view input, std::size_t* furthest,
                      std::vector<std::uint32_t>* expected,
                      std::array<bool, 256>* next_mask,
                      std::string* err) const;
    std::string scan_hint(std::string_view input) const;

    static bool terminal_matches(const Terminal& t, std::string_view input,
                                 std::size_t pos) noexcept;

    Grammar       grammar_;
    GrammarLimits limits_;

    std::vector<Production> productions_;
    std::vector<Terminal>   terminals_;
    std::unordered_map<std::string, std::uint32_t> nonterminals_;
    std::unordered_map<std::string, std::uint32_t> terminal_by_key_;
    std::uint32_t start_nt_   = 0;
    std::uint32_t start_prod_ = 0;
    std::string   compile_error_;

    /* Structural features present in the compiled grammar; the hint scanner
     * only tracks constructs the grammar actually knows about. */
    bool has_paren_        = false;
    bool has_brace_        = false;
    bool has_bracket_      = false;
    bool has_dquote_       = false;
    bool has_squote_       = false;
    bool has_line_comment_ = false;
    bool has_block_comment_ = false;
    bool has_fence_        = false;

    mutable std::size_t last_states_ = 0;
};

/* ===================== JSON-Schema -> grammar =====================
 *
 * Supported subset (every other keyword is a TYPED REFUSAL, never a silently
 * permissive grammar):
 *   - "type": object | array | string | integer | number | boolean
 *   - "enum" of strings, integers/numbers or booleans
 *   - object: "properties", "required", "additionalProperties": false
 *   - array: "items" (one schema)
 *   - descriptive keys that do not constrain: description, title, $schema,
 *     $id, default, examples
 * Refused examples: $ref, oneOf/anyOf/allOf/not, const, pattern, format,
 * minLength/maxLength, minimum/maximum, minItems/maxItems, additionalProperties
 * absent or true, type "null" or a type union.
 *
 * The result is a Grammar ready for GrammarGuard plus its GBNF text (the
 * llama.cpp `grammar` request field). On refusal ok is false and error is a
 * "NODATA:schema-..." reason.
 */
struct SchemaGrammar {
    bool        ok = false;
    Grammar     grammar;
    std::string gbnf;
    std::string error;
};

SchemaGrammar compile_json_schema(std::string_view schema_json);

/* GBNF text for a Grammar: one "lhs ::= alt | alt" line per rule, literals as
 * double-quoted GBNF strings, byte classes unchanged. */
std::string to_gbnf(const Grammar& grammar);

/* Reads back the GBNF subset to_gbnf emits: rule definitions, '|', double
 * quoted literals and byte classes. Repetition/grouping operators are a typed
 * refusal ("NODATA:gbnf-unsupported:..."), never guessed. */
struct GbnfParseResult {
    bool        ok = false;
    Grammar     grammar;
    std::string error;
};

GbnfParseResult parse_gbnf(std::string_view text);

/* Incremental mask consumer for a text seam (a streamed provider answer, a
 * decoded buffer). It feeds bytes through GrammarGuard::next_token_mask and
 * latches the first byte no derivation allows. It cannot SELECT tokens - that
 * needs logits and a sampler - but it is the earliest real enforcement point
 * when the transport exposes text only.
 *
 * feed() runs the recognizer once over the whole new prefix, then (only on
 * failure) a binary search to localize the first dead byte. It is meant for
 * chunk-sized inputs, not per-byte calls. */
class GrammarPrefixTracker {
public:
    explicit GrammarPrefixTracker(const GrammarGuard& guard);

    /* Appends bytes; false once the prefix is dead. err carries the latched
     * violation (or a typed NODATA from the recognizer). */
    bool feed(std::string_view bytes, std::string* err = nullptr);

    /* True iff the whole prefix is a complete derivation. */
    bool complete(std::string* err = nullptr) const;

    bool               failed() const noexcept { return failed_; }
    const std::string& prefix() const noexcept { return prefix_; }
    const std::string& violation() const noexcept { return violation_; }

private:
    bool viable(std::size_t length, std::string* why) const;

    const GrammarGuard* guard_;
    std::string         prefix_;
    bool                failed_ = false;
    std::string         violation_;
};


/* Balanced C++ statement body: (), {}, [] nest and close; string and char
 * literals terminate; line and block comments are opaque. Raw strings are
 * intentionally outside this grammar (they are a separate production). */
Grammar balanced_cpp_body();

/* ```-fenced block with an optional language id, whole-line content and a
 * closing fence (trailing newline optional). */
Grammar fenced_code();

/* Strict JSON (RFC 8259): one value surrounded by optional whitespace.
 * Numbers require a digit after '.' and after an exponent; strings reject
 * raw control bytes and accept only the seven named escapes plus \uXXXX. */
Grammar balanced_json();

} // namespace cyber::guard
