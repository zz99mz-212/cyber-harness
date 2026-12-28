#include "cyber/grammar_guard.hpp"
#include "cyber/fleet.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_transport.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

struct Row {
    std::string label;
    bool        match = false;
    std::string hint;
};

std::vector<Row> g_rows;

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name << "\n";
    }
}

bool contains(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

/* Record one (input -> match, hint) observation and assert expectations. */
void observe(const std::string& label, const cyber::guard::GrammarGuard& g,
             std::string_view input, bool want_match,
             const std::vector<std::string>& hint_parts) {
    std::string err;
    const bool m = g.matches(input, &err);
    const std::string hint = g.repair_hint(input);
    g_rows.push_back(Row{label, m, hint});

    check(m == want_match, label + ": match=" + (m ? "true" : "false"));
    if (want_match) {
        check(err.empty(), label + ": no error on match");
        check(hint.empty(), label + ": no hint on match");
    } else {
        for (const auto& part : hint_parts) {
            check(contains(hint, part), label + ": hint contains \"" + part + "\"");
        }
        /* A grammar mismatch must report an ordinary parse failure: an error
         * is present and it is not a typed absence. Both halves are asserted;
         * a NODATA here means the case silently hit a limit, not a rejection. */
        check(!err.empty(), label + ": error reported on mismatch");
        check(err.rfind("NODATA:", 0) != 0,
              label + ": ordinary parse failure (got \"" + err + "\")");
    }
}

const std::string kBalanced =
    "int f(int x) {\n"
    "    const char* s = \"}{ \\\" still string\";\n"
    "    char c = '{';\n"
    "    // comment with } and {\n"
    "    if (x > 0) { return x; } /* block { */\n"
    "    int a[] = {1, 2, 3};\n"
    "}\n";

void test_balanced() {
    std::cout << "\n--- balanced_cpp_body ---\n";
    const cyber::guard::GrammarGuard g(cyber::guard::balanced_cpp_body());

    observe("empty body", g, "", true, {});
    observe("int f() {}", g, "int f() {}", true, {});
    observe("multi-line balanced body", g, kBalanced, true, {});

    observe("unbalanced open brace", g, "int f() {", false, {"missing closing '}'"});
    observe("unbalanced extra brace", g, "int f() {}}", false,
            {"unexpected closing '}'"});
    observe("mismatched closer", g, "int f() {]", false,
            {"mismatched closing ']'", "expected '}'"});
    observe("unterminated string", g, "int f() { const char* s = \"abc; }", false,
            {"unterminated string literal", "missing closing '\"'"});
    observe("unterminated char", g, "int f() { char c = 'x; }", false,
            {"unterminated char literal"});
    observe("unterminated block comment", g, "int f() { /* comment }", false,
            {"unterminated block comment", "missing closing '*/'"});

    /* Exact hint: innermost missing closer with the opener's byte offset. */
    const std::string exact = g.repair_hint("int f() {");
    check(exact == "missing closing '}' for '{' opened at byte 8",
          "exact hint names closer and offset: \"" + exact + "\"");
}

void test_nesting_and_cap() {
    std::cout << "\n--- nesting and state cap ---\n";
    std::string deep;
    for (int i = 0; i < 256; ++i) deep += '{';
    for (int i = 0; i < 256; ++i) deep += '}';

    const cyber::guard::GrammarGuard g(cyber::guard::balanced_cpp_body());
    std::string err;
    const bool ok = g.matches(deep, &err);
    check(ok, "256-deep nested body matches");
    check(err.empty(), "no error for deep body");
    std::cout << "[INFO] deep body states=" << g.last_state_count() << "\n";
    check(g.last_state_count() > 0, "state counter is populated");

    cyber::guard::GrammarLimits tight;
    tight.max_input = 4096;
    tight.max_states = 24;
    const cyber::guard::GrammarGuard capped(cyber::guard::balanced_cpp_body(), tight);
    std::string deep2;
    for (int i = 0; i < 32; ++i) deep2 += '{';
    std::string cap_err;
    const bool cap_match = capped.matches(deep2, &cap_err);
    check(!cap_match, "state cap rejects deep input");
    check(cap_err == "NODATA:state-cap",
          "cap error is typed NODATA:state-cap (got \"" + cap_err + "\")");
    check(capped.repair_hint(deep2) == "NODATA:state-cap",
          "repair_hint propagates typed cap");
}

void test_fenced() {
    std::cout << "\n--- fenced_code ---\n";
    const cyber::guard::GrammarGuard g(cyber::guard::fenced_code());

    observe("fenced cpp", g, "```cpp\nint x = 1;\n```\n", true, {});
    observe("fenced empty", g, "```\n```", true, {});
    observe("fenced unbalanced content is still valid content", g,
            "```\n{ not balanced at all\n```\n", true, {});
    observe("unclosed fence", g, "```cpp\nint x = 1;\n", false,
            {"missing closing code fence"});
    observe("no fence at all", g, "int x = 1;", false, {});
}

void test_grammar_errors() {
    std::cout << "\n--- grammar and limit errors ---\n";
    const cyber::guard::GrammarGuard bad(
        cyber::guard::Grammar{"bad", {{"s", {"'(' missing_nt"}}}});
    std::string gerr;
    check(!bad.grammar_ok(&gerr), "invalid grammar is rejected");
    check(contains(gerr, "unknown nonterminal"), "grammar error names the symbol");
    std::string merr;
    check(!bad.matches("(", &merr), "invalid grammar never matches");
    check(merr.rfind("NODATA:", 0) != 0 && contains(merr, "unknown nonterminal"),
          "invalid grammar reports the compile error");

    cyber::guard::GrammarLimits small;
    small.max_input = 8;
    const cyber::guard::GrammarGuard tiny(cyber::guard::balanced_cpp_body(), small);
    std::string terr;
    check(!tiny.matches("int f() {}", &terr), "oversized input is rejected");
    check(terr == "NODATA:input-too-large",
          "oversized input is typed NODATA:input-too-large");
    check(tiny.repair_hint("int f() {}") == "NODATA:input-too-large",
          "repair_hint propagates input limit");

    /* Literal tokens may contain spaces; classes and literals are distinct. */
    const cyber::guard::GrammarGuard greet(
        cyber::guard::Grammar{"greet", {{"s", {"'hello world' '!'"}}}});
    check(greet.matches("hello world!", nullptr), "literal with a space matches");
    const std::string h = greet.repair_hint("hello world");
    check(contains(h, "expected one of") && contains(h, "'!'"),
          "fallback hint lists expected terminal: \"" + h + "\"");
}

void test_determinism() {
    std::cout << "\n--- determinism ---\n";
    const cyber::guard::GrammarGuard g(cyber::guard::balanced_cpp_body());
    const std::string input = "int f() { if (x) { return \"a\"; } // }\n";
    bool stable = true;
    std::string first_err;
    std::string first_hint;
    for (int i = 0; i < 5; ++i) {
        std::string err;
        const bool m = g.matches(input, &err);
        const std::string hint = g.repair_hint(input);
        if (i == 0) {
            first_err = err;
            first_hint = hint;
        } else if (err != first_err || hint != first_hint) {
            stable = false;
        }
        (void)m;
    }
    check(stable, "matches/repair_hint identical across 5 runs");

    const std::string broken = "int f() {";
    const std::string h0 = g.repair_hint(broken);
    bool hint_stable = true;
    for (int i = 0; i < 5; ++i) hint_stable = hint_stable && g.repair_hint(broken) == h0;
    check(hint_stable, "failure hint identical across 5 runs");
}

/* ===================== Plan 30 / SYN-05 additions =====================
 *
 * grammar_guard now carries the constrained-decoding pieces:
 *   (1) a JSON-Schema -> Grammar/GBNF compiler (strict subset, typed refusal),
 *   (2) next_token_mask(): the exact next-byte sampler mask at a prefix,
 *   (3) GrammarPrefixTracker: the mask consumer for a text seam,
 *   (4) GBNF text round-trip,
 *   (5) LlmCall/PoolDispatch carry json_schema_grammar (empty = old request).
 *
 * Schema under test:
 *   {"type":"object","required":["a","b"],
 *    "properties":{"a":{"type":"integer"},
 *                  "b":{"type":"string","enum":["x","y"]}},
 *    "additionalProperties":false}
 */

cyber::guard::Grammar schema_object_grammar() {
    cyber::guard::Grammar g;
    g.name = "json_schema_object_required_a_int_b_enum";
    /* Hand-encoded: no JSON-Schema -> Grammar compiler exists in the tree.
     * Member order is fixed a-then-b (JSON objects are unordered; this test
     * grammar deliberately recognizes one order). Delimiters are spelled as
     * single-byte classes ([{] instead of '{') so repair_hint() reports the
     * Earley furthest position instead of a bracket/quote structural hint;
     * the recognized language is identical. */
    g.rules = {
        {"doc", {"ws [{] ws members ws [}] ws"}},
        {"members", {"member_a ws [,] ws member_b"}},
        {"member_a", {"'\"a\"' ws [:] ws integer"}},
        {"member_b", {"'\"b\"' ws [:] ws b_enum"}},
        {"b_enum", {"'\"x\"'", "'\"y\"'"}},
        {"integer", {"'-' digits1", "digit digits"}},
        {"digits", {"digit digits", ""}},
        {"digits1", {"digit digits"}},
        {"digit", {"[0-9]"}},
        {"ws", {"[ \\t\\n\\r] ws", ""}},
    };
    return g;
}

void test_json_schema_grammar() {
    std::cout << "\n--- JSON schema object {a:integer, b:enum[x,y]} ---\n";
    const cyber::guard::GrammarGuard g(schema_object_grammar());
    check(g.grammar_ok(nullptr), "hand-encoded schema grammar compiles");

    observe("schema valid", g, "{\"a\":1,\"b\":\"x\"}", true, {});
    observe("schema valid ws/negative", g, "{ \"a\" : -12 , \"b\" : \"y\" }", true, {});

    observe("schema missing required b", g, "{\"a\":1}", false,
            {"expected one of", "[,]"});
    observe("schema missing required a", g, "{\"b\":\"x\"}", false,
            {"expected one of", "'\"a\"'"});
    observe("schema wrong type a (string for integer)", g, "{\"a\":\"1\",\"b\":\"x\"}",
            false, {"expected one of", "[0-9]", "'-'"});
    observe("schema wrong type b (integer for enum)", g, "{\"a\":1,\"b\":2}", false,
            {"expected one of", "'\"x\"'", "'\"y\"'"});
    observe("schema enum violation", g, "{\"a\":1,\"b\":\"z\"}", false,
            {"expected one of", "'\"x\"'", "'\"y\"'"});
    observe("schema trailing garbage", g, "{\"a\":1,\"b\":\"x\"} z", false,
            {"unexpected byte 'z'"});

    /* The RFC 8259 recognizer is not a schema validator: it accepts the
     * missing-required-field document. The schema layer is a distinct check. */
    const cyber::guard::GrammarGuard json(cyber::guard::balanced_json());
    check(json.matches("{\"a\":1}", nullptr),
          "balanced_json alone accepts a schema-invalid doc (required b missing)");
}

void test_json_subset_grammar() {
    std::cout << "\n--- balanced_json (RFC 8259 subset) ---\n";
    const cyber::guard::GrammarGuard g(cyber::guard::balanced_json());
    for (const char* ok : {"{}", "[]", "\"s\"", "123", "-1.5e+2", "true", "false",
                           "null", "{\"k\":[1,2,{\"z\":null}]}", " \"a\\u00e9b\" ",
                           "0", "1e9"}) {
        check(g.matches(ok, nullptr), std::string("json accepts ") + ok);
    }
    struct Bad {
        const char* text;
        const char* why;
    };
    for (const Bad& b : {Bad{"{", "unterminated object"}, Bad{"[1,]", "trailing comma"},
                         Bad{"{\"a\":}", "missing value"}, Bad{"\"unterminated", "open string"},
                         Bad{"01", "leading zero"}, Bad{"1.", "dot without digits"},
                         Bad{"tru", "bad keyword"}, Bad{"{\"a\" 1}", "missing colon"}}) {
        std::string err;
        check(!g.matches(b.text, &err),
              std::string("json rejects ") + b.text + " (" + b.why + ")");
        check(!err.empty() && err.rfind("NODATA:", 0) != 0,
              std::string("json rejection is a typed parse error: ") + b.text);
    }
    check(!g.matches("\"a\nb\"", nullptr), "json rejects a raw control byte in a string");
}

/* A prefix is viable iff the Earley recognizer reached its end: matches()
 * succeeds, or the hint reports end-of-input at exactly |text|. The mask is
 * this predicate over a candidate token list. Tokens are complete terminals,
 * not partial literals (a multi-byte literal only advances when whole). */
bool viable_prefix(const cyber::guard::GrammarGuard& g, const std::string& text,
                   bool* complete = nullptr) {
    std::string err;
    if (g.matches(text, &err)) {
        if (complete != nullptr) *complete = true;
        return true;
    }
    if (complete != nullptr) *complete = false;
    const std::string hint = g.repair_hint(text);
    return hint.rfind("unexpected end of input at byte " + std::to_string(text.size()),
                      0) == 0;
}

std::string mask_bytes(const cyber::guard::GrammarGuard& g, const std::string& prefix,
                       const std::vector<std::string>& candidates) {
    std::string mask(candidates.size(), '0');
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        if (viable_prefix(g, prefix + candidates[i])) mask[i] = '1';
    }
    return mask;
}

void test_incremental_mask() {
    std::cout << "\n--- incremental token mask ---\n";
    const cyber::guard::GrammarGuard g(schema_object_grammar());
    struct Step {
        std::string              prefix;
        std::vector<std::string> candidates;
        std::string              want;
    };
    const std::vector<Step> steps = {
        {"", {"{", "a", "1"}, "100"},
        {"{", {"\"a\"", "\"b\"", "1"}, "100"},
        /* integer required at this exact position: digits and '-' allowed,
         * a string token and an array token are forbidden. */
        {"{\"a\":", {"1", "\"-1\"", "-", "[1]"}, "1010"},
        /* '}' is still forbidden here: members requires b before the object
         * may close. Only ',' and whitespace can follow the integer. */
        {"{\"a\":1", {",", "}", "z", " "}, "1001"},
        {"{\"a\":1,", {"\"b\"", "\"a\"", "2"}, "100"},
        /* enum required: only the two declared members are allowed. */
        {"{\"a\":1,\"b\":", {"\"x\"", "\"y\"", "\"z\"", "2"}, "1100"},
    };
    for (const Step& s : steps) {
        const std::string got = mask_bytes(g, s.prefix, s.candidates);
        check(got == s.want,
              "mask at \"" + s.prefix + "\" == " + s.want + " (got " + got + ")");
    }
    bool complete = false;
    check(viable_prefix(g, "{\"a\":1,\"b\":\"x\"}", &complete) && complete,
          "full token sequence is a complete match");
    check(viable_prefix(g, "{\"a\":1,\"b\":\"x\"} ", &complete) && complete,
          "trailing whitespace is part of the document (complete)");
    check(!viable_prefix(g, "{\"a\":1,\"b\":\"x\"}z", &complete),
          "trailing non-whitespace byte is not viable");
}

void test_mask_determinism() {
    std::cout << "\n--- mask determinism ---\n";
    const std::string              prefix = "{\"a\":";
    const std::vector<std::string> candidates = {"1", "\"s\"", "-", "[1]"};
    const std::string first =
        mask_bytes(cyber::guard::GrammarGuard(schema_object_grammar()), prefix, candidates);
    bool stable = true;
    for (int i = 0; i < 5; ++i) {
        const cyber::guard::GrammarGuard fresh(schema_object_grammar());
        stable = stable && mask_bytes(fresh, prefix, candidates) == first;
    }
    check(stable, "mask bytes identical across 5 fresh guards: " + first);
    check(first == "1010", "deterministic mask is the expected one: " + first);
}

/* ===================== Plan 30 / SYN-05 constrained decoding ===================== */

using ByteMask = std::array<std::uint8_t, 256>;

const char* const kSchemaText =
    R"({"type":"object","required":["a","b"],"properties":{"a":{"type":"integer"},"b":{"type":"string","enum":["x","y"]}},"additionalProperties":false})";

bool mask_at(const cyber::guard::GrammarGuard& g, std::string_view prefix, ByteMask* out,
             std::string* err = nullptr) {
    return g.next_token_mask(prefix, *out, err);
}

bool allows(const ByteMask& mask, char c) {
    return mask[static_cast<unsigned char>(c)] != 0;
}

std::size_t allowed_count(const ByteMask& mask) {
    return static_cast<std::size_t>(std::count(mask.begin(), mask.end(), std::uint8_t{1}));
}

/* Every byte of `token` must be allowed after `prefix`, one mask step per
 * byte (a multi-byte token is only viable when each byte is). */
bool token_viable(const cyber::guard::GrammarGuard& g, std::string_view prefix,
                  std::string_view token) {
    std::string current(prefix);
    for (const char c : token) {
        ByteMask mask{};
        std::string err;
        if (!mask_at(g, current, &mask, &err)) return false;
        if (!allows(mask, c)) return false;
        current.push_back(c);
    }
    return true;
}

void expect_mask(const cyber::guard::GrammarGuard& g, std::string_view prefix,
                 const std::vector<std::pair<char, bool>>& bits, const char* label) {
    ByteMask mask{};
    std::string err;
    const bool ok = mask_at(g, prefix, &mask, &err);
    check(ok, std::string(label) + ": mask computed (" + err + ")");
    if (!ok) return;
    for (const auto& [c, want] : bits) {
        check(allows(mask, c) == want,
              std::string(label) + ": byte '" + std::string(1, c) + "' allowed=" +
                  (allows(mask, c) ? "1" : "0") + " want=" + (want ? "1" : "0"));
    }
}

void test_schema_compiler() {
    std::cout << "\n--- JSON-Schema -> grammar compiler ---\n";
    const cyber::guard::SchemaGrammar compiled =
        cyber::guard::compile_json_schema(kSchemaText);
    check(compiled.ok, "supported schema compiles (" + compiled.error + ")");
    check(!compiled.gbnf.empty(), "compiled GBNF text is non-empty");
    check(compiled.gbnf.find("root ::= ") != std::string::npos, "GBNF has a root rule");
    if (!compiled.ok) return;

    const cyber::guard::GrammarGuard g(compiled.grammar);
    check(g.grammar_ok(nullptr), "compiled grammar is accepted by GrammarGuard");

    for (const char* doc : {"{\"a\":1,\"b\":\"x\"}", "{\"b\":\"y\",\"a\":-12}",
                            "{ \"a\" : 0 , \"b\" : \"x\" }", "{\"a\":-1,\"b\":\"y\"}"}) {
        check(g.matches(doc, nullptr), std::string("schema accepts ") + doc);
    }

    /* Deterministic generated documents (schema semantics by construction:
     * a is an integer, b is one of the enum members, both present). */
    for (int i = 0; i < 24; ++i) {
        const int a         = (i * 37) % 101 - 50;
        const std::string b = (i % 2 == 0) ? "x" : "y";
        const std::string w = (i % 3 == 0) ? "" : (i % 3 == 1 ? " " : "\n");
        std::string doc;
        if (i % 2 == 0) {
            doc = "{\"a\":" + std::to_string(a) + ",\"b\":\"" + b + "\"}";
        } else {
            doc = "{" + w + "\"b\"" + w + ":" + w + "\"" + b + "\"" + w + "," + w +
                  "\"a\"" + w + ":" + w + std::to_string(a) + w + "}";
        }
        check(g.matches(doc, nullptr), "generated document validates: " + doc);
    }

    struct Case {
        const char* doc;
        const char* why;
    };
    for (const Case& c :
         {Case{"{\"a\":1}", "missing required b"},
          Case{"{\"b\":\"x\"}", "missing required a"},
          Case{"{\"a\":\"1\",\"b\":\"x\"}", "string for integer"},
          Case{"{\"a\":1,\"b\":2}", "integer for enum string"},
          Case{"{\"a\":1,\"b\":\"z\"}", "enum violation"},
          Case{"{\"a\":1,\"b\":\"x\",\"c\":2}", "additional property"},
          Case{"{\"a\":1,\"a\":2,\"b\":\"x\"}", "duplicate property"},
          Case{"{\"a\":1,\"b\":\"x\"} z", "trailing garbage"}}) {
        std::string err;
        check(!g.matches(c.doc, &err),
              std::string("schema rejects ") + c.doc + " (" + c.why + ")");
        check(!err.empty() && err.rfind("NODATA:", 0) != 0,
              std::string("rejection is an ordinary parse error: ") + c.doc);
    }

    struct Refusal {
        const char* schema;
        const char* needle;
    };
    for (const Refusal& r :
         {Refusal{R"({"type":"object","properties":{"a":{"type":"string","pattern":"^x$"}},"additionalProperties":false})",
                  "NODATA:schema-unsupported-keyword:pattern"},
          Refusal{R"({"type":"string","minLength":3})",
                  "NODATA:schema-unsupported-keyword:minLength"},
          Refusal{R"({"type":"string","x-custom-keyword":true})",
                  "NODATA:schema-unsupported-keyword:x-custom-keyword"},
          Refusal{R"({"type":"object","properties":{"a":{"type":"integer"}}})",
                  "NODATA:schema-unsupported:additionalProperties"},
          Refusal{R"({"type":"object","properties":{"a":{"type":"integer"}},"additionalProperties":true})",
                  "additionalProperties-not-false"},
          Refusal{R"({"oneOf":[{"type":"string"}]})",
                  "NODATA:schema-unsupported-keyword:oneOf"},
          Refusal{R"({"type":"null"})", "NODATA:schema-unsupported:type:null"},
          Refusal{R"({"type":["string","integer"]})", "type-union"},
          Refusal{R"({"type":"array"})", "items-missing"},
          Refusal{R"({"type":"object","required":["z"],"properties":{},"additionalProperties":false})",
                  "required-unknown"},
          Refusal{"not json", "NODATA:schema-json"}}) {
        const cyber::guard::SchemaGrammar bad = cyber::guard::compile_json_schema(r.schema);
        check(!bad.ok, std::string("unsupported schema is refused: ") + r.schema);
        check(contains(bad.error, r.needle),
              std::string("refusal names the feature: ") + bad.error);
        check(bad.error.rfind("NODATA:", 0) == 0, "refusal is typed NODATA");
        check(bad.gbnf.empty() && bad.grammar.rules.empty(),
              "a refusal produces no grammar (never a permissive fallback)");
    }

    /* A refused schema must fail CLOSED: no grammar, no guard, no mask. It is
     * never silently compiled into an unconstrained decoder. */
    {
        const cyber::guard::SchemaGrammar refused =
            cyber::guard::compile_json_schema(R"({"type":"string","minLength":3})");
        check(!refused.ok, "unknown keyword minLength is refused");
        const cyber::guard::GrammarGuard guard(refused.grammar);
        std::string gerr;
        check(!guard.grammar_ok(&gerr), "a refused schema yields no usable guard");
        ByteMask mask{};
        std::string merr;
        check(!guard.next_token_mask("", mask, &merr),
              "a refused schema cannot produce a token mask (fail closed)");
    }

    const cyber::guard::SchemaGrammar again = cyber::guard::compile_json_schema(kSchemaText);
    check(again.ok && again.gbnf == compiled.gbnf,
          "schema compile is deterministic (identical GBNF)");
    check(again.grammar.rules.size() == compiled.grammar.rules.size(),
          "schema compile is deterministic (identical rule count)");
}

void test_next_token_mask() {
    std::cout << "\n--- next-token mask ---\n";
    const cyber::guard::SchemaGrammar compiled =
        cyber::guard::compile_json_schema(kSchemaText);
    check(compiled.ok, "schema compiles for mask tests");
    if (!compiled.ok) return;
    const cyber::guard::GrammarGuard g(compiled.grammar);

    expect_mask(g, "", {{'{', true}, {' ', true}, {'a', false}, {'1', false}, {'[', false}},
                "at start");
    expect_mask(g, "{", {{'"', true}, {' ', true}, {'}', false}, {'a', false}},
                "after open brace");
    expect_mask(g, "{\"a\":", {{'-', true}, {'0', true}, {'9', true}, {'"', false},
                               {'[', false}, {' ', true}},
                "in integer");
    ByteMask m{};
    check(mask_at(g, "{\"a\":", &m) && allowed_count(m) == 15,
          "integer start allows exactly '-' + 10 digits + 4 ws");
    expect_mask(g, "{\"a\":1", {{',', true}, {'}', false}, {'2', true}, {' ', true},
                                  {'.', false}},
                "after integer");
    check(mask_at(g, "{\"a\":1", &m) && allowed_count(m) == 15,
          "after integer allows exactly 10 digits + ',' + 4 ws");
    expect_mask(g, "{\"a\":1,", {{'"', true}, {' ', true}, {'2', false}, {',', false}},
                "after comma");
    check(mask_at(g, "{\"a\":1,", &m) && allowed_count(m) == 5,
          "after comma allows exactly '\"' + 4 ws");
    expect_mask(g, "{\"a\":1,\"", {{'b', true}, {'a', false}, {'"', false}},
                "partially matched member literal \"b\"");
    expect_mask(g, "{\"b\":", {{'"', true}, {' ', true}, {'2', false}},
                "member order is free (b first)");
    expect_mask(g, "{\"a\":1,\"b\":", {{'"', true}, {'2', false}, {' ', true}},
                "enum start");
    expect_mask(g, "{\"a\":1,\"b\":\"x", {{'"', true}, {'y', false}},
                "partially matched enum literal \"x\"");
    check(mask_at(g, "{\"a\":1,\"b\":\"x", &m) && allowed_count(m) == 1,
          "partial enum literal allows exactly the closing quote");
    expect_mask(g, "{\"a\":1,\"b\":\"x\"", {{'}', true}, {',', false}, {' ', true},
                                           {'z', false}},
                "after enum");
    expect_mask(g, "{\"a\":1,\"b\":\"x\"}", {{' ', true}, {'\n', true}, {'}', false},
                                         {'x', false}},
                "complete document");
    check(mask_at(g, "{\"a\":1,\"b\":\"x\"}", &m) && allowed_count(m) == 4,
          "complete document allows only trailing whitespace");

    ByteMask dead{};
    std::string err;
    check(!mask_at(g, "{\"a\":1,\"b\":\"z", &dead, &err), "dead prefix is refused");
    check(err.rfind("NODATA:", 0) != 0 && contains(err, "no derivation"),
          "dead prefix is an ordinary parse error: " + err);

    check(token_viable(g, "", "{\"a\":1,\"b\":\"y\"}"), "byte-wise mask accepts a valid doc");
    check(!token_viable(g, "", "{\"a\":1,\"b\":\"z\"}"), "byte-wise mask rejects bad enum");
    check(!token_viable(g, "", "{\"a\":1}"), "byte-wise mask rejects missing required b");
    check(!token_viable(g, "", "{\"a\":1,\"b\":\"x\",\"a\":2}"),
          "byte-wise mask rejects a duplicate property");

    /* Exactly the invalid token is forbidden: the valid sibling stays allowed
     * at the same prefix. */
    expect_mask(g, "{\"a\":1,\"b\":\"", {{'x', true}, {'y', true}, {'z', false}},
                "enum branch point");
}

void test_negative_control() {
    std::cout << "\n--- negative control ---\n";
    const cyber::guard::SchemaGrammar compiled =
        cyber::guard::compile_json_schema(kSchemaText);
    if (!compiled.ok) {
        check(false, "schema compiles for the negative control");
        return;
    }
    const cyber::guard::GrammarGuard strict(compiled.grammar);
    const cyber::guard::GrammarGuard permissive(cyber::guard::balanced_json());

    const std::string bad_doc = "{\"a\":1,\"b\":\"z\"}";
    check(permissive.matches(bad_doc, nullptr),
          "permissive RFC 8259 grammar accepts the enum-violating doc");
    check(!strict.matches(bad_doc, nullptr),
          "compiled schema grammar rejects the same doc");

    ByteMask pm{};
    ByteMask sm{};
    check(mask_at(permissive, "{\"a\":1,\"b\":\"", &pm), "permissive mask computed");
    check(mask_at(strict, "{\"a\":1,\"b\":\"", &sm), "strict mask computed");
    check(allows(pm, 'z') && !allows(sm, 'z'),
          "permissive mask allows 'z' at the enum branch; compiled mask forbids it");
    check(allows(pm, 'x') && allows(sm, 'x'), "both masks allow the valid enum byte 'x'");
}

void test_prefix_tracker() {
    std::cout << "\n--- mask consumer (GrammarPrefixTracker) ---\n";
    const cyber::guard::SchemaGrammar compiled =
        cyber::guard::compile_json_schema(kSchemaText);
    if (!compiled.ok) {
        check(false, "schema compiles for the tracker");
        return;
    }
    const cyber::guard::GrammarGuard g(compiled.grammar);

    cyber::guard::GrammarPrefixTracker good(g);
    check(good.feed("{\"a\":1,", nullptr), "tracker accepts a valid chunk");
    check(good.feed("\"b\":", nullptr), "tracker accepts a second chunk");
    check(good.feed("\"x\"}", nullptr), "tracker accepts the final chunk");
    check(good.complete(nullptr), "tracker reports a complete derivation");

    cyber::guard::GrammarPrefixTracker incomplete(g);
    check(incomplete.feed("{\"a\":1,\"b\":\"x\"", nullptr), "tracker accepts a strict prefix");
    check(!incomplete.complete(nullptr), "tracker refuses to call a prefix complete");

    cyber::guard::GrammarPrefixTracker bad(g);
    check(bad.feed("{\"a\":1,\"b\":\"x\"", nullptr), "tracker accepts before the violation");
    std::string err;
    check(!bad.feed("z}", &err), "tracker rejects the violating byte");
    check(bad.failed(), "tracker latches the failure");
    check(contains(bad.violation(), "grammar-violation:byte " +
                                        std::to_string(bad.prefix().size())),
          "violation names the exact byte index: " + bad.violation());
    check(contains(bad.violation(), "0x7a"), "violation names the forbidden byte: " +
                                                bad.violation());
    check(!bad.feed("x", nullptr), "tracker stays failed after a violation");
}

void test_gbnf_roundtrip() {
    std::cout << "\n--- GBNF round-trip ---\n";
    const cyber::guard::SchemaGrammar compiled =
        cyber::guard::compile_json_schema(kSchemaText);
    if (!compiled.ok) {
        check(false, "schema compiles for the GBNF round-trip");
        return;
    }
    const cyber::guard::GbnfParseResult parsed = cyber::guard::parse_gbnf(compiled.gbnf);
    check(parsed.ok, "emitted GBNF parses back (" + parsed.error + ")");
    if (!parsed.ok) return;

    const cyber::guard::GrammarGuard original(compiled.grammar);
    const cyber::guard::GrammarGuard round(parsed.grammar);
    for (const char* doc : {"{\"a\":1,\"b\":\"x\"}", "{\"b\":\"y\",\"a\":-12}",
                            "{ \"a\" : 0 , \"b\" : \"x\" }"}) {
        check(original.matches(doc, nullptr) == round.matches(doc, nullptr),
              std::string("round-trip agrees on ") + doc);
    }
    for (const char* doc : {"{\"a\":1}", "{\"a\":1,\"b\":\"z\"}", "{\"a\":1,\"b\":\"x\",\"c\":2}"}) {
        check(!round.matches(doc, nullptr), std::string("round-trip still rejects ") + doc);
    }

    /* The GBNF-derived guard carries the same sampling mask: the illegal enum
     * token is rejected, the legal one accepted. */
    ByteMask gbnf_mask{};
    check(round.next_token_mask("{\"a\":1,\"b\":\"", gbnf_mask),
          "GBNF round-trip mask computed");
    check(allows(gbnf_mask, 'x') && allows(gbnf_mask, 'y'),
          "GBNF mask accepts the legal enum tokens x/y");
    check(!allows(gbnf_mask, 'z'), "GBNF mask rejects the illegal enum token z");

    const cyber::guard::GbnfParseResult repetition = cyber::guard::parse_gbnf("root ::= \"a\"*");
    check(!repetition.ok, "GBNF repetition operator is refused");
    check(contains(repetition.error, "NODATA:gbnf-unsupported"),
          "repetition refusal is typed: " + repetition.error);
}

void test_transport_grammar_surface() {
    std::cout << "\n--- transport grammar surface ---\n";
    cyber::fleet::LlmCall call;
    check(call.json_schema_grammar.empty(),
          "LlmCall::json_schema_grammar defaults empty (unconstrained, old request)");
    cyber::fleet::PoolDispatch dispatch;
    check(dispatch.json_schema_grammar.empty(),
          "PoolDispatch::json_schema_grammar defaults empty");

    check(cyber::fleet::grammar_enforcement_for("lmstudio") == "provider:grammar",
          "lmstudio carries the grammar field");
    check(cyber::fleet::grammar_enforcement_for("subq") == "NODATA:provider-retired:subq",
          "retired subq kind fails closed with typed NODATA");
    check(cyber::fleet::grammar_enforcement_for("openai_compatible") == "harness:validate",
          "openai_compatible has no grammar field: harness validates");
    check(cyber::fleet::grammar_enforcement_for("other") == "NODATA:provider-kind:other",
          "unknown kind is typed NODATA");
}

/* ===================== Plan 30 / SYN-05 banned-token bridge =====================
 *
 * GrammarEvolutionEngine bans tokens observed in failures. A ban is only real
 * if the sampler mask cannot select the token: this test feeds the engine's
 * banned_tokens() into the token-level next_token_mask() overload and asserts
 * the banned entries are never allowed, while the same vocabulary without the
 * bans allows them (so the ban, not the grammar, is what removes them).
 */

cyber::guard::Grammar identifier_grammar() {
    cyber::guard::Grammar g;
    g.name = "identifier_language";
    g.rules = {
        {"root", {"word ws", "word ws root"}},
        {"ws", {"' ' ws", ""}},
        {"word", {"ident ident_tail"}},
        {"ident_tail", {"ident ident_tail", ""}},
        {"ident", {"[A-Za-z0-9_]"}},
    };
    return g;
}

void test_banned_tokens_from_evolution() {
    std::cout << "\n--- GrammarEvolutionEngine banned tokens vs next_token_mask ---\n";
    cyber::fleet::GrammarEvolutionEngine engine;
    engine.ban_token("risk_score");
    engine.observe_failure("error: 'evil_symbol' was not declared in this scope");
    check(engine.banned_tokens().size() == 2,
          "engine banned exactly the two observed tokens (got " +
              std::to_string(engine.banned_tokens().size()) + ")");
    check(engine.generation() == 2, "engine generation counts the two bans");
    std::cout << "[INFO] current_gbnf lists the bans under an unreferenced rule:\n"
              << engine.current_gbnf();

    const cyber::guard::GrammarGuard g(identifier_grammar());
    check(g.grammar_ok(nullptr), "identifier grammar compiles");

    const std::vector<cyber::guard::VocabToken> vocab = {
        {1, "risk_score"}, {2, "evil_symbol"}, {3, "safe_name"}, {4, "TODO"}};
    const std::vector<std::string> no_bans;
    const std::vector<std::string> bans = engine.banned_tokens();

    std::string err;
    const std::vector<cyber::guard::TokenMaskEntry> free_mask =
        g.next_token_mask("", vocab, no_bans, &err);
    check(free_mask.size() == vocab.size(), "unbanned mask covers the vocabulary");
    bool all_free_allowed = true;
    for (const auto& e : free_mask) all_free_allowed = all_free_allowed && e.allowed;
    check(all_free_allowed,
          "without bans every token is grammar-viable (the ban is not vacuous)");

    const std::vector<cyber::guard::TokenMaskEntry> banned_mask =
        g.next_token_mask("", vocab, bans, &err);
    check(banned_mask.size() == vocab.size(), "banned mask covers the vocabulary");
    check(banned_mask[0].id == 1 && !banned_mask[0].allowed,
          "banned token risk_score never appears in next_token_mask()");
    check(banned_mask[1].id == 2 && !banned_mask[1].allowed,
          "banned token evil_symbol never appears in next_token_mask()");
    check(banned_mask[2].id == 3 && banned_mask[2].allowed,
          "legal token safe_name stays allowed");
    check(banned_mask[3].id == 4 && banned_mask[3].allowed,
          "unbanned token TODO stays allowed");

    /* A ban is a substring filter: a longer token containing a banned token is
     * forbidden too (conservative, documented). */
    const std::vector<cyber::guard::VocabToken> longer = {{9, "my_risk_score_v2"}};
    const auto longer_mask = g.next_token_mask("", longer, bans, &err);
    check(longer_mask.size() == 1 && !longer_mask[0].allowed,
          "a token containing a banned token is forbidden (conservative)");

    /* The mask is per-prefix: the same ban still holds after a legal word. */
    const auto after_word = g.next_token_mask("safe_name ", vocab, bans, &err);
    check(after_word.size() == vocab.size() && !after_word[0].allowed &&
              !after_word[1].allowed && after_word[2].allowed,
          "bans hold at every prefix, not only the empty one");
}

void print_table() {
    std::cout << "\n--- match/hint table ---\n";
    std::cout << "case                                      | match | hint\n";
    std::cout << "------------------------------------------+-------+------\n";
    for (const auto& r : g_rows) {
        std::string label = r.label;
        if (label.size() > 41) label = label.substr(0, 38) + "...";
        label.resize(41, ' ');
        std::cout << label << " | " << (r.match ? "yes  " : "no   ") << " | "
                  << (r.hint.empty() ? "-" : r.hint) << "\n";
    }
}

} // namespace

int main() {
    test_balanced();
    test_nesting_and_cap();
    test_fenced();
    test_grammar_errors();
    test_json_schema_grammar();
    test_json_subset_grammar();
    test_incremental_mask();
    test_mask_determinism();
    test_schema_compiler();
    test_next_token_mask();
    test_negative_control();
    test_prefix_tracker();
    test_gbnf_roundtrip();
    test_transport_grammar_surface();
    test_banned_tokens_from_evolution();
    test_determinism();
    print_table();

    std::cout << "\n" << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
