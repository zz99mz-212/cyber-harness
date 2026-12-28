/*
 * test_json_lite.cpp - the shared strict JSON reader.
 *
 *   - a full document parses: objects, arrays, strings with escapes, numbers,
 *     true/false/null;
 *   - every failure is a TYPED ParseError, never a partially parsed value
 *     (trailing garbage and truncated input included);
 *   - depth is bounded (caller limit, plus a hard ceiling) and hitting it is
 *     DepthLimit, not a stack overflow;
 *   - duplicate keys are a typed error, deterministically;
 *   - parse -> serialize is byte-identical for canonical documents;
 *   - a 19-digit integer keeps its exact literal (double is lossy).
 */

#include "cyber/json_lite.hpp"

#include <cstdint>
#include <cstdio>
#include <limits>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace {

int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

using cyber::json::ParseError;
using cyber::json::ParseResult;
using cyber::json::Value;
using cyber::json::parse;
using cyber::json::parse_error_name;
using cyber::json::read_int64;
using cyber::json::read_string;
using cyber::json::read_uint64;
using cyber::json::serialize;

void test_parses_full_document() {
    const std::string text =
        "{\"seq\":7,\"ok\":true,\"off\":false,\"nil\":null,"
        "\"n\":-12.5e2,\"list\":[1,\"two\",{\"three\":3}],"
        "\"esc\":\"a\\\"b\\\\c\\n\\t\\u0041\\uD83D\\uDE00\"}";
    const auto r = cyber::json::parse(text);
    CHECK(r.ok);
    CHECK(r.error == ParseError::None);
    CHECK(r.value.kind == Value::Kind::Object);

    double seq = 0.0;
    CHECK(cyber::json::read_number(r.value, "seq", &seq));
    CHECK(seq == 7.0);

    bool ok = false;
    CHECK(cyber::json::read_bool(r.value, "ok", &ok));
    CHECK(ok);
    CHECK(cyber::json::read_bool(r.value, "off", &ok));
    CHECK(!ok);

    const Value* nil = r.value.find("nil");
    CHECK(nil != nullptr && nil->kind == Value::Kind::Null);

    double n = 0.0;
    CHECK(cyber::json::read_number(r.value, "n", &n));
    CHECK(n == -1250.0);

    const Value* list = r.value.find("list");
    CHECK(list != nullptr && list->kind == Value::Kind::Array);
    CHECK(list != nullptr && list->items.size() == 3);
    if (list != nullptr && list->items.size() == 3) {
        CHECK(list->items[0].kind == Value::Kind::Number);
        CHECK(list->items[1].text == "two");
        CHECK(list->items[2].find("three") != nullptr);
    }

    std::string esc;
    CHECK(cyber::json::read_string(r.value, "esc", &esc));
    CHECK(esc == "a\"b\\c\n\tA\xF0\x9F\x98\x80");
}

/* Valid escapes decode to the exact bytes: \n, \", \\, \u00e9 (2-byte UTF-8)
 * and a surrogate pair (4-byte UTF-8). */
void test_string_escapes() {
    const auto r = parse(R"("\n\"\\\u00e9\uD83D\uDE00")");
    CHECK(r.ok);
    CHECK(r.value.kind == Value::Kind::String);
    CHECK(r.value.text == "\n\"\\\xC3\xA9\xF0\x9F\x98\x80");
    CHECK(r.value.text.size() == 9);

    /* Every two-byte escape. */
    const auto all = parse(R"("\b\f\n\r\t\/")");
    CHECK(all.ok);
    CHECK(all.value.text == "\b\f\n\r\t/");

    /* Lone high surrogate, lone low surrogate, truncated hex: typed errors. */
    CHECK(!parse("\"\\uD800\"").ok);
    CHECK(parse("\"\\uD800\"").error == ParseError::UnicodeEscape);
    CHECK(!parse("\"\\uDC00\"").ok);
    CHECK(!parse("\"\\u12\"").ok);
}

void test_trailing_garbage_rejected() {
    const char* const cases[] = {
        "{} {}",  "[1] [2]", "null null", "true false", "123abc", "1x",
        "{\"a\":1}x", "\"a\"\"b\"",
    };
    for (const char* text : cases) {
        const auto r = parse(text);
        if (r.ok || r.error != ParseError::TrailingData) {
            std::fprintf(stderr, "FAIL trailing garbage %s: got %s\n", text,
                         parse_error_name(r.error));
            ++failures;
        }
    }
}

void test_truncated_input_rejected() {
    struct Case {
        const char* text;
        ParseError  error;
    };
    const Case cases[] = {
        {"", ParseError::Eof},
        {"{", ParseError::Eof},
        {"[", ParseError::Eof},
        {"[1,", ParseError::Eof},
        {"[true", ParseError::Eof},
        {"{\"a\":", ParseError::Eof},
        {"{\"a\":1,", ParseError::Eof},
        {"\"unterminated", ParseError::StringUnterminated},
        {"{\"a\"", ParseError::ObjectColon},
        {"tru", ParseError::Literal},
        {"nul", ParseError::Literal},
        {"fals", ParseError::Literal},
        {"-", ParseError::Number},
    };
    for (const Case& c : cases) {
        const auto r = parse(c.text);
        if (r.ok || r.error != c.error) {
            std::fprintf(stderr, "FAIL truncated %s: got %s\n", c.text,
                         parse_error_name(r.error));
            ++failures;
        }
    }
}

void test_typed_errors() {
    struct Case {
        const char* text;
        ParseError  error;
    };
    const Case cases[] = {
        {"[1,]", ParseError::Number},
        {"[1 2]", ParseError::ArraySeparator},
        {"{\"a\" 1}", ParseError::ObjectColon},
        {"{\"a\":1 \"b\":2}", ParseError::ObjectSeparator},
        {"\"bad\\q\"", ParseError::StringEscape},
        {"\"raw\ncontrol\"", ParseError::StringControl},
        {"01", ParseError::TrailingData},
        {"+1", ParseError::Number},
        {"1.", ParseError::Number},
        {"1e", ParseError::Number},
    };
    for (const Case& c : cases) {
        const auto r = parse(c.text);
        if (r.ok || r.error != c.error) {
            std::fprintf(stderr, "FAIL typed error for %s: got %s\n", c.text,
                         parse_error_name(r.error));
            ++failures;
        }
    }
}

/* A failed parse never leaks a partially parsed value. */
void test_failure_returns_no_partial_value() {
    const auto r = parse("{\"a\":1,\"b\":[2,");
    CHECK(!r.ok);
    CHECK(r.value.kind == Value::Kind::Null);
    CHECK(r.value.fields.empty());
    CHECK(r.value.items.empty());
}

void test_depth_is_bounded() {
    const std::string depth4 = "[[[[1]]]]";
    const auto shallow = parse(depth4, 2);
    CHECK(!shallow.ok);
    CHECK(shallow.error == ParseError::DepthLimit);

    const auto deep = parse(depth4, 8);
    CHECK(deep.ok);

    std::string hundred = "1";
    for (int i = 0; i < 100; ++i) hundred = "[" + hundred + "]";
    CHECK(!parse(hundred).ok);
    CHECK(parse(hundred, 1000).ok);

    /* 100k '[' must be DepthLimit, never a stack overflow - with the default
     * limit and with an absurd requested limit (the hard ceiling clamps it). */
    const std::string bomb(100000, '[');
    const auto default_limit = parse(bomb);
    CHECK(!default_limit.ok);
    CHECK(default_limit.error == ParseError::DepthLimit);

    const auto huge_limit = parse(bomb, std::numeric_limits<std::size_t>::max());
    CHECK(!huge_limit.ok);
    CHECK(huge_limit.error == ParseError::DepthLimit);

    /* Balanced 100k-deep document: same rejection, no crash. */
    const std::string balanced = bomb + std::string(100000, ']');
    const auto balanced_r = parse(balanced, std::numeric_limits<std::size_t>::max());
    CHECK(!balanced_r.ok);
    CHECK(balanced_r.error == ParseError::DepthLimit);
}

void test_error_offset_and_names() {
    const auto r = parse("[1, x]");
    CHECK(!r.ok);
    CHECK(r.error == ParseError::Number);
    CHECK(r.offset == 4);
    CHECK(std::string(parse_error_name(r.error)) == "number");
    CHECK(std::string(parse_error_name(ParseError::DepthLimit)) == "depth-limit");
    CHECK(std::string(parse_error_name(ParseError::DuplicateKey)) == "duplicate-key");
}

/* Policy: duplicate keys are a typed ParseError::DuplicateKey at every level.
 * Never last-wins or first-wins, so a signer and a verifier cannot disagree. */
void test_duplicate_keys_are_a_typed_error() {
    const auto top = parse("{\"k\":1,\"k\":2}");
    CHECK(!top.ok);
    CHECK(top.error == ParseError::DuplicateKey);

    const auto nested = parse("{\"a\":{\"b\":1,\"b\":2}}");
    CHECK(!nested.ok);
    CHECK(nested.error == ParseError::DuplicateKey);

    const auto array = parse("[{\"x\":1},{\"x\":1,\"x\":2}]");
    CHECK(!array.ok);
    CHECK(array.error == ParseError::DuplicateKey);

    /* Distinct keys are fine and keep document order. */
    const auto ordered = parse("{\"b\":1,\"a\":2}");
    CHECK(ordered.ok);
    CHECK(ordered.value.fields.size() == 2);
    CHECK(ordered.value.fields[0].first == "b");
    CHECK(ordered.value.fields[1].first == "a");

    /* Large object (hash-set path) still detects a duplicate. */
    std::string big = "{";
    for (int i = 0; i < 20; ++i) {
        if (i != 0) big += ",";
        big += "\"k" + std::to_string(i) + "\":" + std::to_string(i);
    }
    big += "}";
    CHECK(parse(big).ok);
    big.pop_back();
    big += ",\"k3\":99}";
    const auto big_dup = parse(big);
    CHECK(!big_dup.ok);
    CHECK(big_dup.error == ParseError::DuplicateKey);
}

/* Whitespace is allowed anywhere the grammar allows it - including after an
 * object colon. Measured regression: a pretty-printed OpenCode auth store
 * failed with ParseError::Number because `{ "k": { ... } }` was parsed as a
 * number at the space. */
void test_pretty_printed_whitespace() {
    const char* text = R"JSON({
      "openrouter": {
        "type": "api",
        "key": "x"
      },
      "list": [ 1 , 2 ]
    })JSON";
    const ParseResult r = parse(text);
    CHECK(r.ok);
    const Value* orouter = r.value.find("openrouter");
    CHECK(orouter != nullptr && orouter->kind == Value::Kind::Object);
    std::string type;
    CHECK(orouter != nullptr && read_string(*orouter, "type", &type) && type == "api");
    const Value* list = r.value.find("list");
    CHECK(list != nullptr && list->kind == Value::Kind::Array && list->items.size() == 2);
}

void test_read_helpers_are_strict() {
    const auto r = cyber::json::parse(
        "{\"s\":\"x\",\"b\":true,\"n\":2,\"f\":2.5,\"a\":[\"p\",\"q\"],\"m\":[1]}");
    CHECK(r.ok);
    std::string s;
    bool b = false;
    double n = 0.0;
    std::size_t z = 0;
    std::vector<std::string> a;
    CHECK(cyber::json::read_string(r.value, "s", &s) && s == "x");
    CHECK(cyber::json::read_bool(r.value, "b", &b) && b);
    CHECK(cyber::json::read_number(r.value, "n", &n) && n == 2.0);
    CHECK(cyber::json::read_size(r.value, "n", &z) && z == 2);
    CHECK(cyber::json::read_strings(r.value, "a", &a) && a.size() == 2);
    /* Wrong kind or absent key: false, and the output is untouched. */
    z = 999;
    CHECK(!cyber::json::read_size(r.value, "f", &z));
    CHECK(z == 999);
    CHECK(!cyber::json::read_string(r.value, "missing", &s));
    CHECK(!cyber::json::read_strings(r.value, "m", &a));
    CHECK(!cyber::json::read_bool(r.value, "s", &b));
    /* Non-integer literal: read_int64/read_uint64 refuse it. */
    std::int64_t i = 0;
    std::uint64_t u = 0;
    CHECK(!read_int64(r.value, "f", &i));
    CHECK(!read_uint64(r.value, "f", &u));
}

/* The 19-digit receipt id is not representable as a double (it is odd and
 * above 2^53). The parser keeps the exact lexeme, so parse+serialize is
 * byte-identical, and the integer readers are exact. */
void test_19_digit_integer_roundtrip() {
    const char* const text = "1797391091627518965";
    const auto r = parse(text);
    CHECK(r.ok);
    CHECK(r.value.kind == Value::Kind::Number);
    /* The double field is lossy - this is the pre-existing behavior that the
     * literal field exists to fix. */
    CHECK(static_cast<std::uint64_t>(r.value.number) != 1797391091627518965ULL);
    CHECK(r.value.literal == text);
    std::string out;
    CHECK(serialize(r.value, &out));
    CHECK(out == text);

    const auto obj = parse("{\"id\":1797391091627518965}");
    CHECK(obj.ok);
    std::uint64_t u = 0;
    CHECK(read_uint64(obj.value, "id", &u));
    CHECK(u == 1797391091627518965ULL);

    /* uint64 max: the double is 2^64 (out of range), the literal is exact. */
    const auto umax = parse("{\"id\":18446744073709551615}");
    CHECK(umax.ok);
    CHECK(read_uint64(umax.value, "id", &u));
    CHECK(u == std::numeric_limits<std::uint64_t>::max());
    std::size_t z = 0;
    CHECK(!cyber::json::read_size(umax.value, "id", &z)); /* historical 1e15 cap */

    /* int64 min through the signed reader. */
    const auto imin = parse("{\"id\":-9223372036854775808}");
    CHECK(imin.ok);
    std::int64_t i = 0;
    CHECK(read_int64(imin.value, "id", &i));
    CHECK(i == std::numeric_limits<std::int64_t>::min());
    CHECK(serialize(imin.value, &out));
    CHECK(out == "{\"id\":-9223372036854775808}");

    /* Out of range for int64: typed refusal, not wrap-around. */
    const auto too_big = parse("{\"id\":9223372036854775808}");
    CHECK(too_big.ok);
    CHECK(!read_int64(too_big.value, "id", &i));

    /* read_size still accepts integral doubles such as 2.0 and 1e3. */
    const auto sizes = parse("{\"a\":2.0,\"b\":1e3,\"c\":2}");
    CHECK(sizes.ok);
    CHECK(cyber::json::read_size(sizes.value, "a", &z) && z == 2);
    CHECK(cyber::json::read_size(sizes.value, "b", &z) && z == 1000);
    CHECK(cyber::json::read_size(sizes.value, "c", &z) && z == 2);
}

/* The header's Value layout and the layout the linked library was compiled
 * with must agree. A stale libcyber_harness.so used to make a caller allocate
 * the new Value while the library filled the old one, and the caller's
 * destructor crashed inside Value::~Value() on garbage vector pointers. The
 * digest is exchanged as a plain size_t, never as a Value, so a mismatch is
 * reported here instead of corrupting memory. */
void test_value_layout_abi_matches_library() {
    CHECK(cyber::json::cyber_json_value_layout_digest() ==
          cyber::json::value_layout_digest());
}

/* The depth ceiling is also the worst case for the recursive destructor: a
 * document exactly at the limit parses and is destroyed without a stack
 * overflow (run under ASan this is the ~Value regression). */
void test_max_depth_document_is_destroyed_safely() {
    constexpr std::size_t kLimit = 1024; /* json_lite.cpp's kHardMaxDepth */
    const std::size_t     huge   = std::numeric_limits<std::size_t>::max();

    std::string arrays(kLimit, '[');
    arrays += "1";
    arrays += std::string(kLimit, ']');
    {
        const auto r = parse(arrays, huge);
        CHECK(r.ok);
        CHECK(r.value.kind == Value::Kind::Array);
    } // destructor runs on a kLimit-deep tree

    std::string objects;
    for (std::size_t i = 0; i < kLimit; ++i) objects += "{\"k\":";
    objects += "\"leaf\"";
    for (std::size_t i = 0; i < kLimit; ++i) objects += "}";
    {
        const auto r = parse(objects, huge);
        CHECK(r.ok);
        CHECK(r.value.kind == Value::Kind::Object);
    }

    /* One level past the ceiling is still a typed DepthLimit, not a crash. */
    std::string too_deep(kLimit + 2, '[');
    too_deep += "1";
    too_deep += std::string(kLimit + 2, ']');
    const auto r = parse(too_deep, huge);
    CHECK(!r.ok);
    CHECK(r.error == ParseError::DepthLimit);
}

void test_serialize_edges() {
    Value v;
    v.kind = Value::Kind::Number;
    v.number = 1.5;
    std::string out;
    CHECK(serialize(v, &out) && out == "1.5");

    /* Non-finite doubles have no JSON representation: typed refusal, and the
     * output is cleared rather than half-written. */
    v.number = std::numeric_limits<double>::infinity();
    out = "stale";
    CHECK(!serialize(v, &out));
    CHECK(out.empty());

    v.number = std::numeric_limits<double>::quiet_NaN();
    CHECK(!serialize(v, &out));
    CHECK(out.empty());

    /* Empty string is the two-byte document "". */
    const auto empty = parse("\"\"");
    CHECK(empty.ok);
    CHECK(serialize(empty.value, &out) && out == "\"\"");
}

/* Deterministic generator of canonical documents: compact, unique keys,
 * minimal string escapes, numbers left in whatever valid form was drawn (the
 * literal is preserved, so any valid number form round-trips). */
struct DocGen {
    std::mt19937 rng{0x5EED1234u};

    int pick(int n) {
        return static_cast<int>(rng() % static_cast<unsigned>(n));
    }

    static std::string escape(std::string_view s) {
        std::string out = "\"";
        for (const char raw : s) {
            const auto c = static_cast<unsigned char>(raw);
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof buf, "\\u%04x", c);
                        out += buf;
                    } else {
                        out.push_back(raw);
                    }
                    break;
            }
        }
        out += "\"";
        return out;
    }

    std::string string() {
        static const char* const pieces[] = {
            "a",   "Z",   "0",   " ",   "\"",           "\\",
            "\n",  "\t",  "\x01", "\xC3\xA9", "\xF0\x9F\x98\x80", "hello",
        };
        std::string s;
        const int n = pick(6);
        for (int i = 0; i < n; ++i) {
            s += pieces[pick(static_cast<int>(sizeof pieces / sizeof pieces[0]))];
        }
        return escape(s);
    }

    std::string number() {
        switch (pick(5)) {
            case 0: return "0";
            case 1: return std::to_string(pick(2000) - 1000);
            case 2: return std::to_string(1797391091627518965ULL);
            case 3: return std::to_string(pick(200) - 100) + "." +
                           std::to_string(pick(100));
            default: return std::to_string(pick(9) + 1) + "e" +
                            std::to_string(pick(5) - 2);
        }
    }

    std::string array(int depth) {
        std::string out = "[";
        const int n = pick(4);
        for (int i = 0; i < n; ++i) {
            if (i != 0) out += ",";
            out += value(depth + 1);
        }
        out += "]";
        return out;
    }

    std::string object(int depth) {
        std::string out = "{";
        const int n = pick(4);
        for (int i = 0; i < n; ++i) {
            if (i != 0) out += ",";
            out += escape("k" + std::to_string(i));
            out += ":";
            out += value(depth + 1);
        }
        out += "}";
        return out;
    }

    std::string value(int depth) {
        const int kinds = depth >= 3 ? 4 : 6;
        switch (pick(kinds)) {
            case 0: return "null";
            case 1: return pick(2) != 0 ? "true" : "false";
            case 2: return number();
            case 3: return string();
            case 4: return array(depth);
            default: return object(depth);
        }
    }
};

void test_roundtrip_is_byte_identical() {
    DocGen gen;
    int checked = 0;
    for (int i = 0; i < 20; ++i) {
        const std::string doc = gen.value(0);
        const auto r = parse(doc);
        if (!r.ok) {
            std::fprintf(stderr, "FAIL generated document rejected: %s\n",
                         doc.c_str());
            ++failures;
            continue;
        }
        std::string out;
        CHECK(serialize(r.value, &out));
        CHECK(out == doc);
        /* Idempotent: serializing the re-parse changes nothing. */
        const auto again = parse(out);
        CHECK(again.ok);
        std::string out2;
        CHECK(serialize(again.value, &out2));
        CHECK(out2 == out);
        ++checked;
    }
    CHECK(checked == 20);
}

} // namespace

int main() {
    test_parses_full_document();
    test_string_escapes();
    test_trailing_garbage_rejected();
    test_truncated_input_rejected();
    test_typed_errors();
    test_failure_returns_no_partial_value();
    test_depth_is_bounded();
    test_error_offset_and_names();
    test_duplicate_keys_are_a_typed_error();
    test_pretty_printed_whitespace();
    test_read_helpers_are_strict();
    test_19_digit_integer_roundtrip();
    test_value_layout_abi_matches_library();
    test_max_depth_document_is_destroyed_safely();
    test_serialize_edges();
    test_roundtrip_is_byte_identical();
    if (failures != 0) {
        std::fprintf(stderr, "%d json_lite check(s) failed\n", failures);
        return 1;
    }
    std::printf("json_lite: all checks passed\n");
    return 0;
}
