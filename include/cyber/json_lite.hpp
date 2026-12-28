#pragma once

// json_lite: a small, strict, bounded JSON reader.
//
// Extracted from the recursive-descent reader that plan_seal.cpp carried in an
// anonymous namespace, so every surface parses a ledger line with the same
// grammar instead of a per-file string heuristic.
//
// Honesty rules:
//   - RFC 8259 grammar only: objects, arrays, strings with escapes, numbers,
//     true/false/null. No comments, no trailing commas, no single quotes.
//   - A failure is a typed ParseError plus its byte offset. Nothing is guessed
//     and a partially parsed value is never returned as if it were complete.
//   - Depth is the only resource bound. It is an explicit, caller-configurable
//     parameter and hitting it is ParseError::DepthLimit, never a silent
//     truncation.
//   - No regex, no locale, no exceptions from the parser itself.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::json {

/* One parsed JSON value. An object keeps its fields in document order.
 * Duplicate keys are rejected with ParseError::DuplicateKey (never a silent
 * first-wins/last-wins ambiguity that a signer and a verifier could read
 * differently); find() therefore returns the only match. */
struct Value {
    enum class Kind { Null, Bool, Number, String, Array, Object };

    Kind        kind    = Kind::Null;
    bool        boolean = false;
    double      number  = 0.0;
    /* Exact source lexeme for Kind::Number, filled by the parser. `number` is
     * the nearest double and is lossy above 2^53; `literal` is not. Serialize
     * emits `literal` when it is present, so a 19-digit id round-trips
     * byte-for-byte instead of through a double. */
    std::string literal;
    std::string text;
    std::vector<Value> items;
    std::vector<std::pair<std::string, Value>> fields;

    const Value* find(std::string_view key) const noexcept;
};

/* Layout ABI fingerprint of Value, derived purely from its layout (size,
 * alignment and every member offset), so it changes automatically whenever a
 * member is added, removed or reordered.
 *
 * json_lite.cpp exports the SAME fingerprint under a fixed C symbol. A
 * translation unit built against a newer header but linked against an older
 * libcyber_harness.so then fails deterministically at link time, or - when the
 * symbol exists - reports a digest mismatch in a test, instead of corrupting
 * memory: a caller allocates the new (larger) Value, the old library writes
 * the old layout into it, and the caller's destructor reads garbage pointers
 * and crashes inside Value::~Value(). That exact failure was observed when
 * the header gained a member while build/libcyber_harness.so still held the
 * previous json_lite.o. */
constexpr std::size_t value_layout_digest() noexcept {
    return sizeof(Value) * 1000003u + alignof(Value) * 31u +
           offsetof(Value, kind) * 7u + offsetof(Value, boolean) * 11u +
           offsetof(Value, number) * 13u + offsetof(Value, literal) * 17u +
           offsetof(Value, text) * 19u + offsetof(Value, items) * 23u +
           offsetof(Value, fields) * 29u;
}

/* Defined in json_lite.cpp; returns value_layout_digest() as compiled into
 * the library. Never touches a Value across the boundary, so a mismatch is
 * reported safely. */
extern "C" std::size_t cyber_json_value_layout_digest() noexcept;

/* Typed parse failures. `parse_error_name` is stable and machine-readable. */
enum class ParseError {
    None = 0,
    Eof,
    DepthLimit,
    UnexpectedToken,
    StringOpen,
    StringEscape,
    StringControl,
    StringUnterminated,
    UnicodeEscape,
    Number,
    Literal,
    ArraySeparator,
    ObjectColon,
    ObjectSeparator,
    DuplicateKey,
    TrailingData,
};

const char* parse_error_name(ParseError error) noexcept;

struct ParseResult {
    bool        ok     = false;
    Value       value;
    ParseError  error  = ParseError::None;
    std::size_t offset = 0;
};

/* Strict parse of one complete JSON document. `max_depth` is explicit (the
 * root is depth 0); exceeding it is ParseError::DepthLimit. The requested
 * depth is clamped to an internal hard ceiling so a huge max_depth cannot
 * turn the recursive reader into a stack-overflow primitive. */
ParseResult parse(std::string_view text, std::size_t max_depth = 64);

/* Canonical serialization: compact (no insignificant whitespace), object
 * fields in document order, strings minimally escaped (\" \\ \b \f \n \r \t,
 * \u00XX for the remaining controls, raw UTF-8 otherwise), numbers emitted
 * from their exact source literal when present. serialize(parse(x)) == x for
 * every canonical document x. Returns false (and clears *out) for a
 * programmatically built value holding a non-finite number, which JSON
 * cannot represent. */
bool serialize(const Value& value, std::string* out);

/* Typed field readers. Each returns false when the key is absent or holds a
 * different kind - never a coerced value. */
bool read_string(const Value& object, std::string_view key, std::string* out);
bool read_bool(const Value& object, std::string_view key, bool* out);
bool read_number(const Value& object, std::string_view key, double* out);
bool read_size(const Value& object, std::string_view key, std::size_t* out);
/* Exact integer readers: from_chars over the source literal, never through a
 * double. false for a non-integer literal, overflow, or the wrong kind. */
bool read_int64(const Value& object, std::string_view key, std::int64_t* out);
bool read_uint64(const Value& object, std::string_view key, std::uint64_t* out);
bool read_strings(const Value& object, std::string_view key,
                  std::vector<std::string>* out);

} // namespace cyber::json
