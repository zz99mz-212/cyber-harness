#include "cyber/json_lite.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <unordered_set>

namespace cyber::json {

namespace {

/* Hard ceiling on recursion regardless of the caller's max_depth: the reader
 * is recursive, so an unbounded max_depth would be a stack-overflow
 * primitive (100k '[' would otherwise recurse 100k frames deep). */
constexpr std::size_t kHardMaxDepth = 1024;

int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void append_utf8(std::string* out, unsigned codepoint) {
    if (codepoint <= 0x7F) {
        out->push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FF) {
        out->push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else if (codepoint <= 0xFFFF) {
        out->push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else {
        out->push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
        out->push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    }
}

class Reader {
public:
    Reader(std::string_view text, std::size_t max_depth)
        : text_(text),
          max_depth_(max_depth < kHardMaxDepth ? max_depth : kHardMaxDepth) {}

    bool parse(Value* out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        if (pos_ != text_.size()) return fail(ParseError::TrailingData);
        return true;
    }

    ParseError  error() const noexcept { return error_; }
    std::size_t offset() const noexcept { return offset_; }

private:
    bool fail(ParseError why) {
        if (error_ == ParseError::None) {
            error_  = why;
            offset_ = pos_;
        }
        return false;
    }

    bool at_end() const noexcept { return pos_ >= text_.size(); }
    char peek() const noexcept { return at_end() ? '\0' : text_[pos_]; }
    bool is_digit(char c) const noexcept { return c >= '0' && c <= '9'; }

    void skip_ws() {
        while (!at_end()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            ++pos_;
        }
    }

    bool parse_value(Value* out, std::size_t depth) {
        if (depth > max_depth_) return fail(ParseError::DepthLimit);
        if (at_end()) return fail(ParseError::Eof);
        switch (peek()) {
            case '{': return parse_object(out, depth);
            case '[': return parse_array(out, depth);
            case '"':
                out->kind = Value::Kind::String;
                return parse_string(&out->text);
            case 't':
                if (text_.substr(pos_, 4) == "true") {
                    pos_ += 4;
                    out->kind    = Value::Kind::Bool;
                    out->boolean = true;
                    return true;
                }
                return fail(ParseError::Literal);
            case 'f':
                if (text_.substr(pos_, 5) == "false") {
                    pos_ += 5;
                    out->kind    = Value::Kind::Bool;
                    out->boolean = false;
                    return true;
                }
                return fail(ParseError::Literal);
            case 'n':
                if (text_.substr(pos_, 4) == "null") {
                    pos_ += 4;
                    out->kind = Value::Kind::Null;
                    return true;
                }
                return fail(ParseError::Literal);
            default: return parse_number(out);
        }
    }

    bool parse_number(Value* out) {
        const std::size_t start = pos_;
        if (peek() == '-') ++pos_;
        if (at_end()) return fail(ParseError::Number);
        if (peek() == '0') {
            ++pos_;
        } else if (peek() >= '1' && peek() <= '9') {
            while (!at_end() && is_digit(peek())) ++pos_;
        } else {
            return fail(ParseError::Number);
        }
        if (peek() == '.') {
            ++pos_;
            if (!is_digit(peek())) return fail(ParseError::Number);
            while (!at_end() && is_digit(peek())) ++pos_;
        }
        if (peek() == 'e' || peek() == 'E') {
            ++pos_;
            if (peek() == '+' || peek() == '-') ++pos_;
            if (!is_digit(peek())) return fail(ParseError::Number);
            while (!at_end() && is_digit(peek())) ++pos_;
        }
        double value = 0.0;
        const auto result =
            std::from_chars(text_.data() + start, text_.data() + pos_, value);
        if (result.ec != std::errc{} || result.ptr != text_.data() + pos_ ||
            !std::isfinite(value)) {
            return fail(ParseError::Number);
        }
        out->kind   = Value::Kind::Number;
        out->number = value;
        out->literal.assign(text_.data() + start, pos_ - start);
        return true;
    }

    bool parse_hex4(unsigned* out) {
        if (pos_ + 4 > text_.size()) return fail(ParseError::UnicodeEscape);
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = hex_digit(text_[pos_++]);
            if (digit < 0) return fail(ParseError::UnicodeEscape);
            value = (value << 4) | static_cast<unsigned>(digit);
        }
        *out = value;
        return true;
    }

    bool parse_string(std::string* out) {
        if (peek() != '"') return fail(ParseError::StringOpen);
        ++pos_;
        out->clear();
        while (!at_end()) {
            const char c = text_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                return fail(ParseError::StringControl);
            }
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (at_end()) return fail(ParseError::StringEscape);
            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'b': out->push_back('\b'); break;
                case 'f': out->push_back('\f'); break;
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case 'u': {
                    unsigned codepoint = 0;
                    if (!parse_hex4(&codepoint)) return false;
                    if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                        if (pos_ + 6 > text_.size() || text_[pos_] != '\\' ||
                            text_[pos_ + 1] != 'u') {
                            return fail(ParseError::UnicodeEscape);
                        }
                        pos_ += 2;
                        unsigned low = 0;
                        if (!parse_hex4(&low)) return false;
                        if (low < 0xDC00 || low > 0xDFFF) {
                            return fail(ParseError::UnicodeEscape);
                        }
                        codepoint =
                            0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
                    } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
                        return fail(ParseError::UnicodeEscape);
                    }
                    append_utf8(out, codepoint);
                    break;
                }
                default: return fail(ParseError::StringEscape);
            }
        }
        return fail(ParseError::StringUnterminated);
    }

    bool parse_array(Value* out, std::size_t depth) {
        ++pos_; /* '[' */
        out->kind = Value::Kind::Array;
        skip_ws();
        if (peek() == ']') {
            ++pos_;
            return true;
        }
        while (true) {
            Value item;
            if (!parse_value(&item, depth + 1)) return false;
            out->items.push_back(std::move(item));
            skip_ws();
            if (at_end()) return fail(ParseError::Eof);
            if (peek() == ',') {
                ++pos_;
                skip_ws();
                continue;
            }
            if (peek() == ']') {
                ++pos_;
                return true;
            }
            return fail(ParseError::ArraySeparator);
        }
    }

    bool parse_object(Value* out, std::size_t depth) {
        ++pos_; /* '{' */
        out->kind = Value::Kind::Object;
        skip_ws();
        if (peek() == '}') {
            ++pos_;
            return true;
        }
        /* Duplicate keys are a typed error: a receipt whose signer and
         * verifier disagree about which value wins is not a receipt. Small
         * objects (the receipt-sized common case) use a linear scan; above a
         * threshold the object switches to a hash set so a hostile
         * many-key object stays linear instead of quadratic. */
        std::unordered_set<std::string> seen;
        bool                           hashed = false;
        while (true) {
            std::string key;
            skip_ws();
            if (at_end()) return fail(ParseError::Eof);
            if (!parse_string(&key)) return false;
            if (!hashed && out->fields.size() >= 8) {
                for (const auto& existing : out->fields) seen.insert(existing.first);
                hashed = true;
            }
            if (hashed) {
                if (!seen.insert(key).second) return fail(ParseError::DuplicateKey);
            } else {
                for (const auto& existing : out->fields) {
                    if (existing.first == key) return fail(ParseError::DuplicateKey);
                }
            }
            skip_ws();
            if (peek() != ':') return fail(ParseError::ObjectColon);
            ++pos_;
            skip_ws();
            Value value;
            if (!parse_value(&value, depth + 1)) return false;
            out->fields.emplace_back(std::move(key), std::move(value));
            skip_ws();
            if (at_end()) return fail(ParseError::Eof);
            if (peek() == ',') {
                ++pos_;
                continue;
            }
            if (peek() == '}') {
                ++pos_;
                return true;
            }
            return fail(ParseError::ObjectSeparator);
        }
    }

    std::string_view text_;
    std::size_t      max_depth_ = 64;
    std::size_t      pos_       = 0;
    ParseError       error_     = ParseError::None;
    std::size_t      offset_    = 0;
};

} // namespace

const Value* Value::find(std::string_view key) const noexcept {
    for (const auto& entry : fields) {
        if (entry.first == key) return &entry.second;
    }
    return nullptr;
}

/* Layout ABI canary: the value is compiled from the header this library was
 * built with, so a caller built against a different Value layout can detect
 * the mismatch without ever exchanging a Value. See json_lite.hpp. */
extern "C" std::size_t cyber_json_value_layout_digest() noexcept {
    return value_layout_digest();
}

const char* parse_error_name(ParseError error) noexcept {
    switch (error) {
        case ParseError::None:               return "none";
        case ParseError::Eof:                return "eof";
        case ParseError::DepthLimit:         return "depth-limit";
        case ParseError::UnexpectedToken:    return "unexpected-token";
        case ParseError::StringOpen:         return "string-open";
        case ParseError::StringEscape:       return "string-escape";
        case ParseError::StringControl:      return "string-control";
        case ParseError::StringUnterminated: return "string-unterminated";
        case ParseError::UnicodeEscape:      return "unicode-escape";
        case ParseError::Number:             return "number";
        case ParseError::Literal:            return "literal";
        case ParseError::ArraySeparator:     return "array-separator";
        case ParseError::ObjectColon:        return "object-colon";
        case ParseError::ObjectSeparator:    return "object-separator";
        case ParseError::DuplicateKey:       return "duplicate-key";
        case ParseError::TrailingData:       return "trailing-data";
    }
    return "unknown";
}

ParseResult parse(std::string_view text, std::size_t max_depth) {
    ParseResult result;
    Reader reader(text, max_depth);
    if (!reader.parse(&result.value)) {
        result.value  = Value{};
        result.error  = reader.error();
        result.offset = reader.offset();
        return result;
    }
    result.ok = true;
    return result;
}

namespace {

void append_escaped(std::string* out, std::string_view text) {
    static constexpr char kHex[] = "0123456789abcdef";
    out->push_back('"');
    for (const char raw : text) {
        const auto c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':  out->append("\\\""); break;
            case '\\': out->append("\\\\"); break;
            case '\b': out->append("\\b"); break;
            case '\f': out->append("\\f"); break;
            case '\n': out->append("\\n"); break;
            case '\r': out->append("\\r"); break;
            case '\t': out->append("\\t"); break;
            default:
                if (c < 0x20) {
                    out->append("\\u00");
                    out->push_back(kHex[(c >> 4) & 0xf]);
                    out->push_back(kHex[c & 0xf]);
                } else {
                    out->push_back(raw);
                }
                break;
        }
    }
    out->push_back('"');
}

bool serialize_value(const Value& value, std::size_t depth, std::string* out) {
    if (depth > kHardMaxDepth) return false;
    switch (value.kind) {
        case Value::Kind::Null:
            out->append("null");
            return true;
        case Value::Kind::Bool:
            out->append(value.boolean ? "true" : "false");
            return true;
        case Value::Kind::Number: {
            if (!value.literal.empty()) {
                out->append(value.literal);
                return true;
            }
            if (!std::isfinite(value.number)) return false;
            char       buf[64];
            const auto r = std::to_chars(buf, buf + sizeof buf, value.number);
            if (r.ec != std::errc{}) return false;
            out->append(buf, r.ptr);
            return true;
        }
        case Value::Kind::String:
            append_escaped(out, value.text);
            return true;
        case Value::Kind::Array:
            out->push_back('[');
            for (std::size_t i = 0; i < value.items.size(); ++i) {
                if (i != 0) out->push_back(',');
                if (!serialize_value(value.items[i], depth + 1, out)) return false;
            }
            out->push_back(']');
            return true;
        case Value::Kind::Object:
            out->push_back('{');
            for (std::size_t i = 0; i < value.fields.size(); ++i) {
                if (i != 0) out->push_back(',');
                append_escaped(out, value.fields[i].first);
                out->push_back(':');
                if (!serialize_value(value.fields[i].second, depth + 1, out)) {
                    return false;
                }
            }
            out->push_back('}');
            return true;
    }
    return false;
}

} // namespace

bool serialize(const Value& value, std::string* out) {
    if (out == nullptr) return false;
    out->clear();
    if (!serialize_value(value, 0, out)) {
        out->clear();
        return false;
    }
    return true;
}

bool read_string(const Value& object, std::string_view key, std::string* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::String) return false;
    *out = value->text;
    return true;
}

bool read_bool(const Value& object, std::string_view key, bool* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Bool) return false;
    *out = value->boolean;
    return true;
}

bool read_number(const Value& object, std::string_view key, double* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Number) return false;
    *out = value->number;
    return true;
}

bool read_size(const Value& object, std::string_view key, std::size_t* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Number) return false;
    if (!value->literal.empty()) {
        std::uint64_t exact = 0;
        const char*   first = value->literal.data();
        const char*   last  = first + value->literal.size();
        const auto    r     = std::from_chars(first, last, exact);
        if (r.ec == std::errc{} && r.ptr == last) {
            /* Keep the historical 1e15 ceiling: callers treat this as a
             * count/allocation bound, not an id. */
            if (exact > 1'000'000'000'000'000ULL) return false;
            *out = static_cast<std::size_t>(exact);
            return true;
        }
    }
    /* Non-integer literal (2.0, 1e3, ...): the historical double path. */
    const double number = value->number;
    if (!(number >= 0.0) || number != std::floor(number) || number > 1e15) {
        return false;
    }
    *out = static_cast<std::size_t>(number);
    return true;
}

bool read_int64(const Value& object, std::string_view key, std::int64_t* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Number) return false;
    if (value->literal.empty()) return false;
    std::int64_t parsed = 0;
    const char*  first  = value->literal.data();
    const char*  last   = first + value->literal.size();
    const auto   r      = std::from_chars(first, last, parsed);
    if (r.ec != std::errc{} || r.ptr != last) return false;
    *out = parsed;
    return true;
}

bool read_uint64(const Value& object, std::string_view key, std::uint64_t* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Number) return false;
    if (value->literal.empty()) return false;
    std::uint64_t parsed = 0;
    const char*   first  = value->literal.data();
    const char*   last   = first + value->literal.size();
    const auto    r      = std::from_chars(first, last, parsed);
    if (r.ec != std::errc{} || r.ptr != last) return false;
    *out = parsed;
    return true;
}

bool read_strings(const Value& object, std::string_view key,
                  std::vector<std::string>* out) {
    const Value* value = object.find(key);
    if (value == nullptr || value->kind != Value::Kind::Array) return false;
    out->clear();
    for (const Value& item : value->items) {
        if (item.kind != Value::Kind::String) return false;
        out->push_back(item.text);
    }
    return true;
}

} // namespace cyber::json
