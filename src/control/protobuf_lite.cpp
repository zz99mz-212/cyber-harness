#include "cyber/protobuf_lite.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::pb {
namespace {

constexpr uint32_t kMaxFieldNumber = (1u << 29) - 1;

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

void clear_err(std::string* err) {
    if (err != nullptr) err->clear();
}

enum class VarintStatus { Ok, Truncated, Overlong };

/* Reads one base-128 varint.  Accepts at most 10 bytes and rejects a 10th byte
 * that carries continuation or bits beyond 64.  Non-minimal encodings within
 * 10 bytes are accepted (protobuf parsers must). */
VarintStatus read_varint(std::string_view b, std::size_t& pos, uint64_t& out) {
    out        = 0;
    for (int i = 0; i < 10; ++i) {
        if (pos >= b.size()) return VarintStatus::Truncated;
        const auto c = static_cast<uint8_t>(b[pos++]);
        if (i == 9) {
            if ((c & 0x80) != 0) return VarintStatus::Overlong;
            if ((c & 0x7e) != 0) return VarintStatus::Overlong;
            out |= static_cast<uint64_t>(c & 0x01) << 63;
            return VarintStatus::Ok;
        }
        out |= static_cast<uint64_t>(c & 0x7f) << (7 * i);
        if ((c & 0x80) == 0) return VarintStatus::Ok;
    }
    return VarintStatus::Overlong;
}

void put_varint(uint64_t v, std::string& out) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7f) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

bool is_continuation(uint8_t c) { return (c & 0xc0) == 0x80; }

bool utf8_valid(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<uint8_t>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t len = 0;
        uint32_t    cp  = 0;
        if ((c & 0xe0) == 0xc0) {
            len = 2;
            cp  = c & 0x1f;
        } else if ((c & 0xf0) == 0xe0) {
            len = 3;
            cp  = c & 0x0f;
        } else if ((c & 0xf8) == 0xf0) {
            len = 4;
            cp  = c & 0x07;
        } else {
            return false;
        }
        if (i + len > s.size()) return false;
        for (std::size_t k = 1; k < len; ++k) {
            const auto cc = static_cast<uint8_t>(s[i + k]);
            if (!is_continuation(cc)) return false;
            cp = (cp << 6) | (cc & 0x3f);
        }
        if (len == 2 && cp < 0x80) return false;
        if (len == 3 && cp < 0x800) return false;
        if (len == 4 && cp < 0x10000) return false;
        if (cp > 0x10ffff) return false;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;
        i += len;
    }
    return true;
}

double printable_ratio(std::string_view s) {
    if (s.empty()) return 0.0;
    std::size_t printable = 0;
    for (const unsigned char c : s) {
        if (c >= 0x20 && c != 0x7f) {
            ++printable;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            ++printable;
        }
    }
    return static_cast<double>(printable) / static_cast<double>(s.size());
}

int b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Hard ceiling on recursion regardless of the caller's WalkLimits: the walk is
 * recursive, so an unbounded max_depth would be a stack-overflow primitive. */
constexpr std::size_t kHardMaxDepth = 64;

struct Walker {
    const WalkLimits& lim;
    WalkResult&       res;
    std::size_t       total_string_bytes = 0;
    std::size_t       max_depth          = 0;

    Walker(const WalkLimits& l, WalkResult& r)
        : lim(l), res(r), max_depth(l.max_depth < kHardMaxDepth ? l.max_depth : kHardMaxDepth) {}

    void nodata(const char* reason) {
        std::string line = std::string("NODATA:protobuf:") + reason;
        for (const auto& e : res.nodata) {
            if (e == line) return;
        }
        res.nodata.push_back(std::move(line));
    }

    void walk(std::string_view buf, std::size_t depth) {
        if (depth > max_depth) {
            nodata("max-depth");
            return;
        }
        if (res.messages >= lim.max_messages) {
            nodata("max-messages");
            return;
        }
        ++res.messages;

        ParseLimits pl;
        pl.max_fields       = lim.max_fields;
        pl.max_string_bytes = lim.max_string_bytes;
        pl.max_total_bytes  = buf.size() > 0 ? buf.size() : 1;

        std::vector<Field> fields;
        std::string        err;
        if (!parse(buf, &fields, &err, pl)) {
            if (depth == 0) {
                res.nodata.push_back(err);
            } else {
                ++res.skipped;
            }
            return;
        }

        for (auto& f : fields) {
            if (res.fields >= lim.max_fields) {
                nodata("max-fields");
                return;
            }
            ++res.fields;

            if (f.wire != WireType::LengthDelimited) {
                ++res.skipped;
                continue;
            }
            if (f.bytes.size() > lim.max_string_bytes) {
                ++res.skipped;
                nodata("string-too-large");
                continue;
            }

            const bool text = f.bytes.size() >= lim.min_length && utf8_valid(f.bytes) &&
                              printable_ratio(f.bytes) >= lim.printable_ratio;
            if (text) {
                if (res.strings.size() >= lim.max_strings) {
                    nodata("max-strings");
                    return;
                }
                if (total_string_bytes + f.bytes.size() > lim.max_total_string_bytes) {
                    nodata("max-string-bytes");
                    return;
                }
                total_string_bytes += f.bytes.size();
                res.strings.push_back(f.bytes);
                continue;
            }

            /* Not text: treat it as a nested message when it parses as one. */
            std::vector<Field> sub;
            std::string        sub_err;
            if (parse(f.bytes, &sub, &sub_err, pl)) {
                walk(f.bytes, depth + 1);
            } else {
                ++res.skipped;
            }
        }
    }
};

} // namespace

bool parse(std::string_view buf, std::vector<Field>* out, std::string* err,
           const ParseLimits& limits) {
    clear_err(err);
    if (out == nullptr) {
        set_err(err, "NODATA:protobuf:null-output");
        return false;
    }
    out->clear();

    if (buf.size() > limits.max_total_bytes) {
        set_err(err, "NODATA:protobuf:input-too-large");
        return false;
    }

    std::size_t pos    = 0;
    std::size_t stored = 0;
    while (pos < buf.size()) {
        if (out->size() >= limits.max_fields) {
            set_err(err, "NODATA:protobuf:too-many-fields");
            return false;
        }

        uint64_t           tag = 0;
        const VarintStatus ts  = read_varint(buf, pos, tag);
        if (ts != VarintStatus::Ok) {
            set_err(err, ts == VarintStatus::Truncated ? "NODATA:protobuf:truncated-tag"
                                                       : "NODATA:protobuf:overlong-tag");
            return false;
        }

        const uint32_t number = static_cast<uint32_t>(tag >> 3);
        const uint32_t wire   = static_cast<uint32_t>(tag & 7);
        if (number == 0) {
            set_err(err, "NODATA:protobuf:field-number-zero");
            return false;
        }
        if (number > kMaxFieldNumber) {
            set_err(err, "NODATA:protobuf:field-number-out-of-range");
            return false;
        }

        Field f;
        f.number = number;
        switch (wire) {
            case 0: {
                f.wire           = WireType::Varint;
                const VarintStatus vs = read_varint(buf, pos, f.varint);
                if (vs != VarintStatus::Ok) {
                    set_err(err, vs == VarintStatus::Truncated
                                     ? "NODATA:protobuf:truncated-varint"
                                     : "NODATA:protobuf:overlong-varint");
                    return false;
                }
                break;
            }
            case 1: {
                f.wire = WireType::Fixed64;
                if (buf.size() - pos < 8) {
                    set_err(err, "NODATA:protobuf:truncated-fixed64");
                    return false;
                }
                f.bytes.assign(buf.substr(pos, 8));
                pos += 8;
                stored += 8;
                break;
            }
            case 2: {
                f.wire                = WireType::LengthDelimited;
                uint64_t len          = 0;
                const VarintStatus ls = read_varint(buf, pos, len);
                if (ls != VarintStatus::Ok) {
                    set_err(err, ls == VarintStatus::Truncated
                                     ? "NODATA:protobuf:truncated-length"
                                     : "NODATA:protobuf:overlong-length");
                    return false;
                }
                if (len > buf.size() - pos) {
                    set_err(err, "NODATA:protobuf:truncated-length-delimited");
                    return false;
                }
                if (len > limits.max_string_bytes) {
                    set_err(err, "NODATA:protobuf:string-too-large");
                    return false;
                }
                stored += static_cast<std::size_t>(len);
                if (stored > limits.max_total_bytes) {
                    set_err(err, "NODATA:protobuf:total-bytes-exceeded");
                    return false;
                }
                f.bytes.assign(buf.substr(pos, static_cast<std::size_t>(len)));
                pos += static_cast<std::size_t>(len);
                break;
            }
            case 5: {
                f.wire = WireType::Fixed32;
                if (buf.size() - pos < 4) {
                    set_err(err, "NODATA:protobuf:truncated-fixed32");
                    return false;
                }
                f.bytes.assign(buf.substr(pos, 4));
                pos += 4;
                stored += 4;
                break;
            }
            case 3:
            case 4:
                set_err(err, "NODATA:protobuf:group-wire-type");
                return false;
            default:
                set_err(err, "NODATA:protobuf:invalid-wire-type");
                return false;
        }
        out->push_back(std::move(f));
    }
    return true;
}

bool encode(const std::vector<Field>& fields, std::string* out, std::string* err) {
    clear_err(err);
    if (out == nullptr) {
        set_err(err, "NODATA:protobuf:null-output");
        return false;
    }
    out->clear();

    for (const auto& f : fields) {
        if (f.number == 0) {
            set_err(err, "NODATA:protobuf:field-number-zero");
            return false;
        }
        if (f.number > kMaxFieldNumber) {
            set_err(err, "NODATA:protobuf:field-number-out-of-range");
            return false;
        }
        put_varint((static_cast<uint64_t>(f.number) << 3) |
                       static_cast<uint64_t>(f.wire),
                   *out);
        switch (f.wire) {
            case WireType::Varint:
                put_varint(f.varint, *out);
                break;
            case WireType::Fixed64:
                if (f.bytes.size() != 8) {
                    set_err(err, "NODATA:protobuf:fixed64-size");
                    return false;
                }
                out->append(f.bytes);
                break;
            case WireType::Fixed32:
                if (f.bytes.size() != 4) {
                    set_err(err, "NODATA:protobuf:fixed32-size");
                    return false;
                }
                out->append(f.bytes);
                break;
            case WireType::LengthDelimited:
                put_varint(f.bytes.size(), *out);
                out->append(f.bytes);
                break;
            default:
                set_err(err, "NODATA:protobuf:invalid-wire-type");
                return false;
        }
    }
    return true;
}

bool base64_decode(std::string_view in, std::string* out, std::string* err) {
    clear_err(err);
    if (out == nullptr) {
        set_err(err, "NODATA:base64:null-output");
        return false;
    }
    out->clear();

    const std::size_t n = in.size();
    std::size_t       pad = 0;
    while (pad < 2 && pad < n && in[n - 1 - pad] == '=') ++pad;
    const std::size_t data = n - pad;

    /* Character validation first: a bad byte is a bad byte regardless of the
     * group length. */
    for (std::size_t i = 0; i < data; ++i) {
        if (b64_value(static_cast<unsigned char>(in[i])) < 0) {
            set_err(err, "NODATA:base64:invalid-character");
            return false;
        }
    }

    if (pad > 0 && n % 4 != 0) {
        set_err(err, "NODATA:base64:invalid-length");
        return false;
    }
    if (data % 4 == 1) {
        set_err(err, "NODATA:base64:invalid-length");
        return false;
    }
    if (pad == 1 && data % 4 != 3) {
        set_err(err, "NODATA:base64:invalid-padding");
        return false;
    }
    if (pad == 2 && data % 4 != 2) {
        set_err(err, "NODATA:base64:invalid-padding");
        return false;
    }

    uint32_t acc  = 0;
    int      bits = 0;
    for (std::size_t i = 0; i < data; ++i) {
        const int v = b64_value(static_cast<unsigned char>(in[i]));
        if (v < 0) {
            set_err(err, "NODATA:base64:invalid-character");
            return false;
        }
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(static_cast<char>((acc >> bits) & 0xff));
        }
    }
    if (bits > 0 && (acc & ((1u << bits) - 1)) != 0) {
        set_err(err, "NODATA:base64:non-zero-pad-bits");
        return false;
    }
    return true;
}

std::string base64_encode(std::string_view in) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    std::size_t i = 0;
    for (; i + 3 <= in.size(); i += 3) {
        const auto b0 = static_cast<unsigned char>(in[i]);
        const auto b1 = static_cast<unsigned char>(in[i + 1]);
        const auto b2 = static_cast<unsigned char>(in[i + 2]);
        out.push_back(kTable[b0 >> 2]);
        out.push_back(kTable[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push_back(kTable[((b1 & 0x0f) << 2) | (b2 >> 6)]);
        out.push_back(kTable[b2 & 0x3f]);
    }
    const std::size_t rem = in.size() - i;
    if (rem == 1) {
        const auto b0 = static_cast<unsigned char>(in[i]);
        out.push_back(kTable[b0 >> 2]);
        out.push_back(kTable[(b0 & 0x03) << 4]);
        out += "==";
    } else if (rem == 2) {
        const auto b0 = static_cast<unsigned char>(in[i]);
        const auto b1 = static_cast<unsigned char>(in[i + 1]);
        out.push_back(kTable[b0 >> 2]);
        out.push_back(kTable[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push_back(kTable[(b1 & 0x0f) << 2]);
        out.push_back('=');
    }
    return out;
}

WalkResult extract_strings(std::string_view buf, const WalkLimits& limits) {
    WalkResult res;
    Walker     w{limits, res};
    w.walk(buf, 0);
    return res;
}

} // namespace cyber::pb
