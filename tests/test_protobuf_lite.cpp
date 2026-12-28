#include "cyber/protobuf_lite.hpp"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

static int g_fail = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::cerr << "FAIL " << __LINE__ << ": " #cond "\n";                     \
            ++g_fail;                                                               \
        }                                                                           \
    } while (0)

namespace {

using cyber::pb::Field;
using cyber::pb::ParseLimits;
using cyber::pb::WalkLimits;
using cyber::pb::WalkResult;
using cyber::pb::WireType;

std::string bytes(std::initializer_list<unsigned> xs) {
    std::string out;
    out.reserve(xs.size());
    for (const unsigned x : xs) out.push_back(static_cast<char>(x & 0xff));
    return out;
}

void put_varint(std::string& out, uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7f) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

std::string tag(uint32_t number, WireType wire) {
    std::string out;
    put_varint(out, (static_cast<uint64_t>(number) << 3) |
                        static_cast<uint64_t>(wire));
    return out;
}

std::string ld(uint32_t number, std::string_view payload) {
    std::string out = tag(number, WireType::LengthDelimited);
    put_varint(out, payload.size());
    out.append(payload);
    return out;
}

std::string vi(uint32_t number, uint64_t value) {
    std::string out = tag(number, WireType::Varint);
    put_varint(out, value);
    return out;
}

bool contains(const std::vector<std::string>& v, std::string_view needle) {
    for (const auto& s : v) {
        if (s.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool has_string(const WalkResult& r, std::string_view s) {
    for (const auto& x : r.strings) {
        if (x == s) return true;
    }
    return false;
}

bool err_is(const std::string& err, std::string_view needle) {
    return err.find(needle) != std::string::npos;
}

void print_table(const WalkResult& r) {
    std::cout << "nested fixture extraction table\n";
    std::cout << "idx | bytes | string\n";
    for (std::size_t i = 0; i < r.strings.size(); ++i) {
        std::cout << i << " | " << r.strings[i].size() << " | " << r.strings[i] << "\n";
    }
    std::cout << "summary: messages=" << r.messages << " fields=" << r.fields
              << " skipped=" << r.skipped << " strings=" << r.strings.size()
              << " nodata=" << r.nodata.size() << "\n";
    for (const auto& n : r.nodata) std::cout << "  " << n << "\n";
    std::cout << "\n";
}

void test_nested_extraction() {
    const std::string inner = vi(2, 42) + ld(1, "hello world") + ld(3, "second string");
    const std::string outer = ld(1, inner) + vi(9, 7) + ld(2, "top level text");

    const WalkResult r = cyber::pb::extract_strings(outer);
    print_table(r);

    CHECK(r.strings.size() == 3);
    CHECK(r.strings.size() == 3 && r.strings[0] == "hello world");
    CHECK(r.strings.size() == 3 && r.strings[1] == "second string");
    CHECK(r.strings.size() == 3 && r.strings[2] == "top level text");
    CHECK(r.messages == 2);
    CHECK(r.fields == 6);
    CHECK(r.skipped == 2);
    CHECK(r.nodata.empty());
}

void test_base64() {
    struct Vec {
        const char* raw;
        const char* enc;
    };
    const Vec vecs[] = {
        {"", ""},        {"f", "Zg=="},      {"fo", "Zm8="},
        {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
    for (const auto& v : vecs) {
        CHECK(cyber::pb::base64_encode(v.raw) == v.enc);
        std::string dec;
        std::string err;
        CHECK(cyber::pb::base64_decode(v.enc, &dec, &err));
        CHECK(dec == v.raw);
        CHECK(err.empty());
    }

    /* Unpadded input is accepted when the length is decodable. */
    std::string dec;
    std::string err;
    CHECK(cyber::pb::base64_decode("Zg", &dec, &err) && dec == "f");
    CHECK(cyber::pb::base64_decode("Zm8", &dec, &err) && dec == "fo");

    /* Binary round-trip. */
    std::string raw;
    for (unsigned i = 0; i < 256; ++i) raw.push_back(static_cast<char>(i));
    const std::string enc = cyber::pb::base64_encode(raw);
    CHECK(cyber::pb::base64_decode(enc, &dec, &err) && dec == raw);

    /* Strict rejections. */
    CHECK(!cyber::pb::base64_decode("Zm9v!", &dec, &err) &&
          err_is(err, "invalid-character"));
    CHECK(!cyber::pb::base64_decode("Zg=", &dec, &err) && err_is(err, "invalid-length"));
    CHECK(!cyber::pb::base64_decode("Z", &dec, &err) && err_is(err, "invalid-length"));
    CHECK(!cyber::pb::base64_decode("====", &dec, &err));
    CHECK(!cyber::pb::base64_decode("Zh==", &dec, &err) &&
          err_is(err, "non-zero-pad-bits"));
}

void test_malformed() {
    std::vector<Field> fields;
    std::string        err;

    CHECK(!cyber::pb::parse(bytes({0x08, 0x80}), &fields, &err) &&
          err_is(err, "truncated-varint"));

    CHECK(!cyber::pb::parse(bytes({0x00}), &fields, &err) &&
          err_is(err, "field-number-zero"));

    CHECK(!cyber::pb::parse(bytes({0x0b}), &fields, &err) &&
          err_is(err, "group-wire-type"));
    CHECK(!cyber::pb::parse(bytes({0x0c}), &fields, &err) &&
          err_is(err, "group-wire-type"));

    CHECK(!cyber::pb::parse(bytes({0x0e}), &fields, &err) &&
          err_is(err, "invalid-wire-type"));

    CHECK(!cyber::pb::parse(bytes({0x09, 0x01, 0x02, 0x03}), &fields, &err) &&
          err_is(err, "truncated-fixed64"));
    CHECK(!cyber::pb::parse(bytes({0x0d, 0x01, 0x02}), &fields, &err) &&
          err_is(err, "truncated-fixed32"));
    CHECK(!cyber::pb::parse(bytes({0x0a, 0x05, 'a', 'b'}), &fields, &err) &&
          err_is(err, "truncated-length-delimited"));
    CHECK(!cyber::pb::parse(bytes({0x80}), &fields, &err) && err_is(err, "truncated-tag"));

    /* Ten continuation bytes: more than a 64-bit varint can hold. */
    std::string overlong = bytes({0x08});
    for (int i = 0; i < 10; ++i) overlong.push_back(static_cast<char>(0x80));
    CHECK(!cyber::pb::parse(overlong, &fields, &err) && err_is(err, "overlong-varint"));

    /* A malformed blob at the top level is typed, never a partial guess. */
    const WalkResult r = cyber::pb::extract_strings(bytes({0x08, 0x80}));
    CHECK(r.strings.empty());
    CHECK(contains(r.nodata, "truncated-varint"));
}

void test_limits() {
    std::vector<Field> fields;
    std::string        err;

    const std::string two = vi(1, 1) + vi(2, 2);
    ParseLimits       pl;
    pl.max_fields = 1;
    CHECK(!cyber::pb::parse(two, &fields, &err, pl) && err_is(err, "too-many-fields"));

    pl = {};
    pl.max_string_bytes = 4;
    CHECK(!cyber::pb::parse(ld(1, "abcdefgh"), &fields, &err, pl) &&
          err_is(err, "string-too-large"));

    pl = {};
    pl.max_total_bytes = 3;
    CHECK(!cyber::pb::parse(two, &fields, &err, pl) && err_is(err, "input-too-large"));

    /* Recursion bomb: 40 nested messages, each payload longer than 127 bytes so
     * its length varint contains a continuation byte (not valid UTF-8 text). */
    std::string bomb = ld(1, std::string(200, 'a'));
    for (int i = 0; i < 40; ++i) bomb = ld(1, bomb);

    WalkLimits wl;
    wl.max_depth = 8;
    WalkResult r = cyber::pb::extract_strings(bomb, wl);
    CHECK(contains(r.nodata, "max-depth"));
    CHECK(r.messages <= static_cast<std::size_t>(wl.max_depth) + 1);

    /* Default depth also stops, and never overflows the stack. */
    r = cyber::pb::extract_strings(bomb);
    CHECK(contains(r.nodata, "max-depth"));

    /* Minimum length and printable ratio gate emission. */
    wl          = {};
    wl.min_length = 20;
    r           = cyber::pb::extract_strings(ld(1, "hello world"), wl);
    CHECK(r.strings.empty());

    wl                   = {};
    wl.printable_ratio   = 1.0;
    r                    = cyber::pb::extract_strings(ld(1, "hello\x01world"), wl);
    CHECK(r.strings.empty());

    /* String count limit stops with a typed nodata entry. */
    wl            = {};
    wl.max_strings = 1;
    const std::string many = ld(1, "aaaa") + ld(2, "bbbb") + ld(3, "cccc");
    r                     = cyber::pb::extract_strings(many, wl);
    CHECK(r.strings.size() == 1);
    CHECK(contains(r.nodata, "max-strings"));
}

void test_non_utf8_not_emitted() {
    const std::string garbage = bytes({0xff, 0xfe, 0xfd, 0xfc});
    const WalkResult  r       = cyber::pb::extract_strings(ld(1, garbage));
    CHECK(r.strings.empty());
    CHECK(!has_string(r, garbage));
    CHECK(r.skipped >= 1);

    /* Overlong UTF-8 and a surrogate are invalid too. */
    const WalkResult o = cyber::pb::extract_strings(ld(1, bytes({0xc0, 0xaf, 'a', 'b', 'c'})));
    CHECK(o.strings.empty());
    const WalkResult s =
        cyber::pb::extract_strings(ld(1, bytes({0xed, 0xa0, 0x80, 'a', 'b', 'c'})));
    CHECK(s.strings.empty());
}

void test_encode_roundtrip() {
    std::vector<Field> fs;
    fs.push_back(Field{1, WireType::LengthDelimited, 0, "abc"});
    fs.push_back(Field{2, WireType::Varint, 300, ""});
    fs.push_back(Field{3, WireType::Fixed64, 0, std::string(8, '\x01')});
    fs.push_back(Field{4, WireType::Fixed32, 0, std::string(4, '\x02')});

    std::string enc;
    std::string err;
    CHECK(cyber::pb::encode(fs, &enc, &err));
    CHECK(err.empty());

    /* Canonical: tag 0x10 then minimal varint 0xac 0x02 for 300. */
    CHECK(enc.find(bytes({0x10, 0xac, 0x02})) != std::string::npos);

    std::vector<Field> back;
    CHECK(cyber::pb::parse(enc, &back, &err));
    CHECK(back.size() == fs.size());
    for (std::size_t i = 0; i < back.size() && i < fs.size(); ++i) {
        CHECK(back[i].number == fs[i].number);
        CHECK(back[i].wire == fs[i].wire);
        CHECK(back[i].varint == fs[i].varint);
        CHECK(back[i].bytes == fs[i].bytes);
    }

    /* Encoder refuses impossible fields. */
    std::vector<Field> bad;
    bad.push_back(Field{0, WireType::Varint, 1, ""});
    CHECK(!cyber::pb::encode(bad, &enc, &err) && err_is(err, "field-number-zero"));

    bad.clear();
    bad.push_back(Field{1, WireType::Fixed64, 0, std::string(3, '\x00')});
    CHECK(!cyber::pb::encode(bad, &enc, &err) && err_is(err, "fixed64-size"));

    bad.clear();
    bad.push_back(Field{1, static_cast<WireType>(3), 0, ""});
    CHECK(!cyber::pb::encode(bad, &enc, &err) && err_is(err, "invalid-wire-type"));
}

void test_determinism() {
    const std::string inner = vi(2, 42) + ld(1, "hello world") + ld(3, "second string");
    const std::string outer = ld(1, inner) + vi(9, 7) + ld(2, "top level text");

    const WalkResult a = cyber::pb::extract_strings(outer);
    const WalkResult b = cyber::pb::extract_strings(outer);
    CHECK(a.strings == b.strings);
    CHECK(a.messages == b.messages);
    CHECK(a.fields == b.fields);
    CHECK(a.skipped == b.skipped);
    CHECK(a.nodata == b.nodata);
}

/* Boundary values survive encode -> parse exactly. */
void test_varint_boundaries() {
    const uint64_t values[] = {
        0,
        1,
        127,
        128,
        300,
        (1ULL << 63) - 1, /* INT64_MAX */
        1ULL << 63,
        std::numeric_limits<uint64_t>::max(),
    };
    for (const uint64_t v : values) {
        const std::vector<Field> fs{Field{1, WireType::Varint, v, ""}};
        std::string             enc;
        std::string             err;
        CHECK(cyber::pb::encode(fs, &enc, &err));
        CHECK(err.empty());

        std::vector<Field> back;
        CHECK(cyber::pb::parse(enc, &back, &err));
        CHECK(back.size() == 1);
        CHECK(back.size() == 1 && back[0].varint == v);
    }
}

/* >10 bytes, more than 64 bits of payload, and truncated varints are typed
 * rejections - never a wrapped-around value. */
void test_varint_overflow_and_truncation() {
    std::vector<Field> fields;
    std::string        err;

    /* 10th byte carries bits beyond bit 63. */
    std::string wide = bytes({0x08});
    for (int i = 0; i < 9; ++i) wide.push_back(static_cast<char>(0x80));
    wide.push_back(static_cast<char>(0x02));
    CHECK(!cyber::pb::parse(wide, &fields, &err) && err_is(err, "overlong-varint"));

    /* 11 bytes: continuation on the 10th. */
    std::string longer = bytes({0x08});
    for (int i = 0; i < 10; ++i) longer.push_back(static_cast<char>(0x80));
    longer.push_back(static_cast<char>(0x00));
    CHECK(!cyber::pb::parse(longer, &fields, &err) && err_is(err, "overlong-varint"));

    /* Truncated payload varint. */
    CHECK(!cyber::pb::parse(bytes({0x08, 0x80, 0x80}), &fields, &err) &&
          err_is(err, "truncated-varint"));
    /* Truncated length varint. */
    CHECK(!cyber::pb::parse(bytes({0x0a, 0x80}), &fields, &err) &&
          err_is(err, "truncated-length"));
    /* Truncated tag varint. */
    CHECK(!cyber::pb::parse(bytes({0xff}), &fields, &err) && err_is(err, "truncated-tag"));
}

/* Zigzag: exact at both int64 extremes (INT64_MIN maps to UINT64_MAX). */
void test_zigzag_extremes() {
    const auto zigzag = [](int64_t v) -> uint64_t {
        return (static_cast<uint64_t>(v) << 1) ^ static_cast<uint64_t>(v >> 63);
    };
    const auto unzigzag = [](uint64_t v) -> int64_t {
        return static_cast<int64_t>(v >> 1) ^ -static_cast<int64_t>(v & 1);
    };

    CHECK(zigzag(std::numeric_limits<int64_t>::min()) ==
          std::numeric_limits<uint64_t>::max());
    CHECK(zigzag(0) == 0);
    CHECK(zigzag(-1) == 1);
    CHECK(zigzag(1) == 2);

    const int64_t values[] = {
        std::numeric_limits<int64_t>::min(),
        std::numeric_limits<int64_t>::min() + 1,
        -1,
        0,
        1,
        std::numeric_limits<int64_t>::max() - 1,
        std::numeric_limits<int64_t>::max(),
    };
    for (const int64_t v : values) {
        const uint64_t          zz = zigzag(v);
        const std::vector<Field> fs{Field{1, WireType::Varint, zz, ""}};
        std::string             enc;
        std::string             err;
        CHECK(cyber::pb::encode(fs, &enc, &err));

        std::vector<Field> back;
        CHECK(cyber::pb::parse(enc, &back, &err));
        CHECK(back.size() == 1);
        CHECK(back.size() == 1 && back[0].varint == zz);
        CHECK(back.size() == 1 && unzigzag(back[0].varint) == v);
    }
}

} // namespace

int main() {
    test_nested_extraction();
    test_base64();
    test_malformed();
    test_limits();
    test_non_utf8_not_emitted();
    test_encode_roundtrip();
    test_determinism();
    test_varint_boundaries();
    test_varint_overflow_and_truncation();
    test_zigzag_extremes();

    if (g_fail == 0) {
        std::cout << "PASS test_protobuf_lite\n";
    } else {
        std::cout << "FAIL test_protobuf_lite (" << g_fail << " checks)\n";
    }
    return g_fail == 0 ? 0 : 1;
}
