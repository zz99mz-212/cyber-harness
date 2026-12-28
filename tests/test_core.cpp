#include "cyber/core.hpp"
#include "cyber/cognitive.hpp"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace {
int g_failures = 0;
void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}
void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

constexpr const char kCrockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

int crockford_value(char c) {
    const char* p = std::strchr(kCrockford, c);
    return p == nullptr ? -1 : static_cast<int>(p - kCrockford);
}

bool is_crockford(const std::string& s) {
    for (char c : s) {
        if (crockford_value(c) < 0) return false;
    }
    return true;
}

bool is_lower_hex(const std::string& s) {
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

/* Independent VmRSS oracle: parses /proc/self/status with C stdio. The
 * production path uses std::ifstream and std::stod, so the two share no code
 * and a parse bug in one is not hidden by the other. Returns MiB, or -1 when
 * the field cannot be read (typed absence, never a silent zero). */
double proc_status_rss_mib() {
    std::FILE* f = std::fopen("/proc/self/status", "r");
    if (f == nullptr) return -1.0;
    char buf[512];
    double mib = -1.0;
    while (std::fgets(buf, sizeof buf, f) != nullptr) {
        if (std::strncmp(buf, "VmRSS:", 6) == 0) {
            const char* p = buf + 6;
            while (*p == ' ' || *p == '\t') ++p;
            mib = std::strtod(p, nullptr) / 1024.0;
            break;
        }
    }
    std::fclose(f);
    return mib;
}

/* =========================================================================
 * Independent SHA-256 reference, written from FIPS 180-4.
 *
 * Deliberately structured differently from src/core/core.cpp: it consumes
 * whole blocks in place, then builds one or two tail blocks in a local
 * buffer and appends the 64-bit length word there. It shares no helper,
 * padding routine or control flow with the production implementation.
 * ========================================================================= */
constexpr uint32_t kRefK[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

uint32_t ref_rotr(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

void ref_compress(uint32_t h[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[4 * i]) << 24) |
               (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
               (static_cast<uint32_t>(block[4 * i + 2]) << 8) |
               static_cast<uint32_t>(block[4 * i + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t x = w[i - 15];
        const uint32_t y = w[i - 2];
        const uint32_t s0 = ref_rotr(x, 7) ^ ref_rotr(x, 18) ^ (x >> 3);
        const uint32_t s1 = ref_rotr(y, 17) ^ ref_rotr(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t t1 =
            k + (ref_rotr(e, 6) ^ ref_rotr(e, 11) ^ ref_rotr(e, 25)) +
            ((e & f) ^ (~e & g)) + kRefK[i] + w[i];
        const uint32_t t2 =
            (ref_rotr(a, 2) ^ ref_rotr(a, 13) ^ ref_rotr(a, 22)) +
            ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

std::array<uint8_t, 32> ref_sha256(const uint8_t* data, std::size_t len) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };

    std::size_t off = 0;
    while (len - off >= 64) {
        ref_compress(h, data + off);
        off += 64;
    }

    const std::size_t rem = len - off; /* 0..63 */
    uint8_t tail[128];
    std::memset(tail, 0, sizeof(tail));
    if (rem != 0) {
        std::memcpy(tail, data + off, rem);
    }
    tail[rem] = 0x80u;

    /* One tail block if the 0x80 plus the 8-byte length fit in 55 bytes. */
    const std::size_t tail_blocks = (rem + 1 + 8 <= 64) ? 1 : 2;
    const uint64_t bits = static_cast<uint64_t>(len) * 8u;
    const std::size_t total = tail_blocks * 64;
    for (int i = 0; i < 8; ++i) {
        tail[total - 1 - static_cast<std::size_t>(i)] =
            static_cast<uint8_t>((bits >> (8u * static_cast<unsigned>(i))) & 0xFFu);
    }
    ref_compress(h, tail);
    if (tail_blocks == 2) {
        ref_compress(h, tail + 64);
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[4 * static_cast<std::size_t>(i)] = static_cast<uint8_t>(h[i] >> 24);
        out[4 * static_cast<std::size_t>(i) + 1] = static_cast<uint8_t>(h[i] >> 16);
        out[4 * static_cast<std::size_t>(i) + 2] = static_cast<uint8_t>(h[i] >> 8);
        out[4 * static_cast<std::size_t>(i) + 3] = static_cast<uint8_t>(h[i]);
    }
    return out;
}

std::array<uint8_t, 32> ref_sha256(std::string_view sv) {
    return ref_sha256(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
}

std::string ref_hex(const std::array<uint8_t, 32>& d) {
    static constexpr char H[] = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (uint8_t b : d) {
        s.push_back(H[b >> 4]);
        s.push_back(H[b & 0x0Fu]);
    }
    return s;
}

std::array<uint8_t, 32> ref_hmac(std::string_view key, std::string_view msg) {
    uint8_t k_block[64];
    std::memset(k_block, 0, sizeof(k_block));
    if (key.size() > 64) {
        const auto kh = ref_sha256(key);
        std::memcpy(k_block, kh.data(), 32);
    } else if (!key.empty()) {
        std::memcpy(k_block, key.data(), key.size());
    }

    std::vector<uint8_t> inner;
    inner.reserve(64 + msg.size());
    for (int i = 0; i < 64; ++i) {
        inner.push_back(static_cast<uint8_t>(k_block[i] ^ 0x36u));
    }
    inner.insert(inner.end(), msg.begin(), msg.end());
    const auto inner_hash = ref_sha256(inner.data(), inner.size());

    std::vector<uint8_t> outer;
    outer.reserve(64 + 32);
    for (int i = 0; i < 64; ++i) {
        outer.push_back(static_cast<uint8_t>(k_block[i] ^ 0x5cu));
    }
    outer.insert(outer.end(), inner_hash.begin(), inner_hash.end());
    return ref_sha256(outer.data(), outer.size());
}

/* Deterministic pseudo-random payload; length is folded into the seed so two
 * different lengths never share a prefix by accident. */
std::vector<uint8_t> make_data(std::size_t n) {
    std::vector<uint8_t> v(n);
    uint32_t x = 0x12345678u ^ static_cast<uint32_t>(n);
    for (auto& b : v) {
        x = x * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(x >> 24);
    }
    return v;
}

std::vector<uint8_t> make_random(std::size_t n, std::mt19937_64& rng) {
    std::vector<uint8_t> v(n);
    for (auto& b : v) b = static_cast<uint8_t>(rng());
    return v;
}

std::string_view view_of(const std::vector<uint8_t>& v) {
    if (v.empty()) return std::string_view{};
    return std::string_view(reinterpret_cast<const char*>(v.data()), v.size());
}
} // namespace

int main(int argc, char** argv) {
    using namespace cyber::core;

    /* Timing workload for the TOST axis: only the target function, no
     * correctness checks, so a real speedup is not diluted by the rest of
     * the suite. The correctness path below stays the mutation oracle. */
    if (argc > 1 && std::string(argv[1]) == "--bench") {
        const std::string buf(1u << 20, 'a');
        std::size_t sink = 0;
        for (int i = 0; i < 20; ++i) {
            sink += static_cast<std::size_t>(sha256_scalar(buf.data(), buf.size())[0]);
        }
        if (sink == 0xFFFFFFFFu) std::fprintf(stderr, "unreachable");
        return 0;
    }

    /* SHA-256 known answers already present in the repo. */
    check(sha256_hex(std::string_view{}) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 of empty input");
    check(sha256_hex("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 of abc");
    const Sha256Digest d = sha256_scalar("abc", 3);
    check(sha256_hex(d) == sha256_hex("abc"), "digest and hex agree");

    /* FIPS 180-4 published vectors.  448-bit two-block message (§B.2) and the
     * one-million-'a' message (Appendix).  The expected digests are the ones
     * printed in the standard, not values produced by this implementation. */
    check(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "sha256 FIPS 448-bit two-block vector");
    {
        const std::string million_a(1000000, 'a');
        check(sha256_hex(million_a) ==
                  "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
              "sha256 FIPS one-million-'a' vector");
    }

    /* Reference implementation self-consistency against the in-repo vectors. */
    check(ref_hex(ref_sha256(std::string_view{})) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "reference sha256 of empty input");
    check(ref_hex(ref_sha256("abc")) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "reference sha256 of abc");
    check(ref_hex(ref_hmac("Jefe", "what do ya want for nothing?")) ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
          "reference hmac RFC 4231 case 2");

    /* Multi-block padding boundary. */
    const std::string m64(64, 'x');
    check(sha256_hex(m64) != sha256_hex(std::string(63, 'x')), "block boundary matters");

    /* Every padding / branch boundary: 0x80 lands in a fresh block at 56..63,
     * exactly at 55, and the length word crosses each block edge. */
    const std::size_t boundary_lengths[] = {
        0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192, 193,
        1000,
    };
    for (std::size_t n : boundary_lengths) {
        const auto data = make_data(n);
        const auto expect = ref_sha256(data.data(), n);
        const auto got = sha256_scalar(data.data(), n);
        const std::string tag = std::to_string(n);
        check(got == expect, "sha256_scalar == reference, len " + tag);

        const std::string hex = sha256_hex(view_of(data));
        check(hex == ref_hex(expect), "sha256_hex(string_view) == reference, len " + tag);
        check(hex.size() == 64, "sha256_hex length is 64, len " + tag);
        check(is_lower_hex(hex), "sha256_hex charset is lowercase hex, len " + tag);
        check(sha256_hex(got) == hex, "sha256_hex(digest) == sha256_hex(data), len " + tag);
    }

    /* 1 MiB: many blocks, multi-word length. */
    {
        const std::size_t n = std::size_t{1} << 20;
        const auto data = make_data(n);
        const auto expect = ref_sha256(data.data(), n);
        check(sha256_scalar(data.data(), n) == expect, "sha256_scalar == reference, 1 MiB");
        check(sha256_hex(view_of(data)) == ref_hex(expect), "sha256_hex == reference, 1 MiB");
    }

    /* 512 MiB = 2^29 bytes -> bit length 2^32, so the high 32-bit length word
     * is non-zero. A 32-bit length accumulator truncates to zero here. */
    {
        const std::size_t n = std::size_t{1} << 29;
        const auto data = make_data(n);
        const auto expect = ref_sha256(data.data(), n);
        check(sha256_scalar(data.data(), n) == expect,
              "sha256_scalar == reference, 512 MiB high length word");
    }

    /* AVX2 8-lane batch must be bit-identical to both scalar and reference on
     * mixed lengths (including the empty and padding-boundary lanes).
     * Gate on CPUID directly: this test must link standalone with core.cpp
     * only (the pipeline's compile command does not link gnn_avx2.cpp). */
    if (__builtin_cpu_supports("avx2")) {
        const std::size_t batches[][8] = {
            {0, 1, 55, 56, 63, 64, 65, 129},
            {1000, 999, 128, 127, 64, 63, 1, 0},
            {32, 32, 32, 32, 32, 32, 32, 32},
            {120, 119, 192, 191, 193, 57, 56, 55},
        };
        for (const auto& batch : batches) {
            std::vector<std::vector<uint8_t>> buffers;
            buffers.reserve(8);
            const uint8_t* inputs[8];
            std::size_t lengths[8];
            Sha256Digest out[8];
            for (int lane = 0; lane < 8; ++lane) {
                buffers.push_back(make_data(batch[lane]));
                inputs[lane] = buffers.back().data();
                lengths[lane] = batch[lane];
            }
            sha256_batch8_avx2(inputs, lengths, out);
            for (int lane = 0; lane < 8; ++lane) {
                const std::string tag = std::to_string(lengths[lane]);
                check(out[lane] == ref_sha256(inputs[lane], lengths[lane]),
                      "avx2 batch == reference, len " + tag);
                check(out[lane] == sha256_scalar(inputs[lane], lengths[lane]),
                      "avx2 batch == scalar, len " + tag);
            }
        }
    } else {
        std::printf("test_core: AVX2 batch parity NODATA:unsupported-baseline\n");
    }

    /* Full AVX2-vs-scalar parity sweep: 1,000 random buffers, lengths 0..4096.
     * CYBER_ISA_RUNG=scalar forces the dispatcher onto the scalar twin, which
     * would make the comparison vacuous, so that case is reported as NODATA. */
    {
        const char* rung = std::getenv("CYBER_ISA_RUNG");
        const bool forced_scalar = rung != nullptr && std::strcmp(rung, "scalar") == 0;
        if (__builtin_cpu_supports("avx2") && !forced_scalar) {
            std::mt19937_64 rng(0xC0FFEE123456789ULL);
            int differences = 0;
            int checked_lanes = 0;
            for (int base = 0; base < 1000; base += 8) {
                std::vector<std::vector<uint8_t>> buffers;
                buffers.reserve(8);
                const uint8_t* inputs[8];
                std::size_t lengths[8];
                Sha256Digest out[8];
                for (int lane = 0; lane < 8; ++lane) {
                    const std::size_t n = static_cast<std::size_t>(rng() % 4097u);
                    buffers.push_back(make_random(n, rng));
                    inputs[lane] = buffers.back().data();
                    lengths[lane] = n;
                }
                sha256_batch8_avx2(inputs, lengths, out);
                for (int lane = 0; lane < 8; ++lane) {
                    ++checked_lanes;
                    if (out[lane] != sha256_scalar(inputs[lane], lengths[lane])) {
                        ++differences;
                    }
                }
            }
            check(checked_lanes == 1000, "avx2/scalar parity covered 1000 buffers");
            check(differences == 0, "avx2 == scalar on 1000 random buffers");
            std::printf("test_core: avx2/scalar parity %d/%d buffers, %d differences\n",
                        checked_lanes - differences, checked_lanes, differences);
        } else {
            std::printf("test_core: avx2/scalar 1000-buffer parity NODATA:%s\n",
                        forced_scalar ? "isa-forced-scalar" : "unsupported-baseline");
        }
    }

    /* HMAC-SHA256 against an independent HMAC built from the reference. */
    {
        const std::string keys[] = {
            std::string{}, "key", "Jefe", std::string(64, 'k'), std::string(65, 'k'),
            std::string(200, 'K'),
        };
        const std::string msgs[] = {
            std::string{}, "msg", "what do ya want for nothing?", std::string(200, 'm'),
        };
        for (const auto& key : keys) {
            for (const auto& msg : msgs) {
                const auto expect = ref_hmac(key, msg);
                const std::string tag =
                    "key=" + std::to_string(key.size()) + " msg=" + std::to_string(msg.size());
                check(hmac_sha256(key, msg) == expect, "hmac_sha256 == reference, " + tag);
                check(hmac_sha256_hex(key, msg) == ref_hex(expect),
                      "hmac_sha256_hex == reference, " + tag);
            }
        }
    }
    check(hmac_sha256_hex("Jefe", "what do ya want for nothing?") ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
          "hmac RFC 4231 case 2");
    check(hmac_sha256_hex("key", "msg") != hmac_sha256_hex("kez", "msg"),
          "hmac depends on the key");

    /* CRC32C: the standard check value, the hardware/scalar parity, and
     * incremental update == one-shot over random split points. */
    check(crc32c_scalar("123456789", 9) == 0xE3069283u, "crc32c scalar known answer");
    check(crc32c_hw("123456789", 9) == 0xE3069283u, "crc32c hw known answer");
    {
        std::mt19937_64 rng(0x1234ABCDULL);
        int mismatches = 0;
        for (int iter = 0; iter < 200; ++iter) {
            const std::size_t n = static_cast<std::size_t>(rng() % 4097u);
            const auto data = make_random(n, rng);
            const uint8_t* p = data.empty() ? reinterpret_cast<const uint8_t*>("") : data.data();
            const std::size_t split = n == 0 ? 0 : static_cast<std::size_t>(rng() % (n + 1));
            const uint32_t one_scalar = crc32c_scalar(p, n);
            const uint32_t inc_scalar = crc32c_scalar(p + split, n - split, crc32c_scalar(p, split));
            const uint32_t one_hw = crc32c_hw(p, n);
            const uint32_t inc_hw = crc32c_hw(p + split, n - split, crc32c_hw(p, split));
            if (one_scalar != inc_scalar) ++mismatches;
            if (one_hw != inc_hw) ++mismatches;
            if (one_scalar != one_hw) ++mismatches;
        }
        check(mismatches == 0, "crc32c incremental == one-shot over random splits");
    }

    /* FNV-1a 64 published vectors, concatenation by seeding, hex codec. */
    check(fnv1a64("") == 0xcbf29ce484222325ULL, "fnv1a64 empty");
    check(fnv1a64("a") == 0xaf63dc4c8601ec8cULL, "fnv1a64 a");
    check(fnv1a64("foobar") == 0x85944171f73967e8ULL, "fnv1a64 foobar");
    check(fnv1a64("bar", fnv1a64("foo")) == fnv1a64("foobar"),
          "fnv1a64 chains like concatenation");

    {
        const std::string raw("\x00\x0f\xff\xde\xad\xbe\xef", 7);
        const std::string hex = to_hex(raw);
        check(hex == "000fffdeadbeef", "to_hex lowercase known value");
        std::string decoded;
        check(hex_to_bytes(hex, decoded) && decoded == raw, "hex_to_bytes round-trips to_hex");
        check(hex_to_bytes("DEADBEEF", decoded) && decoded == std::string("\xde\xad\xbe\xef", 4),
              "hex_to_bytes accepts uppercase");
        check(!hex_to_bytes("abc", decoded) && decoded.empty(),
              "hex_to_bytes rejects odd length");
        check(!hex_to_bytes("zz", decoded) && decoded.empty(),
              "hex_to_bytes rejects non-hex");
        /* Nibble coverage: the round-trip datum above only contains '0' among
         * the decimal digits, so '9' (the upper bound) and a nonzero digit are
         * exercised explicitly. */
        check(hex_to_bytes("09", decoded) && decoded == std::string("\x09", 1),
              "hex_to_bytes decodes the '9' digit");
        check(hex_to_bytes("7f", decoded) && decoded == std::string("\x7f", 1),
              "hex_to_bytes decodes nonzero digits");
        /* A valid nibble next to an invalid one must still be rejected: the
         * invalid char must not decode as 0 and neither side alone may decide. */
        check(!hex_to_bytes("z0", decoded) && decoded.empty(),
              "hex_to_bytes rejects a mixed invalid/valid pair");
        check(!hex_to_bytes("0z", decoded) && decoded.empty(),
              "hex_to_bytes rejects a mixed valid/invalid pair");
        check(to_hex(std::string_view{}) == "", "to_hex empty");
        const Sha256Digest abc = sha256_scalar("abc", 3);
        check(to_hex(abc) == sha256_hex(abc), "to_hex(digest) == sha256_hex(digest)");
    }

    /* Length-prefixed hashing: field boundaries and prefix width are part of
     * the digest, so concatenation-equivalent inputs cannot collide. */
    {
        const std::string a = "ab";
        const std::string b = "c";
        const Sha256Digest framed = sha256_length_prefixed({a, b});
        check(framed != sha256_length_prefixed({"a", "bc"}),
              "length-prefixed fields cannot shift across a boundary");
        check(framed != sha256_length_prefixed({"abc"}),
              "length-prefixed digest depends on the field count");
        check(framed != sha256_scalar("abc", 3),
              "length-prefixed digest differs from unframed concatenation");

        /* Exact canonical framing: 8-byte big-endian length || bytes. */
        std::string canonical;
        const auto append_u64be = [&canonical](uint64_t v) {
            for (int shift = 56; shift >= 0; shift -= 8) {
                canonical.push_back(static_cast<char>((v >> shift) & 0xFFu));
            }
        };
        append_u64be(a.size());
        canonical += a;
        append_u64be(b.size());
        canonical += b;
        check(framed == sha256_scalar(canonical.data(), canonical.size()),
              "length-prefixed framing is canonical u64be length || bytes");

        /* Same fields under a 32-bit length framing: a different digest. */
        std::string framed32;
        const auto append_u32be = [&framed32](uint32_t v) {
            for (int shift = 24; shift >= 0; shift -= 8) {
                framed32.push_back(static_cast<char>((v >> shift) & 0xFFu));
            }
        };
        append_u32be(static_cast<uint32_t>(a.size()));
        framed32 += a;
        append_u32be(static_cast<uint32_t>(b.size()));
        framed32 += b;
        check(framed != sha256_scalar(framed32.data(), framed32.size()),
              "u64be and u32be length framings differ");
    }

    /* ULID: shape, alphabet, uniqueness and the string terminator canary.
     *
     * The terminator check is not cosmetic. `for (i = 22; i < 26; ++i)` fills
     * the last four random digits; `i <= 26` writes one digit past the logical
     * end of the string, into position size(), which the standard guarantees is
     * the null terminator. data()[size()] is a legal read and must be '\0'; the
     * mutant puts a Crockford digit there instead.
     *
     * Survivors that stay equivalent on purpose, never "killed" by a test that
     * cannot fail: the mt19937_64 seed expression (any seed yields a uniform
     * Crockford suffix, and the seed is not observable) and `i <= 22` on the
     * first suffix loop (the extra digit at 22 is overwritten by the next loop).
     * The `i > 0` timestamp loop is equivalent on this ABI, see the witness
     * below. */
    std::unordered_set<std::string> seen;
    for (int i = 0; i < 1024; ++i) {
        const std::string u = generate_ulid();
        check(u.size() == 26, "ulid is 26 chars");
        check(is_crockford(u), "ulid alphabet");
        check(u.data()[u.size()] == '\0', "ulid keeps its null terminator");
        check(seen.insert(u).second, "ulid unique");
    }

    /* ULID uniqueness under a rapid burst: thousands of back-to-back calls
     * with no sleep, so many ids are minted inside the same millisecond.
     * Collision-free output is the core id contract; a counter or random
     * word that is reused within a millisecond shows up here immediately.
     * (An 80-bit random suffix makes a false collision ~2^-80.) */
    {
        std::unordered_set<std::string> burst;
        burst.reserve(4096);
        int duplicates = 0;
        for (int i = 0; i < 4096; ++i) {
            if (!burst.insert(generate_ulid()).second) ++duplicates;
        }
        check(duplicates == 0, "4096 back-to-back ulids are unique");
    }

    /* ULID: the first 10 digits are the big-endian Crockford base32 encoding of
     * the system clock's millisecond stamp. Decode them back and compare with
     * the clock read around the call: an exact bracket, never a hardcoded id. */
    const auto now_ms = []() {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    };
    const auto decode_ms = [](const std::string& u) {
        uint64_t v = 0;
        for (size_t i = 0; i < 10; ++i) {
            v = (v << 5) | static_cast<uint64_t>(crockford_value(u[i]));
        }
        return v;
    };
    {
        const uint64_t before = now_ms();
        const std::string u = generate_ulid();
        const uint64_t after = now_ms();
        check(u.size() == 26, "ulid is 26 chars before decoding");
        /* decode_ms assumes the 10 timestamp digits exist; a size-changing
         * mutant must not turn this oracle into an out-of-bounds read. */
        if (u.size() == 26) {
            const uint64_t stamp = decode_ms(u);
            /* If the wall clock stepped backwards inside the bracket the bracket
             * is meaningless; otherwise the prefix must land inside it exactly. */
            check(before > after || (stamp >= before && stamp <= after),
                  "ulid timestamp prefix decodes to the system clock milliseconds");
            check(u[0] == kCrockford[(stamp >> 45) & 31u],
                  "ulid top digit encodes the high timestamp bits");
        }

        /* Why the `for (i = 9; i >= 0; --i)` -> `i > 0` mutant is equivalent on
         * this ABI: the loop's last write is out[0] = CROCKFORD[ms >> 45].
         * system_clock::duration is int64 nanoseconds, so no representable
         * millisecond stamp reaches bit 45 and that digit is always '0' - the
         * skipped write would have stored the same value (out is pre-filled
         * with '0'). This witness trips if the clock representation ever
         * widens, which would make it killable. */
        const uint64_t max_clock_ms = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::duration::max()).count());
        check(max_clock_ms < (1ULL << 45),
              "system_clock ms fits in 45 bits (ULID top digit is always '0')");
        check(u[0] == '0', "ulid top timestamp digit is '0' for a real clock");
    }

    /* Timestamp ordering: the prefix follows the clock (non-decreasing); within
     * one millisecond it is equal. The random suffix is deliberately unordered
     * inside a millisecond - there is no monotonic counter - so ordering is
     * asserted on the prefix only, never on the whole id. */
    {
        uint64_t prev_stamp = 0;
        uint64_t prev_after = 0;
        bool have_prev = false;
        for (int i = 0; i < 256; ++i) {
            const uint64_t before = now_ms();
            const std::string u = generate_ulid();
            const uint64_t after = now_ms();
            if (u.size() != 26) {
                check(false, "ulid is 26 chars in a burst");
                continue;
            }
            const uint64_t stamp = decode_ms(u);
            check(before > after || (stamp >= before && stamp <= after),
                  "ulid prefix matches the clock in a burst");
            if (have_prev && prev_after <= before) {
                check(stamp >= prev_stamp, "ulid prefix never decreases with the clock");
            }
            if (have_prev && after == before && prev_after == prev_stamp && before == prev_after) {
                check(stamp == prev_stamp, "same millisecond implies the same ulid prefix");
            }
            prev_stamp = stamp;
            prev_after = after;
            have_prev = true;
        }
    }

    /* ULID random suffix (the 16 digits after the timestamp).
     *
     * The suffix is the only entropy in an id; a mutant that masks the random
     * word to zero (or to a constant) still yields a well-formed 26-char
     * Crockford string with a correct timestamp prefix, so shape and clock
     * checks alone cannot see it. Sample enough ids that every Crockford digit
     * is expected many times, then assert only the weak non-trivial properties
     * (>1 distinct digit, never all-'0') - a real discriminator that cannot
     * flake on a correct implementation. */
    {
        std::unordered_set<char> tail_digits;
        int non_zero_tails = 0;
        for (int i = 0; i < 256; ++i) {
            const std::string u = generate_ulid();
            if (u.size() != 26) {
                check(false, "ulid is 26 chars for the suffix check");
                continue;
            }
            const std::string tail = u.substr(10);
            check(tail.size() == 16, "ulid random suffix is 16 chars");
            bool all_zero = true;
            for (char c : tail) {
                check(crockford_value(c) >= 0, "ulid suffix char decodes in Crockford");
                tail_digits.insert(c);
                if (c != '0') all_zero = false;
            }
            if (!all_zero) ++non_zero_tails;
        }
        check(tail_digits.size() > 1, "ulid suffix uses more than one Crockford digit");
        check(non_zero_tails > 0, "ulid suffix is not the all-'0' string");
        /* Split check: the 12-digit high half (r1) and 4-digit low half (r2)
         * are drawn from separate words; neither may collapse to zero. */
        int hi_non_zero = 0;
        int lo_non_zero = 0;
        for (int i = 0; i < 64; ++i) {
            const std::string u = generate_ulid();
            if (u.size() != 26) continue;
            if (u.substr(10, 12).find_first_not_of('0') != std::string::npos) ++hi_non_zero;
            if (u.substr(22, 4).find_first_not_of('0') != std::string::npos) ++lo_non_zero;
        }
        check(hi_non_zero > 0, "ulid 12-digit high suffix half is not all-'0'");
        check(lo_non_zero > 0, "ulid 4-digit low suffix half is not all-'0'");
    }

    /* ULID entropy coverage: each of the 16 random positions must take more
     * than one distinct Crockford value. A loop bound or mask that stops
     * feeding a position leaves it pinned at the initial '0', which shape,
     * alphabet and all-'0' checks cannot see (only position 10 would move).
     *
     * Sampling deliberately spans several milliseconds: the monotonic
     * candidate keeps its high random word fixed inside one millisecond and
     * only increments the low counter, so a single-millisecond burst would
     * pin the top suffix positions and make this flaky. Across distinct
     * milliseconds every position draws fresh 5-bit chunks. */
    {
        std::array<std::unordered_set<char>, 16> distinct;
        uint64_t last_stamp = 0;
        int ms_draws = 0;
        for (int i = 0; i < 200000 && ms_draws < 8; ++i) {
            const std::string u = generate_ulid();
            if (u.size() != 26) {
                check(false, "ulid is 26 chars for the position coverage check");
                break;
            }
            for (int pos = 0; pos < 16; ++pos) {
                distinct[static_cast<std::size_t>(pos)].insert(
                    u[static_cast<std::size_t>(10 + pos)]);
            }
            const uint64_t stamp = decode_ms(u);
            if (stamp != last_stamp) {
                last_stamp = stamp;
                ++ms_draws;
            }
        }
        check(ms_draws >= 8, "position coverage sampled 8 distinct milliseconds");
        for (int pos = 0; pos < 16; ++pos) {
            check(distinct[static_cast<std::size_t>(pos)].size() > 1,
                  "ulid random position " + std::to_string(pos) + " takes more than one value");
        }
    }

    /* Preserved monotonic-ULID candidate: survivor analysis (private relink,
     * candidate core.o swapped into the shared object set).
     *
     * `for (i = 9; i >= 0; --i)` -> `i > 0` is equivalent on this ABI. The only
     * skipped write is out[0] = CROCKFORD[ms >> 45]; the 45-bit clock witness
     * above proves that digit is '0', and out is pre-filled with '0'.
     *
     * `if (now_ms > ulid_last_ms)` -> `>=` only disables the within-millisecond
     * counter: every call re-draws the 80-bit random suffix instead of
     * incrementing it. Output stays well-formed and unique (100000 rapid calls,
     * 0 duplicates), and monotonicity cannot be asserted because this HEAD
     * baseline's suffix is unordered inside a millisecond. So no black-box
     * contract that passes on the baseline can distinguish it: a real
     * behavioural regression, but unobservable through this contract.
     *
     * `if (++ulid_rand_lo == 0)` -> `!= 0` only changes which branch maintains
     * the counter after the first call in a millisecond (both words advance
     * instead of the low one). The suffix remains unique and uniform-looking,
     * so it is likewise unobservable through this contract. */

    /* hns ids: exactly "hns_" + a 26-char ULID, and the embedded timestamp is
     * the system clock, decoded independently of the implementation. */
    {
        const std::string a = generate_hns_id();
        const std::string b = generate_hns_id();
        check(a.size() == 30, "hns id is 30 chars (4-char prefix + 26-char ulid)");
        check(a.rfind("hns_", 0) == 0, "hns id starts with the hns_ prefix");
        check(a != b, "two hns ids differ");
        if (a.size() == 30) {
            const std::string body = a.substr(4);
            check(body.size() == 26, "hns id body is 26 chars");
            check(is_crockford(body), "hns id body is Crockford base32");
            const uint64_t before = now_ms();
            const std::string c = generate_hns_id();
            const uint64_t after = now_ms();
            if (c.size() == 30) {
                const uint64_t stamp = decode_ms(c.substr(4));
                check(before > after || (stamp >= before && stamp <= after),
                      "hns embedded ulid timestamp matches the clock bracket");
                check(c[4] == kCrockford[(stamp >> 45) & 31u],
                      "hns embedded ulid top digit encodes the high timestamp bits");
            } else {
                check(false, "hns id is 30 chars inside the clock bracket");
            }
        }
    }

    /* Clock is monotone enough for ordering. */
    const uint64_t t0 = now_ns();
    const uint64_t t1 = now_ns();
    check(t1 >= t0, "now_ns does not go backwards");

    /* Live RSS is real, not a constant. */
    check(get_process_rss_mib() > 0.0, "rss is readable and positive");

    /* get_process_rss_mib must track the kernel, not a cached number.
     *
     * The oracle is an independent /proc/self/status parse (C stdio, not the
     * production ifstream/stod path). Two readings in a row may move by a few
     * pages, hence the 25% tolerance with a 1 MiB floor rather than equality.
     * Then force the resident set to grow by touching a fresh 64 MiB buffer:
     * a constant-returning implementation cannot follow that. The growth
     * assertion is gated on the kernel oracle actually observing growth, so a
     * constrained environment skips it with a printed note instead of flaking;
     * monotonicity (never decreasing, never negative) is always asserted. */
    {
        const double rss = get_process_rss_mib();
        check(std::isfinite(rss), "rss is finite");
        check(rss >= 0.0, "rss is never negative");
        const double oracle = proc_status_rss_mib();
        check(oracle > 0.0, "independent VmRSS parse succeeds");
        if (oracle > 0.0) {
            const double slack = oracle * 0.25 > 1.0 ? oracle * 0.25 : 1.0;
            check(std::fabs(rss - oracle) <= slack,
                  "rss agrees with independent VmRSS within 25% (min 1 MiB)");

            const double before = get_process_rss_mib();
            const double before_proc = proc_status_rss_mib();
            std::vector<char> ballast(64u * 1024u * 1024u, 0);
            volatile char sink = 0;
            for (std::size_t i = 0; i < ballast.size(); i += 4096) {
                ballast[i] = static_cast<char>(i & 0x7f);
                sink = static_cast<char>(sink ^ ballast[i]);
            }
            (void)sink;
            const double after = get_process_rss_mib();
            const double after_proc = proc_status_rss_mib();
            check(after >= before, "rss never decreases after a 64 MiB allocation");
            check(std::isfinite(after), "rss after allocation is finite");
            if (after_proc >= before_proc && after_proc - before_proc >= 32.0) {
                check(after - before >= 16.0,
                      "rss grows measurably with a touched 64 MiB allocation");
            } else {
                std::fprintf(stderr,
                             "NOTE: rss growth check skipped, kernel VmRSS %.1f -> %.1f MiB\n",
                             before_proc, after_proc);
            }
        }
    }

    if (g_failures != 0) {
        std::fprintf(stderr, "test_core: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_core: all checks passed\n");
    return 0;
}
