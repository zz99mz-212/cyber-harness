/* Plan 30 REQ-30-29: cap auto-vectorization at 128 bits in this TU. The
 * explicit AVX2 kernels below still emit %ymm through their intrinsics, while
 * every scalar reference/fallback (and header-instantiated template such as
 * mt19937_64) stays free of 256-bit code even when the build baseline is
 * -mavx2. This must precede the standard headers whose inline templates are
 * instantiated in this TU. */
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
#pragma GCC target("prefer-vector-width=128")
#endif

#include "cyber/core.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <immintrin.h>
#include <mutex>
#include <nmmintrin.h>
#include <random>
#include <stdexcept>
#include <sys/mman.h>

#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#endif

/* Plan 30 REQ-30-29: baseline-safe per-function ISA dispatch. Every kernel that
 * touches AVX/AVX2/FMA intrinsics (or passes __m256/__m256i/__m256d values)
 * carries its own target attribute, so this TU still compiles for a non-AVX2
 * baseline when the global -mavx2 is removed from the build. The scalar twin is
 * always compiled and is selected by the runtime attestation below. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_CORE_AVX2  __attribute__((target("avx2,fma")))
#define CYBER_CORE_SSE42 __attribute__((target("sse4.2")))
#else
#define CYBER_CORE_AVX2
#define CYBER_CORE_SSE42
#endif

/* Scalar references and fallbacks must stay scalar even when the TU baseline is
 * -mavx2: disabling the loop vectorizer keeps %ymm out of every non-kernel
 * symbol without changing the ISA target (so libstdc++ always_inline helpers
 * still inline). */
#if defined(__GNUC__) && !defined(__clang__)
#define CYBER_CORE_NO_VEC __attribute__((optimize("no-tree-vectorize")))
#else
#define CYBER_CORE_NO_VEC
#endif

namespace cyber::core {

/* =========================================================================
 * 1. 64-byte aligned mmap BumpArena (Plan 03 §3)
 * ========================================================================= */
BumpArena::BumpArena(size_t capacity_bytes) : capacity_(capacity_bytes), offset_(0) {
    if (capacity_ == 0) {
        capacity_ = 64;
    }
    void* p = ::mmap(nullptr, capacity_, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        throw std::runtime_error("BumpArena mmap failed");
    }
    base_ = static_cast<uint8_t*>(p);
}

BumpArena::~BumpArena() {
    if (base_) {
        ::munmap(base_, capacity_);
        base_ = nullptr;
    }
}

void* BumpArena::alloc(size_t bytes, size_t alignment) {
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) {
        alignment = 64;
    }
    /* Round-up and the capacity check are done in a non-wrapping form:
     * offset_ + alignment - 1 and aligned + bytes can both overflow for
     * pathological requests, which would otherwise hand out a pointer past
     * the end of the mapping instead of throwing. */
    const size_t max_size = ~static_cast<size_t>(0);
    if (offset_ > max_size - (alignment - 1)) {
        throw std::bad_alloc();
    }
    const size_t aligned = (offset_ + alignment - 1) & ~(alignment - 1);
    if (aligned > capacity_ || bytes > capacity_ - aligned) {
        throw std::bad_alloc();
    }
    offset_ = aligned + bytes;
    return base_ + aligned;
}

void BumpArena::reset() noexcept {
    offset_ = 0;
}

/* =========================================================================
 * 2. LamportClock
 * ========================================================================= */
uint64_t LamportClock::observe(uint64_t remote_seq) noexcept {
    uint64_t cur = seq_.load(std::memory_order_acquire);
    while (true) {
        uint64_t next = (remote_seq > cur ? remote_seq : cur) + 1;
        if (seq_.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return next;
        }
    }
}

/* =========================================================================
 * 3. SSE4.2 Hardware CRC32C & Bit-Identical Scalar Twin
 * ========================================================================= */

namespace {

/* CPUID + XCR0 attestation, evaluated exactly once per process. Mirrors
 * cyber::cognitive::avx2_attested() without making core depend on cognitive:
 * SSE4.2 is CPUID leaf 1 ECX bit 20; AVX2 (leaf 7 EBX bit 5) is only usable when
 * the OS has enabled the SSE/YMM state (OSXSAVE + XCR0 bits 1 and 2).
 * CYBER_ISA_RUNG=scalar is a test-only override that can force the rung down,
 * never up. */
struct RuntimeIsa {
    bool sse42 = false;
    bool avx2  = false;
};

RuntimeIsa g_runtime_isa{};
std::once_flag g_runtime_isa_once;

RuntimeIsa detect_runtime_isa() noexcept {
    RuntimeIsa isa;
    const char* forced = std::getenv("CYBER_ISA_RUNG");
    if (forced != nullptr && std::strcmp(forced, "scalar") == 0) {
        return isa;
    }
#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) return isa;
    isa.sse42 = (ecx & (1u << 20)) != 0;
    const bool osxsave = (ecx & (1u << 27)) != 0;
    const bool avx     = (ecx & (1u << 28)) != 0;
    if (!osxsave || !avx) return isa;
    uint32_t xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    const uint64_t xcr0 = (static_cast<uint64_t>(xcr0_hi) << 32) | xcr0_lo;
    if ((xcr0 & 0x6ULL) != 0x6ULL) return isa; // OS has not enabled SSE/YMM state
    unsigned a7 = 0, b7 = 0, c7 = 0, d7 = 0;
    if (__get_cpuid_count(7, 0, &a7, &b7, &c7, &d7) == 0) return isa;
    isa.avx2 = (b7 & (1u << 5)) != 0;
#endif
    return isa;
}

const RuntimeIsa& runtime_isa() noexcept {
    std::call_once(g_runtime_isa_once, [] { g_runtime_isa = detect_runtime_isa(); });
    return g_runtime_isa;
}

} // namespace

namespace {

/* SSE4.2 CRC32C kernel. Internal linkage and reached only through the
 * baseline dispatcher below, so no external TU can bind to a target clone. */
CYBER_CORE_SSE42 uint32_t crc32c_hw_sse42(const void* data, size_t len, uint32_t seed) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t crc = ~static_cast<uint64_t>(seed);
    while (len >= 8) {
        uint64_t v = 0;
        std::memcpy(&v, p, 8);
        crc = _mm_crc32_u64(crc, v);
        p += 8;
        len -= 8;
    }
    uint32_t crc32 = static_cast<uint32_t>(crc);
    while (len >= 4) {
        uint32_t v = 0;
        std::memcpy(&v, p, 4);
        crc32 = _mm_crc32_u32(crc32, v);
        p += 4;
        len -= 4;
    }
    while (len > 0) {
        crc32 = _mm_crc32_u8(crc32, *p++);
        --len;
    }
    return ~crc32;
}

} // namespace

uint32_t crc32c_hw(const void* data, size_t len, uint32_t seed) noexcept {
    if (!runtime_isa().sse42) {
        return crc32c_scalar(data, len, seed);
    }
    return crc32c_hw_sse42(data, len, seed);
}

CYBER_CORE_NO_VEC uint32_t crc32c_scalar(const void* data, size_t len, uint32_t seed) noexcept {
static constexpr uint32_t kCrc32cTable[256] = {
        0x00000000u,         0xF26B8303u,         0xE13B70F7u,         0x1350F3F4u,         0xC79A971Fu,         0x35F1141Cu,         0x26A1E7E8u,         0xD4CA64EBu,
        0x8AD958CFu,         0x78B2DBCCu,         0x6BE22838u,         0x9989AB3Bu,         0x4D43CFD0u,         0xBF284CD3u,         0xAC78BF27u,         0x5E133C24u,
        0x105EC76Fu,         0xE235446Cu,         0xF165B798u,         0x030E349Bu,         0xD7C45070u,         0x25AFD373u,         0x36FF2087u,         0xC494A384u,
        0x9A879FA0u,         0x68EC1CA3u,         0x7BBCEF57u,         0x89D76C54u,         0x5D1D08BFu,         0xAF768BBCu,         0xBC267848u,         0x4E4DFB4Bu,
        0x20BD8EDEu,         0xD2D60DDDu,         0xC186FE29u,         0x33ED7D2Au,         0xE72719C1u,         0x154C9AC2u,         0x061C6936u,         0xF477EA35u,
        0xAA64D611u,         0x580F5512u,         0x4B5FA6E6u,         0xB93425E5u,         0x6DFE410Eu,         0x9F95C20Du,         0x8CC531F9u,         0x7EAEB2FAu,
        0x30E349B1u,         0xC288CAB2u,         0xD1D83946u,         0x23B3BA45u,         0xF779DEAEu,         0x05125DADu,         0x1642AE59u,         0xE4292D5Au,
        0xBA3A117Eu,         0x4851927Du,         0x5B016189u,         0xA96AE28Au,         0x7DA08661u,         0x8FCB0562u,         0x9C9BF696u,         0x6EF07595u,
        0x417B1DBCu,         0xB3109EBFu,         0xA0406D4Bu,         0x522BEE48u,         0x86E18AA3u,         0x748A09A0u,         0x67DAFA54u,         0x95B17957u,
        0xCBA24573u,         0x39C9C670u,         0x2A993584u,         0xD8F2B687u,         0x0C38D26Cu,         0xFE53516Fu,         0xED03A29Bu,         0x1F682198u,
        0x5125DAD3u,         0xA34E59D0u,         0xB01EAA24u,         0x42752927u,         0x96BF4DCCu,         0x64D4CECFu,         0x77843D3Bu,         0x85EFBE38u,
        0xDBFC821Cu,         0x2997011Fu,         0x3AC7F2EBu,         0xC8AC71E8u,         0x1C661503u,         0xEE0D9600u,         0xFD5D65F4u,         0x0F36E6F7u,
        0x61C69362u,         0x93AD1061u,         0x80FDE395u,         0x72966096u,         0xA65C047Du,         0x5437877Eu,         0x4767748Au,         0xB50CF789u,
        0xEB1FCBADu,         0x197448AEu,         0x0A24BB5Au,         0xF84F3859u,         0x2C855CB2u,         0xDEEEDFB1u,         0xCDBE2C45u,         0x3FD5AF46u,
        0x7198540Du,         0x83F3D70Eu,         0x90A324FAu,         0x62C8A7F9u,         0xB602C312u,         0x44694011u,         0x5739B3E5u,         0xA55230E6u,
        0xFB410CC2u,         0x092A8FC1u,         0x1A7A7C35u,         0xE811FF36u,         0x3CDB9BDDu,         0xCEB018DEu,         0xDDE0EB2Au,         0x2F8B6829u,
        0x82F63B78u,         0x709DB87Bu,         0x63CD4B8Fu,         0x91A6C88Cu,         0x456CAC67u,         0xB7072F64u,         0xA457DC90u,         0x563C5F93u,
        0x082F63B7u,         0xFA44E0B4u,         0xE9141340u,         0x1B7F9043u,         0xCFB5F4A8u,         0x3DDE77ABu,         0x2E8E845Fu,         0xDCE5075Cu,
        0x92A8FC17u,         0x60C37F14u,         0x73938CE0u,         0x81F80FE3u,         0x55326B08u,         0xA759E80Bu,         0xB4091BFFu,         0x466298FCu,
        0x1871A4D8u,         0xEA1A27DBu,         0xF94AD42Fu,         0x0B21572Cu,         0xDFEB33C7u,         0x2D80B0C4u,         0x3ED04330u,         0xCCBBC033u,
        0xA24BB5A6u,         0x502036A5u,         0x4370C551u,         0xB11B4652u,         0x65D122B9u,         0x97BAA1BAu,         0x84EA524Eu,         0x7681D14Du,
        0x2892ED69u,         0xDAF96E6Au,         0xC9A99D9Eu,         0x3BC21E9Du,         0xEF087A76u,         0x1D63F975u,         0x0E330A81u,         0xFC588982u,
        0xB21572C9u,         0x407EF1CAu,         0x532E023Eu,         0xA145813Du,         0x758FE5D6u,         0x87E466D5u,         0x94B49521u,         0x66DF1622u,
        0x38CC2A06u,         0xCAA7A905u,         0xD9F75AF1u,         0x2B9CD9F2u,         0xFF56BD19u,         0x0D3D3E1Au,         0x1E6DCDEEu,         0xEC064EEDu,
        0xC38D26C4u,         0x31E6A5C7u,         0x22B65633u,         0xD0DDD530u,         0x0417B1DBu,         0xF67C32D8u,         0xE52CC12Cu,         0x1747422Fu,
        0x49547E0Bu,         0xBB3FFD08u,         0xA86F0EFCu,         0x5A048DFFu,         0x8ECEE914u,         0x7CA56A17u,         0x6FF599E3u,         0x9D9E1AE0u,
        0xD3D3E1ABu,         0x21B862A8u,         0x32E8915Cu,         0xC083125Fu,         0x144976B4u,         0xE622F5B7u,         0xF5720643u,         0x07198540u,
        0x590AB964u,         0xAB613A67u,         0xB831C993u,         0x4A5A4A90u,         0x9E902E7Bu,         0x6CFBAD78u,         0x7FAB5E8Cu,         0x8DC0DD8Fu,
        0xE330A81Au,         0x115B2B19u,         0x020BD8EDu,         0xF0605BEEu,         0x24AA3F05u,         0xD6C1BC06u,         0xC5914FF2u,         0x37FACCF1u,
        0x69E9F0D5u,         0x9B8273D6u,         0x88D28022u,         0x7AB90321u,         0xAE7367CAu,         0x5C18E4C9u,         0x4F48173Du,         0xBD23943Eu,
        0xF36E6F75u,         0x0105EC76u,         0x12551F82u,         0xE03E9C81u,         0x34F4F86Au,         0xC69F7B69u,         0xD5CF889Du,         0x27A40B9Eu,
        0x79B737BAu,         0x8BDCB4B9u,         0x988C474Du,         0x6AE7C44Eu,         0xBE2DA0A5u,         0x4C4623A6u,         0x5F16D052u,         0xAD7D5351u
    };
    uint32_t crc = ~seed;
    const auto* q = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        crc = kCrc32cTable[(crc ^ q[i]) & 0xFFu] ^ (crc >> 8);
    }
    return static_cast<uint32_t>(~crc);
}

/* =========================================================================
 * 4. Scalar SHA-256 & 8-Lane AVX2 Parallel SHA-256 (Plan 05 REQ-HNS-0018)
 * ========================================================================= */
namespace {

constexpr uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

CYBER_CORE_NO_VEC void sha256_compress_scalar(uint32_t state[8], const uint8_t block[64]) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

} // namespace

/* AVX2 helpers live at namespace scope (internal linkage) rather than inside
 * the anonymous namespace: the %ymm audit demangles `(anonymous namespace)` by
 * cutting at the first '(' and would misclassify them as scalar controls. */
CYBER_CORE_AVX2 static inline __m256i rotr32_avx2(__m256i x, int n) noexcept {
    return _mm256_or_si256(_mm256_srli_epi32(x, n), _mm256_slli_epi32(x, 32 - n));
}

CYBER_CORE_AVX2 static void sha256_compress_8x_avx2(__m256i state[8], const __m256i w_in[16]) noexcept {
    __m256i w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = w_in[i];
    }
    for (int i = 16; i < 64; ++i) {
        __m256i s0 = _mm256_xor_si256(
            _mm256_xor_si256(rotr32_avx2(w[i - 15], 7), rotr32_avx2(w[i - 15], 18)),
            _mm256_srli_epi32(w[i - 15], 3));
        __m256i s1 = _mm256_xor_si256(
            _mm256_xor_si256(rotr32_avx2(w[i - 2], 17), rotr32_avx2(w[i - 2], 19)),
            _mm256_srli_epi32(w[i - 2], 10));
        w[i] = _mm256_add_epi32(_mm256_add_epi32(w[i - 16], s0),
                                _mm256_add_epi32(w[i - 7], s1));
    }

    __m256i a = state[0], b = state[1], c = state[2], d = state[3];
    __m256i e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        __m256i S1 = _mm256_xor_si256(
            _mm256_xor_si256(rotr32_avx2(e, 6), rotr32_avx2(e, 11)),
            rotr32_avx2(e, 25));
        __m256i ch = _mm256_xor_si256(_mm256_and_si256(e, f), _mm256_andnot_si256(e, g));
        __m256i k = _mm256_set1_epi32(static_cast<int>(SHA256_K[i]));
        __m256i temp1 = _mm256_add_epi32(
            _mm256_add_epi32(_mm256_add_epi32(h, S1), _mm256_add_epi32(ch, k)), w[i]);

        __m256i S0 = _mm256_xor_si256(
            _mm256_xor_si256(rotr32_avx2(a, 2), rotr32_avx2(a, 13)),
            rotr32_avx2(a, 22));
        __m256i maj = _mm256_xor_si256(
            _mm256_xor_si256(_mm256_and_si256(a, b), _mm256_and_si256(a, c)),
            _mm256_and_si256(b, c));
        __m256i temp2 = _mm256_add_epi32(S0, maj);

        h = g; g = f; f = e; e = _mm256_add_epi32(d, temp1);
        d = c; c = b; b = a; a = _mm256_add_epi32(temp1, temp2);
    }

    state[0] = _mm256_add_epi32(state[0], a);
    state[1] = _mm256_add_epi32(state[1], b);
    state[2] = _mm256_add_epi32(state[2], c);
    state[3] = _mm256_add_epi32(state[3], d);
    state[4] = _mm256_add_epi32(state[4], e);
    state[5] = _mm256_add_epi32(state[5], f);
    state[6] = _mm256_add_epi32(state[6], g);
    state[7] = _mm256_add_epi32(state[7], h);
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("Os,no-tree-vectorize")))
#endif
static void build_padded_block(const uint8_t* input, size_t len, size_t block_idx, uint8_t out[64]) noexcept {
    const size_t start = block_idx * 64;
    std::memset(out, 0, 64);
    if (start < len) {
        const size_t copy_n = std::min<size_t>(64, len - start);
        std::memcpy(out, input + start, copy_n);
        if (copy_n < 64) {
            out[copy_n] = 0x80;
        }
    } else if (start == len) {
        out[0] = 0x80;
    }
    /* Padded block count as a sum: (len + 72) / 64 wraps to a tiny value for
     * lengths close to SIZE_MAX, which would silently drop the length trailer. */
    const size_t total_blocks = (len / 64) + (((len % 64) + 72) / 64);
    if (block_idx == total_blocks - 1) {
        const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
        for (int i = 0; i < 8; ++i) {
            out[63 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu);
        }
    }
}

CYBER_CORE_NO_VEC Sha256Digest sha256_scalar(const void* data, size_t len) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint32_t state[8];
    // Word-wise init: a 32-byte memcpy expands to a %ymm move under -mavx2.
    for (int i = 0; i < 8; ++i) {
        state[i] = SHA256_IV[i];
    }

    // Hash every complete input block directly from the caller's buffer.
    const size_t full_blocks = len / 64;
    for (size_t b = 0; b < full_blocks; ++b) {
        sha256_compress_scalar(state, bytes + b * 64);
    }

    // The remaining 0..63 bytes need one or two padding blocks. Computing the
    // tail from the remainder (instead of len + 72) keeps the arithmetic from
    // wrapping for lengths close to SIZE_MAX.
    const size_t tail_bytes = len - full_blocks * 64;
    const size_t tail_blocks = (tail_bytes + 9 + 63) / 64;
    uint8_t block[64];
    for (size_t b = full_blocks; b < full_blocks + tail_blocks; ++b) {
        build_padded_block(bytes, len, b, block);
        sha256_compress_scalar(state, block);
    }

    Sha256Digest out{};
    for (int i = 0; i < 8; ++i) {
        store_be32(out.data() + i * 4, state[i]);
    }
    return out;
}

/* Vector kernel: eight independent SHA-256 lanes in __m256i registers. Only
 * reachable through the runtime attestation in the public dispatcher below. */
__attribute__((noinline)) CYBER_CORE_AVX2 static void sha256_batch8_avx2_kernel(
        const uint8_t* const inputs[8],
        const size_t lengths[8],
        Sha256Digest out_digests[8]) noexcept {
    size_t lane_blocks[8];
    size_t max_blocks = 0;
    for (int lane = 0; lane < 8; ++lane) {
        lane_blocks[lane] = (lengths[lane] / 64) + (((lengths[lane] % 64) + 72) / 64);
        if (lane_blocks[lane] > max_blocks) {
            max_blocks = lane_blocks[lane];
        }
    }

    __m256i state[8];
    for (int i = 0; i < 8; ++i) {
        state[i] = _mm256_set1_epi32(static_cast<int>(SHA256_IV[i]));
    }

    alignas(32) uint32_t final_states[8][8];
    bool lane_saved[8] = {false, false, false, false, false, false, false, false};

    for (size_t b = 0; b < max_blocks; ++b) {
        alignas(32) uint32_t words[16][8];
        uint8_t blk[64];
        for (int lane = 0; lane < 8; ++lane) {
            if (b < lane_blocks[lane]) {
                const uint8_t* ptr = nullptr;
                if ((b + 1) * 64 <= lengths[lane]) {
                    ptr = inputs[lane] + b * 64;
                } else {
                    build_padded_block(inputs[lane], lengths[lane], b, blk);
                    ptr = blk;
                }
                for (int w = 0; w < 16; ++w) {
                    words[w][lane] = load_be32(ptr + w * 4);
                }
            } else {
                for (int w = 0; w < 16; ++w) {
                    words[w][lane] = 0;
                }
            }
        }

        __m256i w_vec[16];
        for (int w = 0; w < 16; ++w) {
            w_vec[w] = _mm256_load_si256(reinterpret_cast<const __m256i*>(words[w]));
        }
        sha256_compress_8x_avx2(state, w_vec);

        for (int lane = 0; lane < 8; ++lane) {
            if (!lane_saved[lane] && b + 1 == lane_blocks[lane]) {
                alignas(32) uint32_t tmp[8];
                for (int s = 0; s < 8; ++s) {
                    _mm256_store_si256(reinterpret_cast<__m256i*>(tmp), state[s]);
                    final_states[lane][s] = tmp[lane];
                }
                lane_saved[lane] = true;
            }
        }
    }

    for (int lane = 0; lane < 8; ++lane) {
        for (int s = 0; s < 8; ++s) {
            store_be32(out_digests[lane].data() + s * 4, final_states[lane][s]);
        }
    }
}

/* Scalar twin: the reference SHA-256 one lane at a time. Pinned to the
 * baseline ISA so the fallback path can never contain an AVX instruction. */
__attribute__((noinline)) CYBER_CORE_NO_VEC static void sha256_batch8_scalar(
                                         const uint8_t* const inputs[8],
                                         const size_t lengths[8],
                                         Sha256Digest out_digests[8]) noexcept {
    for (int lane = 0; lane < 8; ++lane) {
        const Sha256Digest digest = sha256_scalar(inputs[lane], lengths[lane]);
        // Copy in 8-byte chunks: a 32-byte std::array assignment expands to a
        // %ymm move under an AVX2 baseline, which is illegal on a non-AVX2 host.
        for (int w = 0; w < 4; ++w) {
            std::memcpy(out_digests[lane].data() + w * 8, digest.data() + w * 8, 8);
        }
    }
}

void sha256_batch8_avx2(const uint8_t* const inputs[8],
                        const size_t lengths[8],
                        Sha256Digest out_digests[8]) noexcept {
    if (!runtime_isa().avx2) {
        sha256_batch8_scalar(inputs, lengths, out_digests);
        return;
    }
    sha256_batch8_avx2_kernel(inputs, lengths, out_digests);
}

#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("Os,no-tree-vectorize")))
#endif
std::string sha256_hex(const Sha256Digest& digest) {
    static constexpr char HEX[] = "0123456789abcdef";
    // Append instead of pre-filling 64 zeros: the fill expands to %ymm stores
    // under an AVX2 baseline, which are illegal on a non-AVX2 host.
    std::string out;
    out.reserve(64);
    for (size_t i = 0; i < 32; ++i) {
        out.push_back(HEX[digest[i] >> 4]);
        out.push_back(HEX[digest[i] & 0x0Fu]);
    }
    return out;
}

std::string sha256_hex(std::string_view data) {
    return sha256_hex(sha256_scalar(data.data(), data.size()));
}

/* Copy exactly 32 bytes without letting an AVX2 baseline fuse the stores into
 * a %ymm move (illegal on a non-AVX2 host). Internal linkage, baseline ISA. */
__attribute__((target("no-avx"), noinline)) static void copy32(
    void* dst, const void* src) noexcept {
    for (int i = 0; i < 4; ++i) {
        __builtin_memcpy(static_cast<char*>(dst) + i * 8,
                         static_cast<const char*>(src) + i * 8, 8);
    }
}

/* Os keeps the buffer plumbing free of 32-byte %ymm memcpy/memset expansions
 * (a scalar path must run on a host without AVX); the SHA compression it calls
 * keeps its own -O3 definition. */
#if defined(__GNUC__) && !defined(__clang__)
__attribute__((optimize("Os,no-tree-vectorize")))
#endif
Sha256Digest hmac_sha256(std::string_view key, std::string_view msg) noexcept {
    uint8_t k_block[64];
    std::memset(k_block, 0, sizeof(k_block));
    if (key.size() > 64) {
        auto kh = sha256_scalar(key.data(), key.size());
        copy32(k_block, kh.data());
    } else if (!key.empty()) {
        std::memcpy(k_block, key.data(), key.size());
    }

    uint8_t o_pad[64 + 32];
    uint8_t i_pad[64];
    for (int i = 0; i < 64; ++i) {
        o_pad[i] = static_cast<uint8_t>(k_block[i] ^ 0x5cu);
        i_pad[i] = static_cast<uint8_t>(k_block[i] ^ 0x36u);
    }

    std::string inner;
    inner.reserve(64 + msg.size());
    inner.append(reinterpret_cast<const char*>(i_pad), 64);
    inner.append(msg.data(), msg.size());
    auto inner_hash = sha256_scalar(inner.data(), inner.size());

    copy32(o_pad + 64, inner_hash.data());
    return sha256_scalar(o_pad, sizeof(o_pad));
}

std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
    return sha256_hex(hmac_sha256(key, msg));
}

/* =========================================================================
 * 4b. FNV-1a, hex codec and length-prefixed SHA-256
 * ========================================================================= */
uint64_t fnv1a64(std::string_view data, uint64_t seed) noexcept {
    uint64_t h = seed;
    for (const unsigned char c : data) {
        h ^= static_cast<uint64_t>(c);
        h *= 0x100000001b3ULL; /* FNV prime */
    }
    return h;
}

std::string to_hex(const void* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    const auto* p = static_cast<const uint8_t*>(data);
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(HEX[p[i] >> 4]);
        out.push_back(HEX[p[i] & 0x0Fu]);
    }
    return out;
}

std::string to_hex(std::string_view bytes) {
    return to_hex(bytes.data(), bytes.size());
}

std::string to_hex(const Sha256Digest& digest) {
    return to_hex(digest.data(), digest.size());
}

bool hex_to_bytes(std::string_view hex, std::string& out) {
    out.clear();
    if ((hex.size() & 1u) != 0) return false;
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

Sha256Digest sha256_length_prefixed(std::initializer_list<std::string_view> fields) {
    std::string framed;
    size_t total = 0;
    for (const std::string_view field : fields) total += 8 + field.size();
    framed.reserve(total);
    for (const std::string_view field : fields) {
        const uint64_t n = static_cast<uint64_t>(field.size());
        for (int shift = 56; shift >= 0; shift -= 8) {
            framed.push_back(static_cast<char>((n >> static_cast<unsigned>(shift)) & 0xFFu));
        }
        if (!field.empty()) framed.append(field.data(), field.size());
    }
    return sha256_scalar(framed.data(), framed.size());
}

/* =========================================================================
 * 5. Timestamps, ULID & Live RSS
 * ========================================================================= */
uint64_t now_ns() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::string generate_ulid() {
    static constexpr char CROCKFORD[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    static std::atomic<uint64_t> counter{0};
    auto ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    std::string out(26, '0');
    uint64_t t = ms;
    for (int i = 9; i >= 0; --i) {
        out[static_cast<size_t>(i)] = CROCKFORD[t & 31u];
        t >>= 5;
    }

    thread_local std::mt19937_64 rng(std::random_device{}() ^ (counter.fetch_add(1) * 0x9e3779b97f4a7c15ULL));
    uint64_t r1 = rng();
    uint64_t r2 = rng();
    for (int i = 10; i < 22; ++i) {
        out[static_cast<size_t>(i)] = CROCKFORD[r1 & 31u];
        r1 >>= 5;
    }
    for (int i = 22; i < 26; ++i) {
        out[static_cast<size_t>(i)] = CROCKFORD[r2 & 31u];
        r2 >>= 5;
    }
    return out;
}

std::string generate_hns_id() {
    return "hns_" + generate_ulid();
}

double get_process_rss_mib() {
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            size_t pos = line.find_first_of("0123456789");
            if (pos != std::string::npos) {
                double kb = std::stod(line.substr(pos));
                return kb / 1024.0;
            }
        }
    }
    return 0.0;
}

} // namespace cyber::core