// Scalar control fixture for CW_30_32 / RT-4.
//
// Compiled WITHOUT -mavx2 (see scripts/verify/ymm_audit.sh). It deliberately carries
// BOTH a scalar twin and an AVX2 kernel so the audit is non-vacuous: it must find
// zero in-loop %ymm in the `_scalar` control while confirming the `_avx2` kernel
// really does emit %ymm. Keep the twin names containing `_scalar` / `_avx2` and avoid
// anonymous namespaces (the audit truncates demangled names at the first '(').
#include <cstddef>
#include <cstdint>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace cyber_fixture {

std::uint32_t mix_one(std::uint32_t x) noexcept {
  x += 0x9e3779b9u;
  x ^= (x >> 16);
  x += (x << 3);
  x ^= (x >> 13);
  return x;
}

// Scalar control: must contain ZERO in-loop %ymm.
std::uint32_t scalar_control_sum_scalar(const std::uint32_t* values, std::size_t count) noexcept {
  std::uint32_t acc = 0;
  for (std::size_t i = 0; i < count; ++i) {
    acc += mix_one(values[i]);
  }
  return acc;
}

// AVX2 kernel: must actually emit %ymm (proving the audit sees real vector code).
#if defined(__x86_64__)
// ymm_audit.sh derives its allowlist from `#define NAME ... target("avx2` macros used
// on the same line as the kernel, so the fixture uses exactly that form.
#define FIXTURE_AVX2 __attribute__((target("avx2,fma")))
FIXTURE_AVX2 std::uint32_t scalar_control_sum_avx2(const std::uint32_t* values, std::size_t count) noexcept {
  __m256i acc = _mm256_setzero_si256();
  const __m256i salt = _mm256_set1_epi32(static_cast<int>(0x9e3779b9u));
  std::size_t i = 0;
  for (; i + 8 <= count; i += 8) {
    __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(values + i));
    v = _mm256_add_epi32(v, salt);
    v = _mm256_xor_si256(v, _mm256_srli_epi32(v, 16));
    v = _mm256_add_epi32(v, _mm256_slli_epi32(v, 3));
    v = _mm256_xor_si256(v, _mm256_srli_epi32(v, 13));
    acc = _mm256_add_epi32(acc, v);
  }
  alignas(32) std::uint32_t lanes[8];
  _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), acc);
  std::uint32_t total = lanes[0] + lanes[1] + lanes[2] + lanes[3] +
                       lanes[4] + lanes[5] + lanes[6] + lanes[7];
  for (; i < count; ++i) total += mix_one(values[i]);
  return total;
}
#endif

}  // namespace cyber_fixture
