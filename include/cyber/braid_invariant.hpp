#pragma once

/* Plan 13 M13-05 (audit task 7): classical braid / knot provenance fingerprint.
 *
 * Classical mathematics only, no quantum speedup claimed:
 *  - braid word representation B_n with explicit strand/word caps;
 *  - Garside left normal form (simple-element lattice + right complement);
 *  - Alexander polynomial via the reduced Burau representation with explicit
 *    strand and Laurent-degree caps;
 *  - fixed 32-byte fingerprint over the canonical normal form + normalized
 *    Alexander polynomial (equal bytes to a SHA-256 baseline).
 *
 * All entry points fail closed with a typed BraidStatus on malformed input
 * (bad strands, bad generators, over-length words, degree/overflow caps).
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

namespace cyber::braid {

enum class BraidStatus : uint8_t {
    Ok = 0,
    InvalidStrands,
    WordTooLong,
    InvalidGenerator,
    AlexanderStrandCapExceeded,
    PolynomialDegreeCapExceeded,
    CoefficientOverflow,
    DecompositionFailed,
    Malformed,
};

const char* to_string(BraidStatus status) noexcept;

inline constexpr int kMinStrands = 2;
inline constexpr int kMaxStrands = 6;           /* Garside normal form cap */
inline constexpr int kMaxAlexanderStrands = 5;  /* Burau/Alexander cap */
inline constexpr size_t kMaxWordLength = 1024;
inline constexpr int kMaxPolynomialDegree = 256;
inline constexpr size_t kFingerprintBytes = 32;

struct BraidWord {
    int n = 0;
    std::vector<int8_t> gens; /* nonzero, |g| in 1..n-1; sign is orientation */
    BraidStatus status = BraidStatus::Ok;
};

BraidStatus validate_word(const BraidWord& word) noexcept;

struct LaurentPoly {
    std::map<int, int64_t> coeff; /* exponent -> nonzero coefficient */

    bool empty() const noexcept { return coeff.empty(); }
    int min_degree() const noexcept { return coeff.empty() ? 0 : coeff.begin()->first; }
    int max_degree() const noexcept { return coeff.empty() ? 0 : coeff.rbegin()->first; }
};

struct BraidNormalForm {
    BraidStatus status = BraidStatus::Ok;
    int strands = 0;
    int delta_power = 0; /* power of the Garside half-twist Delta */
    std::vector<std::vector<uint8_t>> factors; /* simple-element permutations */

    bool valid() const noexcept { return status == BraidStatus::Ok; }
    std::vector<uint8_t> canonical_bytes() const;
};

BraidNormalForm garside_normal_form(const BraidWord& word);

struct AlexanderResult {
    BraidStatus status = BraidStatus::Ok;
    /* Normalized up to +/- t^k: nonempty polys have min degree 0 and positive
     * lowest-degree coefficient. A zero polynomial is valid (empty map). */
    LaurentPoly polynomial;

    bool valid() const noexcept { return status == BraidStatus::Ok; }
    std::vector<uint8_t> canonical_bytes() const;
};

AlexanderResult alexander_polynomial(const BraidWord& word);

struct BraidFingerprint {
    BraidStatus status = BraidStatus::Ok;
    std::array<uint8_t, kFingerprintBytes> bytes{};
    std::array<uint8_t, kFingerprintBytes> normal_form_digest{};
    std::array<uint8_t, kFingerprintBytes> alexander_digest{};
    int strands = 0;
    int delta_power = 0;
    size_t factor_count = 0;
    int alexander_degree = -1; /* -1 when the Alexander polynomial is zero */

    bool valid() const noexcept { return status == BraidStatus::Ok; }
    bool operator==(const BraidFingerprint&) const noexcept = default;
};

BraidFingerprint braid_fingerprint(const BraidWord& word);

/* Deterministic equality of braid elements via the Garside normal form. */
bool braids_equal(const BraidWord& a, const BraidWord& b) noexcept;

std::array<uint8_t, kFingerprintBytes> sha256_bytes(const uint8_t* data, size_t len) noexcept;

} // namespace cyber::braid
