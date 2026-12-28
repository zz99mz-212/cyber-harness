#include "cyber/braid_invariant.hpp"

#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    uint64_t below(uint64_t n) noexcept { return next_u64() % n; }
};

cyber::braid::BraidWord make_word(int n, std::initializer_list<int> gens) {
    cyber::braid::BraidWord w;
    w.n = n;
    for (int g : gens) w.gens.push_back(static_cast<int8_t>(g));
    return w;
}

std::string hex(const std::array<uint8_t, 32>& bytes) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

bool same_laurent(const cyber::braid::AlexanderResult& a,
                  const cyber::braid::AlexanderResult& b) {
    return a.valid() && b.valid() && a.polynomial.coeff == b.polynomial.coeff;
}

void test_sha256_vectors() {
    using cyber::braid::sha256_bytes;
    const uint8_t abc[3] = {'a', 'b', 'c'};
    const auto empty = sha256_bytes(nullptr, 0);
    const auto vec = sha256_bytes(abc, 3);
    check(hex(empty) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 empty vector mismatch");
    check(hex(vec) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 abc vector mismatch");
    unsigned char ref[32];
    SHA256(abc, 3, ref);
    check(std::memcmp(ref, vec.data(), 32) == 0, "SHA-256 disagrees with OpenSSL");
}

void test_malformed_guards() {
    using namespace cyber::braid;
    BraidWord w;
    w.n = 1;
    check(validate_word(w) == BraidStatus::InvalidStrands, "n=1 invalid strands");
    w.n = kMaxStrands + 1;
    check(validate_word(w) == BraidStatus::InvalidStrands, "n>cap invalid strands");
    w.n = 3;
    w.gens = {0};
    check(validate_word(w) == BraidStatus::InvalidGenerator, "zero generator invalid");
    w.gens = {3};
    check(validate_word(w) == BraidStatus::InvalidGenerator, "|g|>=n invalid");
    w.gens = {-3};
    check(validate_word(w) == BraidStatus::InvalidGenerator, "negative |g|>=n invalid");
    w.gens.assign(kMaxWordLength + 1, 1);
    check(validate_word(w) == BraidStatus::WordTooLong, "over-length word invalid");
    check(garside_normal_form(w).status == BraidStatus::WordTooLong,
          "normal form must propagate WordTooLong");
    check(!braid_fingerprint(w).valid(), "fingerprint must fail closed on bad word");

    BraidWord malformed = make_word(3, {1, 2});
    malformed.status = BraidStatus::Malformed;
    check(validate_word(malformed) == BraidStatus::Malformed,
          "explicit malformed status not propagated");
    check(!alexander_polynomial(malformed).valid(), "alexander fails closed on malformed");

    BraidWord n6 = make_word(6, {1, 2});
    check(validate_word(n6) == BraidStatus::Ok, "n=6 word is valid for normal form");
    check(garside_normal_form(n6).valid(), "n=6 normal form valid");
    check(alexander_polynomial(n6).status == BraidStatus::AlexanderStrandCapExceeded,
          "n=6 must hit Alexander strand cap");
    check(braid_fingerprint(n6).status == BraidStatus::AlexanderStrandCapExceeded,
          "fingerprint fails closed above Alexander strand cap");

    BraidWord long_one = make_word(3, {});
    long_one.gens.assign(300, 1);
    check(validate_word(long_one) == BraidStatus::Ok, "300-letter word under length cap");
    check(alexander_polynomial(long_one).status == BraidStatus::PolynomialDegreeCapExceeded,
          "degree cap must fire on long generator run");
}

void test_normal_form_relations() {
    using namespace cyber::braid;
    const BraidWord braid_a = make_word(3, {1, 2, 1});
    const BraidWord braid_b = make_word(3, {2, 1, 2});
    check(braids_equal(braid_a, braid_b), "braid relation s1s2s1 = s2s1s2");
    check(braids_equal(make_word(4, {1, 3}), make_word(4, {3, 1})),
          "commutation s1s3 = s3s1");
    check(!braids_equal(make_word(3, {1, 2}), make_word(3, {2, 1})),
          "s1s2 != s2s1 in B3");

    check(braids_equal(make_word(3, {1, -1}), make_word(3, {})),
          "s1 s1^-1 must reduce to identity");
    check(braids_equal(make_word(4, {1, 2, -2, 3}), make_word(4, {1, 3})),
          "inverse pair insertion must preserve braid element");
    check(braids_equal(make_word(3, {1, 2, 1, -1}), make_word(3, {2, 1, 2, -1})),
          "braid relation with inverse context");

    const BraidNormalForm nf_a = garside_normal_form(braid_a);
    const BraidNormalForm nf_b = garside_normal_form(braid_b);
    check(nf_a.valid() && nf_b.valid(), "normal forms valid");
    check(nf_a.canonical_bytes() == nf_b.canonical_bytes(),
          "equal braids must serialize identically");
    check(garside_normal_form(make_word(3, {1, 2, 1})).delta_power == 1,
          "B3 Delta should be one Delta power");
    check(garside_normal_form(make_word(3, {1, 2, 1, 2, 1, 2})).delta_power == 2,
          "B3 full twist (s1s2)^3 should be Delta^2");
    check(garside_normal_form(make_word(3, {})).factors.empty(),
          "identity has no simple factors");

    /* Deterministic random relation sweep. */
    Rng rng{0xB4A1DULL};
    for (int it = 0; it < 300; ++it) {
        const int n = 3 + static_cast<int>(rng.below(3)); /* 3..5 */
        const size_t len = 4 + static_cast<size_t>(rng.below(10));
        std::vector<int8_t> gens;
        for (size_t i = 0; i < len; ++i) {
            const int idx = 1 + static_cast<int>(rng.below(static_cast<uint64_t>(n - 1)));
            const int sign = (rng.next_u64() & 1u) ? 1 : -1;
            gens.push_back(static_cast<int8_t>(sign * idx));
        }
        BraidWord w;
        w.n = n;
        w.gens = gens;
        const size_t pos = static_cast<size_t>(rng.below(len));
        const int8_t g = gens[pos];
        BraidWord w2 = w;
        w2.gens.insert(w2.gens.begin() + static_cast<std::ptrdiff_t>(pos),
                       static_cast<int8_t>(-g));
        w2.gens.insert(w2.gens.begin() + static_cast<std::ptrdiff_t>(pos), g);
        check(braids_equal(w, w2), "random inverse pair insertion must preserve element");
        if ((rng.next_u64() & 1u) && n >= 3) {
            const int i = 1 + static_cast<int>(rng.below(static_cast<uint64_t>(n - 2)));
            BraidWord ra = w;
            BraidWord rb = w;
            ra.gens = {static_cast<int8_t>(i), static_cast<int8_t>(i + 1),
                       static_cast<int8_t>(i)};
            rb.gens = {static_cast<int8_t>(i + 1), static_cast<int8_t>(i),
                       static_cast<int8_t>(i + 1)};
            check(braids_equal(ra, rb), "random braid relation check");
            if (n >= 4) {
                const int j = 1 + static_cast<int>(rng.below(static_cast<uint64_t>(n - 2)));
                /* Commutation with arbitrary context: s_j and s_{j+2}. */
                if (j + 2 <= n - 1) {
                    BraidWord ca;
                    BraidWord cb;
                    ca.n = n;
                    cb.n = n;
                    ca.gens = w.gens;
                    cb.gens = w.gens;
                    std::vector<int8_t> suffix;
                    for (size_t k = 0; k < 3; ++k) {
                        const int idx = 1 + static_cast<int>(rng.below(static_cast<uint64_t>(n - 1)));
                        const int sign = (rng.next_u64() & 1u) ? 1 : -1;
                        suffix.push_back(static_cast<int8_t>(sign * idx));
                    }
                    const int s1 = (rng.next_u64() & 1u) ? 1 : -1;
                    const int s2 = (rng.next_u64() & 1u) ? 1 : -1;
                    ca.gens.push_back(static_cast<int8_t>(s1 * j));
                    ca.gens.push_back(static_cast<int8_t>(s2 * (j + 2)));
                    ca.gens.insert(ca.gens.end(), suffix.begin(), suffix.end());
                    cb.gens.push_back(static_cast<int8_t>(s2 * (j + 2)));
                    cb.gens.push_back(static_cast<int8_t>(s1 * j));
                    cb.gens.insert(cb.gens.end(), suffix.begin(), suffix.end());
                    check(braids_equal(ca, cb),
                          "random commutation with context check");
                }
            }
        }
    }
}

void test_alexander() {
    using namespace cyber::braid;
    AlexanderResult trefoil = alexander_polynomial(make_word(3, {1, 2, 1, 2}));
    check(trefoil.valid(), "trefoil Alexander computed");
    check(trefoil.polynomial.coeff.size() == 3,
          "trefoil Alexander should have 3 nonzero terms");
    check(trefoil.polynomial.coeff.at(0) == 1 && trefoil.polynomial.coeff.at(1) == -1 &&
              trefoil.polynomial.coeff.at(2) == 1,
          "trefoil Alexander should be 1 - t + t^2 up to unit");
    AlexanderResult unknot = alexander_polynomial(make_word(4, {1, 2, 3}));
    check(unknot.valid(), "unknot Alexander computed");
    check(unknot.polynomial.coeff.size() == 1 && unknot.polynomial.coeff.at(0) == 1,
          "B4 s1s2s3 closure should have Alexander 1");
    AlexanderResult unlink = alexander_polynomial(make_word(3, {1}));
    check(unlink.valid() && unlink.polynomial.empty(),
          "2-component unlink closure should have zero Alexander polynomial");

    check(same_laurent(alexander_polynomial(make_word(3, {1, 2, 1})),
                       alexander_polynomial(make_word(3, {2, 1, 2}))),
          "Alexander invariant under braid relation");
    check(same_laurent(alexander_polynomial(make_word(4, {1, 3})),
                       alexander_polynomial(make_word(4, {3, 1}))),
          "Alexander invariant under commutation");
    for (int g : {-3, -2, -1, 1, 2, 3}) {
        BraidWord w = make_word(4, {2, 1, -3, 2});
        BraidWord w2 = w;
        w2.gens.push_back(static_cast<int8_t>(g));
        w2.gens.push_back(static_cast<int8_t>(-g));
        check(same_laurent(alexander_polynomial(w), alexander_polynomial(w2)),
              "Alexander invariant under inverse pair insertion");
    }
    BraidWord bad = make_word(3, {1, 3});
    check(alexander_polynomial(bad).status == BraidStatus::InvalidGenerator,
          "Alexander fails closed on invalid generator");
}

void test_fingerprint() {
    using namespace cyber::braid;
    const BraidWord a = make_word(3, {1, 2, 1, -2, 1});
    const BraidFingerprint fa = braid_fingerprint(a);
    const BraidFingerprint fa2 = braid_fingerprint(a);
    check(fa.valid(), "fingerprint valid");
    check(fa == fa2, "fingerprint deterministic");
    check(fa.bytes.size() == kFingerprintBytes, "fingerprint is 32 bytes");
    const BraidFingerprint braid_rel =
        braid_fingerprint(make_word(3, {2, 1, 2, -2, 1}));
    check(braid_rel.valid(), "relation-equivalent fingerprint valid");
    /* s1s2s1 = s2s1s2, so with the same suffix the braids are equal. */
    check(fa.bytes == braid_rel.bytes, "braid-equivalent words must share fingerprint");

    BraidWord tampered = a;
    tampered.gens[4] = static_cast<int8_t>(-tampered.gens[4]);
    check(braid_fingerprint(tampered).bytes != fa.bytes,
          "sign flip must change fingerprint");
    BraidWord swapped = a;
    std::swap(swapped.gens[1], swapped.gens[3]);
    check(braid_fingerprint(swapped).bytes != fa.bytes,
          "reorder must change fingerprint on non-commuting word");
    BraidWord inserted = a;
    inserted.gens.insert(inserted.gens.begin() + 2, 2);
    check(braid_fingerprint(inserted).bytes != fa.bytes,
          "insertion must change fingerprint");
    BraidWord deleted = a;
    deleted.gens.erase(deleted.gens.begin() + 2);
    check(braid_fingerprint(deleted).bytes != fa.bytes,
          "deletion must change fingerprint");

    BraidWord invalid = make_word(3, {1, 5});
    const BraidFingerprint fi = braid_fingerprint(invalid);
    check(!fi.valid() && fi.status == BraidStatus::InvalidGenerator,
          "invalid fingerprint fails closed");
}

std::array<uint8_t, 32> baseline_digest(const std::vector<int8_t>& gens) {
    std::vector<int8_t> sorted = gens;
    std::sort(sorted.begin(), sorted.end());
    std::vector<uint8_t> bytes;
    bytes.reserve(sorted.size() + sizeof(uint32_t));
    const uint32_t len = static_cast<uint32_t>(sorted.size());
    for (int i = 0; i < 4; ++i) bytes.push_back(static_cast<uint8_t>((len >> (8 * i)) & 0xFFu));
    for (int8_t g : sorted) bytes.push_back(static_cast<uint8_t>(g));
    std::array<uint8_t, 32> out{};
    SHA256(bytes.data(), bytes.size(), out.data());
    return out;
}

std::vector<int8_t> random_log(Rng& rng, int n, size_t len) {
    static const int8_t kGens3[4] = {1, -1, 2, -2};
    std::vector<int8_t> gens;
    gens.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        if (n == 3) {
            gens.push_back(kGens3[rng.below(4)]);
        } else {
            const int idx = 1 + static_cast<int>(rng.below(static_cast<uint64_t>(n - 1)));
            const int sign = (rng.next_u64() & 1u) ? 1 : -1;
            gens.push_back(static_cast<int8_t>(sign * idx));
        }
    }
    return gens;
}

void test_tamper_experiment() {
    using namespace cyber::braid;
    constexpr size_t kLogs = 10000;
    constexpr size_t kLen = 16;
    constexpr int kN = 4;
    Rng rng{0x7A11B4A1DULL};

    std::vector<BraidFingerprint> stored(kLogs);
    std::vector<std::array<uint8_t, 32>> baseline_stored(kLogs);
    std::vector<std::vector<int8_t>> logs(kLogs);

    for (size_t i = 0; i < kLogs; ++i) {
        std::vector<int8_t> gens;
        do {
            gens = random_log(rng, kN, kLen);
            const bool all_same = std::all_of(gens.begin(), gens.end(),
                                              [&](int8_t g) { return g == gens[0]; });
            if (!all_same) break;
        } while (true);
        logs[i] = gens;
        BraidWord w;
        w.n = kN;
        w.gens = gens;
        stored[i] = braid_fingerprint(w);
        if (!stored[i].valid()) {
            check(false, "tamper experiment produced invalid base fingerprint");
            return;
        }
        baseline_stored[i] = baseline_digest(gens);
    }

    /* FPR on untampered logs: recompute and compare to stored reference. */
    size_t false_alarms = 0;
    size_t base_false_alarms = 0;
    for (size_t i = 0; i < kLogs; ++i) {
        BraidWord w;
        w.n = kN;
        w.gens = logs[i];
        if (braid_fingerprint(w).bytes != stored[i].bytes) ++false_alarms;
        if (baseline_digest(logs[i]) != baseline_stored[i]) ++base_false_alarms;
    }

    /* Collision rate among distinct random logs (32-byte fingerprints). */
    std::vector<std::array<uint8_t, 32>> digests;
    digests.reserve(kLogs);
    for (const auto& fp : stored) digests.push_back(fp.bytes);
    std::sort(digests.begin(), digests.end());
    size_t collisions = 0;
    for (size_t i = 1; i < digests.size(); ++i) {
        if (digests[i] == digests[i - 1]) ++collisions;
    }

    size_t braid_detected[5] = {0, 0, 0, 0, 0};
    size_t base_detected[5] = {0, 0, 0, 0, 0};
    const char* names[5] = {"bit_flip", "swap", "insert", "delete", "truncate"};

    for (size_t i = 0; i < kLogs; ++i) {
        const std::vector<int8_t>& base = logs[i];
        for (int cls = 0; cls < 5; ++cls) {
            std::vector<int8_t> mut = base;
            switch (cls) {
                case 0: { /* bit flip: flip the sign bit of one generator */
                    const size_t p = static_cast<size_t>(rng.below(kLen));
                    mut[p] = static_cast<int8_t>(-mut[p]);
                    break;
                }
                case 1: { /* swap two positions holding different tokens */
                    for (int tries = 0; tries < 64; ++tries) {
                        const size_t a = static_cast<size_t>(rng.below(kLen));
                        const size_t b = static_cast<size_t>(rng.below(kLen));
                        if (a != b && mut[a] != mut[b]) {
                            std::swap(mut[a], mut[b]);
                            break;
                        }
                    }
                    break;
                }
                case 2: { /* insert */
                    const size_t p = static_cast<size_t>(rng.below(mut.size() + 1));
                    const int8_t g = random_log(rng, kN, 1)[0];
                    mut.insert(mut.begin() + static_cast<std::ptrdiff_t>(p), g);
                    break;
                }
                case 3: { /* delete */
                    const size_t p = static_cast<size_t>(rng.below(mut.size()));
                    mut.erase(mut.begin() + static_cast<std::ptrdiff_t>(p));
                    break;
                }
                default: { /* truncate the trailing event */
                    mut.pop_back();
                    break;
                }
            }
            BraidWord mw;
            mw.n = kN;
            mw.gens = mut;
            const BraidFingerprint mf = braid_fingerprint(mw);
            if (!mf.valid() || mf.bytes != stored[i].bytes) ++braid_detected[cls];
            if (baseline_digest(mut) != baseline_stored[i]) ++base_detected[cls];
        }
    }

    size_t braid_total = 0, base_total = 0;
    for (int cls = 0; cls < 5; ++cls) {
        braid_total += braid_detected[cls];
        base_total += base_detected[cls];
    }
    const double fpr = static_cast<double>(false_alarms) / static_cast<double>(kLogs);
    const double base_fpr = static_cast<double>(base_false_alarms) / static_cast<double>(kLogs);
    const double braid_tpr = static_cast<double>(braid_total) / static_cast<double>(kLogs * 5);
    const double base_tpr = static_cast<double>(base_total) / static_cast<double>(kLogs * 5);

    std::printf("  [tamper] N=%zu length=%zu B_%d; FPR(untampered)=%.6f baseline_FPR=%.6f "
                "structural_same_invariant_rate=%.6f (braid-equivalent logs share fingerprint; "
                "not hash collisions)\n",
                kLogs, kLen, kN, fpr, base_fpr,
                static_cast<double>(collisions) / static_cast<double>(kLogs));
    for (int cls = 0; cls < 5; ++cls) {
        std::printf("    %-8s braid_TPR=%.6f sha256_sort_TPR=%.6f\n", names[cls],
                    static_cast<double>(braid_detected[cls]) / static_cast<double>(kLogs),
                    static_cast<double>(base_detected[cls]) / static_cast<double>(kLogs));
    }
    const bool ties = braid_tpr <= base_tpr + 1e-9;
    std::printf("  [tamper] overall braid_TPR=%.6f @ FPR=%.6f vs baseline_TPR=%.6f "
                "@ FPR=%.6f -> %s\n",
                braid_tpr, fpr, base_tpr, base_fpr,
                ties ? "TIE/RETIRE-CANDIDATE (honest: no win; baseline catches the same class)"
                     : (braid_tpr >= 0.95
                            ? "PASS bar (braid anchor beats sorted-hash baseline on swap/reorder)"
                            : "PARTIAL bar (<0.95 overall; no retire needed if swap class is the "
                              "only structural gap)"));

    check(fpr <= 0.01, "braid fingerprint FPR must be <= 1%");
    check(base_fpr <= 0.01, "baseline FPR sanity");
    check(braid_tpr >= 0.95, "braid fingerprint TPR must be >= 0.95 at FPR <= 1%");
    check(base_detected[1] <= kLogs / 100,
          "sorted-hash baseline is expected to miss swap/reorder mutations");
    check(braid_detected[0] >= static_cast<size_t>(0.95 * static_cast<double>(kLogs)),
          "braid bit_flip TPR >= 0.95");
    check(braid_detected[2] >= static_cast<size_t>(0.95 * static_cast<double>(kLogs)),
          "braid insert TPR >= 0.95");
    check(braid_detected[3] >= static_cast<size_t>(0.95 * static_cast<double>(kLogs)),
          "braid delete TPR >= 0.95");
    check(braid_detected[4] >= static_cast<size_t>(0.95 * static_cast<double>(kLogs)),
          "braid truncate TPR >= 0.95");
    check(braid_tpr > base_tpr,
          "braid fingerprint should beat sorted-hash baseline overall on this fixture");
}

} // namespace

int main() {
    test_sha256_vectors();
    test_malformed_guards();
    test_normal_form_relations();
    test_alexander();
    test_fingerprint();
    test_tamper_experiment();

    std::printf("=== test_braid_invariant summary: %d passed, %d failed ===\n", g_passed,
                g_failed);
    return g_failed == 0 ? 0 : 1;
}
