/* Plan 30 P8 / REQ-30-27: RelationAlgebra139 composition consistency.
 *
 * Lane W2-GNN owns this file. It is registered in TEST_BINS (Makefile) and
 * CMakeLists.txt, so it runs in `make test`.
 */
#include "cyber/cognitive.hpp"
#include "cyber/reason/relation_vocab.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <random>
#include <set>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                                     \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " -> " << (msg) << "\n"; \
            ++g_failed;                                                                      \
            return false;                                                                    \
        }                                                                                    \
    } while (0)

using cyber::cognitive::Bitboard139;
using cyber::cognitive::RelationAlgebra139;
using cyber::cognitive::kNumRelations;
using cyber::kg::RelationFamily;

Bitboard139 singleton(uint16_t r) {
    Bitboard139 b{};
    b.set(r);
    return b;
}

/* Independent statement of the documented algebra: identity is a two-sided
 * unit, everything else composes to the family of the left operand. */
Bitboard139 expected_compose(const RelationAlgebra139& alg, uint16_t a, uint16_t b) {
    Bitboard139 out{};
    const bool ida = alg.meta(a).family == RelationFamily::Identity;
    const bool idb = alg.meta(b).family == RelationFamily::Identity;
    if (ida && idb) {
        for (uint16_t r = 0; r < kNumRelations; ++r) {
            if (alg.meta(r).family == RelationFamily::Identity) out.set(r);
        }
        return out;
    }
    if (ida) {
        out.set(b);
        return out;
    }
    if (idb) {
        out.set(a);
        return out;
    }
    for (uint16_t r = 0; r < kNumRelations; ++r) {
        if (alg.meta(r).family == alg.meta(a).family) out.set(r);
    }
    return out;
}

bool test_known_pairs() {
    RelationAlgebra139 alg;
    const auto id = *alg.find_relation("equivalent_to");
    const auto dep = *alg.find_relation("depends_on");
    const auto inc = *alg.find_relation("includes");
    const auto cal = *alg.find_relation("calls");
    const auto cau = *alg.find_relation("causes");
    const auto ste = *alg.find_relation("steers");
    const auto rat = *alg.find_relation("ratchets");
    const auto par = *alg.find_relation("part_of");

    const std::array<std::pair<uint16_t, uint16_t>, 12> pairs = {{
        {id, cal}, {cal, id}, {id, id}, {dep, inc}, {dep, cal}, {cau, cal},
        {ste, cau}, {rat, dep}, {par, dep}, {cal, cau}, {cau, cau}, {ste, rat},
    }};

    uint32_t checked = 0;
    for (const auto& [a, b] : pairs) {
        const Bitboard139 got = alg.compose_pair(a, b);
        const Bitboard139 want = expected_compose(alg, a, b);
        CHECK(got == want, std::string("composition mismatch for ") + alg.meta(a).name + " o " +
                               alg.meta(b).name);
        CHECK(!got.empty(), "composition must never be empty");
        ++checked;
    }
    // The two deductions the rest of the cognitive plane relies on.
    CHECK(alg.compose_pair(dep, cal).test(dep), "depends_on o calls must retain depends_on");
    CHECK(alg.compose_pair(ste, cau).test(ste), "steers o causes must retain steers");
    std::cout << "RelationAlgebra139: " << checked << " known pairs match the hand-computed relation\n";
    return true;
}

bool test_full_table_well_formed() {
    RelationAlgebra139 alg;
    uint32_t empty_entries = 0;
    uint32_t out_of_range = 0;
    for (uint16_t a = 0; a < kNumRelations; ++a) {
        for (uint16_t b = 0; b < kNumRelations; ++b) {
            const Bitboard139 r = alg.compose_pair(a, b);
            if (r.empty()) ++empty_entries;
            for (uint16_t bit = 0; bit < 192; ++bit) {
                if (r.test(static_cast<uint16_t>(bit)) && bit >= kNumRelations) ++out_of_range;
            }
        }
    }
    CHECK(empty_entries == 0, "the full 139x139 table must have no empty entry");
    CHECK(out_of_range == 0, "table set a bit outside the 139 relations");
    std::cout << "RelationAlgebra139: 139x139 = " << (kNumRelations * kNumRelations)
              << " entries, " << empty_entries << " empty, " << out_of_range << " out-of-range\n";
    return true;
}

bool test_associativity_spot_check() {
    RelationAlgebra139 alg;
    std::mt19937 rng(0xA55u);
    uint64_t checked = 0;
    for (int it = 0; it < 5000; ++it) {
        const uint16_t a = static_cast<uint16_t>(rng() % kNumRelations);
        const uint16_t b = static_cast<uint16_t>(rng() % kNumRelations);
        const uint16_t c = static_cast<uint16_t>(rng() % kNumRelations);
        const Bitboard139 lhs = alg.compose_sets(alg.compose_sets(singleton(a), singleton(b)), singleton(c));
        const Bitboard139 rhs = alg.compose_sets(singleton(a), alg.compose_sets(singleton(b), singleton(c)));
        CHECK(lhs == rhs, "associativity failed");
        ++checked;
    }
    return true;
}

bool test_identity_and_set_consistency() {
    RelationAlgebra139 alg;
    uint32_t identities = 0;
    uint64_t identity_checks = 0;
    for (uint16_t r = 0; r < kNumRelations; ++r) {
        if (alg.meta(r).family != RelationFamily::Identity) continue;
        ++identities;
        for (uint16_t s = 0; s < kNumRelations; ++s) {
            CHECK(alg.compose_pair(r, s).test(s), "left identity lost its operand");
            CHECK(alg.compose_pair(s, r).test(s), "right identity lost its operand");
            ++identity_checks;
        }
    }
    CHECK(identities > 0, "no identity-family relation exists");

    std::mt19937 rng(0xBEEFu);
    for (int it = 0; it < 500; ++it) {
        Bitboard139 a{}, b{};
        for (int k = 0; k < 6; ++k) {
            a.set(static_cast<uint16_t>(rng() % kNumRelations));
            b.set(static_cast<uint16_t>(rng() % kNumRelations));
        }
        Bitboard139 reference{};
        for (uint16_t r = 0; r < kNumRelations; ++r) {
            if (!a.test(r)) continue;
            for (uint16_t s = 0; s < kNumRelations; ++s) {
                if (b.test(s)) reference = reference | alg.compose_pair(r, s);
            }
        }
        CHECK(alg.compose_sets(a, b) == reference, "compose_sets disagrees with the pair table");
    }
    std::cout << "RelationAlgebra139: " << identities << " identity relations, " << identity_checks
              << " identity-law checks, 500 set-consistency checks\n";
    return true;
}

bool test_reason_family_vocabulary() {
    using cyber::reason::Family;
    namespace reason = cyber::reason;

    /* Three different taxonomies exist and must not be confused:
     *   - reason::Family:       40 named families (+ kNone = 41 enumerators),
     *                           over 129 relations (Plan 04 section 3);
     *   - kg::RelationFamily:   15 lowercase families (incl. hpc_control),
     *                           used by the 139-entry RelationAlgebra139;
     *   - Plan 04 section 2's 15 "canonical lowercase families" describe the
     *     KG edge taxonomy, not the reason vocabulary.
     * This test pins the code's actual counts and names. */
    CHECK(reason::kRelationCount == 129, "the reason vocabulary is 129 relations");
    CHECK(reason::kNamedFamilyCount == 40, "the reason vocabulary names 40 families");
    CHECK(static_cast<std::size_t>(Family::kFamilyCount) == 41,
          "the family enum has 41 values counting kNone");
    CHECK(kNumRelations == 139, "RelationAlgebra139 is 139 relations");
    CHECK(static_cast<std::size_t>(RelationFamily::Count) == 15,
          "the KG relation taxonomy has 15 families");

    std::set<std::string> names;
    for (std::size_t i = 0; i < static_cast<std::size_t>(Family::kFamilyCount); ++i) {
        const char* name = reason::family_name(static_cast<Family>(i));
        CHECK(name != nullptr && *name != '\0', "every family value has a name");
        CHECK(std::string(name) != "unknown", "every family value is named");
        names.insert(name);
    }
    CHECK(names.size() == 41, "family names are unique");
    CHECK(names.count("none") == 1, "the kNone sentinel is named");
    CHECK(names.count("causal") == 1, "the causal family is named");
    CHECK(names.count("narrative") == 1, "the narrative family is named");
    CHECK(names.count("persistence") == 1, "the persistence family is named");
    CHECK(names.count("case_adaptation") == 1, "the case-adaptation family is named");
    CHECK(names.count("hpc_control") == 0,
          "hpc_control belongs to the 139 algebra, not the 129 vocabulary");
    CHECK(reason::family_name(Family::kFamilyCount) != nullptr &&
              std::string(reason::family_name(Family::kFamilyCount)) == "unknown",
          "the terminator is not a named family");

    /* Every relation id has a spec in range, and only the sentinel is kNone. */
    CHECK(reason::relation_count() == 129, "relation_count covers all 129 ids");
    std::array<std::size_t, static_cast<std::size_t>(Family::kFamilyCount)> census{};
    for (std::size_t i = 0; i < reason::kRelationCount; ++i) {
        const reason::RelationSpec* spec = reason::relation_spec_at(i);
        CHECK(spec != nullptr, "every relation id has a spec");
        if (spec == nullptr) continue;
        CHECK(static_cast<std::size_t>(spec->family) <
                  static_cast<std::size_t>(Family::kFamilyCount),
              "every spec family is in range");
        if (i != 0) CHECK(spec->family != Family::kNone, "only the sentinel is kNone");
        census[static_cast<std::size_t>(spec->family)] += 1;
    }
    for (std::size_t f = 1; f < static_cast<std::size_t>(Family::kFamilyCount); ++f) {
        CHECK(census[f] > 0, "every named family owns at least one relation");
    }
    CHECK(census[0] == 1, "the kNone family is exactly the sentinel");
    CHECK(reason::relation_spec(reason::Id::kAdaptsCaseFor) != nullptr,
          "the last relation id is populated");
    CHECK(reason::relation_vocabulary_valid(), "the shipped table validates");
    const char* why = nullptr;
    CHECK(reason::validate_relation_specs(reason::relation_spec_at(0),
                                          reason::kRelationCount, &why),
          "the shipped table validates through the public validator");
    CHECK(std::string(why) == "ok", "a passing validation reports ok");
    CHECK(reason::vocab_digest_u64() != 0, "the vocabulary digest is populated");
    CHECK(reason::vocab_digest_u64() == reason::vocab_digest_u64(),
          "the vocabulary digest is deterministic");

    std::cout << "reason vocabulary: " << reason::kRelationCount << " relations, "
              << reason::kNamedFamilyCount << " named families (+none = "
              << static_cast<std::size_t>(Family::kFamilyCount) << "), "
              << names.size() << " unique names\n";
    return true;
}

} // namespace

int main() {
    auto run = [](const char* name, auto fn) {
        if (fn()) {
            std::cout << "[PASS] " << name << "\n";
        } else {
            std::cerr << "[FAIL] " << name << "\n";
        }
    };
    run("known_pairs", test_known_pairs);
    run("full_table_well_formed", test_full_table_well_formed);
    run("associativity_spot_check", test_associativity_spot_check);
    run("identity_and_set_consistency", test_identity_and_set_consistency);
    run("reason_family_vocabulary", test_reason_family_vocabulary);
    return g_failed == 0 ? 0 : 1;
}
