// Plan 30 lane PARITY-GRAVEYARD: invariants for the compiled `parity_only`
// graveyard (include/cyber/parity_graveyard.hpp).
//
// Header-only: no library symbol is needed. Build without the shared build/:
//   g++ -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_parity_graveyard.cpp
//       -o /tmp/opencode/pgy/test_parity_graveyard
//   /tmp/opencode/pgy/test_parity_graveyard
//
// What is checked:
//   1. every seeded entry names itself, cites evidence, has a real kill line
//      and actually lost (measured < kill line),
//   2. is_retired() is true for every seeded id and false for known WINs
//      (contiguous-u32-slack-zero, avx2-popcount),
//   3. no duplicate ids and a deterministic (id-sorted) array,
//   4. the size bound is static_assert-friendly,
//   5. the O(1) constexpr hash lookup is consistent with the array and can be
//      evaluated in a constant expression,
//   6. negative controls: a copy with an entry whose measured >= kill line, a
//      duplicate id, or an empty evidence path is rejected by
//      validate_graveyard() with the offending id.

#include "cyber/parity_graveyard.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <string_view>

namespace {

using cyber::parity::find_entry;
using cyber::parity::is_retired;
using cyber::parity::kMaxRetiredMechanisms;
using cyber::parity::kRetiredMechanisms;
using cyber::parity::RetiredMechanism;
using cyber::parity::validate_graveyard;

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

/* Compile-time lookup: the registry is usable in a constant expression, which
 * is what lets the optimizer consult it before generating code.
 *
 * NODATA under sanitizers: GCC 13 with -fsanitize=undefined refuses to
 * constant-evaluate the pointer comparison of the O(1) probe on a hit
 * ("... != 0) is not a constant expression" at parity_graveyard.hpp:193/201).
 * -fsanitize=address alone and the TSan lane accept it, so this is a
 * sanitizer/constexpr interaction, not a registry defect: the asserts hold in
 * an uninstrumented build, and test_lookup() checks every seeded id, every
 * verified WIN and every miss at runtime in all builds. GCC predefines
 * __SANITIZE_ADDRESS__/__SANITIZE_THREAD__ (the two lanes are address,undefined
 * and thread); a pure-UBSan build has no predefined macro and can opt in with
 * -DCYBER_PG_SKIP_CONSTEXPR_ASSERT. */
#if defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
      __has_feature(undefined_behavior_sanitizer)
#    define CYBER_PG_SANITIZED 1
#  endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || \
    defined(CYBER_PG_SKIP_CONSTEXPR_ASSERT)
#  define CYBER_PG_SANITIZED 1
#endif
#ifndef CYBER_PG_SANITIZED
static_assert(is_retired("hdc-prefilter-hnsw"));
static_assert(is_retired("parallel-kahn-toposort"));
static_assert(!is_retired("avx2-popcount"));
static_assert(!is_retired("contiguous-u32-slack-zero"));
static_assert(!is_retired(""));
#endif
static_assert(kRetiredMechanisms.size() <= kMaxRetiredMechanisms);

void test_entries_are_well_formed() {
    for (const RetiredMechanism& e : kRetiredMechanisms) {
        const std::string id(e.id);
        check(!e.id.empty(), "entry has an empty id");
        check(!e.description.empty(), id + ": empty description");
        check(!e.unit.empty(), id + ": empty unit");
        check(!e.evidence_path.empty(), id + ": empty evidence path");
        check(!e.retire_reason.empty(), id + ": empty retire reason");
        check(e.control_value > 0.0, id + ": non-positive control value");
        check(e.kill_line > 0.0, id + ": non-positive kill line");
        check(e.measured_value < e.kill_line,
              id + ": measured value is not below its kill line (a graveyard may not hold a win)");
        check(e.measured_value == e.measured_value, id + ": measured value is NaN");
        check(e.kill_line == e.kill_line, id + ": kill line is NaN");
    }
    std::printf("  %zu seeded retired mechanisms, all below their kill lines\n",
                kRetiredMechanisms.size());
}

void test_lookup() {
    for (const RetiredMechanism& e : kRetiredMechanisms) {
        const std::string id(e.id);
        check(is_retired(e.id), id + ": is_retired() is false for a seeded id");
        const RetiredMechanism* found = find_entry(e.id);
        check(found != nullptr, id + ": find_entry() returned nullptr for a seeded id");
        check(found == &e, id + ": find_entry() did not return the registry entry itself");
        check(found != nullptr && found->id == e.id, id + ": find_entry() id mismatch");
        /* Determinism: repeated lookups return the same entry. */
        check(find_entry(e.id) == found, id + ": lookup is not deterministic");
    }

    /* Known WINs (Plan 30 §2.3 VERIFIED WIN rows) must never be in the
     * graveyard: the graveyard is a prior for ideation, not a blanket ban. */
    for (const std::string_view win :
         {std::string_view{"contiguous-u32-slack-zero"}, std::string_view{"avx2-popcount"},
          std::string_view{"tree-sitter-parallel-parse"}}) {
        check(!is_retired(win), std::string(win) + ": a verified WIN is retired");
        check(find_entry(win) == nullptr, std::string(win) + ": a verified WIN has an entry");
    }

    /* Misses, including a near-collision prefix and the empty id. */
    for (const std::string_view miss :
         {std::string_view{""}, std::string_view{"hdc-prefilter"}, std::string_view{"hdc-prefilter-hnsw2"},
          std::string_view{"parallel-kahn"}, std::string_view{"avx2-gather-csr-highway"}}) {
        check(!is_retired(miss), "unexpected hit for non-seeded id '" + std::string(miss) + "'");
    }
}

void test_unique_and_ordered() {
    for (std::size_t i = 0; i < kRetiredMechanisms.size(); ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            check(kRetiredMechanisms[i].id != kRetiredMechanisms[j].id,
                  "duplicate id: " + std::string(kRetiredMechanisms[i].id));
        }
    }
    /* Deterministic and documented order: strictly increasing by id. */
    const bool sorted = std::is_sorted(
        kRetiredMechanisms.begin(), kRetiredMechanisms.end(),
        [](const RetiredMechanism& a, const RetiredMechanism& b) { return a.id < b.id; });
    check(sorted, "the registry is not sorted by id");
}

void test_validation() {
    /* The compiled registry validates cleanly. */
    check(validate_graveyard().empty(), "validate_graveyard() rejected the compiled registry");

    constexpr std::size_t n = kRetiredMechanisms.size();

    {
        /* Negative control 1: measured >= kill line is rejected. */
        std::array<RetiredMechanism, n + 1> bad{};
        std::copy(kRetiredMechanisms.begin(), kRetiredMechanisms.end(), bad.begin());
        bad[n] = RetiredMechanism{"negative-control-kill-line", "measured >= kill line", 1.20, 1.0,
                                  1.15, "speedup-x", "tests/test_parity_graveyard.cpp",
                                  "must be rejected"};
        const std::string_view offending = validate_graveyard(bad);
        check(offending == "negative-control-kill-line",
              "kill-line breach was not rejected with its id (got '" + std::string(offending) + "')");
    }
    {
        /* Negative control 2: equal to the kill line is rejected too. */
        std::array<RetiredMechanism, n + 1> bad{};
        std::copy(kRetiredMechanisms.begin(), kRetiredMechanisms.end(), bad.begin());
        bad[n] = RetiredMechanism{"negative-control-equal", "measured == kill line", 1.0, 1.0, 1.0,
                                  "speedup-x", "tests/test_parity_graveyard.cpp",
                                  "must be rejected"};
        check(validate_graveyard(bad) == "negative-control-equal",
              "measured == kill line was not rejected");
    }
    {
        /* Negative control 3: duplicate id is rejected. */
        std::array<RetiredMechanism, n + 1> bad{};
        std::copy(kRetiredMechanisms.begin(), kRetiredMechanisms.end(), bad.begin());
        bad[n] = kRetiredMechanisms[0];
        check(validate_graveyard(bad) == kRetiredMechanisms[0].id,
              "duplicate id was not rejected");
    }
    {
        /* Negative control 4: missing evidence is rejected. */
        std::array<RetiredMechanism, n + 1> bad{};
        std::copy(kRetiredMechanisms.begin(), kRetiredMechanisms.end(), bad.begin());
        bad[n] = RetiredMechanism{"negative-control-no-evidence", "no source", 0.5, 1.0, 1.0,
                                  "speedup-x", "", "must be rejected"};
        check(validate_graveyard(bad) == "negative-control-no-evidence",
              "entry without evidence was not rejected");
    }
    {
        /* Positive control: a valid appended entry is accepted. */
        std::array<RetiredMechanism, n + 1> good{};
        std::copy(kRetiredMechanisms.begin(), kRetiredMechanisms.end(), good.begin());
        good[n] = RetiredMechanism{"positive-control", "a documented loss", 0.5, 1.0, 1.15,
                                   "speedup-x", "tests/test_parity_graveyard.cpp",
                                   "control"};
        check(validate_graveyard(good).empty(), "a valid entry was rejected");
    }
}

} // namespace

int main() {
    std::printf("=== test_parity_graveyard (Plan 30 PARITY-GRAVEYARD) ===\n");
    std::printf("  registry: %zu entries, cap %zu, O(1) constexpr FNV-1a lookup\n",
                kRetiredMechanisms.size(), kMaxRetiredMechanisms);

    test_entries_are_well_formed();
    test_lookup();
    test_unique_and_ordered();
    test_validation();

    std::printf("=== test_parity_graveyard summary: %d passed, %d failed ===\n", g_passed,
                g_failed);
    return g_failed == 0 ? 0 : 1;
}
