#pragma once

/*
 * Plan 31 Wave 8 lane L8.6 (L5): U32 Contract-to-CutWire Auto-Synthesizer,
 * the strength-aware `anti_slop` sieve and the 13-gram `anti_goodhart`
 * train/eval leakage detector.
 *
 *   U32      : `audit_req_to_cutwire_coverage()` scans `plans/` and
 *              `include/cyber/contracts.hpp` for `REQ-*` declarations and
 *              reports every requirement that is not registered in the
 *              compiled cut-wire authority.  `synthesize_cutwire_skeleton()`
 *              emits a deterministic draft (id, owner, red token, injection
 *              hook, generated test) for one uncovered requirement.
 *   CW_31_10 : a synthetic `REQ-31-99` with no `CutwireContract` entry is
 *              uncovered and blocks merge as `RED:uncovered-req:REQ-31-99`.
 *   CW_31_46 : `assert(true)`, `assert(1)` and clamped-before-assert
 *              (`std::min(cap, x) <= cap`, `std::clamp(x, lo, hi) <= hi`)
 *              are rejected as tautologies; a real predicate is STRONG.
 *
 * The classifier is structural-lexical (balanced delimiters, literals and
 * comments skipped, clamp data-flow tracked inside the source).  It does not
 * depend on a compiler AST in this lane, so it never claims AST precision it
 * does not have: a construct it cannot parse is left STRONG rather than being
 * silently promoted or rejected.
 *
 * This is the single new header of the lane; the implementations live in
 * src/metrology/cutwire_synth.cpp and src/metrology/anti_slop_sieve.cpp.
 */

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

/* ------------------------------------------------------------------ */
/* U32 · Contract-to-CutWire Auto-Synthesizer (CW_31_10)                */
/* ------------------------------------------------------------------ */

/* Deterministic draft for one uncovered requirement.  `injection_hook` is the
 * negative-control mutation that proves the cut-wire is two-sided: remove the
 * registration and the audit must go RED again. */
struct CutwireSpecDraft {
    std::string id;              // e.g. "CW_31_99"
    std::string owner_plane;     // "L5" (or a typed NODATA marker)
    std::string owner_file;      // exact implementation path
    std::string red_token;       // exact RED/NODATA token on breach
    std::string canonical_probe; // exact CLI/test command proving enforcement
    std::string injection_hook;  // negative control proving two-sidedness
    std::string generated_test_cpp;
};

/* Result of scanning `plans/` + `include/cyber/contracts.hpp`.
 *
 * A requirement is covered when its exact id appears in
 * `include/cyber/contracts.hpp` (the compiled registration authority) or in
 * any field of a registered `CutwireContract`.  Everything else is uncovered.
 * `uncovered_reqs` is sorted and de-duplicated; a non-empty vector blocks
 * merge.  `nodata` records typed absences (missing plans dir, unreadable
 * header, oversized file) so an empty scan is never mistaken for a clean one.
 */
struct CoverageAudit {
    uint32_t declared_reqs{0};
    uint32_t covered_by_cutwire{0};
    std::vector<std::string> uncovered_reqs; // Non-empty blocks merge!
    std::vector<std::string> nodata;

    bool blocks_merge() const noexcept { return !uncovered_reqs.empty(); }
    /* One `RED:uncovered-req:<id>` token per uncovered requirement. */
    std::vector<std::string> red_tokens() const;
};

/* Extracts de-duplicated, sorted `REQ-*` identifiers from free text.  The
 * scanner stops at a non-id character, so markdown backticks, table pipes and
 * trailing punctuation never leak into the id. */
std::vector<std::string> extract_req_ids(std::string_view text);

/* Extracts de-duplicated, sorted `CW_*` identifiers from free text. */
std::vector<std::string> extract_cutwire_ids(std::string_view text);

CoverageAudit audit_req_to_cutwire_coverage(const std::filesystem::path& repo_root);

CutwireSpecDraft synthesize_cutwire_skeleton(std::string_view req_id,
                                            std::string_view contract_header);

/* ------------------------------------------------------------------ */
/* CW_31_46 · strength-aware anti_slop sieve                            */
/* ------------------------------------------------------------------ */

enum class AssertStrength : uint8_t { Strong = 0, WeakGuard = 1, Tautology = 2 };

const char* assert_strength_name(AssertStrength strength) noexcept;

struct AntiSlopReport {
    uint32_t strong_asserts{0};
    uint32_t weak_guard_asserts{0};
    uint32_t tautology_asserts{0};
    bool pass{false};
    std::string verdict; // "PASS:anti-slop-clean" | "RED:tautology-or-clamped-assert" |
                         // "RED:zero-strong-asserts"
};

/* Classifies one assert expression:
 *   - TAUTOLOGY  : literal true/1, identical operands (`x == x`), a clamp whose
 *                  bound is asserted (`std::min(cap, x) <= cap`,
 *                  `std::max(floor, x) >= floor`, `std::clamp(x, lo, hi) <= hi`)
 *                  or a short-circuit constant (`cond || true`);
 *   - WEAK_GUARD : only a non-null / has-value existence check;
 *   - STRONG     : anything else. */
AssertStrength classify_assert_expression(std::string_view expr);

/* Scans C/C++ test source for `assert(...)` calls (never `static_assert`), skips
 * comments and string/char literals, balances parentheses and classifies every
 * expression.  A source passes only when it has no tautology and at least one
 * STRONG assertion, so an empty or guard-only test can never pass. */
AntiSlopReport audit_test_source_anti_slop(std::string_view src);

/* ------------------------------------------------------------------ */
/* 13-gram anti_goodhart train/eval leakage detector                   */
/* ------------------------------------------------------------------ */

inline constexpr size_t kLeakageNgram = 13;

/* Whitespace tokenisation used by the 13-gram detector. */
std::vector<std::string> split_whitespace_tokens(std::string_view text);

/* Fraction of eval n-gram windows that also occur in train.  Returns 0.0 when
 * either side has fewer than 13 tokens; use audit_13gram_leakage() when the
 * difference between "clean" and "not measurable" matters. */
double compute_13gram_leakage_rate(const std::vector<std::string>& train_tokens,
                                  const std::vector<std::string>& eval_tokens);

struct NgramLeakageReport {
    bool measurable{false};
    size_t ngram{0};
    size_t train_windows{0};
    size_t eval_windows{0};
    size_t shared_windows{0};
    double leakage_rate{0.0};
    /* "PASS:13gram-clean" | "RED:13gram-contamination" |
     * "NODATA:insufficient-tokens" */
    std::string verdict;
};

NgramLeakageReport audit_13gram_leakage(const std::vector<std::string>& train_tokens,
                                       const std::vector<std::string>& eval_tokens,
                                       size_t n = kLeakageNgram);

/* Counterfactual rotation detector (anti-Goodhart).  A candidate whose score
 * moves by more than `kRotationTolerance` when the scored text is rotated is
 * fitting surface form rather than the invariant, so it is HELD. */
inline constexpr double kRotationTolerance = 0.015;

struct RotationOverfitReport {
    bool measurable{false};
    double score_main{0.0};
    double score_rotated{0.0};
    double delta{0.0}; // |score_main - score_rotated|
    double tolerance{kRotationTolerance};
    /* "PASS:rotation-stable" | "HELD:GOODHART_OVERFIT" |
     * "NODATA:non-finite-score" | "NODATA:invalid-tolerance" */
    std::string verdict;
};

RotationOverfitReport audit_rotation_overfit(double score_main, double score_rotated,
                                             double tolerance = kRotationTolerance);

} // namespace cyber::metrology
