#pragma once

/*
 * cyber::causal::bisect - causal counterfactual blame and auto-bisect-to-spec
 * repair (Plan 31 U23, REQ-31-48, CW_31_01).
 *
 * `git bisect` answers "which commit broke the test". It does not answer:
 *   - which requirement / cut-wire invariant was violated,
 *   - whether the commit is wrong or the specification is self-contradictory,
 *   - which repair the operator should apply.
 *
 * bisect_to_spec() is a deterministic O(log C) search over a good -> bad commit
 * history. One oracle evaluation is one probe. The search keeps the invariant
 * "lo passed, hi failed" and halves the interval, so at most ceil(log2(C))
 * probes locate the first bad commit, plus at most one probe for the tip and
 * one for commit 0 (the endpoint checks described below). A faulty oracle that
 * never fails is reported as NODATA:no-bad-commit instead of blaming the last
 * commit, because the candidate is confirmed before it is blamed.
 *
 * A sheaf H^1 contradiction (two specification faces that disagree on their
 * overlap) outranks every code verdict: the repair is routed to U18
 * (SPEC_AMENDMENT_U18), never to a code patch of a commit that only obeys a
 * contradictory specification.
 *
 * Blame is an EXACT rational (int64 numerator / positive int64 denominator,
 * always reduced): the fraction failed / probes of the executed probe
 * evidence, i.e. the share of the evidence that the culprit must explain.
 * There is no floating-point confidence anywhere in the report.
 *
 * Determinism: no RNG, no clock, no unordered iteration. The named symbol and
 * requirement are the lexicographically smallest of the culprit's unique
 * touched symbols / linked requirements, so the report does not depend on the
 * order in which a commit lists them.
 *
 * Premise: the oracle is a deterministic, monotone predicate over the history
 * (once it fails it keeps failing). A violated premise is detected at the
 * endpoints where possible and reported as ORACLE_REPAIR, never silently
 * converted into a code blame.
 */

#include "cyber/causality.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::causal {

/* One commit of a good -> bad history. `touched_symbols` are the symbol uids the
 * commit changed; `linked_reqs` are the REQ-* / CW_* identifiers it claims to
 * serve (duplicates and input order are irrelevant to the report). */
struct BisectCommit {
    std::string sha;
    std::vector<std::string> touched_symbols;
    std::vector<std::string> linked_reqs;
};

/* The closed repair vocabulary of a SpecBlameReport::repair_target.
 * NODATA targets are "NODATA:<reason>". */
namespace repair {
inline constexpr std::string_view kCodePatch = "CODE_PATCH";
inline constexpr std::string_view kSpecAmendmentU18 = "SPEC_AMENDMENT_U18";
inline constexpr std::string_view kOracleRepair = "ORACLE_REPAIR";
inline constexpr std::string_view kNoDataPrefix = "NODATA:";
} // namespace repair

/* Receipt-shaped blame: which commit, which symbol, which requirement, how many
 * probes, whether the spec itself is contradictory, and where to repair.
 *
 * culprit_* and violated_req_or_cutwire_id stay empty when no culprit was
 * established (NODATA). blame_exact_rational is 0/1 when no probe failed and
 * invalid (den == 0) only if no probe was executed at all. */
struct SpecBlameReport {
    std::string culprit_commit_sha;
    std::string culprit_symbol_uid;
    std::string violated_req_or_cutwire_id;
    std::uint32_t probes_executed{0};
    bool spec_contradiction_detected{false};
    std::string repair_target; /* CODE_PATCH | SPEC_AMENDMENT_U18 | ORACLE_REPAIR | NODATA:<reason> */
    ExactRational blame_exact_rational{0, 1};
    std::string nodata_reason; /* detail when repair_target is NODATA:* */
};

/* True iff repair_target is "NODATA:<reason>". */
bool is_nodata(const SpecBlameReport& report) noexcept;

using BisectOracle = std::function<bool(const BisectCommit&)>;

/*
 * Locate the first commit of `history_good_to_bad` (index 0 good, index C-1
 * bad) that fails `passes_oracle`, using O(log C) probes.
 *
 * - the tip is probed when the search brackets it without probing it: if it
 *   passes, NODATA:no-bad-commit (the premise "there is a bad commit" is not
 *   reproducible), never a blame of the last commit;
 * - commit 0 is probed when the search narrows to [0, 1]: an all-bad history
 *   blames commit 0, not commit 1;
 * - the tip is checked once against a found culprit: a passing tip means the
 *   predicate is not monotone, so the attribution is ORACLE_REPAIR;
 * - sheaf_h1_contradicts_spec routes the repair to SPEC_AMENDMENT_U18
 *   regardless of the code verdict (a contradictory spec is amended first).
 *
 * Empty history is NODATA:history-too-short; an empty oracle is
 * NODATA:oracle-missing.
 */
SpecBlameReport bisect_to_spec(const std::vector<BisectCommit>& history_good_to_bad,
                               const BisectOracle& passes_oracle,
                               bool sheaf_h1_contradicts_spec = false);

/* ------------------------------------------------------------------ */
/* Exact rational blame accounting (int64 num/den, no float)          */
/* ------------------------------------------------------------------ */

/*
 * failed / total, reduced with a positive denominator. Returns the invalid
 * rational {0, 0} (valid() == false) for total == 0 or failed > total: absent
 * evidence is typed, never a fabricated 0/1 or a rounded float.
 */
ExactRational blame_ratio(std::uint32_t failed, std::uint32_t total) noexcept;

/* Exact a + b in 128-bit, reduced. nullopt when the exact result does not fit
 * int64 or an operand is invalid: overflow is NODATA, never rounding. */
std::optional<ExactRational> blame_add(const ExactRational& a, const ExactRational& b) noexcept;

/* Exact sum of evidence terms. Addition of rationals is commutative and
 * associative, so the result is identical for every input order; every partial
 * sum is reduced. nullopt on overflow. */
std::optional<ExactRational> blame_accumulate(std::span<const ExactRational> terms) noexcept;

} // namespace cyber::causal
