/*
 * cyber::causal::bisect - causal counterfactual blame and auto-bisect-to-spec
 * repair (Plan 31 U23, REQ-31-48, CW_31_01).
 *
 * No RNG, no clock, no floating point, no unordered iteration. Probes are
 * cached per commit so a deterministic oracle is never asked the same question
 * twice: probes_executed is exactly the number of distinct commits probed.
 */

#include "cyber/causal_bisect.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace cyber::causal {
namespace {

using i128 = __int128;

/* Exact reduction into int64, or typed absence on a zero denominator /
 * overflow. The denominator is always returned positive. */
std::optional<ExactRational> reduce128(i128 num, i128 den) {
    if (den == 0) return std::nullopt;
    if (den < 0) {
        num = -num;
        den = -den;
    }
    i128 a = num < 0 ? -num : num;
    i128 b = den;
    while (b != 0) {
        const i128 t = a % b;
        a = b;
        b = t;
    }
    const i128 g = (a == 0) ? den : a;
    num /= g;
    den /= g;
    if (num < std::numeric_limits<std::int64_t>::min() ||
        num > std::numeric_limits<std::int64_t>::max() ||
        den > std::numeric_limits<std::int64_t>::max()) {
        return std::nullopt;
    }
    return ExactRational{static_cast<std::int64_t>(num), static_cast<std::int64_t>(den)};
}

/* Lexicographically smallest element of the set, so the report is independent
 * of the order (and duplicates) of the commit's lists. */
std::string first_sorted_unique(const std::vector<std::string>& values,
                                const char* fallback) {
    if (values.empty()) return fallback;
    std::vector<std::string> sorted = values;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    return sorted.front();
}

void set_nodata(SpecBlameReport& report, std::string_view reason) {
    report.nodata_reason = std::string(reason);
    report.repair_target = std::string(repair::kNoDataPrefix) + std::string(reason);
}

} // namespace

bool is_nodata(const SpecBlameReport& report) noexcept {
    return std::string_view(report.repair_target).starts_with(repair::kNoDataPrefix);
}

ExactRational blame_ratio(std::uint32_t failed, std::uint32_t total) noexcept {
    if (total == 0 || failed > total) return ExactRational{0, 0};
    return reduce128(failed, total).value_or(ExactRational{0, 0});
}

std::optional<ExactRational> blame_add(const ExactRational& a,
                                       const ExactRational& b) noexcept {
    if (!a.valid() || !b.valid()) return std::nullopt;
    const i128 num = static_cast<i128>(a.num) * b.den + static_cast<i128>(b.num) * a.den;
    const i128 den = static_cast<i128>(a.den) * b.den;
    return reduce128(num, den);
}

std::optional<ExactRational> blame_accumulate(
    std::span<const ExactRational> terms) noexcept {
    ExactRational acc{0, 1};
    for (const ExactRational& term : terms) {
        const auto next = blame_add(acc, term);
        if (!next) return std::nullopt;
        acc = *next;
    }
    return acc;
}

SpecBlameReport bisect_to_spec(const std::vector<BisectCommit>& history_good_to_bad,
                               const BisectOracle& passes_oracle,
                               bool sheaf_h1_contradicts_spec) {
    SpecBlameReport report{};
    report.spec_contradiction_detected = sheaf_h1_contradicts_spec;

    if (!passes_oracle) {
        set_nodata(report, "oracle-missing");
        return report;
    }
    if (history_good_to_bad.empty()) {
        set_nodata(report, "history-too-short");
        return report;
    }

    std::uint32_t failed = 0;
    std::vector<signed char> cache(history_good_to_bad.size(), -1); /* -1 unprobed */
    const auto probe = [&](std::size_t i) {
        if (cache[i] >= 0) return cache[i] == 1;
        ++report.probes_executed;
        const bool pass = passes_oracle(history_good_to_bad[i]);
        cache[i] = pass ? 1 : 0;
        if (!pass) ++failed;
        return pass;
    };

    const std::size_t last = history_good_to_bad.size() - 1;
    std::size_t lo = 0; /* passed (or assumed) */
    std::size_t hi = last; /* failed (or assumed) */

    while (lo + 1 < hi) {
        const std::size_t mid = lo + (hi - lo) / 2;
        if (probe(mid)) {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    /* The loop only probes interior indices, so the tip can still be unprobed. */
    if (cache[hi] < 0) (void)probe(hi);

    if (cache[hi] == 1) {
        /* The bracketed candidate passes: there is no reproducible bad commit.
         * Never blame the last commit just because it was labelled bad. */
        report.blame_exact_rational = blame_ratio(failed, report.probes_executed);
        if (sheaf_h1_contradicts_spec) {
            report.repair_target = std::string(repair::kSpecAmendmentU18);
        } else {
            set_nodata(report, "no-bad-commit");
        }
        return report;
    }

    /* hi is known bad. If it is 1 and 0 was never probed, the "good" baseline
     * is unverified: check it so an all-bad history blames commit 0. */
    if (hi == 1 && cache[0] < 0 && !probe(0)) hi = 0;

    /* A passing tip under a failing culprit means the predicate is not monotone
     * over this history: attribute to the oracle, not to a commit. */
    const bool non_monotone = (hi != last) && probe(last);

    const BisectCommit& culprit = history_good_to_bad[hi];
    report.culprit_commit_sha = culprit.sha;
    report.culprit_symbol_uid = first_sorted_unique(culprit.touched_symbols, "UNKNOWN");
    report.violated_req_or_cutwire_id = first_sorted_unique(culprit.linked_reqs, "UNMAPPED_REQ");
    report.blame_exact_rational = blame_ratio(failed, report.probes_executed);

    if (sheaf_h1_contradicts_spec) {
        report.repair_target = std::string(repair::kSpecAmendmentU18);
    } else if (non_monotone) {
        report.repair_target = std::string(repair::kOracleRepair);
    } else {
        report.repair_target = std::string(repair::kCodePatch);
    }
    return report;
}

} // namespace cyber::causal
