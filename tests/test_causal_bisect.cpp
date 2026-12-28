/*
 * Standalone tests for cyber::causal::bisect (Plan 31 U23, CW_31_01).
 *
 * Build (the module is not yet wired into the shared library):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude \
 *       tests/test_causal_bisect.cpp src/cognitive/causal_bisect.cpp \
 *       -o /tmp/opencode/p31l83_test_causal_bisect
 *
 * Run all cases, or one named case:
 *   /tmp/opencode/p31l83_test_causal_bisect
 *   /tmp/opencode/p31l83_test_causal_bisect --case bisect_10_commits_and_spec_conflict
 */

#include "cyber/causal_bisect.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const char* detail = "") {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    } else {
        ++g_fail;
        std::printf("[FAIL] %s%s%s\n", name, *detail ? " (" : "", detail);
        if (*detail) std::printf(")\n");
    }
}

using cyber::causal::BisectCommit;
using cyber::causal::BisectOracle;
using cyber::causal::ExactRational;
using cyber::causal::SpecBlameReport;
using cyber::causal::bisect_to_spec;
using cyber::causal::blame_accumulate;
using cyber::causal::blame_add;
using cyber::causal::blame_ratio;
using cyber::causal::is_nodata;

std::string sha_of(std::size_t i) {
    std::string s = "c";
    s += static_cast<char>('0' + static_cast<int>(i / 10));
    s += static_cast<char>('0' + static_cast<int>(i % 10));
    return s;
}

/* Ten commits. Commit #6 is the one that breaks REQ-30-19. */
std::vector<BisectCommit> ten_commit_history() {
    std::vector<BisectCommit> history;
    for (std::size_t i = 0; i < 10; ++i) {
        BisectCommit commit;
        commit.sha = sha_of(i);
        commit.touched_symbols = {"sym_" + std::to_string(i)};
        commit.linked_reqs = {i == 6 ? "REQ-30-19" : "REQ-30-10"};
        history.push_back(commit);
    }
    return history;
}

/* Oracle over a history keyed by sha: everything before `first_bad` passes. */
BisectOracle threshold_oracle(const std::vector<BisectCommit>& history, int first_bad,
                              int* calls) {
    std::map<std::string, int> index;
    for (std::size_t i = 0; i < history.size(); ++i) {
        index[history[i].sha] = static_cast<int>(i);
    }
    return [index, first_bad, calls](const BisectCommit& commit) {
        if (calls) ++*calls;
        return index.at(commit.sha) < first_bad;
    };
}

const char* target(const SpecBlameReport& rep) { return rep.repair_target.c_str(); }

} // namespace

int main(int argc, char** argv) {
    static constexpr const char* kKnownCases[] = {
        "bisect_10_commits_and_spec_conflict",
        "probe_complexity_non_vacuity",
        "faulty_oracle_no_bad_commit",
        "edge_first_last",
        "exact_rational_order_independent",
        "oracle_repair_non_monotone",
    };
    constexpr std::size_t kKnownCaseCount = sizeof(kKnownCases) / sizeof(kKnownCases[0]);
    std::string only;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "--case requires a value\n");
                return 1;
            }
            only = argv[++i];
            bool known = false;
            for (const char* name : kKnownCases) known = known || only == name;
            if (!known) {
                std::fprintf(stderr, "unknown --case '%s'\nknown cases (%zu):\n",
                             only.c_str(), kKnownCaseCount);
                for (const char* name : kKnownCases) std::fprintf(stderr, "  %s\n", name);
                return 1;
            }
        } else {
            std::fprintf(stderr, "unknown argument '%s'\nusage: %s [--case <name>]\n",
                         argv[i], argv[0]);
            return 1;
        }
    }
    const auto want = [&only](std::string_view name) {
        return only.empty() || only == name;
    };

    /* ---------------------------------------------------------------- */
    if (want("bisect_10_commits_and_spec_conflict")) {
        std::printf("\n-- 10 commits, #6 breaks REQ-30-19, then a contradictory spec --\n");
        const std::vector<BisectCommit> history = ten_commit_history();

        int calls = 0;
        const BisectOracle oracle = threshold_oracle(history, 6, &calls);
        const SpecBlameReport rep = bisect_to_spec(history, oracle, false);
        std::printf("   culprit=%s symbol=%s req=%s probes=%u target=%s blame=%lld/%lld\n",
                    rep.culprit_commit_sha.c_str(), rep.culprit_symbol_uid.c_str(),
                    rep.violated_req_or_cutwire_id.c_str(),
                    static_cast<unsigned>(rep.probes_executed), target(rep),
                    static_cast<long long>(rep.blame_exact_rational.num),
                    static_cast<long long>(rep.blame_exact_rational.den));

        check(rep.culprit_commit_sha == history[6].sha, "pinpoints commit #6");
        check(rep.violated_req_or_cutwire_id == "REQ-30-19", "names REQ-30-19");
        check(rep.probes_executed <= 4u, "locates it in <= 4 probes for C = 10");
        check(rep.probes_executed == static_cast<std::uint32_t>(calls),
              "probes_executed equals the oracle call count");
        check(rep.repair_target == "CODE_PATCH", "routes a consistent spec to CODE_PATCH");
        check(!rep.spec_contradiction_detected, "no spec contradiction on a consistent spec");
        check(!is_nodata(rep), "a located culprit is not NODATA");
        check(rep.blame_exact_rational.valid(), "blame is a valid exact rational");
        check(rep.blame_exact_rational.num == 1 && rep.blame_exact_rational.den == 2,
              "blame is the reduced exact fraction 1/2");

        const SpecBlameReport spec = bisect_to_spec(history, oracle, true);
        std::printf("   contradictory spec: detected=%d target=%s\n",
                    spec.spec_contradiction_detected ? 1 : 0, target(spec));
        check(spec.spec_contradiction_detected, "sheaf H1 contradiction is flagged");
        check(spec.repair_target == "SPEC_AMENDMENT_U18", "routes to SPEC_AMENDMENT_U18");
        check(spec.repair_target != "CODE_PATCH",
              "never patches code that only obeys a contradictory spec");
    }

    /* ---------------------------------------------------------------- */
    if (want("probe_complexity_non_vacuity")) {
        std::printf("\n-- probe complexity: O(log C) bisect vs a linear scan --\n");
        const std::vector<BisectCommit> history = ten_commit_history();
        int calls = 0;
        const BisectOracle oracle = threshold_oracle(history, 6, &calls);
        const SpecBlameReport rep = bisect_to_spec(history, oracle, false);

        int linear_probes = 0;
        for (const BisectCommit& commit : history) {
            ++linear_probes;
            if (!oracle(commit)) break;
        }
        const int transitions = static_cast<int>(history.size()) - 1;
        std::printf("   bisect probes=%u  linear-to-first-bad=%d  transitions=%d\n",
                    static_cast<unsigned>(rep.probes_executed), linear_probes, transitions);

        check(rep.probes_executed <= 4u, "bisect stays within log2(C)+1 probes");
        check(linear_probes == 7, "the linear scan needs 7 probes to reach #6");
        check(rep.probes_executed < static_cast<std::uint32_t>(linear_probes),
              "bisect uses strictly fewer probes than the linear scan");
        check(rep.probes_executed < static_cast<std::uint32_t>(transitions),
              "bisect uses fewer probes than scanning all 9 transitions");
    }

    /* ---------------------------------------------------------------- */
    if (want("faulty_oracle_no_bad_commit")) {
        std::printf("\n-- faulty oracle: always passes --\n");
        const std::vector<BisectCommit> history = ten_commit_history();
        int calls = 0;
        const BisectOracle always_pass = [&calls](const BisectCommit&) {
            ++calls;
            return true;
        };
        const SpecBlameReport rep = bisect_to_spec(history, always_pass, false);
        std::printf("   probes=%u target=%s culprit='%s'\n",
                    static_cast<unsigned>(rep.probes_executed), target(rep),
                    rep.culprit_commit_sha.c_str());

        check(is_nodata(rep), "a passing oracle yields NODATA");
        check(rep.repair_target == "NODATA:no-bad-commit", "typed as NODATA:no-bad-commit");
        check(rep.nodata_reason == "no-bad-commit", "the reason is carried verbatim");
        check(rep.culprit_commit_sha.empty(), "blames no commit instead of the last one");
        check(rep.violated_req_or_cutwire_id.empty(), "names no requirement");
        check(rep.blame_exact_rational.num == 0 && rep.blame_exact_rational.den == 1,
              "zero failed probes is exactly 0/1");
    }

    /* ---------------------------------------------------------------- */
    if (want("edge_first_last")) {
        std::printf("\n-- edges: first / last / single / empty --\n");
        const std::vector<BisectCommit> history = ten_commit_history();

        /* Last commit bad: the normal "tip is bad" premise. */
        {
            const BisectOracle oracle = threshold_oracle(history, 9, nullptr);
            const SpecBlameReport rep = bisect_to_spec(history, oracle, false);
            std::printf("   last bad: culprit=%s probes=%u\n",
                        rep.culprit_commit_sha.c_str(),
                        static_cast<unsigned>(rep.probes_executed));
            check(rep.culprit_commit_sha == history[9].sha, "last commit bad pinpoints #9");
            check(rep.probes_executed <= 5u, "last commit bad stays within ceil(log2 C) + 1");
            check(rep.repair_target == "CODE_PATCH", "last commit bad is a code patch");
        }

        /* First commit bad: an all-bad history must blame #0, never #1. */
        {
            const BisectOracle all_bad = [](const BisectCommit&) { return false; };
            const SpecBlameReport rep = bisect_to_spec(history, all_bad, false);
            std::printf("   first bad: culprit=%s probes=%u blame=%lld/%lld\n",
                        rep.culprit_commit_sha.c_str(),
                        static_cast<unsigned>(rep.probes_executed),
                        static_cast<long long>(rep.blame_exact_rational.num),
                        static_cast<long long>(rep.blame_exact_rational.den));
            check(rep.culprit_commit_sha == history[0].sha, "first commit bad pinpoints #0");
            check(rep.repair_target == "CODE_PATCH", "first commit bad is a code patch");
            check(rep.blame_exact_rational.num == 1 && rep.blame_exact_rational.den == 1,
                  "every probe failed: blame is exactly 1/1");
        }

        /* Single commit. */
        {
            const std::vector<BisectCommit> one{history[3]};
            const BisectOracle bad = [](const BisectCommit&) { return false; };
            const BisectOracle good = [](const BisectCommit&) { return true; };
            const SpecBlameReport rep_bad = bisect_to_spec(one, bad, false);
            const SpecBlameReport rep_good = bisect_to_spec(one, good, false);
            check(rep_bad.culprit_commit_sha == one[0].sha, "single bad commit blames itself");
            check(rep_bad.probes_executed == 1u, "single commit costs one probe");
            check(rep_good.repair_target == "NODATA:no-bad-commit",
                  "single passing commit is NODATA:no-bad-commit");
        }

        /* Empty history. */
        {
            const SpecBlameReport rep = bisect_to_spec({}, threshold_oracle(history, 6, nullptr), false);
            check(rep.repair_target == "NODATA:history-too-short",
                  "empty history is NODATA:history-too-short");
            check(rep.probes_executed == 0u, "empty history executes no probe");
        }
    }

    /* ---------------------------------------------------------------- */
    if (want("exact_rational_order_independent")) {
        std::printf("\n-- exact rational blame: reduced, order-independent, no float --\n");
        const ExactRational reduced = blame_ratio(6, 8);
        std::printf("   6/8 -> %lld/%lld\n", static_cast<long long>(reduced.num),
                    static_cast<long long>(reduced.den));
        check(reduced.num == 3 && reduced.den == 4, "6/8 reduces to 3/4");
        check(blame_ratio(0, 5).num == 0 && blame_ratio(0, 5).den == 1, "0/5 is 0/1");
        check(blame_ratio(5, 5).num == 1 && blame_ratio(5, 5).den == 1, "5/5 is 1/1");
        check(!blame_ratio(1, 0).valid(), "no probes is a typed absence, not 0/1");

        const std::vector<ExactRational> forward{{1, 3}, {1, 6}, {1, 2}};
        const std::vector<ExactRational> reverse(forward.rbegin(), forward.rend());
        const auto f = blame_accumulate(forward);
        const auto r = blame_accumulate(reverse);
        check(f.has_value() && r.has_value() && f->num == r->num && f->den == r->den,
              "accumulation is identical for reversed input order");
        check(f.has_value() && f->num == 1 && f->den == 1,
              "1/3 + 1/6 + 1/2 = 1 exactly");

        const auto overflow = blame_add({std::numeric_limits<std::int64_t>::max(), 1}, {1, 1});
        check(!overflow.has_value(), "int64 overflow is NODATA, never a rounded value");

        /* The named symbol / requirement does not depend on list order. */
        const auto order_report = [](const std::vector<std::string>& syms,
                                     const std::vector<std::string>& reqs) {
            std::vector<BisectCommit> h;
            h.push_back({"good", {"sym_good"}, {"REQ-GOOD"}});
            h.push_back({"bad", syms, reqs});
            const BisectOracle second_is_bad = [](const BisectCommit& c) {
                return c.sha == "good";
            };
            return bisect_to_spec(h, second_is_bad, false);
        };
        const SpecBlameReport a = order_report({"b", "a", "a"}, {"REQ-2", "REQ-1"});
        const SpecBlameReport b = order_report({"a", "b"}, {"REQ-1", "REQ-2"});
        check(a.culprit_symbol_uid == "a" && b.culprit_symbol_uid == "a",
              "symbol choice is order-independent");
        check(a.violated_req_or_cutwire_id == "REQ-1" &&
                  b.violated_req_or_cutwire_id == "REQ-1",
              "requirement choice is order-independent");
        check(a.blame_exact_rational.num == b.blame_exact_rational.num &&
                  a.blame_exact_rational.den == b.blame_exact_rational.den,
              "blame is order-independent");
    }

    /* ---------------------------------------------------------------- */
    if (want("oracle_repair_non_monotone")) {
        std::printf("\n-- non-monotone oracle: commit #6 fails, the tip passes --\n");
        const std::vector<BisectCommit> history = ten_commit_history();
        const BisectOracle non_monotone = [&history](const BisectCommit& c) {
            return c.sha != history[6].sha;
        };
        const SpecBlameReport rep = bisect_to_spec(history, non_monotone, false);
        std::printf("   culprit=%s target=%s\n", rep.culprit_commit_sha.c_str(), target(rep));
        check(rep.culprit_commit_sha == history[6].sha, "still reports the failing commit");
        check(rep.repair_target == "ORACLE_REPAIR", "routes a non-monotone oracle to ORACLE_REPAIR");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
