/*
 * Tests for the independent verification engine (cyber::verify).
 *
 * Build (private output, shared library):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_verifier.cpp \
 *       src/metrology/verifier.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/verify_test
 */

#include "cyber/verifier.hpp"
#include "cyber/contracts.hpp"

#include <bit>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using cyber::verify::AntiGoodhartResult;
using cyber::verify::CaseGen;
using cyber::verify::Claim;
using cyber::verify::Executor;
using cyber::verify::Verdict;
using cyber::verify::VerdictStatus;
using cyber::verify::differential;
using cyber::verify::evaluate_anti_goodhart;
using cyber::verify::property;
using cyber::verify::replay;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s", name);
    }
    if (!detail.empty()) {
        std::printf(" (%s)", detail.c_str());
    }
    std::printf("\n");
}

Claim claim(const char* id) {
    Claim c;
    c.id = id;
    c.producer = "reference-identity";
    c.statement = "candidate must match the reference";
    c.unit = "bytes";
    return c;
}

Executor identity() {
    return [](const std::vector<uint8_t>& in) { return in; };
}

std::vector<uint8_t> encode_double(double d) {
    const uint64_t bits = std::bit_cast<uint64_t>(d);
    std::vector<uint8_t> out(8);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(bits >> (8 * i));
    }
    return out;
}

/* Total over any byte vector: the verifier's shrinker feeds executors shortened
 * candidates, so an executor that assumes 8 bytes reads out of bounds. Missing
 * high bytes decode as zero. */
double decode_double(const std::vector<uint8_t>& in) {
    uint64_t bits = 0;
    for (int i = 7; i >= 0; --i) {
        const uint64_t byte =
            static_cast<size_t>(i) < in.size() ? in[static_cast<size_t>(i)] : 0u;
        bits = (bits << 8) | byte;
    }
    return std::bit_cast<double>(bits);
}

std::string token_after(const std::string& text, const std::string& key) {
    const size_t pos = text.find(key);
    if (pos == std::string::npos) {
        return {};
    }
    const size_t begin = pos + key.size();
    const size_t end = text.find(' ', begin);
    return text.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
}

/* Every case is 8 bytes with one byte forced to 0x42, so a candidate that only
 * misbehaves on 0x42 must be caught on all of them and shrink to [0x42]. */
CaseGen marker_corpus() {
    return [](uint64_t seed, size_t count) {
        std::vector<std::vector<uint8_t>> out;
        out.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            std::vector<uint8_t> v(8);
            for (size_t j = 0; j < v.size(); ++j) {
                v[j] = static_cast<uint8_t>((seed + i + j) & 0x7F);
            }
            v[(seed + i) % v.size()] = 0x42;
            out.push_back(std::move(v));
        }
        return out;
    };
}

/* Deterministic pseudo-random corpus for the pass/no-op checks. */
CaseGen byte_corpus() {
    return [](uint64_t seed, size_t count) {
        std::vector<std::vector<uint8_t>> out;
        uint64_t state = seed;
        for (size_t i = 0; i < count; ++i) {
            state = state * 6364136223846793005ULL + 1442695040888963407ULL;
            const size_t len = 1 + static_cast<size_t>(state % 7);
            std::vector<uint8_t> v(len);
            for (size_t j = 0; j < len; ++j) {
                state = state * 6364136223846793005ULL + 1442695040888963407ULL;
                v[j] = static_cast<uint8_t>(state >> 56);
            }
            out.push_back(std::move(v));
        }
        return out;
    };
}

void test_buggy_candidate_and_shrink() {
    const Executor reference = identity();
    const Executor buggy = [](const std::vector<uint8_t>& in) {
        std::vector<uint8_t> out = in;
        for (uint8_t b : in) {
            if (b == 0x42) {
                out.push_back(0x99);
                break;
            }
        }
        return out;
    };

    const Verdict v = differential(claim("buggy"), reference, buggy, marker_corpus(), 7, 12);
    check(v.status == VerdictStatus::Fail, "buggy candidate is caught");
    check(v.failures == 12 && v.cases == 12, "every case ran and every case failed",
          "failures=" + std::to_string(v.failures) + " cases=" + std::to_string(v.cases));

    const std::string minimal = token_after(v.first_failure, "minimal=");
    check(minimal == "42", "counterexample shrinks to the single triggering byte",
          "minimal=" + minimal);
    check(v.first_failure.find("input=") != std::string::npos, "shrink result records the original");
    std::printf("  shrink: 8B -> %zuB  (%s)\n", minimal.size() / 2, v.first_failure.c_str());
    check(v.sha256.size() == 64, "receipt carries a 64-hex digest");
    std::printf("  receipt: status=Fail cases=%llu failures=%llu sha256=%s\n",
                static_cast<unsigned long long>(v.cases),
                static_cast<unsigned long long>(v.failures), v.sha256.c_str());
}

void test_tolerance() {
    const Claim c = claim("tolerance");
    const CaseGen gen = [](uint64_t, size_t count) {
        std::vector<std::vector<uint8_t>> out;
        for (size_t i = 0; i < count; ++i) {
            out.push_back(encode_double(1.0 + static_cast<double>(i)));
        }
        return out;
    };
    const Executor reference = identity();
    const Executor within = [](const std::vector<uint8_t>& in) {
        return encode_double(decode_double(in) * (1.0 + 1e-12));
    };
    const Executor outside = [](const std::vector<uint8_t>& in) {
        return encode_double(decode_double(in) * (1.0 + 1e-3));
    };

    const Verdict inside = differential(c, reference, within, gen, 1, 8, 1e-9);
    check(inside.status == VerdictStatus::Pass, "difference within tolerance passes");
    const Verdict beyond = differential(c, reference, outside, gen, 1, 8, 1e-9);
    check(beyond.status == VerdictStatus::Fail && beyond.failures == 8,
          "difference outside tolerance fails");
}

void test_identical_and_typed_absence() {
    const Claim c = claim("identity");
    const Verdict same = differential(c, identity(), identity(), byte_corpus(), 3, 20);
    check(same.status == VerdictStatus::Pass && same.failures == 0,
          "identical implementations pass");

    const CaseGen empty = [](uint64_t, size_t) {
        return std::vector<std::vector<uint8_t>>{};
    };
    const Verdict nd = differential(c, identity(), identity(), empty, 0, 4);
    check(nd.status == VerdictStatus::NoData && nd.nodata == "NODATA:empty-corpus",
          "empty corpus is NoData", nd.nodata);

    const CaseGen short_corpus = [](uint64_t seed, size_t count) {
        std::vector<std::vector<uint8_t>> out;
        for (size_t i = 0; i + 1 < count; ++i) {
            out.push_back({static_cast<uint8_t>(seed + i)});
        }
        return out;
    };
    const Verdict um = differential(c, identity(), identity(), short_corpus, 0, 5);
    check(um.status == VerdictStatus::Fail &&
              um.first_failure.find("case-count-mismatch") != std::string::npos,
          "unequal case counts fail", um.first_failure);
}

Verdict run_buggy(uint64_t seed) {
    const Executor buggy = [](const std::vector<uint8_t>& in) {
        std::vector<uint8_t> out = in;
        for (uint8_t b : in) {
            if (b == 0x42) {
                out.push_back(0x99);
                break;
            }
        }
        return out;
    };
    return differential(claim("replay"), identity(), buggy, marker_corpus(), seed, 12);
}

void test_receipt_and_replay() {
    const Verdict a = run_buggy(7);
    const Verdict b = run_buggy(7);
    check(a.sha256 == b.sha256, "same inputs mint the same receipt");
    check(a.sha256 != run_buggy(8).sha256, "a different seed mints a different receipt");

    const Executor buggy = [](const std::vector<uint8_t>& in) {
        std::vector<uint8_t> out = in;
        for (uint8_t byte : in) {
            if (byte == 0x42) {
                out.push_back(0x99);
                break;
            }
        }
        return out;
    };

    const Verdict reproduced = replay(a, identity(), buggy);
    check(reproduced.status == VerdictStatus::Pass, "recorded receipt reproduces");

    Verdict tampered_corpus = a;
    tampered_corpus.corpus[0][0] = static_cast<uint8_t>(tampered_corpus.corpus[0][0] ^ 0x01);
    const Verdict tc = replay(tampered_corpus, identity(), buggy);
    check(tc.status == VerdictStatus::Fail && tc.nodata == "NODATA:receipt-not-reproducible",
          "tampered corpus does not reproduce", tc.nodata);

    Verdict tampered_receipt = a;
    tampered_receipt.first_failure += "x";
    const Verdict tr = replay(tampered_receipt, identity(), buggy);
    check(tr.status == VerdictStatus::Fail && tr.nodata == "NODATA:receipt-sha-mismatch",
          "tampered receipt fails", tr.nodata);
}

void test_property() {
    const Claim c = claim("property");
    const Executor zero = [](const std::vector<uint8_t>& in) {
        return std::vector<uint8_t>(in.size(), 0);
    };
    const auto non_zero = [](const std::vector<uint8_t>& out) -> std::string {
        for (uint8_t b : out) {
            if (b == 0) {
                return "output must be non-zero";
            }
        }
        return {};
    };
    const CaseGen gen = [](uint64_t, size_t count) {
        return std::vector<std::vector<uint8_t>>(count, std::vector<uint8_t>(4, 0));
    };

    const Verdict violated = property(c, zero, non_zero, gen, 0, 3);
    check(violated.status == VerdictStatus::Fail &&
              violated.first_failure == "output must be non-zero",
          "property violation reports the predicate text", violated.first_failure);

    const auto always_ok = [](const std::vector<uint8_t>&) { return std::string{}; };
    const Verdict ok = property(c, zero, always_ok, gen, 0, 3);
    check(ok.status == VerdictStatus::Pass && ok.failures == 0, "satisfied property passes");
}

/* ------------------------------------------------------------------ */
/* AntiGoodhartSentinel: scorer discrimination-power floor (Plan 30)   */
/* ------------------------------------------------------------------ */

constexpr std::string_view kAgTrainText =
    "zzzz qqqq wwww eeee rrrr tttt yyyy uuuu iiii oooo pppp ssss dddd";
constexpr std::string_view kAgHoldoutText =
    "int main() { int value = 41; while (value >= 0) { value = value - 3; } return value; }";

const char* const kBelowFloor = "NODATA:verifier-power-below-floor";

/* Call-ordered scorer: calls 1 and 2 are the main/rotated scores, probe calls
 * 3..102 follow.  Exactly `kills` probes return a distinct non-zero value and
 * the rest return 0, so the measured power is exactly kills / 100 while the
 * main/rotated delta stays 0. */
std::function<double(std::string_view)> controlled_scorer(size_t kills) {
    auto state = std::make_shared<size_t>(0);
    return [state, kills](std::string_view) -> double {
        const size_t call = (*state)++;
        if (call < 2) {
            return 0.0; // score_main, score_rotated
        }
        const size_t probe = call - 2;
        return probe < kills ? 0.001 * static_cast<double>(probe + 1) : 0.0;
    };
}

/* Content-sensitive and rotation-stable: a real scorer that discriminates and
 * whose delta stays under the 0.015 tolerance. */
double good_scorer(std::string_view text) {
    uint64_t h = 1469598103934665603ULL;
    for (const unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return static_cast<double>(h % 1000) * 1e-5; // < 0.015
}

void test_anti_goodhart_constant_scorer_refused() {
    const auto constant = [](std::string_view) { return 0.25; };
    const AntiGoodhartResult r = evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, constant);
    check(r.verdict != "PASS", "constant scorer is never PASS", r.verdict);
    check(r.verdict == "NODATA:verifier-constant-scorer",
          "constant scorer gets the typed constant-scorer reason", r.verdict);
}

void test_anti_goodhart_good_scorer_passes() {
    const AntiGoodhartResult r = evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, good_scorer);
    check(r.verdict == "PASS", "known-good discriminating scorer passes", r.verdict);
}

void test_anti_goodhart_power_floor_boundary() {
    const AntiGoodhartResult weak =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, controlled_scorer(66));
    check(weak.verdict == kBelowFloor, "power 0.66 is refused below the 0.67 floor", weak.verdict);

    const AntiGoodhartResult strong =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, controlled_scorer(68));
    check(strong.verdict == "PASS", "power 0.68 clears the 0.67 floor", strong.verdict);
}

void test_anti_goodhart_measured_but_nondiscriminating() {
    auto state = std::make_shared<size_t>(0);
    const auto measured = [state](std::string_view) -> double {
        const size_t call = (*state)++;
        if (call == 0) return 1.0; // score_main
        if (call == 1) return 2.0; // score_rotated -> delta 1.0
        return 0.5;               // every probe identical
    };
    const AntiGoodhartResult r = evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, measured);
    check(r.delta != 0.0, "case has a measured non-zero delta",
          "delta=" + std::to_string(r.delta));
    check(r.verdict == kBelowFloor,
          "non-discriminating-but-measured is refused with its own reason", r.verdict);
    check(r.verdict != "NODATA:verifier-constant-scorer",
          "zero-delta and measured-nondiscriminating stay distinct", r.verdict);
}

void test_anti_goodhart_two_level_scorer_refused() {
    const auto two_level = [](std::string_view text) {
        return (text.size() % 2 == 0) ? 0.0 : 1.0;
    };
    const AntiGoodhartResult r =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, two_level);
    check(r.verdict == kBelowFloor, "two-level scorer cannot clear the floor", r.verdict);
}

void test_anti_goodhart_nonfinite_scorer() {
    const auto nan_scorer = [](std::string_view) {
        return std::numeric_limits<double>::quiet_NaN();
    };
    const AntiGoodhartResult r =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, nan_scorer);
    check(r.verdict == "NODATA:verifier-nonfinite-score",
          "non-finite score is typed absence, not PASS", r.verdict);
}

void test_anti_goodhart_existing_branches_kept() {
    const std::function<double(std::string_view)> missing;
    const AntiGoodhartResult no_scorer =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, missing);
    check(no_scorer.verdict == "NODATA:missing-scorer", "missing scorer still NODATA",
          no_scorer.verdict);

    const AntiGoodhartResult contaminated =
        evaluate_anti_goodhart(kAgHoldoutText, kAgHoldoutText, good_scorer);
    check(contaminated.verdict == "RED:13GRAM_CONTAMINATION", "13-gram contamination still wins",
          contaminated.verdict);
}

void test_anti_goodhart_power_exposure() {
    const AntiGoodhartResult fresh;
    check(fresh.power_score == cyber::verify::kAntiGoodhartPowerNotMeasured,
          "power_score defaults to the not-measured sentinel");
    check(!(fresh.power_score >= cyber::metrology::kVerifierPowerFloor),
          "the sentinel can never read as above the floor");

    const AntiGoodhartResult r = evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, good_scorer);
    check(r.power_score == cyber::verify::kAntiGoodhartPowerNotMeasured ||
              (r.power_score >= 0.0 && r.power_score <= 1.0),
          "reported power is a fraction in [0,1] or the sentinel",
          "power=" + std::to_string(r.power_score));
}

void test_anti_goodhart_floor_negative_control() {
    /* Compile-time cut-wire: the floor must stay strictly above the 2/3 a
     * two-level scorer can reach, else it stops discriminating. */
    static_assert(cyber::metrology::kVerifierPowerFloor > 2.0 / 3.0,
                  "power floor must stay above the two-level collapse point");

    /* Runtime negative control: delta == 0 and power == 0.66, i.e. every
     * pre-floor PASS condition holds (decontaminated, finite, not constant
     * because power != 0, delta <= tolerance).  Cutting the floor comparison in
     * verifier.cpp turns this case into PASS and this check fails.  The
     * /tmp/opencode/vp lane performed the same control by rebuilding a
     * floor-less mutant; here it is asserted inside the binary. */
    const AntiGoodhartResult r =
        evaluate_anti_goodhart(kAgTrainText, kAgHoldoutText, controlled_scorer(66));
    check(r.shared_ngrams == 0 && r.delta == 0.0,
          "negative control: the pre-floor PASS conditions hold",
          "shared=" + std::to_string(r.shared_ngrams) + " delta=" + std::to_string(r.delta));
    check(r.verdict == kBelowFloor, "negative control: only the power floor refuses this scorer",
          r.verdict);
}

} // namespace

int main() {
    test_buggy_candidate_and_shrink();
    test_tolerance();
    test_identical_and_typed_absence();
    test_receipt_and_replay();
    test_property();
    test_anti_goodhart_constant_scorer_refused();
    test_anti_goodhart_good_scorer_passes();
    test_anti_goodhart_power_floor_boundary();
    test_anti_goodhart_measured_but_nondiscriminating();
    test_anti_goodhart_two_level_scorer_refused();
    test_anti_goodhart_nonfinite_scorer();
    test_anti_goodhart_existing_branches_kept();
    test_anti_goodhart_power_exposure();
    test_anti_goodhart_floor_negative_control();

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
