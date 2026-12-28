#include "cyber/taste.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

std::string ascii_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

/* The phrase between the first pair of double quotes in a hit/miss entry. */
std::string cited_phrase(const std::string& entry) {
    const std::size_t open = entry.find('"');
    if (open == std::string::npos) {
        return {};
    }
    const std::size_t close = entry.find('"', open + 1);
    if (close == std::string::npos) {
        return {};
    }
    return entry.substr(open + 1, close - open - 1);
}

bool text_contains(std::string_view text, std::string_view phrase) {
    return ascii_lower(text).find(ascii_lower(phrase)) != std::string::npos;
}

void test_default_roundtrip() {
    const cyber::taste::TasteProfile p = cyber::taste::default_taste_profile();
    CHECK(p.sha256.size() == 64);
    CHECK(cyber::taste::taste_sha256(p) == p.sha256);

    const std::string toml = cyber::taste::to_toml(p);
    CHECK(toml.rfind("[taste]\n", 0) == 0);
    CHECK(toml == cyber::taste::to_toml(p)); /* deterministic */

    cyber::taste::TasteProfile q;
    std::string                err;
    CHECK(cyber::taste::parse_taste(toml, &q, &err));
    CHECK(err.empty());
    CHECK(q.sha256 == p.sha256);
    CHECK(cyber::taste::taste_sha256(q) == p.sha256);
    for (std::size_t i = 0; i < cyber::taste::kTasteAxisCount; ++i) {
        CHECK(q.weight[i] == p.weight[i]);
        CHECK(q.rationale[i] == p.rationale[i]);
        CHECK(p.weight[i] >= 0.0 && p.weight[i] <= 2.0);
    }
}

void test_contrast() {
    const cyber::taste::TasteProfile p = cyber::taste::default_taste_profile();

    const std::string good =
        "Reuse the existing cyber::core SHA-256 helper instead of a new dependency. "
        "Align the AVX2 loop to a 64-byte cache line, keep the buffer bounded with a "
        "fixed-size ring, and pass string_view rather than copying. Measured on the "
        "roofline benchmark: p99 threshold 1.2 ms, control and ablation included, "
        "receipt digest persisted. Deterministic, byte-identical output.";
    const std::string bad =
        "Create a new file with a brand new framework from scratch. Add a third-party "
        "dependency and vendor it. Obviously faster than the old code, NODATA on the "
        "benchmark. Use unordered_map and copy the string everywhere. Trust me.";

    const cyber::taste::TasteScore sg = cyber::taste::score_text(p, good);
    const cyber::taste::TasteScore sb = cyber::taste::score_text(p, bad);

    CHECK(sg.score > sb.score);
    CHECK(sg.score > 0.5);
    CHECK(sb.score < 0.0);
    CHECK(sg.misses.empty());

    const std::vector<cyber::taste::TasteScore> ranked = {sg, sb};
    CHECK(cyber::taste::rank(p, ranked) == cyber::taste::rank(p, ranked));
    CHECK(cyber::taste::rank(p, ranked) > 0.0);
    CHECK(cyber::taste::rank(p, {}) == 0.0);

    std::cout << "\nscoring table (default profile)\n";
    std::printf("%-34s %8s %5s %6s\n", "proposal", "score", "hits", "misses");
    std::printf("%-34s %+8.6f %5zu %6zu\n", "aligned/measured/refactor",
                sg.score, sg.hits.size(), sg.misses.size());
    std::printf("%-34s %+8.6f %5zu %6zu\n", "buzzword/accretion",
                sb.score, sb.hits.size(), sb.misses.size());
    for (const std::string& e : sg.hits) {
        std::cout << "  good  " << e << "\n";
    }
    for (const std::string& e : sg.misses) {
        std::cout << "  good  " << e << "\n";
    }
    for (const std::string& e : sb.hits) {
        std::cout << "  bad   " << e << "\n";
    }
    for (const std::string& e : sb.misses) {
        std::cout << "  bad   " << e << "\n";
    }
    std::cout << sg.reason << "\n" << sb.reason << "\n";
}

void test_every_entry_cites_real_text() {
    const cyber::taste::TasteProfile p = cyber::taste::default_taste_profile();
    const std::vector<std::string> texts = {
        "Use AVX2, 64-byte alignment and a cache line aware loop with a bounded "
        "fixed-size buffer; measured on the roofline, receipt sha256 persisted.",
        "Create a new file, add a third-party dependency, use unordered_map, "
        "copy the string, obviously faster, NODATA.",
        "plain text with no evidence at all",
    };
    for (const std::string& text : texts) {
        const cyber::taste::TasteScore s = cyber::taste::score_text(p, text);
        for (const std::string& entry : s.hits) {
            const std::string phrase = cited_phrase(entry);
            CHECK(!phrase.empty());
            CHECK(text_contains(text, phrase));
        }
        for (const std::string& entry : s.misses) {
            const std::string phrase = cited_phrase(entry);
            CHECK(!phrase.empty());
            CHECK(text_contains(text, phrase));
        }
        CHECK(s.reason.find("hits") != std::string::npos);
    }
    const cyber::taste::TasteScore none =
        cyber::taste::score_text(p, "plain text with no evidence at all");
    CHECK(none.hits.empty());
    CHECK(none.misses.empty());
    CHECK(none.score == 0.0);
}

void test_clamp_and_escapes() {
    cyber::taste::TasteProfile p;
    std::string                err;
    CHECK(cyber::taste::parse_taste(
        "[taste]\nMechanicalSympathy = 5.0\nZeroCopy = -3.0\n"
        "Simplicity.rationale = \"a \\\"quoted\\\" plan\"\n",
        &p, &err));
    CHECK(p.weight[(std::size_t)cyber::taste::TasteAxis::MechanicalSympathy] == 2.0);
    CHECK(p.weight[(std::size_t)cyber::taste::TasteAxis::ZeroCopy] == 0.0);
    CHECK(p.rationale[(std::size_t)cyber::taste::TasteAxis::Simplicity] ==
          "a \"quoted\" plan");
    CHECK(p.weight[(std::size_t)cyber::taste::TasteAxis::Deterministic] ==
          cyber::taste::default_taste_profile()
              .weight[(std::size_t)cyber::taste::TasteAxis::Deterministic]);

    cyber::taste::TasteProfile q;
    CHECK(cyber::taste::parse_taste(cyber::taste::to_toml(p), &q, &err));
    CHECK(q.sha256 == p.sha256);
}

void test_malformed() {
    const std::vector<std::string> bad = {
        "",
        "# only a comment\n",
        "[other]\nMechanicalSympathy = 1\n",
        "[taste]\nBogus = 1\n",
        "[taste]\nMechanicalSympathy = abc\n",
        "[taste]\nMechanicalSympathy = nan\n",
        "[taste]\nMechanicalSympathy = \"open\n",
        "[taste]\nMechanicalSympathy = 1\nMechanicalSympathy = 2\n",
        "[taste]\nMechanicalSympathy.rationale = \"x\"\n"
        "MechanicalSympathy.rationale = \"y\"\n",
        "[taste\nMechanicalSympathy = 1\n",
        "MechanicalSympathy = 1\n",
    };
    for (const std::string& text : bad) {
        cyber::taste::TasteProfile p;
        std::string                err;
        CHECK(!cyber::taste::parse_taste(text, &p, &err));
        CHECK(err.rfind("PARSE:", 0) == 0);
    }
    cyber::taste::TasteProfile p;
    std::string                err;
    CHECK(!cyber::taste::parse_taste("[taste]\n", nullptr, &err));
    CHECK(err == "PARSE:null-output");
}

void test_load() {
    const std::string      path = kScratch + "/taste_roundtrip.toml";
    const auto             p    = cyber::taste::default_taste_profile();
    {
        std::ofstream out(path, std::ios::binary);
        out << cyber::taste::to_toml(p);
    }
    cyber::taste::TasteProfile q;
    std::string                err;
    CHECK(cyber::taste::load_taste(path, &q, &err));
    CHECK(q.sha256 == p.sha256);

    CHECK(!cyber::taste::load_taste(kScratch + "/does-not-exist-taste.toml", &q, &err));
    CHECK(err.rfind("NODATA:open-failed:", 0) == 0);
    std::remove(path.c_str());
}

void test_select_never_flips_statistical_winner() {
    using namespace cyber::taste;

    CandidateEvidence measured;
    measured.id               = "measured-fast";
    measured.tost_significant = true;
    measured.effect           = 0.20;
    measured.mde              = 0.05;
    measured.taste_score      = -0.90;  // aesthetically poor
    measured.bytes            = 1u << 20;
    measured.wall_clock       = 2.0;
    measured.complexity       = 40.0;

    CandidateEvidence pretty;
    pretty.id               = "pretty-slow";
    pretty.tost_significant = false;
    pretty.effect           = 0.01;
    pretty.mde              = 0.05;
    pretty.taste_score      = 0.95;     // maximal taste
    pretty.bytes            = 1024;
    pretty.wall_clock       = 0.001;
    pretty.complexity       = 1.0;

    for (int i = 0; i < 5; ++i) {
        const Selection ab = select(measured, pretty);
        CHECK(ab.basis == SelectionBasis::StatisticalWinner);
        CHECK(ab.a_wins);

        const Selection ba = select(pretty, measured);
        CHECK(ba.basis == SelectionBasis::StatisticalWinner);
        CHECK(!ba.a_wins); /* the winner is still `measured` */
    }
    std::cout << "select(measured, pretty): " << select(measured, pretty).reason << "\n";
}

void test_select_tie_break() {
    using namespace cyber::taste;

    CandidateEvidence a;
    a.id = "a"; a.effect = 0.04; a.mde = 0.05;
    a.bytes = 1000; a.wall_clock = 0.5; a.complexity = 10;

    CandidateEvidence b;
    b.id = "b"; b.effect = 0.04; b.mde = 0.05;
    b.bytes = 2000; b.wall_clock = 0.5; b.complexity = 10;

    /* Same effect and time, half the bytes: a wins every time. */
    for (int i = 0; i < 5; ++i) {
        const Selection ab = select(a, b);
        CHECK(ab.basis == SelectionBasis::TasteTieBreak);
        CHECK(ab.a_wins);
    }
    for (int i = 0; i < 5; ++i) {
        const Selection ba = select(b, a);
        CHECK(ba.basis == SelectionBasis::TasteTieBreak);
        CHECK(!ba.a_wins);
    }

    /* Below the MDE the ratio is still ordered by the achieved effect. */
    CandidateEvidence c = a;
    c.id = "c"; c.effect = 0.02;
    CHECK(select(a, c).a_wins);
    CHECK(!select(c, a).a_wins);

    /* Exact tie: the id gives a total order independent of argument order. */
    CandidateEvidence d = a;
    d.id = "d"; /* identical metrics, id "a" < "d" */
    const Selection ad = select(a, d);
    const Selection da = select(d, a);
    CHECK(ad.a_wins);
    CHECK(!da.a_wins);
}

void test_pattern_gate() {
    using namespace cyber::taste;

    for (const char* id : {"parallel-kahn-toposort", "avx2-gather-csr", "smt-sibling-avx2"}) {
        const PatternGateResult r = gate_pattern(id);
        CHECK(r.verdict == PatternVerdict::RejectedBanned);
        CHECK(r.token == "RED:graveyard-pattern-banned");
        std::cout << id << " -> " << r.token << "\n";
    }
    for (const char* id : {"contiguous-u32-slack-scan", "avx2-popcount-closure"}) {
        const PatternGateResult r = gate_pattern(id);
        CHECK(r.verdict == PatternVerdict::AcceptedWin);
        CHECK(r.token == "ACCEPTED:verified-win");
        std::cout << id << " -> " << r.token << "\n";
    }
    const PatternGateResult unknown = gate_pattern("never-heard-of-it");
    CHECK(unknown.verdict == PatternVerdict::NoDataUnverified);
    CHECK(unknown.token == "NODATA:pattern-unverified");
}

void test_determinism() {
    const auto p    = cyber::taste::default_taste_profile();
    const std::string text =
        "Reuse existing code, measure with a control, keep the ring bounded, "
        "deterministic output, receipt digest.";
    const auto a = cyber::taste::score_text(p, text);
    const auto b = cyber::taste::score_text(p, text);
    CHECK(a.score == b.score);
    CHECK(a.hits == b.hits);
    CHECK(a.misses == b.misses);
    CHECK(a.reason == b.reason);
    CHECK(cyber::taste::to_toml(p) == cyber::taste::to_toml(p));
    CHECK(cyber::taste::taste_sha256(p) == cyber::taste::taste_sha256(p));
}

} // namespace

int main() {
    test_default_roundtrip();
    test_contrast();
    test_every_entry_cites_real_text();
    test_clamp_and_escapes();
    test_malformed();
    test_load();
    test_determinism();
    test_select_never_flips_statistical_winner();
    test_select_tie_break();
    test_pattern_gate();

    if (g_fail != 0) {
        std::cerr << g_fail << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nall taste checks passed\n";
    return 0;
}
