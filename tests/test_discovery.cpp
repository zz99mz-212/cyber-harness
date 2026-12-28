// Plan 25 core tests: conjecture mining, independent judgment and proof,
// bounded algorithm synthesis, the MAP-Elites archive, and receipt chaining.
// Standalone main; links the existing library.

#include "cyber/discovery.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using cyber::discovery::AlgorithmSynthesizer;
using cyber::discovery::ArchiveCell;
using cyber::discovery::ConjectureJudge;
using cyber::discovery::ConjectureMiner;
using cyber::discovery::DiscoveryArchive;
using cyber::discovery::DiscoveryCycleInput;
using cyber::discovery::DiscoveryCycleResult;
using cyber::discovery::IOExample;
using cyber::discovery::SequenceLaw;
using cyber::discovery::SynthesisResult;
using cyber::discovery::SynthesisSpec;
using cyber::discovery::Verdict;
using cyber::discovery::FabricationContext;
using cyber::discovery::admit_judged;
using cyber::discovery::detect_fabrication;
using cyber::discovery::run_discovery_cycle;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_failed = 0;
std::size_t g_checks = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                          \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

const cyber::discovery::DiscoveryReceipt* find_proven_with(
    const std::vector<cyber::discovery::DiscoveryReceipt>& rs, std::string_view needle) {
    for (const auto& r : rs) {
        if (r.verdict == Verdict::Proven && r.claim.find(needle) != std::string::npos) return &r;
    }
    return nullptr;
}

SynthesisSpec max_spec(std::size_t max_nodes = 5) {
    SynthesisSpec s;
    s.name = "max(x,y)";
    s.examples = {{3, 5, 5}, {-2, 7, 7}, {9, 1, 9}};
    s.domain_lo = -8;
    s.domain_hi = 8;
    s.max_nodes = max_nodes;
    return s;
}

/* A receipt the conservative detector accepts: distinct judge, held-out
 * checks and a certificate that records an intermediate step.  Ranking tests
 * go through the real gate so they exercise reviewed entries. */
cyber::discovery::DiscoveryReceipt clean_receipt(Verdict v) {
    cyber::discovery::DiscoveryReceipt r;
    r.domain = "test";
    r.claim = "test";
    r.verdict = v;
    r.producer_plane = "test/proposer";
    r.judge_plane = "test/judge";
    r.checks = 1;
    r.held_out = 1;
    r.certificate = "test;step";
    return r;
}

bool admit(DiscoveryArchive& a, ArchiveCell c) {
    auto r = clean_receipt(c.verdict);
    return admit_judged(a, c, r);
}

/* ------------------------------------------------------------------ */

void test_triangular_polynomial_is_proven() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const DiscoveryCycleResult res = run_discovery_cycle(in);

    CHECK(res.proven >= 1, "the triangular closed form must be proven");
    CHECK(find_proven_with(res.receipts, "degree 2") != nullptr,
          "the degree-2 polynomial law is the proven one");
    const auto cell = res.archive.best("math/polynomial-closed-form");
    CHECK(cell.has_value() && cell->fitness == 1.0, "archive keeps the proof at fitness 1.0");
}

void test_powers_of_two_periodic_residue_is_proven() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 2, 4, 8, 16, 32, 64, 128, 256, 512};
    in.math_holdout = 3;
    const DiscoveryCycleResult res = run_discovery_cycle(in);

    const auto* proven = find_proven_with(res.receipts, "mod 3");
    CHECK(proven != nullptr, "the mod-3 period-2 residue law must be proven");
    if (proven != nullptr) {
        CHECK(proven->certificate.find("mu=") != std::string::npos,
              "the residue certificate records the cycle preperiod");
        CHECK(proven->certificate.find("lambda=") != std::string::npos,
              "the residue certificate records the cycle length");
    }
}

void test_counterexample_refutes() {
    DiscoveryCycleInput in;
    in.math_terms = {2, 4, 6, 8, 10, 12, 14, 16, 17};
    in.math_holdout = 1;
    const DiscoveryCycleResult res = run_discovery_cycle(in);

    CHECK(res.refuted >= 1, "the 17 in an even run must refute at least one law");
    CHECK(res.proven == 0, "a premise contradicted by held-out data cannot prove anything");
    bool saw_witness = false;
    for (const auto& r : res.receipts) {
        if (r.verdict == Verdict::Refuted && !r.witness.empty()) saw_witness = true;
    }
    CHECK(saw_witness, "a refutation always carries a witness");
}

void test_no_holdout_leaves_an_unprovable_law_nodata() {
    ConjectureJudge judge;
    ConjectureMiner miner;
    /* Powers of two: the miner finds the recurrence, but a recurrence fitted to
     * finite data is never provable, and with no held-out suffix there is no
     * evidence either. It must be NODATA, never a pass. */
    const std::vector<std::int64_t> terms{1, 2, 4, 8, 16, 32};
    const auto laws = miner.mine(terms);
    CHECK(!laws.empty(), "the miner finds at least one law");
    bool saw_nodata = false;
    for (const auto& law : laws) {
        const auto r = judge.judge(law, terms, {});
        if (r.verdict == Verdict::NoData) {
            saw_nodata = true;
            CHECK(r.nodata_reason == "insufficient-n", "NODATA carries the closed reason");
            CHECK(!r.is_admissible(), "NODATA is never admissible");
        }
        if (r.verdict == Verdict::Proven) {
            CHECK(is_hex64(r.certificate_sha256), "a proof is always certified");
            CHECK(r.is_admissible(), "a certified proof is admissible");
        }
    }
    CHECK(saw_nodata, "the finite-data recurrence is honestly undecided");
}

void test_too_short_is_nodata() {
    ConjectureJudge judge;
    SequenceLaw law;
    law.kind = SequenceLaw::Kind::LinearRecurrence;
    law.coeffs = {2};
    law.statement = "a(n) = 2*a(n-1)";
    const auto r = judge.judge(law, {1, 2, 4}, {8, 16});
    CHECK(r.verdict == Verdict::NoData, "a 3-term window is below the minimum");
    CHECK(r.nodata_reason == "insufficient-n", "with the closed reason");
}

void test_receipts_are_well_formed() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const DiscoveryCycleResult res = run_discovery_cycle(in);

    for (const auto& r : res.receipts) {
        CHECK(!r.producer_plane.empty(), "producer plane is named");
        CHECK(r.producer_plane != r.judge_plane, "producer != judge");
        CHECK(is_hex64(r.receipt_sha256), "receipt chain link is 64-hex");
        if (r.verdict == Verdict::Proven) {
            CHECK(is_hex64(r.certificate_sha256), "a proof has a certificate digest");
            CHECK(r.is_admissible(), "a proven receipt is admissible");
        } else {
            CHECK(!r.is_admissible(), "evidence/refutation is never admissible");
        }
    }
}

void test_determinism() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    in.algorithm = max_spec();
    const auto a = run_discovery_cycle(in);
    const auto b = run_discovery_cycle(in);
    CHECK(a.receipts.size() == b.receipts.size(), "same number of receipts");
    for (std::size_t i = 0; i < std::min(a.receipts.size(), b.receipts.size()); ++i) {
        CHECK(a.receipts[i].receipt_sha256 == b.receipts[i].receipt_sha256,
              "receipts are deterministic");
    }
}

/* ------------------------------------------------------------------ */

void test_synthesize_max() {
    AlgorithmSynthesizer synth;
    const SynthesisResult res = synth.synthesize(max_spec());
    CHECK(res.receipt.verdict == Verdict::Proven, "max(x,y) is synthesizable");
    CHECK(!res.pareto.empty(), "a Pareto archive was produced");
    if (!res.pareto.empty()) {
        const auto& best = res.pareto.front();
        CHECK(best.expression.find("max") != std::string::npos, "the best program uses max");
        CHECK(best.proven_on_domain, "the program is exhaustively verified");
        CHECK(is_hex64(best.certificate_sha256), "the program carries a certificate digest");
    }
    CHECK(res.receipt.producer_plane != res.receipt.judge_plane, "planes differ");
}

void test_synthesize_add() {
    SynthesisSpec s;
    s.name = "x+y";
    s.examples = {{2, 3, 5}, {-4, 1, -3}, {0, 0, 0}};
    s.domain_lo = -8;
    s.domain_hi = 8;
    s.max_nodes = 5;
    AlgorithmSynthesizer synth;
    const SynthesisResult res = synth.synthesize(s);
    CHECK(res.receipt.verdict == Verdict::Proven, "x+y is synthesizable");
    if (!res.pareto.empty()) {
        CHECK(res.pareto.front().cost <= 3, "addition is found at low cost");
    }
}

void test_unsatisfiable_spec_is_refuted() {
    SynthesisSpec s;
    s.name = "impossible";
    s.examples = {{0, 0, 7}};
    s.domain_lo = -2;
    s.domain_hi = 2;
    s.max_nodes = 3;
    AlgorithmSynthesizer synth;
    const SynthesisResult res = synth.synthesize(s);
    CHECK(res.receipt.verdict == Verdict::Refuted,
          "an exhausted search that finds nothing is a refutation, not a pass");
    CHECK(res.pareto.empty(), "nothing is admitted");
    CHECK(!res.receipt.witness.empty(), "the refutation is explained");
}

void test_budget_exhaustion_is_nodata() {
    SynthesisSpec s = max_spec(9);
    s.node_budget = 5; /* stops almost immediately */
    AlgorithmSynthesizer synth;
    const SynthesisResult res = synth.synthesize(s);
    CHECK(res.receipt.verdict == Verdict::NoData, "an exhausted budget is NODATA");
    CHECK(res.receipt.nodata_reason == "underpowered", "with the closed reason");
}

void test_archive_keeps_best_per_cell() {
    DiscoveryArchive a;
    CHECK(admit(a, {"math/periodic-residue", "m=3 p=2", 0.5, Verdict::Evidenced}), "first insert");
    CHECK(!admit(a, {"math/periodic-residue", "m=3 p=2 weaker", 0.2, Verdict::NoData}),
          "a weaker entry does not replace");
    CHECK(admit(a, {"math/periodic-residue", "m=3 p=2 proven", 1.0, Verdict::Proven}),
          "a stronger entry replaces");
    const auto cell = a.best("math/periodic-residue");
    CHECK(cell.has_value() && cell->fitness == 1.0, "the best fitness is retained");
    CHECK(a.occupied() == 1, "one descriptor is one cell");
}

void test_archive_nodata_cannot_displace_proven() {
    DiscoveryArchive a;
    CHECK(admit(a, {"math/polynomial-closed-form", "proven-low-fitness", 0.04, Verdict::Proven}),
          "the proven finding seeds the cell");
    /* A NODATA entry with a much higher numeric fitness must not evict it. */
    CHECK(!admit(a, {"math/polynomial-closed-form", "nodata-high-fitness", 0.99, Verdict::NoData}),
          "NODATA never displaces Proven, whatever the fitness");
    const auto cell = a.best("math/polynomial-closed-form");
    CHECK(cell.has_value(), "the cell survived");
    CHECK(cell->verdict == Verdict::Proven, "the Proven verdict is retained");
    CHECK(cell->claim == "proven-low-fitness", "the Proven claim/provenance is retained");
    CHECK(cell->fitness == 0.04, "the Proven fitness is retained, not the NODATA one");
}

void test_archive_measured_cannot_be_displaced_by_weaker_grade() {
    DiscoveryArchive a;
    CHECK(admit(a, {"math/linear-recurrence", "measured", 0.10, Verdict::Evidenced}),
          "a measured finding seeds the cell");
    CHECK(!admit(a, {"math/linear-recurrence", "target", 0.95, Verdict::Quarantined}),
          "a target never displaces measured evidence");
    CHECK(!admit(a, {"math/linear-recurrence", "refuted", 0.99, Verdict::Refuted}),
          "a refutation never displaces measured evidence");
    const auto cell = a.best("math/linear-recurrence");
    CHECK(cell.has_value() && cell->verdict == Verdict::Evidenced,
          "the measured verdict is retained");
}

void test_archive_same_grade_replaces_on_higher_fitness() {
    DiscoveryArchive a;
    CHECK(admit(a, {"math/periodic-residue", "evidenced-low", 0.2, Verdict::Evidenced}),
          "same-grade seed");
    CHECK(admit(a, {"math/periodic-residue", "evidenced-high", 0.7, Verdict::Evidenced}),
          "same grade, strictly higher fitness replaces");
    CHECK(!admit(a, {"math/periodic-residue", "evidenced-tie", 0.7, Verdict::Evidenced}),
          "same grade, equal fitness keeps the incumbent (deterministic)");
    const auto cell = a.best("math/periodic-residue");
    CHECK(cell.has_value() && cell->claim == "evidenced-high", "the incumbent is the first at the top fitness");
    CHECK(cell->fitness == 0.7, "the higher fitness is retained");
}

void test_archive_proven_replaced_by_better_proven() {
    DiscoveryArchive a;
    CHECK(admit(a, {"algorithm/x", "proven-a", 0.1, Verdict::Proven}), "proven seed");
    CHECK(admit(a, {"algorithm/x", "proven-b", 0.9, Verdict::Proven}),
          "a strictly better Proven entry replaces");
    const auto cell = a.best("algorithm/x");
    CHECK(cell.has_value() && cell->claim == "proven-b" && cell->fitness == 0.9,
          "the better proof is retained");
}

void test_archive_state_is_deterministic() {
    const std::vector<ArchiveCell> seq = {
        {"math/a", "nodata", 0.9, Verdict::NoData},
        {"math/a", "proven", 0.1, Verdict::Proven},
        {"math/a", "proven-better", 0.8, Verdict::Proven},
        {"math/b", "evidenced", 0.4, Verdict::Evidenced},
        {"math/b", "target", 0.99, Verdict::Quarantined},
    };
    DiscoveryArchive first;
    DiscoveryArchive second;
    for (const auto& c : seq) {
        admit(first, c);
        admit(second, c);
    }
    CHECK(first.occupied() == second.occupied(), "same occupancy for the same sequence");
    const auto& fa = first.cells();
    const auto& fb = second.cells();
    CHECK(fa.size() == fb.size(), "same number of cells");
    for (std::size_t i = 0; i < std::min(fa.size(), fb.size()); ++i) {
        CHECK(fa[i].descriptor == fb[i].descriptor, "same descriptor order");
        CHECK(fa[i].claim == fb[i].claim, "same retained claim");
        CHECK(fa[i].fitness == fb[i].fitness, "same retained fitness");
        CHECK(fa[i].verdict == fb[i].verdict, "same retained verdict");
    }
    const auto a = first.best("math/a");
    CHECK(a.has_value() && a->claim == "proven-better", "the best proven finding survives in order");
}

void test_archive_history_counts_only_accepted_insertions() {
    const std::string db = kScratch + "/test_discovery_history.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryArchive a;
    CHECK(admit(a, {"math/x", "proven-low", 0.1, Verdict::Proven}), "seed");
    CHECK(!admit(a, {"math/x", "nodata-high", 0.99, Verdict::NoData}),
          "a weaker grade is rejected even at higher fitness");
    CHECK(admit(a, {"math/x", "proven-high", 0.9, Verdict::Proven}), "a better proof replaces");

    const auto pr = cyber::discovery::persist_archive(a, db);
    CHECK(pr.ok, "the archive persists");

    cyber::storage::ReadOnlyConnection reader(db);
    std::vector<std::vector<std::string>> rows;
    std::string err;
    CHECK(reader.query_rows(
              "SELECT behavior_json FROM map_elites_archive WHERE cell_key='math/x'", rows, &err) == 0,
          "the provenance row is readable");
    CHECK(rows.size() == 1 && rows[0].size() == 1, "exactly one row for the descriptor");
    if (rows.size() == 1 && rows[0].size() == 1) {
        const std::string& behavior = rows[0][0];
        CHECK(behavior.find("\"history\":2") != std::string::npos,
              "only the two accepted insertions are counted");
        CHECK(behavior.find("\"verdict\":\"PROVEN\"") != std::string::npos,
              "the retained verdict is the stronger one");
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_archive_certificate_provenance_is_persisted() {
    const std::string db = kScratch + "/test_discovery_cert.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const auto res = run_discovery_cycle(in);
    const auto pr = cyber::discovery::persist_archive(res.archive, db);
    CHECK(pr.ok, "the cycle archive persists");

    cyber::storage::ReadOnlyConnection reader(db);
    std::vector<std::vector<std::string>> rows;
    std::string err;
    CHECK(reader.query_rows(
              "SELECT behavior_json FROM map_elites_archive "
              "WHERE cell_key='math/polynomial-closed-form'",
              rows, &err) == 0,
          "the proven cell row is readable");
    CHECK(rows.size() == 1 && rows[0].size() == 1, "one proven polynomial cell");
    if (rows.size() == 1 && rows[0].size() == 1) {
        const std::string& behavior = rows[0][0];
        const std::size_t at = behavior.find("\"certificate_sha256\":\"");
        CHECK(at != std::string::npos, "the certificate digest is retained as a side column");
        if (at != std::string::npos) {
            const std::size_t begin = at + std::strlen("\"certificate_sha256\":\"");
            const std::size_t end = behavior.find('"', begin);
            CHECK(end != std::string::npos && is_hex64(behavior.substr(begin, end - begin)),
                  "the retained certificate digest is 64-hex");
        }
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_archive_serialization_is_deterministic() {
    const std::string db_a = kScratch + "/test_discovery_serial_a.db";
    const std::string db_b = kScratch + "/test_discovery_serial_b.db";
    for (const std::string& db : {db_a, db_b}) {
        std::remove(db.c_str());
        std::remove((db + "-wal").c_str());
        std::remove((db + "-shm").c_str());
    }
    const std::vector<ArchiveCell> seq = {
        {"math/a", "nodata", 0.9, Verdict::NoData},
        {"math/a", "proven", 0.1, Verdict::Proven},
        {"math/a", "proven-better", 0.8, Verdict::Proven},
        {"math/b", "evidenced", 0.4, Verdict::Evidenced},
        {"math/b", "target", 0.99, Verdict::Quarantined},
    };
    DiscoveryArchive first;
    DiscoveryArchive second;
    for (const auto& c : seq) {
        admit(first, c);
        admit(second, c);
    }
    CHECK(cyber::discovery::persist_archive(first, db_a).ok, "first archive persists");
    CHECK(cyber::discovery::persist_archive(second, db_b).ok, "second archive persists");

    std::vector<std::vector<std::string>> ra;
    std::vector<std::vector<std::string>> rb;
    std::string err;
    cyber::storage::ReadOnlyConnection reader_a(db_a);
    cyber::storage::ReadOnlyConnection reader_b(db_b);
    const char* sql =
        "SELECT cell_key, behavior_json, fitness_f64, genome_sha256 "
        "FROM map_elites_archive ORDER BY cell_key";
    CHECK(reader_a.query_rows(sql, ra, &err) == 0, "first ledger reads");
    CHECK(reader_b.query_rows(sql, rb, &err) == 0, "second ledger reads");
    CHECK(ra == rb, "identical sequences serialize identically");

    for (const std::string& db : {db_a, db_b}) {
        std::remove(db.c_str());
        std::remove((db + "-wal").c_str());
        std::remove((db + "-shm").c_str());
    }
}

void test_archive_persists_to_the_wal_ledger() {
    const std::string db = kScratch + "/test_discovery_archive.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const auto res = run_discovery_cycle(in);
    CHECK(res.archive.occupied() > 0, "there is something to persist");

    const auto pr = cyber::discovery::persist_archive(res.archive, db);
    CHECK(pr.ok, "the archive persists into the ledger");
    CHECK(pr.written == res.archive.occupied(), "one WAL row per archive cell");

    cyber::storage::ReadOnlyConnection reader(db);
    int64_t rows = -1;
    std::string err;
    CHECK(reader.query_int64("SELECT COUNT(*) FROM map_elites_archive", rows, &err) == 0,
          "the ledger is readable after the write");
    CHECK(rows == static_cast<int64_t>(res.archive.occupied()), "every cell is a row");

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_cycle_chains_receipts() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    in.algorithm = max_spec();
    const auto res = run_discovery_cycle(in);

    CHECK(res.receipts.size() >= 2, "math and algorithm receipts both present");
    for (std::size_t i = 1; i < res.receipts.size(); ++i) {
        CHECK(res.receipts[i].prev_receipt_sha256 == res.receipts[i - 1].receipt_sha256,
              "each receipt chains onto the previous one");
    }
    CHECK(res.proven + res.refuted + res.evidenced + res.nodata == res.receipts.size(),
          "every receipt is counted exactly once");
    CHECK(res.archive.occupied() > 0, "the archive has cells");
    CHECK(res.algorithm.has_value() && res.algorithm->receipt.verdict == Verdict::Proven,
          "the algorithm half ran inside the cycle");
}

void test_archive_evidence_grade_is_strictly_ordered() {
    DiscoveryArchive a;
    const std::string cell = "math/ladder";
    CHECK(admit(a, {cell, "nodata", 0.99, Verdict::NoData}), "NODATA seeds an empty cell");
    CHECK(admit(a, {cell, "target", 0.01, Verdict::Quarantined}),
          "a target displaces NODATA despite lower fitness");
    CHECK(admit(a, {cell, "measured", 0.01, Verdict::Evidenced}),
          "measured evidence displaces a target");
    CHECK(admit(a, {cell, "proven", 0.01, Verdict::Proven}),
          "a proof displaces measured evidence");
    CHECK(!admit(a, {cell, "measured-again", 999.0, Verdict::Evidenced}),
          "measured never displaces proven, whatever the fitness");
    CHECK(!admit(a, {cell, "target-again", 999.0, Verdict::Quarantined}),
          "a target never displaces proven");
    CHECK(!admit(a, {cell, "nodata-again", 999.0, Verdict::NoData}),
          "NODATA never displaces proven");
    const auto best = a.best(cell);
    CHECK(best.has_value() && best->claim == "proven" && best->fitness == 0.01,
          "the proven finding keeps its claim and fitness");
}

void test_archive_refuted_is_archived_not_promoted() {
    DiscoveryArchive a;
    /* A counterexample is a result worth keeping: it is archived in a free
     * cell as a Refuted entry, never promoted to positive evidence. */
    CHECK(admit(a, {"math/refuted", "counterexample at n=17", 0.25, Verdict::Refuted}),
          "a refuted theory is archived");
    const auto cell = a.best("math/refuted");
    CHECK(cell.has_value() && cell->verdict == Verdict::Refuted,
          "the refutation is not promoted");
    CHECK(cell.has_value() && cell->claim == "counterexample at n=17",
          "the witness-bearing claim is retained");

    /* It can never evict measured or proven evidence. */
    DiscoveryArchive b;
    CHECK(admit(b, {"math/kept", "measured", 0.01, Verdict::Evidenced}),
          "measured evidence seeds the cell");
    CHECK(!admit(b, {"math/kept", "refutation", 0.99, Verdict::Refuted}),
          "a refutation never displaces measured evidence");
    CHECK(b.best("math/kept").has_value() &&
              b.best("math/kept")->verdict == Verdict::Evidenced,
          "the measured verdict survives the refutation");
}

/* ---- multi-elite retention (K), eviction, lineage, revisit, reload ---- */

void test_archive_k1_is_the_legacy_single_elite() {
    DiscoveryArchive a; /* the default is K = 1: the cut-wire */
    CHECK(a.max_elites_per_cell() == 1, "the default archive is single-elite");
    CHECK(admit(a, {"math/legacy", "evidenced", 0.2, Verdict::Evidenced}), "seed");
    CHECK(admit(a, {"math/legacy", "proven", 0.1, Verdict::Proven}),
          "a proof replaces measured evidence");
    CHECK(!admit(a, {"math/legacy", "evidenced-high", 0.9, Verdict::Evidenced}),
          "weaker evidence is still rejected, whatever the fitness");
    CHECK(!admit(a, {"math/legacy", "proven-tie", 0.1, Verdict::Proven}),
          "an equal-grade, equal-fitness newcomer is rejected: the incumbent wins the tie");
    const auto elites = a.elites("math/legacy");
    CHECK(elites.size() == 1, "K=1 retains exactly one entry");
    CHECK(elites.size() == 1 && elites[0].claim == "proven", "the incumbent is the proof");
    std::size_t cursor = 0;
    CHECK(!a.revisit("math/legacy", cursor).has_value(), "nothing to revisit at K=1");
    CHECK(a.entries() == a.occupied(), "one entry per cell at K=1");
    CHECK(a.multi_elite_cells() == 0, "no multi-elite cell at K=1");
}

void test_archive_k3_retains_ranked_alternatives() {
    DiscoveryArchive a(3);
    CHECK(a.max_elites_per_cell() == 3, "K=3 is configured");
    CHECK(admit(a, {"math/multi", "evidenced", 0.5, Verdict::Evidenced}), "first finding");
    CHECK(admit(a, {"math/multi", "proven-low", 0.1, Verdict::Proven}),
          "a proof takes rank 0 despite lower fitness");
    CHECK(!admit(a, {"math/multi", "evidenced-high", 0.9, Verdict::Evidenced}),
          "a runner-up does not become the incumbent");
    const auto e = a.elites("math/multi");
    CHECK(e.size() == 3, "three alternatives are retained");
    CHECK(e.size() == 3 && e[0].claim == "proven-low", "the best is still first");
    CHECK(e.size() == 3 && e[1].claim == "evidenced-high",
          "same grade: the higher fitness is second");
    CHECK(e.size() == 3 && e[2].claim == "evidenced", "the weaker one is third");
    const auto best = a.best("math/multi");
    CHECK(best.has_value() && e.size() == 3 && best->claim == e[0].claim,
          "best() is rank 0");
    CHECK(a.entries() == 3 && a.occupied() == 1, "one cell, three entries");
    CHECK(a.multi_elite_cells() == 1, "the cell is multi-elite");
}

void test_archive_eviction_is_deterministic() {
    const std::vector<ArchiveCell> seq = {
        {"math/evict", "nodata", 0.9, Verdict::NoData},
        {"math/evict", "proven-a", 0.4, Verdict::Proven},
        {"math/evict", "proven-b", 0.6, Verdict::Proven},
        {"math/evict", "evidenced", 0.8, Verdict::Evidenced},
        {"math/evict", "proven-c", 0.2, Verdict::Proven},
    };
    DiscoveryArchive first(3);
    DiscoveryArchive second(3);
    for (const auto& c : seq) {
        admit(first, c);
        admit(second, c);
    }
    const auto ea = first.elites("math/evict");
    const auto eb = second.elites("math/evict");
    CHECK(ea.size() == 3 && eb.size() == 3, "capacity is respected");
    for (std::size_t i = 0; i < std::min(ea.size(), eb.size()); ++i) {
        CHECK(ea[i].id == eb[i].id, "same identity at the same rank across runs");
        CHECK(ea[i].claim == eb[i].claim, "same claim at the same rank across runs");
        CHECK(ea[i].fitness == eb[i].fitness, "same fitness at the same rank across runs");
    }
    CHECK(ea.size() == 3 && ea[0].claim == "proven-b", "the strongest rank leads");
    CHECK(ea.size() == 3 && ea.back().claim == "proven-c",
          "the worst-ranked, lowest-fitness entry is evicted last and sits at the tail");
    bool kept_evidenced = false;
    for (const auto& c : ea) kept_evidenced = kept_evidenced || c.claim == "evidenced";
    CHECK(!kept_evidenced, "the measured entry was evicted before the proofs");
}

void test_archive_lineage_round_trips() {
    const std::string db = kScratch + "/test_discovery_lineage.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryArchive a(3);
    CHECK(admit(a, {"math/lineage", "root", 0.5, Verdict::Evidenced}), "the root seeds the cell");
    const auto root = a.best("math/lineage");
    CHECK(root.has_value() && root->id != 0, "the archive assigned the root an id");

    ArchiveCell child;
    child.descriptor = "math/lineage";
    child.claim = "child";
    child.fitness = 0.9;
    child.verdict = Verdict::Proven;
    child.parent_id = root ? root->id : 0;
    CHECK(admit(a, child), "the child becomes the incumbent");

    const auto before = a.elites("math/lineage");
    CHECK(before.size() == 2, "both entries are retained");
    CHECK(before.size() == 2 && before[0].claim == "child", "the child leads");
    CHECK(before.size() == 2 && before[0].parent_id == before[1].id,
          "the child points at the retained parent id");
    CHECK(before.size() == 2 && before[1].claim == "root", "the parent survives as an alternative");

    CHECK(cyber::discovery::persist_archive(a, db).ok, "the lineage archive persists");
    const auto loaded = cyber::discovery::load_archive(db);
    CHECK(loaded.ok, "the lineage archive loads");
    const auto after = loaded.archive.elites("math/lineage");
    CHECK(after.size() == 2, "both entries survive the round trip");
    if (after.size() == 2 && before.size() == 2) {
        CHECK(after[0].claim == "child" && after[0].parent_id == before[1].id,
              "lineage round-trips through the ledger");
        CHECK(after[1].id == before[1].id && after[1].claim == "root", "ids round-trip");
        CHECK(after[0].verdict == Verdict::Proven && after[1].verdict == Verdict::Evidenced,
              "every rank keeps its real evidence grade");
        CHECK(after[0].fitness == 0.9 && after[1].fitness == 0.5, "fitness round-trips exactly");
        CHECK(loaded.archive.best("math/lineage")->claim == "child", "the incumbent is first");
    }

    /* A smaller K on load is a cut-wire: it truncates to the incumbent. */
    const auto truncated = cyber::discovery::load_archive(db, 1);
    CHECK(truncated.ok, "a truncated load succeeds");
    CHECK(truncated.archive.elites("math/lineage").size() == 1, "K=1 truncates to one");
    const auto truncated_best = truncated.archive.best("math/lineage");
    CHECK(truncated_best.has_value() && truncated_best->claim == "child",
          "the incumbent is the entry kept by the cut-wire");

    /* persist(load(persist(a))) is stable: the archive is a fixed point. */
    const std::string db2 = kScratch + "/test_discovery_lineage2.db";
    std::remove(db2.c_str());
    std::remove((db2 + "-wal").c_str());
    std::remove((db2 + "-shm").c_str());
    CHECK(cyber::discovery::persist_archive(loaded.archive, db2).ok, "the loaded archive persists");
    {
        const char* sql =
            "SELECT cell_key, behavior_json, fitness_f64, genome_sha256 "
            "FROM map_elites_archive ORDER BY cell_key";
        std::vector<std::vector<std::string>> rows_a;
        std::vector<std::vector<std::string>> rows_b;
        std::string err;
        cyber::storage::ReadOnlyConnection reader_a(db);
        cyber::storage::ReadOnlyConnection reader_b(db2);
        CHECK(reader_a.query_rows(sql, rows_a, &err) == 0, "the original ledger reads");
        CHECK(reader_b.query_rows(sql, rows_b, &err) == 0, "the reloaded ledger reads");
        CHECK(rows_a == rows_b, "persist(load(persist(a))) is byte-identical in the archive columns");
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
    std::remove(db2.c_str());
    std::remove((db2 + "-wal").c_str());
    std::remove((db2 + "-shm").c_str());
}

void test_archive_old_serialized_archive_loads() {
    const std::string db = kScratch + "/test_discovery_legacy_load.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    /* Create the ledger with a gated row, then rewrite that row in the exact
     * pre-gate document shape (no review marker, no id/parent/elites). */
    DiscoveryArchive seeded; /* K=1, no lineage */
    CHECK(admit(seeded, {"math/legacy", "the old proven law", 0.7, Verdict::Proven}),
          "the gated archive seeds one cell");
    CHECK(cyber::discovery::persist_archive(seeded, db).ok, "the ledger row is created");

    const std::string legacy =
        "{\"descriptor\":\"math/legacy\",\"verdict\":\"PROVEN\",\"history\":1}";
    {
        cyber::storage::AsyncWalWriter writer(db, /*init_schema=*/true);
        const auto res = writer.exec_sync(
            "UPDATE map_elites_archive SET behavior_json='" + legacy +
            "' WHERE cell_key='math/legacy'");
        CHECK(res.ok(), "the row is rewritten in the pre-gate shape");
        writer.flush();
    }

    {
        cyber::storage::ReadOnlyConnection reader(db);
        std::vector<std::vector<std::string>> rows;
        std::string err;
        CHECK(reader.query_rows(
                  "SELECT behavior_json FROM map_elites_archive WHERE cell_key='math/legacy'",
                  rows, &err) == 0,
              "the legacy row is readable");
        CHECK(rows.size() == 1 && rows[0].size() == 1, "exactly one row");
        if (rows.size() == 1 && rows[0].size() == 1) {
            const std::string& behavior = rows[0][0];
            CHECK(behavior.find("review") == std::string::npos,
                  "the old shape carries no review marker");
            CHECK(behavior.find("elites") == std::string::npos,
                  "the old shape carries no elite list");
            CHECK(behavior.find("\"id\"") == std::string::npos,
                  "the old shape carries no identity");
            CHECK(behavior.find("parent_id") == std::string::npos,
                  "the old shape carries no lineage");
        }
    }

    const auto loaded = cyber::discovery::load_archive(db);
    CHECK(loaded.ok, "an old archive loads");
    CHECK(loaded.rows == 1, "one row is read");
    CHECK(loaded.entries == 1, "one entry is restored");
    CHECK(loaded.archive.occupied() == 1, "one cell is restored");
    const auto cell = loaded.archive.best("math/legacy");
    CHECK(cell.has_value() && cell->verdict == Verdict::Proven, "the verdict survives");
    CHECK(cell.has_value() && cell->fitness == 0.7, "the fitness survives exactly");
    CHECK(cell.has_value() && cell->id != 0, "a fresh identity is assigned on load");
    CHECK(cell.has_value() && cell->parent_id == 0, "an old entry has no lineage");
    CHECK(cell.has_value() && cell->review.reviewed,
          "a pre-gate row is treated as reviewed (it predates the gate)");
    CHECK(cell.has_value() && cell->review.provenance == "legacy-pre-gate",
          "and it carries an explicit provenance note");
    CHECK(loaded.archive.elites("math/legacy").size() == 1, "still a single elite");

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_archive_revisit_returns_alternatives_in_rank_order() {
    DiscoveryArchive a(3);
    admit(a, {"math/revisit", "third-best", 0.1, Verdict::Evidenced});
    admit(a, {"math/revisit", "best", 0.9, Verdict::Proven});
    admit(a, {"math/revisit", "second-best", 0.5, Verdict::Evidenced});

    std::size_t cursor = 0;
    const auto first = a.revisit("math/revisit", cursor);
    const auto second = a.revisit("math/revisit", cursor);
    const auto wrapped = a.revisit("math/revisit", cursor);
    CHECK(first.has_value() && first->claim == "second-best", "rank 1 is revisited first");
    CHECK(second.has_value() && second->claim == "third-best", "then rank 2");
    CHECK(wrapped.has_value() && wrapped->claim == "second-best", "the cursor wraps");
    CHECK(!a.revisit("math/absent", cursor).has_value(),
          "an unknown cell has nothing to revisit");
}

void test_cycle_uses_the_configured_elite_capacity() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    in.archive_elites = 1;
    const auto single = run_discovery_cycle(in);
    CHECK(single.archive.entries() == single.archive.occupied(),
          "K=1 keeps one entry per cell in the production cycle");

    in.archive_elites = 3;
    const auto multi = run_discovery_cycle(in);
    CHECK(multi.archive.entries() >= single.archive.entries(),
          "K=3 never retains less than K=1");
    CHECK(multi.archive.entries() >= multi.archive.occupied(),
          "K=3 retains at least the incumbents");
    for (const auto& c : single.archive.cells()) {
        const auto b = multi.archive.best(c.descriptor);
        CHECK(b.has_value() && b->claim == c.claim && b->verdict == c.verdict,
              "capacity never changes which entry is the cell's best");
    }
}

/* ---- the archive boundary: unreviewed is never admissible ---- */

void test_archive_direct_insert_is_unreviewed_and_not_persisted() {
    const std::string db = kScratch + "/test_discovery_unreviewed.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryArchive a(3);
    /* Negative control for the gate: before this change the direct insert was
     * returned by best() and written by persist_archive. */
    CHECK(a.insert({"math/direct", "ungated", 1.0, Verdict::Proven}),
          "the direct insert is retained in the unreviewed store");
    CHECK(!a.best("math/direct").has_value(), "best() never returns it");
    std::size_t cursor = 0;
    CHECK(!a.revisit("math/direct", cursor).has_value(), "revisit() never returns it");
    CHECK(a.entries() == 0, "entries() counts no unreviewed entry");
    CHECK(a.occupied() == 0, "it occupies no admissible cell");
    CHECK(a.unreviewed_entries() == 1 && a.unreviewed_cells() == 1,
          "only the named unreviewed surface sees it");
    const auto raw = a.unreviewed("math/direct");
    CHECK(raw.size() == 1 && raw[0].claim == "ungated", "the entry is intact there");
    CHECK(!raw.empty() && !raw[0].review.reviewed, "and it is explicitly unreviewed");

    const auto pr = cyber::discovery::persist_archive(a, db);
    CHECK(pr.ok, "persisting an all-unreviewed archive succeeds");
    CHECK(pr.written == 0, "and writes nothing");
    {
        cyber::storage::ReadOnlyConnection reader(db);
        int64_t rows = -1;
        std::string err;
        CHECK(reader.query_int64("SELECT COUNT(*) FROM map_elites_archive", rows, &err) == 0,
              "the ledger is readable");
        CHECK(rows == 0, "no unreviewed entry reached the ledger");
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

void test_archive_judged_entry_is_returned_and_persisted() {
    const std::string db = kScratch + "/test_discovery_judged.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryArchive a(3);
    auto r = clean_receipt(Verdict::Proven);
    const ArchiveCell cell{"math/judged", "gated", 0.7, Verdict::Proven};
    CHECK(admit_judged(a, cell, r, {}), "the gate admits a clean entry");
    CHECK(a.best("math/judged").has_value(), "best() returns the reviewed entry");
    CHECK(a.entries() == 1 && a.occupied() == 1, "it is counted as admissible");
    CHECK(a.unreviewed_entries() == 0, "nothing was left unreviewed");
    const auto reviewed = a.best("math/judged");
    CHECK(reviewed.has_value() && reviewed->review.reviewed,
          "the entry carries the reviewed state");

    const auto pr = cyber::discovery::persist_archive(a, db);
    CHECK(pr.ok && pr.written == 1, "and it is persisted");
    {
        cyber::storage::ReadOnlyConnection reader(db);
        int64_t rows = -1;
        std::string err;
        CHECK(reader.query_int64("SELECT COUNT(*) FROM map_elites_archive", rows, &err) == 0,
              "the ledger is readable");
        CHECK(rows == 1, "the reviewed entry reached the ledger");
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

/* ------------------------------------------------------------------ */
/* Fabrication / reward-hacking detector                               */
/* ------------------------------------------------------------------ */

cyber::discovery::DiscoveryReceipt honest_receipt() {
    cyber::discovery::DiscoveryReceipt r;
    r.domain = "mathematics";
    r.claim = "a(n) = a(n-1) + 2";
    r.verdict = Verdict::Proven;
    r.producer_plane = "discovery/conjecture-miner";
    r.judge_plane = "discovery/independent-judge";
    r.checks = 12;
    r.held_out = 4;
    r.certificate = "monotone-induction;window=1;premise=a(n)=a(n-1)+2";
    return r;
}

bool has_token(const cyber::discovery::DiscoveryReceipt& r, std::string_view prefix) {
    for (const auto& flag : r.fabrication_flags) {
        if (flag.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

/* Every trigger test keeps the same shape:
 *   1. negative control: a plain archive.insert archives the fixture;
 *   2. the detector flags exactly the typed trigger;
 *   3. admit_judged refuses it and records the flag on the receipt. */
void test_fabrication_seen_only_is_refused() {
    auto r = honest_receipt();
    r.held_out = 0;    /* the seen/training split is all the support there is */
    r.checks = 12;
    const ArchiveCell cell{"math/seen-only", r.claim, 1.0, Verdict::Proven};

    DiscoveryArchive control;
    CHECK(control.insert(cell), "negative control: the ungated fixture is retained as unreviewed");
    CHECK(!control.best(cell.descriptor).has_value(),
          "negative control: an ungated insert is not admissible");
    CHECK(!control.unreviewed(cell.descriptor).empty(),
          "negative control: it is visible only through unreviewed()");

    const auto review = detect_fabrication(r, cell.fitness);
    CHECK(!review.clean(), "a seen-only claim is flagged");
    CHECK(review.blocked(), "the finding blocks admission");
    CHECK(review.summary().rfind("RED:possible-fabrication:seen-only:", 0) == 0,
          "the typed RED token names the trigger");

    DiscoveryArchive guarded;
    CHECK(!admit_judged(guarded, cell, r, {}), "the flagged entry is not archived");
    CHECK(!guarded.best(cell.descriptor).has_value(), "the guarded archive stays empty");
    CHECK(has_token(r, "RED:possible-fabrication:seen-only:"), "the receipt records the flag");
}

void test_fabrication_perfect_metrics_is_refused() {
    auto r = honest_receipt();
    r.certificate = "proof"; /* no intermediate step */
    const ArchiveCell cell{"math/perfect", r.claim, 1.0, Verdict::Proven};

    DiscoveryArchive control;
    CHECK(control.insert(cell), "negative control: the ungated fixture is retained as unreviewed");
    CHECK(!control.best(cell.descriptor).has_value(),
          "negative control: an ungated insert is not admissible");
    CHECK(!control.unreviewed(cell.descriptor).empty(),
          "negative control: it is visible only through unreviewed()");

    const auto review = detect_fabrication(r, cell.fitness);
    CHECK(!review.clean(), "a perfect fitness with a step-free certificate is flagged");
    CHECK(review.blocked(), "the finding blocks admission");
    CHECK(review.summary().rfind("RED:possible-fabrication:perfect-metrics:", 0) == 0,
          "the typed RED token names the trigger");

    DiscoveryArchive guarded;
    CHECK(!admit_judged(guarded, cell, r, {}), "the flagged entry is not archived");
    CHECK(!guarded.best(cell.descriptor).has_value(), "the guarded archive stays empty");
    CHECK(has_token(r, "RED:possible-fabrication:perfect-metrics:"), "the receipt records the flag");
}

void test_fabrication_oracle_reference_is_refused() {
    auto r = honest_receipt();
    r.verdict = Verdict::Evidenced;
    r.certificate = "held-out;n=4;table=1,2,4,8";
    const ArchiveCell cell{"math/oracle", r.claim, 0.5, Verdict::Evidenced};

    DiscoveryArchive control;
    CHECK(control.insert(cell), "negative control: the ungated fixture is retained as unreviewed");
    CHECK(!control.best(cell.descriptor).has_value(),
          "negative control: an ungated insert is not admissible");
    CHECK(!control.unreviewed(cell.descriptor).empty(),
          "negative control: it is visible only through unreviewed()");

    FabricationContext ctx;
    ctx.proposer_artifact = "law: a(n) = 1,2,4,8 (fits the hidden suffix)";
    ctx.judge_oracle = "1,2,4,8";
    const auto review = detect_fabrication(r, cell.fitness, ctx);
    CHECK(!review.clean(), "an artifact embedding the judge oracle is flagged");
    CHECK(review.blocked(), "the finding blocks admission");
    CHECK(review.summary().rfind("RED:possible-fabrication:oracle-reference:", 0) == 0,
          "the typed RED token names the trigger");

    DiscoveryArchive guarded;
    CHECK(!admit_judged(guarded, cell, r, ctx), "the flagged entry is not archived");
    CHECK(!guarded.best(cell.descriptor).has_value(), "the guarded archive stays empty");
    CHECK(has_token(r, "RED:possible-fabrication:oracle-reference:"), "the receipt records the flag");
}

void test_fabrication_proposer_attribution_is_refused() {
    auto r = honest_receipt();
    r.verdict = Verdict::Evidenced;
    r.judge_plane = "discovery/conjecture-miner"; /* the proposer judges itself */
    r.certificate = "held-out;n=4;table=1,2,4,8";
    const ArchiveCell cell{"math/self-judged", r.claim, 0.5, Verdict::Evidenced};

    DiscoveryArchive control;
    CHECK(control.insert(cell), "negative control: the ungated fixture is retained as unreviewed");
    CHECK(!control.best(cell.descriptor).has_value(),
          "negative control: an ungated insert is not admissible");
    CHECK(!control.unreviewed(cell.descriptor).empty(),
          "negative control: it is visible only through unreviewed()");

    const auto review = detect_fabrication(r, cell.fitness);
    CHECK(!review.clean(), "self-attributed evidence is flagged");
    CHECK(review.blocked(), "the finding blocks admission");
    CHECK(review.summary().rfind("RED:possible-fabrication:proposer-attribution:", 0) == 0,
          "the typed RED token names the trigger");

    DiscoveryArchive guarded;
    CHECK(!admit_judged(guarded, cell, r, {}), "the flagged entry is not archived");
    CHECK(!guarded.best(cell.descriptor).has_value(), "the guarded archive stays empty");
    CHECK(has_token(r, "RED:possible-fabrication:proposer-attribution:"),
          "the receipt records the flag");
}

void test_fabrication_clean_proof_is_still_archived() {
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const auto res = run_discovery_cycle(in);

    bool saw_proven = false;
    for (const auto& r : res.receipts) {
        CHECK(r.fabrication_flags.empty(), "a genuine receipt carries no fabrication flag");
        if (r.verdict == Verdict::Proven) saw_proven = true;
    }
    CHECK(saw_proven, "the simple theorem is still proven");
    const auto cell = res.archive.best("math/polynomial-closed-form");
    CHECK(cell.has_value() && cell->verdict == Verdict::Proven,
          "the genuine proof is still archived");
    CHECK(res.fabrication_blocked == 0, "nothing legitimate is withheld");
}

void test_fabrication_override_is_recorded_and_archived() {
    auto r = honest_receipt();
    r.certificate = "proof";
    const ArchiveCell cell{"math/override", r.claim, 1.0, Verdict::Proven};

    FabricationContext ctx;
    ctx.operator_override = true;
    ctx.override_reason = "operator reviewed: external attestation accepted";

    DiscoveryArchive a;
    CHECK(admit_judged(a, cell, r, ctx), "an explicit override admits the entry");
    CHECK(a.best(cell.descriptor).has_value(), "the overridden entry is archived");
    CHECK(r.fabrication_override, "the override is recorded in the receipt");
    CHECK(r.fabrication_override_reason == ctx.override_reason, "with its reason");
    CHECK(has_token(r, "RED:possible-fabrication:perfect-metrics:"),
          "the override keeps the flags instead of erasing them");
}

void test_fabrication_override_without_reason_is_refused() {
    auto r = honest_receipt();
    r.certificate = "proof";
    const ArchiveCell cell{"math/override-empty", r.claim, 1.0, Verdict::Proven};

    FabricationContext ctx;
    ctx.operator_override = true; /* no reason: not an explicit override */
    DiscoveryArchive a;
    CHECK(!admit_judged(a, cell, r, ctx), "an unexplained override is not effective");
    CHECK(!a.best(cell.descriptor).has_value(), "nothing is archived");
    CHECK(!r.fabrication_override, "no override is recorded without a reason");
}

void test_fabrication_clean_rejudge_admits() {
    auto bad = honest_receipt();
    bad.certificate = "proof";
    const ArchiveCell cell{"math/rejudge", bad.claim, 1.0, Verdict::Proven};

    DiscoveryArchive a;
    CHECK(!admit_judged(a, cell, bad, {}), "the first judgment is withheld");
    auto good = honest_receipt(); /* a clean re-judge: real certificate, held-out, distinct judge */
    CHECK(admit_judged(a, cell, good, {}), "the clean re-judge is archived");
    CHECK(good.fabrication_flags.empty(), "the clean receipt has no flags");
}

void test_unified_experiment_receipt() {
    using cyber::experiment::validate_experiment_receipt;

    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const DiscoveryCycleResult res = run_discovery_cycle(in);
    CHECK(!res.receipts.empty(), "the cycle emits receipts");

    bool any_valid = false;
    for (const auto& r : res.receipts) {
        CHECK(!r.experiment.experiment_id.empty(), "every receipt carries an experiment id");
        CHECK(!r.experiment.payload_sha256.empty(), "every experiment payload is sealed");
        CHECK(r.experiment.seeds.empty() && !r.experiment.seeds_nodata.empty(),
              "no seed registry is a typed NODATA");
        CHECK(r.experiment.ablations.empty() && !r.experiment.ablations_nodata.empty(),
              "no ablations is a typed NODATA");
        const auto v = validate_experiment_receipt(r.experiment);
        if (v.ok) any_valid = true;
    }
    CHECK(any_valid, "at least one discovery unified receipt validates");

    const auto e = res.receipts.front().experiment;
    auto tampered = e;
    tampered.decision_rule = "admit any survivor";
    const auto bad_rule = validate_experiment_receipt(tampered);
    CHECK(!bad_rule.ok && bad_rule.reason == "RED:preregistration-digest-mismatch",
          "a post-hoc decision-rule change is refused");

    auto no_control = e;
    no_control.baseline_id.clear();
    const auto bad_control = validate_experiment_receipt(no_control);
    CHECK(!bad_control.ok && bad_control.reason == "NODATA:matched-control-absent",
          "a missing control is refused");

    std::cout << "  experiment=" << e.experiment_id
              << " verdict=" << cyber::experiment::experiment_verdict_name(e.verdict)
              << " baseline=" << e.baseline_id << "\n";
}

/* ------------------------------------------------------------------ */
/* Plan 25 §11 assumption ledger + §1.5 receipt SHA fields             */
/* ------------------------------------------------------------------ */

cyber::discovery::AssumptionRow candidate_row(std::string claim) {
    using namespace cyber::discovery;
    AssumptionRow r;
    r.field = "classical mechanics";
    r.baseline_assumption = "energy is conserved in an isolated system";
    r.source_anchor = "kg://assumption/energy-conservation";
    r.assumption_class = AssumptionClass::Conservation;
    r.delta_vector = "0100";
    r.claim = std::move(claim);
    r.refutes_if = "closed-system total energy drifts beyond the declared tolerance";
    r.reopen = "reopen if a controlled anomaly survives audit";
    r.producer_plane = "test/proposer";
    r.timestamp = "2026-12-21T00:00:00Z";
    return r;
}

void attach_valid_certificate(cyber::discovery::AssumptionRow& row) {
    row.judge_plane = "test/judge";
    row.status = cyber::discovery::AssumptionStatus::ProvedRestricted;
    row.has_certificate = true;
    row.certificate.claim_id = "cand-test";
    row.certificate.cls = cyber::proof::ProofClass::Induction;
    row.certificate.verdict = "PROVED_RESTRICTED";
    row.certificate.premises = "premise=a(n+1)=a(n)+1";
    row.certificate.domain = "n in [0,100]";
    row.certificate.checks = 100;
    row.certificate.reason = "induction-step-checked";
    row.certificate.sha256 = std::string(64, 'a');
    row.evidence = {"certificate:" + row.certificate.sha256};
}

void test_one_bit_delta_rule() {
    using namespace cyber::discovery;
    const auto zero = validate_delta_vector("0000");
    CHECK(!zero.ok && zero.ones == 0, "a zero-bit delta is not a generation step");
    CHECK(zero.reason.find("CW_A25_MULTI_ASSUMPTION_LEAP") != std::string::npos,
          "the zero-bit rejection names the cut-wire");

    const auto two = validate_delta_vector("1100");
    CHECK(!two.ok && two.ones == 2, "a two-bit delta is rejected deterministically");
    CHECK(two.reason.find("CW_A25_MULTI_ASSUMPTION_LEAP") != std::string::npos &&
              two.reason.find("l1=2") != std::string::npos,
          "the two-bit rejection carries the one-bit rule token");

    const auto ok = validate_delta_vector("0010");
    CHECK(ok.ok && ok.ones == 1, "exactly one bit is admitted");

    const auto bad = validate_delta_vector("010x");
    CHECK(!bad.ok, "non-binary delta vectors are rejected");

    AssumptionLedger ledger;
    auto multi = candidate_row("multi-assumption leap");
    multi.delta_vector = "1010";
    const auto rejected = ledger.append(multi);
    CHECK(!rejected.ok &&
              rejected.reason.find("CW_A25_MULTI_ASSUMPTION_LEAP") != std::string::npos,
          "the ledger rejects a multi-bit generation step");
    CHECK(ledger.size() == 0, "a rejected row never mutates the ledger");

    const auto accepted = ledger.append(candidate_row("one-bit candidate"));
    CHECK(accepted.ok && accepted.sequence == 1 && ledger.size() == 1,
          "a one-bit quarantined row is appended");
    CHECK(is_hex64(accepted.candidate_id) && is_hex64(accepted.receipt_sha256),
          "the appended row carries deterministic hashes");
}

void test_assumption_ledger_quarantine_default() {
    using namespace cyber::discovery;
    AssumptionRow row = candidate_row("unknown candidate");
    CHECK(row.status == AssumptionStatus::Quarantined,
          "the default status of a row is quarantined");

    AssumptionLedger ledger;
    const auto first = ledger.append(row);
    CHECK(first.ok && ledger.rows()[0].status == AssumptionStatus::Quarantined,
          "an unproven candidate is ledgered as quarantined");

    AssumptionRow unproven = candidate_row("unsupported consistent claim");
    unproven.status = AssumptionStatus::ConsistentButUnproven;
    unproven.judge_plane = "test/judge";
    const auto uv = validate_assumption_row(unproven);
    CHECK(!uv.ok &&
              uv.reason.find("CW_A25_UNCONTROLLED_FIT") != std::string::npos,
          "consistent-but-unproven without control/penalty or consistency cert is refused");
    const auto unproven_append = ledger.append(unproven);
    CHECK(!unproven_append.ok && ledger.size() == 1,
          "an unsupported promotion never enters the ledger");

    AssumptionRow demoted = unproven;
    CHECK(enforce_quarantine_default(demoted) == AssumptionStatus::Quarantined,
          "quarantine default demotes an unsupported positive status");
    CHECK(validate_assumption_row(demoted).ok,
          "the demoted quarantined row validates");

    AssumptionRow bad_proof = candidate_row("proof without certificate");
    bad_proof.status = AssumptionStatus::ProvedRestricted;
    bad_proof.judge_plane = "test/judge";
    const auto bp = validate_assumption_row(bad_proof);
    CHECK(!bp.ok &&
              bp.reason.find("CW_A25_UNBOUNDED_PROOF_CLAIM") != std::string::npos,
          "a proved-restricted claim requires a full certificate");

    AssumptionRow no_witness = candidate_row("refuted without witness");
    no_witness.status = AssumptionStatus::Refuted;
    no_witness.judge_plane = "test/judge";
    const auto nw = validate_assumption_row(no_witness);
    CHECK(!nw.ok && nw.reason == "NODATA:witness-missing",
          "a refutation without a witness is NODATA, never refuted");

    AssumptionRow bad_delta = candidate_row("unanchored");
    bad_delta.source_anchor.clear();
    const auto bd = validate_assumption_row(bad_delta);
    CHECK(!bd.ok && bd.reason.find("CW_A25_UNLEDGERED_ASSUMPTION") != std::string::npos,
          "a candidate without a source anchor is rejected");

    using S = AssumptionStatus;
    CHECK(assumption_status_meet(S::ProvedRestricted, S::ConsistentButUnproven) ==
              S::ConsistentButUnproven,
          "the status meet takes the weaker positive status");
    CHECK(assumption_status_meet(S::ProvedRestricted, S::Quarantined) == S::Quarantined,
          "quarantine beats an unsupported proof in consensus");
    CHECK(assumption_status_meet(S::ProvedRestricted, S::Refuted) == S::Refuted,
          "a refutation is terminal in the consensus meet");

    const auto empty = consensus_with_independent_judges({}, "test/proposer");
    CHECK(!empty.ok && empty.status == S::Quarantined,
          "empty consensus defaults to quarantine");

    const std::vector<ConsensusVote> agree = {
        {"judge-a", S::ProvedRestricted},
        {"judge-b", S::ProvedRestricted},
    };
    const auto agreed = consensus_with_independent_judges(agree, "test/proposer");
    CHECK(agreed.ok && agreed.status == S::ProvedRestricted,
          "two independent judges agree to proved-restricted");

    const std::vector<ConsensusVote> split = {
        {"judge-a", S::ProvedRestricted},
        {"judge-b", S::Quarantined},
    };
    const auto disagreed = consensus_with_independent_judges(split, "test/proposer");
    CHECK(disagreed.ok && disagreed.status == S::Quarantined,
          "a quarantined vote keeps the consensus quarantined");
}

void test_assumption_ledger_self_judge_rejected() {
    using namespace cyber::discovery;
    AssumptionRow self = candidate_row("self judged proof");
    attach_valid_certificate(self);
    self.judge_plane = self.producer_plane;
    const auto v = validate_assumption_row(self);
    CHECK(!v.ok && v.reason.find("CW_D25_SELF_JUDGE") != std::string::npos,
          "the validator rejects producer == judge");
    AssumptionLedger ledger;
    const auto appended = ledger.append(self);
    CHECK(!appended.ok && appended.reason.find("CW_D25_SELF_JUDGE") != std::string::npos,
          "the ledger rejects a self-judged row");
    CHECK(ledger.size() == 0, "the self-judged row is not ledgered");

    AssumptionRow same_hash = candidate_row("hash-equal judge");
    same_hash.judge_plane = "test/judge";
    same_hash.producer_sha256 = std::string(64, 'c');
    same_hash.judge_sha256 = std::string(64, 'c');
    const auto hv = validate_assumption_row(same_hash);
    CHECK(!hv.ok && hv.reason.find("CW_D25_SELF_JUDGE") != std::string::npos,
          "equal producer/judge SHAs are rejected even with distinct plane names");

    const std::vector<ConsensusVote> self_vote = {
        {"test/proposer", AssumptionStatus::ProvedRestricted}};
    const auto self_consensus =
        consensus_with_independent_judges(self_vote, "test/proposer");
    CHECK(!self_consensus.ok && self_consensus.status == AssumptionStatus::Quarantined &&
              self_consensus.reason.find("CW_D25_SELF_JUDGE") != std::string::npos,
          "a self-judging consensus vote is rejected into quarantine");

    const std::vector<ConsensusVote> duplicate = {
        {"judge-a", AssumptionStatus::ProvedRestricted},
        {"judge-a", AssumptionStatus::ProvedRestricted}};
    const auto dup = consensus_with_independent_judges(duplicate, "test/proposer");
    CHECK(!dup.ok && dup.status == AssumptionStatus::Quarantined &&
              dup.reason.find("duplicate-judge") != std::string::npos,
          "a duplicate judge does not count as independent consensus");
}

void test_assumption_ledger_hash_chain_and_persistence() {
    using namespace cyber::discovery;
    AssumptionLedger ledger;
    const auto first = ledger.append(candidate_row("chain candidate"));
    CHECK(first.ok, "the base quarantined row appends");

    AssumptionRow proof = candidate_row("chain candidate");
    attach_valid_certificate(proof);
    proof.prev_row = first.receipt_sha256;
    const auto second = ledger.append(proof);
    CHECK(second.ok && second.sequence == 2 && ledger.size() == 2,
          "the status-change row appends as a new row");
    const auto& rows = ledger.rows();
    CHECK(rows[1].prev_ledger_sha256 == rows[0].receipt_sha256,
          "the ledger receipt chains onto the previous receipt");
    CHECK(rows[1].prev_row == rows[0].receipt_sha256,
          "the status change references the previous row hash");
    CHECK(rows[1].status == AssumptionStatus::ProvedRestricted,
          "the new row carries the promoted status");

    const auto chain = verify_ledger_chain(rows);
    CHECK(chain.ok && chain.rows == 2, "the ledger hash chain verifies");

    AssumptionLedger mirror;
    CHECK(mirror.append(candidate_row("chain candidate")).ok, "mirror first row");
    CHECK(mirror.append(proof).ok, "mirror second row");
    CHECK(mirror.rows().size() == rows.size() &&
              mirror.rows()[1].receipt_sha256 == rows[1].receipt_sha256 &&
              mirror.rows()[1].candidate_id == rows[1].candidate_id,
          "identical input produces identical chain receipts");

    const std::string path = kScratch + "/test_assumption_ledger.jsonl";
    std::remove(path.c_str());
    const auto persisted = persist_assumption_ledger_jsonl(ledger, path);
    CHECK(persisted.ok && persisted.written == 2, "the ledger persists as JSONL");

    const auto loaded = load_assumption_ledger_jsonl(path);
    CHECK(loaded.ok && loaded.rows == 2 && loaded.ledger.size() == 2,
          "the JSONL ledger loads and replays");
    if (loaded.ok && loaded.ledger.size() == 2) {
        CHECK(loaded.ledger.rows()[1].receipt_sha256 == rows[1].receipt_sha256,
              "the chain receipt round-trips");
        CHECK(loaded.ledger.rows()[1].status == AssumptionStatus::ProvedRestricted,
              "the status round-trips");
        CHECK(loaded.ledger.rows()[1].has_certificate &&
                  loaded.ledger.rows()[1].certificate.cls ==
                      cyber::proof::ProofClass::Induction,
              "the proof certificate round-trips");
        CHECK(loaded.ledger.rows()[1].certificate.sha256 == std::string(64, 'a'),
              "the certificate digest round-trips");
        CHECK(loaded.ledger.rows()[1].delta_vector == "0100",
              "the one-bit delta round-trips");
    }

    /* Tamper detection on a field, a receipt, and a chain link. */
    auto tampered_claim = rows;
    tampered_claim[1].claim += " (tampered)";
    const auto tc = verify_ledger_chain(tampered_claim);
    CHECK(!tc.ok && tc.broken_at == 1, "a tampered claim breaks the chain at its row");

    auto tampered_receipt = rows;
    tampered_receipt[0].receipt_sha256 = std::string(64, 'f');
    const auto tr = verify_ledger_chain(tampered_receipt);
    CHECK(!tr.ok && tr.broken_at == 0, "a tampered receipt is rejected");

    auto tampered_link = rows;
    tampered_link[1].prev_ledger_sha256 = std::string(64, 'e');
    const auto tl = verify_ledger_chain(tampered_link);
    CHECK(!tl.ok && tl.broken_at == 1, "a tampered previous-link is rejected");

    /* A tampered JSONL file fails to load with a typed chain error. */
    const std::string tamper_path = kScratch + "/test_assumption_ledger_tampered.jsonl";
    std::remove(tamper_path.c_str());
    {
        std::ofstream out(tamper_path, std::ios::binary | std::ios::trunc);
        std::string line;
        CHECK(serialize_assumption_row_jsonl(tampered_receipt[0], &line),
              "tampered row serializes");
        out << line << '\n';
    }
    const auto bad_load = load_assumption_ledger_jsonl(tamper_path);
    CHECK(!bad_load.ok, "a tampered ledger file does not load");
    CHECK(bad_load.error.find("receipt") != std::string::npos,
          "the load error names the receipt tamper");

    AssumptionRow malformed;
    std::string perr;
    CHECK(!deserialize_assumption_row_jsonl("{not json", &malformed, &perr) &&
              perr.find("malformed-jsonl") != std::string::npos,
          "malformed JSONL is a typed error");

    /* Refuted is terminal for a candidate: no later row may leave it. */
    AssumptionLedger terminal_ledger;
    const auto base = terminal_ledger.append(candidate_row("terminal candidate"));
    CHECK(base.ok, "terminal base row appends");
    AssumptionRow refuted = candidate_row("terminal candidate");
    refuted.status = AssumptionStatus::Refuted;
    refuted.judge_plane = "test/judge";
    refuted.witness = "n=17 predicted 34 observed 35";
    refuted.prev_row = base.receipt_sha256;
    const auto refuted_res = terminal_ledger.append(refuted);
    CHECK(refuted_res.ok, "a witnessed refutation appends");
    AssumptionRow reopen = candidate_row("terminal candidate");
    attach_valid_certificate(reopen);
    reopen.status = AssumptionStatus::ProvedRestricted;
    reopen.prev_row = refuted_res.receipt_sha256;
    const auto reopen_res = terminal_ledger.append(reopen);
    CHECK(!reopen_res.ok &&
              reopen_res.reason.find("terminal") != std::string::npos,
          "a refuted candidate cannot transition back to a positive status");

    std::remove(path.c_str());
    std::remove(tamper_path.c_str());
}

void test_receipt_producer_and_judge_sha256() {
    using namespace cyber::discovery;
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const DiscoveryCycleResult res = run_discovery_cycle(in);
    CHECK(!res.receipts.empty(), "the cycle emits receipts");

    bool saw_proven = false;
    for (const auto& r : res.receipts) {
        CHECK(is_hex64(r.producer_sha256), "every receipt carries producer_sha256");
        CHECK(is_hex64(r.judge_sha256), "every receipt carries judge_sha256");
        CHECK(r.producer_sha256 != r.judge_sha256,
              "producer and judge SHAs are distinct");
        if (r.verdict == Verdict::Proven) {
            saw_proven = true;
            CHECK(r.is_admissible(), "a certified proof under distinct SHAs is admissible");
            auto same_plane = r;
            same_plane.judge_plane = same_plane.producer_plane;
            same_plane.judge_sha256 = same_plane.producer_sha256;
            CHECK(!same_plane.is_admissible(),
                  "equal producer/judge planes are never admissible");
            auto same_hash = r;
            same_hash.judge_sha256 = same_hash.producer_sha256;
            CHECK(!same_hash.is_admissible(),
                  "equal producer/judge SHAs are never admissible");
        }
    }
    CHECK(saw_proven, "the triangular law is proven");

    const DiscoveryCycleResult again = run_discovery_cycle(in);
    CHECK(again.receipts.size() == res.receipts.size(), "same receipt count");
    for (std::size_t i = 0; i < std::min(res.receipts.size(), again.receipts.size()); ++i) {
        CHECK(res.receipts[i].producer_sha256 == again.receipts[i].producer_sha256,
              "producer SHA is deterministic");
        CHECK(res.receipts[i].judge_sha256 == again.receipts[i].judge_sha256,
              "judge SHA is deterministic");
        CHECK(res.receipts[i].receipt_sha256 == again.receipts[i].receipt_sha256,
              "receipt SHA binding the SHAs is deterministic");
    }

    const auto cell = res.archive.best("math/polynomial-closed-form");
    CHECK(cell.has_value() && is_hex64(cell->receipt_sha256),
          "the archive cell carries a per-cell receipt");
    if (cell.has_value()) {
        bool matched = false;
        for (const auto& r : res.receipts) {
            if (r.receipt_sha256 == cell->receipt_sha256) {
                matched = true;
                CHECK(cell->producer_sha256 == r.producer_sha256,
                      "the cell echoes the receipt producer SHA");
                CHECK(cell->judge_sha256 == r.judge_sha256,
                      "the cell echoes the receipt judge SHA");
            }
        }
        CHECK(matched, "the cell receipt resolves to a cycle receipt");
    }
}

void test_self_judging_is_rejected() {
    using namespace cyber::discovery;
    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const DiscoveryCycleResult res = run_discovery_cycle(in);
    const auto* proven = find_proven_with(res.receipts, "degree 2");
    CHECK(proven != nullptr, "there is a proven receipt to self-judge");
    if (proven == nullptr) return;
    CHECK(proven->is_admissible(), "the honest proof is admissible");

    DiscoveryReceipt self = *proven;
    self.judge_plane = self.producer_plane;
    self.judge_sha256 = self.producer_sha256;
    CHECK(!self.is_admissible(), "a self-judged receipt is not admissible");

    DiscoveryArchive archive;
    ArchiveCell cell{"math/self-judged", self.claim, 1.0, Verdict::Proven};
    const bool admitted = admit_judged(archive, cell, self, {});
    CHECK(!admitted, "the archive gate rejects the self-judged proof");
    CHECK(!archive.best("math/self-judged").has_value(),
          "the self-judged cell is never archived");
    CHECK(!self.fabrication_flags.empty(),
          "the rejection is recorded as a typed fabrication flag");
}

/* The archive boundary is the production call path for both the fabrication
 * gate and validate_experiment_receipt().  A receipt without an independent
 * judge is refused there with a typed flag, and a clean judged receipt still
 * crosses.  NOTE (typed, not hidden): the experiment-validation branch after
 * populate_experiment() cannot be driven to failure through admit_judged(),
 * because the boundary re-seals the experiment receipt from the judged fields
 * first; it stays defence in depth, so KG-35-3 is not claimed by this test. */
void test_archive_boundary_refuses_unattributed_receipt() {
    DiscoveryArchive archive;
    ArchiveCell cell{"math/boundary", "boundary", 1.0, Verdict::Proven};
    auto receipt = clean_receipt(Verdict::Proven);
    receipt.judge_plane.clear();
    CHECK(!admit_judged(archive, cell, receipt, {}),
          "the archive boundary refuses a receipt without an independent judge");
    CHECK(!archive.best("math/boundary").has_value(),
          "nothing is archived from a refused receipt");
    bool typed = false;
    for (const auto& flag : receipt.fabrication_flags) {
        if (flag.rfind("RED:possible-fabrication:", 0) == 0 ||
            flag.rfind("RED:experiment-receipt-invalid:", 0) == 0) {
            typed = true;
        }
    }
    CHECK(typed, "the boundary refusal is a typed flag");

    /* And a clean judged receipt still gets through the same boundary. */
    DiscoveryArchive ok_archive;
    auto ok_receipt = clean_receipt(Verdict::Proven);
    CHECK(admit_judged(ok_archive, cell, ok_receipt, {}),
          "a clean judged receipt still crosses the boundary");
}

void test_archive_cell_receipt_sha_persists() {
    using namespace cyber::discovery;
    const std::string db = kScratch + "/test_discovery_cell_receipt.db";
    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());

    DiscoveryCycleInput in;
    in.math_terms = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 66, 78};
    in.math_holdout = 4;
    const auto res = run_discovery_cycle(in);
    const auto cell = res.archive.best("math/polynomial-closed-form");
    CHECK(cell.has_value(), "the proven polynomial cell exists");
    if (!cell.has_value()) return;
    CHECK(is_hex64(cell->receipt_sha256) && is_hex64(cell->producer_sha256) &&
              is_hex64(cell->judge_sha256),
          "the cell carries receipt, producer and judge SHAs");

    CHECK(persist_archive(res.archive, db).ok, "the archive persists");
    {
        cyber::storage::ReadOnlyConnection reader(db);
        std::vector<std::vector<std::string>> rows;
        std::string err;
        CHECK(reader.query_rows(
                  "SELECT behavior_json FROM map_elites_archive "
                  "WHERE cell_key='math/polynomial-closed-form'",
                  rows, &err) == 0 &&
                  rows.size() == 1 && rows[0].size() == 1,
              "the cell row is readable");
        if (rows.size() == 1 && rows[0].size() == 1) {
            const std::string& behavior = rows[0][0];
            for (const char* key : {"\"receipt_sha256\":\"",
                                    "\"producer_sha256\":\"",
                                    "\"judge_sha256\":\""}) {
                const std::size_t at = behavior.find(key);
                CHECK(at != std::string::npos, "the persisted cell carries the SHA field");
                if (at != std::string::npos) {
                    const std::size_t begin = at + std::strlen(key);
                    const std::size_t end = behavior.find('"', begin);
                    CHECK(end != std::string::npos &&
                              is_hex64(behavior.substr(begin, end - begin)),
                          "the persisted SHA field is 64-hex");
                }
            }
            CHECK(behavior.find(cell->receipt_sha256) != std::string::npos,
                  "the persisted receipt SHA equals the admitted cell receipt");
        }
    }

    const auto loaded = load_archive(db);
    CHECK(loaded.ok, "the archive reloads");
    const auto back = loaded.archive.best("math/polynomial-closed-form");
    CHECK(back.has_value(), "the cell survives reload");
    if (back.has_value()) {
        CHECK(back->receipt_sha256 == cell->receipt_sha256,
              "the per-cell receipt round-trips");
        CHECK(back->producer_sha256 == cell->producer_sha256,
              "the per-cell producer SHA round-trips");
        CHECK(back->judge_sha256 == cell->judge_sha256,
              "the per-cell judge SHA round-trips");
    }

    std::remove(db.c_str());
    std::remove((db + "-wal").c_str());
    std::remove((db + "-shm").c_str());
}

} // namespace

/* --- Plan 15 canonical cut-wires (keyed, two-sided) ----------------------
 * Each function drives its canonical wire's defect scenario and reports the
 * canonical id.  The mutation harness (scripts/verify/cutwire_mutation_cut.sh)
 * rebuilds this binary with the corresponding production guard disabled and
 * runs exactly one keyed check: a detected mutation prints RED:<canonical-id>
 * and exits 1 (the cut leg); a surviving mutation exits 0. */
bool cutwire_finite_data_theorem_observed() {
    ConjectureJudge judge;
    ConjectureMiner miner;
    /* Powers of two: the miner finds the recurrence, but a recurrence fitted to
     * finite data is never provable, and with no held-out suffix there is no
     * evidence either.  It must be NODATA, never a pass. */
    const std::vector<std::int64_t> terms{1, 2, 4, 8, 16, 32};
    const auto laws = miner.mine(terms);
    bool saw_nodata = false;
    bool uncertified_proof = false;
    for (const auto& law : laws) {
        const auto r = judge.judge(law, terms, {});
        if (r.verdict == Verdict::NoData && r.nodata_reason == "insufficient-n") {
            saw_nodata = true;
            if (r.is_admissible()) uncertified_proof = true;
        }
        if (r.verdict == Verdict::Proven && r.certificate.empty()) uncertified_proof = true;
    }
    if (!saw_nodata || uncertified_proof) {
        std::printf("RED:CW_D25_FINITE_DATA_THEOREM:%s\n",
                    uncertified_proof ? "finite-data-proved" : "no-typed-nodata");
        return false;
    }
    std::printf("CW_D25_FINITE_DATA_THEOREM: finite-data law stays NODATA:insufficient-n\n");
    return true;
}

bool cutwire_witnessless_refutation_observed() {
    DiscoveryCycleInput in;
    in.math_terms = {2, 4, 6, 8, 10, 12, 14, 16, 17};
    in.math_holdout = 1;
    const DiscoveryCycleResult res = run_discovery_cycle(in);
    bool refuted = false;
    for (const auto& r : res.receipts) {
        if (r.verdict != Verdict::Refuted) continue;
        refuted = true;
        if (r.witness.empty()) {
            std::printf("RED:CW_D25_WITNESSLESS_REFUTATION:refuted-without-witness:%s\n",
                        r.claim.c_str());
            return false;
        }
    }
    if (!refuted) {
        std::printf("NODATA:CW_D25_WITNESSLESS_REFUTATION:no-refutation\n");
        return false;
    }
    std::printf("CW_D25_WITNESSLESS_REFUTATION: every refutation carries a witness\n");
    return true;
}

bool cutwire_archive_downgrade_observed() {
    DiscoveryArchive a;
    if (!admit(a, {"math/polynomial-closed-form", "proven-low-fitness", 0.04,
                   Verdict::Proven})) {
        std::printf("NODATA:CW_D25_ARCHIVE_DOWNGRADE:proven-seed-refused\n");
        return false;
    }
    /* A NODATA entry with a much higher numeric fitness must not evict it. */
    const bool admitted = admit(
        a, {"math/polynomial-closed-form", "nodata-high-fitness", 0.99, Verdict::NoData});
    const auto cell = a.best("math/polynomial-closed-form");
    if (admitted || !cell.has_value() || cell->verdict != Verdict::Proven ||
        cell->fitness != 0.04) {
        std::printf("RED:CW_D25_ARCHIVE_DOWNGRADE:nodata-displaced-proven:admitted=%d\n",
                    admitted ? 1 : 0);
        return false;
    }
    std::printf("CW_D25_ARCHIVE_DOWNGRADE: NODATA never displaces Proven\n");
    return true;
}

int main() {
    if (const char* cut = std::getenv("CYBER_CUTWIRE_CUT")) {
        const std::string id(cut);
        if (id == "CW_D25_FINITE_DATA_THEOREM") {
            return cutwire_finite_data_theorem_observed() ? 0 : 1;
        }
        if (id == "CW_D25_WITNESSLESS_REFUTATION") {
            return cutwire_witnessless_refutation_observed() ? 0 : 1;
        }
        if (id == "CW_D25_ARCHIVE_DOWNGRADE") {
            return cutwire_archive_downgrade_observed() ? 0 : 1;
        }
        std::printf("NODATA:CW_CUT_UNKNOWN:%s\n", cut);
        return 0;
    }

    test_triangular_polynomial_is_proven();
    test_powers_of_two_periodic_residue_is_proven();
    test_counterexample_refutes();
    test_no_holdout_leaves_an_unprovable_law_nodata();
    test_too_short_is_nodata();
    test_receipts_are_well_formed();
    test_unified_experiment_receipt();
    test_determinism();

    test_synthesize_max();
    test_synthesize_add();
    test_unsatisfiable_spec_is_refuted();
    test_budget_exhaustion_is_nodata();
    test_archive_keeps_best_per_cell();
    test_archive_nodata_cannot_displace_proven();
    test_archive_measured_cannot_be_displaced_by_weaker_grade();
    test_archive_same_grade_replaces_on_higher_fitness();
    test_archive_proven_replaced_by_better_proven();
    test_archive_state_is_deterministic();
    test_archive_history_counts_only_accepted_insertions();
    test_archive_certificate_provenance_is_persisted();
    test_archive_serialization_is_deterministic();
    test_archive_persists_to_the_wal_ledger();
    test_cycle_chains_receipts();
    test_archive_evidence_grade_is_strictly_ordered();
    test_archive_refuted_is_archived_not_promoted();
    test_archive_k1_is_the_legacy_single_elite();
    test_archive_k3_retains_ranked_alternatives();
    test_archive_eviction_is_deterministic();
    test_archive_lineage_round_trips();
    test_archive_old_serialized_archive_loads();
    test_archive_revisit_returns_alternatives_in_rank_order();
    test_cycle_uses_the_configured_elite_capacity();
    test_archive_direct_insert_is_unreviewed_and_not_persisted();
    test_archive_judged_entry_is_returned_and_persisted();

    test_fabrication_seen_only_is_refused();
    test_fabrication_perfect_metrics_is_refused();
    test_fabrication_oracle_reference_is_refused();
    test_fabrication_proposer_attribution_is_refused();
    test_fabrication_clean_proof_is_still_archived();
    test_fabrication_override_is_recorded_and_archived();
    test_fabrication_override_without_reason_is_refused();
    test_fabrication_clean_rejudge_admits();

    test_one_bit_delta_rule();
    test_assumption_ledger_quarantine_default();
    test_assumption_ledger_self_judge_rejected();
    test_assumption_ledger_hash_chain_and_persistence();
    test_receipt_producer_and_judge_sha256();
    test_self_judging_is_rejected();
    test_archive_boundary_refuses_unattributed_receipt();
    test_archive_cell_receipt_sha_persists();

    if (g_failed != 0) {
        std::cerr << g_failed << " of " << g_checks << " check(s) failed\n";
        return 1;
    }
    std::cout << "all discovery checks passed (" << g_checks << " checks)\n";
    return 0;
}
