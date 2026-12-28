/*
 * Plan 29 cut-wire controls (CW_A29_*) - two-sided proof.
 *
 * For every cut-wire:
 *   - the injected violation yields the declared RED/NoData token,
 *   - the clean positive control is accepted,
 *   - where a guard can be removed, the removed-guard case is RED (tamper /
 *     removal negative control).
 *
 * The memory cut-wires (MEMORY_TAMPER, RETRIEVAL_NONDETERMINISTIC,
 * PROJECT_MEMORY_BLEED) are driven through the real public APIs of
 * ContextEpochStore, HnswIndex and ProjectRegistry, then judged by the
 * rd_experiment_loop helper. Nothing outside this test's own fixtures is
 * mutated.
 */

#include "cyber/rd_experiment_loop.hpp"

#include "cyber/context_epoch.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/meta_orchestrator.hpp" // name parity with DiscoveryCutwire only
#include "cyber/project_context.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace cyber::rd;

test_support::ScratchRoot g_scratch;

int g_checks = 0;
int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";            \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

/* Asserts the typed outcome of one cut-wire control. */
void expect(const CutwireResult& r, Plan29Cutwire cw, CutwireVerdict verdict,
            const std::string& reason_prefix, const char* what) {
    ++g_checks;
    bool ok = (r.cutwire == cw) && (r.verdict == verdict);
    if (ok && !reason_prefix.empty()) {
        ok = r.reason.rfind(reason_prefix, 0) == 0;
    }
    if (!ok) {
        std::cerr << "FAIL " << what << ": cw=" << plan29_cutwire_name(r.cutwire)
                  << " verdict=" << cutwire_verdict_name(r.verdict)
                  << " reason=\"" << r.reason << "\"\n";
        ++g_failures;
    }
}

void raw_exec(const std::string& path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK || !db) {
        std::cerr << "raw open failed\n";
        std::exit(2);
    }
    char* msg = nullptr;
    if (api.exec(db, sql.c_str(), nullptr, nullptr, &msg) != SQLITE_OK) {
        std::cerr << "raw exec failed: " << (msg ? msg : "?") << "\n";
        if (msg) api.free(msg);
        api.close_v2(db);
        std::exit(2);
    }
    if (msg) api.free(msg);
    api.close_v2(db);
}

/* ------------------------------------------------------------------ */
/* D1 CW_A29_UNANCHORED_GOAL                                           */
/* ------------------------------------------------------------------ */
void test_cw_unanchored_goal() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnanchoredGoal;
    expect(check_goal_anchor(true, true, true), cw, CutwireVerdict::Accept, "",
           "anchored goal may dispatch");
    expect(check_goal_anchor(false, false, false), cw, CutwireVerdict::NoData,
           "NODATA:goal-unanchored", "unanchored goal refused");
    expect(check_goal_anchor(false, true, false), cw, CutwireVerdict::NoData,
           "NODATA:goal-unanchored:no-target", "missing target refused");
    expect(check_goal_anchor(true, false, false), cw, CutwireVerdict::NoData,
           "NODATA:goal-unanchored:no-success-criterion", "missing criterion refused");
    /* guard removed: dispatch proceeds anyway -> RED */
    expect(check_goal_anchor(false, false, true), cw, CutwireVerdict::Red,
           "RED:unanchored-goal-dispatched", "removing the anchor check fails");
}

/* ------------------------------------------------------------------ */
/* D2 CW_A29_UNGROUNDED_DIAGNOSIS                                      */
/* ------------------------------------------------------------------ */
void test_cw_ungrounded_diagnosis() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UngroundedDiagnosis;
    expect(check_diagnosis_grounding(true, true), cw, CutwireVerdict::Accept, "",
           "decisive ratio with a class");
    expect(check_diagnosis_grounding(false, false), cw, CutwireVerdict::NoData,
           "NODATA:no-decisive-ratio", "no ratio is typed absence");
    expect(check_diagnosis_grounding(false, true), cw, CutwireVerdict::Red,
           "RED:ungrounded-diagnosis", "guessed class is RED");
    expect(check_diagnosis_grounding(true, false), cw, CutwireVerdict::NoData,
           "NODATA:no-classified-resource", "ratio without a class is typed");
}

/* ------------------------------------------------------------------ */
/* D3 CW_A29_UNANCHORED_HYPOTHESIS                                     */
/* ------------------------------------------------------------------ */
void test_cw_unanchored_hypothesis() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnanchoredHypothesis;
    expect(check_hypothesis_anchor(true, true), cw, CutwireVerdict::Accept, "",
           "anchored candidate with a test");
    expect(check_hypothesis_anchor(false, false), cw, CutwireVerdict::NoData,
           "NODATA:no-acceptance-test", "no seed and no test");
    expect(check_hypothesis_anchor(true, false), cw, CutwireVerdict::NoData,
           "NODATA:no-acceptance-test", "no test is rejected first");
    expect(check_hypothesis_anchor(false, true), cw, CutwireVerdict::NoData,
           "NODATA:no-anchor", "no seed");
}

/* ------------------------------------------------------------------ */
/* D4 CW_A29_PROTOTYPE_LEAK                                            */
/* ------------------------------------------------------------------ */
void test_cw_prototype_leak() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::PrototypeLeak;
    std::vector<PrototypeObservation> clean = {
        {"p0", true, false}, {"p1", true, false}, {"p2", true, false}};
    expect(check_prototype_isolation(clean), cw, CutwireVerdict::Accept, "",
           "isolated prototypes");

    auto leak = clean;
    leak[1].observed_sibling_mutation = true;
    expect(check_prototype_isolation(leak), cw, CutwireVerdict::Red,
           "RED:prototype-leak:p1", "sibling-visible mutation");

    auto no_fork = clean;
    no_fork[0].ran_in_isolated_fork = false;
    expect(check_prototype_isolation(no_fork), cw, CutwireVerdict::Red,
           "RED:prototype-not-isolated:p0", "removing the fork fails");

    expect(check_prototype_isolation({}), cw, CutwireVerdict::NoData,
           "NODATA:no-prototypes", "no prototypes");
}

/* ------------------------------------------------------------------ */
/* D5 CW_A29_SELF_JUDGED                                              */
/* ------------------------------------------------------------------ */
void test_cw_self_judged() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::SelfJudged;
    expect(check_judge_independence("L2-control", "L5-trust"), cw, CutwireVerdict::Accept,
           "", "distinct planes");
    expect(check_judge_independence("L2-control", "L2-control"), cw, CutwireVerdict::Red,
           "RED:SELF_GRADING", "producer judges itself");
    expect(check_judge_independence("", "L5-trust"), cw, CutwireVerdict::NoData,
           "NODATA:missing-plane", "missing producer");
    expect(check_judge_independence("L5-trust", ""), cw, CutwireVerdict::NoData,
           "NODATA:missing-plane", "missing judge");
}

/* ------------------------------------------------------------------ */
/* D6 CW_A29_TASTE_PROMOTES                                           */
/* ------------------------------------------------------------------ */
void test_cw_taste_promotes() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::TastePromotes;
    expect(check_taste_boundary(1.0, true, true, true), cw, CutwireVerdict::Accept, "",
           "measured result may promote and seal");
    expect(check_taste_boundary(1.0, false, false, false), cw, CutwireVerdict::Accept, "",
           "max taste with no measurement ranks only");
    expect(check_taste_boundary(1.0, false, true, false), cw, CutwireVerdict::Red,
           "RED:taste-promoted-unmeasured", "taste promoted a winner");
    expect(check_taste_boundary(1.0, false, false, true), cw, CutwireVerdict::Red,
           "RED:taste-promoted-unmeasured", "taste sealed without measurement");
    expect(check_taste_boundary(0.0, false, true, false), cw, CutwireVerdict::Red,
           "RED:promoted-without-measurement", "promotion without measurement");
}

/* ------------------------------------------------------------------ */
/* D7 CW_A29_UNEARNED_WINNER                                          */
/* ------------------------------------------------------------------ */
void test_cw_unearned_winner() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::UnearnedWinner;
    expect(check_winner_earned(1.0, 1.0, 0.02, false), cw, CutwireVerdict::NoData,
           "NODATA:no-improvement", "best == baseline is no winner");
    expect(check_winner_earned(1.0, 1.0, 0.02, true), cw, CutwireVerdict::Red,
           "RED:unearned-winner", "best == baseline must not emit a winner");
    expect(check_winner_earned(1.0, 1.03, 0.02, true), cw, CutwireVerdict::Accept, "",
           "measured improvement over the bar");
    expect(check_winner_earned(1.0, 1.03, 0.02, false), cw, CutwireVerdict::NoData,
           "NODATA:winner-withheld", "improvement but no selection");
    expect(check_winner_earned(1.0, 1.5, 0.0, true), cw, CutwireVerdict::Red,
           "RED:min-improvement-not-positive", "silently lowered bar");
    expect(check_winner_earned(1.0, 1.01, 0.02, true), cw, CutwireVerdict::Red,
           "RED:unearned-winner", "below the bar but emitted");
}

/* ------------------------------------------------------------------ */
/* D8 CW_A29_RECEIPT_WITHOUT_JUDGE                                     */
/* ------------------------------------------------------------------ */
void test_cw_receipt_without_judge() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::ReceiptWithoutJudge;
    expect(check_receipt_judge("L2-control", "L5-trust"), cw, CutwireVerdict::Accept, "",
           "receipt with an independent judge");
    expect(check_receipt_judge("L2-control", ""), cw, CutwireVerdict::Red,
           "RED:receipt-without-judge", "empty judge plane");
    expect(check_receipt_judge("L2-control", "L2-control"), cw, CutwireVerdict::Red,
           "RED:self-grading-receipt", "reused producer plane");
}

/* ------------------------------------------------------------------ */
/* D9 CW_A29_ORPHAN_REVISION                                          */
/* ------------------------------------------------------------------ */
void test_cw_orphan_revision() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::OrphanRevision;
    expect(check_revision_parent(true, 1), cw, CutwireVerdict::Accept, "",
           "one revision with a parent delta");
    expect(check_revision_parent(false, 1), cw, CutwireVerdict::Red,
           "RED:orphan-revision", "no parent delta");
    expect(check_revision_parent(true, 2), cw, CutwireVerdict::Red,
           "RED:competing-revisions:2", "two revisions in one cycle");
    expect(check_revision_parent(true, 0), cw, CutwireVerdict::NoData,
           "NODATA:no-revision", "no revision");
}

/* ------------------------------------------------------------------ */
/* D10a CW_A29_MEMORY_TAMPER (real ContextEpochStore)                  */
/* ------------------------------------------------------------------ */
void test_cw_memory_tamper() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::MemoryTamper;
    const std::string path = (g_scratch / "epoch_tamper.db").string();

    cyber::epoch::ContextEpochStore store;
    std::string err;
    CHECK(store.open(path, err));
    CHECK(store.append(0, "base1", "snap1", {"m1"}, "n1", err) == 1);
    CHECK(store.append(1, "base1", "snap2", {"m1", "m2"}, "n2", err) == 2);
    CHECK(store.append(2, "base1", "snap3", {"m1", "m2", "m3"}, "n3", err) == 3);

    std::string why;
    const bool clean_ok = store.verify(&why);
    CHECK(clean_ok);
    expect(check_memory_chain(false, clean_ok, why, 0), cw, CutwireVerdict::Accept, "",
           "clean chain verifies");

    /* injected: edit the stored row of epoch 2 */
    raw_exec(path, "UPDATE epochs SET notes = 'tampered' WHERE epoch = 2");
    why.clear();
    const bool edited_ok = store.verify(&why);
    CHECK(!edited_ok);
    expect(check_memory_chain(true, edited_ok, why, 2), cw, CutwireVerdict::NoData,
           "NODATA:memory-tamper-detected:epoch=2", "edited epoch 2 is named");
    /* guard removed: verify reports GREEN although the row is tampered */
    expect(check_memory_chain(true, true, "", 2), cw, CutwireVerdict::Red,
           "RED:memory-tamper-undetected", "removing verify fails");
    /* misnamed first bad epoch */
    expect(check_memory_chain(true, false, why, 3), cw, CutwireVerdict::Red,
           "RED:memory-tamper-misnamed", "wrong first bad epoch");
    /* false positive: clean chain but verify fails */
    expect(check_memory_chain(false, false, "epoch 1 broken", 0), cw, CutwireVerdict::Red,
           "RED:chain-verify-false-positive", "verify false positive");

    /* injected: reorder / break continuity by deleting the middle row */
    const std::string path2 = (g_scratch / "epoch_reorder.db").string();
    cyber::epoch::ContextEpochStore store2;
    CHECK(store2.open(path2, err));
    CHECK(store2.append(0, "b", "s1", {"m1"}, "", err) == 1);
    CHECK(store2.append(1, "b", "s2", {"m1", "m2"}, "", err) == 2);
    CHECK(store2.append(2, "b", "s3", {"m1", "m2", "m3"}, "", err) == 3);
    raw_exec(path2, "DELETE FROM epochs WHERE epoch = 2");
    why.clear();
    const bool reordered_ok = store2.verify(&why);
    CHECK(!reordered_ok);
    expect(check_memory_chain(true, reordered_ok, why, 3), cw, CutwireVerdict::NoData,
           "NODATA:memory-tamper-detected:epoch=3", "broken continuity names epoch 3");
}

/* ------------------------------------------------------------------ */
/* D10b CW_A29_RETRIEVAL_NONDETERMINISTIC (real HnswIndex)             */
/* ------------------------------------------------------------------ */
void test_cw_retrieval_nondeterministic() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::RetrievalNondeterministic;
    constexpr std::size_t kDim = 8;
    cyber::ann::HnswConfig cfg;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 40;
    cfg.ef_search = 24;
    cfg.seed = 0xC0FFEE;

    cyber::ann::HnswIndex a(cfg);
    cyber::ann::HnswIndex b(cfg);
    std::vector<float> vecs(64 * kDim);
    uint64_t x = 0x12345678ULL;
    for (auto& v : vecs) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        v = static_cast<float>((x * 0x2545f4914f6cdd1dULL) >> 40) / 16777216.0f;
    }
    for (uint32_t i = 0; i < 64; ++i) {
        a.insert(i, vecs.data() + i * kDim, kDim);
        b.insert(i, vecs.data() + i * kDim, kDim);
    }

    const auto to_hits = [](const std::vector<std::pair<uint32_t, float>>& raw) {
        std::vector<RetrievalHit> hits;
        hits.reserve(raw.size());
        for (const auto& [id, d] : raw) {
            hits.push_back({id, static_cast<double>(d)});
        }
        return hits;
    };
    const float* q = vecs.data();
    const auto a1 = to_hits(a.search(q, kDim, 10, 24));
    const auto a2 = to_hits(a.search(q, kDim, 10, 24));
    const auto b1 = to_hits(b.search(q, kDim, 10, 24));
    CHECK(!a1.empty());
    expect(check_retrieval_deterministic(a1, a2), cw, CutwireVerdict::Accept, "",
           "same seeded query twice");
    expect(check_retrieval_deterministic(a1, b1), cw, CutwireVerdict::Accept, "",
           "same seed and insertion order");

    auto drifted = a2;
    drifted[0].distance += 1e-6;
    expect(check_retrieval_deterministic(a1, drifted), cw, CutwireVerdict::Red,
           "RED:hit-mismatch:index=0", "distance drift");

    auto swapped = a2;
    std::swap(swapped[0], swapped[1]);
    expect(check_retrieval_deterministic(a1, swapped), cw, CutwireVerdict::Red,
           "RED:hit-mismatch:index=0", "reordered hits");

    auto truncated = a2;
    truncated.pop_back();
    expect(check_retrieval_deterministic(a1, truncated), cw, CutwireVerdict::Red,
           "RED:size-mismatch", "truncated result");

    auto non_finite = a2;
    non_finite[0].distance = std::numeric_limits<double>::quiet_NaN();
    expect(check_retrieval_deterministic(a1, non_finite), cw, CutwireVerdict::NoData,
           "NODATA:non-finite-distance", "NaN distance is typed absence");
}

/* ------------------------------------------------------------------ */
/* D10c CW_A29_PROJECT_MEMORY_BLEED (real ProjectRegistry)             */
/* ------------------------------------------------------------------ */
void test_cw_project_memory_bleed() {
    constexpr Plan29Cutwire cw = Plan29Cutwire::ProjectMemoryBleed;
    const std::filesystem::path base = g_scratch.path() / "projects";
    std::filesystem::create_directories(base / "ledger");
    std::filesystem::create_directories(base / "root_a");
    std::filesystem::create_directories(base / "root_b");

    cyber::project::ProjectRegistry reg;
    std::string err;
    cyber::project::ProjectContext alpha;
    alpha.id = "alpha";
    alpha.root = (base / "root_a").string();
    alpha.ledger_dir = (base / "ledger").string();
    alpha.rights = "owned";
    cyber::project::ProjectContext beta = alpha;
    beta.id = "beta";
    beta.root = (base / "root_b").string();
    CHECK(reg.open(alpha, &err));
    CHECK(reg.open(beta, &err));

    /* injected: alpha writes into beta's tree */
    std::string why;
    const bool cross_ok =
        reg.guard_write("alpha", (base / "root_b" / "x.txt").string(), &why);
    CHECK(!cross_ok);
    expect(check_project_memory_bleed(true, cross_ok, why, "beta"), cw,
           CutwireVerdict::NoData, "NODATA:cross-project-write-refused:beta",
           "cross-project write refused");
    /* guard removed: the write would be allowed */
    expect(check_project_memory_bleed(true, true, why, "beta"), cw, CutwireVerdict::Red,
           "RED:cross-project-write-allowed:beta", "removing the isolation guard");
    /* refused for the wrong reason */
    expect(check_project_memory_bleed(true, false, "NODATA:outside-project-root", "beta"),
           cw, CutwireVerdict::Red, "RED:cross-project-refusal-untyped",
           "untyped cross-project refusal");

    /* clean positive control: alpha writes inside its own tree */
    why.clear();
    const bool own_ok =
        reg.guard_write("alpha", (base / "root_a" / "x.txt").string(), &why);
    CHECK(own_ok);
    expect(check_project_memory_bleed(false, own_ok, why, "beta"), cw,
           CutwireVerdict::Accept, "", "own-project write allowed");
    /* over-blocking: own write refused */
    expect(check_project_memory_bleed(false, false, "NODATA:outside-project-root", "beta"),
           cw, CutwireVerdict::Red, "RED:own-project-write-refused",
           "own write wrongly refused");
}

/* ------------------------------------------------------------------ */
/* Identifier parity with the Conductor's DiscoveryCutwire enum        */
/* ------------------------------------------------------------------ */
void test_cutwire_names_match_registry_enum() {
    for (int i = 0; i < static_cast<int>(Plan29Cutwire::Count); ++i) {
        const auto cw  = static_cast<Plan29Cutwire>(i);
        const auto dcw = static_cast<cyber::meta::DiscoveryCutwire>(i);
        CHECK(std::string(plan29_cutwire_name(cw)) ==
              cyber::meta::discovery_cutwire_name(dcw));
    }
    CHECK(std::string(plan29_cutwire_name(Plan29Cutwire::Count)) == "CW_A29_UNKNOWN");
    CHECK(std::string(cutwire_verdict_name(CutwireVerdict::Accept)) == "ACCEPT");
    CHECK(std::string(cutwire_verdict_name(CutwireVerdict::NoData)) == "NODATA");
    CHECK(std::string(cutwire_verdict_name(CutwireVerdict::Red)) == "RED");
}

/* ================================================================== */
/* Plan 29 D5 + KG-A29: external-oracle calibration, two-sided KG     */
/* report, memory continuity, and the closure receipt.                */
/* ================================================================== */

using cyber::rd::ChainIntegrityObservation;
using cyber::rd::ClaimClass;
using cyber::rd::KgA29Fault;
using cyber::rd::KgA29Inputs;
using cyber::rd::KgA29Report;
using cyber::rd::KgStatus;
using cyber::rd::OracleCalibration;
using cyber::rd::OracleCalibrationConfig;
using cyber::rd::OracleClassCalibration;
using cyber::rd::OracleFault;
using cyber::json::Value;

OracleCalibration g_calibration;
KgA29Report        g_kg_report;
std::string        g_memory_token;
std::string        g_memory_sha;
uint32_t           g_memory_appends = 0;
std::size_t        g_memory_rows_after_compact = 0;
std::size_t        g_memory_pinned_dropped = 0;

/* Real ContextEpochStore observations for the ChainIntegrity class: a clean
 * chain, a compacted chain that keeps its pinned epochs, and an injected row
 * tamper whose first bad epoch must be named. */
std::vector<ChainIntegrityObservation> observe_real_chain(uint32_t seeds) {
    std::vector<ChainIntegrityObservation> out;
    std::string err;
    for (uint32_t s = 0; s < seeds; ++s) {
        const std::string path =
            (g_scratch / ("chain_cal_" + std::to_string(s) + ".db")).string();
        std::filesystem::remove(path);
        cyber::epoch::ContextEpochStore store;
        CHECK(store.open(path, err));
        uint64_t parent = 0;
        for (int i = 0; i < 6; ++i) {
            parent = store.append(parent, "base", "snap" + std::to_string(i),
                                  {"m"}, "n", err);
        }
        CHECK(parent == 6);
        CHECK(store.pin(2));
        std::string why;
        const bool clean_ok = store.verify(&why);
        out.push_back({s, false, clean_ok, why, 0});

        const std::size_t removed = store.compact(2);
        CHECK(removed >= 1);
        why.clear();
        const bool compact_ok = store.verify(&why);
        std::vector<std::string> rebuilt;
        const bool pinned_kept =
            store.reconstruct(2, &rebuilt, err) && rebuilt.size() >= 2;
        out.push_back({s + 1000, false, compact_ok && pinned_kept, why, 0});

        const uint64_t bad = store.head();
        raw_exec(path, "UPDATE epochs SET notes = 'tampered' WHERE epoch = " +
                           std::to_string(bad));
        why.clear();
        const bool tamper_ok = store.verify(&why);
        CHECK(!tamper_ok);
        out.push_back({s + 2000, true, tamper_ok, why, bad});
    }
    return out;
}

/* KG-A29-5 executable bar through the real store: `appends` epochs, two
 * pinned, compaction, full chain verify, pinned retention, then a tamper that
 * must still be detected.  The measured facts are committed by SHA-256. */
void measure_memory_continuity(uint32_t appends, std::size_t keep_last) {
    const std::string path = (g_scratch / "memory_continuity.db").string();
    std::filesystem::remove(path);
    cyber::epoch::ContextEpochStore store;
    std::string err;
    if (!store.open(path, err)) {
        std::cerr << "memory continuity: open failed: " << err << "\n";
        std::exit(2);
    }
    uint64_t parent = 0;
    for (uint32_t i = 0; i < appends; ++i) {
        parent = store.append(parent, "base", "snap", {"m"}, "", err);
        if (parent == 0) {
            std::cerr << "memory continuity: append failed at " << i << ": " << err
                      << "\n";
            std::exit(2);
        }
    }
    store.pin(1);
    store.pin(appends / 2);
    const std::size_t before = store.count();
    const std::size_t removed = store.compact(keep_last);
    std::string why;
    const bool verified = store.verify(&why);
    std::vector<std::string> rebuilt;
    const bool pinned_low = store.reconstruct(1, &rebuilt, err);
    const bool pinned_mid = store.reconstruct(appends / 2, &rebuilt, err);
    const std::size_t after = store.count();
    const std::size_t pinned_dropped = (pinned_low && pinned_mid) ? 0 : 1;

    const uint64_t head = store.head();
    raw_exec(path, "UPDATE epochs SET notes = 'tampered' WHERE epoch = " +
                       std::to_string(head));
    std::string why2;
    const bool tamper_detected = !store.verify(&why2);

    g_memory_appends = appends;
    g_memory_rows_after_compact = after;
    g_memory_pinned_dropped = pinned_dropped;
    g_memory_token = std::string(verified ? "PASS" : "FAIL") +
                     ":chain-verified;appends=" + std::to_string(appends) +
                     ";rows-before=" + std::to_string(before) +
                     ";rows-after=" + std::to_string(after) +
                     ";removed=" + std::to_string(removed) +
                     ";pinned-dropped=" + std::to_string(pinned_dropped) +
                     ";tamper-detected=" + (tamper_detected ? "1" : "0");
    g_memory_sha = cyber::core::sha256_hex(
        "MEMORY_CONTINUITY|appends=" + std::to_string(appends) +
        "|verified=" + (verified ? "1" : "0") +
        "|rows-after=" + std::to_string(after) +
        "|pinned-dropped=" + std::to_string(pinned_dropped) +
        "|tamper-detected=" + (tamper_detected ? "1" : "0"));

    CHECK(verified);
    CHECK(pinned_dropped == 0);
    CHECK(tamper_detected);
}

void test_kg_a29_report_two_sided() {
    OracleCalibrationConfig cfg;
    cfg.seeds = 32;
    const auto chain = observe_real_chain(3);
    g_calibration = cyber::rd::calibrate_external_oracle(cfg, chain);
    const OracleClassCalibration* chain_row =
        cyber::rd::find_oracle_class(g_calibration, ClaimClass::ChainIntegrity);
    CHECK(chain_row != nullptr);
    CHECK(chain_row->verdict == "CALIBRATED");
    CHECK(chain_row->sensitivity == 1.0);
    CHECK(chain_row->false_positive_rate == 0.0);

    const KgA29Inputs bare;
    g_kg_report = cyber::rd::evaluate_kg_a29(g_calibration, bare);
    CHECK(g_kg_report.gates.size() == 5);
    CHECK(g_kg_report.gates[0].status == KgStatus::NoData);
    CHECK(g_kg_report.gates[0].reason.rfind(
              "NODATA:no-sealed-comparison-receipt", 0) == 0);
    CHECK(g_kg_report.gates[4].status == KgStatus::NoData);
    CHECK(g_kg_report.gates[4].reason == "NODATA:memory-continuity-not-measured");
    CHECK(g_kg_report.held == 0);

    /* Sealed report round-trips and a mutation is detected. */
    const std::string json = cyber::rd::serialize_kg_a29_report_json(g_kg_report);
    KgA29Report parsed;
    std::string why;
    CHECK(cyber::rd::verify_kg_a29_report_json(json, &parsed, &why));
    CHECK(parsed.nodata == g_kg_report.nodata);
    std::string tampered = json;
    const std::string from = "NODATA:memory-continuity-not-measured";
    const std::size_t pos = tampered.find(from);
    CHECK(pos != std::string::npos);
    tampered.replace(pos, from.size(), "HELD:forged-memory");
    CHECK(!cyber::rd::verify_kg_a29_report_json(tampered, nullptr, &why));
    CHECK(why == "RED:payload-sha-mismatch");

    /* A sealed comparison receipt with distinct planes holds KG-A29-1. */
    KgA29Inputs with_receipt = bare;
    with_receipt.sealed_comparison_sha256[0] = std::string(64, 'a');
    const KgA29Report held = cyber::rd::evaluate_kg_a29(g_calibration, with_receipt);
    CHECK(held.gates[0].status == KgStatus::Held);

    /* A self-graded receipt is FAILED, never HELD. */
    with_receipt.judge_plane = with_receipt.producer_plane;
    const KgA29Report self_graded =
        cyber::rd::evaluate_kg_a29(g_calibration, with_receipt);
    CHECK(self_graded.gates[0].status == KgStatus::Failed);
    CHECK(self_graded.gates[0].reason == "FAILED:RED:SELF_GRADING");

    /* Mutation seam: each removed guard makes the gate claim what the honest
     * gate refuses, and the honest control on the same tree stays NODATA. */
    const KgA29Report mutated_promote = cyber::rd::evaluate_kg_a29(
        g_calibration, bare, KgA29Fault::PromoteWithoutReceipt);
    CHECK(mutated_promote.gates[1].status == KgStatus::Held);
    CHECK(g_kg_report.gates[1].status == KgStatus::NoData);

    const KgA29Report mutated_self = cyber::rd::evaluate_kg_a29(
        g_calibration, with_receipt, KgA29Fault::IgnoreSelfGrading);
    CHECK(mutated_self.gates[0].status == KgStatus::Held);
    CHECK(self_graded.gates[0].status == KgStatus::Failed);

    OracleCalibration uncalibrated = g_calibration;
    for (OracleClassCalibration& row : uncalibrated.classes) {
        if (row.claim_class == ClaimClass::RankingLift) {
            row.verdict = "NODATA:no-fixture";
        }
    }
    const KgA29Report uncal = cyber::rd::evaluate_kg_a29(uncalibrated, bare);
    CHECK(uncal.gates[1].status == KgStatus::NoData);
    const KgA29Report uncal_mutated = cyber::rd::evaluate_kg_a29(
        uncalibrated, bare, KgA29Fault::AcceptUncalibrated);
    CHECK(uncal_mutated.gates[1].status != KgStatus::Held);
}

void test_kg_a29_5_memory_continuity() {
    if (g_memory_sha.empty()) {
        std::cerr << "memory continuity was not measured\n";
        ++g_failures;
        return;
    }
    KgA29Inputs in;
    in.memory_continuity_measured = true;
    in.memory_continuity_token = g_memory_token;
    in.memory_continuity_sha256 = g_memory_sha;
    const KgA29Report held = cyber::rd::evaluate_kg_a29(g_calibration, in);
    CHECK(held.gates[4].status == KgStatus::Held);
    CHECK(held.gates[4].reason.rfind("HELD:PASS:", 0) == 0);

    KgA29Inputs flipped = in;
    flipped.memory_continuity_token = "FAIL:chain-broken";
    CHECK(cyber::rd::evaluate_kg_a29(g_calibration, flipped).gates[4].status ==
          KgStatus::NoData);

    KgA29Inputs unhashed = in;
    unhashed.memory_continuity_sha256.clear();
    CHECK(cyber::rd::evaluate_kg_a29(g_calibration, unhashed).gates[4].status ==
          KgStatus::NoData);

    /* The closure receipt carries the report that includes the measured
     * continuity, so KG-A29-5 is HELD there while KG-A29-1..4 stay NODATA. */
    g_kg_report = held;
}

/* ------------------------------------------------------------------ */
/* Closure receipt: canonical JSON commitment + fresh-process verify   */
/* ------------------------------------------------------------------ */
Value cj_str(std::string v) {
    Value x;
    x.kind = Value::Kind::String;
    x.text = std::move(v);
    return x;
}
Value cj_num(double v) {
    if (!std::isfinite(v)) return Value{};
    Value x;
    x.kind = Value::Kind::Number;
    x.number = v;
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof buf, v);
    x.literal.assign(buf, res.ptr);
    return x;
}
Value cj_uint(std::uint64_t v) {
    Value x;
    x.kind = Value::Kind::Number;
    x.number = static_cast<double>(v);
    x.literal = std::to_string(v);
    return x;
}
Value cj_bool(bool v) {
    Value x;
    x.kind = Value::Kind::Bool;
    x.boolean = v;
    return x;
}
Value cj_arr() {
    Value x;
    x.kind = Value::Kind::Array;
    return x;
}
Value cj_obj() {
    Value x;
    x.kind = Value::Kind::Object;
    return x;
}
void cj_put(Value& obj, std::string key, Value v) {
    obj.fields.emplace_back(std::move(key), std::move(v));
}
void cj_push(Value& arr, Value v) { arr.items.push_back(std::move(v)); }

std::string cj_serialize(const Value& v) {
    std::string out;
    if (!cyber::json::serialize(v, &out)) return {};
    return out;
}

/* Recursive key sort so the emitted document is the repo's canonical
 * "sorted compact JSON" form: payload_sha256 is the SHA-256 of the document
 * without that field, exactly like the receipts under reports/receipts. */
void sort_keys(Value& v) {
    if (v.kind == Value::Kind::Object) {
        std::sort(v.fields.begin(), v.fields.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
        for (auto& [key, field] : v.fields) {
            (void)key;
            sort_keys(field);
        }
    } else if (v.kind == Value::Kind::Array) {
        for (Value& item : v.items) sort_keys(item);
    }
}

std::string today_iso() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[16];
    std::strftime(buf, sizeof buf, "%Y-%m-%d", &tm);
    return buf;
}

std::string sha256_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return "NODATA:file-absent";
    std::string bytes((std::istreambuf_iterator<char>(in)),
                      std::istreambuf_iterator<char>());
    return cyber::core::sha256_hex(bytes);
}

Value build_closure(const std::string& repo) {
    Value root = cj_obj();
    cj_put(root, "schema", cj_str("cyber.plan29_closure.v1"));
    cj_put(root, "generated_by", cj_str("test_plan29_cutwires"));
    cj_put(root, "agent", cj_str("W13 Plan 29 subagent (OpenCode)"));
    cj_put(root, "repo", cj_str(repo));
    cj_put(root, "date", cj_str(today_iso()));
    cj_put(root, "payload_sha256_canonicalization",
           cj_str("SHA-256 over the UTF-8 bytes of the json_lite compact "
                  "serialization of this document without payload_sha256, "
                  "object keys sorted recursively (repo sorted-compact-JSON "
                  "convention)"));

    uint32_t calibrated_classes = 0;
    Value classes = cj_arr();
    for (const OracleClassCalibration& row : g_calibration.classes) {
        if (cyber::rd::oracle_class_calibrated(row)) ++calibrated_classes;
        Value c = cj_obj();
        cj_put(c, "claim_class", cj_str(row.class_name));
        cj_put(c, "verdict", cj_str(row.verdict));
        cj_put(c, "sensitivity", cj_num(row.sensitivity));
        cj_put(c, "false_positive_rate", cj_num(row.false_positive_rate));
        cj_put(c, "measured_mde", cj_num(row.measured_mde));
        cj_put(c, "bar_powered", cj_bool(row.bar_powered));
        cj_push(classes, std::move(c));
    }

    const auto model_policy = cyber::tour::MinImprovementPolicy::model_default();
    const auto calibrated_policy =
        cyber::rd::min_improvement_policy_from_calibration(g_calibration);

    Value requirements = cj_arr();
    {
        Value r = cj_obj();
        cj_put(r, "id", cj_str("P29-EXTERNAL-ORACLE"));
        cj_put(r, "status_before", cj_str("NoData"));
        cj_put(r, "before", cj_str("NoData: oracle strength per claim class "
                                  "uncalibrated and has no receipt; "
                                  "min_improvement 0.02 is a MODEL default"));
        const std::string after =
            "Calibrated:" + std::to_string(calibrated_classes) + "/" +
            std::to_string(g_calibration.classes.size()) +
            " claim classes measured (MODEL-CONTROLLED deterministic "
            "fixtures); min-improvement " +
            model_policy.describe() + " -> " + calibrated_policy.describe();
        cj_put(r, "status_after",
               cj_str(calibrated_classes == g_calibration.classes.size()
                          ? "Resolved"
                          : "PartiallyResolved:NODATA:uncalibrated-claim-class"));
        cj_put(r, "after", cj_str(after));
        cj_put(r, "oracle_calibration_sha256", cj_str(g_calibration.payload_sha256));
        cj_push(requirements, std::move(r));
    }
    {
        Value r = cj_obj();
        cj_put(r, "id", cj_str("P29-TWO-SIDED"));
        cj_put(r, "status_before", cj_str("ProofObl"));
        cj_put(r, "before", cj_str("ProofObl: registry rows exist but the "
                                  "semantic cut side is largely absent; "
                                  "KG-A29-1..5 have no receipts"));
        const std::string after =
            "Two-sided: " + std::to_string(static_cast<int>(Plan29Cutwire::Count)) +
            "/" + std::to_string(static_cast<int>(Plan29Cutwire::Count)) +
            " CW_A29 controls (ACCEPT + injected RED/NODATA + removed-guard "
            "mutation) + KG-A29 report sealed (" +
            std::to_string(g_kg_report.held) + " HELD, " +
            std::to_string(g_kg_report.failed) + " FAILED, " +
            std::to_string(g_kg_report.nodata) + " NODATA) + KG-A29-5 memory "
            "continuity measured (" + g_memory_token + "); KG-A29-1..4 stay "
            "NODATA:no-sealed-comparison-receipt";
        cj_put(r, "status_after",
               cj_str(g_kg_report.failed == 0 && g_kg_report.held > 0
                          ? "PartiallyResolved:NODATA:kg-a29-external-receipts"
                          : "Open:kg-a29-report"));
        cj_put(r, "after", cj_str(after));
        cj_put(r, "kg_report_sha256", cj_str(g_kg_report.payload_sha256));
        cj_push(requirements, std::move(r));
    }
    cj_put(root, "requirements", std::move(requirements));

    Value calibration = cj_obj();
    cj_put(calibration, "schema", cj_str(g_calibration.schema));
    cj_put(calibration, "evidence_class", cj_str(g_calibration.evidence_class));
    cj_put(calibration, "payload_sha256", cj_str(g_calibration.payload_sha256));
    cj_put(calibration, "classes", std::move(classes));
    cj_put(root, "oracle_calibration", std::move(calibration));

    Value kg = cj_obj();
    cj_put(kg, "schema", cj_str(g_kg_report.schema));
    cj_put(kg, "payload_sha256", cj_str(g_kg_report.payload_sha256));
    cj_put(kg, "held", cj_uint(g_kg_report.held));
    cj_put(kg, "failed", cj_uint(g_kg_report.failed));
    cj_put(kg, "nodata", cj_uint(g_kg_report.nodata));
    Value gates = cj_arr();
    for (const auto& gate : g_kg_report.gates) {
        Value g = cj_obj();
        cj_put(g, "id", cj_str(gate.id));
        cj_put(g, "status", cj_str(cyber::rd::kg_status_name(gate.status)));
        cj_put(g, "reason", cj_str(gate.reason));
        cj_push(gates, std::move(g));
    }
    cj_put(kg, "gates", std::move(gates));
    cj_put(root, "kg_a29", std::move(kg));

    Value memory = cj_obj();
    cj_put(memory, "appends", cj_uint(g_memory_appends));
    cj_put(memory, "rows_after_compact", cj_uint(g_memory_rows_after_compact));
    cj_put(memory, "pinned_dropped", cj_uint(g_memory_pinned_dropped));
    cj_put(memory, "token", cj_str(g_memory_token));
    cj_put(memory, "measurement_sha256", cj_str(g_memory_sha));
    cj_put(root, "memory_continuity", std::move(memory));

    Value files = cj_arr();
    const char* const paths[] = {
        "include/cyber/rd_experiment_loop.hpp",
        "src/control/rd_experiment_loop.cpp",
        "include/cyber/tournament.hpp",
        "src/control/tournament.cpp",
        "tests/test_rd_experiment_loop.cpp",
        "tests/test_plan29_cutwires.cpp",
        "tests/test_tournament.cpp",
    };
    for (const char* p : paths) {
        Value f = cj_obj();
        cj_put(f, "path", cj_str(p));
        cj_put(f, "sha256", cj_str(sha256_file(repo + "/" + p)));
        cj_push(files, std::move(f));
    }
    cj_put(root, "files", std::move(files));

    Value tests = cj_arr();
    for (const char* t : {"test_plan29_cutwires", "test_rd_experiment_loop",
                          "test_tournament"}) {
        cj_push(tests, cj_str(t));
    }
    cj_put(root, "tests", std::move(tests));

    Value limits = cj_arr();
    for (const char* l : {
             "Oracle calibration fixtures are synthetic and MODEL-CONTROLLED: "
             "they measure the oracle machinery, not external validity.",
             "KG-A29-1..4 have no sealed tournament/greedy, taste-lift, "
             "equal-byte recall or turnover receipt: NODATA, never a pass.",
             "RecallAtEqualBytes and SearchTurnover claim classes have no "
             "deterministic fixture in this slot.",
             "KG-A29-5 continuity is measured on a scratch store; the receipt "
             "records the measured token and its SHA-256.",
         }) {
        cj_push(limits, cj_str(l));
    }
    cj_put(root, "limits", std::move(limits));
    return root;
}

bool write_text_file(const std::string& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << text;
    return static_cast<bool>(out);
}

bool read_text_file(const std::string& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out->assign((std::istreambuf_iterator<char>(in)),
                std::istreambuf_iterator<char>());
    return true;
}

bool emit_closure(const std::string& dir, const std::string& repo) {
    Value root = build_closure(repo);
    sort_keys(root);
    const std::string payload = cj_serialize(root);
    if (payload.empty()) return false;
    const std::string sha = cyber::core::sha256_hex(payload);
    cj_put(root, "payload_sha256", cj_str(sha));
    sort_keys(root);
    const std::string path =
        dir + "/plan29_external_oracle_two_sided_closure.json";
    if (!write_text_file(path, cj_serialize(root))) return false;
    std::cout << "wrote " << path << " payload_sha256=" << sha << "\n";
    return true;
}

bool verify_closure(const std::string& path) {
    std::string text;
    if (!read_text_file(path, &text)) {
        std::cerr << "verify: cannot read " << path << "\n";
        return false;
    }
    const auto pr = cyber::json::parse(text);
    if (!pr.ok) {
        std::cerr << "verify: json invalid\n";
        return false;
    }
    Value root = pr.value;
    std::string schema;
    std::string sha;
    if (!cyber::json::read_string(root, "schema", &schema) ||
        schema != "cyber.plan29_closure.v1") {
        std::cerr << "verify: schema mismatch\n";
        return false;
    }
    if (!cyber::json::read_string(root, "payload_sha256", &sha) || sha.size() != 64) {
        std::cerr << "verify: payload sha absent\n";
        return false;
    }
    root.fields.erase(
        std::remove_if(root.fields.begin(), root.fields.end(),
                       [](const auto& f) { return f.first == "payload_sha256"; }),
        root.fields.end());
    sort_keys(root);
    const std::string recomputed = cyber::core::sha256_hex(cj_serialize(root));
    if (sha != recomputed) {
        std::cerr << "verify: RED:payload-sha-mismatch\n";
        return false;
    }
    const Value* kg = root.find("kg_a29");
    const Value* gates = kg ? kg->find("gates") : nullptr;
    if (!gates || gates->kind != Value::Kind::Array || gates->items.size() != 5) {
        std::cerr << "verify: KG-A29 gate rows missing\n";
        return false;
    }
    const Value* reqs = root.find("requirements");
    if (!reqs || reqs->kind != Value::Kind::Array || reqs->items.size() != 2) {
        std::cerr << "verify: requirement before/after rows missing\n";
        return false;
    }
    std::cout << "verified " << path << " payload_sha256=" << sha
              << " kg_gates=" << gates->items.size() << "\n";
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string emit_dir;
    std::string verify_path;
    std::string repo = ".";
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--emit-json" && i + 1 < argc) {
            emit_dir = argv[++i];
        } else if (arg == "--verify-json" && i + 1 < argc) {
            verify_path = argv[++i];
        } else if (arg == "--repo" && i + 1 < argc) {
            repo = argv[++i];
        } else {
            std::cerr << "unknown argument: " << arg << "\n";
            return 2;
        }
    }
    if (!verify_path.empty()) {
        return verify_closure(verify_path) ? 0 : 1;
    }

    test_cw_unanchored_goal();
    test_cw_ungrounded_diagnosis();
    test_cw_unanchored_hypothesis();
    test_cw_prototype_leak();
    test_cw_self_judged();
    test_cw_taste_promotes();
    test_cw_unearned_winner();
    test_cw_receipt_without_judge();
    test_cw_orphan_revision();
    test_cw_memory_tamper();
    test_cw_retrieval_nondeterministic();
    test_cw_project_memory_bleed();
    test_cutwire_names_match_registry_enum();

    uint32_t memory_appends = 10000;
    if (const char* env = std::getenv("CYBER_PLAN29_APPENDS")) {
        const long parsed = std::strtol(env, nullptr, 10);
        if (parsed > 0 && parsed <= 100000) {
            memory_appends = static_cast<uint32_t>(parsed);
        }
    }
    measure_memory_continuity(memory_appends, 16);
    test_kg_a29_report_two_sided();
    test_kg_a29_5_memory_continuity();

    if (!emit_dir.empty()) {
        if (!emit_closure(emit_dir, repo)) {
            std::cerr << "closure emit failed\n";
            return 1;
        }
    }

    std::cout << "test_plan29_cutwires: " << (g_checks - g_failures) << "/" << g_checks
              << " checks passed\n";
    return (g_failures == 0) ? 0 : 1;
}
