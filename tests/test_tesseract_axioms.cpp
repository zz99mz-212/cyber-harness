#include "cyber/tesseract.hpp"
#include "cyber/live_kg.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "scratch_root.hpp"

using namespace cyber::tesseract;

// Epoch lifecycle entry points defined in src/kg/tesseract_root.cpp. The
// header-owned root declaration cannot carry them, so consumers declare the
// same signatures in the same namespace.
namespace cyber::tesseract {

enum class JournalStatus : uint8_t {
    Ok = 0,
    RecoveredTornTail,
    CorruptMiddle,
    Divergence,
    NoData
};

struct JournalReplayResult {
    JournalStatus status = JournalStatus::Ok;
    uint64_t      replayed_epochs = 0;
    uint64_t      last_generation_id = 0;
    uint64_t      truncated_bytes = 0;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    uint64_t      recovered_generation_id = 0;
    std::string   detail;

    bool ok() const noexcept {
        return status == JournalStatus::Ok ||
               status == JournalStatus::RecoveredTornTail ||
               status == JournalStatus::NoData;
    }
    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
};

struct JournalRecoveryOptions {
    bool        quarantine = true;
    bool        apply_valid_prefix = true;
    bool        persist_recovery_snapshot = true;
    std::string quarantine_path;
};

struct JournalRecoveryResult {
    JournalStatus status = JournalStatus::Ok;
    std::string   detail;
    uint64_t      total_records = 0;
    uint64_t      valid_records = 0;
    uint64_t      valid_prefix_bytes = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    std::string   quarantine_path;
    uint64_t      recovered_generation_id = 0;
    uint64_t      journal_bytes = 0;
    double        detect_ms = 0.0;
    bool          quarantined = false;
    bool          recovered = false;
    bool          refused = false;

    bool red() const noexcept {
        return status == JournalStatus::CorruptMiddle ||
               status == JournalStatus::Divergence;
    }
    bool ok() const noexcept {
        return !refused && (status == JournalStatus::Ok ||
                            status == JournalStatus::RecoveredTornTail ||
                            status == JournalStatus::NoData);
    }
};

struct ApplyMeasurement {
    uint64_t    epoch = 0;
    double      elapsed_us = 0.0;
    double      rss_delta_mib = 0.0;
    size_t      touched_entities = 0;
    size_t      touched_edges = 0;
    size_t      applied_bytes = 0;
    std::string sha256;
};

void              compact_generations(TesseractUniverseRoot& root, size_t max_retained);
bool              journal_append(const std::string& path, const TesseractDelta& delta,
                                 uint64_t committed_generation_id, const std::string& committed_sha256);
JournalReplayResult journal_replay(const std::string& path, TesseractUniverseRoot& root);
JournalRecoveryResult journal_recover(const std::string& journal_path,
                                      TesseractUniverseRoot& root,
                                      const JournalRecoveryOptions& options);
std::string journal_recovery_report(const JournalRecoveryResult& r);
struct JournalCheckpointResult {
    bool        ok = false;
    bool        wrote = false;
    uint64_t    generation_id = 0;
    uint64_t    journal_offset = 0;
    std::string detail;
};
JournalCheckpointResult journal_checkpoint(const std::string& journal_path,
                                           const TesseractUniverseRoot& root,
                                           const std::string& archive_path);
std::string       snapshot_content_sha256(const TesseractUniverseRoot& root);
ApplyMeasurement  measure_incremental_apply(TesseractUniverseRoot& root, const TesseractDelta& delta);
ApplyMeasurement  measure_full_rebuild(const TesseractUniverseRoot& src, TesseractUniverseRoot& dst);
bool              snapshot_state_equal(const TesseractUniverseRoot& a, const TesseractUniverseRoot& b);

} // namespace cyber::tesseract

namespace {

int g_checks_passed = 0;

// A failed invariant throws instead of calling std::abort(): the failure is
// reported as a clean non-zero exit with its message, and the stack still
// unwinds immediately so no later check runs on a broken precondition.
struct CheckFailure : std::runtime_error {
    explicit CheckFailure(const std::string& msg) : std::runtime_error(msg) {}
};

void check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        throw CheckFailure(msg);
    }
    ++g_checks_passed;
}

// Thread CPU time, immune to the wall-clock noise of a loaded machine: a
// descheduled thread does not accrue time here, so a timing comparison under
// parallel load measures work actually done rather than time waited.
double thread_cpu_us() {
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    return static_cast<double>(ts.tv_sec) * 1e6 + static_cast<double>(ts.tv_nsec) / 1e3;
}

void test_axiom_2_1_unique_root_and_monotonic_generations() {
    TesseractUniverseRoot root(64);
    check(!root.root_id().empty(), "Axiom 2.1: root_id must be non-empty");
    check(root.current_generation_id() == 0, "Axiom 2.1: genesis generation_id must be 0");
    check(root.current_sha256().size() == 64, "Axiom 2.1: genesis SHA-256 must be 64 hex chars");

    const std::string gen0_hash = root.current_sha256();
    TesseractDelta d1;
    d1.producer_plane = AuthorityPlane::FACT;
    d1.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::FILE, "src/core/arena.cpp", "arena.cpp", AuthorityPlane::FACT));
    const auto c1 = root.commit_delta(d1);
    check(c1.ok && c1.generation_id == 1, "Axiom 2.1: first commit produces generation 1");
    check(c1.generation_sha256 != gen0_hash, "Axiom 2.1: generation 1 SHA-256 differs from genesis");

    // Genesis snapshot remains immutable
    const auto snap0 = root.get_generation(0);
    const auto snap1 = root.get_generation(1);
    check(snap0 && snap0->entities.empty(), "Axiom 2.1: genesis snapshot remains immutable");
    check(snap1 && snap1->parent_sha256 == gen0_hash, "Axiom 2.1: parent_sha256 links to genesis");
}

void test_axioms_2_2_and_2_3_authority_planes_and_separation() {
    check(authority_rank(AuthorityPlane::CONTEXT) < authority_rank(AuthorityPlane::FACT), "Lattice: CONTEXT < FACT");
    check(authority_rank(AuthorityPlane::FACT) < authority_rank(AuthorityPlane::ROUTE), "Lattice: FACT < ROUTE");
    check(authority_rank(AuthorityPlane::ROUTE) < authority_rank(AuthorityPlane::TRAINING), "Lattice: ROUTE < TRAINING");
    check(authority_rank(AuthorityPlane::TRAINING) < authority_rank(AuthorityPlane::PROMOTION), "Lattice: TRAINING < PROMOTION");

    check(is_exact_inheritance(AuthorityPlane::ROUTE, AuthorityPlane::ROUTE), "Axiom 2.2: exact inheritance");
    check(!is_exact_inheritance(AuthorityPlane::ROUTE, AuthorityPlane::FACT), "Axiom 2.2: non-exact detected");
    check(can_inherit_authority(AuthorityPlane::PROMOTION, AuthorityPlane::CONTEXT), "Axiom 2.3: down-projection allowed");
    check(!can_inherit_authority(AuthorityPlane::CONTEXT, AuthorityPlane::FACT), "Axiom 2.3: up-projection rejected");
    check(effective_authority(AuthorityPlane::FACT, AuthorityPlane::PROMOTION) == AuthorityPlane::FACT,
          "Axiom 2.3: effective_authority clamps to source ceiling");

    // Producer-judge separation (no self-judging)
    check(!validate_separation(AuthorityPlane::CONTEXT, AuthorityPlane::CONTEXT), "Separation: CONTEXT self-judge rejected");
    check(!validate_separation(AuthorityPlane::FACT, AuthorityPlane::FACT), "Separation: FACT self-judge rejected");
    check(!validate_separation(AuthorityPlane::ROUTE, AuthorityPlane::ROUTE), "Separation: ROUTE self-judge rejected");
    check(!validate_separation(AuthorityPlane::TRAINING, AuthorityPlane::TRAINING), "Separation: TRAINING self-judge rejected");
    check(!validate_separation(AuthorityPlane::PROMOTION, AuthorityPlane::PROMOTION), "Separation: PROMOTION self-judge rejected");
    check(validate_separation(AuthorityPlane::TRAINING, AuthorityPlane::PROMOTION), "Separation: TRAINING vs PROMOTION allowed");
}

void test_axiom_2_4_deterministic_canonical_transition() {
    TesseractUniverseRoot r1;
    TesseractUniverseRoot r2;

    auto e_fn  = TesseractEntity::make(EntityKind::FUNCTION, "cyber::sha256_scalar", "sha256_scalar");
    auto e_str = TesseractEntity::make(EntityKind::STRUCT, "cyber::Sha256State", "Sha256State");
    auto e_lp  = TesseractEntity::make(EntityKind::LOOP_HOTSPOT, "cyber::sha256_scalar::round_loop", "round_loop");
    e_fn.attributes["simd"]  = "avx2";
    e_fn.attributes["align"] = "64";

    TesseractEdge ed1{e_fn.id, e_str.id, RelationKind::USES_TYPE, AuthorityPlane::FACT, 1.0, "ev_a"};
    TesseractEdge ed2{e_fn.id, e_lp.id, RelationKind::MISSED_VECTORIZATION, AuthorityPlane::FACT, 0.75, "ev_b"};

    TesseractDelta d1;
    d1.producer_plane  = AuthorityPlane::FACT;
    d1.upsert_entities = {e_fn, e_str, e_lp};
    d1.upsert_edges    = {ed1, ed2};

    TesseractDelta d2;
    d2.producer_plane  = AuthorityPlane::FACT;
    d2.upsert_entities = {e_lp, e_fn, e_str};
    d2.upsert_edges    = {ed2, ed1};

    const auto c1 = r1.commit_delta(d1);
    const auto c2 = r2.commit_delta(d2);
    check(c1.ok && c2.ok, "Axiom 2.4: both deterministic commits succeed");
    check(c1.generation_sha256 == c2.generation_sha256,
          "Axiom 2.4: permuted delta vectors produce bit-identical generation_sha256");

    // Matched control: the digest equality above must not be vacuous -- a
    // delta with different content must produce a different generation digest.
    TesseractDelta d3 = d1;
    d3.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::FIELD, "cyber::extra_control", "extra_control"));
    TesseractUniverseRoot r3;
    const auto c3 = r3.commit_delta(d3);
    check(c3.ok && c3.generation_sha256 != c1.generation_sha256,
          "Axiom 2.4 control: a changed delta content changes generation_sha256");
}

void test_axiom_2_5_sparse_coords_and_adaptive_fallback() {
    check(Coord24D::plane_count(4) == 6, "Axiom 2.5: P(4) == 6");
    check(Coord24D::plane_count(8) == 28, "Axiom 2.5: P(8) == 28");
    check(Coord24D::plane_count(24) == 276, "Axiom 2.5: P(24) == 276");

    check(Coord24D::neighbor(0b0101u, 0) == 0b0100u, "Axiom 2.5: Gray/XOR neighbor axis 0");
    check(Coord24D::neighbor(0b0101u, 3) == 0b1101u, "Axiom 2.5: Gray/XOR neighbor axis 3");
    check(Coord24D::neighbor(0u, 23) == (1u << 23), "Axiom 2.5: Gray/XOR neighbor axis 23");

    Coord24D c{};
    c.set_axis(0, 1);
    c.set_axis(5, 3);
    check(c.active_dim == 6, "Axiom 2.5: active_dim grows to 6");
    const Coord24D nb = c.neighbor_on(5);
    check(nb.coords_mask == (c.coords_mask ^ (1u << 5)), "Axiom 2.5: neighbor_on flips XOR bit");

    // Adaptive fallback d -> 4 -> paged
    const auto s_native = select_dimension(DeltaMetrics{1.0, 1.0, 0.1, 0.5, 0.1}, 5, 1024);
    const auto s_4d     = select_dimension(DeltaMetrics{1.0, 1.0, 0.82, 0.5, 0.1}, 5, 1024);
    const auto s_paged  = select_dimension(DeltaMetrics{1.0, 1.0, 0.97, 0.5, 0.90}, 5, 1024);
    check(s_native.selected_dim == 14 && !s_native.fell_back_to_4d && !s_native.paged_mode,
          "Axiom 2.5: native high-D selection");
    check(s_4d.selected_dim == 4 && s_4d.fell_back_to_4d && !s_4d.paged_mode,
          "Axiom 2.5: graceful fallback to 4D");
    check(s_paged.selected_dim == 4 && s_paged.fell_back_to_4d && s_paged.paged_mode,
          "Axiom 2.5: graceful fallback to 4D paged");

    // Materialization cap enforcement
    TesseractUniverseRoot capped(4);
    TesseractDelta big;
    big.producer_plane = AuthorityPlane::FACT;
    for (int i = 0; i < 20; ++i) {
        Coord24D mc{};
        mc.set_axis(0, static_cast<int16_t>(i));
        mc.set_axis(1, static_cast<int16_t>(i * 5 + 2));
        big.upsert_entities.push_back(
            TesseractEntity::make(EntityKind::CACHE_LINE_STRADDLE,
                                  "cap::straddle_" + std::to_string(i),
                                  "straddle_" + std::to_string(i),
                                  AuthorityPlane::FACT,
                                  mc));
    }
    const auto res = capped.commit_delta(big);
    check(res.ok && capped.materialized_tile_count() <= 4, "Axiom 2.5: materialized tiles capped at 4");
    check(capped.is_paged_mode(), "Axiom 2.5: paged mode activated when cap exceeded");

    // Matched control: the same delta under a generous cap must stay unpaged,
    // so "cap exceeded => paged" is not vacuously true.
    TesseractUniverseRoot roomy(4096);
    const auto res_roomy = roomy.commit_delta(big);
    check(res_roomy.ok && !roomy.is_paged_mode(),
          "Axiom 2.5 control: the same delta under a generous cap stays unpaged");
}

void test_axiom_2_6_projections_and_keyset_pagination() {
    TesseractUniverseRoot root;
    TesseractDelta d;
    d.producer_plane = AuthorityPlane::FACT;
    for (int i = 0; i < 10; ++i) {
        auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                       "proj::fn_" + std::to_string(i),
                                       "fn_" + std::to_string(i),
                                       AuthorityPlane::FACT);
        e.location_hint = "src/proj/file.cpp:" + std::to_string(10 + i);
        d.upsert_entities.push_back(std::move(e));
    }
    const auto c = root.commit_delta(d);
    check(c.ok, "Axiom 2.6: seed commit ok");

    const auto full = root.project_to_view(AuthorityPlane::FACT, 4, c.generation_id);
    check(full.ok && full.loss_receipt.lossless && full.loss_receipt.emitted_entities == 10,
          "Axiom 2.6: full projection is lossless with 10 entities");

    const auto limited = root.project_to_view(AuthorityPlane::FACT, 4, c.generation_id, 3);
    check(limited.ok && !limited.loss_receipt.lossless &&
          limited.loss_receipt.emitted_entities == 3 &&
          limited.loss_receipt.dropped_entities == 7 &&
          limited.loss_receipt.receipt_sha256.size() == 64,
          "Axiom 2.6: capped projection emits accurate ProjectionLossReceipt");

    const auto prompt = root.project_for_prompt(90, 4, c.generation_id);
    check(prompt.ok && prompt.view_plane == AuthorityPlane::CONTEXT &&
          !prompt.loss_receipt.lossless && prompt.prompt_text.size() <= 90,
          "Axiom 2.6: project_for_prompt enforces char budget and CONTEXT plane");

    // Keyset pagination traversal covers all 10 entities without duplicates
    std::set<EntityId> seen;
    std::optional<EntityId> cursor;
    bool more = true;
    while (more) {
        const auto page = root.project_keyset_page(cursor, 3, AuthorityPlane::FACT, c.generation_id);
        check(page.ok, "Axiom 2.6: keyset page ok");
        for (const auto& e : page.entities) {
            check(seen.insert(e.id).second, "Axiom 2.6: keyset page has zero duplicates");
        }
        cursor = page.next_cursor;
        more   = page.has_more;
    }
    check(seen.size() == 10, "Axiom 2.6: keyset pagination visited all 10 entities");
}

void test_axiom_2_7_all_entity_and_relation_kinds() {
    constexpr std::array<EntityKind, 20> kAllEntities = {
        EntityKind::FILE, EntityKind::HEADER, EntityKind::NAMESPACE, EntityKind::CLASS,
        EntityKind::STRUCT, EntityKind::UNION, EntityKind::ENUM, EntityKind::TEMPLATE,
        EntityKind::FUNCTION, EntityKind::METHOD, EntityKind::FIELD, EntityKind::MACRO,
        EntityKind::TYPEDEF, EntityKind::SYMBOL_ELF, EntityKind::LOOP_HOTSPOT,
        EntityKind::CACHE_LINE_STRADDLE, EntityKind::SYSCALL_SITE, EntityKind::HPC_FINDING,
        EntityKind::GAN_FINDING, EntityKind::ANTIBODY
    };
    std::set<EntityId> unique_ids;
    for (auto k : kAllEntities) {
        check(!entity_kind_name(k).empty() && entity_kind_name(k) != "UNKNOWN",
              "Axiom 2.7: EntityKind name valid");
        const EntityId id = EntityId::from_semantic_key(k, "shared::semantic::key");
        check(id.is_valid() && unique_ids.insert(id).second,
              "Axiom 2.7: EntityId distinct across all 20 EntityKinds");
    }

    constexpr std::array<RelationKind, 13> kAllRelations = {
        RelationKind::INCLUDES, RelationKind::DEFINES, RelationKind::HAS_FIELD,
        RelationKind::HAS_METHOD, RelationKind::INHERITS, RelationKind::CALLS,
        RelationKind::USES_TYPE, RelationKind::STRADDLES_CACHE_LINE,
        RelationKind::MISSED_VECTORIZATION, RelationKind::IO_IN_LOOP,
        RelationKind::ALLOC_IN_LOOP, RelationKind::DETECTED_BY_GAN,
        RelationKind::MITIGATED_BY_ANTIBODY
    };
    for (auto r : kAllRelations) {
        check(!relation_kind_name(r).empty() && relation_kind_name(r) != "UNKNOWN",
              "Axiom 2.7: RelationKind name valid");
    }
}

void test_falsifier_suite_and_honest_maturity() {
    TesseractUniverseRoot root;
    TesseractDelta seed;
    seed.producer_plane = AuthorityPlane::FACT;
    seed.upsert_entities.push_back(
        TesseractEntity::make(EntityKind::ANTIBODY, "antibody::no_regex_kg", "no_regex_kg", AuthorityPlane::FACT));
    check(root.commit_delta(seed).ok, "Falsifier suite: seed commit ok");

    const FalsifierReport report = FalsifierSuite::run_all(root);
    check(report.results.size() == 12, "Falsifier suite: ran all 12 falsifiers");
    for (const auto& r : report.results) {
        std::cout << "  [" << (r.passed ? "PASS" : "FAIL") << "] " << r.name
                  << " :: " << r.evidence << "\n";
        check(r.passed && !r.evidence.empty(), "Falsifier suite: each falsifier passed with evidence");
    }
    check(report.all_passed() && report.has_verified_evidence(), "Falsifier suite: 12/12 passed");

    // Honest maturity evaluator: single full run -> C4 (not C5 without continuous audit)
    check(evaluate_maturity(report) == MaturityLevel::C4,
          "Maturity: 12/12 verified falsifiers without continuous audit -> C4");

    // C5 only when continuous_audit_verified is explicitly set alongside 12/12 verified passes
    FalsifierReport c5_report = report;
    c5_report.continuous_audit_verified = true;
    check(evaluate_maturity(c5_report) == MaturityLevel::C5,
          "Maturity: 12/12 verified falsifiers + continuous audit -> C5");

    // Removing evidence from a single falsifier MUST prevent C4/C5
    FalsifierReport no_ev = c5_report;
    no_ev.results[11].evidence.clear();
    check(evaluate_maturity(no_ev) == MaturityLevel::C3,
          "Maturity: missing evidence on F12 downgrades from C5/C4 to C3");

    // Failing a single falsifier MUST prevent C4/C5
    FalsifierReport one_fail = c5_report;
    one_fail.results[11].passed = false;
    one_fail.passed_count       = 11;
    check(evaluate_maturity(one_fail) == MaturityLevel::C3,
          "Maturity: 11/12 passing downgrades to C3");

    // Failing F1 drops all the way to C0
    FalsifierReport f1_fail = report;
    f1_fail.results[0].passed = false;
    f1_fail.passed_count      = 11;
    check(evaluate_maturity(f1_fail) == MaturityLevel::C0,
          "Maturity: failing F1_ROOT_UNIQUENESS drops to C0");
}

/* ============================================================================
 * Epoch lifecycle: pinned reads, concurrent isolation, journal recovery,
 * incremental vs full rebuild, determinism.
 * ========================================================================== */

TesseractDelta make_entity_delta(const std::string& prefix, int start, int count) {
    TesseractDelta d;
    d.producer_plane = AuthorityPlane::FACT;
    for (int i = start; i < start + count; ++i) {
        auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                      prefix + "::fn_" + std::to_string(i),
                                      prefix + "_fn_" + std::to_string(i),
                                      AuthorityPlane::FACT);
        e.location_hint = "src/epoch/file.cpp:" + std::to_string(i);
        d.upsert_entities.push_back(std::move(e));
    }
    d.metrics.dq = static_cast<double>(count) * 0.01;
    d.metrics.dc = static_cast<double>(count) * 0.005;
    return d;
}

void print_epoch_table(const TesseractUniverseRoot& root, const char* label) {
    std::cout << "  epoch table (" << label << "): epoch | parent | dim | paged | entities | edges | sha16\n";
    const uint64_t head = root.current_generation_id();
    for (uint64_t g = 0; g <= head; ++g) {
        auto s = root.get_generation(g);
        if (!s) {
            std::cout << "    " << g << " | (compacted)\n";
            continue;
        }
        std::cout << "    " << s->generation_id << " | " << s->parent_generation_id
                  << " | " << static_cast<int>(s->active_dim)
                  << " | " << (s->paged_mode ? "yes" : "no")
                  << " | " << s->entities.size()
                  << " | " << s->edges.size()
                  << " | " << s->generation_sha256.substr(0, 16) << "\n";
    }
}

void test_epochs_are_monotonic_and_pinned_reads_stable() {
    TesseractUniverseRoot root(4096);
    for (int i = 0; i < 8; ++i) {
        const auto c = root.commit_delta(make_entity_delta("epoch", i, 1));
        check(c.ok && c.generation_id == static_cast<uint64_t>(i + 1),
              "Epoch: every mutation advances the epoch monotonically");
    }
    check(root.current_generation_id() == 8, "Epoch: head epoch is 8 after 8 commits");

    // Pin epoch 3, then keep mutating and compact.
    auto pinned = root.get_generation(3);
    check(pinned != nullptr, "Epoch: epoch 3 is resolvable");
    const std::string pinned_sha = pinned->generation_sha256;
    const size_t pinned_count = pinned->entities.size();
    check(pinned_count == 3, "Epoch: pinned snapshot holds exactly its epoch's entities");

    for (int i = 8; i < 12; ++i) {
        check(root.commit_delta(make_entity_delta("epoch", i, 1)).ok,
              "Epoch: further commits succeed while an old epoch is pinned");
    }
    compact_generations(root, 4);

    // A pinned epoch is never dropped, and its content is immutable.
    auto still = root.get_generation(3);
    check(still != nullptr, "Epoch: compaction preserves the pinned generation");
    check(still->generation_sha256 == pinned_sha && still->entities.size() == pinned_count,
          "Epoch: pinned snapshot content is unchanged by later commits/compaction");
    // Compaction is deferred while an old epoch is pinned (it must never be
    // dropped), so the retained set may temporarily exceed the ceiling.
    check(root.generation_count() >= 4, "Epoch: pinned epoch keeps history retained");
    print_epoch_table(root, "with a pinned old epoch (compaction deferred)");

    // A reader pinned across compaction can still project that exact epoch.
    const auto view = root.project_to_view(AuthorityPlane::FACT, 4, 3);
    check(view.ok && view.loss_receipt.source_generation_id == 3 &&
              view.loss_receipt.emitted_entities == pinned_count,
          "Epoch: pinned epoch projection is stable and complete");

    pinned.reset();
    still.reset();
    compact_generations(root, 4);
    check(root.get_generation(3) == nullptr, "Epoch: unpinned old epoch is compacted away");
    check(root.current_generation_id() >= 4, "Epoch: head epoch survives compaction");
    check(root.generation_count() <= 5, "Epoch: retention is bounded once nothing is pinned");
    print_epoch_table(root, "after unpinned compaction");
}

void test_concurrent_writer_readers_see_only_complete_epochs() {
    TesseractUniverseRoot root(8192);
    constexpr int kEpochs = 120;
    std::atomic<bool> done{false};
    std::atomic<int> failures{0};
    std::mutex seen_mu;
    std::map<uint64_t, std::pair<std::string, size_t>> seen;

    auto reader = [&]() {
        while (!done.load(std::memory_order_acquire)) {
            auto h = root.head();
            if (!h) {
                continue;
            }
            // One entity is added per epoch: a torn read would expose a
            // snapshot whose content does not match its own epoch number.
            if (h->entities.size() != h->generation_id) {
                failures.fetch_add(1);
            }
            const auto view = root.project_to_view(AuthorityPlane::FACT, 4, h->generation_id);
            if (!view.ok || view.loss_receipt.source_generation_id != h->generation_id) {
                failures.fetch_add(1);
            }
            {
                std::lock_guard<std::mutex> g(seen_mu);
                auto it = seen.find(h->generation_id);
                if (it == seen.end()) {
                    seen.emplace(h->generation_id,
                                 std::make_pair(h->generation_sha256, h->entities.size()));
                } else if (it->second.first != h->generation_sha256 ||
                           it->second.second != h->entities.size()) {
                    failures.fetch_add(1); // same epoch observed with two contents
                }
            }
            std::this_thread::yield();
        }
    };

    std::vector<std::thread> readers;
    readers.reserve(4);
    for (int r = 0; r < 4; ++r) {
        readers.emplace_back(reader);
    }
    for (int i = 1; i <= kEpochs; ++i) {
        const auto c = root.commit_delta(make_entity_delta("conc", i, 1));
        if (!c.ok) {
            failures.fetch_add(1);
        }
    }
    done.store(true, std::memory_order_release);
    for (auto& t : readers) {
        t.join();
    }
    check(failures.load() == 0, "Concurrency: readers observed only complete, consistent epochs");
    check(root.current_generation_id() == static_cast<uint64_t>(kEpochs),
          "Concurrency: all writer epochs were published");
}

std::string read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void rewrite_file(const std::string& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

std::vector<size_t> find_journal_magic(const std::string& data) {
    std::vector<size_t> offsets;
    constexpr uint32_t kMagic = 0x434A4C31u;
    for (size_t i = 0; i + 4 <= data.size(); ++i) {
        const uint32_t v = static_cast<uint8_t>(data[i]) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(data[i + 1])) << 8) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(data[i + 2])) << 16) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(data[i + 3])) << 24);
        if (v == kMagic) {
            offsets.push_back(i);
        }
    }
    return offsets;
}

std::string journal_temp_path(const char* tag) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("cyber_tess_" + std::string(tag) + "_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    return (dir / "journal.log").string();
}

void test_journal_recovers_torn_tail_without_double_apply() {
    const std::string path = journal_temp_path("torn");
    std::filesystem::remove(path);
    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrn", i, 2);
        const auto c = src.commit_delta(d);
        check(c.ok, "Journal: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Journal: record appended durably");
    }
    // Simulate a crash mid-append: a partial header at the tail.
    {
        std::ofstream ofs(path, std::ios::binary | std::ios::app);
        const char partial[20] = {};
        ofs.write(partial, sizeof(partial));
    }
    const auto before = std::filesystem::file_size(path);

    TesseractUniverseRoot recovered(4096);
    const auto r = journal_replay(path, recovered);
    check(r.status == JournalStatus::RecoveredTornTail,
          "Journal: torn tail is recovered, not treated as data");
    check(r.replayed_epochs == 3 && recovered.current_generation_id() == 3,
          "Journal: replay reached the last consistent epoch");
    check(std::filesystem::file_size(path) < before, "Journal: torn tail was truncated");

    // Replaying the repaired journal must not double-apply.
    TesseractUniverseRoot again(4096);
    const auto r2 = journal_replay(path, again);
    check(r2.status == JournalStatus::Ok && again.current_generation_id() == 3,
          "Journal: repaired tail is never double-applied");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_corrupt_middle_is_red() {
    const std::string path = journal_temp_path("corrupt");
    std::filesystem::remove(path);
    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 4; ++i) {
        TesseractDelta d = make_entity_delta("jrc", i, 1);
        const auto c = src.commit_delta(d);
        check(c.ok, "Journal: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Journal: record appended");
    }
    std::string data = read_whole_file(path);
    const auto magics = find_journal_magic(data);
    check(magics.size() == 4, "Journal: four records located");
    data[magics[1] + 80 + 2] = static_cast<char>(data[magics[1] + 80 + 2] ^ 0x5A); // corrupt record 2 payload
    rewrite_file(path, data);

    TesseractUniverseRoot recovered(4096);
    const auto r = journal_replay(path, recovered);
    check(r.status == JournalStatus::CorruptMiddle, "Journal: corrupted middle record is a typed RED");
    check(r.red(), "Journal: corrupt middle reports red()");
    check(recovered.current_generation_id() == 0,
          "Journal: a RED never partially applies to the live root");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_divergence_recovery_quarantines_and_keeps_prefix() {
    const std::string path = journal_temp_path("recover");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrr", i, 2);
        const auto c = src.commit_delta(d);
        check(c.ok, "Recovery: source commit ok");
        const std::string sha = (i == 2) ? std::string(64, 'a') : snapshot_content_sha256(src);
        check(journal_append(path, d, c.generation_id, sha), "Recovery: record appended");
    }
    const std::string original = read_whole_file(path);
    const std::string quarantine = path + ".divergent-test";

    TesseractUniverseRoot recovered(4096);
    JournalRecoveryOptions options{};
    options.quarantine_path = quarantine;
    const JournalRecoveryResult rr = journal_recover(path, recovered, options);
    check(rr.red(), "Recovery: divergence is reported as a typed RED");
    check(rr.quarantined && rr.recovered && !rr.refused,
          "Recovery: divergent journal is quarantined and the prefix recovered");
    check(rr.valid_records == 1, "Recovery: exactly one record validated before the divergence");
    check(rr.first_divergent_epoch == 2, "Recovery: first divergent epoch is reported");
    check(rr.expected_sha.size() == 64 && rr.actual_sha.size() == 64 &&
              rr.expected_sha != rr.actual_sha,
          "Recovery: expected and actual content hashes are reported");
    check(rr.recovered_generation_id == 1 && recovered.current_generation_id() == 1,
          "Recovery: lattice generation is the last validated prefix generation");
    check(!std::filesystem::exists(path), "Recovery: the active journal was retired by rename");
    check(read_whole_file(quarantine) == original,
          "Recovery: every original byte is preserved in the quarantine archive");
    check(std::filesystem::exists(path + ".snapshot"),
          "Recovery: the recovered generation was checkpointed durably");

    // Replaying a copy of just the validated prefix reproduces the recovered
    // state exactly, and never reaches the divergent record.
    const std::string prefix_path = path + ".prefix";
    rewrite_file(prefix_path, original.substr(0, static_cast<size_t>(rr.valid_prefix_bytes)));
    TesseractUniverseRoot prefix_root(4096);
    const auto pr = journal_replay(prefix_path, prefix_root);
    check(pr.ok(), "Recovery: the quarantined prefix replays cleanly");
    check(prefix_root.current_generation_id() == 1,
          "Recovery: the prefix stops before the divergent record");
    check(snapshot_content_sha256(prefix_root) == snapshot_content_sha256(recovered),
          "Recovery: prefix replay is identical to the pre-divergence state");
    std::cout << "  " << journal_recovery_report(rr) << "\n";
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_valid_is_not_quarantined() {
    const std::string path = journal_temp_path("norecover");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrv", i, 2);
        const auto c = src.commit_delta(d);
        check(c.ok, "Negative control: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Negative control: record appended");
    }
    TesseractUniverseRoot recovered(4096);
    const JournalRecoveryOptions options{};
    const JournalRecoveryResult rr = journal_recover(path, recovered, options);
    check(!rr.red() && rr.ok() && !rr.quarantined && !rr.refused,
          "Negative control: a valid journal is not quarantined");
    check(std::filesystem::exists(path), "Negative control: the valid journal stays in place");
    check(recovered.current_generation_id() == 3,
          "Negative control: the valid journal replays to its last epoch");
    size_t archives = 0;
    for (const auto& entry : std::filesystem::directory_iterator(
             std::filesystem::path(path).parent_path())) {
        if (entry.path().filename().string().find(".divergent-") != std::string::npos) ++archives;
    }
    check(archives == 0, "Negative control: no quarantine archive was created");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_torn_snapshot_plus_divergence_is_one_typed_reason() {
    const std::string path = journal_temp_path("torn_diverge");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrt", i, 2);
        const auto c = src.commit_delta(d);
        check(c.ok, "Torn+divergence: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Torn+divergence: record appended");
    }
    TesseractUniverseRoot live(4096);
    check(journal_replay(path, live).ok(), "Torn+divergence: baseline replay");
    check(journal_checkpoint(path, live, "").ok, "Torn+divergence: checkpoint written");
    check(std::filesystem::file_size(path) == 0, "Torn+divergence: journal retired");

    // Crash window: the snapshot is torn while a journal with a divergent
    // record 2 is present. The record is written through journal_append, so its
    // CRC is valid and the failure is semantic (content hash), not structural.
    std::string snap = read_whole_file(path + ".snapshot");
    check(snap.size() > 200, "Torn+divergence: snapshot is non-trivial");
    snap[snap.size() / 2] ^= 0x5A;
    rewrite_file(path + ".snapshot", snap);
    std::filesystem::remove(path);
    TesseractUniverseRoot divergent_src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrt", i, 2);
        const auto c = divergent_src.commit_delta(d);
        check(c.ok, "Torn+divergence: divergent source commit ok");
        const std::string sha = (i == 2) ? std::string(64, 'b')
                                        : snapshot_content_sha256(divergent_src);
        check(journal_append(path, d, c.generation_id, sha),
              "Torn+divergence: divergent record appended");
    }

    TesseractUniverseRoot recovered(4096);
    JournalRecoveryOptions options{};
    options.quarantine_path = path + ".divergent-test";
    const JournalRecoveryResult rr = journal_recover(path, recovered, options);
    std::cout << "  torn+divergence: " << journal_recovery_report(rr) << "\n";
    check(rr.red(), "Torn+divergence: one typed RED, no crash");
    check(rr.detail.find("journal-divergence") != std::string::npos,
          "Torn+divergence: the divergence is named");
    check(rr.detail.find("snapshot-torn") != std::string::npos,
          "Torn+divergence: the torn snapshot is named in the same reason");
    check(rr.quarantined && rr.recovered && rr.recovered_generation_id == 1,
          "Torn+divergence: the journal is archived and the prefix recovered");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

/* Lazy start: start() must not scan the repository. The first bounded sync is
 * what indexes it, and the result must be identical to an eager start on the
 * same fixture. */
void test_lattice_lazy_start_and_differential_index() {
    namespace fs = std::filesystem;
    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");

    const test_support::ScratchRoot scratch;
    const auto write_fixture = [](const fs::path& repo) {
        fs::create_directories(repo / "src");
        {
            std::ofstream out(repo / "src" / "alpha.cpp");
            out << "namespace lazyfix {\n"
                   "int alpha(int x) { return x + 1; }\n"
                   "int beta(int x) { return alpha(x) * 2; }\n"
                   "}\n";
        }
        {
            std::ofstream out(repo / "src" / "gamma.cpp");
            out << "namespace lazyfix {\n"
                   "int gamma(int x) { return x - 1; }\n"
                   "}\n";
        }
    };

    const fs::path lazy_repo  = fs::path(scratch.path()) / "lazy";
    const fs::path eager_repo = fs::path(scratch.path()) / "eager";
    write_fixture(lazy_repo);
    write_fixture(eager_repo);

    std::string alpha_cid;
    size_t      lazy_nodes = 0;
    size_t      lazy_lod   = 0;
    {
        ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
        cyber::kg::SemanticLatticeDaemon lazy(lazy_repo.string(), "lazyfix");
        check(lazy.start(), "Lazy start: daemon starts");
        check(lazy.tracked_file_count() == 0,
              "Lazy start: no whole-repo scan (indexed-file counter is 0)");
        check(lazy.graph_epoch() == 0, "Lazy start: start() publishes no graph epoch");
        check(!lazy.find_by_qname("lazyfix::alpha").has_value(),
              "Lazy start: unindexed query is empty, never fabricated");

        /* What the first lattice-backed MCP query does: one bounded sync. */
        const auto stats = lazy.sync_delta(true);
        check(stats.graph_epoch >= 1, "On-demand sync publishes a graph epoch");
        check(lazy.tracked_file_count() == 2, "On-demand sync indexes both fixture files");
        check(lazy.find_by_qname("lazyfix::alpha").has_value(),
              "On-demand sync makes alpha queryable");
        lazy_nodes = lazy.live_node_count();
        lazy_lod   = lazy.project_lod_avx2().size();
        lazy.with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            if (const auto id = kg.find_by_qname("lazyfix::alpha")) alpha_cid = kg.node(*id).cid;
            return 0;
        });
        check(!alpha_cid.empty(), "Differential: alpha has a stable cid");
        lazy.stop();
    }
    {
        ::setenv("CYBER_LATTICE_LAZY_START", "0", 1);
        cyber::kg::SemanticLatticeDaemon eager(eager_repo.string(), "lazyfix");
        check(eager.start(), "Eager reference: daemon starts");
        check(eager.tracked_file_count() == 2, "Eager reference: start() indexes the fixture");
        check(eager.graph_epoch() >= 1, "Eager reference: start() publishes an epoch");

        check(eager.live_node_count() == lazy_nodes,
              "Differential: lazy and eager live-node counts match");
        check(eager.project_lod_avx2().size() == lazy_lod,
              "Differential: lazy and eager LOD projections match");
        check(eager.find_by_qname("lazyfix::alpha").has_value(),
              "Differential: eager finds the same qname");
        bool cid_hit = false;
        eager.with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            if (const auto id = kg.find_by_cid(alpha_cid)) {
                cid_hit = kg.node(*id).qname == "lazyfix::alpha";
            }
            return 0;
        });
        check(cid_hit, "Differential: the cid indexed lazily resolves identically when eager");
        eager.stop();
    }
}

/* A sync that hits a scan bound must leave no partial graph and keep the state
 * typed as un-indexed (graph_epoch stays 0, nothing tracked). */
void test_lattice_over_bound_sync_is_typed_absence() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "bounded";
    fs::create_directories(repo / "src");
    for (const char* name : {"one.cpp", "two.cpp"}) {
        std::ofstream out(repo / "src" / name);
        out << "namespace bounded { int " << (name[0] == 'o' ? "one" : "two")
            << "(int x) { return x + 1; } }\n";
    }

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    EnvGuard files_env("CYBER_LATTICE_MAX_SCAN_FILES");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
    ::setenv("CYBER_LATTICE_MAX_SCAN_FILES", "1", 1);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "bounded");
    check(daemon.start(), "Over-bound: daemon starts lazily");
    check(daemon.tracked_file_count() == 0, "Over-bound: start() indexes nothing");
    const auto stats = daemon.sync_delta();
    check(stats.graph_epoch == 0, "Over-bound: sync publishes no epoch");
    check(stats.status == cyber::kg::LiveDeltaStatus::ScanFileCountBound,
          "Over-bound: the cut is typed as the file-count bound");
    check(stats.reason == "scan-file-count-bound",
          "Over-bound: the stable reason token is scan-file-count-bound");
    check(!stats.completed(), "Over-bound: the sync is not reported as completed");
    check(daemon.graph_epoch() == 0, "Over-bound: graph stays un-indexed");
    check(daemon.tracked_file_count() == 0, "Over-bound: no file is tracked");
    check(!daemon.find_by_qname("bounded::one").has_value(),
          "Over-bound: no partial graph is exposed");
    daemon.stop();
}

/* A queued cancel cuts the next sync with its own typed reason and no epoch. */
void test_lattice_cancelled_sync_is_typed() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "cancelled";
    fs::create_directories(repo / "src");
    {
        std::ofstream out(repo / "src" / "alpha.cpp");
        out << "namespace cancelfix { int alpha(int x) { return x + 1; } }\n";
    }
    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "cancelfix");
    check(daemon.start(), "Cancelled: daemon starts lazily");
    daemon.request_cancel();
    const auto stats = daemon.sync_delta(true);
    check(stats.status == cyber::kg::LiveDeltaStatus::Cancelled,
          "Cancelled: the cut is typed as cancelled");
    check(stats.reason == "cancelled", "Cancelled: the stable token is cancelled");
    check(stats.graph_epoch == 0, "Cancelled: no epoch is published");
    check(daemon.tracked_file_count() == 0, "Cancelled: nothing is indexed");
    /* One-shot: the request was consumed, the next sync proceeds. */
    const auto next = daemon.sync_delta(true);
    check(next.completed(), "Cancelled: the next sync proceeds");
    check(daemon.tracked_file_count() == 1, "Cancelled: the next sync indexes the file");
    daemon.stop();
}

/* A cut by the byte bound carries its own typed reason (never the file-count
 * one) and still never pretends the index is complete. */
void test_lattice_byte_bound_sync_is_typed() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "bytebounded";
    fs::create_directories(repo / "src");
    {
        std::ofstream out(repo / "src" / "small.cpp");
        out << "namespace bytebounded { int small(int x) { return x + 1; } }\n";
    }
    {
        /* Larger than the 1 MiB total scan cap below. */
        std::ofstream out(repo / "src" / "huge.cpp");
        out << "namespace bytebounded {\n";
        const std::string line = "int filler(int x) { return x + 1; }\n";
        for (size_t i = 0; i < (2u * 1024u * 1024u) / line.size(); ++i) out << line;
        out << "}\n";
    }

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    EnvGuard scan_env("CYBER_LATTICE_MAX_SCAN_MIB");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
    ::setenv("CYBER_LATTICE_MAX_SCAN_MIB", "1", 1);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "bytebounded");
    check(daemon.start(), "Byte-bound: daemon starts lazily");
    const auto stats = daemon.sync_delta(true);
    check(stats.status == cyber::kg::LiveDeltaStatus::ScanByteBound,
          "Byte-bound: the cut is typed as the byte bound");
    check(stats.reason == "scan-byte-bound",
          "Byte-bound: the stable reason token is scan-byte-bound");
    check(stats.detail.find("skipped=") != std::string::npos,
          "Byte-bound: the detail carries the skipped count");
    check(!stats.completed(), "Byte-bound: the sync is not reported as completed");
    daemon.stop();

    /* Per-file cap is a distinct token from the total scan cap. */
    EnvGuard file_env("CYBER_LATTICE_MAX_FILE_MIB");
    ::setenv("CYBER_LATTICE_MAX_FILE_MIB", "1", 1);
    ::setenv("CYBER_LATTICE_MAX_SCAN_MIB", "64", 1);
    cyber::kg::SemanticLatticeDaemon per_file(repo.string(), "bytebounded2");
    check(per_file.start(), "File-bound: daemon starts lazily");
    const auto per_file_stats = per_file.sync_delta(true);
    check(per_file_stats.status == cyber::kg::LiveDeltaStatus::ScanFileBound,
          "File-bound: the cut is typed as the per-file bound");
    check(per_file_stats.reason == "scan-file-bound",
          "File-bound: the stable token is scan-file-bound");
    per_file.stop();
}

/* Lazy start defers the recursive inotify registration to the first sync; the
 * watcher must still deliver events afterwards. */
void test_lattice_lazy_watch_registration() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "watchlazy";
    fs::create_directories(repo / "src" / "nested");
    {
        std::ofstream out(repo / "src" / "alpha.cpp");
        out << "namespace watchfix { int alpha(int x) { return x + 1; } }\n";
    }

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "watchfix");
    check(daemon.start(), "Lazy watch: daemon starts");
    const size_t watches_at_start = daemon.watch_count();
    check(watches_at_start == 1,
          "Lazy watch: start() registers only the repository root watch");
    const auto stats = daemon.sync_delta(true);
    check(stats.completed(), "Lazy watch: the first sync completes on a small fixture");
    const size_t watches_after_sync = daemon.watch_count();
    check(watches_after_sync > watches_at_start,
          "Lazy watch: the first sync registers the remaining directories");
    const uint64_t epoch = daemon.graph_epoch();
    {
        std::ofstream out(repo / "src" / "nested" / "beta.cpp");
        out << "namespace watchfix { int beta(int x) { return x * 2; } }\n";
    }
    check(daemon.wait_for_epoch(epoch + 1, 5000),
          "Lazy watch: an event after the first sync is delivered and re-synced");
    daemon.stop();
}

/* The lazy recursive watch walk is drained in bounded batches: a sync reports
 * the typed batch bound with the frontier still pending, and enough syncs
 * watch every directory exactly once. */
void test_lattice_watch_registration_is_batched() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "watchbatch";
    fs::create_directories(repo / "src");
    for (int i = 0; i < 8; ++i) {
        fs::create_directories(repo / "src" / ("d" + std::to_string(i)));
    }
    {
        std::ofstream out(repo / "src" / "alpha.cpp");
        out << "namespace watchbatch { int alpha(int x) { return x + 1; } }\n";
    }
    size_t expected_dirs = 1;  // the repository root itself
    for (auto it = fs::recursive_directory_iterator(repo); it != fs::recursive_directory_iterator();
         ++it) {
        if (it->is_directory()) ++expected_dirs;
    }
    check(expected_dirs == 10, "Watch batch: fixture has root+src+8 dirs");

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    EnvGuard batch_env("CYBER_LATTICE_WATCH_BATCH_DIRS");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
    ::setenv("CYBER_LATTICE_WATCH_BATCH_DIRS", "2", 1);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "watchbatch");
    check(daemon.start(), "Watch batch: daemon starts lazily");
    check(daemon.watch_count() == 1, "Watch batch: start watches only the root");

    const auto first = daemon.sync_delta(true);
    check(first.completed(), "Watch batch: the first sync still completes its index");
    check(first.watch_status == "watch-batch-bound",
          "Watch batch: the per-sync batch bound is typed");
    check(first.watch_pending > 0, "Watch batch: the frontier is reported pending");
    check(first.watch_dirs < expected_dirs,
          "Watch batch: the first sync does not watch the whole tree");

    cyber::kg::LiveDeltaStats last = first;
    for (int i = 0; i < 32 && last.watch_status != "watch-complete"; ++i) {
        last = daemon.sync_delta(true);
        check(last.completed(), "Watch batch: a resumed sync completes its index");
    }
    check(last.watch_status == "watch-complete",
          "Watch batch: enough syncs finish the walk (typed complete)");
    check(last.watch_pending == 0, "Watch batch: the frontier is drained");
    check(daemon.watch_count() == expected_dirs,
          "Watch batch: every directory is watched exactly once");
    daemon.stop();
}

/* The in-sync RSS guard is a typed refusal with the measured detail, and a
 * normal sync under the default cap is unaffected. */
void test_lattice_in_sync_memory_refusal_is_typed() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path repo = fs::path(scratch.path()) / "syncmem";
    fs::create_directories(repo / "src");
    {
        std::ofstream out(repo / "src" / "alpha.cpp");
        out << "namespace syncmem { int alpha(int x) { return x + 1; } }\n";
    }

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
    EnvGuard memory_env("CYBER_LATTICE_SYNC_MAX_MIB");
    ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);

    {
        ::setenv("CYBER_LATTICE_SYNC_MAX_MIB", "1", 1);
        cyber::kg::SemanticLatticeDaemon refused(repo.string(), "syncmem");
        check(refused.start(), "In-sync memory: daemon starts lazily");
        const auto stats = refused.sync_delta(true);
        check(stats.status == cyber::kg::LiveDeltaStatus::RefusedMemory,
              "In-sync memory: a tiny cap is typed as RefusedMemory");
        check(stats.reason == "refused-memory",
              "In-sync memory: the stable token is refused-memory");
        check(stats.detail.find("rss_kib=") != std::string::npos &&
                  stats.detail.find("baseline_kib=") != std::string::npos &&
                  stats.detail.find("growth_kib=") != std::string::npos &&
                  stats.detail.find("limit_kib=1024") != std::string::npos &&
                  stats.detail.find("allowance_kib=1024") != std::string::npos &&
                  stats.detail.find("mode=absolute") != std::string::npos,
              "In-sync memory: the detail carries RSS, baseline, growth and the cap");
        check(!stats.completed(), "In-sync memory: the sync is not completed");
        check(stats.graph_epoch == 0 && refused.graph_epoch() == 0,
              "In-sync memory: no partial epoch is published");
        check(refused.tracked_file_count() == 0,
              "In-sync memory: nothing is indexed");
        /* The refusal is a cut, not a poisoned state: with the cap raised the
         * same daemon completes the index on the next sync. */
        ::setenv("CYBER_LATTICE_SYNC_MAX_MIB", "8192", 1);
        const auto retry = refused.sync_delta(true);
        check(retry.completed(), "In-sync memory: a retry under a raised cap completes");
        check(refused.tracked_file_count() == 1,
              "In-sync memory: the retry indexes the fixture file");
        check(refused.graph_epoch() >= 1,
              "In-sync memory: the retry publishes an epoch");
        refused.stop();
    }
    {
        /* Negative control: the same repo and sync under a generous cap. */
        ::setenv("CYBER_LATTICE_SYNC_MAX_MIB", "8192", 1);
        cyber::kg::SemanticLatticeDaemon normal(repo.string(), "syncmem");
        check(normal.start(), "In-sync memory control: daemon starts lazily");
        const auto stats = normal.sync_delta(true);
        check(stats.completed(), "In-sync memory control: the sync completes");
        check(stats.status == cyber::kg::LiveDeltaStatus::Ok,
              "In-sync memory control: status stays Ok");
        check(normal.tracked_file_count() == 1,
              "In-sync memory control: the fixture file is indexed");
        normal.stop();
    }
}


/* Differential: the bounded batched first sync produces exactly the same
 * indexed result as one unbounded delta. The fixture repeats a symbol qname in
 * two translation units, so the same entity id (and edge identities) are
 * upserted from different files and the canonical winner matters. */
void test_lattice_batched_first_sync_is_differentially_equal() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const auto write_fixture = [](const fs::path& repo) {
        fs::create_directories(repo / "src");
        {
            std::ofstream out(repo / "src" / "shared.hpp");
            out << "namespace dupfix {\n"
                   "struct Widget { int a; int b; };\n"
                   "int shared_fn(int x);\n"
                   "}\n";
        }
        {
            std::ofstream out(repo / "src" / "a.cpp");
            out << "#include \"shared.hpp\"\n"
                   "namespace dupfix {\n"
                   "int shared_fn(int x) { return x + 1; }\n"
                   "int a() { Widget w; return shared_fn(w.a); }\n"
                   "}\n";
        }
        {
            std::ofstream out(repo / "src" / "b.cpp");
            out << "#include \"shared.hpp\"\n"
                   "namespace dupfix {\n"
                   "int shared_fn(int x) { return x - 1; }\n"
                   "int b() { Widget w; return shared_fn(w.b); }\n"
                   "}\n";
        }
    };

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };

    struct LatticeSnapshot {
        size_t kg_nodes = 0;
        size_t kg_edges = 0;
        size_t live_nodes = 0;
        std::string generation_sha256;
        std::string content_sha256;
        std::map<std::string, std::string> entities;
        std::vector<std::string>          edges;
    };
    const auto capture = [](cyber::kg::SemanticLatticeDaemon& d) {
        LatticeSnapshot s;
        s.live_nodes = d.live_node_count();
        d.with_read_lock([&](const cyber::kg::HyperKG& kg, const auto&, const auto&) {
            s.kg_nodes = kg.total_node_count();
            s.kg_edges = kg.edge_count();
            return 0;
        });
        if (const auto head = d.tesseract_root().head()) {
            s.generation_sha256 = head->generation_sha256;
            s.content_sha256 = snapshot_content_sha256(d.tesseract_root());
            for (const auto& [id, e] : head->entities) {
                std::ostringstream key;
                key << id.to_hex() << '|' << static_cast<int>(e.kind) << '|'
                    << e.semantic_key << '|' << e.display_name << '|'
                    << e.location_hint << '|' << static_cast<int>(e.plane) << '|'
                    << (e.tombstoned ? 1 : 0);
                for (const auto& [k, v] : e.attributes) key << '|' << k << '=' << v;
                s.entities[id.to_hex()] = key.str();
            }
            for (const auto& e : head->edges) {
                char buf[256];
                std::snprintf(buf, sizeof buf, "%s>%s k=%d p=%d w=%.17g ev=%s",
                              e.src.to_hex().c_str(), e.dst.to_hex().c_str(),
                              static_cast<int>(e.kind), static_cast<int>(e.plane),
                              e.weight, e.evidence_sha256.c_str());
                s.edges.push_back(buf);
            }
        }
        return s;
    };
    const auto run = [&](const fs::path& repo, const char* batch,
                         const char* incremental_sha = nullptr) {
        EnvGuard batch_env("CYBER_LATTICE_INGEST_BATCH_FILES");
        EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");
        EnvGuard sha_env("CYBER_JOURNAL_INCREMENTAL_SHA");
        ::setenv("CYBER_LATTICE_INGEST_BATCH_FILES", batch, 1);
        ::setenv("CYBER_LATTICE_LAZY_START", "1", 1);
        if (incremental_sha != nullptr) {
            ::setenv("CYBER_JOURNAL_INCREMENTAL_SHA", incremental_sha, 1);
        }
        cyber::kg::SemanticLatticeDaemon d(repo.string(), "dupfix");
        const auto stats = d.sync_delta(true);
        check(stats.completed(), "Batched differential: the first sync completes");
        LatticeSnapshot s = capture(d);
        d.stop();
        return s;
    };

    const fs::path repo_a = fs::path(scratch.path()) / "batch_unbounded";
    const fs::path repo_b = fs::path(scratch.path()) / "batch_one";
    const fs::path repo_c = fs::path(scratch.path()) / "batch_one_cutwire";
    write_fixture(repo_a);
    write_fixture(repo_b);
    write_fixture(repo_c);
    const LatticeSnapshot unbounded = run(repo_a, "0");
    const LatticeSnapshot batched   = run(repo_b, "1");
    // Same batching, full-state hashing: the generation lineage is identical,
    // so the generation Merkle root must be byte-for-byte the same too.
    const LatticeSnapshot batched_cut = run(repo_c, "1", "0");
    check(unbounded.kg_nodes == batched.kg_nodes && unbounded.kg_edges == batched.kg_edges,
          "Batched differential: HyperKG node/edge counts are identical");
    check(unbounded.live_nodes == batched.live_nodes,
          "Batched differential: live node counts are identical");
    check(!unbounded.entities.empty(), "Batched differential: the reference indexed entities");
    check(unbounded.entities == batched.entities,
          "Batched differential: every Tesseract entity is identical");
    check(unbounded.edges == batched.edges,
          "Batched differential: every Tesseract edge is identical");
    // The generation hash commits to the lineage header (generation id, parent
    // id/sha), so an unbounded run (one commit) and a batched run (many) cannot
    // have the same generation root by construction. Their *content* root is
    // lineage-free and must agree; the generation root is compared across the
    // incremental/cut-wire split of the same batching.
    check(!unbounded.content_sha256.empty() &&
              unbounded.content_sha256 == batched.content_sha256,
          "Batched differential: the journal content root is identical");
    check(!batched.generation_sha256.empty() &&
              batched.generation_sha256 == batched_cut.generation_sha256,
          "Batched differential: incremental and cut-wire generation roots are identical");
    check(!batched.content_sha256.empty() &&
              batched.content_sha256 == batched_cut.content_sha256,
          "Batched differential: incremental and cut-wire content roots are identical");
    check(unbounded.entities.size() > 1,
          "Batched differential: the fixture has more than a file entity");
}

/* Startup must not walk the whole tree: lazy start registers one watch, eager
 * start registers every directory. The first sync then closes the gap. */
void test_lattice_lazy_watch_startup_is_bounded() {
    namespace fs = std::filesystem;
    const test_support::ScratchRoot scratch;
    const fs::path lazy_repo  = fs::path(scratch.path()) / "startlazy";
    const fs::path eager_repo = fs::path(scratch.path()) / "starteager";
    for (const fs::path& repo : {lazy_repo, eager_repo}) {
        fs::create_directories(repo / "src");
        for (int i = 0; i < 400; ++i) {
            fs::create_directories(repo / "src" / ("d" + std::to_string(i)) / "leaf");
        }
    }

    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard lazy_env("CYBER_LATTICE_LAZY_START");

    auto time_start = [](const fs::path& repo, const char* lazy) -> std::pair<double, size_t> {
        ::setenv("CYBER_LATTICE_LAZY_START", lazy, 1);
        cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "startup");
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = daemon.start();
        const double ms = std::chrono::duration<double, std::milli>(
                              std::chrono::steady_clock::now() - t0).count();
        const size_t watches = daemon.watch_count();
        check(ok, "Startup bound: daemon starts");
        daemon.stop();
        return {ms, watches};
    };
    const auto lazy  = time_start(lazy_repo, "1");
    const auto eager = time_start(eager_repo, "0");
    std::fprintf(stderr,
                 "[lattice-startup] dirs=801 lazy=%.3fms (watches=%zu) "
                 "eager=%.3fms (watches=%zu)\n",
                 lazy.first, lazy.second, eager.first, eager.second);
    check(lazy.second == 1, "Startup bound: lazy start registers one watch");
    check(eager.second > lazy.second,
          "Startup bound: eager start registers the whole tree");
    check(lazy.first < eager.first,
          "Startup bound: lazy start is faster than eager on a deep tree");
}

void test_lattice_daemon_starts_after_divergent_journal() {
    namespace fs = std::filesystem;
    const fs::path repo = fs::temp_directory_path() /
                          ("cyber_daemon_b94_" + std::to_string(::getpid()));
    fs::remove_all(repo);
    fs::create_directories(repo / ".cyber");
    fs::create_directories(repo / "src");
    {
        std::ofstream out(repo / "src" / "alpha.cpp");
        out << "namespace b94 { int alpha(int x) { return x + 1; } }\n";
    }
    const std::string journal = (repo / ".cyber" / "lattice_journal.log").string();
    TesseractUniverseRoot src(4096);
    TesseractDelta d = make_entity_delta("jrd", 1, 2);
    const auto c = src.commit_delta(d);
    check(c.ok, "Daemon: source commit ok");
    check(journal_append(journal, d, c.generation_id, std::string(64, 'c')),
          "Daemon: divergent record appended");
    const std::string divergent_bytes = read_whole_file(journal);

    cyber::kg::SemanticLatticeDaemon daemon(repo.string(), "b94");
    check(daemon.start(), "Daemon: starts from the recovered prefix/snapshot");
    check(daemon.is_running(), "Daemon: reports running after recovery");
    size_t archives = 0;
    std::string archive_path;
    for (const auto& entry : fs::directory_iterator(repo / ".cyber")) {
        if (entry.path().filename().string().find(".divergent-") != std::string::npos) {
            ++archives;
            archive_path = entry.path().string();
        }
    }
    check(archives == 1, "Daemon: exactly one quarantine archive exists");
    check(read_whole_file(archive_path) == divergent_bytes,
          "Daemon: the divergent bytes are preserved in the archive");
    if (fs::exists(journal)) {
        check(read_whole_file(journal) != divergent_bytes,
              "Daemon: the active journal never still holds the divergent bytes");
    }
    daemon.stop();
    fs::remove_all(repo);
}

void test_journal_divergence_is_red() {
    const std::string path = journal_temp_path("diverge");
    std::filesystem::remove(path);
    TesseractUniverseRoot src(4096);
    for (int i = 1; i <= 3; ++i) {
        TesseractDelta d = make_entity_delta("jrd", i, 1);
        const auto c = src.commit_delta(d);
        check(c.ok, "Journal: source commit ok");
        const std::string sha = (i == 2) ? std::string(64, 'a') : snapshot_content_sha256(src);
        check(journal_append(path, d, c.generation_id, sha), "Journal: record appended");
    }
    TesseractUniverseRoot recovered(4096);
    const auto r = journal_replay(path, recovered);
    check(r.status == JournalStatus::Divergence, "Journal: content divergence is a typed RED");
    check(r.red() && recovered.current_generation_id() == 0,
          "Journal: divergence never partially applies to the live root");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

/* ============================================================================
 * Journal replay differential, snapshot compaction and torn-snapshot recovery.
 * ========================================================================== */

bool edge_key_equal(const TesseractEdge& a, const TesseractEdge& b) {
    return a.src == b.src && a.dst == b.dst && a.kind == b.kind && a.plane == b.plane;
}

bool entity_equal(const TesseractEntity& a, const TesseractEntity& b) {
    if (!(a.id == b.id) || a.kind != b.kind || a.semantic_key != b.semantic_key ||
        a.display_name != b.display_name || a.location_hint != b.location_hint ||
        a.plane != b.plane || a.tombstoned != b.tombstoned ||
        a.coord.coords_mask != b.coord.coords_mask ||
        a.coord.active_axes_mask != b.coord.active_axes_mask ||
        a.coord.active_dim != b.coord.active_dim ||
        a.coord.axis_values != b.coord.axis_values ||
        a.attributes != b.attributes) {
        return false;
    }
    return true;
}

bool edge_equal(const TesseractEdge& a, const TesseractEdge& b) {
    return a.src == b.src && a.dst == b.dst && a.kind == b.kind &&
           a.plane == b.plane && a.weight == b.weight &&
           a.evidence_sha256 == b.evidence_sha256;
}

/* Literal reference of the pre-index edge algorithm (full scan per mutation,
 * canonical sort + unique). The differential test compares journal replay
 * against this independent implementation of the documented semantics. */
struct ReferenceLattice {
    std::map<EntityId, TesseractEntity> entities;
    std::vector<TesseractEdge>          edges;
};

void reference_apply(ReferenceLattice& st, TesseractDelta d) {
    std::sort(d.upsert_entities.begin(), d.upsert_entities.end(),
              [](const TesseractEntity& a, const TesseractEntity& b) {
                  if (a.id != b.id) return a.id < b.id;
                  if (a.semantic_key != b.semantic_key) return a.semantic_key < b.semantic_key;
                  return false;
              });
    for (auto& e : d.upsert_entities) {
        st.entities[e.id] = e;
    }
    std::sort(d.tombstone_entities.begin(), d.tombstone_entities.end());
    d.tombstone_entities.erase(std::unique(d.tombstone_entities.begin(), d.tombstone_entities.end()),
                              d.tombstone_entities.end());
    for (const auto& id : d.tombstone_entities) {
        auto it = st.entities.find(id);
        if (it != st.entities.end()) {
            it->second.tombstoned = true;
        }
    }
    if (!d.remove_edges.empty()) {
        std::sort(d.remove_edges.begin(), d.remove_edges.end());
        st.edges.erase(
            std::remove_if(st.edges.begin(), st.edges.end(),
                           [&](const TesseractEdge& existing) {
                               for (const auto& rem : d.remove_edges) {
                                   if (edge_key_equal(existing, rem)) return true;
                               }
                               return false;
                           }),
            st.edges.end());
    }
    std::sort(d.upsert_edges.begin(), d.upsert_edges.end());
    for (auto& up : d.upsert_edges) {
        bool replaced = false;
        for (auto& existing : st.edges) {
            if (edge_key_equal(existing, up)) {
                existing = up;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            st.edges.push_back(up);
        }
    }
    std::sort(st.edges.begin(), st.edges.end());
    st.edges.erase(std::unique(st.edges.begin(), st.edges.end()), st.edges.end());
}

void test_journal_replay_matches_reference_apply() {
    const std::string path = journal_temp_path("differential");
    std::filesystem::remove(path);
    std::filesystem::remove(path + ".snapshot");

    TesseractUniverseRoot src(4096);
    std::vector<TesseractDelta> records;
    std::vector<EntityId> ids;
    std::vector<TesseractEdge> ever_edges;
    uint64_t rng = 0x9E3779B97F4A7C15ull;
    const auto next_rand = [&rng]() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        return rng;
    };

    for (int r = 0; r < 6; ++r) {
        TesseractDelta d = make_entity_delta("diff", r * 16, 16);
        for (const auto& e : d.upsert_entities) {
            ids.push_back(e.id);
        }
        for (int k = 0; k < 12 && ids.size() > 2; ++k) {
            TesseractEdge e;
            e.src = ids[next_rand() % ids.size()];
            e.dst = ids[next_rand() % ids.size()];
            e.kind = static_cast<RelationKind>(next_rand() % 8);
            e.plane = AuthorityPlane::FACT;
            e.weight = 1.0 + static_cast<double>(next_rand() % 5);
            e.evidence_sha256 = "ev" + std::to_string(r) + "_" + std::to_string(k);
            d.upsert_edges.push_back(e);
            if (k % 3 == 0) {
                d.upsert_edges.push_back(e); // exact duplicate
            }
            if (k % 4 == 0) {
                TesseractEdge e2 = e; // same identity key, different payload
                e2.weight = e.weight + 0.5;
                e2.evidence_sha256 = "ev2";
                d.upsert_edges.push_back(e2);
            }
            ever_edges.push_back(e);
        }
        if (!ever_edges.empty()) {
            d.remove_edges.push_back(ever_edges[next_rand() % ever_edges.size()]);
        }
        if (r >= 2 && ids.size() > 3) {
            d.tombstone_entities.push_back(ids[next_rand() % (ids.size() - 1)]);
        }
        const auto c = src.commit_delta(d);
        check(c.ok, "Differential: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Differential: record appended");
        records.push_back(std::move(d));
    }

    TesseractUniverseRoot replayed(4096);
    const auto r = journal_replay(path, replayed);
    check(r.ok(), "Differential: replay ok");

    ReferenceLattice ref;
    for (const auto& d : records) {
        reference_apply(ref, d);
    }
    const auto head = replayed.head();
    check(head != nullptr, "Differential: replay produced a head");
    check(head->entities.size() == ref.entities.size(),
          "Differential: entity count matches the reference");
    for (const auto& [id, e] : ref.entities) {
        const auto it = head->entities.find(id);
        check(it != head->entities.end() && entity_equal(it->second, e),
              "Differential: entity state matches the reference");
    }
    check(head->edges.size() == ref.edges.size(),
          "Differential: edge count matches the reference");
    for (size_t i = 0; i < ref.edges.size(); ++i) {
        check(edge_equal(head->edges[i], ref.edges[i]),
              "Differential: edge state matches the reference");
    }
    std::cout << "  differential replay: entities=" << head->entities.size()
              << " edges=" << head->edges.size() << " records=" << records.size()
              << " sha16=" << snapshot_content_sha256(replayed).substr(0, 16) << "\n";
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_snapshot_compaction_and_torn_recovery() {
    const std::string path = journal_temp_path("snapshot");
    std::filesystem::remove(path);
    std::filesystem::remove(path + ".snapshot");

    TesseractUniverseRoot src(4096);
    std::vector<EntityId> ids;
    for (int i = 1; i <= 6; ++i) {
        TesseractDelta d = make_entity_delta("snap", i * 8, 8);
        for (const auto& e : d.upsert_entities) ids.push_back(e.id);
        for (int k = 0; k + 2 < static_cast<int>(ids.size()); k += 3) {
            TesseractEdge e;
            e.src = ids[static_cast<size_t>(k)];
            e.dst = ids[static_cast<size_t>(k + 2)];
            e.kind = RelationKind::CALLS;
            e.plane = AuthorityPlane::FACT;
            e.weight = 1.0 + static_cast<double>(i);
            e.evidence_sha256 = "snap_ev_" + std::to_string(i) + "_" + std::to_string(k);
            d.upsert_edges.push_back(e);
        }
        const auto c = src.commit_delta(d);
        check(c.ok, "Compaction: source commit ok");
        check(journal_append(path, d, c.generation_id, snapshot_content_sha256(src)),
              "Compaction: record appended");
        // Regression: every prefix must replay through the incremental
        // content-hash tracker to exactly the live state. A canonical forest
        // that ends up shorter than its leaf count used to be read past its
        // end on the next record (heap-buffer-overflow -> SIGSEGV); a
        // shortened root fails this equality instead of silently passing.
        {
            ::setenv("CYBER_JOURNAL_INCREMENTAL_SHA", "1", 1);
            TesseractUniverseRoot prefix(4096);
            const auto rp = journal_replay(path, prefix);
            ::unsetenv("CYBER_JOURNAL_INCREMENTAL_SHA");
            check(rp.ok(), "Compaction: incremental prefix replay ok");
            check(snapshot_content_sha256(prefix) == snapshot_content_sha256(src),
                  "Compaction: incremental prefix replay equals the live state");
        }
    }

    TesseractUniverseRoot r1(4096);
    check(journal_replay(path, r1).ok(), "Compaction: baseline replay ok");
    const std::string sha_before = snapshot_content_sha256(r1);
    const auto        size_before = std::filesystem::file_size(path);
    const std::string journal_backup = read_whole_file(path);

    const auto cp = journal_checkpoint(path, r1, "");
    check(cp.ok && cp.wrote, "Compaction: checkpoint wrote a durable snapshot");
    check(cp.journal_offset == size_before, "Compaction: snapshot records the covered offset");
    check(std::filesystem::exists(path + ".snapshot"), "Compaction: snapshot file exists");
    check(std::filesystem::file_size(path) == 0, "Compaction: covered journal bytes retired");

    TesseractUniverseRoot r2(4096);
    const auto rr2 = journal_replay(path, r2);
    check(rr2.ok() && rr2.detail.find("snapshot") != std::string::npos,
          "Compaction: replay uses the snapshot");
    check(snapshot_content_sha256(r2) == sha_before,
          "Compaction: snapshot replay equals the pre-compaction state");
    check(snapshot_state_equal(r1, r2),
          "Compaction: snapshot replay has identical entities and edges");

    // Tail after the snapshot: append and replay must equal committing live.
    TesseractDelta tail = make_entity_delta("snap", 100, 5);
    const auto ctail = r2.commit_delta(tail);
    check(ctail.ok, "Compaction: tail commit ok");
    check(journal_append(path, tail, ctail.generation_id, snapshot_content_sha256(r2)),
          "Compaction: tail appended");
    TesseractUniverseRoot r3(4096);
    check(journal_replay(path, r3).ok(), "Compaction: snapshot+tail replay ok");
    check(snapshot_state_equal(r2, r3), "Compaction: snapshot+tail equals the live state");

    // Torn snapshot: corrupt the payload, restore the full journal as it was
    // before the retire step (the crash window between snapshot rename and
    // truncate), and require a typed fallback to a full replay.
    std::string snap = read_whole_file(path + ".snapshot");
    check(snap.size() > 200, "Compaction: snapshot is non-trivial");
    snap[snap.size() / 2] ^= 0x5A;
    rewrite_file(path + ".snapshot", snap);
    rewrite_file(path, journal_backup);
    TesseractUniverseRoot r4(4096);
    const auto rr4 = journal_replay(path, r4);
    check(rr4.ok(), "Compaction: torn snapshot falls back to a full replay");
    check(rr4.detail.find("snapshot-torn") != std::string::npos,
          "Compaction: torn snapshot reports a typed reason");
    check(snapshot_content_sha256(r4) == sha_before,
          "Compaction: full replay after a torn snapshot reproduces the state");

    // Archive policy: the covered journal is renamed away atomically and a
    // replay with no journal at all still recovers from the snapshot.
    const std::string archive = path + ".archive";
    std::filesystem::remove(archive);
    const auto cp2 = journal_checkpoint(path, r4, archive);
    check(cp2.ok && cp2.wrote, "Compaction: archived checkpoint ok");
    check(!std::filesystem::exists(path) && std::filesystem::exists(archive),
          "Compaction: archive policy retires the journal atomically");
    TesseractUniverseRoot r5(4096);
    const auto rr5 = journal_replay(path, r5);
    check(rr5.ok() && rr5.detail.find("snapshot") != std::string::npos,
          "Compaction: replay without a journal recovers from the snapshot");
    check(snapshot_content_sha256(r5) == sha_before,
          "Compaction: archived snapshot replay equals the pre-compaction state");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

/* ---------------------------------------------------------------------------
 * Incremental content-hash differential.
 *
 * CYBER_JOURNAL_INCREMENTAL_SHA is the production cut-wire: =1 (default)
 * validates each record against the incrementally maintained state hash, =0
 * restores the per-record full-state re-hash. Running one journal through both
 * paths must give the same verdict, the same first divergent epoch and the
 * same expected/actual hashes, and leave the same final state.
 * ------------------------------------------------------------------------- */
struct ReplayOutcome {
    JournalStatus status{};
    uint64_t      replayed_epochs        = 0;
    uint64_t      first_divergent_epoch = 0;
    std::string   expected_sha;
    std::string   actual_sha;
    std::string   state_sha;
    uint64_t      journal_bytes = 0;
};

ReplayOutcome run_replay_path(const std::string& path, bool incremental) {
    ::setenv("CYBER_JOURNAL_INCREMENTAL_SHA", incremental ? "1" : "0", 1);
    TesseractUniverseRoot root(4096);
    const auto r = journal_replay(path, root);
    ::unsetenv("CYBER_JOURNAL_INCREMENTAL_SHA");
    ReplayOutcome out;
    out.status               = r.status;
    out.replayed_epochs      = r.replayed_epochs;
    out.first_divergent_epoch = r.first_divergent_epoch;
    out.expected_sha         = r.expected_sha;
    out.actual_sha           = r.actual_sha;
    out.state_sha            = snapshot_content_sha256(root);
    out.journal_bytes        = std::filesystem::exists(path)
                                   ? std::filesystem::file_size(path)
                                   : 0;
    return out;
}

void check_paths_agree(const ReplayOutcome& full, const ReplayOutcome& incr, const char* what) {
    check(full.status == incr.status, (std::string(what) + ": same status").c_str());
    check(full.replayed_epochs == incr.replayed_epochs, (std::string(what) + ": same replayed epochs").c_str());
    check(full.first_divergent_epoch == incr.first_divergent_epoch,
          (std::string(what) + ": same first divergent epoch").c_str());
    check(full.expected_sha == incr.expected_sha, (std::string(what) + ": same expected sha").c_str());
    check(full.actual_sha == incr.actual_sha, (std::string(what) + ": same actual sha").c_str());
    check(full.state_sha == incr.state_sha, (std::string(what) + ": same final state sha").c_str());
    check(full.journal_bytes == incr.journal_bytes, (std::string(what) + ": same journal bytes").c_str());
}

void test_journal_incremental_sha_matches_full_rehash() {
    const std::string path = journal_temp_path("incr_sha");
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());

    TesseractUniverseRoot src(4096);
    std::vector<EntityId>      ids;
    std::vector<TesseractEdge> ever_edges;
    std::vector<TesseractDelta> records;
    std::vector<uint64_t>       generations;

    for (int r = 0; r < 10; ++r) {
        TesseractDelta d = make_entity_delta("incr", r * 7, 7);
        for (const auto& e : d.upsert_entities) ids.push_back(e.id);
        // Re-upsert an existing id with different content: an in-place leaf update.
        if (!ids.empty()) {
            TesseractEntity upd = TesseractEntity::make(
                EntityKind::FUNCTION, "incr::rewrite_" + std::to_string(r),
                "rewrite_" + std::to_string(r), AuthorityPlane::FACT);
            upd.id              = ids[r % ids.size()];
            upd.location_hint   = "src/rewrite.cpp:" + std::to_string(r);
            d.upsert_entities.push_back(std::move(upd));
        }
        for (int k = 0; k < 5 && ids.size() > 2; ++k) {
            TesseractEdge e;
            e.src             = ids[static_cast<size_t>(r * 3 + k) % ids.size()];
            e.dst             = ids[static_cast<size_t>(r * 5 + k + 1) % ids.size()];
            e.kind            = static_cast<RelationKind>(k % 8);
            e.plane           = AuthorityPlane::FACT;
            e.weight          = 1.0 + r;
            e.evidence_sha256 = "incr_ev_" + std::to_string(r) + "_" + std::to_string(k);
            d.upsert_edges.push_back(e);
            ever_edges.push_back(e);
        }
        if (r >= 2 && !ever_edges.empty()) {
            d.remove_edges.push_back(ever_edges[static_cast<size_t>(r) % ever_edges.size()]);
        }
        if (r >= 3 && ids.size() > 4) {
            d.tombstone_entities.push_back(ids[static_cast<size_t>(r)]);
        }
        const auto c = src.commit_delta(d);
        check(c.ok, "Incremental sha: source commit ok");
        records.push_back(d);
        generations.push_back(c.generation_id);
    }

    const std::string valid    = path + ".valid";
    const std::string tampered = path + ".tampered";
    TesseractUniverseRoot writer(4096);
    for (size_t i = 0; i < records.size(); ++i) {
        const auto c = writer.commit_delta(records[i]);
        check(c.ok, "Incremental sha: writer commit ok");
        const std::string sha = snapshot_content_sha256(writer);
        check(journal_append(valid, records[i], generations[i], sha),
              "Incremental sha: valid record appended");
        check(journal_append(tampered, records[i], generations[i],
                             i == 4 ? std::string(64, 'a') : sha),
              "Incremental sha: tampered record appended");
    }

    // 1. A fully valid journal: both paths accept and reach the same state.
    const ReplayOutcome full_ok = run_replay_path(valid, false);
    const ReplayOutcome incr_ok = run_replay_path(valid, true);
    check(full_ok.status == JournalStatus::Ok, "Incremental sha: full path accepts");
    check_paths_agree(full_ok, incr_ok, "Incremental sha valid journal");

    // 2. A tampered record: both paths reject at the same epoch with the same
    //    expected and actual content hashes (the actual hash is the exact
    //    state hash at that record, so this is a per-record differential).
    const ReplayOutcome full_bad = run_replay_path(tampered, false);
    const ReplayOutcome incr_bad = run_replay_path(tampered, true);
    check(full_bad.status == JournalStatus::Divergence, "Incremental sha: full path rejects");
    check(full_bad.first_divergent_epoch == 5,
          "Incremental sha: divergence is the fifth record epoch");
    check(incr_bad.status == JournalStatus::Divergence,
          "Incremental sha: incremental path rejects the tampered record");
    check(incr_bad.first_divergent_epoch == full_bad.first_divergent_epoch,
          "Incremental sha: same first divergent epoch");
    check(incr_bad.expected_sha == full_bad.expected_sha &&
              incr_bad.actual_sha == full_bad.actual_sha,
          "Incremental sha: same expected/actual content hashes");
    check(incr_bad.actual_sha != incr_bad.expected_sha,
          "Incremental sha: the tampered hash is actually different");

    // 3. Snapshot + tail: checkpoint the valid journal, append one more record
    //    and replay through the snapshot fast path in both modes.
    TesseractUniverseRoot base(4096);
    check(journal_replay(valid, base).ok(), "Incremental sha: base replay ok");
    check(journal_checkpoint(valid, base, "").ok, "Incremental sha: checkpoint ok");
    TesseractDelta tail = make_entity_delta("incr_tail", 0, 9);
    const auto tail_commit = base.commit_delta(tail);
    check(tail_commit.ok, "Incremental sha: tail commit ok");
    check(journal_append(valid, tail, tail_commit.generation_id,
                         snapshot_content_sha256(base)),
          "Incremental sha: tail appended");
    const ReplayOutcome full_snap = run_replay_path(valid, false);
    const ReplayOutcome incr_snap = run_replay_path(valid, true);
    check(full_snap.status == JournalStatus::Ok, "Incremental sha: snapshot+tail accepts");
    check_paths_agree(full_snap, incr_snap, "Incremental sha snapshot+tail");

    // 4. Torn tail: a partial record after the last committed one is truncated
    //    identically by both paths.
    const std::string torn = path + ".torn";
    std::filesystem::copy_file(tampered, torn,
                              std::filesystem::copy_options::overwrite_existing);
    {
        std::ofstream ofs(torn, std::ios::binary | std::ios::app);
        const char partial[20] = {};
        ofs.write(partial, sizeof(partial));
    }
    const std::string torn_full = torn + ".full";
    const std::string torn_incr = torn + ".incr";
    std::filesystem::copy_file(torn, torn_full,
                              std::filesystem::copy_options::overwrite_existing);
    std::filesystem::copy_file(torn, torn_incr,
                              std::filesystem::copy_options::overwrite_existing);
    const ReplayOutcome full_torn = run_replay_path(torn_full, false);
    const ReplayOutcome incr_torn = run_replay_path(torn_incr, true);
    check_paths_agree(full_torn, incr_torn, "Incremental sha torn tail");
    check(full_torn.journal_bytes < std::filesystem::file_size(torn) ||
              !std::filesystem::exists(torn),
          "Incremental sha: torn tail was truncated");

    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_journal_replay_timing() {
    // Reports replay time on a generated journal (edges re-upserted so the
    // state stays bounded while the record volume grows). This is a MEASURED
    // number for the report, not an assertion threshold.
    const std::string path = journal_temp_path("timing");
    std::filesystem::remove(path);
    std::filesystem::remove(path + ".snapshot");

    TesseractUniverseRoot src(4096);
    TesseractDelta d = make_entity_delta("time", 0, 400);
    std::vector<EntityId> ids;
    for (const auto& e : d.upsert_entities) ids.push_back(e.id);
    for (size_t i = 0; i + 1 < ids.size(); ++i) {
        TesseractEdge e;
        e.src = ids[i];
        e.dst = ids[i + 1];
        e.kind = RelationKind::CALLS;
        e.plane = AuthorityPlane::FACT;
        e.weight = 1.0;
        e.evidence_sha256 = "time_ev";
        d.upsert_edges.push_back(e);
    }
    const auto c0 = src.commit_delta(d);
    check(c0.ok, "Timing: seed commit ok");
    const std::string stable_sha = snapshot_content_sha256(src);
    for (int r = 0; r < 120; ++r) {
        check(journal_append(path, d, c0.generation_id, stable_sha), "Timing: record appended");
    }
    const auto bytes = std::filesystem::file_size(path);
    TesseractUniverseRoot root(4096);
    const auto t0 = std::chrono::steady_clock::now();
    const auto rr = journal_replay(path, root);
    const auto t1 = std::chrono::steady_clock::now();
    const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    check(rr.ok(), "Timing: generated journal replays");
    std::cout << "  replay timing: " << (bytes / (1024 * 1024)) << " MiB, 120 records, "
              << ms << " ms, detail=" << rr.detail << "\n";
    std::filesystem::remove_all(std::filesystem::path(path).parent_path());
}

void test_incremental_apply_matches_full_rebuild() {    // The seed graph and the hot delta are built once and replayed into fresh
    // roots per repetition, so the comparison below is between the same two
    // workloads every time.
    TesseractDelta seed;
    seed.producer_plane = AuthorityPlane::FACT;
    std::vector<EntityId> seed_ids;
    for (int i = 0; i < 1500; ++i) {
        auto e = TesseractEntity::make(EntityKind::FUNCTION,
                                      "inc::seed_" + std::to_string(i),
                                      "seed_" + std::to_string(i),
                                      AuthorityPlane::FACT);
        seed_ids.push_back(e.id);
        seed.upsert_entities.push_back(std::move(e));
    }
    for (int i = 0; i + 1 < 1500 && i < 300; ++i) {
        seed.upsert_edges.push_back(TesseractEdge{seed_ids[static_cast<size_t>(i)],
                                                 seed_ids[static_cast<size_t>(i + 1)],
                                                 RelationKind::CALLS, AuthorityPlane::FACT, 1.0,
                                                 "ev_seed"});
    }

    TesseractDelta delta;
    delta.producer_plane = AuthorityPlane::FACT;
    std::vector<EntityId> hot_ids;
    for (int i = 0; i < 25; ++i) {
        auto e = TesseractEntity::make(EntityKind::METHOD,
                                      "inc::hot_" + std::to_string(i),
                                      "hot_" + std::to_string(i),
                                      AuthorityPlane::FACT);
        hot_ids.push_back(e.id);
        delta.upsert_entities.push_back(std::move(e));
    }
    for (int i = 0; i + 1 < 25; ++i) {
        delta.upsert_edges.push_back(TesseractEdge{hot_ids[static_cast<size_t>(i)],
                                                  hot_ids[static_cast<size_t>(i + 1)],
                                                  RelationKind::USES_TYPE, AuthorityPlane::FACT, 2.0,
                                                  "ev_hot"});
    }
    delta.metrics.dq = 0.25;

    // Wall-clock single-shot timing is load-sensitive: under parallel load a
    // 25-entity delta can be descheduled long enough to look slower than a
    // 1525-entity rebuild. Take the best of N runs and compare thread CPU time
    // instead, so both sides are measured under the same load and only actual
    // work counts. The assertion is still strict (incremental < rebuild).
    constexpr int kReps = 5;
    double best_inc_us  = std::numeric_limits<double>::infinity();
    double best_full_us = std::numeric_limits<double>::infinity();
    for (int rep = 0; rep < kReps; ++rep) {
        TesseractUniverseRoot incremental(8192);
        check(incremental.commit_delta(seed).ok, "Incremental: seed graph committed");
        const uint64_t    seed_epoch = incremental.current_generation_id();
        const std::string seed_sha   = incremental.current_sha256();

        const double inc_t0 = thread_cpu_us();
        const auto   m_inc  = measure_incremental_apply(incremental, delta);
        const double inc_us = thread_cpu_us() - inc_t0;

        TesseractUniverseRoot rebuilt(8192);
        const double full_t0 = thread_cpu_us();
        const auto   m_full  = measure_full_rebuild(incremental, rebuilt);
        const double full_us = thread_cpu_us() - full_t0;

        if (rep == 0) {
            // Independent oracle: replay seed + delta through the ordinary
            // commit path and require the incremental path to land on exactly
            // the same epoch, hash and state. A rebuild of the incremental
            // root's own head would not catch a delta that was never applied;
            // this reference does.
            TesseractUniverseRoot reference(8192);
            check(reference.commit_delta(seed).ok, "Incremental: reference seed committed");
            check(reference.commit_delta(delta).ok, "Incremental: reference delta committed");
            check(snapshot_state_equal(incremental, reference),
                  "Incremental: final entity/edge state equals the independent seed+delta reference");
            check(incremental.current_sha256() == reference.current_sha256(),
                  "Incremental: generation SHA equals the independent seed+delta reference");
            check(incremental.current_generation_id() == reference.current_generation_id(),
                  "Incremental: epoch equals the independent seed+delta reference");
            check(snapshot_state_equal(incremental, rebuilt),
                  "Incremental: final entity/edge state is identical to a full rebuild");

            std::cout << "  incremental-vs-full (rep 0, wall): incremental(" << m_inc.touched_entities
                      << " ent/" << m_inc.touched_edges << " edges, " << m_inc.applied_bytes
                      << " B) = " << m_inc.elapsed_us << " us, rss "
                      << m_inc.rss_delta_mib << " MiB | full rebuild(" << m_full.touched_entities
                      << " ent/" << m_full.touched_edges << " edges, " << m_full.applied_bytes
                      << " B) = " << m_full.elapsed_us << " us, rss "
                      << m_full.rss_delta_mib << " MiB\n";
        }

        // Lineage / receipt checks. In rep 0 these run after the independent
        // state comparison so a never-applied delta is caught as a correctness
        // mismatch first.
        check(m_inc.epoch == incremental.current_generation_id(),
              "Incremental: measured epoch is the published epoch");
        check(m_inc.epoch == seed_epoch + 1,
              "Incremental: delta advances exactly one epoch");
        check(m_inc.sha256 == incremental.current_sha256(),
              "Incremental: measured SHA is the published epoch SHA");
        const auto new_head = incremental.head();
        check(new_head && new_head->parent_generation_id == seed_epoch &&
                  new_head->parent_sha256 == seed_sha,
              "Incremental: new epoch is chained to the seed epoch");

        best_inc_us  = std::min(best_inc_us, inc_us);
        best_full_us = std::min(best_full_us, full_us);
    }

    std::cout << "  incremental-vs-full (best of " << kReps
              << ", thread CPU): incremental = " << best_inc_us
              << " us | full rebuild = " << best_full_us
              << " us | ratio = " << (best_inc_us / best_full_us) << "\n";
    check(best_inc_us < best_full_us,
          "Incremental: best-of-N CPU time for delta application is below the full-rebuild baseline");
}

void test_epoch_determinism() {
    TesseractUniverseRoot a(4096);
    TesseractUniverseRoot b(4096);
    std::vector<TesseractDelta> seq;
    for (int i = 0; i < 6; ++i) {
        seq.push_back(make_entity_delta("det", i * 3, 3));
    }
    for (const auto& d : seq) {
        check(a.commit_delta(d).ok && b.commit_delta(d).ok, "Determinism: both roots commit");
    }
    check(a.current_sha256() == b.current_sha256(),
          "Determinism: identical delta sequences produce identical epoch hashes");
    check(a.current_generation_id() == b.current_generation_id(),
          "Determinism: identical delta sequences produce identical epoch numbers");
    check(snapshot_state_equal(a, b), "Determinism: identical final state");
}

/* ---------------------------------------------------------------------------
 * B162: startup memory bounds.
 *
 * The peak is measured in an exec'd child so the parent suite's earlier
 * high-water mark cannot mask it: fork+exec resets RSS, and wait4 reports the
 * child's ru_maxrss. Scenarios:
 *   ok       - a 200 MB+ journal with bounded state replays under 256 MiB
 *   bound    - a journal whose state would exceed the configured limit stops
 *              with NODATA:journal-replay-memory-bound instead of growing
 *   diverge  - a large journal with a bad record hash is a typed RED
 *   baseline - with the default growth allowance, a process already above the
 *              legacy 192 MiB absolute ceiling replays an empty journal cleanly
 * ------------------------------------------------------------------------- */
std::string b162_work_dir() {
    static const test_support::ScratchRoot scratch;
    const std::filesystem::path dir = scratch / "cyber_b162_mem";
    std::filesystem::create_directories(dir);
    return dir.string();
}

void b162_generate_journal(const std::string& path, int records, int entities,
                           size_t attr_bytes, bool unique, int corrupt_at) {
    std::filesystem::remove(path);
    TesseractUniverseRoot root(4096);
    for (int r = 0; r < records; ++r) {
        TesseractDelta d;
        d.producer_plane = AuthorityPlane::FACT;
        for (int i = 0; i < entities; ++i) {
            const std::string key = unique
                ? ("b162:" + std::to_string(r) + ":" + std::to_string(i))
                : ("b162:pool:" + std::to_string(i));
            auto e = TesseractEntity::make(EntityKind::FUNCTION, key, key,
                                           AuthorityPlane::FACT, Coord24D{});
            e.attributes["pad"] = std::string(attr_bytes, static_cast<char>('a' + (r % 26)));
            d.upsert_entities.push_back(std::move(e));
        }
        const auto c = root.commit_delta(d);
        check(c.ok, "B162: generator commit ok");
        compact_generations(root, 2);
        std::string sha = snapshot_content_sha256(root);
        if (r == corrupt_at) sha = std::string(64, 'a');
        check(journal_append(path, d, c.generation_id, sha), "B162: generator append ok");
    }
}

int b162_child_scenario() {
    const char* mode_raw = std::getenv("CYBER_B162_CHILD");
    const char* path_raw = std::getenv("CYBER_B162_JOURNAL");
    if (mode_raw == nullptr || path_raw == nullptr) return 2;
    const std::string mode = mode_raw;
    /* Baseline scenario exercises the product default (no explicit absolute
     * override) with a process RSS already above the old 192 MiB ceiling. */
    std::vector<char> ballast;
    if (mode == "baseline") {
        ::unsetenv("CYBER_LATTICE_REPLAY_MAX_MIB");
        const double rss_mib = cyber::core::get_process_rss_mib();
        if (rss_mib <= 192.0) {
            const size_t need = static_cast<size_t>((200.0 - rss_mib) * 1024.0 * 1024.0) +
                                4u * 1024u * 1024u;
            ballast.assign(need, 1); // value-init touches every page
        }
    }
    const bool baseline_above_old_limit = cyber::core::get_process_rss_mib() > 192.0;
    TesseractUniverseRoot root(4096);
    JournalRecoveryOptions options{};
    options.quarantine = false;
    options.persist_recovery_snapshot = false;
    const JournalRecoveryResult rr = journal_recover(path_raw, root, options);
    std::cout << "  child[" << mode << "] rss_mib=" << cyber::core::get_process_rss_mib()
              << " " << journal_recovery_report(rr) << "\n";
    if (mode == "baseline") {
        return (baseline_above_old_limit && rr.ok() && !rr.refused &&
                rr.detail.find("memory-bound") == std::string::npos)
                   ? 0
                   : 1;
    }
    if (mode == "ok")      return (rr.ok() && !rr.refused) ? 0 : 1;
    if (mode == "bound") {
        const bool typed = rr.refused &&
                           rr.detail.rfind("NODATA:journal-replay-memory-bound", 0) == 0;
        const bool fields = rr.detail.find(":baseline_kib=") != std::string::npos &&
                            rr.detail.find(":growth_kib=") != std::string::npos &&
                            rr.detail.find(":allowance_kib=") != std::string::npos &&
                            rr.detail.find(":mode=absolute") != std::string::npos;
        return (typed && fields) ? 0 : 1;
    }
    if (mode == "diverge") return rr.red() ? 0 : 1;
    return 2;
}

/* A sanitizer-instrumented child already carries its shadow/redzone RSS at
 * startup (measured ASan baseline 802,060 KiB = 783 MiB at the guard) and
 * the 200 MB replay grows shadow/quarantine RSS to ~1,246 MiB, so the journal's
 * 192/32 MiB process-RSS bounds must be offset by a documented allowance or
 * every replay is refused before reading a record. 1536 MiB gives headroom
 * above the measured 1,246 MiB while keeping a finite ceiling. Native keeps
 * the strict 192/256 MiB envelope untouched. */
#if defined(__SANITIZE_ADDRESS__)
constexpr long kB162SanitizerRssAllowanceMib = 1536;
#elif defined(__SANITIZE_THREAD__)
constexpr long kB162SanitizerRssAllowanceMib = 0;
#else
constexpr long kB162SanitizerRssAllowanceMib = 0;
#endif

long b162_isolated_peak_kib(const char* mode, const std::string& journal, const char* limit_mib) {
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::setenv("CYBER_B162_CHILD", mode, 1);
        ::setenv("CYBER_B162_JOURNAL", journal.c_str(), 1);
        if (limit_mib != nullptr) {
            long budget = std::atol(limit_mib);
            if (std::strcmp(mode, "bound") != 0) {
                budget += kB162SanitizerRssAllowanceMib;
            }
            ::setenv("CYBER_LATTICE_REPLAY_MAX_MIB", std::to_string(budget).c_str(), 1);
        }
        ::execl("/proc/self/exe", "test_tesseract_axioms", static_cast<char*>(nullptr));
        ::_exit(127);
    }
    check(pid > 0, "B162: child forked");
    int status = 0;
    struct rusage ru{};
    check(::wait4(pid, &status, 0, &ru) == pid, "B162: child reaped");
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "B162: isolated replay scenario completed as expected");
    return static_cast<long>(ru.ru_maxrss); // KiB on Linux
}

void test_journal_large_replay_stays_memory_bounded() {
    const std::string dir = b162_work_dir();
    const std::string big = dir + "/pool_200m.log";
    /* 128 records x 400 entities x ~4 KiB attribute = 200 MB+ on disk, while
     * the represented state stays at 400 entities. */
    b162_generate_journal(big, 128, 400, 4096, false, -1);
    check(std::filesystem::file_size(big) > 200u * 1024u * 1024u, "B162: synthetic journal is 200 MB+");

    const long peak_bound_kib = (256L + kB162SanitizerRssAllowanceMib) * 1024L;
    const long ok_peak = b162_isolated_peak_kib("ok", big, "192");
    std::cout << "  B162 large pooled journal replay peak: " << ok_peak << " KiB (bound "
              << peak_bound_kib << " KiB)\n";
    check(ok_peak < peak_bound_kib, "B162: 200 MB+ journal replay peak RSS < 256 MiB");

    const std::string diverge = dir + "/pool_200m_divergent.log";
    b162_generate_journal(diverge, 64, 400, 4096, false, 32);
    const long div_peak = b162_isolated_peak_kib("diverge", diverge, "192");
    std::cout << "  B162 divergent journal replay peak: " << div_peak << " KiB\n";
    check(div_peak < peak_bound_kib,
          "B162: divergent journal stops with a typed RED instead of growing");

    const std::string growing = dir + "/unique_growth.log";
    b162_generate_journal(growing, 60, 150, 2048, true, -1);
    const long bound_peak = b162_isolated_peak_kib("bound", growing, "32");
    std::cout << "  B162 memory-bound replay peak: " << bound_peak << " KiB\n";
    check(bound_peak < peak_bound_kib,
          "B162: over-budget replay is a typed memory bound, not a runaway");

    /* Default growth allowance (no explicit absolute override): an empty
     * journal at a >192 MiB process baseline must replay/start, not be
     * refused by the old absolute ceiling. Run in an exec'd child so the
     * ballast cannot poison the rest of the suite's ru_maxrss. */
    const std::string empty = dir + "/empty.log";
    {
        std::ofstream out(empty, std::ios::binary | std::ios::trunc);
    }
    check(std::filesystem::file_size(empty) == 0, "B162: empty journal is 0 bytes");
    (void)b162_isolated_peak_kib("baseline", empty, nullptr);
    std::cout << "  B162 baseline>192MiB empty-journal replay: ok\n";

    std::filesystem::remove_all(dir);
}

/* The in-place commit path advances one head across many bounded commits
 * (first sync, replay prefix). Its generation root and journal content root are
 * maintained incrementally; this proves the incremental value is byte-for-byte
 * the full recomputation at every record, that the cut-wire agrees, and that
 * the memory stays bounded. */
void test_in_place_incremental_generation_root_matches_full() {
    struct EnvGuard {
        std::string name;
        bool        had = false;
        std::string value;
        explicit EnvGuard(std::string n) : name(std::move(n)) {
            if (const char* raw = std::getenv(name.c_str())) {
                had   = true;
                value = raw;
            }
        }
        ~EnvGuard() {
            if (had) ::setenv(name.c_str(), value.c_str(), 1);
            else ::unsetenv(name.c_str());
        }
    };
    EnvGuard incr_env("CYBER_JOURNAL_INCREMENTAL_SHA");

    constexpr int kSeedEntities = 2000;
    constexpr int kSeedEdges    = 600;
    constexpr int kRecords      = 32;

    TesseractDelta seed = make_entity_delta("incr_sync", 0, kSeedEntities);
    std::vector<EntityId> ids;
    ids.reserve(seed.upsert_entities.size());
    for (const auto& e : seed.upsert_entities) ids.push_back(e.id);
    for (int i = 0; i < kSeedEdges; ++i) {
        TesseractEdge e;
        e.src             = ids[static_cast<size_t>(i) % ids.size()];
        e.dst             = ids[static_cast<size_t>(i * 3 + 1) % ids.size()];
        e.kind            = static_cast<RelationKind>(i % 8);
        e.plane           = AuthorityPlane::FACT;
        e.weight          = 1.0 + static_cast<double>(i % 7);
        e.evidence_sha256 = "seed_ev_" + std::to_string(i);
        seed.upsert_edges.push_back(e);
    }

    std::vector<TesseractDelta> records;
    std::vector<TesseractEdge>  ever_edges = seed.upsert_edges;
    records.reserve(kRecords);
    for (int r = 0; r < kRecords; ++r) {
        TesseractDelta d = make_entity_delta("incr_rec", r * 5, 5);
        for (int k = 0; k < 4; ++k) {
            const size_t pick = static_cast<size_t>(r * 7 + k) % ids.size();
            TesseractEntity upd = TesseractEntity::make(
                EntityKind::METHOD, "incr_sync::fn_" + std::to_string(pick),
                "rewritten_" + std::to_string(pick), AuthorityPlane::FACT);
            upd.id            = ids[pick];
            upd.location_hint = "src/incr.cpp:" + std::to_string(r) + ":" + std::to_string(k);
            d.upsert_entities.push_back(std::move(upd));
        }
        for (int k = 0; k < 4; ++k) {
            TesseractEdge e;
            e.src             = ids[static_cast<size_t>(r * 11 + k) % ids.size()];
            e.dst             = ids[static_cast<size_t>(r * 13 + k + 3) % ids.size()];
            e.kind            = RelationKind::USES_TYPE;
            e.plane           = AuthorityPlane::FACT;
            e.weight          = 2.0 + r;
            e.evidence_sha256 = "rec_ev_" + std::to_string(r) + "_" + std::to_string(k);
            d.upsert_edges.push_back(e);
            ever_edges.push_back(e);
        }
        if (r % 5 == 4 && !ever_edges.empty()) {
            d.remove_edges.push_back(ever_edges[static_cast<size_t>(r) % ever_edges.size()]);
        }
        if (r % 9 == 8) {
            d.tombstone_entities.push_back(ids[static_cast<size_t>(r) % ids.size()]);
        }
        records.push_back(std::move(d));
    }

    struct Outcome {
        std::vector<std::string> gen;
        std::vector<std::string> content;
        double                   cpu_us  = 0.0;
        long                     peak_kib = 0;
        double                   rss_mib  = 0.0;
    };
    const auto peak_kib = [] {
        struct rusage ru{};
        (void)::getrusage(RUSAGE_SELF, &ru);
        return static_cast<long>(ru.ru_maxrss); // KiB on Linux
    };
    const auto run = [&](const char* mode) {
        ::setenv("CYBER_JOURNAL_INCREMENTAL_SHA", mode, 1);
        TesseractUniverseRoot root(16384);
        check(root.apply_delta_in_place(seed).ok, "In-place incremental: seed applied");
        Outcome o;
        o.gen.reserve(records.size());
        o.content.reserve(records.size());
        const double t0 = thread_cpu_us();
        for (const auto& d : records) {
            const auto c = root.apply_delta_in_place(d);
            check(c.ok, "In-place incremental: record applied");
            o.gen.push_back(c.generation_sha256);
            o.content.push_back(snapshot_content_sha256(root));
        }
        o.cpu_us   = thread_cpu_us() - t0;
        o.peak_kib = peak_kib();
        o.rss_mib  = cyber::core::get_process_rss_mib();
        return o;
    };

    // Best of two so one descheduled run cannot decide the timing report.
    const Outcome incr_a = run("1");
    const Outcome incr_b = run("1");
    const Outcome full_a = run("0");
    const Outcome full_b = run("0");
    const Outcome& incr = incr_a.cpu_us <= incr_b.cpu_us ? incr_a : incr_b;
    const Outcome& full = full_a.cpu_us <= full_b.cpu_us ? full_a : full_b;

    check(incr.gen == full.gen,
          "In-place incremental: generation root equals the cut-wire full path");
    check(incr.content == full.content,
          "In-place incremental: content root equals the cut-wire full path");

    // Independent oracle: the ordinary copy-on-write commit recomputes every
    // generation hash from the whole snapshot with no tracker involved.
    ::setenv("CYBER_JOURNAL_INCREMENTAL_SHA", "1", 1);
    TesseractUniverseRoot reference(16384);
    check(reference.commit_delta(seed).ok, "In-place incremental: reference seed committed");
    std::vector<std::string> ref_gen;
    ref_gen.reserve(records.size());
    for (const auto& d : records) {
        const auto c = reference.commit_delta(d);
        check(c.ok, "In-place incremental: reference record committed");
        ref_gen.push_back(c.generation_sha256);
    }
    check(ref_gen == incr.gen,
          "In-place incremental: generation root equals the independent commit oracle");
    check(snapshot_content_sha256(reference) == incr.content.back(),
          "In-place incremental: final content root equals the independent commit oracle");

    std::cout << "  in-place hashing: incremental " << incr.cpu_us << " us, cut-wire "
              << full.cpu_us << " us, ratio "
              << (full.cpu_us > 0.0 ? incr.cpu_us / full.cpu_us : 0.0) << " | peak "
              << (incr.peak_kib / 1024) << " MiB, rss " << incr.rss_mib << " MiB\n";
    /* Same sanitizer-RSS allowance as B162: the instrumented process retains
     * its shadow/quarantine in ru_maxrss (measured 1,362 MiB under ASan), so
     * the finite 192+1536 MiB bound applies only under ASan; native keeps the
     * strict 192 MiB guard. */
    check(incr.peak_kib < (192L + kB162SanitizerRssAllowanceMib) * 1024L,
          "In-place incremental: peak RSS stays under the 192 MiB guard");
    check(incr.cpu_us < full.cpu_us,
          "In-place incremental: incremental hashing costs less CPU than the full path");
}

} // namespace

int main() {
    if (std::getenv("CYBER_B162_CHILD") != nullptr) return b162_child_scenario();
    std::cout << "Running Tesseract-KG Wave 1 Axiom & Falsifier Test Suite...\n";
    try {
        test_axiom_2_1_unique_root_and_monotonic_generations();
        test_axioms_2_2_and_2_3_authority_planes_and_separation();
        test_axiom_2_4_deterministic_canonical_transition();
        test_axiom_2_5_sparse_coords_and_adaptive_fallback();
        test_axiom_2_6_projections_and_keyset_pagination();
        test_axiom_2_7_all_entity_and_relation_kinds();
        test_falsifier_suite_and_honest_maturity();
        test_epochs_are_monotonic_and_pinned_reads_stable();
        test_concurrent_writer_readers_see_only_complete_epochs();
        test_journal_recovers_torn_tail_without_double_apply();
        test_journal_corrupt_middle_is_red();
        test_journal_divergence_is_red();
        test_journal_divergence_recovery_quarantines_and_keeps_prefix();
        test_journal_valid_is_not_quarantined();
        test_journal_large_replay_stays_memory_bounded();
        test_journal_torn_snapshot_plus_divergence_is_one_typed_reason();
        test_lattice_daemon_starts_after_divergent_journal();
        test_lattice_lazy_start_and_differential_index();
        test_lattice_over_bound_sync_is_typed_absence();
        test_lattice_cancelled_sync_is_typed();
        test_lattice_byte_bound_sync_is_typed();
        test_lattice_lazy_watch_registration();
        test_lattice_watch_registration_is_batched();
        test_lattice_in_sync_memory_refusal_is_typed();
        test_lattice_batched_first_sync_is_differentially_equal();
        test_lattice_lazy_watch_startup_is_bounded();
        test_journal_replay_matches_reference_apply();
        test_journal_snapshot_compaction_and_torn_recovery();
        test_journal_incremental_sha_matches_full_rehash();
        test_journal_replay_timing();
        test_incremental_apply_matches_full_rebuild();
        test_in_place_incremental_generation_root_matches_full();
        test_epoch_determinism();
    } catch (const CheckFailure& failure) {
        std::cerr << "TEST FAILED after " << g_checks_passed << " passing assertions: "
                  << failure.what() << "\n";
        return 1;
    }
    std::cout << "ALL CHECKS PASSED (" << g_checks_passed << " assertions, 12/12 falsifiers, maturity=C4).\n";
    return 0;
}
