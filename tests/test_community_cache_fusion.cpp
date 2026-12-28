// Tests for the P31-L9.3 folded planes: P5 Louvain/drift/misplaced files,
// P6 cache locality, P7 Fusion Hub and P9 int8 OnlineHnsw.
//
// Private build (the parent registers it in Makefile/CMakeLists):
//   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off
//       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_community_cache_fusion.cpp
//       src/uscwm/community_drift.cpp src/uscwm/cache_locality.cpp
//       src/uscwm/fusion_hub.cpp src/uscwm/online_hnsw_q8.cpp -o <bin>

#include "cyber/community_drift.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace {

using cyber::uscwm::DriftReport;
using cyber::uscwm::FalseSharingReport;
using cyber::uscwm::FieldDomain;
using cyber::uscwm::FusionEdgeKind;
using cyber::uscwm::FusionHub;
using cyber::uscwm::FusionQ16;
using cyber::uscwm::FusionSignal;
using cyber::uscwm::LoopAccess;
using cyber::uscwm::LoopStrideReport;
using cyber::uscwm::OnlineHnswQ8;
using cyber::uscwm::Q8DeletePolicy;
using cyber::uscwm::Q8HnswConfig;
using cyber::uscwm::StrideClass;
using cyber::uscwm::StructFieldLayout;
using cyber::uscwm::WeightedCsr;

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

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    int8_t next_i8() noexcept {
        return static_cast<int8_t>(next_u64() & 0xFFu);
    }
};

uint32_t distinct_communities(const std::vector<uint32_t>& ids) {
    std::vector<uint32_t> copy = ids;
    std::sort(copy.begin(), copy.end());
    copy.erase(std::unique(copy.begin(), copy.end()), copy.end());
    return static_cast<uint32_t>(copy.size());
}

// ---------------------------------------------------------------------------
// P5
// ---------------------------------------------------------------------------

void test_louvain_two_cliques() {
    // Barbell: triangles {0,1,2} and {3,4,5} joined by the bridge 2-3.
    const std::vector<std::pair<uint32_t, uint32_t>> edges = {
        {0, 1}, {1, 2}, {0, 2}, {3, 4}, {4, 5}, {3, 5}, {2, 3}};
    const WeightedCsr g = WeightedCsr::from_undirected_edges(6, edges);
    check(g.valid(), "P5 barbell CSR is valid");
    check(g.row_ptr.size() == 7, "P5 CSR row_ptr has n+1 entries");

    const DriftReport rep = cyber::uscwm::run_louvain_and_drift(
        6, g.row_ptr, g.col_idx, g.weights, {});
    check(rep.community_id.size() == 6, "P5 Louvain returns one community id per node");
    check(distinct_communities(rep.community_id) == 2,
          "P5 Louvain finds exactly 2 communities on a two-clique barbell");
    check(rep.community_id[0] == rep.community_id[1] &&
              rep.community_id[1] == rep.community_id[2],
          "P5 triangle A stays in one community");
    check(rep.community_id[3] == rep.community_id[4] &&
              rep.community_id[4] == rep.community_id[5],
          "P5 triangle B stays in one community");
    check(rep.community_id[0] != rep.community_id[3],
          "P5 the two cliques are separated");
    check(rep.modularity_q > 0.3, "P5 barbell modularity is positive and substantial");

    // Temporal drift: a second generation over the same graph is stable.
    const DriftReport again = cyber::uscwm::run_louvain_and_drift(
        6, g.row_ptr, g.col_idx, g.weights, rep.community_id);
    check(again.migrated_nodes == 0, "P5 no migration when the previous generation matches");

    // Real, non-empty drift: move one node's previous id into the other
    // community. The count must be exactly one, not a vacuous zero.
    std::vector<uint32_t> prev = rep.community_id;
    prev[0] = rep.community_id[3];
    const DriftReport moved = cyber::uscwm::run_louvain_and_drift(
        6, g.row_ptr, g.col_idx, g.weights, prev);
    check(moved.migrated_nodes == 1,
          "P5 drift counts exactly the one node whose previous community changed");

    // A malformed / empty previous generation is a typed absence, never a
    // claim of zero drift with a silently empty dict.
    const DriftReport nodata = cyber::uscwm::run_louvain_and_drift(
        6, g.row_ptr, g.col_idx, g.weights, {9, 9});
    check(nodata.migrated_nodes == 0 && nodata.community_id.size() == 6,
          "P5 mismatched previous generation leaves migration uncounted");
}

void test_misplaced_files() {
    const std::vector<uint32_t> community = {0, 0, 1, 1, 0, 0};
    const std::vector<uint32_t> files = {0, 0, 0, 0, 1, 1};
    const auto misplaced =
        cyber::uscwm::detect_misplaced_files(community, files, 2);
    check(misplaced.size() == 1 && misplaced[0] == 0,
          "P5 a file split 2/2 across communities is flagged misplaced");
    const std::vector<uint32_t> community2 = {0, 0, 0, 1, 0, 0};
    const std::vector<uint32_t> files2 = {0, 0, 0, 0, 1, 1};
    check(cyber::uscwm::detect_misplaced_files(community2, files2, 2).empty(),
          "P5 a 3/1 file is not flagged at the default 0.5 share");
    check(cyber::uscwm::detect_misplaced_files(community2, files2, 2, 0.75).size() == 1,
          "P5 raising the split fraction flags the 3/1 file");

    const std::vector<uint32_t> clean_files = {0, 0, 0, 1, 1, 1};
    check(cyber::uscwm::detect_misplaced_files(community, clean_files, 2).empty(),
          "P5 single-community files are not flagged");
    check(cyber::uscwm::detect_misplaced_files({}, {}, 0).empty(),
          "P5 NODATA: empty input yields no misplaced files");
}

// ---------------------------------------------------------------------------
// P6
// ---------------------------------------------------------------------------

void test_false_sharing() {
    using F = StructFieldLayout;
    const std::vector<F> packed = {{"hot", 0, 8, FieldDomain::WriteHot},
                                   {"cold", 4, 4, FieldDomain::ReadMostly}};
    const FalseSharingReport r = cyber::uscwm::analyze_false_sharing(packed);
    check(r.conflict_lines == 1, "P6 FS: hot+cold in one line is one conflict line");
    check(r.conflict_pairs == 1, "P6 FS: exactly one domain-differing pair");
    check(!r.conflicts.empty() &&
              r.conflicts[0].domain_a == FieldDomain::WriteHot &&
              r.conflicts[0].domain_b == FieldDomain::ReadMostly,
          "P6 FS: the pair names the WriteHot/ReadMostly domains");

    const std::vector<F> padded = {{"hot", 0, 8, FieldDomain::WriteHot},
                                   {"cold", 64, 4, FieldDomain::ReadMostly}};
    const FalseSharingReport p = cyber::uscwm::analyze_false_sharing(padded);
    check(p.conflict_lines == 0 && p.conflict_pairs == 0,
          "P6 FS: 64B padding removes the false sharing");

    const std::vector<F> atom = {{"a", 0, 8, FieldDomain::Atomic},
                                 {"b", 16, 8, FieldDomain::ReadMostly}};
    check(cyber::uscwm::analyze_false_sharing(atom).conflict_lines == 1,
          "P6 FS: Atomic shares a line with ReadMostly");

    const std::vector<F> readonly = {{"x", 0, 8, FieldDomain::ReadMostly},
                                     {"y", 8, 8, FieldDomain::ReadMostly}};
    check(cyber::uscwm::analyze_false_sharing(readonly).conflict_lines == 0,
          "P6 FS: read-only fields never conflict");

    const std::vector<F> straddle = {{"wide", 60, 8, FieldDomain::ReadMostly}};
    check(cyber::uscwm::analyze_false_sharing(straddle).straddling_fields == 1,
          "P6 FS: a field crossing the line boundary is reported");
}

void test_loop_strides() {
    const std::vector<LoopAccess> sequential = {
        {"a", 0, 4, 4, 1024, FieldDomain::ReadMostly}};
    const LoopStrideReport s = cyber::uscwm::classify_loop_strides(sequential);
    check(s.stride_class == StrideClass::Unit, "P6 ST-1: unit stride is Unit");
    check(!s.stride_conflict, "P6 ST-1: unit stride has no set conflict");
    check(!s.working_set_overflow, "P6 WS: 4 KiB working set fits L1");
    check(s.sets == 64, "P6 ST-1: 32 KiB / (64 B * 8) = 64 sets");

    const std::vector<LoopAccess> aliasing = {
        {"a", 0, 4096, 4, 1024, FieldDomain::ReadMostly},
        {"b", 0, 4096, 4, 1024, FieldDomain::WriteHot}};
    const LoopStrideReport c = cyber::uscwm::classify_loop_strides(aliasing);
    check(c.stride_conflict, "P6 ST-1: 4096B stride aliases one cache set");
    check(c.stride_class == StrideClass::Conflict,
          "P6 ST-1: aliasing strides classify as Conflict");
    check(!c.conflicting_pairs.empty(),
          "P6 ST-1: the conflicting reference pair is named");
    check(c.working_set_overflow, "P6 WS: the aliasing working set overflows L1");

    const std::vector<LoopAccess> big = {
        {"a", 0, 4, 4, 100000, FieldDomain::ReadMostly}};
    check(cyber::uscwm::classify_loop_strides(big).working_set_overflow,
          "P6 WS: a 400 KiB working set overflows L1");
    check(!cyber::uscwm::classify_loop_strides({}).stride_conflict,
          "P6 ST-1: NODATA empty loop has no conflict");
}

// ---------------------------------------------------------------------------
// P7
// ---------------------------------------------------------------------------

void test_fusion_hub() {
    FusionHub hub;
    hub.add_signal(FusionSignal{"e1", "support", 0.9, +1});
    hub.add_signal(FusionSignal{"e1", "refute", 0.8, -1});

    const auto v1 = hub.verdict("e1");
    check(v1.has_contradiction, "P7 contradictory signals are reported");
    check(v1.supporting == 1 && v1.refuting == 1,
          "P7 both sides are counted");
    check(std::fabs(v1.weighted_score - (0.1 / 1.7)) < 1e-12,
          "P7 weighted score is (pos-neg)/(pos+neg)");

    // O(1) dedup: the same (entity, feeder) updates in place.
    hub.add_signal(FusionSignal{"e1", "support", 0.5, +1});
    check(hub.signal_count() == 2, "P7 duplicate signal does not grow the store");
    check(hub.dedup_hits() == 1, "P7 duplicate signal is counted as a dedup hit");
    check(hub.contradiction_count() == 1,
          "P7 the entity is still a contradiction after dedup");
    const auto v2 = hub.verdict("e1");
    check(std::fabs(v2.weighted_score - ((0.5 - 0.8) / 1.3)) < 1e-12,
          "P7 dedup keeps the newest precision");

    // CONTRADICT is preserved as an edge, never silently dropped.
    const auto edges = hub.edges();
    bool has_contradict = false;
    for (const auto& e : edges) {
        if (e.kind == FusionEdgeKind::Contradicts && e.entity_id == "e1" &&
            e.from_feeder == "support" && e.to_feeder == "refute") {
            has_contradict = true;
            check(std::fabs(e.weight - 0.5 * 0.8) < 1e-12,
                  "P7 CONTRADICT edge carries the product weight");
        }
    }
    check(has_contradict, "P7 CONTRADICT conflict-as-edge is emitted");

    hub.add_signal(FusionSignal{"e2", "x", 0.7, +1});
    hub.add_signal(FusionSignal{"e2", "y", 0.6, +1});
    check(!hub.verdict("e2").has_contradiction,
          "P7 agreeing signals are not a contradiction");
    check(hub.verdict("absent").weighted_score == 0.0,
          "P7 unknown entity is a typed zero verdict");

    // Q16 AVX2/scalar parity over an odd length.
    Rng rng{0xF0510u};
    constexpr size_t kN = 37;
    std::vector<int16_t> precision(kN);
    std::vector<int8_t> polarity(kN);
    for (size_t i = 0; i < kN; ++i) {
        precision[i] = static_cast<int16_t>(rng.next_u64() % 65536u);
        polarity[i] = (rng.next_u64() & 1u) ? int8_t{1} : int8_t{-1};
    }
    const FusionQ16 avx2 =
        cyber::uscwm::accumulate_evidence_q16(precision.data(), polarity.data(), kN);
    const FusionQ16 scalar = cyber::uscwm::accumulate_evidence_q16_scalar(
        precision.data(), polarity.data(), kN);
    check(avx2.pos_weight == scalar.pos_weight &&
              avx2.neg_weight == scalar.neg_weight &&
              avx2.q16_score == scalar.q16_score &&
              avx2.contradiction == scalar.contradiction,
          "P7 Q16 evidence accumulation matches the scalar oracle exactly");
}

// ---------------------------------------------------------------------------
// P9
// ---------------------------------------------------------------------------

void test_dot_parity() {
    Rng rng{0x1234u};
    for (size_t dim : {size_t{1}, size_t{7}, size_t{31}, size_t{32}, size_t{33},
                       size_t{64}, size_t{127}, size_t{256}, size_t{1024}}) {
        std::vector<int8_t> a(dim);
        std::vector<int8_t> b(dim);
        for (size_t i = 0; i < dim; ++i) {
            a[i] = rng.next_i8();
            b[i] = rng.next_i8();
        }
        check(OnlineHnswQ8::dot_i8_avx2(a.data(), b.data(), dim) ==
                  OnlineHnswQ8::dot_i8_scalar(a.data(), b.data(), dim),
              "P9 int8 dot AVX2 matches scalar at dim " + std::to_string(dim));
    }
}

std::vector<std::pair<uint32_t, int32_t>> exact_topk(
    const std::vector<std::vector<int8_t>>& data, const std::vector<bool>& alive,
    const std::vector<int8_t>& query, size_t k) {
    std::vector<std::pair<int32_t, uint32_t>> scored;
    for (uint32_t i = 0; i < data.size(); ++i) {
        if (!alive[i]) continue;
        scored.emplace_back(
            OnlineHnswQ8::dot_i8_scalar(query.data(), data[i].data(), query.size()),
            i);
    }
    std::sort(scored.begin(), scored.end(), [](const auto& x, const auto& y) {
        if (x.first != y.first) return x.first > y.first;
        return x.second < y.second;
    });
    std::vector<std::pair<uint32_t, int32_t>> out;
    for (size_t i = 0; i < std::min(k, scored.size()); ++i) {
        out.emplace_back(scored[i].second, scored[i].first);
    }
    return out;
}

size_t recall_hits(const std::vector<std::pair<uint32_t, int32_t>>& got,
                   const std::vector<std::pair<uint32_t, int32_t>>& want) {
    size_t hits = 0;
    for (const auto& g : got) {
        for (const auto& w : want) {
            if (g.first == w.first) {
                ++hits;
                break;
            }
        }
    }
    return hits;
}

void test_online_hnsw_recall_and_determinism() {
    constexpr uint32_t kN = 200;
    constexpr uint32_t kDim = 16;
    constexpr size_t kK = 5;
    Rng rng{0xABCDEFu};
    std::vector<std::vector<int8_t>> data(kN, std::vector<int8_t>(kDim));
    for (auto& v : data) {
        for (int8_t& x : v) x = rng.next_i8();
    }

    Q8HnswConfig cfg;
    cfg.dim = kDim;
    cfg.M = 8;
    cfg.Mmax0 = 16;
    cfg.ef_construction = 64;
    cfg.ef_search = 64;
    cfg.seed = 0x5EEDu;

    OnlineHnswQ8 index(cfg);
    for (uint32_t i = 0; i < kN; ++i) {
        check(index.upsert(i, data[i].data()), "P9 upsert accepts a full vector");
    }
    check(index.size() == kN, "P9 every node is alive after upsert");

    const std::vector<bool> alive(kN, true);
    size_t hits = 0;
    size_t total = 0;
    for (uint32_t q = 0; q < 50; ++q) {
        const auto got = index.search(data[q].data(), kK);
        const auto want = exact_topk(data, alive, data[q], kK);
        hits += recall_hits(got, want);
        total += want.size();
    }
    const double recall = static_cast<double>(hits) / static_cast<double>(total);
    std::printf("[P9] random-graph recall@5 = %.4f\n", recall);
    check(recall >= 0.90, "P9 recall@5 on 200 random int8 vectors is >= 0.90");

    // Determinism: same seed and insertion order rebuild the same graph.
    OnlineHnswQ8 twin(cfg);
    for (uint32_t i = 0; i < kN; ++i) twin.upsert(i, data[i].data());
    bool same = true;
    for (uint32_t id = 0; id < kN; ++id) {
        if (index.neighbors(id) != twin.neighbors(id)) same = false;
        if (index.level_of(id) != twin.level_of(id)) same = false;
    }
    check(same, "P9 XorShift level assignment and links are deterministic");
    check(index.rng_state() == twin.rng_state(),
          "P9 the XorShift stream lands in the same state");

    // Remove/re-add lifecycle.
    check(!index.remove(4242), "P9 removing an unknown id returns false");
    check(index.remove(0) && !index.contains(0),
          "P9 remove drops the id from the live set");
    check(index.upsert(0, data[0].data()) && index.contains(0),
          "P9 re-upsert revives a removed id");
    check(index.size() == kN, "P9 the live count is restored after revival");
}

// Builds a hub-and-two-clusters graph and deletes the hub. Repair must keep the
// graph usable; the tombstone-only oracle must not be indistinguishable.
struct BridgeMetrics {
    double recall_before{0.0};
    double recall_repair{0.0};
    double recall_tombstone{0.0};
    bool   repaired_hub_fully_excised{false};
    bool   tombstone_kept_hub{false};
};

BridgeMetrics run_bridge_experiment(Q8DeletePolicy policy) {
    constexpr uint32_t kDim = 8;
    constexpr uint32_t kCluster = 18;
    const uint32_t hub_id = 0;
    std::vector<std::vector<int8_t>> data;
    data.push_back(std::vector<int8_t>(kDim, 0)); // hub at the origin
    // Cluster A first, then cluster B, so the hub's own neighbour list keeps
    // early ids from both sides across pruning.
    for (uint32_t i = 0; i < kCluster; ++i) {
        std::vector<int8_t> v(kDim, static_cast<int8_t>(-100 + static_cast<int>(i % 5)));
        data.push_back(v);
    }
    for (uint32_t i = 0; i < kCluster; ++i) {
        std::vector<int8_t> v(kDim, static_cast<int8_t>(100 - static_cast<int>(i % 5)));
        data.push_back(v);
    }

    Q8HnswConfig cfg;
    cfg.dim = kDim;
    cfg.M = 4;
    cfg.Mmax0 = 8;
    cfg.ef_construction = 64;
    cfg.ef_search = 64;
    cfg.seed = 0x9999u;
    cfg.delete_policy = policy;

    OnlineHnswQ8 index(cfg);
    for (uint32_t i = 0; i < data.size(); ++i) index.upsert(i, data[i].data());

    constexpr size_t kK = 4;
    std::vector<bool> alive(data.size(), true);
    double hits = 0.0;
    double total = 0.0;
    auto measure = [&](uint32_t query_id) {
        const auto got = index.search(data[query_id].data(), kK);
        const auto want = exact_topk(data, alive, data[query_id], kK);
        hits += static_cast<double>(recall_hits(got, want));
        total += static_cast<double>(want.size());
    };
    for (uint32_t q = 1; q < data.size(); ++q) measure(q);
    const double before = total > 0 ? hits / total : 0.0;

    alive[hub_id] = false;
    const bool removed = index.remove(hub_id);
    check(removed, "P9 hub remove succeeds");
    check(!index.contains(hub_id), "P9 hub is no longer contained");

    hits = 0.0;
    total = 0.0;
    for (uint32_t q = 1; q < data.size(); ++q) measure(q);
    const double after = total > 0 ? hits / total : 0.0;

    BridgeMetrics m;
    m.recall_before = before;
    if (policy == Q8DeletePolicy::Repair) {
        m.recall_repair = after;
        bool excised = true;
        for (uint32_t id = 1; id < data.size(); ++id) {
            for (uint32_t nb : index.neighbors(id)) {
                if (nb == hub_id) excised = false;
            }
        }
        m.repaired_hub_fully_excised = excised;
    } else {
        m.recall_tombstone = after;
        bool kept = false;
        for (uint32_t id = 1; id < data.size(); ++id) {
            for (uint32_t nb : index.neighbors(id)) {
                if (nb == hub_id) kept = true;
            }
        }
        m.tombstone_kept_hub = kept;
    }
    return m;
}

void test_online_hnsw_delete_repair() {
    const BridgeMetrics repair = run_bridge_experiment(Q8DeletePolicy::Repair);
    const BridgeMetrics tomb = run_bridge_experiment(Q8DeletePolicy::Tombstone);
    std::printf(
        "[P9] hub delete recall: before=%.4f repair=%.4f tombstone=%.4f "
        "(excised=%d tombstone_kept=%d)\n",
        repair.recall_before, repair.recall_repair, tomb.recall_tombstone,
        static_cast<int>(repair.repaired_hub_fully_excised),
        static_cast<int>(tomb.tombstone_kept_hub));

    check(repair.recall_before > 0.5,
          "P9 bridge graph is searchable before deleting the hub");
    check(repair.repaired_hub_fully_excised,
          "P9 repair removes the hub from every surviving adjacency list");
    check(tomb.tombstone_kept_hub,
          "P9 non-vacuity: the tombstone oracle leaves the hub in adjacency");
    check(repair.recall_repair >= 0.9 * repair.recall_before,
          "P9 recall after hub deletion stays high under repair");
    check(repair.recall_repair > tomb.recall_tombstone,
          "P9 non-vacuity: repair strictly beats tombstone-only recall");
}

} // namespace

int main() {
    test_louvain_two_cliques();
    test_misplaced_files();
    test_false_sharing();
    test_loop_strides();
    test_fusion_hub();
    test_dot_parity();
    test_online_hnsw_recall_and_determinism();
    test_online_hnsw_delete_repair();

    std::printf("=== test_community_cache_fusion: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
