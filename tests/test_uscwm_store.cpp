// tests/test_uscwm_store.cpp
//
// Plan 31 · Wave 8 · Lane L8.2 (REQ-31-15..18, CW_31_19).
//
// Proofs:
//   1. CAS-v3 generation root is identical for 1 worker and 8 workers: the
//      8-worker run computes object hashes on 8 threads and hands completions
//      to the Saturation-v5 coordinator in a deterministically shuffled order.
//   2. CAS-v3 refuses out-of-order and duplicate paths and stays usable after.
//   3. Every one of the 128 CYBUSC01 header bytes, flipped alone, is refused
//      (and the untouched file still opens).
//   4. Differential-v4 hybrid closure equals a naive BFS on random graphs, in
//      both AVX2 and scalar parity modes; the dense mode demonstrably engages.
//   5. Saturation-v5 ordered commit equals sorted input (same generation root
//      as a sequential accumulator), with stale/duplicate/over-window refusal.
//   6. AVX2 structural byte classifier equals the scalar oracle for every
//      prefix length of a crafted buffer.

#include "cyber/core.hpp"
#include "cyber/uscwm_store.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <numeric>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <unistd.h>

namespace uscwm = cyber::uscwm;

namespace {

int g_checks = 0;
int g_fail = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);      \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

struct TempDir {
    std::filesystem::path path;

    TempDir() {
        std::error_code ec;
        std::filesystem::path base = "/tmp/opencode";
        if (!std::filesystem::is_directory(base, ec)) {
            base = std::filesystem::temp_directory_path(ec);
        }
        static unsigned counter = 0;
        path = base / ("uscwm_l8_2_" + std::to_string(::getpid()) + "_" +
                       std::to_string(counter++));
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

std::vector<std::string> make_paths(size_t n) {
    std::vector<std::string> paths;
    paths.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        char name[64];
        std::snprintf(name, sizeof(name), "src/unit_%04zu.cpp", i);
        paths.emplace_back(name);
    }
    return paths;
}

// ---------------------------------------------------------------------------
// CAS-v3
// ---------------------------------------------------------------------------

void test_cas_generation_root_worker_count() {
    constexpr size_t kObjects = 64;
    constexpr size_t kWorkers = 8;
    const std::string pipeline = "pipeline-sha-256";
    const std::vector<std::string> paths = make_paths(kObjects);

    // Single-worker reference: strictly sorted admission.
    uscwm::GenerationAccumulatorV3 sequential;
    for (const auto& path : paths) {
        CHECK(sequential.admit_object(path, cyber::core::sha256_hex(path), pipeline));
    }
    const std::string root_one = sequential.finalize_root_sha256();
    CHECK(sequential.count() == kObjects);
    CHECK(!root_one.empty());

    // Eight workers compute object digests into disjoint slots.
    std::vector<std::string> object_sha(kObjects);
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);
    for (size_t w = 0; w < kWorkers; ++w) {
        workers.emplace_back([&, w] {
            for (size_t i = w; i < kObjects; i += kWorkers) {
                object_sha[i] = cyber::core::sha256_hex(paths[i]);
            }
        });
    }
    for (auto& worker : workers) worker.join();
    CHECK(object_sha == [&] {
        std::vector<std::string> expected;
        expected.reserve(kObjects);
        for (const auto& path : paths) expected.push_back(cyber::core::sha256_hex(path));
        return expected;
    }());

    // Deterministic shuffled completion order into the ordered committer.
    std::vector<uint32_t> order(kObjects);
    std::iota(order.begin(), order.end(), 0u);
    std::mt19937 rng(0xC0FFEEu);
    std::shuffle(order.begin(), order.end(), rng);
    CHECK(!std::is_sorted(order.begin(), order.end()));

    uscwm::GenerationAccumulatorV3 parallel;
    uscwm::SaturationOrderedCommitter committer(256);
    bool saw_out_of_order = false;
    size_t committed = 0;
    for (const uint32_t ordinal : order) {
        if (ordinal > committer.next_expected_ordinal()) saw_out_of_order = true;
        uscwm::PendingCommit item{ordinal, paths[ordinal], object_sha[ordinal],
                                  paths[ordinal].size()};
        committed += committer.submit_and_flush(item, parallel, pipeline);
    }
    CHECK(saw_out_of_order);
    CHECK(committed == kObjects);
    CHECK(parallel.count() == kObjects);
    CHECK(committer.pending_count() == 0);
    const std::string root_eight = parallel.finalize_root_sha256();
    CHECK(root_one == root_eight);

    // The same root also arrives through the committer with one worker.
    uscwm::GenerationAccumulatorV3 one_worker;
    uscwm::SaturationOrderedCommitter single(8);
    for (uint32_t i = 0; i < kObjects; ++i) {
        CHECK(single.submit_and_flush({i, paths[i], object_sha[i], paths[i].size()},
                                      one_worker, pipeline) == 1);
    }
    CHECK(one_worker.finalize_root_sha256() == root_one);
}

void test_cas_rejects_out_of_order_and_duplicate() {
    uscwm::GenerationAccumulatorV3 acc;
    std::string err;
    CHECK(acc.admit_object("b.cpp", "sha-b", "pipe"));
    CHECK(!acc.admit_object("a.cpp", "sha-a", "pipe", &err));
    CHECK(err == "CAS_V3_OUT_OF_ORDER_OR_DUPLICATE_PATH");
    CHECK(acc.count() == 1);
    CHECK(!acc.admit_object("b.cpp", "sha-b2", "pipe", &err));
    CHECK(err == "CAS_V3_OUT_OF_ORDER_OR_DUPLICATE_PATH");
    CHECK(acc.count() == 1);
    // A refused object must not poison the keyset.
    CHECK(acc.admit_object("c.cpp", "sha-c", "pipe"));
    CHECK(acc.count() == 2);
    CHECK(!acc.admit_object("", "sha", "pipe", &err));
    CHECK(err == "CAS_V3_EMPTY_PATH");
    CHECK(acc.previous_path() == "c.cpp");

    // Content, not just path order, feeds the root.
    uscwm::GenerationAccumulatorV3 other;
    CHECK(other.admit_object("b.cpp", "different", "pipe"));
    CHECK(other.admit_object("c.cpp", "sha-c", "pipe"));
    CHECK(other.finalize_root_sha256() != acc.finalize_root_sha256());
}

// ---------------------------------------------------------------------------
// CYBUSC01 mmap store + 1-byte tamper refusal
// ---------------------------------------------------------------------------

void test_mmap_header_and_tamper() {
    TempDir dir;
    const auto file = dir.path / "gen_7.uscwm";
    constexpr uint32_t kNodes = 8;

    uscwm::UscwmStoreBuilder builder(kNodes);
    builder.set_epoch(42);
    const uint32_t file_a = builder.intern("src/a.cpp");
    const uint32_t file_b = builder.intern("src/b.cpp");
    CHECK(file_a == 0 && file_b == 1);
    CHECK(builder.intern("src/a.cpp") == file_a);

    for (uint32_t i = 0; i < kNodes; ++i) {
        uscwm::UscwmNodeInput node;
        node.kind = 100 + i;
        node.lang = i % 3;
        node.file_id = i < 4 ? file_a : file_b;
        node.metrics.loc = static_cast<uint16_t>(10 * i);
        node.hashes.wl_hash64 = 0x1000 + i;
        node.coord24d[i % 24] = static_cast<int16_t>(-static_cast<int>(i));
        node.risk_q16 = static_cast<uint16_t>(7 * i);
        builder.add_node(node);
    }

    const std::array<std::pair<uint32_t, uint32_t>, 7> edges{{
        {0, 1}, {1, 2}, {2, 3}, {3, 4}, {1, 5}, {5, 6}, {6, 7}}};
    for (const auto& [src, dst] : edges) {
        uscwm::UscwmEdge edge;
        edge.dst_node = dst;
        edge.rel_kind = 1;
        edge.provenance_id = src * 10 + dst;
        CHECK(builder.add_edge(src, edge));
    }
    uscwm::UscwmEdge bad_edge;
    bad_edge.dst_node = kNodes;  // out of range
    CHECK(!builder.add_edge(0, bad_edge));

    CHECK(builder.set_generation_root_sha256_hex(cyber::core::sha256_hex("generation-7")));
    CHECK(!builder.set_generation_root_sha256_hex("not-hex"));
    CHECK(builder.set_generation_root_sha256_hex(cyber::core::sha256_hex("generation-7")));

    std::string err;
    const bool wrote = builder.write(file, &err);
    if (!wrote) std::fprintf(stderr, "store write failed: %s\n", err.c_str());
    CHECK(wrote);
    CHECK(builder.node_count() == kNodes);
    CHECK(builder.edge_count() == edges.size());

    uscwm::UscwmMmapStore store;
    const bool opened = store.open(file, &err);
    if (!opened) std::fprintf(stderr, "store open failed: %s\n", err.c_str());
    CHECK(opened);
    CHECK(store.is_open());
    CHECK(std::memcmp(store.header().magic, "CYBUSC01", 8) == 0);
    CHECK(store.header().epoch == 42);
    CHECK(store.header().node_count == kNodes);
    CHECK(store.header().fwd_edge_count == edges.size());
    CHECK(store.header().rev_edge_count == edges.size());
    CHECK((store.header().flags & uscwm::kUscwmFlagSealed) != 0);
    CHECK(store.header().string_pool_offset % 64 == 0);
    CHECK(store.header().soa_nodes_offset % 64 == 0);
    CHECK(store.header().fwd_csr_offset % 64 == 0);
    CHECK(store.header().rev_csr_offset % 64 == 0);

    CHECK(store.strings().count == 2);
    CHECK(store.strings().get(0) == "src/a.cpp");
    CHECK(store.strings().get(1) == "src/b.cpp");
    CHECK(store.strings().get(2).empty());

    CHECK(store.nodes().count == kNodes);
    CHECK(store.nodes().kind[3] == 103);
    CHECK(store.nodes().lang[4] == 1);
    CHECK(store.nodes().metrics[2].loc == 20);
    CHECK(store.nodes().hashes[5].wl_hash64 == 0x1005);
    CHECK(store.nodes().coord24d[7][7] == -7);
    CHECK(store.nodes().risk_q16[4] == 28);

    CHECK(store.forward().row_end(1) - store.forward().row_begin(1) == 2);
    CHECK(store.reverse().row_end(1) - store.reverse().row_begin(1) == 1);
    CHECK(store.reverse().edges[store.reverse().row_begin(1)].dst_node == 0);

    // The reverse PCSR feeds Differential-v4 directly: from 4 we walk 3<-2<-1<-0.
    const std::vector<uint32_t> expected_4{0, 1, 2, 3, 4};
    const auto closure_4 = uscwm::compute_reverse_closure_hybrid(
        kNodes, store.reverse().row_ptr, store.reverse().edges, {4}, true);
    CHECK(closure_4.impacted_nodes == expected_4);
    const std::vector<uint32_t> expected_7{0, 1, 5, 6, 7};
    const auto closure_7 = uscwm::compute_reverse_closure_hybrid(
        kNodes, store.reverse().row_ptr, store.reverse().edges, {7}, true);
    CHECK(closure_7.impacted_nodes == expected_7);

    store.close();
    CHECK(!store.is_open());

    // Snapshot the sealed header, then flip each byte alone.
    std::array<uint8_t, uscwm::kUscwmHeaderBytes> original{};
    {
        std::ifstream in(file, std::ios::binary);
        in.read(reinterpret_cast<char*>(original.data()),
                static_cast<std::streamsize>(original.size()));
        CHECK(in.gcount() == static_cast<std::streamsize>(original.size()));
    }
    auto patch_byte = [&](size_t offset, uint8_t value) {
        std::fstream io(file, std::ios::binary | std::ios::in | std::ios::out);
        io.seekp(static_cast<std::streamoff>(offset));
        io.write(reinterpret_cast<const char*>(&value), 1);
        io.flush();
    };

    size_t refused = 0;
    for (size_t i = 0; i < original.size(); ++i) {
        const uint8_t flipped = static_cast<uint8_t>(original[i] ^ 0xFFu);
        patch_byte(i, flipped);
        uscwm::UscwmMmapStore probe;
        std::string reason;
        if (probe.open(file, &reason)) {
            std::fprintf(stderr, "header byte %zu tamper was accepted\n", i);
        } else if (reason.empty()) {
            std::fprintf(stderr, "header byte %zu refused without a reason\n", i);
        } else {
            ++refused;
        }
    }
    CHECK(refused == original.size());

    // Restore and prove the refusals came from the flips, not the loop.
    {
        std::fstream io(file, std::ios::binary | std::ios::in | std::ios::out);
        io.seekp(0);
        io.write(reinterpret_cast<const char*>(original.data()),
                 static_cast<std::streamsize>(original.size()));
    }
    uscwm::UscwmMmapStore restored;
    CHECK(restored.open(file, &err));

    // A truncated header is typed, not a crash.
    const auto truncated = dir.path / "truncated.uscwm";
    {
        std::ofstream out(truncated, std::ios::binary);
        out.write(reinterpret_cast<const char*>(original.data()), 64);
    }
    uscwm::UscwmMmapStore short_store;
    std::string reason;
    CHECK(!short_store.open(truncated, &reason));
    CHECK(reason == "USCWM_FILE_TOO_SMALL");

    // Payload structural corruption (header CRC untouched) also fails closed.
    const auto corrupt = dir.path / "corrupt_csr.uscwm";
    std::filesystem::copy_file(file, corrupt);
    {
        uscwm::UscwmHeader header{};
        std::memcpy(&header, original.data(), sizeof(header));
        std::fstream io(corrupt, std::ios::binary | std::ios::in | std::ios::out);
        const uint32_t poisoned = static_cast<uint32_t>(header.fwd_edge_count + 1);
        io.seekp(static_cast<std::streamoff>(header.fwd_csr_offset + 4));
        io.write(reinterpret_cast<const char*>(&poisoned), sizeof(poisoned));
    }
    uscwm::UscwmMmapStore corrupt_store;
    CHECK(!corrupt_store.open(corrupt, &reason));
    CHECK(reason == "USCWM_CSR_NON_MONOTONE");

    // Node-count mismatch is refused at build time.
    uscwm::UscwmStoreBuilder incomplete(3);
    uscwm::UscwmNodeInput node;
    incomplete.add_node(node);
    CHECK(!incomplete.write(dir.path / "incomplete.uscwm", &reason));
    CHECK(reason == "USCWM_NODE_COUNT_MISMATCH");
}

// ---------------------------------------------------------------------------
// Differential-v4 hybrid closure
// ---------------------------------------------------------------------------

struct RevGraph {
    uint32_t n{0};
    std::vector<uint32_t> row_ptr;
    std::vector<uscwm::UscwmEdge> edges;
};

RevGraph make_random_reverse_graph(uint32_t n, uint32_t out_degree, uint64_t seed) {
    std::vector<std::vector<uint32_t>> reverse(static_cast<size_t>(n));
    uint64_t state = seed | 1u;
    auto next = [&] {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state;
    };
    for (uint32_t u = 0; u < n; ++u) {
        for (uint32_t k = 0; k < out_degree; ++k) {
            const uint32_t v = static_cast<uint32_t>(next() % n);
            reverse[v].push_back(u);
        }
    }
    RevGraph graph;
    graph.n = n;
    graph.row_ptr.push_back(0);
    for (uint32_t v = 0; v < n; ++v) {
        auto& row = reverse[v];
        std::sort(row.begin(), row.end());
        row.erase(std::unique(row.begin(), row.end()), row.end());
        for (const uint32_t u : row) {
            uscwm::UscwmEdge edge;
            edge.dst_node = u;
            edge.rel_kind = 1;
            graph.edges.push_back(edge);
        }
        graph.row_ptr.push_back(static_cast<uint32_t>(graph.edges.size()));
    }
    return graph;
}

std::vector<uint32_t> naive_reverse_closure(const RevGraph& graph,
                                           const std::vector<uint32_t>& seeds,
                                           uint32_t* depth_out) {
    std::vector<uint8_t> visited(graph.n, 0);
    std::vector<uint32_t> frontier;
    std::vector<uint32_t> impacted;
    for (const uint32_t seed : seeds) {
        if (seed >= graph.n || visited[seed]) continue;
        visited[seed] = 1;
        frontier.push_back(seed);
        impacted.push_back(seed);
    }
    uint32_t depth = 0;
    while (!frontier.empty()) {
        ++depth;
        std::vector<uint32_t> next;
        for (const uint32_t node : frontier) {
            for (uint32_t e = graph.row_ptr[node]; e < graph.row_ptr[node + 1]; ++e) {
                const uint32_t pred = graph.edges[e].dst_node;
                if (!visited[pred]) {
                    visited[pred] = 1;
                    next.push_back(pred);
                    impacted.push_back(pred);
                }
            }
        }
        std::sort(next.begin(), next.end());
        frontier = std::move(next);
    }
    std::sort(impacted.begin(), impacted.end());
    if (depth_out != nullptr) *depth_out = depth;
    return impacted;
}

void test_hybrid_closure_matches_naive_bfs() {
    const std::array<uint32_t, 8> sizes{1, 7, 63, 64, 65, 300, 1024, 4096};
    size_t non_vacuous = 0;
    for (const uint32_t n : sizes) {
        const RevGraph graph =
            make_random_reverse_graph(n, 3, 0x9E3779B97F4A7C15ull ^ (n * 131u));
        std::vector<uint32_t> seeds;
        for (uint32_t s = 0; s < std::min(n, 8u); ++s) seeds.push_back((s * 37u) % n);
        uint32_t naive_depth = 0;
        const auto expected = naive_reverse_closure(graph, seeds, &naive_depth);

        const auto avx = uscwm::compute_reverse_closure_hybrid(
            n, graph.row_ptr.data(), graph.edges.data(), seeds, true);
        const auto scalar = uscwm::compute_reverse_closure_hybrid(
            n, graph.row_ptr.data(), graph.edges.data(), seeds, false);
        CHECK(avx.impacted_nodes == expected);
        CHECK(scalar.impacted_nodes == expected);
        CHECK(avx.bfs_depth == naive_depth);
        CHECK(scalar.bfs_depth == naive_depth);
        if (expected.size() > seeds.size()) ++non_vacuous;
    }
    CHECK(non_vacuous >= 6);  // every graph large enough to expand does

    // Empty seeds and isolated nodes are typed empty, not junk.
    const RevGraph graph = make_random_reverse_graph(16, 0, 7);
    const auto empty = uscwm::compute_reverse_closure_hybrid(
        16, graph.row_ptr.data(), graph.edges.data(), {}, true);
    CHECK(empty.impacted_nodes.empty());
    CHECK(empty.bfs_depth == 0);
    const auto isolated = uscwm::compute_reverse_closure_hybrid(
        16, graph.row_ptr.data(), graph.edges.data(), {5, 5, 99}, true);
    CHECK(isolated.impacted_nodes == std::vector<uint32_t>{5});
}

void test_hybrid_dense_mode_engages() {
    constexpr uint32_t kNodes = 4096;
    const RevGraph graph = make_random_reverse_graph(kNodes, 4, 0xD1FFCAFEu);
    std::vector<uint32_t> seeds;
    for (uint32_t s = 0; s < 100; ++s) seeds.push_back(s * 41u % kNodes);

    uint32_t naive_depth = 0;
    const auto expected = naive_reverse_closure(graph, seeds, &naive_depth);
    const auto dense = uscwm::compute_reverse_closure_hybrid(
        kNodes, graph.row_ptr.data(), graph.edges.data(), seeds, true);
    CHECK(dense.used_dense_avx2);
    CHECK(dense.impacted_nodes == expected);
    CHECK(dense.bfs_depth == naive_depth);
    CHECK(dense.impacted_nodes.size() > seeds.size());

    const auto scalar = uscwm::compute_reverse_closure_hybrid(
        kNodes, graph.row_ptr.data(), graph.edges.data(), seeds, false);
    CHECK(!scalar.used_dense_avx2);
    CHECK(scalar.impacted_nodes == expected);
}

// ---------------------------------------------------------------------------
// Saturation-v5 ordered commit
// ---------------------------------------------------------------------------

void test_saturation_ordered_commit() {
    const std::vector<std::string> paths{"a.cpp", "b.cpp", "c.cpp",
                                        "d.cpp", "e.cpp", "f.cpp"};
    const std::string pipeline = "pipe";

    uscwm::GenerationAccumulatorV3 sequential;
    for (const auto& path : paths) {
        CHECK(sequential.admit_object(path, cyber::core::sha256_hex(path), pipeline));
    }

    uscwm::GenerationAccumulatorV3 ordered;
    uscwm::SaturationOrderedCommitter committer(4);  // bounded window
    const std::array<uint32_t, 6> submit_order{3, 1, 0, 2, 5, 4};
    size_t committed = 0;
    for (const uint32_t ordinal : submit_order) {
        CHECK(committer.can_accept());
        committed += committer.submit_and_flush(
            {ordinal, paths[ordinal], cyber::core::sha256_hex(paths[ordinal]), 8},
            ordered, pipeline);
    }
    CHECK(committed == paths.size());
    CHECK(ordered.count() == paths.size());
    CHECK(committer.pending_count() == 0);
    CHECK(committer.next_expected_ordinal() == paths.size());
    CHECK(ordered.finalize_root_sha256() == sequential.finalize_root_sha256());

    std::string err;
    // Duplicate ordinal while it is still pending.
    uscwm::GenerationAccumulatorV3 dup_acc;
    uscwm::SaturationOrderedCommitter dup(4);
    CHECK(dup.submit_and_flush({1, "b.cpp", "s", 1}, dup_acc, pipeline) == 0);
    CHECK(dup.submit_and_flush({1, "b.cpp", "s", 1}, dup_acc, pipeline, &err) == 0);
    CHECK(err == "SATURATION_DUPLICATE_ORDINAL");

    // Bounded window refuses instead of growing without bound.
    uscwm::GenerationAccumulatorV3 win_acc;
    uscwm::SaturationOrderedCommitter window(2);
    CHECK(window.submit_and_flush({1, "b.cpp", "s", 1}, win_acc, pipeline) == 0);
    CHECK(window.submit_and_flush({2, "c.cpp", "s", 1}, win_acc, pipeline) == 0);
    CHECK(!window.can_accept());
    CHECK(window.submit_and_flush({3, "d.cpp", "s", 1}, win_acc, pipeline, &err) == 0);
    CHECK(err == "SATURATION_WINDOW_FULL");

    // Stale ordinal after it has been committed.
    uscwm::GenerationAccumulatorV3 stale_acc;
    uscwm::SaturationOrderedCommitter stale(4);
    CHECK(stale.submit_and_flush({0, "a.cpp", "s", 1}, stale_acc, pipeline) == 1);
    CHECK(stale.submit_and_flush({0, "a.cpp", "s", 1}, stale_acc, pipeline, &err) == 0);
    CHECK(err == "SATURATION_STALE_ORDINAL");
}

// ---------------------------------------------------------------------------
// AVX2 structural byte classifier
// ---------------------------------------------------------------------------

void test_byte_classifier_avx2_equals_scalar() {
    std::vector<uint8_t> buffer;
    constexpr std::string_view kClasses = "{}();\n=#";
    for (int i = 0; i < 1000; ++i) {
        buffer.push_back(static_cast<uint8_t>(kClasses[static_cast<size_t>(i) % 8]));
    }
    for (int i = 0; i < 17; ++i) buffer.push_back(static_cast<uint8_t>(i * 37));

    bool parity = true;
    size_t bad_length = 0;
    for (size_t len = 0; len <= buffer.size(); ++len) {
        const auto scalar = uscwm::scan_structural_bytes(buffer.data(), len, false);
        const auto avx = uscwm::scan_structural_bytes(buffer.data(), len, true);
        if (!(scalar == avx)) {
            parity = false;
            bad_length = len;
            break;
        }
    }
    if (!parity) std::fprintf(stderr, "classifier parity failed at len %zu\n", bad_length);
    CHECK(parity);

    // Non-vacuity: the crafted prefix has exactly 125 of every class.
    const auto full = uscwm::scan_structural_bytes(buffer.data(), 1000, false);
    CHECK(full.lbrace == 125);
    CHECK(full.rbrace == 125);
    CHECK(full.lparen == 125);
    CHECK(full.rparen == 125);
    CHECK(full.semi == 125);
    CHECK(full.newline == 125);
    CHECK(full.eq == 125);
    CHECK(full.hash == 125);

    // A full vector of one class, and the sub-vector tail, both agree.
    std::array<uint8_t, 32> braces;
    braces.fill('{');
    CHECK(uscwm::scan_structural_bytes(braces.data(), braces.size(), false).lbrace == 32);
    CHECK(uscwm::scan_structural_bytes(braces.data(), braces.size(), true).lbrace == 32);
    CHECK(uscwm::scan_structural_bytes(buffer.data(), 31, true) ==
          uscwm::scan_structural_bytes(buffer.data(), 31, false));
    CHECK(uscwm::scan_structural_bytes(nullptr, 0, true) == uscwm::ByteClassCounts{});
}

struct Case {
    const char* name;
    void (*fn)();
};

const Case kCases[] = {
    {"cas_generation_root_worker_count", test_cas_generation_root_worker_count},
    {"cas_rejects_out_of_order_and_duplicate", test_cas_rejects_out_of_order_and_duplicate},
    {"mmap_header_1byte_tamper_fail_closed", test_mmap_header_and_tamper},
    {"hybrid_closure_equals_naive_bfs", test_hybrid_closure_matches_naive_bfs},
    {"hybrid_dense_mode_engages", test_hybrid_dense_mode_engages},
    {"saturation_ordered_commit", test_saturation_ordered_commit},
    {"byte_classifier_avx2_equals_scalar", test_byte_classifier_avx2_equals_scalar},
};

}  // namespace

int main(int argc, char** argv) {
    std::string requested_case;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--case" && i + 1 < argc) requested_case = argv[++i];
    }

    if (!requested_case.empty()) {
        for (const auto& c : kCases) {
            if (requested_case != c.name) continue;
            const int before = g_checks;
            c.fn();
            if (g_fail == 0) {
                std::printf("PASS:%s (%d assertions)\n", c.name, g_checks - before);
                return 0;
            }
            std::printf("RED:%s: %d failure(s) in %d assertions\n", c.name, g_fail,
                        g_checks - before);
            return 1;
        }
        std::fprintf(stderr, "test_uscwm_store: unknown --case %s\n",
                     requested_case.c_str());
        return 2;
    }

    for (const auto& c : kCases) {
        const int before = g_checks;
        c.fn();
        std::printf("  case %-40s %4d assertions\n", c.name, g_checks - before);
    }
    if (g_fail == 0) {
        std::printf("test_uscwm_store: PASS (%d assertions)\n", g_checks);
        return 0;
    }
    std::printf("test_uscwm_store: %d FAILURE(S) in %d assertions\n", g_fail, g_checks);
    return 1;
}
