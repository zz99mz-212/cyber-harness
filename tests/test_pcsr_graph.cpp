// Lane W2-PCSR (Plan 31 §4.2 Region 3 / P2): the 64B-aligned mmap PCSR store.
//
// Four proofs, each with a control so a passing line is a measurement:
//   (a) layout + CRC32C tamper: magic CYBCSR03, every section 64B-aligned, and a
//       one-byte flip in the header, in the edge array or in the header's
//       `reserved` word rejects on open with a *typed* PcsrOpenStatus.
//   (b) PMA differential: 6000 random inserts into a deliberately tight PMA,
//       with per-span sorting checked against a std::map reference.
//   (c) zero-allocation k-hop BFS: a counting global operator new proves the
//       BumpArena traversal allocates 0 heap bytes, and its visited set equals a
//       reference BFS on the same random graph.
//   (d) destroyed-object round trip: write, destroy, reopen in a fresh scope and
//       compare both a structural digest and the whole-file CRC32C.
//
// This TU overrides the global allocator (as tests/test_zero_alloc_hotpaths.cpp
// does) so the zero-allocation claim in (c) is runtime-measured, not grepped.

#include "cyber/alloc_guard.hpp"
#include "cyber/core.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <new>
#include <random>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::storage::CyberPcsrEdge;
using cyber::storage::CyberPcsrHeader;
using cyber::storage::PcsrGraph;
using cyber::storage::PcsrOpenStatus;

/* ============================================================================
 * Counting global allocator (test binary only). Only allocations inside a
 * cyber::test::ZeroAllocScope are read; the rest of the test allocates freely.
 * ========================================================================== */
void* operator new(std::size_t sz) {
    cyber::test::note_alloc(sz);
    void* p = std::malloc(sz == 0 ? 1 : sz);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz) { return ::operator new(sz); }

void* operator new(std::size_t sz, std::align_val_t al) {
    const std::size_t alignment = static_cast<std::size_t>(al);
    cyber::test::note_alloc(sz);
    const std::size_t rounded = ((sz == 0 ? 1 : sz) + alignment - 1) / alignment * alignment;
    void* p = std::aligned_alloc(alignment, rounded);
    if (p == nullptr) throw std::bad_alloc();
    return p;
}

void* operator new[](std::size_t sz, std::align_val_t al) { return ::operator new(sz, al); }

void* operator new(std::size_t sz, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, tag);
}
void* operator new(std::size_t sz, std::align_val_t al, const std::nothrow_t&) noexcept {
    try {
        return ::operator new(sz, al);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t sz, std::align_val_t al, const std::nothrow_t& tag) noexcept {
    return ::operator new(sz, al, tag);
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete[](void* p, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete(void* p, std::size_t, std::align_val_t al) noexcept { ::operator delete(p, al); }
void operator delete[](void* p, std::size_t, std::align_val_t al) noexcept {
    ::operator delete(p, al);
}
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete(void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}
void operator delete[](void* p, std::align_val_t al, const std::nothrow_t&) noexcept {
    ::operator delete(p, al);
}

namespace {

test_support::ScratchRoot g_scratch;

const std::string kTmpDir = (g_scratch / "w2_pc").string();
constexpr std::uint32_t kGap = 0xFFFFFFFFu;

int g_failures = 0;

void expect(bool ok, const std::string& what) {
    if (ok) {
        std::printf("[PASS] %s\n", what.c_str());
    } else {
        std::printf("[FAIL] %s\n", what.c_str());
        ++g_failures;
    }
}

fs::path tmp(const char* name) { return fs::path(kTmpDir) / name; }

/* Flip one byte of an on-disk file, bypassing the PCSR API. */
bool flip_byte(const fs::path& path, std::uint64_t offset) {
    const int fd = ::open(path.c_str(), O_RDWR);
    if (fd < 0) return false;
    unsigned char b = 0;
    if (::pread(fd, &b, 1, static_cast<off_t>(offset)) != 1) {
        ::close(fd);
        return false;
    }
    b ^= 0xFFu;
    const bool ok = ::pwrite(fd, &b, 1, static_cast<off_t>(offset)) == 1;
    ::fsync(fd);
    ::close(fd);
    return ok;
}

bool read_header(const fs::path& path, CyberPcsrHeader& out) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    const ssize_t got = ::pread(fd, &out, sizeof(out), 0);
    ::close(fd);
    return got == static_cast<ssize_t>(sizeof(out));
}

std::uint32_t file_crc32c(const fs::path& path) {
    std::vector<unsigned char> bytes(static_cast<std::size_t>(fs::file_size(path)));
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return 0;
    std::size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t got = ::read(fd, bytes.data() + done, bytes.size() - done);
        if (got <= 0) break;
        done += static_cast<std::size_t>(got);
    }
    ::close(fd);
    return cyber::core::crc32c_hw(bytes.data(), done, 0);
}

/* Structural digest: header scalars + offsets + live edges in span order +
 * embeddings. Independent of mmap addresses and of the stored CRCs. */
std::uint32_t structure_crc32c(const PcsrGraph& g) {
    const CyberPcsrHeader* h = g.header();
    const std::uint32_t* offs = g.offsets();
    const CyberPcsrEdge* eds = g.edges();
    std::vector<unsigned char> blob;
    auto push = [&](const void* p, std::size_t n) {
        const auto* b = static_cast<const unsigned char*>(p);
        blob.insert(blob.end(), b, b + n);
    };
    push(h->magic, sizeof(h->magic));
    push(&h->version, sizeof(h->version));
    push(&h->node_count, sizeof(h->node_count));
    push(&h->edge_capacity, sizeof(h->edge_capacity));
    push(&h->edge_live_count, sizeof(h->edge_live_count));
    push(&h->graph_epoch, sizeof(h->graph_epoch));
    push(&h->offsets_byte_off, sizeof(h->offsets_byte_off));
    push(&h->edges_byte_off, sizeof(h->edges_byte_off));
    push(&h->embeds_byte_off, sizeof(h->embeds_byte_off));
    push(offs, (static_cast<std::size_t>(h->node_count) + 1u) * sizeof(std::uint32_t));
    for (std::uint32_t u = 0; u < h->node_count; ++u) {
        for (std::uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
            if (eds[s].dst_cid != kGap) push(&eds[s], sizeof(eds[s]));
        }
    }
    push(g.embeds(), static_cast<std::size_t>(h->node_count) * 16u * sizeof(std::int16_t));
    return cyber::core::crc32c_hw(blob.data(), blob.size(), 0);
}

/* ============================================================================
 * (a) 64B layout, magic, and CRC32C tamper rejection with typed errors.
 * ========================================================================== */
void test_layout_and_tamper() {
    const fs::path path = tmp("layout.pcsr");
    std::error_code ec;
    fs::remove(path, ec);

    constexpr std::uint32_t N = 64;
    constexpr std::uint32_t CAP = 256;
    {
        PcsrGraph g;
        expect(g.create(path.string(), N, CAP), "a: create 64B-aligned PCSR");
        expect(g.last_open_status() == PcsrOpenStatus::Ok, "a: create reports Ok status");
        expect(std::memcmp(g.header()->magic, "CYBCSR03", 8) == 0, "a: header magic is CYBCSR03");

        const CyberPcsrHeader* h = g.header();
        expect(h->offsets_byte_off % 64u == 0, "a: offsets section offset % 64 == 0");
        expect(h->edges_byte_off % 64u == 0, "a: edges section offset % 64 == 0");
        expect(h->embeds_byte_off % 64u == 0, "a: embeds section offset % 64 == 0");
        expect(reinterpret_cast<std::uintptr_t>(g.header()) % 64u == 0,
               "a: mmap base 64B-aligned");
        expect(reinterpret_cast<std::uintptr_t>(g.offsets()) % 64u == 0,
               "a: offsets pointer 64B-aligned");
        expect(reinterpret_cast<std::uintptr_t>(g.edges()) % 64u == 0,
               "a: edges pointer 64B-aligned");
        expect(reinterpret_cast<std::uintptr_t>(g.embeds()) % 64u == 0,
               "a: embeds pointer 64B-aligned");

        for (std::uint32_t i = 0; i < N; ++i) {
            (void)g.insert_edge(i, (i * 7u + 1u) % N, 1, 0, 200);
        }
        expect(g.save(), "a: save sealed graph");
    }

    {
        PcsrGraph g;
        expect(g.open(path.string(), true), "a: clean file reopens");
        expect(g.last_open_status() == PcsrOpenStatus::Ok, "a: clean open status Ok");
    }

    /* Header CRC: flip one byte of graph_epoch (inside the CRC-covered range). */
    {
        const fs::path p = tmp("tamper_header.pcsr");
        fs::copy_file(path, p, fs::copy_options::overwrite_existing, ec);
        expect(flip_byte(p, offsetof(CyberPcsrHeader, graph_epoch)),
               "a: flip one header byte on disk");
        PcsrGraph g;
        expect(!g.open(p.string(), true), "a: header tamper fails closed");
        expect(g.last_open_status() == PcsrOpenStatus::HeaderCrcMismatch,
               std::string("a: header tamper is typed HeaderCrcMismatch (got ") +
                   cyber::storage::pcsr_open_status_name(g.last_open_status()) + ")");
    }

    /* Magic: a bad magic is reported as BadMagic before CRC. */
    {
        const fs::path p = tmp("tamper_magic.pcsr");
        fs::copy_file(path, p, fs::copy_options::overwrite_existing, ec);
        expect(flip_byte(p, 0), "a: flip magic byte on disk");
        PcsrGraph g;
        expect(!g.open(p.string(), true), "a: magic tamper fails closed");
        expect(g.last_open_status() == PcsrOpenStatus::BadMagic,
               "a: magic tamper is typed BadMagic");
    }

    /* Header `reserved` is outside the 56-byte header CRC by ABI; the meta
     * header behind it still identifies the file as tampered, not legacy. */
    {
        const fs::path p = tmp("tamper_reserved.pcsr");
        fs::copy_file(path, p, fs::copy_options::overwrite_existing, ec);
        expect(flip_byte(p, offsetof(CyberPcsrHeader, reserved)),
               "a: flip header reserved byte on disk");
        PcsrGraph g;
        expect(!g.open(p.string(), true), "a: reserved-word tamper fails closed");
        expect(g.last_open_status() == PcsrOpenStatus::HeaderFieldMismatch,
               "a: reserved-word tamper is typed HeaderFieldMismatch");
    }

    /* Edge array CRC: flip one byte inside the edges section. */
    {
        CyberPcsrHeader h{};
        expect(read_header(path, h), "a: read header for edge offset");
        const fs::path p = tmp("tamper_edge.pcsr");
        fs::copy_file(path, p, fs::copy_options::overwrite_existing, ec);
        expect(flip_byte(p, h.edges_byte_off + 3u), "a: flip one edge-array byte on disk");
        PcsrGraph g;
        expect(!g.open(p.string(), true), "a: edge tamper fails closed");
        expect(g.last_open_status() == PcsrOpenStatus::EdgeCrcMismatch,
               std::string("a: edge tamper is typed EdgeCrcMismatch (got ") +
                   cyber::storage::pcsr_open_status_name(g.last_open_status()) + ")");
    }
}

/* ============================================================================
 * (b) PMA differential vs std::map over 6000 random inserts.
 * ========================================================================== */
using RefKey = std::tuple<std::uint32_t, std::uint32_t, std::uint16_t>; // src, dst, rel
struct RefEdge {
    std::uint8_t family = 0;
    std::uint8_t confidence = 0;
};

bool verify_pma(const PcsrGraph& g, const std::map<RefKey, RefEdge>& ref,
                std::uint32_t n, const std::string& tag) {
    const std::uint32_t* offs = g.offsets();
    const CyberPcsrEdge* eds = g.edges();
    std::size_t live = 0;
    std::size_t matched = 0;
    bool sorted = true;
    bool exact = true;

    for (std::uint32_t u = 0; u < n; ++u) {
        bool have_prev = false;
        std::uint32_t prev_dst = 0;
        std::uint16_t prev_rel = 0;
        for (std::uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
            const CyberPcsrEdge& e = eds[s];
            if (e.dst_cid == kGap) continue;
            ++live;
            if (have_prev &&
                !(prev_dst < e.dst_cid || (prev_dst == e.dst_cid && prev_rel < e.rel_id))) {
                sorted = false;
            }
            prev_dst = e.dst_cid;
            prev_rel = e.rel_id;
            have_prev = true;

            const auto it = ref.find(RefKey{u, e.dst_cid, e.rel_id});
            if (it == ref.end() || it->second.family != e.family_id ||
                it->second.confidence != e.confidence_q8) {
                exact = false;
            } else {
                ++matched;
            }
        }
    }

    const bool ok = sorted && exact && live == ref.size() && matched == ref.size() &&
                    g.edge_live_count() == ref.size();
    if (!ok) {
        std::printf("       [%s] sorted=%d exact=%d live=%zu ref=%zu matched=%zu hdr_live=%u\n",
                    tag.c_str(), sorted ? 1 : 0, exact ? 1 : 0, live, ref.size(), matched,
                    g.edge_live_count());
    }
    return ok;
}

void test_pma_differential() {
    const fs::path path = tmp("pma.pcsr");
    std::error_code ec;
    fs::remove(path, ec);

    constexpr std::uint32_t N = 256;
    PcsrGraph g;
    expect(g.create(path.string(), N, N * 2u), "b: create tight-PMA graph (2 slots/node)");

    std::map<RefKey, RefEdge> ref;
    std::mt19937 rng(0xC5A5u);
    std::uint32_t ops = 0;
    bool all_inserts_ok = true;
    for (std::uint32_t i = 0; i < 6000; ++i) {
        const std::uint32_t src = rng() % N;
        const std::uint32_t dst = rng() % N;
        const std::uint16_t rel = static_cast<std::uint16_t>(1u + rng() % 4u);
        const std::uint8_t family = static_cast<std::uint8_t>(rng() % 15u);
        const std::uint8_t conf = static_cast<std::uint8_t>(rng() % 256u);
        if (!g.insert_edge(src, dst, rel, family, conf)) {
            all_inserts_ok = false;
            break;
        }
        ref[RefKey{src, dst, rel}] = RefEdge{family, conf};
        ++ops;
        if (i % 1000u == 999u) {
            expect(verify_pma(g, ref, N, "checkpoint " + std::to_string(i + 1u)),
                   "b: PMA differential at op " + std::to_string(i + 1u));
        }
    }
    expect(all_inserts_ok, "b: all random inserts accepted");
    expect(ops >= 5000u, "b: exercised >= 5000 random ops (" + std::to_string(ops) + ")");
    expect(verify_pma(g, ref, N, "final"), "b: PMA differential at end");

    bool gap_seen = false;
    const std::uint32_t* offs = g.offsets();
    for (std::uint32_t u = 0; u < N; ++u) {
        std::uint32_t live = 0;
        for (std::uint32_t s = offs[u]; s < offs[u + 1u]; ++s) {
            if (g.edges()[s].dst_cid != kGap) ++live;
        }
        if (offs[u + 1u] - offs[u] > live) gap_seen = true;
    }
    expect(gap_seen, "b: PMA gaps survived the insert workload");
    expect(g.edge_live_count() == ref.size(), "b: header live count == reference size");
    std::printf("[INFO] b: ops=%u nodes=%u live=%u capacity=%u file_bytes=%llu\n", ops, N,
                g.edge_live_count(), g.edge_capacity(),
                static_cast<unsigned long long>(fs::file_size(path)));
}

/* ============================================================================
 * (c) Zero-allocation k-hop BFS with a reference BFS oracle.
 * ========================================================================== */
std::vector<std::uint32_t> reference_bfs(const std::vector<std::vector<std::uint32_t>>& adj,
                                        std::uint32_t root, std::uint32_t hops) {
    std::set<std::uint32_t> visited;
    std::vector<std::uint32_t> frontier{root};
    visited.insert(root);
    for (std::uint32_t h = 0; h < hops && !frontier.empty(); ++h) {
        std::vector<std::uint32_t> next;
        for (const std::uint32_t u : frontier) {
            for (const std::uint32_t v : adj[u]) {
                if (visited.insert(v).second) next.push_back(v);
            }
        }
        frontier.swap(next);
    }
    return std::vector<std::uint32_t>(visited.begin(), visited.end()); // sorted
}

void test_zero_alloc_bfs() {
    const fs::path path = tmp("bfs.pcsr");
    std::error_code ec;
    fs::remove(path, ec);

    constexpr std::uint32_t N = 512;
    PcsrGraph g;
    expect(g.create(path.string(), N, N * 4u), "c: create BFS graph");

    std::mt19937 rng(0xBF5u);
    std::vector<std::vector<std::uint32_t>> adj(N);
    for (std::uint32_t i = 0; i < 4000; ++i) {
        const std::uint32_t u = rng() % N;
        const std::uint32_t v = rng() % N;
        if (g.insert_edge(u, v, static_cast<std::uint16_t>(1u + rng() % 3u), 0, 255)) {
            adj[u].push_back(v);
        }
    }
    for (auto& row : adj) {
        std::sort(row.begin(), row.end());
        row.erase(std::unique(row.begin(), row.end()), row.end());
    }

    bool oracle_ok = true;
    for (const std::uint32_t root : {0u, 17u, 100u, 511u}) {
        for (const std::uint32_t hops : {0u, 1u, 2u, 3u, 5u}) {
            cyber::core::BumpArena arena(1u << 20);
            std::vector<std::uint32_t> out(N);
            const std::uint32_t found = g.bfs_k_hops(root, hops, arena, out.data(), N);
            out.resize(found);
            std::sort(out.begin(), out.end());
            const std::vector<std::uint32_t> want = reference_bfs(adj, root, hops);
            if (out != want) {
                oracle_ok = false;
                std::printf("       [c] root=%u hops=%u graph=%zu ref=%zu\n", root, hops,
                            out.size(), want.size());
            }
        }
    }
    expect(oracle_ok, "c: BFS visited set == reference BFS on 20 root/hop pairs");

    /* Negative control: the counter must see a silent std::string allocation. */
    {
        bool caught = false;
        {
            cyber::test::ZeroAllocScope scope;
            std::string forced(256, 'x');
            caught = scope.allocations_since_start() >= 1 && scope.bytes_since_start() >= 256;
            (void)forced;
        }
        expect(caught, "c: negative control - std::string(256,'x') is counted");
    }

    /* Measured zero-allocation BFS: arena storage is pre-allocated outside. */
    cyber::core::BumpArena arena(1u << 20);
    std::vector<std::uint32_t> out(N);
    std::uint64_t allocs = 0;
    std::uint64_t bytes = 0;
    std::uint32_t found = 0;
    std::size_t arena_used = 0;
    {
        cyber::test::ZeroAllocScope scope;
        found = g.bfs_k_hops(0, 5, arena, out.data(), N);
        allocs = scope.allocations_since_start();
        bytes = scope.bytes_since_start();
        arena_used = arena.used();
    }
    expect(found > 0, "c: zero-alloc BFS found nodes");
    expect(allocs == 0 && bytes == 0,
           "c: BFS allocated 0 heap bytes (allocs=" + std::to_string(allocs) +
               " bytes=" + std::to_string(bytes) + ")");
    expect(arena_used > 0 && arena_used <= arena.capacity(),
           "c: BFS used the BumpArena (" + std::to_string(arena_used) + " bytes)");
}

/* ============================================================================
 * (d) Destroyed-object round trip: structure + whole-file checksum.
 * ========================================================================== */
void test_destroyed_roundtrip() {
    const fs::path path = tmp("roundtrip.pcsr");
    std::error_code ec;
    fs::remove(path, ec);

    constexpr std::uint32_t N = 128;
    std::uint32_t digest_before = 0;
    std::uint32_t file_before = 0;
    std::uint32_t header_crc_before = 0;
    std::uint32_t live_before = 0;
    std::uint64_t epoch_before = 0;
    {
        PcsrGraph g;
        expect(g.create(path.string(), N, N * 4u), "d: create round-trip graph");
        std::mt19937 rng(0xD00Du);
        for (std::uint32_t i = 0; i < 1500; ++i) {
            const std::uint32_t u = rng() % N;
            const std::uint32_t v = rng() % N;
            (void)g.insert_edge(u, v, static_cast<std::uint16_t>(1u + rng() % 5u),
                                static_cast<std::uint8_t>(rng() % 15u),
                                static_cast<std::uint8_t>(rng() % 256u));
        }
        expect(g.tombstone_node(7), "d: tombstone node 7");
        expect(g.tombstone_node(42), "d: tombstone node 42");
        expect(g.save(), "d: save before destroy");
        digest_before = structure_crc32c(g);
        file_before = file_crc32c(path);
        header_crc_before = g.header()->header_crc32c;
        live_before = g.edge_live_count();
        epoch_before = g.graph_epoch();
    } // PcsrGraph destroyed, mmap unmapped, file closed

    {
        PcsrGraph g;
        expect(g.open(path.string(), true), "d: reopen from disk in a fresh scope");
        expect(g.last_open_status() == PcsrOpenStatus::Ok, "d: reopen status Ok");
        expect(g.node_count() == N, "d: node count identical");
        expect(g.edge_live_count() == live_before, "d: live edge count identical");
        expect(g.graph_epoch() == epoch_before, "d: graph epoch identical");
        expect(g.header()->header_crc32c == header_crc_before, "d: header CRC identical");
        expect(structure_crc32c(g) == digest_before, "d: structural digest identical");
        expect(file_crc32c(path) == file_before, "d: whole-file CRC32C identical");
        expect(g.is_tombstoned(7) && g.is_tombstoned(42), "d: tombstones survived");
        std::printf("[INFO] d: nodes=%u live=%u epoch=%llu structure_crc=%08x file_crc=%08x\n",
                    g.node_count(), g.edge_live_count(),
                    static_cast<unsigned long long>(g.graph_epoch()), digest_before,
                    file_before);
    }
}

/* ============================================================================
 * (e) Reverse CSR + attribute columns + generation seal on a 5k/40k graph.
 *
 * The reverse index is a second PMA keyed by destination; the oracle is a
 * brute-force scan of the recorded edge set. After random inserts AND deletes
 * we re-assert 100 random vertices, then round-trip edge/node attributes
 * through save + reopen, and prove the k-hop BFS still allocates 0 heap bytes.
 * ========================================================================== */
struct AttrRec {
    std::uint32_t src;
    std::uint32_t dst;
    std::uint16_t rel;
    cyber::storage::CyberPcsrEdgeAttr attr;
};

void test_reverse_attrs_and_generation() {
    const fs::path path = tmp("reverse.pcsr");
    std::error_code ec;
    fs::remove(path, ec);

    constexpr std::uint32_t N = 5000;
    constexpr std::uint32_t E = 40000;
    PcsrGraph g;
    expect(g.create(path.string(), N, E * 2u), "e: create 5k-node / 40k-edge graph");
    expect(g.has_reverse(), "e: reverse index present after create");
    expect(std::string(g.reverse_status()) == "OK", "e: reverse status OK");

    std::mt19937 rng(0xB23u);
    std::set<std::tuple<std::uint32_t, std::uint32_t, std::uint16_t>> live;
    std::uint32_t inserted = 0;
    for (std::uint32_t attempt = 0; attempt < E * 4u && inserted < E; ++attempt) {
        const std::uint32_t u = rng() % N;
        const std::uint32_t v = rng() % N;
        const std::uint16_t rel = static_cast<std::uint16_t>(1u + rng() % 4u);
        const auto key = std::make_tuple(u, v, rel);
        if (live.count(key)) continue;
        const std::uint8_t fam = static_cast<std::uint8_t>(rng() % 15u);
        const std::uint8_t conf = static_cast<std::uint8_t>(rng() % 256u);
        if (!g.insert_edge(u, v, rel, fam, conf)) break;
        live.insert(key);
        ++inserted;
    }
    expect(inserted == E, "e: inserted 40000 unique random edges (" +
                              std::to_string(inserted) + ")");
    expect(g.edge_live_count() == live.size(), "e: forward live count == reference");
    expect(g.reverse_edge_count() == live.size(), "e: reverse live count == reference");

    auto brute = [&](std::uint32_t v) {
        std::vector<std::uint32_t> r;
        for (const auto& k : live) {
            if (std::get<1>(k) == v) r.push_back(std::get<0>(k));
        }
        std::sort(r.begin(), r.end());
        return r;
    };

    std::vector<std::uint32_t> buf(N);
    auto check_reverse = [&](const std::string& tag) {
        bool ok = true;
        for (int i = 0; i < 100; ++i) {
            const std::uint32_t v = rng() % N;
            const std::uint32_t cnt = g.reverse_neighbors(v, buf.data(), N);
            std::vector<std::uint32_t> got(buf.begin(),
                                           buf.begin() + std::min<std::size_t>(cnt, N));
            std::sort(got.begin(), got.end());
            const std::vector<std::uint32_t> want = brute(v);
            if (got != want) {
                ok = false;
                std::printf("       [e] %s: v=%u got=%zu want=%zu\n", tag.c_str(), v,
                            got.size(), want.size());
                break;
            }
        }
        expect(ok, tag);
    };
    check_reverse("e: reverse_neighbors == brute force for 100 random v (after inserts)");

    /* Generation is a SEAL: mutations bump graph_epoch but not the published
     * generation until seal_generation()/save(). */
    const std::uint64_t sealed_before = g.generation();
    expect(sealed_before <= g.graph_epoch(), "e: sealed generation never ahead of epoch");
    (void)g.insert_edge(1, 2, 9, 3, 77);
    live.insert(std::make_tuple(1u, 2u, 9u));
    expect(g.generation() == sealed_before, "e: sealed generation unchanged by mutation");
    expect(g.seal_generation(), "e: seal_generation succeeds");
    expect(g.generation() == g.graph_epoch(), "e: sealed generation == graph_epoch after seal");

    /* Random deletion from both directions, then re-assert. */
    std::vector<std::tuple<std::uint32_t, std::uint32_t, std::uint16_t>> victims(
        live.begin(), live.end());
    std::shuffle(victims.begin(), victims.end(), rng);
    std::uint32_t deleted = 0;
    for (std::size_t i = 0; i < victims.size() && deleted < 2000; ++i) {
        const auto [u, v, rel] = victims[i];
        if (g.remove_edge(u, v, rel)) {
            live.erase(std::make_tuple(u, v, rel));
            ++deleted;
        }
    }
    expect(deleted == 2000, "e: removed 2000 random edges from both directions");
    expect(g.edge_live_count() == live.size(), "e: forward live count after deletes");
    expect(g.reverse_edge_count() == live.size(), "e: reverse live count after deletes");
    check_reverse("e: reverse_neighbors == brute force for 100 random v (after deletes)");

    /* Attribute columns round-trip through save + reopened mmap. */
    std::vector<AttrRec> attr_recs;
    std::vector<std::pair<std::uint32_t, cyber::storage::CyberPcsrNodeAttr>> node_recs;
    std::uint32_t attr_seq = 1;
    for (const auto& k : live) {
        if (attr_recs.size() >= 128) break;
        const auto [u, v, rel] = k;
        cyber::storage::CyberPcsrEdgeAttr a{};
        a.confidence_q16 = static_cast<std::uint16_t>(attr_seq * 257u);
        a.rel_kind = static_cast<std::uint16_t>(attr_seq % 7u);
        a.provenance_id = 0xE0000000u + attr_seq;
        expect(g.set_edge_attr(u, v, rel, a),
               "e: set_edge_attr #" + std::to_string(attr_seq));
        attr_recs.push_back(AttrRec{u, v, rel, a});
        ++attr_seq;
    }
    for (std::uint32_t i = 0; i < 64; ++i) {
        cyber::storage::CyberPcsrNodeAttr a{};
        a.provenance_id = 0x90000000u + i;
        a.confidence_q16 = static_cast<std::uint16_t>(i * 1000u);
        a.flags = static_cast<std::uint16_t>(i & 0x3u);
        if (g.set_node_attr(i * 7u, a)) node_recs.emplace_back(i * 7u, a);
    }
    expect(attr_recs.size() == 128, "e: set 128 edge attributes");
    expect(node_recs.size() == 64, "e: set 64 node attributes");
    expect(g.save(), "e: save sealed graph before reopen");

    {
        PcsrGraph ro;
        expect(ro.open(path.string(), true), "e: reopen read-only");
        expect(std::string(ro.reverse_status()) == "OK", "e: reverse index survived reopen");
        bool attrs_ok = true;
        for (const AttrRec& r : attr_recs) {
            bool found = false;
            const auto a = ro.edge_attr(r.src, r.dst, r.rel, &found);
            if (!found || a.confidence_q16 != r.attr.confidence_q16 ||
                a.rel_kind != r.attr.rel_kind || a.provenance_id != r.attr.provenance_id) {
                attrs_ok = false;
                break;
            }
        }
        expect(attrs_ok, "e: 128 edge attributes survive save/load");
        bool node_ok = true;
        for (const auto& [cid, want] : node_recs) {
            bool found = false;
            const auto got = ro.node_attr(cid, &found);
            if (!found || got.provenance_id != want.provenance_id ||
                got.confidence_q16 != want.confidence_q16 || got.flags != want.flags) {
                node_ok = false;
                break;
            }
        }
        expect(node_ok, "e: 64 node attributes survive save/load");

        /* Zero-allocation k-hop BFS on the big graph, arena scratch only. */
        cyber::core::BumpArena arena(8u << 20);
        std::vector<std::uint32_t> out(N);
        std::uint64_t allocs = 0;
        std::uint64_t bytes = 0;
        std::uint32_t found = 0;
        {
            cyber::test::ZeroAllocScope scope;
            found = ro.bfs_k_hops(0, 3, arena, out.data(), N);
            allocs = scope.allocations_since_start();
            bytes = scope.bytes_since_start();
        }
        expect(found > 0, "e: k-hop BFS on 5k graph found nodes");
        expect(allocs == 0 && bytes == 0,
               "e: k-hop BFS allocated 0 heap bytes (allocs=" + std::to_string(allocs) +
                   " bytes=" + std::to_string(bytes) + ")");
        expect(arena.used() > 0 && arena.used() <= arena.capacity(),
               "e: k-hop BFS used the BumpArena scratch");
        std::printf("[INFO] e: nodes=%u live=%u reverse=%u sealed_gen=%llu arena_used=%zu\n",
                    ro.node_count(), ro.edge_live_count(), ro.reverse_edge_count(),
                    static_cast<unsigned long long>(ro.generation()), arena.used());
    }

    /* Backward compatibility: a pre-reverse file (truncated at the meta
     * region) stays loadable. Read-only reports typed NODATA; read-write
     * upgrades the extension in place. */
    auto legacy_end_of = [&](const CyberPcsrHeader& h) {
        const std::uint64_t meta_off =
            (h.embeds_byte_off + static_cast<std::uint64_t>(h.node_count) * 16u * 2u +
             63ull) & ~63ull;
        const std::uint64_t meta_bytes = 64ull +
            static_cast<std::uint64_t>(h.node_count) * 8ull +
            static_cast<std::uint64_t>(h.edge_capacity) * 4ull;
        return (meta_off + meta_bytes + 63ull) & ~63ull;
    };
    CyberPcsrHeader hh{};
    expect(read_header(path, hh), "e: read header for legacy truncation");
    {
        const fs::path legacy = tmp("legacy.pcsr");
        fs::copy_file(path, legacy, fs::copy_options::overwrite_existing, ec);
        fs::resize_file(legacy, legacy_end_of(hh), ec);
        PcsrGraph ro;
        expect(ro.open(legacy.string(), true), "e: legacy file opens read-only");
        expect(!ro.has_reverse(), "e: legacy file has no reverse index");
        expect(std::string(ro.reverse_status()) == "NODATA:legacy-layout",
               "e: legacy reverse status is typed NODATA:legacy-layout");
        std::uint32_t one = 0;
        expect(ro.reverse_neighbors(0, &one, 1) == 0, "e: legacy reverse query is empty");
    }
    {
        const fs::path legacy_rw = tmp("legacy_rw.pcsr");
        fs::copy_file(path, legacy_rw, fs::copy_options::overwrite_existing, ec);
        fs::resize_file(legacy_rw, legacy_end_of(hh), ec);
        PcsrGraph rw;
        expect(rw.open(legacy_rw.string(), false), "e: legacy file opens read-write");
        expect(rw.has_reverse(), "e: read-write open upgraded the legacy file");
        expect(rw.reverse_edge_count() == rw.edge_live_count(),
               "e: upgraded reverse index matches forward live count");
    }
}

} // namespace

int main() {
    std::error_code ec;
    fs::create_directories(kTmpDir, ec);

    std::printf("== PCSR store proofs (Lane W2-PCSR) ==\n");
    test_layout_and_tamper();
    test_pma_differential();
    test_zero_alloc_bfs();
    test_destroyed_roundtrip();
    test_reverse_attrs_and_generation();

    if (g_failures == 0) {
        std::printf("PCSR PROOFS: PASS\n");
        return 0;
    }
    std::printf("PCSR PROOFS: FAIL (%d)\n", g_failures);
    return 1;
}
