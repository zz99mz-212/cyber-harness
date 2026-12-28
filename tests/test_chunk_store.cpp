/* test_chunk_store.cpp - standalone tests for the refcounted content-addressed
 * chunk store (U08): dedupe, release, restart, GC, short-read/sparse safety,
 * corruption detection, determinism, and a measured reclaim experiment.
 *
 *   ./chunk_test            unit tests
 *   ./chunk_test --reclaim  measured cross-tree dedupe/reclaim under the
 *                           per-process scratch root
 */
#include "cyber/core.hpp"
#include "cyber/storage.hpp"

#include "scratch_root.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <random>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::storage::ChunkStore;

namespace {

test_support::ScratchRoot g_scratch;
const fs::path kScratch = g_scratch.path(); /* this process's scratch root */
const fs::path kChunkUnit = kScratch / "chunk_unit";

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                             \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)   \
                      << "\n";                                                       \
            ++g_failed;                                                              \
            return false;                                                            \
        }                                                                            \
    } while (0)

fs::path fresh_dir(const fs::path& base, const std::string& name) {
    fs::path p = base / name;
    std::error_code ec;
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

std::vector<uint8_t> make_payload(size_t len, uint32_t seed) {
    std::vector<uint8_t> v(len);
    std::mt19937 rng(seed);
    for (auto& b : v) b = static_cast<uint8_t>(rng());
    return v;
}

uint64_t allocated_of(const fs::path& p) {
    std::error_code ec;
    if (!fs::exists(p, ec)) return 0;
    uint64_t total = 0;
    for (const auto& e : fs::recursive_directory_iterator(p, ec)) {
        if (!e.is_regular_file(ec)) continue;
        struct stat st {};
        if (::stat(e.path().c_str(), &st) == 0) total += static_cast<uint64_t>(st.st_blocks) * 512ULL;
    }
    return total;
}

uint64_t apparent_of(const fs::path& p) {
    std::error_code ec;
    if (!fs::exists(p, ec)) return 0;
    uint64_t total = 0;
    for (const auto& e : fs::recursive_directory_iterator(p, ec)) {
        if (e.is_regular_file(ec)) total += static_cast<uint64_t>(e.file_size(ec));
    }
    return total;
}

size_t count_suffix(const fs::path& dir, const std::string& suffix) {
    std::error_code ec;
    size_t n = 0;
    if (!fs::exists(dir, ec)) return 0;
    for (const auto& e : fs::recursive_directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        std::string name = e.path().filename().string();
        if (name.size() >= suffix.size() && name.substr(name.size() - suffix.size()) == suffix) ++n;
    }
    return n;
}

fs::path first_with_suffix(const fs::path& dir, const std::string& suffix) {
    std::error_code ec;
    for (const auto& e : fs::recursive_directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        std::string name = e.path().filename().string();
        if (name.size() >= suffix.size() && name.substr(name.size() - suffix.size()) == suffix) {
            return e.path();
        }
    }
    return {};
}

/* ------------------------------------------------------------------------- */
bool test_dedupe() {
    fs::path dir = fresh_dir(kChunkUnit, "dedupe");
    ChunkStore store(dir.string());
    auto payload = make_payload(1024 * 1024, 7);

    std::string err;
    std::string id1 = store.put(payload.data(), payload.size(), &err);
    CHECK(id1.size() == 64, "first put failed: " + err);
    uint64_t chunks_after_first = allocated_of(dir / "chunks");

    std::string id2 = store.put(payload.data(), payload.size(), &err);
    CHECK(id2 == id1, "duplicate put returned a different id");
    CHECK(store.refcount(id1) == 2, "refcount should be 2 after duplicate put");
    CHECK(count_suffix(dir / "chunks", ".chunk") == 1, "duplicate payload must have one chunk blob");
    CHECK(allocated_of(dir / "chunks") == chunks_after_first,
          "duplicate put must not allocate more chunk bytes (st_blocks)");

    std::vector<uint8_t> out;
    CHECK(store.get(id1, out, &err), "get failed: " + err);
    CHECK(out == payload, "roundtrip mismatch");

    auto st = store.ref_stats();
    CHECK(st.live_blobs == 1 && st.total_refs == 2, "ref stats mismatch");
    ++g_passed;
    std::cout << "[PASS] dedupe (same id, refcount 2, one physical chunk, "
              << allocated_of(dir / "chunks") << " allocated bytes)\n";
    return true;
}

bool test_release() {
    fs::path dir = fresh_dir(kChunkUnit, "release");
    ChunkStore store(dir.string());
    auto payload = make_payload(300 * 1024, 11);
    std::string err;
    std::string id = store.put(payload.data(), payload.size(), &err);
    CHECK(!id.empty(), "put failed: " + err);
    CHECK(!store.put(payload.data(), payload.size(), &err).empty(), "second put failed");

    CHECK(store.release(id, &err), "first release failed: " + err);
    CHECK(store.refcount(id) == 1, "refcount should be 1");
    CHECK(store.contains(id), "blob must survive at refcount 1");
    std::vector<uint8_t> out;
    CHECK(store.get(id, out, &err), "get at refcount 1 failed: " + err);

    CHECK(store.release(id, &err), "second release failed: " + err);
    CHECK(store.refcount(id) == 0, "refcount should be 0");
    CHECK(!store.contains(id), "blob must be deleted at refcount 0");
    CHECK(!store.get(id, out, &err), "get after zero refcount must fail");
    CHECK(count_suffix(dir / "chunks", ".chunk") == 0, "chunks must be reclaimed at zero");
    CHECK(!store.release(id, &err), "release below zero must fail");

    ++g_passed;
    std::cout << "[PASS] release (survives at 1, blob+chunks deleted at 0, no negative refcount)\n";
    return true;
}

bool test_restart_roundtrip() {
    fs::path dir = fresh_dir(kChunkUnit, "restart");
    auto payload = make_payload(200 * 1024, 13);
    std::string id;
    {
        ChunkStore store(dir.string());
        std::string err;
        id = store.put(payload.data(), payload.size(), &err);
        CHECK(!id.empty(), "put 1 failed: " + err);
        CHECK(!store.put(payload.data(), payload.size(), &err).empty(), "put 2 failed");
        CHECK(store.compact_ledger(&err), "compaction failed: " + err);
    }
    {
        ChunkStore store(dir.string());
        CHECK(store.refcount(id) == 2, "refcount lost across restart (after compaction)");
        std::string err;
        CHECK(store.release(id, &err), "release failed: " + err);
    }
    {
        /* Torn trailing record must be ignored, never double counted. */
        std::ofstream ofs(dir / "ledger" / "refs.journal", std::ios::binary | std::ios::app);
        ofs << "+ " << id; /* no newline */
    }
    {
        ChunkStore store(dir.string());
        CHECK(store.refcount(id) == 1, "torn journal tail was counted");
        std::vector<uint8_t> out;
        std::string err;
        CHECK(store.get(id, out, &err), "get after restart failed: " + err);
        CHECK(out == payload, "payload mismatch after restart");
        CHECK(store.release(id, &err), "final release failed: " + err);
    }
    {
        ChunkStore store(dir.string());
        CHECK(store.refcount(id) == 0, "zero refcount not persisted");
        CHECK(!store.contains(id), "blob should be gone after final release");
    }
    ++g_passed;
    std::cout << "[PASS] restart round-trip (ledger replay, compaction, torn tail ignored)\n";
    return true;
}

bool test_gc_orphans_only() {
    fs::path root = kChunkUnit;
    fs::path dir_a = fresh_dir(root, "gc_a");
    fs::path dir_b = fresh_dir(root, "gc_b");
    auto live = make_payload(256 * 1024, 17);
    auto orphan = make_payload(256 * 1024, 19);

    std::string live_id, orphan_id;
    {
        ChunkStore a(dir_a.string());
        std::string err;
        live_id = a.put(live.data(), live.size(), &err);
        CHECK(!live_id.empty(), "live put failed: " + err);
    }
    {
        ChunkStore b(dir_b.string());
        std::string err;
        orphan_id = b.put(orphan.data(), orphan.size(), &err);
        CHECK(!orphan_id.empty(), "orphan put failed: " + err);
        /* Simulate a crash before the ledger append: keep the blob, drop its ledger. */
        std::error_code ec;
        fs::remove(dir_b / "ledger" / "refs.journal", ec);
    }
    /* Copy the unledgered blob into A, as recovery would find it on disk. */
    std::error_code ec;
    for (const auto& e : fs::recursive_directory_iterator(dir_b / "chunks", ec)) {
        if (!e.is_regular_file(ec)) continue;
        fs::path rel = fs::relative(e.path(), dir_b);
        fs::create_directories((dir_a / rel).parent_path(), ec);
        fs::copy_file(e.path(), dir_a / rel, fs::copy_options::overwrite_existing, ec);
    }
    for (const auto& e : fs::directory_iterator(dir_b / "manifests", ec)) {
        if (!e.is_regular_file(ec)) continue;
        fs::copy_file(e.path(), dir_a / "manifests" / e.path().filename(),
                      fs::copy_options::overwrite_existing, ec);
    }

    ChunkStore a(dir_a.string());
    auto q = a.gc(3600);
    CHECK(q.quarantined >= 1, "recent orphan should be quarantined, not freed");
    CHECK(a.contains(orphan_id), "quarantined orphan must survive");

    auto r = a.gc(0);
    CHECK(r.manifests_removed >= 1, "orphan manifest not swept");
    CHECK(r.chunks_removed >= 1, "orphan chunk not swept");
    CHECK(!a.contains(orphan_id), "orphan manifest still present");
    CHECK(a.contains(live_id), "GC deleted a live blob (violates CW_CHUNK_GC_LIVE_DELETE)");
    CHECK(a.refcount(live_id) == 1, "live refcount changed by GC");
    std::vector<uint8_t> out;
    std::string err;
    CHECK(a.get(live_id, out, &err), "live blob unreadable after GC: " + err);
    CHECK(out == live, "live payload changed by GC");

    auto dry = a.gc(0, true);
    CHECK(dry.chunks_removed == 0, "nothing should remain to sweep");
    ++g_passed;
    std::cout << "[PASS] GC orphans only (quarantine honored, live blob untouched, "
              << r.allocated_bytes_freed << " allocated bytes reclaimed)\n";
    return true;
}

bool test_short_read_and_sparse() {
    fs::path dir = fresh_dir(kChunkUnit, "shortread");
    std::string err;

    /* Empty payload. */
    {
        ChunkStore store(dir.string(), 1ULL << 30, 0);
        std::string empty_id = store.put("", 0, &err);
        CHECK(empty_id.size() == 64, "empty put failed: " + err);
        std::vector<uint8_t> out;
        CHECK(store.get(empty_id, out, &err), "empty get failed: " + err);
        CHECK(out.empty(), "empty payload not empty");
    }

    /* Truncated chunk file: must fail cleanly, never read out of bounds. */
    {
        fs::path d2 = fresh_dir(kChunkUnit, "shortread2");
        ChunkStore store(d2.string(), 1ULL << 30, 0);
        auto p = make_payload(64 * 1024, 23);
        std::string id = store.put(p.data(), p.size(), &err);
        CHECK(!id.empty(), "put failed: " + err);
        fs::path chunk = first_with_suffix(d2 / "chunks", ".chunk");
        CHECK(!chunk.empty(), "chunk file not found");
        std::error_code ec;
        fs::resize_file(chunk, 64 + 5, ec);
        CHECK(!ec, "resize failed");
        std::vector<uint8_t> out;
        CHECK(!store.get(id, out, &err), "truncated chunk must fail");
        CHECK(out.empty(), "truncated chunk returned data");
        CHECK(err.find("Truncated") != std::string::npos, "expected truncation error, got: " + err);
    }

    /* Corrupted header claiming an oversized payload: rejected before allocating. */
    {
        fs::path d3 = fresh_dir(kChunkUnit, "shortread3");
        ChunkStore store(d3.string(), 1ULL << 30, 0);
        auto p = make_payload(4096, 29);
        std::string id = store.put(p.data(), p.size(), &err);
        CHECK(!id.empty(), "put failed: " + err);
        fs::path chunk = first_with_suffix(d3 / "chunks", ".chunk");
        uint64_t bogus = ChunkStore::kChunkSizeBytes * 2;
        {
            std::fstream fs(chunk, std::ios::in | std::ios::out | std::ios::binary);
            fs.seekp(16); /* magic[14] + flags[2] */
            fs.write(reinterpret_cast<const char*>(&bogus), sizeof(bogus));
        }
        std::vector<uint8_t> out;
        CHECK(!store.get(id, out, &err), "oversized header must fail");
        CHECK(err.find("exceeds") != std::string::npos, "expected bound error, got: " + err);
    }

    /* Sparse chunk: a hole of zeros must hash and read correctly. */
    {
        fs::path d4 = fresh_dir(kChunkUnit, "sparse");
        ChunkStore store(d4.string(), 1ULL << 30, 0);
        const size_t len = 256 * 1024;
        std::vector<uint8_t> zeros(len, 0);
        std::string csha = cyber::core::sha256_hex(cyber::core::sha256_scalar(zeros.data(), zeros.size()));
        std::string blob = cyber::core::sha256_hex(cyber::core::sha256_scalar(zeros.data(), zeros.size()));

        fs::create_directories(d4 / "chunks" / csha.substr(0, 2));
        fs::path chunk = d4 / "chunks" / csha.substr(0, 2) / (csha + ".chunk");
        char hdr[64] = {};
        std::memcpy(hdr, ChunkStore::kChunkMagic, ChunkStore::kChunkMagicLen);
        uint16_t flags = 0;
        uint64_t payload_len = len;
        uint32_t crc = cyber::core::crc32c_hw(zeros.data(), zeros.size(), 0);
        uint32_t reserved = 0;
        std::memcpy(hdr + 14, &flags, 2);
        std::memcpy(hdr + 16, &payload_len, 8);
        std::memcpy(hdr + 24, &crc, 4);
        std::memcpy(hdr + 28, &reserved, 4);
        auto digest = cyber::core::sha256_scalar(zeros.data(), zeros.size());
        std::memcpy(hdr + 32, digest.data(), 32);
        {
            std::ofstream ofs(chunk, std::ios::binary | std::ios::trunc);
            ofs.write(hdr, sizeof(hdr));
            ofs.flush();
        }
        std::error_code ec;
        fs::resize_file(chunk, sizeof(hdr) + len, ec); /* sparse hole for the payload */
        CHECK(!ec, "sparse resize failed");
        {
            std::ofstream mf(d4 / "manifests" / (blob + ".manifest"), std::ios::binary | std::ios::trunc);
            mf << ChunkStore::kChunkMagic << len << "\n" << csha << " " << len << "\n";
        }
        std::vector<uint8_t> out;
        CHECK(store.get(blob, out, &err), "sparse chunk get failed: " + err);
        CHECK(out.size() == len && out == zeros, "sparse chunk content mismatch");
    }

    ++g_passed;
    std::cout << "[PASS] short-read/sparse safety (empty blob, truncation, oversized header, sparse hole)\n";
    return true;
}

bool test_corruption_detection() {
    fs::path dir = fresh_dir(kChunkUnit, "corruption");
    ChunkStore store(dir.string(), 1ULL << 30, 0); /* cache disabled: no stale good copy */
    auto payload = make_payload(128 * 1024, 31);
    std::string err;
    std::string id = store.put(payload.data(), payload.size(), &err);
    CHECK(!id.empty(), "put failed: " + err);

    fs::path chunk = first_with_suffix(dir / "chunks", ".chunk");
    CHECK(!chunk.empty(), "chunk file not found");
    {
        std::fstream fs(chunk, std::ios::in | std::ios::out | std::ios::binary);
        fs.seekg(64 + 17);
        char c = 0;
        fs.read(&c, 1);
        c = static_cast<char>(c ^ 0xFF);
        fs.seekp(64 + 17);
        fs.write(&c, 1);
        fs.flush();
    }
    std::vector<uint8_t> out;
    bool ok = store.get(id, out, &err);
    CHECK(!ok, "tampered blob was silently accepted");
    CHECK(out.empty(), "tampered blob returned data");
    CHECK(err.find("CRC32C") != std::string::npos || err.find("SHA-256") != std::string::npos,
          "expected integrity error, got: " + err);
    ++g_passed;
    std::cout << "[PASS] corruption detection (" << err << "; tampered blob rejected)\n";
    return true;
}

bool test_determinism() {
    fs::path a = fresh_dir(kChunkUnit, "det_a");
    fs::path b = fresh_dir(kChunkUnit, "det_b");
    auto payload = make_payload(512 * 1024, 37);
    std::string err;
    ChunkStore sa(a.string()), sb(b.string());
    std::string ia = sa.put(payload.data(), payload.size(), &err);
    std::string ib = sb.put(payload.data(), payload.size(), &err);
    CHECK(ia.size() == 64 && ia == ib, "same content must yield the same id");
    CHECK(count_suffix(a / "chunks", ".chunk") == count_suffix(b / "chunks", ".chunk"),
          "chunk count differs between identical stores");
    std::vector<uint8_t> oa, ob;
    CHECK(sa.get(ia, oa, &err) && sb.get(ib, ob, &err), "get failed");
    CHECK(oa == ob && oa == payload, "deterministic stores disagree");
    ++g_passed;
    std::cout << "[PASS] determinism (independent stores agree on id and content)\n";
    return true;
}

/* ------------------------------------------------------------------------- */
/* Plan 30 CHUNK-STORE-DEDUPE-E2E lane: end-to-end dedupe / chunking / GC /     */
/* corruption / persistence proofs.  All data lives under kScratch.           */
/* ------------------------------------------------------------------------- */

std::vector<uint8_t> read_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)),
                               std::istreambuf_iterator<char>());
}

std::set<std::string> chunk_names(const fs::path& dir) {
    std::set<std::string> out;
    std::error_code ec;
    if (!fs::exists(dir, ec)) return out;
    for (const auto& e : fs::recursive_directory_iterator(dir, ec)) {
        if (!e.is_regular_file(ec)) continue;
        std::string name = e.path().filename().string();
        if (name.size() >= 6 && name.substr(name.size() - 6) == ".chunk") {
            out.insert(name.substr(0, name.size() - 6));
        }
    }
    return out;
}

std::string sha_of(const std::vector<uint8_t>& v) {
    return cyber::core::sha256_hex(cyber::core::sha256_scalar(v.data(), v.size()));
}

double pct_of(uint64_t num, uint64_t den) {
    return den == 0 ? 0.0 : (100.0 * static_cast<double>(num) / static_cast<double>(den));
}

/* 1. Three logical names for one payload: one physical chunk, one blob id. */
bool test_dedupe_three_names() {
    fs::path dir = fresh_dir(kScratch, "dedupe3");
    ChunkStore store(dir.string());
    auto payload = make_payload(1024 * 1024, 101);
    std::string err;

    const char* names[3] = {"alpha.txt", "beta-copy.txt", "gamma-snapshot.bin"};
    std::map<std::string, std::string> name_to_id;
    uint64_t alloc_after_first = 0;
    for (size_t i = 0; i < 3; ++i) {
        std::string id = store.put(payload.data(), payload.size(), &err);
        CHECK(!id.empty(), std::string("put failed for ") + names[i] + ": " + err);
        name_to_id[names[i]] = id;
        if (i == 0) alloc_after_first = allocated_of(dir / "chunks");
    }
    CHECK(name_to_id[names[0]] == name_to_id[names[1]] &&
              name_to_id[names[1]] == name_to_id[names[2]],
          "the three names must resolve to one identical content SHA");
    CHECK(count_suffix(dir / "chunks", ".chunk") == 1, "three names must share exactly one chunk");
    CHECK(allocated_of(dir / "chunks") == alloc_after_first,
          "three names must not allocate more disk than one copy");
    CHECK(store.refcount(name_to_id[names[0]]) == 3, "three names must be three refs");
    for (const auto& [name, id] : name_to_id) {
        std::vector<uint8_t> out;
        CHECK(store.get(id, out, &err), "get failed for " + name + ": " + err);
        CHECK(out == payload, "content mismatch for " + name);
    }
    ++g_passed;
    std::cout << "[PASS] dedupe x3 names (1 chunk, " << alloc_after_first
              << " allocated bytes, 3 refs, identical SHA)\n";
    return true;
}

/* 2. Exact, not lossy: a 1-byte difference is a different blob and chunk. */
bool test_near_duplicate_control() {
    fs::path dir = fresh_dir(kScratch, "neardup");
    ChunkStore store(dir.string());
    auto a = make_payload(512 * 1024, 103);
    auto b = a;
    b[b.size() / 2] ^= 0x01;
    std::string err;
    std::string id_a = store.put(a.data(), a.size(), &err);
    std::string id_b = store.put(b.data(), b.size(), &err);
    CHECK(!id_a.empty() && !id_b.empty(), "put failed: " + err);
    CHECK(id_a != id_b, "1-byte-different content must not dedupe");
    CHECK(store.refcount(id_a) == 1 && store.refcount(id_b) == 1, "refcounts must stay separate");
    CHECK(count_suffix(dir / "chunks", ".chunk") == 2, "near-duplicates must be two chunks");
    std::vector<uint8_t> out;
    CHECK(store.get(id_a, out, &err) && out == a, "A roundtrip failed");
    CHECK(store.get(id_b, out, &err) && out == b, "B roundtrip failed");
    ++g_passed;
    std::cout << "[PASS] near-duplicate control (1-byte change => separate blob and chunk)\n";
    return true;
}

/* 3. 10 MiB file: deterministic 4 MiB chunking, byte-identical reassembly,
 *    and a 1-byte change re-stores only the affected chunk. */
bool test_large_file_chunking() {
    fs::path dir = fresh_dir(kScratch, "large");
    fs::path dir2 = fresh_dir(kScratch, "large_det");
    ChunkStore store(dir.string(), 1ULL << 30, 0); /* cache off: measure disk */
    ChunkStore store2(dir2.string(), 1ULL << 30, 0);

    const size_t ten_mib = 10 * 1024 * 1024;
    auto file = make_payload(ten_mib, 107);
    std::string err;
    std::string id = store.put(file.data(), file.size(), &err);
    CHECK(!id.empty(), "10 MiB put failed: " + err);
    CHECK(count_suffix(dir / "chunks", ".chunk") == 3,
          "10 MiB must split into 3 chunks (4+4+2 MiB)");

    /* Determinism: an independent store agrees on blob id and chunk set. */
    std::string id2 = store2.put(file.data(), file.size(), &err);
    CHECK(id2 == id, "independent stores disagree on blob id");
    CHECK(chunk_names(dir / "chunks") == chunk_names(dir2 / "chunks"),
          "independent stores disagree on chunk set");

    std::vector<uint8_t> out;
    CHECK(store.get(id, out, &err), "10 MiB get failed: " + err);
    CHECK(out == file, "10 MiB reassembly is not byte-identical");

    /* Change 1 byte in the FIRST 4 MiB chunk: only that chunk is new. */
    const uint64_t before = allocated_of(dir / "chunks");
    auto modified = file;
    modified[1000] ^= 0xFF;
    std::string id_mod = store.put(modified.data(), modified.size(), &err);
    CHECK(!id_mod.empty() && id_mod != id, "modified put failed or deduped: " + err);
    const uint64_t after = allocated_of(dir / "chunks");
    const uint64_t delta = after > before ? after - before : 0;
    CHECK(count_suffix(dir / "chunks", ".chunk") == 4, "only the changed chunk should be new");
    auto names = chunk_names(dir / "chunks");
    auto names_mod = chunk_names(dir2 / "chunks");
    size_t only_new = 0;
    for (const auto& n : names) {
        if (names_mod.count(n) == 0) ++only_new;
    }
    CHECK(only_new == 1, "exactly one chunk differs from the unmodified file");
    CHECK(delta > 3ULL * 1024 * 1024 && delta < 5ULL * 1024 * 1024,
          "a 1-byte change must store ~one 4 MiB chunk, not the whole file");
    CHECK(store.get(id_mod, out, &err) && out == modified, "modified reassembly failed");
    ++g_passed;
    std::cout << "[PASS] 10 MiB chunking (3 chunks, deterministic, byte-identical; "
              << "1-byte change stored " << delta << " bytes vs " << ten_mib
              << " naive full copy)\n";
    return true;
}

/* 4. GC: shared refs survive until the last name is dropped; orphan chunks are
 *    reclaimed; measured reclaim on a workspace-like corpus with 80% dupes. */
bool test_gc_shared_refs_and_reclaim() {
    fs::path root = fresh_dir(kScratch, "gc_reclaim");
    fs::path corpus = root / "corpus";
    fs::path store_dir = root / "store";
    fs::create_directories(corpus);

    constexpr size_t kFiles = 10;
    constexpr size_t kFileBytes = 1024 * 1024;
    constexpr size_t kUnique = 2; /* 10 files over 2 payloads = 80% duplication */
    std::vector<std::vector<uint8_t>> uniq;
    for (size_t i = 0; i < kUnique; ++i) uniq.push_back(make_payload(kFileBytes, 200 + i));
    for (size_t i = 0; i < kFiles; ++i) {
        std::ofstream ofs(corpus / ("f" + std::to_string(i) + ".bin"),
                          std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(uniq[i % kUnique].data()),
                  static_cast<std::streamsize>(kFileBytes));
    }
    const uint64_t naive = allocated_of(corpus);

    uint64_t deduped = 0;
    {
        ChunkStore store(store_dir.string(), 1ULL << 30, 0);
        std::string err;
        for (const auto& e : fs::directory_iterator(corpus)) {
            if (!e.is_regular_file()) continue;
            auto data = read_file(e.path());
            std::string id = store.put(data.data(), data.size(), &err);
            CHECK(!id.empty(), "corpus ingest failed: " + err);
        }
        auto refs = store.ref_stats();
        CHECK(refs.live_blobs == kUnique && refs.total_refs == kFiles,
              "expected 2 blobs at 5 refs each");
        deduped = allocated_of(store_dir / "chunks");
        const double reclaim = pct_of(naive > deduped ? naive - deduped : 0, naive);
        std::cout << "  corpus naive " << naive << " alloc, store " << deduped
                  << " alloc => " << reclaim << "% reclaimed\n";
        CHECK(reclaim > 70.0, "workspace-like corpus must reclaim >70%");

        /* A chunk referenced by two names is not reclaimed until both drop. */
        auto two = make_payload(300 * 1024, 211);
        std::string two_id = store.put(two.data(), two.size(), &err);
        CHECK(!two_id.empty(), "two-name put 1 failed: " + err);
        CHECK(store.put(two.data(), two.size(), &err) == two_id, "two-name put 2 failed");
        CHECK(store.refcount(two_id) == 2, "expected exactly two names");
        CHECK(store.release(two_id, &err), "first drop failed: " + err);
        CHECK(store.refcount(two_id) == 1 && store.contains(two_id),
              "chunk referenced by one remaining name must survive");
        std::vector<uint8_t> out;
        CHECK(store.get(two_id, out, &err) && out == two, "survivor unreadable: " + err);
        CHECK(store.release(two_id, &err), "second drop failed: " + err);
        CHECK(!store.contains(two_id), "blob must be gone after the last name drops");
        CHECK(!fs::exists(store_dir / "chunks" / two_id.substr(0, 2) / (two_id + ".chunk")),
              "two-name chunk must be reclaimed after the last drop");

        /* Orphan chunk (no manifest reaches it) is reclaimed; live ones survive. */
        std::string orphan = sha_of(std::vector<uint8_t>({'o', 'r', 'p', 'h', 'a', 'n'}));
        fs::path orphan_path = store_dir / "chunks" / orphan.substr(0, 2) / (orphan + ".chunk");
        fs::create_directories(orphan_path.parent_path());
        {
            std::ofstream ofs(orphan_path, std::ios::binary | std::ios::trunc);
            ofs << "orphan";
        }
        auto g = store.gc(0);
        CHECK(g.chunks_removed >= 1, "orphan chunk not swept");
        CHECK(!fs::exists(orphan_path), "orphan chunk still on disk");
        CHECK(store.get(sha_of(uniq[0]), out, &err) && out == uniq[0],
              "GC deleted a live blob: " + err);

        /* Drop every remaining name: the store must empty out. */
        for (const auto& u : uniq) {
            const std::string s = sha_of(u);
            while (store.refcount(s) > 0) {
                CHECK(store.release(s, &err), "release failed: " + err);
            }
        }
        CHECK(store.ref_stats().live_blobs == 0, "refs remain after dropping all names");
        CHECK(count_suffix(store_dir / "chunks", ".chunk") == 0, "chunks remain after GC");
    }
    {
        /* Reopen: zero refcounts are persisted, nothing resurrects. */
        ChunkStore store(store_dir.string(), 1ULL << 30, 0);
        CHECK(store.ref_stats().live_blobs == 0, "reopen resurrected blobs");
    }
    ++g_passed;
    std::cout << "[PASS] GC (shared ref survives until last drop, orphan reclaimed, full drain)\n";
    return true;
}

/* 4b. Distinct payloads are distinct SHA-256 chunk ids (content addressing). */
bool test_distinct_chunk_ids() {
    fs::path dir = fresh_dir(kScratch, "distinct_ids");
    ChunkStore store(dir.string(), 1ULL << 30, 0);
    auto a = make_payload(64 * 1024, 300);
    auto b = make_payload(64 * 1024, 301);
    std::string err;
    std::string ia = store.put(a.data(), a.size(), &err);
    std::string ib = store.put(b.data(), b.size(), &err);
    CHECK(!ia.empty() && !ib.empty(), "put failed: " + err);
    CHECK(ia != ib, "distinct payloads must have distinct blob ids");
    auto names = chunk_names(dir / "chunks");
    CHECK(names.size() == 2, "distinct payloads must store two chunks");
    CHECK(names.count(sha_of(a)) == 1 && names.count(sha_of(b)) == 1,
          "each chunk id must equal the SHA-256 of its payload");
    ++g_passed;
    std::cout << "[PASS] distinct chunk ids (" << ia.substr(0, 16) << "... != "
              << ib.substr(0, 16) << "...)\n";
    return true;
}

/* 4c. Plan 30 MEM-05: a ~83% duplicate corpus. Dedupe must reclaim >=70% of the
 *     naive bytes, and a still-referenced chunk must survive every GC until its
 *     final release. */
bool test_reclaim_83pct() {
    fs::path root = fresh_dir(kScratch, "reclaim83");
    fs::path corpus = root / "corpus";
    fs::path store_dir = root / "store";
    fs::create_directories(corpus);

    constexpr size_t kFiles = 30;
    constexpr size_t kUnique = 5; /* (30 - 5) / 30 = 83.3% duplicate payloads */
    constexpr size_t kFileBytes = 1024 * 1024;
    std::vector<std::vector<uint8_t>> uniq;
    for (size_t i = 0; i < kUnique; ++i) uniq.push_back(make_payload(kFileBytes, 400 + i));
    for (size_t i = 0; i < kFiles; ++i) {
        std::ofstream ofs(corpus / ("f" + std::to_string(i) + ".bin"),
                          std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(uniq[i % kUnique].data()),
                  static_cast<std::streamsize>(kFileBytes));
    }
    const uint64_t naive = allocated_of(corpus);

    {
        ChunkStore store(store_dir.string(), 1ULL << 30, 0);
        std::string err;
        for (const auto& e : fs::directory_iterator(corpus)) {
            if (!e.is_regular_file()) continue;
            auto data = read_file(e.path());
            CHECK(!store.put(data.data(), data.size(), &err).empty(),
                  "corpus ingest failed: " + err);
        }
        auto refs = store.ref_stats();
        CHECK(refs.live_blobs == kUnique && refs.total_refs == kFiles,
              "expected 5 blobs at 6 refs each");
        const uint64_t deduped = allocated_of(store_dir / "chunks");
        const uint64_t saved = naive > deduped ? naive - deduped : 0;
        std::cout << "  ~83% dup corpus: naive " << naive << " alloc, deduped store "
                  << deduped << " alloc, reclaim " << saved << " bytes ("
                  << pct_of(saved, naive) << "%)\n";
        CHECK(pct_of(saved, naive) >= 70.0, "83% duplicate corpus must reclaim >=70%");

        /* A still-referenced chunk survives GC: only zero-ref chunks are swept. */
        const std::string keep = sha_of(uniq[0]);
        for (int i = 0; i < 5; ++i) CHECK(store.release(keep, &err), "drop failed: " + err);
        CHECK(store.refcount(keep) == 1 && store.contains(keep), "last ref must survive");
        auto g = store.gc(0);
        CHECK(g.chunks_removed == 0, "GC swept a referenced chunk");
        std::vector<uint8_t> out;
        CHECK(store.get(keep, out, &err) && out == uniq[0],
              "referenced chunk unreadable after GC: " + err);

        /* Final release -> zero refs -> GC reclaims exactly that chunk. */
        CHECK(store.release(keep, &err), "final drop failed: " + err);
        CHECK(!store.contains(keep), "blob must be gone at zero refs");
        for (size_t i = 1; i < kUnique; ++i) {
            const std::string s = sha_of(uniq[i]);
            while (store.refcount(s) > 0) CHECK(store.release(s, &err), "drain failed: " + err);
        }
        CHECK(count_suffix(store_dir / "chunks", ".chunk") == 0,
              "all chunks must be reclaimed after the last refs drop");
    }
    ++g_passed;
    std::cout << "[PASS] reclaim ~83% dup (dedupe >=70%, referenced chunk survives GC)\n";
    return true;
}

/* 5. Corruption: a flipped payload byte is caught on read with a typed error.
 *    The CRC is recomputed so only the SHA-256 check can catch it. */
bool test_corruption_sha_typed() {
    fs::path dir = fresh_dir(kScratch, "corrupt_sha");
    ChunkStore store(dir.string(), 1ULL << 30, 0); /* no cache: no stale good copy */
    auto payload = make_payload(64 * 1024, 113);
    std::string err;
    std::string id = store.put(payload.data(), payload.size(), &err);
    CHECK(!id.empty(), "put failed: " + err);

    fs::path chunk = first_with_suffix(dir / "chunks", ".chunk");
    CHECK(!chunk.empty(), "chunk file not found");
    std::vector<uint8_t> raw = read_file(chunk);
    CHECK(raw.size() == 64 + payload.size(), "unexpected chunk file size");
    uint64_t payload_len = 0;
    std::memcpy(&payload_len, raw.data() + 16, sizeof(payload_len));
    CHECK(payload_len == payload.size(), "unexpected payload length in header");

    raw[64 + 33] ^= 0xFF; /* flip one payload byte */
    uint32_t crc = cyber::core::crc32c_hw(raw.data() + 64, payload.size(), 0);
    std::memcpy(raw.data() + 24, &crc, sizeof(crc)); /* make CRC agree with the tamper */
    {
        std::ofstream ofs(chunk, std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(raw.data()),
                  static_cast<std::streamsize>(raw.size()));
    }

    std::vector<uint8_t> out;
    CHECK(!store.get(id, out, &err), "tampered chunk was silently accepted");
    CHECK(out.empty(), "tampered chunk returned data");
    CHECK(err.find("SHA-256") != std::string::npos, "expected typed SHA-256 error, got: " + err);
    ++g_passed;
    std::cout << "[PASS] corruption (" << err << "; never silent wrong data)\n";
    return true;
}

/* 6. Persistence: close/reopen keeps refcounts and dedupe. */
bool test_persistence_reopen() {
    fs::path dir = fresh_dir(kScratch, "persist");
    auto payload = make_payload(700 * 1024, 127);
    std::string id;
    {
        ChunkStore store(dir.string());
        std::string err;
        id = store.put(payload.data(), payload.size(), &err);
        CHECK(!id.empty(), "put 1 failed: " + err);
        CHECK(!store.put(payload.data(), payload.size(), &err).empty(), "put 2 failed");
    }
    {
        ChunkStore store(dir.string());
        CHECK(store.refcount(id) == 2, "refcount lost across reopen");
        CHECK(count_suffix(dir / "chunks", ".chunk") == 1, "reopen duplicated the chunk");
        std::string err;
        CHECK(store.put(payload.data(), payload.size(), &err) == id,
              "post-reopen put did not dedupe: " + err);
        CHECK(store.refcount(id) == 3, "post-reopen dedupe did not raise the refcount");
        CHECK(count_suffix(dir / "chunks", ".chunk") == 1, "post-reopen dedupe stored a new chunk");
        std::vector<uint8_t> out;
        CHECK(store.get(id, out, &err) && out == payload, "post-reopen roundtrip failed");
        CHECK(store.release(id, &err), "release failed: " + err);
    }
    {
        ChunkStore store(dir.string());
        CHECK(store.refcount(id) == 2, "release not persisted across reopen");
        std::vector<uint8_t> out;
        std::string err;
        CHECK(store.get(id, out, &err) && out == payload, "blob unreadable after reopen: " + err);
    }
    ++g_passed;
    std::cout << "[PASS] persistence (refcounts and dedupe survive close/reopen)\n";
    return true;
}

/* ------------------------------------------------------------------------- */
/* Measured reclaim on a SCRATCH duplicate tree.  Never touches real repos.   */
bool run_reclaim() {
    fs::path root = kScratch / "chunk_reclaim";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src1", ec);

    constexpr size_t kFiles = 12;
    constexpr size_t kFileBytes = 8 * 1024 * 1024;
    std::vector<uint8_t> buf(kFileBytes);
    for (size_t i = 0; i < kFiles; ++i) {
        for (size_t j = 0; j < kFileBytes; ++j) {
            buf[j] = static_cast<uint8_t>((i * 37 + j * 131) % 251);
        }
        std::ofstream ofs(root / "src1" / ("f" + std::to_string(i) + ".bin"),
                          std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(buf.data()),
                  static_cast<std::streamsize>(buf.size()));
    }
    fs::copy(root / "src1", root / "src2",
             fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);

    uint64_t app1 = apparent_of(root / "src1"), alloc1 = allocated_of(root / "src1");
    uint64_t app2 = apparent_of(root / "src2"), alloc2 = allocated_of(root / "src2");

    ChunkStore store((root / "store").string());
    std::string err;
    auto ingest = [&](const fs::path& tree, bool& ok) {
        ok = true;
        for (const auto& e : fs::directory_iterator(tree)) {
            if (!e.is_regular_file()) continue;
            std::ifstream ifs(e.path(), std::ios::binary);
            std::vector<uint8_t> data((std::istreambuf_iterator<char>(ifs)),
                                     std::istreambuf_iterator<char>());
            if (store.put(data.data(), data.size(), &err).empty()) {
                std::cerr << "ingest failed: " << err << "\n";
                ok = false;
                return;
            }
        }
    };
    bool ok = true;
    ingest(root / "src1", ok);
    ingest(root / "src2", ok);
    if (!ok) return false;

    uint64_t store_alloc = store.allocated_bytes();
    auto refs = store.ref_stats();

    /* Verify every ingested file is retrievable from the store before any tree is
     * removed: reclaim is only honest if the data survives in the deduped store. */
    bool roundtrip_ok = true;
    for (const auto& tree : {root / "src1", root / "src2"}) {
        for (const auto& e : fs::directory_iterator(tree)) {
            if (!e.is_regular_file()) continue;
            std::ifstream ifs(e.path(), std::ios::binary);
            std::vector<uint8_t> want((std::istreambuf_iterator<char>(ifs)),
                                     std::istreambuf_iterator<char>());
            std::string id = cyber::core::sha256_hex(cyber::core::sha256_scalar(want.data(), want.size()));
            std::vector<uint8_t> got;
            if (!store.get(id, got, &err) || got != want) roundtrip_ok = false;
        }
    }
    if (!roundtrip_ok) {
        std::cerr << "[FAIL] store round-trip before reclaim failed: " << err << "\n";
        ++g_failed;
        return false;
    }

    /* Reclaim: both scratch trees are now represented in the store.  Delete the
     * duplicate first (one full tree), then the original, leaving only the store. */
    fs::remove_all(root / "src2", ec);
    uint64_t after_dup_removal = allocated_of(root / "src1") + allocated_of(root / "store");
    fs::remove_all(root / "src1", ec);
    uint64_t after_both_removal = allocated_of(root / "store");

    uint64_t combined = alloc1 + alloc2;
    uint64_t reclaim = combined > after_both_removal ? combined - after_both_removal : 0;

    auto pct = [](uint64_t num, uint64_t den) {
        return den == 0 ? 0.0 : (100.0 * static_cast<double>(num) / static_cast<double>(den));
    };

    std::cout << "\n=== MEASURED reclaim (scratch, st_blocks*512) ===\n";
    std::cout << "src1         apparent " << app1 << "  allocated " << alloc1 << "\n";
    std::cout << "src2 (dup)   apparent " << app2 << "  allocated " << alloc2 << "\n";
    std::cout << "combined     apparent " << (app1 + app2) << "  allocated " << combined << "\n";
    std::cout << "store        allocated " << store_alloc << "  (dedupe: "
              << refs.live_blobs << " blobs, " << refs.total_refs << " refs)\n";
    std::cout << "after src2 removal (dup tree): " << after_dup_removal
              << "  (one full tree reclaimed = " << alloc2 << ")\n";
    std::cout << "after src1+src2 removal (store only): " << after_both_removal << "\n";
    std::cout << "reclaim = " << reclaim << " bytes ("
              << pct(reclaim, combined) << "% of the duplicated trees)\n";
    std::cout << "store/combined allocated ratio = " << pct(store_alloc, combined) << "%\n";

    bool good = refs.live_blobs == kFiles && refs.total_refs == 2 * kFiles && reclaim > 0;
    if (!good) {
        std::cerr << "[FAIL] expected " << kFiles << " blobs at refcount 2 and positive reclaim\n";
        ++g_failed;
        return false;
    }
    ++g_passed;
    std::cout << "[PASS] measured reclaim\n";
    return true;
}

bool test_economics() {
    fs::path dir = fresh_dir(kChunkUnit, "economics");
    ChunkStore store(dir.string());
    const uint64_t t0 = 1'000'000'000'000'000'000ULL;
    const uint64_t day = 86400ULL * 1000000000ULL;
    store.record_usage(t0);

    auto payload = make_payload(2 * 1024 * 1024, 41);
    std::string err;
    CHECK(!store.put(payload.data(), payload.size(), &err).empty(), "put failed: " + err);

    store.record_usage(t0 + day);
    store.set_class_budget("chunks", 1ULL << 30);
    auto rep = store.economics(t0 + day);
    CHECK(rep.samples == 2, "expected 2 slope samples");
    CHECK(rep.slope_state == "MEASURED", "slope should be measured, got " + rep.slope_state);
    CHECK(rep.bytes_per_day > 0.0, "slope should be positive after growth");
    bool saw_chunks = false;
    for (const auto& c : rep.classes) {
        if (c.name == "chunks") {
            saw_chunks = true;
            CHECK(c.state == "UNDER", "chunks should be UNDER budget, got " + c.state);
        }
    }
    CHECK(saw_chunks, "chunks class missing from report");

    store.set_class_budget("chunks", 1);
    auto over = store.economics(t0 + day);
    for (const auto& c : over.classes) {
        if (c.name == "chunks") CHECK(c.state == "OVER", "1-byte budget should report OVER");
    }
    ++g_passed;
    std::cout << "[PASS] economics (slope " << rep.bytes_per_day
              << " bytes/day, class budget reports UNDER then OVER, never enforced)\n";
    return true;
}

bool run_unit_tests() {
    test_dedupe();
    test_release();
    test_restart_roundtrip();
    test_gc_orphans_only();
    test_short_read_and_sparse();
    test_corruption_detection();
    test_determinism();
    test_dedupe_three_names();
    test_near_duplicate_control();
    test_large_file_chunking();
    test_gc_shared_refs_and_reclaim();
    test_distinct_chunk_ids();
    test_reclaim_83pct();
    test_corruption_sha_typed();
    test_persistence_reopen();
    test_economics();
    return g_failed == 0;
}

} // namespace

int main(int argc, char** argv) {
    bool reclaim = argc > 1 && std::string(argv[1]) == "--reclaim";
    bool ok = reclaim ? run_reclaim() : run_unit_tests();
    std::cout << (ok ? "ALL TESTS PASSED" : "TESTS FAILED") << " (passed=" << g_passed
              << " failed=" << g_failed << ")\n";
    return ok ? 0 : 1;
}
