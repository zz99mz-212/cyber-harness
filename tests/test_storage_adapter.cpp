#include "cyber/core.hpp"
#include "cyber/project_adapter.hpp"
#include "cyber/project_adapter_abi.h"
#include "cyber/storage.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;
int g_cutwires_passed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " — " << (msg)   \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

void write_text_file(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

/* ============================================================================
 * Cut-Wire 1: CW_HNS_BATCH_SHA_PARITY + SSE4.2 CRC32C vs scalar parity
 * ============================================================================ */
bool test_cw_hns_batch_sha_and_crc_parity() {
    std::mt19937_64 rng(0xC0FFEE2026ULL);
    std::uniform_int_distribution<size_t> len_dist(0, 2048);
    std::uniform_int_distribution<int> byte_dist(0, 255);

    constexpr size_t kTotalInputs = 1000;
    std::vector<std::vector<uint8_t>> buffers(kTotalInputs);
    for (size_t i = 0; i < kTotalInputs; ++i) {
        size_t len = (i < 8) ? i * 64 : len_dist(rng);
        buffers[i].resize(len);
        for (size_t j = 0; j < len; ++j) {
            buffers[i][j] = static_cast<uint8_t>(byte_dist(rng));
        }
    }

    /* 1,000 random inputs: AVX2 8-lane SHA-256 vs scalar (0 bit diffs). */
    for (size_t base = 0; base < kTotalInputs; base += 8) {
        const uint8_t* ptrs[8];
        size_t lens[8];
        cyber::core::Sha256Digest batch_out[8];
        for (size_t lane = 0; lane < 8; ++lane) {
            size_t idx = base + lane;
            ptrs[lane] = buffers[idx].empty() ? reinterpret_cast<const uint8_t*>("") : buffers[idx].data();
            lens[lane] = buffers[idx].size();
        }
        cyber::core::sha256_batch8_avx2(ptrs, lens, batch_out);
        for (size_t lane = 0; lane < 8; ++lane) {
            auto scalar = cyber::core::sha256_scalar(ptrs[lane], lens[lane]);
            CHECK(scalar == batch_out[lane], "AVX2 8-lane SHA-256 mismatch vs scalar");
        }
    }

    /* 1,000 random inputs: SSE4.2 hardware CRC32C vs scalar parity. */
    for (size_t i = 0; i < kTotalInputs; ++i) {
        uint32_t seed = static_cast<uint32_t>(rng());
        const void* ptr = buffers[i].empty() ? static_cast<const void*>("") : buffers[i].data();
        uint32_t hw = cyber::core::crc32c_hw(ptr, buffers[i].size(), seed);
        uint32_t sc = cyber::core::crc32c_scalar(ptr, buffers[i].size(), seed);
        CHECK(hw == sc, "SSE4.2 CRC32C mismatch vs scalar");
    }

    ++g_cutwires_passed;
    std::cout << "[PASS] CW_HNS_BATCH_SHA_PARITY (1000 AVX2 SHA-256 + 1000 SSE4.2 CRC32C: 0 diffs)\n";
    return true;
}

/* ============================================================================
 * Test 2 + Cut-Wires 2 & 3: 28-Table Schema, CW_FAKE_GREEN_NO_SHA, CW_UNKNOWN_MODEL_BLOCK
 * ============================================================================ */
bool test_wal_schema_and_cutwires(const fs::path& work_dir) {
    fs::path db_path = work_dir / "ledger_schema.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);
    auto reader = wal.open_reader();

    /* Verify all 28 core tables exist (auxiliary tables are counted separately). */
    int64_t table_count = 0;
    CHECK(reader.query_int64(
              "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';",
              table_count) == SQLITE_OK,
          "Failed to query sqlite_master table count");
    int64_t aux_present = 0;
    for (const auto& aux_name : cyber::storage::AsyncWalWriter::canonical_auxiliary_table_names()) {
        int64_t aux_exists = 0;
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='" + aux_name + "';",
                  aux_exists) == SQLITE_OK && aux_exists == 1,
              "Missing auxiliary table: " + aux_name);
        aux_present += aux_exists;
    }
    CHECK(table_count - aux_present == 28,
          "Expected exactly 28 canonical core tables, got " +
              std::to_string(table_count - aux_present));
    int64_t schema_version = 0;
    CHECK(reader.query_int64("PRAGMA user_version;", schema_version) == SQLITE_OK &&
              schema_version == cyber::storage::latest_schema_version(),
          "Expected schema user_version == latest_schema_version()");

    for (const auto& tname : cyber::storage::AsyncWalWriter::canonical_table_names()) {
        int64_t exists = 0;
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='" + tname + "';",
                  exists) == SQLITE_OK && exists == 1,
              "Missing canonical table: " + tname);
    }

    /* Verify 15 canonical lowercase kg_edge_families seeded and CHECK rejects invalid family. */
    int64_t fam_count = 0;
    CHECK(reader.query_int64("SELECT count(*) FROM kg_edge_families;", fam_count) == SQLITE_OK &&
              fam_count == 15,
          "Expected 15 canonical kg_edge_families");
    auto bad_fam = wal.exec_sync("INSERT INTO kg_edge_families (family_id, family_name) VALUES (15, 'INVALID_UPPER');");
    CHECK(!bad_fam.ok(), "Invalid kg_edge_families row should fail CHECK");

    /* Verify idx_tasks_open_dedup partial unique index. */
    uint64_t ts = cyber::core::now_ns();
    std::string valid_sha = cyber::core::sha256_hex("valid-result-sha");
    auto t1 = wal.exec_sync(
        "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
        "VALUES ('t1', 'dk_abc', 'P1', 'FILE', 'READY', 'core', 'src/a.cpp', " +
        std::to_string(ts) + ", " + std::to_string(ts) + ");");
    CHECK(t1.ok(), "Valid task insert failed: " + t1.error);

    auto t2_dup = wal.exec_sync(
        "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
        "VALUES ('t2', 'dk_abc', 'P1', 'FILE', 'RUNNING', 'core', 'src/a.cpp', " +
        std::to_string(ts) + ", " + std::to_string(ts) + ");");
    CHECK(!t2_dup.ok(), "Duplicate open task with same dedup_key should violate idx_tasks_open_dedup");

    /* Sealing t1 allows inserting a new open task with the same dedup_key. */
    auto t1_seal = wal.exec_sync(
        "UPDATE tasks SET status='SEALED', result_sha256='" + valid_sha + "' WHERE task_id='t1';");
    CHECK(t1_seal.ok(), "Sealing t1 failed: " + t1_seal.error);
    auto t2_after = wal.exec_sync(
        "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
        "VALUES ('t2', 'dk_abc', 'P1', 'FILE', 'READY', 'core', 'src/a.cpp', " +
        std::to_string(ts) + ", " + std::to_string(ts) + ");");
    CHECK(t2_after.ok(), "New open task after prior task SEALED should succeed: " + t2_after.error);

    /* Cut-Wire 2: CW_FAKE_GREEN_NO_SHA */
    auto fake_green = wal.exec_sync(
        "INSERT INTO eye_cells (cell_id, layer, family, metric_id, evidence_state, value_f64, producer_id, producer_sha256, git_rev, updated_ns) "
        "VALUES ('c_bad', 'L0', 'core', 'm1', 'MEASURED', 0.99, 'prod_a', '', 'abc123', " +
        std::to_string(ts) + ");");
    CHECK(!fake_green.ok() &&
              fake_green.error.find("CUTWIRE_RED:CW_FAKE_GREEN_NO_SHA:unprovable_measured_cell") != std::string::npos,
          "CW_FAKE_GREEN_NO_SHA trigger did not abort with expected message: " + fake_green.error);

    auto good_green = wal.exec_sync(
        "INSERT INTO eye_cells (cell_id, layer, family, metric_id, evidence_state, value_f64, producer_id, producer_sha256, git_rev, updated_ns) "
        "VALUES ('c_ok', 'L0', 'core', 'm1', 'MEASURED', 0.99, 'prod_a', '" + valid_sha + "', 'abc123', " +
        std::to_string(ts) + ");");
    CHECK(good_green.ok(), "Valid MEASURED eye_cell insert failed: " + good_green.error);
    ++g_cutwires_passed;
    std::cout << "[PASS] CW_FAKE_GREEN_NO_SHA (blank SHA aborted by trigger; valid 64-char SHA accepted)\n";

    /* Cut-Wire 3: CW_UNKNOWN_MODEL_BLOCK */
    std::string hns_id = cyber::core::generate_hns_id();
    auto hns_ok = wal.exec_sync(
        "INSERT INTO harness_native_session (hns_id, task_id, route_kind, model_id, status, created_ns, updated_ns) "
        "VALUES ('" + hns_id + "', 't1', 'local-inproc', 'qwen3-coder', 'EXECUTING', " +
        std::to_string(ts) + ", " + std::to_string(ts) + ");");
    CHECK(hns_ok.ok(), "Valid harness_native_session insert failed: " + hns_ok.error);

    auto blk_unknown = wal.exec_sync(
        "INSERT INTO sabotage_blocks (block_id, hns_id, model_id, vector_code, severity, action, root_cause, target_path, merkle_sha256, ts_ns) "
        "VALUES ('b1', '" + hns_id + "', 'unknown', 'V5', 'HIGH', 'BLOCK', 'MODEL_SABOTAGE', 'src/a.cpp', '" + valid_sha + "', " +
        std::to_string(ts) + ");");
    CHECK(!blk_unknown.ok(), "CW_UNKNOWN_MODEL_BLOCK: model_id='unknown' must abort");

    auto blk_clean = wal.exec_sync(
        "INSERT INTO sabotage_blocks (block_id, hns_id, model_id, vector_code, severity, action, root_cause, target_path, merkle_sha256, ts_ns) "
        "VALUES ('b2', '" + hns_id + "', 'qwen3-coder', 'CLEAN', 'LOW', 'ACCEPT', 'FIXTURE_NOISE', 'src/a.cpp', '" + valid_sha + "', " +
        std::to_string(ts) + ");");
    CHECK(!blk_clean.ok(), "CW_UNKNOWN_MODEL_BLOCK: vector_code='CLEAN' must abort");

    auto blk_valid = wal.exec_sync(
        "INSERT INTO sabotage_blocks (block_id, hns_id, model_id, vector_code, severity, action, root_cause, target_path, merkle_sha256, ts_ns) "
        "VALUES ('b3', '" + hns_id + "', 'qwen3-coder', 'V5', 'CRITICAL', 'BLOCK', 'MODEL_SABOTAGE', 'src/a.cpp', '" + valid_sha + "', " +
        std::to_string(ts) + ");");
    CHECK(blk_valid.ok(), "Valid sabotage_blocks insert failed: " + blk_valid.error);
    ++g_cutwires_passed;
    std::cout << "[PASS] CW_UNKNOWN_MODEL_BLOCK ('unknown' model_id and 'CLEAN' vector_code aborted)\n";

    /* Fail-loud per-op fallback on batch error: submit 1 bad op + 2 good ops concurrently. */
    auto f_good1 = wal.submit_sql("INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) VALUES ('k1', 'v1', 1, " + std::to_string(ts) + ");");
    auto f_bad   = wal.submit_sql("INSERT INTO kg_edge_families (family_id, family_name) VALUES (99, 'NOPE');");
    auto f_good2 = wal.submit_sql("INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) VALUES ('k2', 'v2', 2, " + std::to_string(ts) + ");");
    CHECK(f_good1.get().ok(), "Batch fallback good op 1 should succeed");
    CHECK(!f_bad.get().ok(), "Batch fallback bad op should fail loudly");
    CHECK(f_good2.get().ok(), "Batch fallback good op 2 should succeed");

    return true;
}

/* ============================================================================
 * Cut-Wire 4: CW_WAL_BLOAT_64MIB & 40 concurrent readers + 1 AsyncWalWriter
 * ============================================================================ */
bool test_cw_wal_bloat_and_40_readers(const fs::path& work_dir) {
    fs::path db_path = work_dir / "wal_stress.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);

    std::atomic<bool> stop_readers{false};
    std::atomic<uint64_t> reader_queries{0};
    std::atomic<uint64_t> reader_busy_aborts{0};

    /* Spawn 40 concurrent mode=ro readers with PRAGMA query_only=ON. */
    std::vector<std::thread> readers;
    readers.reserve(40);
    for (int r = 0; r < 40; ++r) {
        readers.emplace_back([&]() {
            auto conn = wal.open_reader();
            while (!stop_readers.load(std::memory_order_acquire)) {
                int64_t cnt = 0;
                int rc = conn.query_int64("SELECT count(*) FROM events;", cnt);
                if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
                    reader_busy_aborts.fetch_add(1, std::memory_order_relaxed);
                } else if (rc == SQLITE_OK) {
                    reader_queries.fetch_add(1, std::memory_order_relaxed);
                }
                std::this_thread::sleep_for(std::chrono::microseconds(200));
            }
        });
    }

    /* Writer submits 3,000 events across 60 commits so periodic checkpoint runs. */
    std::string prev_sha(64, '0');
    uint64_t max_wal_seen = 0;
    constexpr int kBatches = 60;
    constexpr int kEventsPerBatch = 50;

    for (int b = 0; b < kBatches; ++b) {
        std::ostringstream sql;
        for (int e = 0; e < kEventsPerBatch; ++e) {
            int seq = b * kEventsPerBatch + e + 1;
            std::string ev_sha = cyber::core::sha256_hex("ev_" + std::to_string(seq));
            sql << "INSERT INTO events (event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns) "
                << "VALUES ('ev_" << seq << "'," << seq << ",'PHASE','{\"seq\":" << seq << "}','"
                << prev_sha << "','" << ev_sha << "'," << cyber::core::now_ns() << ");\n";
            prev_sha = ev_sha;
        }
        auto wr = wal.exec_sync(sql.str());
        CHECK(wr.ok(), "Writer batch failed under 40 readers: " + wr.error);
        uint64_t wsz = wal.wal_size_bytes();
        if (wsz > max_wal_seen) max_wal_seen = wsz;
        CHECK(wsz < cyber::storage::AsyncWalWriter::kWalHardCeilingBytes,
              "WAL exceeded 64 MiB ceiling: " + std::to_string(wsz));
    }

    stop_readers.store(true, std::memory_order_release);
    for (auto& t : readers) t.join();

    wal.force_checkpoint();
    auto final_reader = wal.open_reader();
    int64_t total_events = 0;
    CHECK(final_reader.query_int64("SELECT count(*) FROM events;", total_events) == SQLITE_OK,
          "Failed to count events after stress test");
    CHECK(total_events == kBatches * kEventsPerBatch,
          "Expected " + std::to_string(kBatches * kEventsPerBatch) + " events, got " + std::to_string(total_events));
    CHECK(wal.busy_error_count() == 0, "Writer saw SQLITE_BUSY aborts");
    CHECK(reader_busy_aborts.load() == 0, "Readers saw SQLITE_BUSY aborts");
    CHECK(wal.checkpoint_count() >= 1, "Expected >=1 TRUNCATE checkpoint");
    CHECK(max_wal_seen < cyber::storage::AsyncWalWriter::kWalHardCeilingBytes, "WAL exceeded 64 MiB");

    ++g_cutwires_passed;
    std::cout << "[PASS] CW_WAL_BLOAT_64MIB (40 readers, " << reader_queries.load()
              << " reads, " << total_events << " events, 0 SQLITE_BUSY, max WAL="
              << (max_wal_seen / 1024) << " KiB, checkpoints=" << wal.checkpoint_count()
              << ", SQLite " << cyber::storage::AsyncWalWriter::sqlite_version() << ")\n";
    return true;
}

/* ============================================================================
 * Cut-Wire 5: CW_ARENA_HEAP_LEAK + PCSR dynamic insert, rebalance, tombstone, save/reload
 * ============================================================================ */
bool test_cw_pcsr_and_arena_bfs(const fs::path& work_dir) {
    fs::path pcsr_path = work_dir / "kg_live.pcsr";
    std::error_code ec;
    fs::remove(pcsr_path, ec);

    constexpr uint32_t kNodes = 512;
    {
        cyber::storage::PcsrGraph g;
        CHECK(g.create(pcsr_path.string(), kNodes, kNodes * 2), "PcsrGraph::create failed");
        CHECK(std::memcmp(g.header()->magic, "CYBCSR03", 8) == 0, "Invalid PCSR magic");

        /* Insert a rich graph including high fan-out on node 0 to force PMA local rebalance & growth. */
        for (uint32_t i = 0; i < kNodes - 1; ++i) {
            CHECK(g.insert_edge(i, i + 1, 1, 0, 250), "insert_edge chain failed");
        }
        for (uint32_t dst = 2; dst < 40; ++dst) {
            CHECK(g.insert_edge(0, dst, 2, 1, 200), "insert_edge fanout failed");
        }
        /* Add 2nd and 3rd hop links. */
        CHECK(g.insert_edge(10, 100, 3, 2, 220), "insert_edge hop2 failed");
        CHECK(g.insert_edge(100, 200, 4, 3, 220), "insert_edge hop3 failed");
        CHECK(g.insert_edge(200, 300, 5, 4, 220), "insert_edge hop4 failed");

        CHECK(g.save(), "PcsrGraph::save failed");
    }

    /* Reload from disk and verify CRC32C + edge count. */
    cyber::storage::PcsrGraph g2;
    CHECK(g2.open(pcsr_path.string(), false), "PcsrGraph::open reload failed");
    CHECK(g2.node_count() == kNodes, "Reloaded node_count mismatch");
    CHECK(g2.edge_live_count() >= kNodes - 1 + 38 + 3, "Reloaded edge_live_count mismatch");

    /* Tombstone node 100 and verify BFS excludes it and node 200 (only reachable via 100 from 10). */
    CHECK(g2.tombstone_node(100), "tombstone_node failed");
    CHECK(g2.is_tombstoned(100), "Node 100 should report tombstoned");

    /* Run 1,000 3-hop BFS cycles using BumpArena with zero arena overflow. */
    cyber::core::BumpArena arena(4u * 1024u * 1024u);
    std::vector<uint32_t> out_cids(kNodes, 0);
    uint32_t expected_count = 0;

    for (int cycle = 0; cycle < 1000; ++cycle) {
        arena.reset();
        uint32_t found = g2.bfs_k_hops(0, 3, arena, out_cids.data(), kNodes);
        CHECK(found > 0 && found < kNodes, "BFS returned invalid count");
        CHECK(arena.used() > 0 && arena.used() <= arena.capacity(), "BumpArena overflow detected");
        if (cycle == 0) {
            expected_count = found;
            for (uint32_t i = 0; i < found; ++i) {
                CHECK(out_cids[i] != 100, "Tombstoned node 100 appeared in BFS output");
            }
        } else {
            CHECK(found == expected_count, "Non-deterministic BFS count across cycles");
        }
    }

    ++g_cutwires_passed;
    std::cout << "[PASS] CW_ARENA_HEAP_LEAK (1000 3-hop PCSR BFS cycles on BumpArena, found="
              << expected_count << " nodes, 0 overflows, save/reload + tombstone verified)\n";
    return true;
}

/* ============================================================================
 * Test 6: NVMe ChunkStore (SYN-CCHUNK-V2\n, 4 MiB chunks, LRU, fail-closed cap)
 * ============================================================================ */
bool test_chunk_store(const fs::path& work_dir) {
    fs::path store_dir = work_dir / "chunk_store";
    std::error_code ec;
    fs::remove_all(store_dir, ec);

    /* Cap at 12 MiB storage, 8 MiB LRU cache. */
    cyber::storage::ChunkStore store(store_dir.string(),
                                     12ULL * 1024ULL * 1024ULL,
                                     10ULL * 1024ULL * 1024ULL);

    /* Put a 9 MiB payload (splits into 3 chunks: 4 MiB + 4 MiB + 1 MiB). */
    std::vector<uint8_t> payload(9ULL * 1024ULL * 1024ULL);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(((i * 131u) ^ (i >> 16) ^ (i >> 22) ^ 17u) & 0xFFu);
    }

    std::string err;
    std::string sha = store.put(payload.data(), payload.size(), &err);
    CHECK(sha.size() == 64, "ChunkStore::put 9 MiB failed: " + err);
    CHECK(store.contains(sha), "ChunkStore::contains returned false");

    std::vector<uint8_t> roundtrip;
    CHECK(store.get(sha, roundtrip, &err), "ChunkStore::get failed: " + err);
    CHECK(roundtrip == payload, "ChunkStore roundtrip payload mismatch");

    /* Attempt a second 5 MiB payload -> exceeds 12 MiB cap, must reject fail-closed. */
    std::vector<uint8_t> overcap(5ULL * 1024ULL * 1024ULL, 0xAB);
    std::string sha2 = store.put(overcap.data(), overcap.size(), &err);
    CHECK(sha2.empty(), "Over-cap put should be rejected fail-closed");
    auto st = store.stats();
    CHECK(st.rejected_over_cap == 1, "Expected rejected_over_cap == 1");
    CHECK(st.cache_hits > 0, "Expected LRU cache hits on chunk retrieval");

    std::cout << "[PASS] ChunkStore SYN-CCHUNK-V2 (9 MiB 3-chunk roundtrip, LRU hits="
              << st.cache_hits << ", fail-closed over-cap rejected)\n";
    return true;
}

/* ============================================================================
 * Cut-Wire 6: CW_UNSIGNED_BAR_MUTATION (worker abort, signed operator OK, >16/60s rate limit)
 * ============================================================================ */
bool test_cw_unsigned_bar_mutation(const fs::path& work_dir) {
    fs::path db_path = work_dir / "mission_bars.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);
    cyber::adapter::MissionCompiler compiler;

    std::string err;
    CHECK(compiler.seed_universal_bars(wal, &err), "seed_universal_bars failed: " + err);

    /* 1. Worker mutation without MutationReceipt MUST abort via SQLite trigger. */
    auto worker_mut = wal.exec_sync(
        "UPDATE frontier_bars SET t2_frontier = 0.50, updated_by = 'worker' "
        "WHERE metric_id = 'verify.test_pass_rate';");
    CHECK(!worker_mut.ok() &&
              worker_mut.error.find("CUTWIRE_RED:CW_UNSIGNED_BAR_MUTATION") != std::string::npos,
          "Worker mutation to frontier_bars was not aborted: " + worker_mut.error);

    auto worker_ins = wal.exec_sync(
        "INSERT INTO frontier_bars (metric_id, dimension, direction, t0_floor, t2_frontier, t3_stretch, updated_by, updated_ns) "
        "VALUES ('fake.metric', 'Fake', 'MAX', 0.1, 0.2, 0.3, 'worker', 12345);");
    CHECK(!worker_ins.ok() &&
              worker_ins.error.find("CUTWIRE_RED:CW_UNSIGNED_BAR_MUTATION") != std::string::npos,
          "Worker insert to frontier_bars was not aborted: " + worker_ins.error);

    /* 2. Compile mission clause into mission_clauses + objectives. */
    auto clause = compiler.compile_clause(
        wal,
        ".cyber/mission.md",
        "Maintain  100%  hermetic test pass rate and raise mutation kill rate to 0.90.",
        "Raise mutation oracle strength",
        "verify.mull_kill_rate",
        1.5,
        0.90);
    CHECK(clause.ok && clause.clause_sha256.size() == 64, "compile_clause failed: " + clause.error);

    /* Deduplication check: recompiling whitespace-equivalent clause yields identical SHA. */
    auto clause_dup = compiler.compile_clause(
        wal,
        ".cyber/mission.md",
        "Maintain 100% hermetic test pass rate and raise mutation kill rate to 0.90.",
        "Raise mutation oracle strength",
        "verify.mull_kill_rate",
        1.5,
        0.90);
    CHECK(clause_dup.ok && clause_dup.clause_sha256 == clause.clause_sha256,
          "Mission clause content-addressing dedup mismatch");

    /* 3. Signed operator mutation succeeds; 16 mutations within 60s succeed; 17th is rate-limited. */
    const std::string op_key = "operator-secret-hmac-key-2026";
    for (int i = 0; i < 16; ++i) {
        cyber::adapter::FrontierBarSpec bar{
            "verify.mull_kill_rate",
            "Oracle Strength",
            "MAX",
            0.70,
            0.85 + 0.002 * i,
            0.92,
            "Diff-scoped LLVM-IR mutation"
        };
        auto mr = compiler.mutate_frontier_bar(wal, op_key, "operator", clause.clause_sha256, bar);
        CHECK(mr.ok && !mr.rate_limited && mr.receipt.receipt_sha256.size() == 64 &&
                  mr.receipt.hmac_sig.size() == 64,
              "Signed operator mutation #" + std::to_string(i + 1) + " failed: " + mr.error);
    }

    cyber::adapter::FrontierBarSpec bar17{
        "verify.mull_kill_rate",
        "Oracle Strength",
        "MAX",
        0.70,
        0.90,
        0.95,
        "Diff-scoped LLVM-IR mutation"
    };
    auto mr17 = compiler.mutate_frontier_bar(wal, op_key, "operator", clause.clause_sha256, bar17);
    CHECK(!mr17.ok && mr17.rate_limited, "17th mutation within 60s must be rate-limited");

    ++g_cutwires_passed;
    std::cout << "[PASS] CW_UNSIGNED_BAR_MUTATION (worker aborted, 16 signed HMAC mutations OK, 17th rate-limited)\n";
    return true;
}

/* ============================================================================
 * Cut-Wire 7: CW_AUTO_ONBOARD_3_REPOS (C++, Rust, Python inside build/tmp_repos/)
 * ============================================================================ */
bool test_cw_auto_onboard_3_repos(const fs::path& tmp_repos_dir) {
    std::error_code ec;
    fs::remove_all(tmp_repos_dir, ec);
    fs::create_directories(tmp_repos_dir, ec);

    /* 1. Unseen C++23 repo */
    fs::path cpp_repo = tmp_repos_dir / "unseen_cpp_engine";
    write_text_file(cpp_repo / "CMakeLists.txt",
                    "cmake_minimum_required(VERSION 3.24)\n"
                    "project(unseen_cpp_engine)\n"
                    "add_executable(engine src/main.cpp src/math.cpp)\n");
    write_text_file(cpp_repo / "src/math.cpp",
                    "int compute_sum(int a, int b) { return a + b; }\n"
                    "int compute_prod(int a, int b) { return a * b; }\n");
    write_text_file(cpp_repo / "src/main.cpp",
                    "int compute_sum(int, int);\n"
                    "int compute_prod(int, int);\n"
                    "int main() { return compute_sum(1, 2) + compute_prod(3, 4); }\n");
    write_text_file(cpp_repo / "tests/test_math.cpp",
                    "int test_basic() { return 0; }\n");

    /* 2. Unseen Rust repo */
    fs::path rust_repo = tmp_repos_dir / "unseen_rust_cli";
    write_text_file(rust_repo / "Cargo.toml",
                    "[package]\nname = \"unseen_rust_cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
    write_text_file(rust_repo / "src/lib.rs",
                    "pub fn parse_input(x: i32) -> i32 { helper_scale(x) }\n"
                    "fn helper_scale(x: i32) -> i32 { x * 2 }\n");
    write_text_file(rust_repo / "src/main.rs",
                    "fn main() { let _ = parse_input(21); }\n");
    write_text_file(rust_repo / "tests/cli_test.rs",
                    "fn test_cli_smoke() {}\n");

    /* 3. Unseen Python repo */
    fs::path py_repo = tmp_repos_dir / "unseen_py_service";
    write_text_file(py_repo / "pyproject.toml",
                    "[project]\nname = \"unseen-py-service\"\nversion = \"0.1.0\"\n");
    write_text_file(py_repo / "pkg/__init__.py",
                    "def run_pipeline(x):\n    return transform_row(x)\n");
    write_text_file(py_repo / "pkg/worker.py",
                    "def transform_row(x):\n    return normalize_val(x)\n\n"
                    "def normalize_val(x):\n    return x\n");
    write_text_file(py_repo / "pkg/cli.py",
                    "def main():\n    return run_pipeline(1)\n\n"
                    "if __name__ == \"__main__\":\n    main()\n");
    write_text_file(py_repo / "tests/test_worker.py",
                    "def test_transform():\n    assert True\n");

    struct RepoCheck {
        fs::path path;
        std::string expected_lang;
    };
    std::vector<RepoCheck> repos = {
        {cpp_repo, "cpp"},
        {rust_repo, "rust"},
        {py_repo, "python"}
    };

    for (const auto& rc : repos) {
        auto init_res = cyber::adapter::cyber_init_repo(rc.path.string());
        CHECK(init_res.ok, "cyber_init_repo failed for " + rc.path.string() + ": " + init_res.error);
        CHECK(fs::exists(init_res.project_toml_path), ".cyber/project.toml missing");
        CHECK(fs::exists(init_res.frontier_bars_toml_path), ".cyber/frontier_bars.toml missing");

        bool found_lang = false;
        for (const auto& l : init_res.detected_languages) {
            if (l == rc.expected_lang) found_lang = true;
        }
        CHECK(found_lang, "Expected language '" + rc.expected_lang + "' not detected");

        CyberProjectProfile prof{};
        CHECK(cyber_project_discover(rc.path.c_str(), &prof) == 0, "cyber_project_discover failed");
        CHECK(prof.abi_version == CYBER_ADAPTER_ABI_VERSION, "ABI version mismatch");
        CHECK(prof.pack_count >= 1, "pack_count should be >= 1");

        uint32_t live = 0, orphans = 0;
        CHECK(cyber_project_compute_liveness(rc.path.c_str(), &live, &orphans) == 0,
              "cyber_project_compute_liveness failed");
        uint32_t total = live + orphans;
        CHECK(total > 0, "No symbols discovered in " + rc.path.string());
        double ratio = static_cast<double>(live) / static_cast<double>(total);
        CHECK(ratio > 0.90, "Liveness resolution <= 90% for " + rc.path.string() +
                            " (" + std::to_string(live) + "/" + std::to_string(total) + ")");
    }

    ++g_cutwires_passed;
    std::cout << "[PASS] CW_AUTO_ONBOARD_3_REPOS (C++, Rust, Python onboarded with valid .cyber/project.toml & >90% liveness)\n";
    return true;
}

/* ============================================================================
 * Disk governance / retention tests (Plan 22 §7, Plan 03 §8)
 * ============================================================================ */

/* Extended SQLite error mapping: SQLITE_FULL vs SQLITE_IOERR_* vs BUSY vs
 * READONLY vs CONSTRAINT must be distinguishable, including on a real error. */
bool test_wal_error_diagnostics(const fs::path& work_dir) {
    using cyber::storage::WalFailureKind;
    CHECK(cyber::storage::classify_wal_failure(13) == WalFailureKind::DiskFull, "13 != DiskFull");
    CHECK(cyber::storage::classify_wal_failure(10 | (1 << 8)) == WalFailureKind::IoError,
          "IOERR_READ != IoError");
    CHECK(cyber::storage::classify_wal_failure(5) == WalFailureKind::Busy, "5 != Busy");
    CHECK(cyber::storage::classify_wal_failure(8) == WalFailureKind::ReadOnly, "8 != ReadOnly");
    CHECK(cyber::storage::classify_wal_failure(19 | (7 << 8)) == WalFailureKind::Constraint,
          "CONSTRAINT_TRIGGER != Constraint");
    CHECK(cyber::storage::classify_wal_failure(cyber::storage::kWalRcDiskReserveBreach) ==
              WalFailureKind::DiskReserveBreach,
          "reserve breach code not typed");
    CHECK(cyber::storage::classify_wal_failure(cyber::storage::kWalRcDiskUnmeasured) ==
              WalFailureKind::DiskUnmeasured,
          "unmeasured code not typed");
    CHECK(std::string(cyber::storage::wal_failure_kind_name(WalFailureKind::DiskFull)) == "DiskFull",
          "unstable failure name");

    fs::path db_path = work_dir / "error_diag.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);
    auto bad = wal.exec_sync(
        "INSERT INTO kg_edge_families (family_id, family_name) VALUES (99, 'NOPE');");
    CHECK(!bad.ok(), "invalid kg_edge_families row should fail");
    CHECK(bad.failure == WalFailureKind::Constraint, "real CHECK failure not classified Constraint");
    CHECK((bad.extended_rc & 0xff) == SQLITE_CONSTRAINT, "extended_rc lost the primary code");
    CHECK(bad.extended_rc != SQLITE_CONSTRAINT, "extended code was collapsed to the primary code");
    CHECK(bad.error.rfind("SQLITE_CONSTRAINT", 0) == 0, "error text missing primary name: " + bad.error);

    ++g_cutwires_passed;
    std::cout << "[PASS] WAL_ERROR_DIAGNOSTICS (FULL/IOERR/BUSY/READONLY/CONSTRAINT typed; real error "
              << bad.error << ")\n";
    return true;
}

/* Below the reserve watermark: checkpoint -> prune -> VACUUM runs in order, and
 * when it cannot restore the reserve the write is refused with a typed NODATA,
 * never a raw SQLITE_FULL and never a silent drop. */
bool test_disk_guard_reclaim_ladder(const fs::path& work_dir) {
    fs::path db_path = work_dir / "forced_guard.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);

    /* Seed old events with retention off so they survive to the reclaim run. */
    cyber::storage::RetentionPolicy off;
    off.enabled = false;
    wal.set_retention_policy(off);

    /* now_ns() is a monotonic clock, not epoch: "old" is any ts well below it. */
    const uint64_t old_ts = 1000;
    std::string prev_sha(64, '0');
    for (int i = 0; i < 50; ++i) {
        std::string ev_sha = cyber::core::sha256_hex("old_event_" + std::to_string(i));
        auto wr = wal.exec_sync(
            "INSERT INTO events (event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns) "
            "VALUES ('old_" + std::to_string(i) + "'," + std::to_string(i) +
            ",'PHASE','{}','" + prev_sha + "','" + ev_sha + "'," + std::to_string(old_ts + i) + ");");
        CHECK(wr.ok(), "seeding old event failed: " + wr.error);
        prev_sha = ev_sha;
    }

    /* Force the low-watermark path: the reserve can never be met. */
    cyber::storage::DiskGuardConfig guard;
    guard.reserve_bytes = std::numeric_limits<uint64_t>::max();
    guard.vacuum_when_reclaiming = true;
    wal.set_disk_guard(guard);

    cyber::storage::RetentionPolicy policy;
    /* now_ns() is monotonic (time since boot), so a 24 h age window cannot
     * prune the seeded ts_ns≈0 events until the host uptime exceeds 24 h.
     * A 1 s window keeps the test valid on a freshly booted host. */
    policy.max_age_ns = 1ULL * 1000000000ULL;
    policy.max_events = 0;
    wal.set_retention_policy(policy);

    auto refused = wal.exec_sync(
        "INSERT INTO daemon_state (key, value, lamport_seq, updated_ns) VALUES ('k', 'v', 1, " +
        std::to_string(cyber::core::now_ns()) + ");");
    CHECK(!refused.ok(), "write below the reserve watermark must be refused");
    CHECK(refused.failure == cyber::storage::WalFailureKind::DiskReserveBreach,
          "wrong failure kind: " + std::string(cyber::storage::wal_failure_kind_name(refused.failure)));
    CHECK(refused.error.rfind("NODATA:disk-reserve-breach", 0) == 0,
          "refusal is not a typed NODATA: " + refused.error);

    auto stats = wal.disk_guard_stats();
    CHECK(stats.breaches >= 1, "breach not counted");
    CHECK(stats.last_ladder.size() == 3, "expected 3 ladder rungs, got " +
                                             std::to_string(stats.last_ladder.size()));
    CHECK(stats.last_ladder[0] == "checkpoint-truncate", "ladder rung 1 order wrong");
    CHECK(stats.last_ladder[1] == "retention-prune", "ladder rung 2 order wrong");
    CHECK(stats.last_ladder[2] == "vacuum", "ladder rung 3 order wrong");
    CHECK(stats.checkpoint_reclaims >= 1 && stats.prune_reclaims >= 1 && stats.vacuum_reclaims >= 1,
          "ladder counters missing");

    int64_t daemon_rows = 0;
    int64_t events_left = 0;
    {
        auto reader = wal.open_reader();
        CHECK(reader.query_int64("SELECT count(*) FROM daemon_state;", daemon_rows) == SQLITE_OK,
              "daemon_state count failed");
        CHECK(reader.query_int64("SELECT count(*) FROM events;", events_left) == SQLITE_OK,
              "events count failed");
    }
    CHECK(daemon_rows == 0, "the refused write landed anyway");
    CHECK(events_left == 0, "reclaim ladder did not prune the old events");

    ++g_cutwires_passed;
    std::cout << "[PASS] DISK_GUARD_RECLAIM_LADDER (checkpoint -> prune -> vacuum; typed "
              << refused.error << "; refused write not applied)\n";
    return true;
}

/* Retention never deletes a receipt for a SEALED cycle, and repeated runs are
 * deterministic (the second run is a no-op). */
bool test_retention_keeps_sealed_receipts(const fs::path& work_dir) {
    fs::path db_path = work_dir / "retention_sealed.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);
    const uint64_t ts = cyber::core::now_ns();
    /* Monotonic clock, not epoch: old receipts get a ts far below now. */
    const uint64_t old_ts = 1000;
    const std::string sha = cyber::core::sha256_hex("retention-sealed");

    CHECK(wal.exec_sync(
              "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
              "VALUES ('t1', 'dk_seal', 'P1', 'FILE', 'READY', 'core', 'src/a.cpp', " +
              std::to_string(ts) + ", " + std::to_string(ts) + ");")
              .ok(),
          "task insert failed");
    for (const auto& sess : {std::pair<std::string, std::string>{"hns_sealed", "SEALED"},
                             std::pair<std::string, std::string>{"hns_open", "EXECUTING"}}) {
        CHECK(wal.exec_sync(
                  "INSERT INTO harness_native_session (hns_id, task_id, route_kind, model_id, status, created_ns, updated_ns) "
                  "VALUES ('" + sess.first + "', 't1', 'local-inproc', 'qwen3-coder', '" + sess.second + "', " +
                  std::to_string(ts) + ", " + std::to_string(ts) + ");")
                  .ok(),
              "session insert failed");
    }
    for (const auto& rec : {std::pair<std::string, std::string>{"c_sealed", "hns_sealed"},
                            std::pair<std::string, std::string>{"c_open", "hns_open"}}) {
        CHECK(wal.exec_sync(
                  "INSERT INTO net_call_receipts (call_id, hns_id, provider, endpoint_hash, http_status, latency_ms, req_sha256, resp_sha256, ts_ns) "
                  "VALUES ('" + rec.first + "', '" + rec.second + "', 'subq', '" + sha + "', 200, 1.5, '" +
                  sha + "', '" + sha + "', " + std::to_string(old_ts) + ");")
                  .ok(),
              "receipt insert failed");
    }

    cyber::storage::RetentionPolicy policy;
    /* Monotonic clock: see test_disk_guard_reclaim_ladder. 1 s is enough for
     * receipts stamped at ts_ns=1000 and independent of host uptime. */
    policy.max_age_ns = 1ULL * 1000000000ULL;
    policy.max_events = 0;
    wal.set_retention_policy(policy);

    auto first = wal.apply_retention_now();
    CHECK(first.error.empty(), "retention failed: " + first.error);
    CHECK(first.receipts_deleted == 1, "expected exactly the unsealed receipt pruned, got " +
                                          std::to_string(first.receipts_deleted));

    int64_t sealed_left = 0;
    int64_t open_left = 0;
    {
        auto reader = wal.open_reader();
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM net_call_receipts WHERE hns_id = 'hns_sealed';", sealed_left) ==
                  SQLITE_OK,
              "sealed receipt count failed");
        CHECK(reader.query_int64(
                  "SELECT count(*) FROM net_call_receipts WHERE hns_id = 'hns_open';", open_left) ==
                  SQLITE_OK,
              "open receipt count failed");
    }
    CHECK(sealed_left == 1, "a sealed receipt was deleted");
    CHECK(open_left == 0, "the unsealed receipt survived");

    auto second = wal.apply_retention_now();
    CHECK(second.error.empty() && second.receipts_deleted == 0 && second.events_deleted == 0 &&
              second.chat_deleted == 0 && second.turns_deleted == 0,
          "retention is not deterministic/idempotent on a second run");

    ++g_cutwires_passed;
    std::cout << "[PASS] RETENTION_KEEPS_SEALED_RECEIPTS (sealed=1 kept, unsealed pruned, second run "
                 "no-op)\n";
    return true;
}

/* 100k inserts with retention on: the DB file plateaus and the WAL stays under
 * the journal_size_limit. Prints the measured size table. */
bool test_retention_plateau_and_wal_bound(const fs::path& work_dir) {
    fs::path db_path = work_dir / "retention_plateau.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    cyber::storage::AsyncWalWriter wal(db_path.string(), true);
    cyber::storage::DiskGuardConfig guard;
    guard.reserve_bytes = 2ULL * 1024ULL * 1024ULL; /* 2 MiB: no pressure; retention alone must bound */
    wal.set_disk_guard(guard);
    cyber::storage::RetentionPolicy policy;
    policy.max_age_ns = 0;
    policy.max_events = 20000;
    wal.set_retention_policy(policy);

    auto db_size = [&]() -> uint64_t {
        std::error_code size_ec;
        return static_cast<uint64_t>(fs::file_size(db_path, size_ec));
    };

    const uint64_t db_before = db_size();
    std::vector<std::pair<int, uint64_t>> samples;
    std::string prev_sha(64, '0');
    constexpr int kBatches = 200;
    constexpr int kPerBatch = 500;

    for (int b = 0; b < kBatches; ++b) {
        std::ostringstream sql;
        for (int e = 0; e < kPerBatch; ++e) {
            const int seq = b * kPerBatch + e + 1;
            std::string ev_sha = cyber::core::sha256_hex("retention_ev_" + std::to_string(seq));
            sql << "INSERT INTO events (event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns) "
                << "VALUES ('rev_" << seq << "'," << seq << ",'PHASE','{\"seq\":" << seq << "}','"
                << prev_sha << "','" << ev_sha << "'," << cyber::core::now_ns() << ");\n";
            prev_sha = ev_sha;
        }
        auto wr = wal.exec_sync(sql.str());
        CHECK(wr.ok(), "retention insert batch failed: " + wr.error);
        if (b % 20 == 0 || b == kBatches - 1) samples.emplace_back(b, db_size());
    }

    /* Apply the policy once more, then checkpoint, so the final figures are
     * exactly the bounded steady state. */
    auto final_ret = wal.apply_retention_now();
    CHECK(final_ret.error.empty(), "final retention failed: " + final_ret.error);
    wal.force_checkpoint();
    const uint64_t db_after = db_size();
    const uint64_t wal_after = wal.wal_size_bytes();
    int64_t events_left = 0;
    {
        auto reader = wal.open_reader();
        CHECK(reader.query_int64("SELECT count(*) FROM events;", events_left) == SQLITE_OK,
              "event count failed");
    }

    /* Plateau: over the second half the file may not keep growing. */
    const size_t half = samples.size() / 2;
    uint64_t lo = std::numeric_limits<uint64_t>::max();
    uint64_t hi = 0;
    for (size_t i = half; i < samples.size(); ++i) {
        lo = std::min(lo, samples[i].second);
        hi = std::max(hi, samples[i].second);
    }

    CHECK(events_left <= 20000, "retention cap breached: " + std::to_string(events_left));
    CHECK(wal_after <= cyber::storage::AsyncWalWriter::kJournalSizeLimitBytes,
          "WAL above journal_size_limit: " + std::to_string(wal_after));
    CHECK(wal_after <= 4096, "WAL did not truncate after checkpoint: " + std::to_string(wal_after));
    CHECK(hi - lo <= 1024ULL * 1024ULL,
          "DB did not plateau (spread " + std::to_string(hi - lo) + " bytes)");
    CHECK(db_after <= db_before + 32ULL * 1024ULL * 1024ULL,
          "DB grew without bound: before=" + std::to_string(db_before) +
              " after=" + std::to_string(db_after));

    std::cout << "[MEASURE] retention plateau (100k events, max_events=20000):\n"
              << "  batch    db_bytes\n";
    for (const auto& s : samples) {
        std::cout << "  " << s.first << "\t" << s.second << "\n";
    }
    std::cout << "  before=" << db_before << " final=" << db_after << " plateau_spread="
              << (hi - lo) << " events_left=" << events_left << " wal_after_checkpoint="
              << wal_after << "\n";

    ++g_cutwires_passed;
    std::cout << "[PASS] RETENTION_PLATEAU_AND_WAL_BOUND (db plateaus at " << db_after
              << " B, WAL " << wal_after << " B after checkpoint)\n";
    return true;
}

/* ============================================================================
 * Plan 03 §1.1 / REQ-07: SQLite >= 3.51.3 pin (pure version seam + runtime)
 * ============================================================================ */
bool test_sqlite_version_pin() {
    using namespace cyber::storage;
    const SqliteVersionCheck old = evaluate_sqlite_version(3051002);
    CHECK(!old.ok, "3051002 (3.51.2) must be refused");
    CHECK(old.error.rfind("NODATA:sqlite-too-old:3.51.2", 0) == 0,
          "typed error missing for 3.51.2: " + old.error);

    const SqliteVersionCheck exact = evaluate_sqlite_version(3051003);
    CHECK(exact.ok && exact.error.empty(), "3051003 (3.51.3) must pass");

    const SqliteVersionCheck newer = evaluate_sqlite_version(3054001);
    CHECK(newer.ok, "3054001 (3.54.1) must pass");

    const SqliteVersionCheck zero = evaluate_sqlite_version(0);
    CHECK(!zero.ok && zero.error.rfind("NODATA:sqlite-too-old:0.0.0", 0) == 0,
          "unmeasured version 0 must fail closed: " + zero.error);

    const SqliteVersionCheck actual = check_sqlite_version();
    CHECK(actual.ok, "host SQLite below pin: " + actual.error);
    CHECK(actual.version_number >= kSqliteMinVersionNumber,
          "host sqlite3_libversion_number below pin");
    CHECK(AsyncWalWriter::sqlite_version_number() == actual.version_number,
          "check_sqlite_version seam mismatch with sqlite_version_number()");

    std::cout << "[PASS] SQLITE_VERSION_PIN (3051002 refused, 3051003 accepted, host "
              << actual.version << "=" << actual.version_number << ")\n";
    return true;
}

/* ============================================================================
 * Plan 03 §1.4 / REQ-38: reversible schema migration up -> down -> up,
 * replay hash + row preservation, checksum integrity, fail-closed newer DB.
 * ============================================================================ */
bool test_reversible_schema_migration_roundtrip(const fs::path& work_dir) {
    using namespace cyber::storage;
    fs::path db_path = work_dir / "migration_roundtrip.db";
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);

    std::string original_root;
    std::string original_events_hash;
    std::string original_tasks_hash;
    int64_t original_events = 0;
    int64_t original_tasks = 0;

    auto hash_rows = [](const std::vector<std::vector<std::string>>& rows) {
        std::string material;
        for (const auto& row : rows) {
            for (const auto& cell : row) {
                material += cell;
                material.push_back('\x1f');
            }
            material.push_back('\n');
        }
        return cyber::core::sha256_hex(material);
    };

    {
        AsyncWalWriter wal(db_path.string(), true);
        const std::string sha = cyber::core::sha256_hex("migration-task");
        auto task_insert = wal.exec_sync(
            "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, created_ns, updated_ns) "
            "VALUES ('tm1', 'dk_migr', 'P1', 'FILE', 'READY', 'core', 'src/migr.cpp', " +
            std::to_string(cyber::core::now_ns()) + ", " +
            std::to_string(cyber::core::now_ns()) + ");");
        CHECK(task_insert.ok(), "task seed failed: " + task_insert.error);
        (void)sha;

        for (int i = 0; i < 4; ++i) {
            EventAppend ev;
            ev.event_id = "ev_migr_" + std::to_string(i);
            ev.lamport_seq = static_cast<uint64_t>(i + 1);
            ev.event_kind = "MIGRATION_PROBE";
            ev.payload_json = "{\"i\":" + std::to_string(i) + "}";
            ev.ts_ns = cyber::core::now_ns();
            auto wr = wal.append_event(ev);
            CHECK(wr.ok(), "append_event failed: " + wr.error);
        }
        auto verified = wal.verify_ledger();
        CHECK(verified.ok && verified.root.size() == 64,
              "ledger verify before migration failed: " + verified.error);
        original_root = verified.root;

        auto reader = wal.open_reader();
        std::vector<std::vector<std::string>> event_rows;
        CHECK(reader.query_rows(
                  "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                  "FROM events ORDER BY rowid;",
                  event_rows) == SQLITE_OK,
              "events query failed");
        CHECK(reader.query_int64("SELECT count(*) FROM events;", original_events) == SQLITE_OK &&
                  original_events == 4,
              "expected 4 seeded events");
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", original_tasks) == SQLITE_OK &&
                  original_tasks == 1,
              "expected 1 seeded task");
        original_events_hash = hash_rows(event_rows);
        std::vector<std::vector<std::string>> task_rows;
        CHECK(reader.query_rows(
                  "SELECT task_id, dedup_key, phase, granularity, status, pillar, target_path "
                  "FROM tasks ORDER BY task_id;",
                  task_rows) == SQLITE_OK,
              "tasks query failed");
        original_tasks_hash = hash_rows(task_rows);
    }

    sqlite3* raw = nullptr;
    const auto& api = cyber::sqlite::Api::get();
    {
        int rc = api.open_v2(db_path.string().c_str(), &raw,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr);
        CHECK(rc == SQLITE_OK && raw != nullptr, "raw sqlite open failed");
        auto close_raw = [&]() {
            if (raw != nullptr) {
                api.close_v2(raw);
                raw = nullptr;
            }
        };

        const auto& canonical = canonical_schema_migrations();
        std::vector<int> expected_down;
        for (auto it = canonical.rbegin(); it != canonical.rend(); ++it) {
            expected_down.push_back(it->version);
        }
        std::vector<int> expected_up;
        for (const auto& m : canonical) expected_up.push_back(m.version);
        auto down1 = schema_rollback(raw, 0);
        CHECK(down1.ok && down1.user_version_after == 0 &&
                  down1.rolled_back_versions == expected_down,
              "rollback to 0 failed: " + down1.error);
        int64_t index_left = 0;
        {
            ReadOnlyConnection reader(db_path.string());
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_events_ts_ns';",
                      index_left) == SQLITE_OK && index_left == 0,
                  "down migration did not drop idx_events_ts_ns");
            CHECK(reader.query_int64("SELECT count(*) FROM schema_migrations;", index_left) ==
                      SQLITE_OK && index_left == 0,
                  "down migration did not remove schema_migrations row");
            int64_t promoted_left = 0;
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM pragma_table_info('cvr_state') WHERE name IN "
                      "('band','owner','setpoint_f64','mde_f64','deadband_f64','hysteresis_f64',"
                      "'estimate_f64','cov_f64','regime','spec_sha256');",
                      promoted_left) == SQLITE_OK && promoted_left == 0,
                  "down migration did not drop cvr_state promoted columns");
            int64_t receipts_left = 0;
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='receipts_v3';",
                      receipts_left) == SQLITE_OK && receipts_left == 0,
                  "down migration did not drop receipts_v3");
            std::vector<std::vector<std::string>> event_rows;
            std::vector<std::vector<std::string>> task_rows;
            CHECK(reader.query_rows(
                      "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                      "FROM events ORDER BY rowid;",
                      event_rows) == SQLITE_OK,
                  "events query after down failed");
            CHECK(reader.query_rows(
                      "SELECT task_id, dedup_key, phase, granularity, status, pillar, target_path "
                      "FROM tasks ORDER BY task_id;",
                      task_rows) == SQLITE_OK,
                  "tasks query after down failed");
            CHECK(event_rows.size() == static_cast<size_t>(original_events) &&
                      hash_rows(event_rows) == original_events_hash,
                  "down migration lost or changed events rows");
            CHECK(task_rows.size() == static_cast<size_t>(original_tasks) &&
                      hash_rows(task_rows) == original_tasks_hash,
                  "down migration lost or changed tasks rows");
        }

        auto up1 = schema_migrate(raw, -1);
        CHECK(up1.ok && up1.user_version_after == latest_schema_version() &&
                  up1.applied_versions == expected_up,
              "up migration after down failed: " + up1.error);
        auto idem = schema_migrate(raw, -1);
        CHECK(idem.ok && idem.applied_versions.empty() &&
                  idem.user_version_after == latest_schema_version(),
              "migration is not idempotent: " + idem.error);
        int64_t idx_up = 0;
        {
            ReadOnlyConnection reader(db_path.string());
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_events_ts_ns';",
                      idx_up) == SQLITE_OK && idx_up == 1,
                  "up migration did not recreate idx_events_ts_ns");
            int64_t promoted_up = 0;
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM pragma_table_info('cvr_state') WHERE name IN "
                      "('band','owner','setpoint_f64','mde_f64','deadband_f64','hysteresis_f64',"
                      "'estimate_f64','cov_f64','regime','spec_sha256');",
                      promoted_up) == SQLITE_OK && promoted_up == 10,
                  "canonical up migration did not promote cvr_state");
            int64_t receipts_up = 0;
            CHECK(reader.query_int64(
                      "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='receipts_v3';",
                      receipts_up) == SQLITE_OK && receipts_up == 1,
                  "canonical up migration did not create receipts_v3");
            std::vector<std::vector<std::string>> event_rows;
            CHECK(reader.query_rows(
                      "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                      "FROM events ORDER BY rowid;",
                      event_rows) == SQLITE_OK,
                  "events query after up failed");
            CHECK(hash_rows(event_rows) == original_events_hash,
                  "up migration changed events rows");
        }

        auto verify_v1 = schema_verify(raw);
        CHECK(verify_v1.ok, "canonical schema_verify failed: " + verify_v1.error);
        std::string detail;
        CHECK(storage_integrity_check(raw, detail) && detail == "OK",
              "integrity check at v1 failed: " + detail);

        /* Custom additive-column migration on top of the canonical registry:
         * up -> down -> up preserves rows. */
        const int probe_version = latest_schema_version() + 1;
        std::vector<SchemaMigration> migs = canonical_schema_migrations();
        migs.push_back(SchemaMigration{
            probe_version,
            "tasks_migration_probe",
            "ALTER TABLE tasks ADD COLUMN migration_probe TEXT NOT NULL DEFAULT '';",
            "ALTER TABLE tasks DROP COLUMN migration_probe;"
        });
        auto up2 = schema_migrate(raw, probe_version, migs);
        CHECK(up2.ok && up2.user_version_after == probe_version &&
                  up2.applied_versions.size() == 1 &&
                  up2.applied_versions[0] == probe_version,
              "custom up failed: " + up2.error);
        auto down2 = schema_rollback(raw, latest_schema_version(), migs);
        CHECK(down2.ok && down2.user_version_after == latest_schema_version() &&
                  down2.rolled_back_versions.size() == 1 &&
                  down2.rolled_back_versions[0] == probe_version,
              "custom rollback failed: " + down2.error);
        auto up3 = schema_migrate(raw, probe_version, migs);
        CHECK(up3.ok && up3.user_version_after == probe_version,
              "custom re-up failed: " + up3.error);
        auto verify_v2 = schema_verify(raw, migs);
        CHECK(verify_v2.ok, "custom registry schema_verify failed: " + verify_v2.error);

        /* Non-reversible migration is RED, not applied. */
        std::vector<SchemaMigration> bad = canonical_schema_migrations();
        bad.push_back(SchemaMigration{
            probe_version, "irreversible_probe",
            "CREATE TABLE IF NOT EXISTS irr_probe (x INTEGER);", ""});
        auto bad_res = schema_migrate(raw, probe_version, bad);
        CHECK(!bad_res.ok &&
                  bad_res.error.find("RED:non-reversible-migration:" +
                                     std::to_string(probe_version)) != std::string::npos,
              "non-reversible migration was not refused as RED: " + bad_res.error);
        CHECK(schema_user_version(raw) == probe_version,
              "refused migration must not advance user_version");

        auto down_to_canonical = schema_rollback(raw, latest_schema_version(), migs);
        CHECK(down_to_canonical.ok &&
                  down_to_canonical.user_version_after == latest_schema_version(),
              "final rollback to canonical failed: " + down_to_canonical.error);
        CHECK(storage_integrity_check(raw, detail) && detail == "OK",
              "integrity check after final rollback failed: " + detail);
        close_raw();
    }

    /* Reopen through the production path; replay hash must be identical. */
    {
        AsyncWalWriter reopened(db_path.string(), false);
        auto verified = reopened.verify_ledger();
        CHECK(verified.ok && verified.root == original_root,
              "replay/merkle root changed across migration roundtrip: " + verified.error);
        auto reader = reopened.open_reader();
        int64_t events_after = 0;
        int64_t tasks_after = 0;
        CHECK(reader.query_int64("SELECT count(*) FROM events;", events_after) == SQLITE_OK &&
                  events_after == original_events,
              "event row loss across migration roundtrip");
        CHECK(reader.query_int64("SELECT count(*) FROM tasks;", tasks_after) == SQLITE_OK &&
                  tasks_after == original_tasks,
              "task row loss across migration roundtrip");
        std::vector<std::vector<std::string>> event_rows;
        CHECK(reader.query_rows(
                  "SELECT event_id, lamport_seq, event_kind, payload_json, prev_sha256, event_sha256, ts_ns "
                  "FROM events ORDER BY rowid;",
                  event_rows) == SQLITE_OK,
              "events query on reopen failed");
        CHECK(hash_rows(event_rows) == original_events_hash,
              "events content hash changed across migration roundtrip");
    }

    /* A DB with a newer user_version fails closed on open and on raw verify. */
    {
        fs::path future_db = work_dir / "migration_future.db";
        fs::remove(future_db, ec);
        {
            AsyncWalWriter wal(future_db.string(), true);
        }
        sqlite3* fdb = nullptr;
        CHECK(api.open_v2(future_db.string().c_str(), &fdb,
                          SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, nullptr) == SQLITE_OK &&
                  fdb != nullptr,
              "future db open failed");
        char* emsg = nullptr;
        CHECK(api.exec(fdb, "PRAGMA user_version = 999;", nullptr, nullptr, &emsg) == SQLITE_OK,
              "failed to set future user_version");
        if (emsg) api.free(emsg);
        auto future_verify = schema_verify(fdb);
        CHECK(!future_verify.ok &&
                  future_verify.error.rfind("NODATA:schema-version-too-new:current=999", 0) == 0,
              "schema_verify did not fail closed on future version: " + future_verify.error);
        bool threw = false;
        try {
            AsyncWalWriter refused(future_db.string(), true);
        } catch (const std::exception& e) {
            threw = std::string(e.what()).find("NODATA:schema-version-too-new") != std::string::npos;
        }
        CHECK(threw, "AsyncWalWriter did not fail closed on newer schema version");
        bool ro_threw = false;
        try {
            ReadOnlyConnection refused_ro(future_db.string());
        } catch (const std::exception& e) {
            ro_threw = std::string(e.what()).find("schema-version-too-new") != std::string::npos;
        }
        CHECK(ro_threw, "ReadOnlyConnection did not fail closed on newer schema version");
        api.close_v2(fdb);
    }

    std::cout << "[PASS] SCHEMA_MIGRATION_ROUNDTRIP (up->down->up preserves "
              << original_events << " events / replay root, additive column roundtrip, "
                 "checksum integrity, newer version fails closed)\n";
    return true;
}

/* ============================================================================
 * Plan 03 §6 / REQ-03-R2-03,04: Mobius delta apply/cancel inverse + cache
 * ============================================================================ */
bool test_mobius_delta_cache() {
    using namespace cyber::storage;

    CHECK(mobius_wrap_add(INT64_MAX, 1) == INT64_MIN, "MAX+1 must wrap to MIN");
    CHECK(mobius_wrap_sub(INT64_MIN, 1) == INT64_MAX, "MIN-1 must wrap to MAX");
    CHECK(mobius_wrap_neg(INT64_MIN) == INT64_MIN, "-INT64_MIN must wrap to INT64_MIN");
    CHECK(mobius_wrap_add(INT64_MIN, INT64_MIN) == 0, "MIN+MIN must wrap to 0");

    std::vector<int64_t> base = {INT64_MIN, INT64_MAX, -1, 0, 42};
    std::vector<int64_t> delta = {1, -1, INT64_MIN, INT64_MAX, -42};
    std::vector<int64_t> state = base;
    mobius_delta_apply(state.data(), delta.data(), state.size());
    CHECK(state[0] == mobius_wrap_add(base[0], 1), "MIN+1 wrapped unexpectedly");
    CHECK(state[2] == mobius_wrap_add(-1, INT64_MIN), "-1+MIN wrapped unexpectedly");
    mobius_delta_cancel(state.data(), delta.data(), state.size());
    CHECK(state == base, "apply then cancel was not bit-exact");

    std::vector<int64_t> reconstructed(base.size());
    mobius_delta_diff(base.data(), state.data(), reconstructed.data(), base.size());
    for (size_t i = 0; i < base.size(); ++i) {
        CHECK(reconstructed[i] == 0, "diff of identical states must be zero");
    }

    MobiusDeltaCache cache(4, 1024ULL * 1024ULL);
    std::string err;
    const int64_t keyframe[4] = {0, 0, 0, 0};
    CHECK(cache.set_keyframe(keyframe, 4, 0, &err), "set_keyframe failed: " + err);
    const int64_t s1[4] = {1, 1, 1, 1};
    const int64_t s2[4] = {2, 2, 2, 2};
    CHECK(cache.record_state(s1, 4, 1, 10, &err), "record_state 1 failed: " + err);
    CHECK(cache.record_state(s2, 4, 2, 20, &err), "record_state 2 failed: " + err);
    CHECK(cache.unique_deltas() == 1, "identical deltas must share one content address");
    CHECK(cache.journal().size() == 2 &&
              cache.journal()[0].digest_sha256 == cache.journal()[1].digest_sha256,
          "same delta at two positions must share one digest");
    CHECK(cache.journal()[1].state_index == 2 && cache.journal()[1].length == 4,
          "journal record missing state_index/length");

    std::vector<int64_t> rec;
    CHECK(cache.reconstruct(2, rec, &err) && rec.size() == 4 && rec[0] == 2 && rec[3] == 2,
          "reconstruct(2) failed: " + err);
    std::vector<int64_t> buf(keyframe, keyframe + 4);
    CHECK(cache.apply_record(1, buf.data(), 4, &err) && buf[0] == 1 && buf[3] == 1,
          "apply_record failed: " + err);
    CHECK(cache.cancel_record(1, buf.data(), 4, &err) && buf[0] == 0 && buf[3] == 0,
          "cancel_record failed: " + err);

    MobiusDeltaCache tiny(4, 32);
    CHECK(!tiny.set_keyframe(keyframe, 4, 0, &err) &&
              err.rfind("NODATA:delta-cache-budget-exceeded", 0) == 0,
          "tiny cache budget must fail closed: " + err);

    std::cout << "[PASS] MOBIUS_DELTA_CACHE (INT64_MIN/MAX wrapping inverse bit-exact, "
                 "content-address dedup, budget fail-closed)\n";
    return true;
}

} // namespace

int main() {
    fs::path build_test_dir = fs::path("build") / "test_artifacts";
    std::error_code ec;
    fs::create_directories(build_test_dir, ec);

    auto run = [](bool ok) {
        if (ok) ++g_tests_passed;
    };

    run(test_cw_hns_batch_sha_and_crc_parity());
    run(test_wal_schema_and_cutwires(build_test_dir));
    run(test_cw_wal_bloat_and_40_readers(build_test_dir));
    run(test_cw_pcsr_and_arena_bfs(build_test_dir));
    run(test_chunk_store(build_test_dir));
    run(test_cw_unsigned_bar_mutation(build_test_dir));
    run(test_cw_auto_onboard_3_repos(fs::path("build") / "tmp_repos"));
    run(test_wal_error_diagnostics(build_test_dir));
    run(test_disk_guard_reclaim_ladder(build_test_dir));
    run(test_retention_keeps_sealed_receipts(build_test_dir));
    run(test_retention_plateau_and_wal_bound(build_test_dir));
    run(test_sqlite_version_pin());
    run(test_reversible_schema_migration_roundtrip(build_test_dir));
    run(test_mobius_delta_cache());

    std::cout << "\n=== Phase 1A Summary ===\n"
              << "Test groups passed: " << g_tests_passed << " / " << (g_tests_passed + g_tests_failed) << "\n"
              << "Cut-wires passed:   " << g_cutwires_passed << " / 11\n";
    return (g_tests_failed == 0 && g_cutwires_passed == 11) ? 0 : 1;
}
