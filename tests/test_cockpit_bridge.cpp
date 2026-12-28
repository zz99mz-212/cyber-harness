// Cockpit bridge tests: fixture stores -> bounded snapshot, typed NODATA,
// truncation, deterministic JSON/SHA, secret redaction and bounded strings.

#include "cyber/cockpit_bridge.hpp"

#include "cyber/event_fabric.hpp"
#include "cyber/harness_abi.h"
#include "cyber/lmstudio.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <new>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using cyber::bridge::CockpitSnapshot;
using cyber::bridge::SnapshotSource;
using cyber::sqlite::Api;

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_failures;
}

bool exec(sqlite3* db, const std::string& sql) {
    char* msg = nullptr;
    const int rc = Api::get().exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        std::printf("SQL error: %s\nSQL: %s\n", msg != nullptr ? msg : "(null)", sql.c_str());
        if (msg != nullptr) Api::get().free(msg);
        return false;
    }
    if (msg != nullptr) Api::get().free(msg);
    return true;
}

sqlite3* open_db(const fs::path& p) {
    sqlite3* db = nullptr;
    const std::string path = p.string();
    const int rc =
        Api::get().open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        if (db != nullptr) Api::get().close_v2(db);
        return nullptr;
    }
    return db;
}

void close_db(sqlite3* db) {
    if (db != nullptr) Api::get().close_v2(db);
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

bool nodata_has(const CockpitSnapshot& snap, const std::string& prefix) {
    for (const std::string& line : snap.nodata) {
        if (line.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

/* Size + mtime stamp used to prove a read-only SQLite open never mutates the
 * database or its -wal/-shm sidecars. */
struct FileStamp {
    bool     exists = false;
    uint64_t size = 0;
    int64_t  mtime_sec = 0;
    int64_t  mtime_nsec = 0;

    bool same(const FileStamp& o) const {
        return exists == o.exists && size == o.size && mtime_sec == o.mtime_sec &&
               mtime_nsec == o.mtime_nsec;
    }
};

FileStamp stamp(const fs::path& p) {
    FileStamp f;
    struct stat s {};
    if (::stat(p.c_str(), &s) == 0) {
        f.exists = true;
        f.size = static_cast<uint64_t>(s.st_size);
        f.mtime_sec = static_cast<int64_t>(s.st_mtim.tv_sec);
        f.mtime_nsec = static_cast<int64_t>(s.st_mtim.tv_nsec);
    }
    return f;
}

// Mirrors the production workspace index schema (src/adapter/workspace_index.cpp
// kSchema): the MAG projection reads files.parse_state, and the cockpit KG read
// reads symbols.line. A fixture that drifts from the real schema must fail typed
// (see the legacy-schema check below), never silently drop a column.
const char* kKgSchema = R"SQL(
CREATE TABLE repos(
  repo_uid TEXT PRIMARY KEY,
  root_path TEXT NOT NULL,
  rights TEXT NOT NULL,
  privacy TEXT NOT NULL,
  git_root_commit TEXT NOT NULL DEFAULT '',
  indexed_ns INTEGER NOT NULL DEFAULT 0,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'pending'
);
CREATE TABLE files(
  repo_uid TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  size INTEGER NOT NULL,
  mtime_ns INTEGER NOT NULL,
  alloc_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  language TEXT NOT NULL,
  parse_state TEXT NOT NULL,
  dev INTEGER NOT NULL DEFAULT 0,
  ino INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(repo_uid, rel_path)
);
CREATE TABLE symbols(
  symbol_uid TEXT PRIMARY KEY,
  repo_uid TEXT NOT NULL,
  unit_id TEXT NOT NULL,
  language TEXT NOT NULL,
  usr TEXT NOT NULL,
  qname TEXT NOT NULL,
  kind TEXT NOT NULL,
  file TEXT NOT NULL,
  line INTEGER NOT NULL,
  signature_sha TEXT NOT NULL
);
CREATE TABLE edges(
  from_uid TEXT NOT NULL,
  to_uid TEXT NOT NULL,
  relation TEXT NOT NULL,
  confidence TEXT NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY(from_uid, to_uid, relation)
);
)SQL";

// The pre-parse_state files table: kept to prove the MAG projection reports the
// typed schema NODATA instead of passing with a zero-filled graph.
const char* kLegacyKgSchema = R"SQL(
CREATE TABLE repos(repo_uid TEXT PRIMARY KEY, root_path TEXT NOT NULL);
CREATE TABLE files(repo_uid TEXT, rel_path TEXT, language TEXT);
CREATE TABLE symbols(symbol_uid TEXT PRIMARY KEY, repo_uid TEXT, file TEXT,
                     qname TEXT, kind TEXT, language TEXT, line INTEGER);
CREATE TABLE edges(from_uid TEXT, to_uid TEXT, relation TEXT, confidence REAL, evidence TEXT);
)SQL";

const char* kReceiptSchema = R"SQL(
CREATE TABLE mutation_receipts(receipt_sha256 TEXT PRIMARY KEY, ts_ns INTEGER);
CREATE TABLE net_call_receipts(call_id TEXT PRIMARY KEY, ts_ns INTEGER);
CREATE TABLE map_elites_archive(cell_key TEXT PRIMARY KEY, behavior_json TEXT NOT NULL,
                                fitness_f64 REAL NOT NULL, genome_sha256 TEXT NOT NULL,
                                updated_ns INTEGER NOT NULL);
)SQL";

const char* kEpochSchema = R"SQL(
CREATE TABLE epochs(epoch INTEGER PRIMARY KEY, parent INTEGER NOT NULL,
                    parent_chain TEXT NOT NULL, baseline_sha256 TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL, system_messages TEXT NOT NULL,
                    notes TEXT NOT NULL, created_ns INTEGER NOT NULL,
                    chain_sha256 TEXT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
)SQL";

const char* kIngestSchema = R"SQL(
CREATE TABLE records(project_root TEXT, source TEXT, session_id TEXT, role TEXT,
                     ts_ms INTEGER, text TEXT, sha256 TEXT);
CREATE TABLE projects(project_root TEXT, records INTEGER, first_ts INTEGER, last_ts INTEGER);
)SQL";

const char* kGoalsSchema = R"SQL(
CREATE TABLE goals(id TEXT PRIMARY KEY, master_plane TEXT, owning_plan TEXT,
                   state TEXT NOT NULL, parked INTEGER NOT NULL DEFAULT 0,
                   prerequisite_of TEXT, prerequisite_goal_id TEXT,
                   prerequisite_done INTEGER NOT NULL DEFAULT 0,
                   prerequisite_ok INTEGER NOT NULL DEFAULT 0);
)SQL";

const char* kModelRunsSchema = R"SQL(
CREATE TABLE model_runs(run_id TEXT PRIMARY KEY, provider TEXT, model TEXT,
                        task_class TEXT, tokens_in INTEGER, tokens_out INTEGER,
                        outcome TEXT, ts_ns INTEGER);
)SQL";

/* ==========================================================================
 * U35 SPMC broadcast fabric proofs (Plan 31 C09 / §9 item 1).
 * ========================================================================== */

namespace ipc = cyber::ipc;

constexpr uint64_t kBroadcastFrames = 100'000;
constexpr uint64_t kBroadcastChunk  = 512;

uint64_t golden_seq(uint64_t s) noexcept { return s * 0x9E3779B97F4A7C15ull; }

/* Every field is a function of seq, so a frame assembled from two generations
 * can never pass fabric_frame_consistent(). seq itself is stamped by the ring. */
ipc::FabricFrame64 make_fabric_frame(uint64_t seq) noexcept {
    ipc::FabricFrame64 f{};
    f.seq           = seq;
    f.ts_ns         = golden_seq(seq) ^ 0x5DEECE66Dull;
    f.rss_bytes     = golden_seq(seq + 1u);
    f.phase_id      = static_cast<uint32_t>(seq & 0xFFFFu);
    f.governor_tier = static_cast<uint32_t>((seq >> 8) & 0xFFu);
    f.active_lanes  = static_cast<uint32_t>(seq * 3u);
    f.sealed_total  = static_cast<uint32_t>(seq * 7u);
    f.gpu_temp_c    = static_cast<float>(seq % 997u) * 0.5f;
    f.tokamak_q     = static_cast<float>(seq % 89u) + 0.25f;
    f.cmbei_latest  = static_cast<float>(seq % 31u) * 0.125f;
    f.immune_frozen = static_cast<uint32_t>(seq & 1u);
    f.reserved[0]   = static_cast<uint32_t>(golden_seq(seq) >> 32);
    f.reserved[1]   = static_cast<uint32_t>(~seq);
    return f;
}

bool fabric_frame_consistent(const ipc::FabricFrame64& f) noexcept {
    if (f.seq == 0) return false;
    const ipc::FabricFrame64 expected = make_fabric_frame(f.seq);
    return std::memcmp(&f, &expected, sizeof f) == 0;
}

/* File-backed fabric region: the bridge attaches through the path, exactly as
 * it does to cyberd's "<--shm>.fabric" region. */
struct SharedFabric {
    std::string                 path;
    int                         fd = -1;
    void*                       addr = nullptr;
    ipc::CyberSpmcBroadcastRing* ring = nullptr;

    SharedFabric() = default;
    SharedFabric(const SharedFabric&) = delete;
    SharedFabric& operator=(const SharedFabric&) = delete;
    ~SharedFabric() {
        if (addr != nullptr) ::munmap(addr, sizeof(ipc::CyberSpmcBroadcastRing));
        if (fd >= 0) ::close(fd);
    }

    bool create(const fs::path& p) {
        path = p.string();
        fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return false;
        if (::ftruncate(fd, static_cast<off_t>(sizeof(ipc::CyberSpmcBroadcastRing))) != 0) {
            return false;
        }
        addr = ::mmap(nullptr, sizeof(ipc::CyberSpmcBroadcastRing), PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
        if (addr == MAP_FAILED) {
            addr = nullptr;
            return false;
        }
        ring = ::new (addr) ipc::CyberSpmcBroadcastRing();
        return true;
    }
};

/* File-backed legacy SPSC ring (the exact ABI the bridge falls back to). */
struct SpscRegion {
    int           fd = -1;
    void*         addr = nullptr;
    CyberSpscRing* ring = nullptr;

    SpscRegion() = default;
    SpscRegion(const SpscRegion&) = delete;
    SpscRegion& operator=(const SpscRegion&) = delete;
    ~SpscRegion() {
        if (addr != nullptr) ::munmap(addr, sizeof(CyberSpscRing));
        if (fd >= 0) ::close(fd);
    }

    bool create(const fs::path& p) {
        fd = ::open(p.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) return false;
        if (::ftruncate(fd, static_cast<off_t>(sizeof(CyberSpscRing))) != 0) return false;
        addr = ::mmap(nullptr, sizeof(CyberSpscRing), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (addr == MAP_FAILED) {
            addr = nullptr;
            return false;
        }
        ring = static_cast<CyberSpscRing*>(addr);
        ring->head.store(0);
        ring->tail.store(0);
        return true;
    }
};

struct BroadcastReceipt {
    uint64_t received = 0;
    uint64_t expected = 1;
    uint64_t gaps     = 0;
    uint64_t dups     = 0;
    uint64_t torn     = 0;
};

void consume_to(cyber::bridge::FabricConsumer& consumer, uint64_t target,
                std::atomic<bool>& stop, BroadcastReceipt* out) {
    ipc::FabricFrame64 frame{};
    while (consumer.tail() < target && !stop.load(std::memory_order_acquire)) {
        if (!consumer.poll(&frame)) {
            std::this_thread::yield();
            continue;
        }
        ++out->received;
        if (frame.seq == out->expected) {
            ++out->expected;
        } else if (frame.seq > out->expected) {
            out->gaps += frame.seq - out->expected;
            out->expected = frame.seq + 1;
        } else {
            ++out->dups;
        }
        if (!fabric_frame_consistent(frame)) ++out->torn;
    }
}

/* (a) Cockpit (client_kind=1) and MCP (client_kind=3) are independent cursors on
 * the same broadcast: each receives EVERY frame in order (100k, 0 lost, 0 dup). */
void test_fabric_full_broadcast(const fs::path& root) {
    SharedFabric fab;
    check(fab.create(root / "fabric_full.fabric"), "U35 fabric region created");
    cyber::bridge::FabricConsumer cockpit;
    cyber::bridge::FabricConsumer mcp;
    std::string aerr;
    std::string merr;
    check(cockpit.attach(fab.path, ipc::FabricClientKind::Avalonia, &aerr),
          "cockpit consumer attaches to the fabric");
    check(mcp.attach(fab.path, ipc::FabricClientKind::Mcp, &merr),
          "MCP consumer attaches to the same fabric");
    check(fab.ring->consumer_kind(cockpit.id()) ==
              static_cast<uint32_t>(ipc::FabricClientKind::Avalonia),
          "cockpit cursor carries client_kind=1 (Avalonia)");
    check(fab.ring->consumer_kind(mcp.id()) ==
              static_cast<uint32_t>(ipc::FabricClientKind::Mcp),
          "MCP cursor carries client_kind=3 (MCP)");

    std::atomic<bool> stop{false};
    BroadcastReceipt rc{};
    BroadcastReceipt rm{};
    std::thread tc([&] { consume_to(cockpit, kBroadcastFrames, stop, &rc); });
    std::thread tm([&] { consume_to(mcp, kBroadcastFrames, stop, &rm); });

    uint64_t published = 0;
    bool producer_ok = true;
    while (published < kBroadcastFrames) {
        const uint64_t chunk_end = std::min(published + kBroadcastChunk, kBroadcastFrames);
        for (; published < chunk_end; ++published) {
            fab.ring->publish(make_fabric_frame(published + 1));
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (fab.ring->consumer_tail(cockpit.id()) < published ||
               fab.ring->consumer_tail(mcp.id()) < published) {
            if (std::chrono::steady_clock::now() > deadline) {
                producer_ok = false;
                break;
            }
            std::this_thread::yield();
        }
        if (!producer_ok) break;
    }
    stop = true;
    tc.join();
    tm.join();

    std::printf("U35 broadcast: cockpit(1) received=%llu gaps=%llu dups=%llu dropped=%llu | "
                "mcp(3) received=%llu gaps=%llu dups=%llu dropped=%llu\n",
                static_cast<unsigned long long>(rc.received),
                static_cast<unsigned long long>(rc.gaps),
                static_cast<unsigned long long>(rc.dups),
                static_cast<unsigned long long>(cockpit.dropped()),
                static_cast<unsigned long long>(rm.received),
                static_cast<unsigned long long>(rm.gaps),
                static_cast<unsigned long long>(rm.dups),
                static_cast<unsigned long long>(mcp.dropped()));
    check(producer_ok, "U35 producer was never blocked by a consumer");
    check(published == kBroadcastFrames, "U35 producer published exactly 100000 frames");
    check(rc.received == kBroadcastFrames && rc.gaps == 0 && rc.dups == 0 && rc.torn == 0,
          "Avalonia consumer received all 100k in order (0 lost, 0 dup, 0 torn)");
    check(rm.received == kBroadcastFrames && rm.gaps == 0 && rm.dups == 0 && rm.torn == 0,
          "MCP consumer received all 100k in order (0 lost, 0 dup, 0 torn)");
    check(cockpit.dropped() == 0 && mcp.dropped() == 0, "no independent consumer overran");
    check(cockpit.tail() == kBroadcastFrames && mcp.tail() == kBroadcastFrames,
          "both independent tails reached 100k");
}

/* (b) A stalled consumer neither blocks the producer nor the active consumers:
 * the producer completes all publishes, the active consumer keeps 100%, and the
 * stalled one only accumulates a counted overrun. */
void test_fabric_stalled_isolation(const fs::path& root) {
    SharedFabric fab;
    check(fab.create(root / "fabric_stalled.fabric"), "U35 stalled-test region created");
    cyber::bridge::FabricConsumer cockpit;
    cyber::bridge::FabricConsumer mcp;
    cyber::bridge::FabricConsumer stalled;
    std::string err;
    check(cockpit.attach(fab.path, ipc::FabricClientKind::Avalonia, &err) &&
              mcp.attach(fab.path, ipc::FabricClientKind::Mcp, &err) &&
              stalled.attach(fab.path, ipc::FabricClientKind::Cli, &err),
          "active + stalled consumers attach");

    std::atomic<bool> stop{false};
    BroadcastReceipt rc{};
    std::thread tc([&] { consume_to(cockpit, kBroadcastFrames, stop, &rc); });

    uint64_t published = 0;
    bool producer_ok = true;
    while (published < kBroadcastFrames) {
        const uint64_t chunk_end = std::min(published + kBroadcastChunk, kBroadcastFrames);
        for (; published < chunk_end; ++published) {
            fab.ring->publish(make_fabric_frame(published + 1));
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (fab.ring->consumer_tail(cockpit.id()) < published) {
            if (std::chrono::steady_clock::now() > deadline) {
                producer_ok = false;
                break;
            }
            std::this_thread::yield();
        }
        if (!producer_ok) break;
    }
    stop = true;
    tc.join();

    ipc::FabricFrame64 latest{};
    const uint64_t recv = stalled.drain(&latest, ipc::kFabricRingSlots);
    const uint64_t dropped = stalled.dropped();
    std::printf("U35 stalled: producer=%llu active(1) received=%llu gaps=%llu | "
                "stalled(4) received=%llu dropped=%llu tail=%llu\n",
                static_cast<unsigned long long>(published),
                static_cast<unsigned long long>(rc.received),
                static_cast<unsigned long long>(rc.gaps),
                static_cast<unsigned long long>(recv),
                static_cast<unsigned long long>(dropped),
                static_cast<unsigned long long>(stalled.tail()));
    check(producer_ok && published == kBroadcastFrames,
          "producer completes all 100k publishes with a stalled consumer attached");
    check(rc.received == kBroadcastFrames && rc.gaps == 0 && rc.dups == 0,
          "active consumer still receives 100% with a stalled sibling");
    check(recv > 0 && dropped > 0, "stalled consumer records a counted overrun");
    check(recv + dropped == kBroadcastFrames && stalled.tail() == kBroadcastFrames,
          "stalled accounting: received + dropped == 100k (no silent loss)");
    check(fabric_frame_consistent(latest), "stalled consumer's resumed frame is intact");
}

/* (a) contrast: the legacy SPSC ring has ONE consumer cursor. Two clients that
 * share it steal from each other, so neither can ever see every frame. */
void test_spsc_single_consumer_contrast() {
    auto ring = std::make_unique<CyberSpscRing>();
    ring->head.store(0);
    ring->tail.store(0);

    constexpr uint64_t kFrames = 100'000;
    uint64_t pushed = 0;
    uint64_t popped = 0;
    uint64_t client_a = 0;
    uint64_t client_b = 0;
    uint64_t a_last = 0;
    uint64_t b_first = 0;
    CyberTelemetryFrame batch[64];
    while (popped < kFrames) {
        while (pushed < kFrames && pushed - popped < CYBER_SPSC_RING_SLOTS) {
            CyberTelemetryFrame f{};
            f.lamport_seq = pushed + 1;
            if (cyber_ring_push(ring.get(), &f) == 0) ++pushed;
        }
        const int n = cyber_ring_pop_batch(ring.get(), batch, 64);
        if (n <= 0) continue;
        if (((popped / 64) & 1u) == 0) {
            client_a += static_cast<uint64_t>(n);
            a_last = batch[n - 1].lamport_seq;
        } else {
            if (b_first == 0) b_first = batch[0].lamport_seq;
            client_b += static_cast<uint64_t>(n);
        }
        popped += static_cast<uint64_t>(n);
    }
    std::printf("SPSC contrast (2 clients, 1 shared cursor): A=%llu (last %llu) "
                "B=%llu (first %llu) pushed=%llu -> neither sees 100k\n",
                static_cast<unsigned long long>(client_a),
                static_cast<unsigned long long>(a_last),
                static_cast<unsigned long long>(client_b),
                static_cast<unsigned long long>(b_first),
                static_cast<unsigned long long>(pushed));
    check(pushed == kFrames && client_a + client_b == kFrames,
          "SPSC: every frame is consumed exactly once by somebody");
    check(client_a < kFrames && client_b < kFrames,
          "SPSC: neither client receives every frame (frames are stolen)");
    check(b_first == 65, "SPSC: second client's first frame is 65, not 1");
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream body;
    body << in.rdbuf();
    return body.str();
}

/* (c) Fabric present: the bridge attaches as Avalonia(1), drains the recent
 * broadcast history and detaches; the producer head is untouched. */
void test_bridge_fabric_preferred(const fs::path& root, const fs::path& kg_db,
                                  const fs::path& goals_db) {
    const fs::path ring = root / "cockpit_fabric_ring.shm";
    SharedFabric fab;
    check(fab.create(fs::path(ring.string() + ".fabric")), "cockpit fabric region created");
    for (uint64_t seq = 1; seq <= 64; ++seq) fab.ring->publish(make_fabric_frame(seq));
    const uint64_t head_before = fab.ring->head_seq();

    cyber::bridge::SnapshotOverrides ov;
    ov.telemetry_ring = ring.string();
    ov.kg_db = kg_db.string();
    ov.goals_db = goals_db.string();
    const fs::path out = root / "fabric_snapshot.json";
    std::string err;
    check(cyber::bridge::write_snapshot_with_defaults(root.string(), out.string(), ov, &err),
          "snapshot with a live fabric is written");
    const std::string json = slurp(out);
    check(contains(json, "\"telemetry.fabric.state\":\"LIVE\""),
          "fabric telemetry is LIVE");
    check(contains(json, "\"telemetry.fabric.client_kind\":\"1\""),
          "bridge attaches as Avalonia (client_kind=1)");
    check(contains(json, "\"telemetry.fabric.frames_received\":\"64\""),
          "bridge drained all 64 published frames");
    check(contains(json, "\"telemetry.fabric.latest_seq\":\"64\""),
          "bridge surfaces the newest frame");
    check(contains(json, "\"telemetry.layout\":\"fabric\"") &&
              contains(json, "\"telemetry.state\":\"LIVE\""),
          "fabric frame is decoded into the telemetry panel fields");
    check(fab.ring->head_seq() == head_before,
          "the bridge consumer never moved the producer head");
    bool any_attached = false;
    for (uint32_t i = 0; i < ipc::kMaxFabricConsumers; ++i) {
        any_attached = any_attached || fab.ring->consumer_attached(static_cast<int>(i));
    }
    check(!any_attached, "the bridge detached its fabric cursor");
}

/* (c) Only the legacy ring exists: the absent fabric is a typed NODATA and the
 * SPSC flight recorder still feeds the cockpit (documented fallback). */
void test_bridge_spsc_fallback(const fs::path& root, const fs::path& kg_db,
                              const fs::path& goals_db, bool empty_fabric) {
    const fs::path ring = root / (empty_fabric ? "spsc_fallback_empty.shm" : "spsc_fallback.shm");
    SpscRegion spsc;
    check(spsc.create(ring), "legacy SPSC ring created");
    cyber_telemetry_frame_v2_t f{};
    f.lamport_seq = 7;
    f.ts_mono_ns = 123;
    f.event_kind = CYBER_EVT_PHASE;
    f.phase_id = 4242;
    check(cyber_ring_push_v2(spsc.ring, &f) == 0, "legacy SPSC frame pushed");
    if (empty_fabric) {
        SharedFabric fab;
        check(fab.create(fs::path(ring.string() + ".fabric")),
              "empty fabric region created");
    }

    cyber::bridge::SnapshotOverrides ov;
    ov.telemetry_ring = ring.string();
    ov.kg_db = kg_db.string();
    ov.goals_db = goals_db.string();
    const fs::path out = root / (empty_fabric ? "spsc_fallback_empty.json"
                                              : "spsc_fallback.json");
    std::string err;
    check(cyber::bridge::write_snapshot_with_defaults(root.string(), out.string(), ov, &err),
          "snapshot with only the legacy ring is written");
    const std::string json = slurp(out);
    check(contains(json, "\"telemetry.state\":\"LIVE\"") &&
              contains(json, "\"telemetry.layout\":\"v2\"") &&
              contains(json, "\"telemetry.phase_id\":\"4242\""),
          "legacy SPSC telemetry is decoded by the cockpit bridge");
    if (empty_fabric) {
        check(contains(json, "\"telemetry.fabric.state\":\"NODATA:fabric:no-frame\""),
              "an empty fabric is a typed NODATA, not a fabricated frame");
        check(!contains(json, "\"telemetry.fabric.latest_seq\""),
              "an empty fabric emits no latest_seq");
        check(contains(json, "NODATA:telemetry:fabric:no-frame"),
              "the empty fabric reason is in the nodata list");
    } else {
        check(contains(json, "\"telemetry.fabric.state\":\"NODATA:fabric-absent\""),
              "an absent fabric is a typed NODATA, not a fabricated frame");
        check(!contains(json, "\"telemetry.fabric.latest_seq\""),
              "an absent fabric emits no latest_seq");
        check(contains(json, "NODATA:telemetry:fabric-absent"),
              "the absent fabric reason is in the nodata list");
    }
}

/* (4) The snapshot still carries every field name the Avalonia readers use
 * (CockpitBridgeReader / CockpitPanelsReader, read-only parity). */
void test_avalonia_field_parity(const std::string& json) {
    const char* const fields[] = {
        "\"schema\":",       "\"nodes\":",        "\"edges\":",
        "\"mag\":",          "\"receipts\":",     "\"context_budget\":",
        "\"ingest\":",       "\"dropped\":",      "\"nodata\":",
        "\"truncated\":",    "\"sha256\":",       "\"seal\":{\"state\":",
        "\"seal_rate\":",    "\"cycles\":",       "\"sealed\":",
        "\"refused\":",      "\"per_reason\":",   "\"discovery\":{\"state\":",
        "\"hypotheses\":",   "\"cells\":",        "\"winner\":",
        "\"winner_fitness\":","\"prerequisites\":{\"state\":", "\"created\":",
        "\"resumed\":",      "\"parked\":",       "\"goals\":",
        "\"plans\":",        "\"synthesis\":",    "\"task_class\":",
        "\"provider\":",     "\"model\":",        "\"finish_reason\":",
        "\"tokens_in\":",    "\"tokens_out\":",   "\"recovered\":",
        "\"outcome\":",      "\"tunables\":",     "\"name\":",
        "\"value\":",        "\"source\":",       "\"providers\":{\"state\":",
        "\"selected\":",     "\"reason\":",       "\"skipped\":",
        "\"failover\":",     "\"priority\":",     "\"id\":",
        "\"kind\":",         "\"label\":",        "\"attrs\":",
        "\"from\":",         "\"to\":",           "\"weight\":",
    };
    std::size_t missing = 0;
    for (const char* field : fields) {
        if (!contains(json, field)) {
            std::printf("missing Avalonia field: %s\n", field);
            ++missing;
        }
    }
    check(missing == 0, "every field the Avalonia cockpit readers use is still serialized");
}

} // namespace

int main() {
    /* The ring path is env-overridable in production; the absent-ring checks
     * below must observe an actually absent ring. */
    ::unsetenv("CYBER_MCP_RING_PATH");
    ::unsetenv("CYBER_TELEMETRY_RING");
    const fs::path root = fs::path("/tmp/opencode") /
                          ("cockpit_bridge_test_" + std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const fs::path kg_db = root / "kg.db";
    const fs::path receipts_db = root / "receipts.db";
    const fs::path epoch_db = root / "epochs.db";
    const fs::path ingest_db = root / "ingest.db";
    const fs::path goals_db = root / "goals.db";
    const fs::path model_runs_db = root / "model_runs.db";
    const fs::path tunables_tsv = root / "tunables.tsv";
    const fs::path providers_toml = root / "providers.toml";

    bool fixtures_ok = true;
    {
        sqlite3* db = open_db(kg_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kKgSchema) &&
                      exec(db, "INSERT INTO repos(repo_uid, root_path, rights, privacy) VALUES"
                               "('repo1', '" + root.string() + "', 'owned', 'private');") &&
                      exec(db, "INSERT INTO files(repo_uid, rel_path, size, mtime_ns, alloc_bytes,"
                               " sha256, language, parse_state) VALUES"
                               "('repo1','a.cpp',10,1,10,'fa','cpp','parsed'),"
                               "('repo1','b.cpp',20,2,20,'fb','cpp','parsed');") &&
                      exec(db, "INSERT INTO symbols(symbol_uid, repo_uid, unit_id, language, usr,"
                               " qname, kind, file, line, signature_sha) VALUES"
                               "('sym_a','repo1','u1','cpp','usr_a','alpha','function','a.cpp',10,'sa'),"
                               "('sym_b','repo1','u2','cpp','usr_b','beta','function','b.cpp',20,'sb'),"
                               "('sym_c','repo1','u3','cpp','usr_c',"
                               "'leak SUBQ_API_KEY=sk-planted-1234567890abcdef','function','b.cpp',30,"
                               "'sc');") &&
                      exec(db, "INSERT INTO edges(from_uid, to_uid, relation, confidence, evidence)"
                               " VALUES"
                               "('sym_a','sym_b','calls','0.9','x'),"
                               "('sym_b','sym_c','calls','0.5','y');");
        close_db(db);
    }
    const fs::path legacy_kg_db = root / "kg_legacy.db";
    {
        sqlite3* db = open_db(legacy_kg_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kLegacyKgSchema) &&
                      exec(db, "INSERT INTO repos VALUES('repo1', '" + root.string() + "');") &&
                      exec(db, "INSERT INTO files VALUES('repo1','a.cpp','cpp');");
        close_db(db);
    }
    {
        sqlite3* db = open_db(receipts_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kReceiptSchema) &&
                      exec(db, "INSERT INTO mutation_receipts VALUES('r1',10),('r2',20),('r3',30);") &&
                      exec(db, "INSERT INTO net_call_receipts VALUES('c1',40),('c2',50);") &&
                      exec(db, "INSERT INTO map_elites_archive VALUES"
                               "('math/linear',  '{}', 0.4, 'a', 1),"
                               "('math/periodic','{}', 0.9, 'b', 2),"
                               "('algo/greedy',  '{}', 0.7, 'c', 3);");
        close_db(db);
    }
    {
        sqlite3* db = open_db(epoch_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kEpochSchema) &&
                      exec(db, "INSERT INTO epochs VALUES"
                               "(1,0,'0','base1','snap1','m1','n',1,'c1',0),"
                               "(2,1,'c1','base2','snap2','m2m3','n',2,'c2',1);") &&
                      exec(db, "INSERT INTO meta VALUES('compaction_floor','1');");
        close_db(db);
    }
    {
        sqlite3* db = open_db(ingest_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kIngestSchema) &&
                      exec(db, "INSERT INTO records VALUES"
                               "('/p','opencode','s1','user',100,'hello','h1'),"
                               "('/p','opencode','s1','assistant',101,'hi','h2'),"
                               "('/p','codex','s2','user',102,'yo','h3');") &&
                      exec(db, "INSERT INTO projects VALUES('/p',3,100,102);");
        close_db(db);
    }
    {
        sqlite3* db = open_db(goals_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kGoalsSchema) &&
                      exec(db, "INSERT INTO goals VALUES"
                               "('g1','L2','02','active',0,'','',0,0),"
                               "('g2','L2','02','active',1,'','',0,0),"
                               "('g3','L3','04','retired',0,'g1','',1,1),"
                               "('g4','L3','05','active',0,'g2','',1,0);");
        close_db(db);
    }
    {
        sqlite3* db = open_db(model_runs_db);
        fixtures_ok = fixtures_ok && db != nullptr && exec(db, kModelRunsSchema) &&
                      exec(db, "INSERT INTO model_runs VALUES"
                               "('r1','subq','m','pipeline.synthesis',100,20,'sealed',1),"
                               "('r2','subq','m','pipeline.synthesis',50,5,'rejected',2),"
                               "('r3','lmstudio','m','pipeline.repair',10,1,"
                               "'NODATA:failover:subq->lmstudio',3),"
                               "('r4','subq','m','conductor.deliberate',5,5,'sealed',4),"
                               "('r5','offline','d','pipeline.synthesis',7,3,'sealed',5);");
        close_db(db);
    }
    {
        std::ofstream out(tunables_tsv, std::ios::binary | std::ios::trunc);
        out << "cyber-tunables\t1\n"
            << "context.budget\t32768\tConfigFile\t3\n"
            << "conductor.parallelism\t4\tOperator\t1\n";
        fixtures_ok = fixtures_ok && static_cast<bool>(out);
    }
    {
        std::ofstream out(providers_toml, std::ios::binary | std::ios::trunc);
        out << "[[provider]]\n"
            << "name = \"local-a\"\n"
            << "kind = \"lmstudio\"\n"
            << "base_url = \"http://127.0.0.1:1234/v1\"\n"
            << "priority = 10\n"
            << "enabled = true\n"
            << "\n"
            << "[[provider]]\n"
            << "name = \"cloud-b\"\n"
            << "kind = \"subq\"\n"
            << "base_url = \"https://api.subq.ai/v1\"\n"
            << "priority = 5\n"
            << "enabled = false\n";
        fixtures_ok = fixtures_ok && static_cast<bool>(out);
    }
    check(fixtures_ok, "fixture stores created");

    SnapshotSource src;
    src.kg_db = kg_db.string();
    src.receipts_db = receipts_db.string();
    src.context_epoch_db = epoch_db.string();
    src.ingest_db = ingest_db.string();
    src.goals_db = goals_db.string();
    src.model_runs_db = model_runs_db.string();
    src.tunables_tsv = tunables_tsv.string();
    src.providers_toml = providers_toml.string();

    std::string err;
    CockpitSnapshot snap;
    const bool ok = cyber::bridge::read_snapshot(src, &snap, &err);
    check(ok, "read_snapshot succeeds on fixture stores");
    check(err.empty(), "read_snapshot leaves err empty on success");
    check(snap.nodes.size() == 3, "three KG nodes read");
    check(snap.edges.size() == 2, "two KG edges read");
    check(!snap.mag.empty(), "MAG projection populated");
    // Const lookup: operator[] would insert a key into this snapshot only and
    // break the JSON determinism check below for the wrong reason.
    const auto mag_state = snap.mag.find("state");
    check(mag_state != snap.mag.end() && mag_state->second == "OK", "MAG state OK");
    check(snap.receipts.size() == 5, "all receipts read");
    check(snap.context_budget["epochs"] == 2, "context epoch count read");
    check(snap.context_budget["head_epoch"] == 2, "context head epoch read");
    check(snap.ingest["records"] == 3, "ingest record count read");
    check(snap.ingest["sources"] == 2, "ingest source count read");
    check(snap.sha256.size() == 64, "snapshot sha256 computed");

    // Seal census: 4 pipeline attempts, 2 seals, refusals by recorded reason.
    check(snap.seal.state == "OK", "seal census state OK");
    check(snap.seal.cycles == 4 && snap.seal.sealed == 2 && snap.seal.refused == 2,
          "seal census counts attempted/sealed/refused");
    check(snap.seal.seal_rate > 0.49 && snap.seal.seal_rate < 0.51, "seal rate = sealed/attempted");
    check(snap.seal.per_reason.count("rejected") != 0 &&
              snap.seal.per_reason.at("rejected") == 1,
          "seal refusal reason counted");

    // Discovery archive: 3 hypotheses, winner is the best fitness cell.
    check(snap.discovery.state == "OK" && snap.discovery.hypotheses == 3,
          "discovery hypothesis count read");
    check(snap.discovery.winner == "math/periodic", "discovery winner is best fitness");
    check(snap.discovery.winner_fitness > 0.89 && snap.discovery.winner_fitness < 0.91,
          "discovery winner fitness read");

    // Goals / plans / prerequisites.
    check(snap.goals["active"] == 3 && snap.goals["retired"] == 1, "goal counts by state");
    check(snap.plans["L2"] == 1 && snap.plans["L3"] == 2, "plan counts by level");
    check(snap.prerequisites.state == "OK" && snap.prerequisites.created == 2 &&
              snap.prerequisites.resumed == 1 && snap.prerequisites.parked == 1,
          "prerequisite created/resumed/parked census");

    // Synthesis attempts: newest first, tokens carried, recovered typed.
    check(snap.synthesis.size() == 4, "synthesis attempts read");
    check(snap.synthesis[0].task_class == "pipeline.synthesis" &&
              snap.synthesis[0].tokens_in == 7 && snap.synthesis[0].tokens_out == 3,
          "synthesis attempts newest first with tokens");
    check(snap.synthesis[0].recovered == "false", "sealed attempt recovered=false");
    check(snap.synthesis[1].recovered == "failover", "failover attempt recovered=failover");

    // Tunables and providers.
    // The enabled fixture provider is a local-GPU kind, and production policy
    // never wakes a local provider inside the operator's 21:00-09:00 sleep zone
    // (ProviderRegistry::failover_order).  Assert the exact state the policy
    // dictates instead of assuming the wall clock is in daytime: at night
    // local-a is asleep (typed NODATA), never silently "available".
    const bool quiet =
        cyber::fleet::quiet_hours_at(cyber::fleet::current_local_hour_24());
    check(snap.tunables.size() == 2 && snap.tunables[0].name == "conductor.parallelism" &&
              snap.tunables[0].source == "Operator",
          "tunables sorted with source");
    check(snap.providers.state == "OK" &&
              snap.providers.selected == (quiet ? "NODATA:no-provider-available" : "local-a"),
          "provider selection read");
    check(quiet ? snap.providers.failover.empty()
                : (snap.providers.failover.size() == 1 &&
                   snap.providers.failover[0] == "local-a"),
          "provider failover order read");
    check(snap.providers.providers.size() == 2 &&
              snap.providers.providers[0].state == (quiet ? "unavailable" : "available") &&
              snap.providers.providers[1].state == "disabled",
          "per-provider lease state read");

    // Determinism: same stores -> byte-identical JSON and digest.
    CockpitSnapshot snap2;
    std::string err2;
    const bool ok2 = cyber::bridge::read_snapshot(src, &snap2, &err2);
    check(ok2, "second read_snapshot succeeds");
    const std::string json1 = cyber::bridge::to_json(snap);
    const std::string json2 = cyber::bridge::to_json(snap2);
    check(json1 == json2, "JSON is deterministic across reads");
    check(snap.sha256 == snap2.sha256, "sha256 is deterministic across reads");
    check(json1 == cyber::bridge::to_json(snap), "to_json is stable for one snapshot");

    // Redaction: the planted fake key never reaches the snapshot.
    check(!contains(json1, "sk-planted"), "planted API key is not serialized");
    check(contains(json1, "REDACTED"), "planted API key is redacted, not dropped silently");

    // Truncation: caps drop rows and report exact counts.
    SnapshotSource capped = src;
    capped.max_nodes = 2;
    capped.max_edges = 1;
    capped.max_receipts = 2;
    capped.max_synthesis_attempts = 2;
    capped.max_seal_reasons = 1;
    capped.max_tunables = 1;
    CockpitSnapshot trunc;
    std::string terr;
    check(cyber::bridge::read_snapshot(capped, &trunc, &terr), "capped read succeeds");
    check(trunc.truncated, "truncated flag set when caps bite");
    check(trunc.nodes.size() == 2, "node cap enforced");
    check(trunc.edges.size() == 1, "edge cap enforced");
    check(trunc.receipts.size() == 2, "receipt cap enforced");
    check(trunc.synthesis.size() == 2, "synthesis attempt cap enforced");
    check(trunc.tunables.size() == 1, "tunables cap enforced");
    check(trunc.dropped.count("nodes") != 0 && trunc.dropped.at("nodes") == 1,
          "dropped node count is exact");
    check(trunc.dropped.count("edges") != 0 && trunc.dropped.at("edges") == 1,
          "dropped edge count is exact");
    check(trunc.dropped.count("receipts") != 0 && trunc.dropped.at("receipts") == 3,
          "dropped receipt count is exact");
    check(trunc.dropped.count("synthesis") != 0 && trunc.dropped.at("synthesis") == 2,
          "dropped synthesis attempt count is exact");
    check(trunc.dropped.count("seal_reasons") != 0 && trunc.dropped.at("seal_reasons") == 1,
          "dropped seal reason count is exact");
    check(trunc.dropped.count("tunables") != 0 && trunc.dropped.at("tunables") == 1,
          "dropped tunable count is exact");

    // Bounded strings: redact then cap, so every emitted string is bounded.
    SnapshotSource tiny = src;
    tiny.max_string = 8;
    CockpitSnapshot small;
    std::string serr;
    check(cyber::bridge::read_snapshot(tiny, &small, &serr), "bounded-string read succeeds");
    bool bounded = true;
    for (const auto& n : small.nodes) {
        if (n.id.size() > 11 || n.kind.size() > 11 || n.label.size() > 11) bounded = false;
        for (const auto& [k, v] : n.attrs) {
            if (k.size() > 11 || v.size() > 11) bounded = false;
        }
    }
    check(bounded, "every emitted string respects max_string");
    check(!contains(cyber::bridge::to_json(small), "sk-planted"),
          "bounded strings still contain no secret");

    // Missing stores are typed NODATA, never zero-filled success.
    SnapshotSource missing = src;
    missing.receipts_db = (root / "absent.db").string();
    missing.ingest_db.clear();
    missing.goals_db = (root / "absent_goals.db").string();
    missing.model_runs_db = (root / "absent_runs.db").string();
    missing.tunables_tsv.clear();
    missing.providers_toml = (root / "absent_providers.toml").string();
    CockpitSnapshot miss;
    std::string merr;
    const bool miss_ok = cyber::bridge::read_snapshot(missing, &miss, &merr);
    check(miss_ok, "partial read still succeeds");
    check(nodata_has(miss, "NODATA:receipts:store-missing"), "missing receipts store is typed NODATA");
    check(nodata_has(miss, "NODATA:ingest:not-configured"), "unconfigured ingest store is typed NODATA");
    check(nodata_has(miss, "NODATA:goals:store-missing"), "missing goals store is typed NODATA");
    check(nodata_has(miss, "NODATA:seal:store-missing"), "missing model-run store is typed NODATA");
    check(nodata_has(miss, "NODATA:tunables:not-configured"), "unconfigured tunables are typed NODATA");
    check(nodata_has(miss, "NODATA:providers:store-missing"), "missing providers config is typed NODATA");
    check(nodata_has(miss, "NODATA:discovery:store-missing"), "missing discovery ledger is typed NODATA");
    check(miss.receipts.empty(), "missing store yields no fabricated receipts");
    check(miss.ingest.empty(), "unconfigured store yields no fabricated ingest numbers");
    check(miss.goals.empty() && miss.plans.empty(), "missing goals store yields no fabricated counts");
    check(miss.synthesis.empty() && miss.seal.state.rfind("NODATA:", 0) == 0,
          "missing model-run store yields no fabricated seal/synthesis");
    check(miss.tunables.empty(), "unconfigured tunables yield no fabricated rows");
    check(miss.providers.providers.empty() && miss.providers.selected == "NODATA:no-provider-available",
          "missing providers config yields no fabricated provider");

    // Non-vacuity: a workspace fixture that drifts from the real schema (the
    // legacy files table has no parse_state) must surface the typed MAG NODATA
    // reason, not pass with an empty/zero-filled projection.
    SnapshotSource legacy = src;
    legacy.kg_db = legacy_kg_db.string();
    CockpitSnapshot drifted;
    std::string derr;
    check(cyber::bridge::read_snapshot(legacy, &drifted, &derr),
          "drifted-schema read still succeeds");
    check(nodata_has(drifted, "NODATA:mag:NODATA:workspace-db-schema"),
          "a fixture missing parse_state is typed NODATA, not a silent MAG");
    check(drifted.mag.find("state") == drifted.mag.end(),
          "drifted-schema fixture fabricates no MAG state");

    SnapshotSource none;
    CockpitSnapshot empty;
    std::string nerr;
    check(!cyber::bridge::read_snapshot(none, &empty, &nerr),
          "all-missing sources report failure");
    check(nerr == "NODATA:bridge:no-source-readable", "failure carries a typed reason");
    check(nodata_has(empty, "NODATA:kg:not-configured"), "empty snapshot keeps per-area NODATA");

    // Atomic write: exact round-trip, temp file gone.
    const fs::path out = root / "snapshot.json";
    std::string werr;
    check(cyber::bridge::write_snapshot_atomic(snap, out.string(), &werr),
          "write_snapshot_atomic succeeds");
    std::ifstream in(out, std::ios::binary);
    std::ostringstream body;
    body << in.rdbuf();
    check(body.str() == json1 + "\n", "written JSON round-trips exactly");
    check(!fs::exists(out.string() + ".tmp." + std::to_string(static_cast<long long>(::getpid()))),
          "atomic write leaves no temp file");

    // Production producer: default stores resolved under a repo root, atomic write.
    const fs::path producer = root / "producer_repo";
    fs::create_directories(producer / "build", ec);
    fs::create_directories(producer / ".cyber", ec);
    fs::create_directories(producer / "config", ec);
    fs::copy_file(kg_db, producer / "build" / "workspace-demo.db", fs::copy_options::overwrite_existing, ec);
    fs::copy_file(receipts_db, producer / "build" / "cyberd_control.db", fs::copy_options::overwrite_existing, ec);
    fs::copy_file(goals_db, producer / ".cyber" / "goals.db", fs::copy_options::overwrite_existing, ec);
    fs::copy_file(model_runs_db, producer / ".cyber" / "model_runs.db", fs::copy_options::overwrite_existing, ec);
    fs::copy_file(tunables_tsv, producer / ".cyber" / "tunables.tsv", fs::copy_options::overwrite_existing, ec);
    fs::copy_file(providers_toml, producer / "config" / "providers.toml", fs::copy_options::overwrite_existing, ec);

    const fs::path produced = producer / "out" / "snapshot.json";
    std::string perr;
    check(cyber::bridge::write_snapshot_with_defaults(producer.string(), produced.string(), &perr),
          "write_snapshot_with_defaults writes the snapshot");
    std::ifstream pin(produced, std::ios::binary);
    std::ostringstream pbody;
    pbody << pin.rdbuf();
    const std::string pjson = pbody.str();
    check(contains(pjson, "\"schema\":\"cyber.cockpit.snapshot.v2\""),
          "produced snapshot carries the schema");
    check(contains(pjson, "\"seal_rate\":0.5"), "produced snapshot has the real seal rate");
    check(contains(pjson, "\"winner\":\"math/periodic\""), "produced snapshot has the discovery winner");
    check(contains(pjson, quiet ? "\"selected\":\"NODATA:no-provider-available\""
                                : "\"selected\":\"local-a\""),
          "produced snapshot has the provider selection");
    check(contains(pjson, "\"prerequisites\":{\"state\":\"OK\",\"created\":2"),
          "produced snapshot has the prerequisite census");
    // No ring file exists under the producer root: the field is typed NODATA,
    // and no zero-valued telemetry frame is fabricated.
    check(contains(pjson, "\"telemetry.state\":\"NODATA:ring-absent\""),
          "absent SPSC ring is a typed NODATA field");
    check(contains(pjson, "\"telemetry.fabric.state\":\"NODATA:fabric-absent\""),
          "absent SPMC fabric is a typed NODATA field");
    check(!contains(pjson, "\"telemetry.lamport_seq\""),
          "absent SPSC ring fabricates no zero frame");

    // CLI overrides are honoured: the snapshot must read --db / --workspace-db /
    // --meta-store / --architecture-root instead of the hardcoded defaults.
    const char* ov_argv[] = {"test_cockpit_bridge",
                             "--db", receipts_db.c_str(),
                             "--workspace-db", kg_db.c_str(),
                             "--meta-store", goals_db.c_str(),
                             "--architecture-root", root.c_str()};
    const cyber::bridge::SnapshotOverrides ov =
        cyber::bridge::snapshot_overrides_from_args(9, ov_argv);
    check(ov.receipts_db == receipts_db.string(), "CLI --db override parsed");
    check(ov.kg_db == kg_db.string(), "CLI --workspace-db override parsed");
    check(ov.goals_db == goals_db.string(), "CLI --meta-store override parsed");
    check(ov.architecture_root == root.string(), "CLI --architecture-root override parsed");
    const char* ov_eq_argv[] = {"test_cockpit_bridge", "--db=/tmp/eq.db"};
    check(cyber::bridge::snapshot_overrides_from_args(2, ov_eq_argv).receipts_db == "/tmp/eq.db",
          "CLI --flag=value override parsed");

    // Read-only proof: a WAL-mode store with a live writer keeps -wal and -shm
    // byte-identical (size + mtime) across a snapshot, and the override wins.
    const fs::path override_db = root / "override_wal.db";
    const fs::path override_out = root / "override_snapshot.json";
    sqlite3* wal_writer = open_db(override_db);
    const bool override_fixture =
        wal_writer != nullptr &&
        exec(wal_writer,
             "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;"
             "CREATE TABLE mutation_receipts(receipt_sha256 TEXT PRIMARY KEY, ts_ns INTEGER);"
             "INSERT INTO mutation_receipts VALUES('override-only-receipt', 777);");
    check(override_fixture, "override WAL fixture created");
    const fs::path wal_path = fs::path(override_db.string() + "-wal");
    const fs::path shm_path = fs::path(override_db.string() + "-shm");
    const FileStamp db_before = stamp(override_db);
    const FileStamp wal_before = stamp(wal_path);
    const FileStamp shm_before = stamp(shm_path);
    check(wal_before.exists && shm_before.exists, "WAL fixture has -wal and -shm sidecars");

    cyber::bridge::SnapshotOverrides wal_ov;
    wal_ov.receipts_db = override_db.string();
    wal_ov.kg_db = kg_db.string();
    wal_ov.goals_db = goals_db.string();
    std::string oerr;
    check(cyber::bridge::write_snapshot_with_defaults(producer.string(), override_out.string(),
                                                      wal_ov, &oerr),
          "override snapshot written");
    std::ifstream oin(override_out, std::ios::binary);
    std::ostringstream obody;
    obody << oin.rdbuf();
    const std::string ojson = obody.str();
    check(contains(ojson, "override-only-receipt"),
          "snapshot honours the --db override (not the hardcoded default)");
    const FileStamp db_after = stamp(override_db);
    const FileStamp wal_after = stamp(wal_path);
    const FileStamp shm_after = stamp(shm_path);
    check(db_before.same(db_after), "read-only open leaves the db mtime/size unchanged");
    check(wal_before.same(wal_after), "read-only open leaves -wal mtime/size unchanged");
    check(shm_before.same(shm_after), "read-only open leaves -shm mtime/size unchanged");
    close_db(wal_writer);

    std::string eerr;
    check(!cyber::bridge::write_snapshot_with_defaults("", (root / "x.json").string(), &eerr) &&
              eerr == "NODATA:producer:empty-repo-root",
          "producer refuses an empty repo root with a typed reason");

    /* U35 SPMC fabric: independent consumers, stalled isolation, SPSC contrast,
     * the bridge's fabric/fallback telemetry path and Avalonia field parity. */
    test_fabric_full_broadcast(root);
    test_fabric_stalled_isolation(root);
    test_spsc_single_consumer_contrast();
    test_bridge_fabric_preferred(root, kg_db, goals_db);
    test_bridge_spsc_fallback(root, kg_db, goals_db, /*empty_fabric=*/false);
    test_bridge_spsc_fallback(root, kg_db, goals_db, /*empty_fabric=*/true);
    test_avalonia_field_parity(json1);
    test_avalonia_field_parity(pjson);

    std::printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_failures);

    // Keep the fixture on failure for debugging, remove it on success.
    if (g_failures == 0) fs::remove_all(root, ec);
    return g_failures == 0 ? 0 : 1;
}
