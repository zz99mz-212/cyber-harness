#include "cyber/universal_memory.hpp"

#include "rss_budget.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

void cleanup(const std::string& path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

/* One per-process root shared by every case in this binary. */
std::string scratch(const std::string& name) {
    static const test_support::ScratchRoot root;
    return (root.path() / name).string();
}

std::string read_file(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

const cyber::umem::SolvedUnit* find_unit(const std::vector<cyber::umem::SolvedUnit>& units,
                                         const std::string& id) {
    for (const auto& u : units) {
        if (u.id == id) return &u;
    }
    return nullptr;
}

cyber::umem::SolvedUnit make_unit(std::string project, std::string problem,
                                  std::string approach, std::string result,
                                  std::vector<std::string> tags,
                                  cyber::umem::UnitState state =
                                      cyber::umem::UnitState::Candidate,
                                  uint64_t created_ns = 0) {
    cyber::umem::SolvedUnit u;
    u.project = std::move(project);
    u.problem = std::move(problem);
    u.approach = std::move(approach);
    u.result = std::move(result);
    u.tags = std::move(tags);
    u.state = state;
    u.created_ns = created_ns;
    return u;
}

std::string short_id(const std::string& id) { return id.substr(0, 12); }

void print_recall(const std::string& query,
                  const std::vector<cyber::umem::SolvedUnit>& units) {
    std::cout << "\ncross-project recall: query=\"" << query << "\"\n";
    std::cout << "id            project              state        problem\n";
    for (const auto& u : units) {
        std::cout << short_id(u.id) << "  " << u.project;
        for (std::size_t i = u.project.size(); i < 20; ++i) std::cout << ' ';
        std::cout << cyber::umem::to_string(u.state);
        for (std::size_t i = std::string(cyber::umem::to_string(u.state)).size(); i < 13; ++i) {
            std::cout << ' ';
        }
        std::cout << u.problem << "\n";
    }
}

/* ---------------------------------------------------------------------------
 * Recall differential: the indexed path (FTS5 + HNSW) against the exact
 * full-table scan, forced through CYBER_UMEM_RECALL_MODE=linear on a second
 * handle over the SAME store.  Every query/k/mode must return the identical
 * top-k, unit for unit.
 * ------------------------------------------------------------------------- */

uint64_t fixture_hash(uint64_t x) {
    x += 0x9E3779B97F4A7C15ull;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
    return x ^ (x >> 31);
}

double cpu_ms() {
    timespec ts{};
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1000.0 +
           static_cast<double>(ts.tv_nsec) / 1.0e6;
}

const char* const kFixtureWords[] = {
    "cache",   "mutex",  "wal",      "reader", "writer",  "scheduler",
    "lease",   "commit", "index",    "token",  "score",   "bucket",
    "prefix",  "graph",  "vector",   "planner", "seal",   "receipt",
    "proof",   "lane",   "agent",    "session", "memory", "sqlite",
    "fts",     "hnsw",   "query",    "rank",   "stable",  "unsafe",
};
constexpr std::size_t kFixtureWordCount = sizeof(kFixtureWords) / sizeof(kFixtureWords[0]);

/* Row i depends only on (seed, i), so the first 1000 rows of the 10000-row
 * store are byte-identical to the 1000-row fixture: the 10x growth adds rows,
 * it never changes the ones already proven. */
void seed_scaled_store(cyber::umem::UniversalMemory& store, int from, int to, uint64_t seed,
                       std::vector<std::string>& ids) {
    std::string err;
    for (int i = from; i < to; ++i) {
        const uint64_t h = fixture_hash(seed + static_cast<uint64_t>(i));
        cyber::umem::SolvedUnit u;
        u.project = "proj-" + std::to_string(i % 7);
        u.problem = "unit " + std::to_string(i);
        const std::size_t problem_words = 3 + static_cast<std::size_t>(h % 3);
        for (std::size_t j = 0; j < problem_words; ++j) {
            u.problem += ' ';
            u.problem += kFixtureWords[static_cast<std::size_t>((h >> (j * 5)) % kFixtureWordCount)];
        }
        u.approach = "variant " + std::to_string(i % 101);
        const std::size_t approach_words = 2 + static_cast<std::size_t>((h >> 17) % 3);
        for (std::size_t j = 0; j < approach_words; ++j) {
            u.approach += ' ';
            u.approach +=
                kFixtureWords[static_cast<std::size_t>((h >> (j * 7 + 3)) % kFixtureWordCount)];
        }
        u.tags = {"bucket" + std::to_string(i % 20), "topic" + std::to_string(i % 5)};
        if (i % 11 == 0) {
            u.state = cyber::umem::UnitState::Verified;
            u.evidence = "receipt-" + std::to_string(i);
        }
        u.created_ns = static_cast<uint64_t>(1000 + i);
        const std::string id = store.remember(u, err);
        CHECK(!id.empty());
        ids.push_back(id);
    }
}

/* Unit 1 is the one row that is never superseded or quarantined, so it is a
 * legal supersede target for the whole run. */
void apply_fixture_transitions(cyber::umem::UniversalMemory& store,
                               const std::vector<std::string>& ids, int from, int to) {
    std::string err;
    for (int i = from; i < to; ++i) {
        if (i == 1) continue;
        const std::size_t at = static_cast<std::size_t>(i);
        if (i % 13 == 0) CHECK(store.supersede(ids[at], ids[1], err));
        if (i % 17 == 0) CHECK(store.quarantine(ids[at], "adversarial fixture", err));
    }
}

bool same_unit(const cyber::umem::SolvedUnit& a, const cyber::umem::SolvedUnit& b) {
    return a.id == b.id && a.project == b.project && a.problem == b.problem &&
           a.approach == b.approach && a.evidence == b.evidence && a.result == b.result &&
           a.tags == b.tags && a.state == b.state && a.superseded_by == b.superseded_by &&
           a.created_ns == b.created_ns && a.reuse_count == b.reuse_count &&
           a.sha256 == b.sha256;
}

std::size_t check_recall_same(cyber::umem::UniversalMemory& indexed,
                             cyber::umem::UniversalMemory& linear,
                             const std::vector<std::string>& queries,
                             const std::vector<std::size_t>& ks, bool include_superseded) {
    std::size_t compared = 0;
    for (const auto& q : queries) {
        for (const std::size_t k : ks) {
            const auto fast = indexed.recall(q, k, include_superseded);
            const auto slow = linear.recall(q, k, include_superseded);
            CHECK(fast.size() == slow.size());
            const std::size_t n = std::min(fast.size(), slow.size());
            for (std::size_t i = 0; i < n; ++i) CHECK(same_unit(fast[i], slow[i]));
            ++compared;
        }
    }
    return compared;
}

/* Minimum CPU time over `reps` runs.  The sink folds every returned unit so the
 * timed calls cannot be optimized away, and the two modes' sinks must agree. */
double timed_recall(cyber::umem::UniversalMemory& store,
                    const std::vector<std::string>& queries, std::size_t k, int reps,
                    std::size_t& sink) {
    double best = 1e300;
    for (int r = 0; r < reps; ++r) {
        const double t0 = cpu_ms();
        std::size_t acc = 0;
        for (const auto& q : queries) {
            const auto hits = store.recall(q, k);
            acc += hits.size();
            for (const auto& u : hits) acc += u.id.size() + u.problem.size() + u.sha256.size();
        }
        sink = acc;
        best = std::min(best, cpu_ms() - t0);
    }
    return best;
}

void recall_differential() {
    using cyber::umem::RecallPath;
    using cyber::umem::UniversalMemory;
    std::cout << "\nrecall differential: indexed (FTS5+HNSW) vs forced linear scan\n";
    const std::string path = scratch("umem_recall_diff.db");
    cleanup(path);
    std::remove((path + ".semantic.hnsw").c_str());
    std::remove((path + ".semantic.map").c_str());
    std::remove((path + ".cold-mmap.json").c_str());

    UniversalMemory indexed;
    std::string err;
    CHECK(indexed.open(path, err));
    setenv("CYBER_UMEM_RECALL_MODE", "linear", 1);
    UniversalMemory linear;
    const bool linear_ok = linear.open(path, err);
    unsetenv("CYBER_UMEM_RECALL_MODE");
    CHECK(linear_ok);

    std::vector<std::string> ids;
    seed_scaled_store(indexed, 0, 1000, 0xA5A5A5A5ull, ids);
    apply_fixture_transitions(indexed, ids, 0, 1000);
    /* A single-letter token: porter stemming erases "s" to an empty token, so
     * this row is the cut-wire for the index tokenizer agreeing with the
     * scorer's tokenizer. */
    CHECK(!indexed.remember(make_unit("proj-edge", "s", "s", "single letter token", {"edge"}),
                            err)
               .empty());

    const std::vector<std::string> queries = {"",          "cache",    "cache mutex",
                                              "unit 500",  "bucket7",  "topic3",
                                              "zzzabsent", "unsafe stable", "s"};
    std::size_t compared = 0;
    for (const bool include : {false, true}) {
        compared += check_recall_same(indexed, linear, queries, {1, 5, 25}, include);
    }
    CHECK(indexed.count(cyber::umem::UnitState::Count) == 1001);
    std::cout << "  N=1000: " << compared << " query/k/mode comparisons, identical top-k\n";

    const std::vector<std::string> timed_queries = {"unit 500", "cache mutex", "bucket7", ""};
    std::size_t sink_fast = 0;
    std::size_t sink_slow = 0;
    (void)indexed.recall(timed_queries[0], 10); /* warm the 1k ANN build */
    const double fast_1k = timed_recall(indexed, timed_queries, 10, 3, sink_fast);
    const double slow_1k = timed_recall(linear, timed_queries, 10, 3, sink_slow);
    CHECK(sink_fast == sink_slow);
    std::cout << "  N=1000: indexed " << fast_1k << " ms, linear " << slow_1k
              << " ms, speedup " << (fast_1k > 0.0 ? slow_1k / fast_1k : 0.0) << "x\n";

    /* The same store, 10x larger. */
    seed_scaled_store(indexed, 1000, 10000, 0xA5A5A5A5ull, ids);
    apply_fixture_transitions(indexed, ids, 1000, 10000);
    CHECK(indexed.count(cyber::umem::UnitState::Count) == 10001);

    compared = 0;
    for (const bool include : {false, true}) {
        compared += check_recall_same(indexed, linear, queries, {1, 10}, include);
    }
    std::cout << "  N=10000: " << compared << " query/k/mode comparisons, identical top-k\n";

    (void)indexed.recall("cache", 5);
    const RecallPath probe = indexed.last_recall_path();
    if (probe != RecallPath::Indexed) {
        std::cout << "  NODATA: indexed recall path unavailable (code "
                  << static_cast<int>(probe) << "); the exact scan answered instead\n";
    } else {
        (void)indexed.recall(timed_queries[0], 10); /* warm the 10k ANN increment */
        double fast_10k = 0.0;
        double slow_10k = 0.0;
        for (const auto& q : queries) {
            std::size_t sf = 0;
            std::size_t ss = 0;
            const double tf = timed_recall(indexed, {q}, 10, 3, sf);
            const double ts = timed_recall(linear, {q}, 10, 3, ss);
            CHECK(sf == ss);
            fast_10k += tf;
            slow_10k += ts;
            std::cout << "    query \"" << q << "\": indexed " << tf << " ms, linear " << ts
                      << " ms\n";
        }
        const double speedup = fast_10k > 0.0 ? slow_10k / fast_10k : 0.0;
        std::cout << "  N=10000: indexed " << fast_10k << " ms, linear " << slow_10k
                  << " ms, speedup " << speedup << "x\n";
        CHECK(fast_10k * 2.0 < slow_10k); /* much faster, results unchanged above */
    }

    indexed.close();
    linear.close();
    cleanup(path);
    std::remove((path + ".semantic.hnsw").c_str());
    std::remove((path + ".semantic.map").c_str());
    std::remove((path + ".cold-mmap.json").c_str());
}

void seed_deterministic_store(cyber::umem::UniversalMemory& store, uint64_t created_base,
                             std::vector<std::string>& ids);

/* ---------------------------------------------------------------------------
 * Plan 13 episodic-retrieval backend binding: the recall ANN prefilter is the
 * IVF/HNSW-like matched control.  SDM is retired, forcing it is a typed RED
 * cut-wire that selects nothing, and the exact lexical answer is unchanged.
 * ------------------------------------------------------------------------- */
void plan13_episodic_backend() {
    namespace ml = cyber::modellab;
    std::cout << "\nPlan 13 episodic-retrieval backend binding\n";
    const std::string path = scratch("umem_plan13_episodic.db");
    cleanup(path);
    std::remove((path + ".semantic.hnsw").c_str());
    std::remove((path + ".semantic.map").c_str());
    std::remove((path + ".cold-mmap.json").c_str());

    cyber::umem::UniversalMemory store;
    std::string err;
    CHECK(store.open(path, err));

    /* Default: the classical IVF/HNSW-like control, no frontier claim. */
    const ml::Plan13MemorySelection def = store.episodic_backend();
    CHECK(def.use == ml::Plan13MemoryUse::EpisodicRetrieval);
    CHECK(def.requested == ml::Plan13MemoryBackend::IvfHnsw);
    CHECK(def.selected == ml::Plan13MemoryBackend::IvfHnsw);
    CHECK(!def.retired);
    CHECK(!def.cutwire_red);
    CHECK(!def.advantage_claimed);
    CHECK(def.verdict == "CONTROL_SELECTED");

    /* Retired SDM is never selected, even when asked for. */
    const ml::Plan13MemorySelection retired =
        store.set_episodic_backend(ml::Plan13MemoryBackend::Sdm);
    CHECK(retired.retired);
    CHECK(retired.selected == ml::Plan13MemoryBackend::IvfHnsw);
    CHECK(!retired.cutwire_red);
    CHECK(!retired.advantage_claimed);
    CHECK(retired.disable_flag == "CYBER_PLAN13_SDM");
    CHECK(retired.verdict == "RETIRED");

    /* Forcing it is the typed RED cut-wire: selects nothing, claims nothing. */
    const ml::Plan13MemorySelection forced =
        store.set_episodic_backend(ml::Plan13MemoryBackend::Sdm, true);
    CHECK(forced.cutwire_red);
    CHECK(forced.selected == ml::Plan13MemoryBackend::None);
    CHECK(!forced.frontier_selected);
    CHECK(!forced.advantage_claimed);
    CHECK(forced.verdict == "RED:CW_A13_TOST_UNGATED");

    std::vector<std::string> ids;
    seed_deterministic_store(store, 1000, ids);
    const auto under_red = store.recall("Alpha", 5);
    CHECK(under_red.size() == 2);

    /* Restoring the control re-admits the ANN prefilter; the answer is the
     * same set because the ANN leg only proposes and score_unit() judges. */
    const ml::Plan13MemorySelection control =
        store.set_episodic_backend(ml::Plan13MemoryBackend::IvfHnsw);
    CHECK(control.selected == ml::Plan13MemoryBackend::IvfHnsw);
    CHECK(!control.cutwire_red);
    const auto under_control = store.recall("Alpha", 5);
    CHECK(under_control.size() == under_red.size());
    const std::size_t n = std::min(under_red.size(), under_control.size());
    for (std::size_t i = 0; i < n; ++i) CHECK(under_red[i].id == under_control[i].id);

    /* A KV-eviction backend does not serve episodic retrieval: typed NODATA. */
    const ml::Plan13MemorySelection wrong =
        store.set_episodic_backend(ml::Plan13MemoryBackend::Lru);
    CHECK(wrong.selected == ml::Plan13MemoryBackend::None);
    CHECK(wrong.verdict == "NODATA:invalid-config");

    (void)store.set_episodic_backend(ml::Plan13MemoryBackend::IvfHnsw);
    std::cout << "  default=ivf-hnsw retired=sdm->ivf-hnsw forced=RED "
                 "kv-backend=NODATA; exact recall unchanged\n";
    store.close();
    cleanup(path);
    std::remove((path + ".semantic.hnsw").c_str());
    std::remove((path + ".semantic.map").c_str());
    std::remove((path + ".cold-mmap.json").c_str());
}

void seed_deterministic_store(cyber::umem::UniversalMemory& store, uint64_t created_base,
                             std::vector<std::string>& ids) {
    std::string err;
    ids.clear();
    ids.push_back(store.remember(
        make_unit("project-a", "Alpha beta problem", "Gamma approach", "r1", {"t1"},
                  cyber::umem::UnitState::Candidate, created_base),
        err));
    ids.push_back(store.remember(
        make_unit("project-b", "Alpha delta problem", "Epsilon approach", "r2", {"t2"},
                  cyber::umem::UnitState::Verified, created_base + 1),
        err));
}

/* VmRSS in bytes from /proc/self/status, or 0 when unreadable. */
uint64_t read_vm_rss_bytes() {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            std::istringstream is(line.substr(6));
            uint64_t kb = 0;
            std::string unit;
            is >> kb >> unit;
            return kb * 1024ull;
        }
    }
    return 0;
}

uint64_t rss_above(uint64_t peak, uint64_t baseline) {
    return peak > baseline ? peak - baseline : 0;
}

/* Large payloads round-trip through the slab tier with SHA verification; a
 * tampered slab is a typed RED and a removed one a typed NODATA. */
void cold_tier() {
    namespace fs = std::filesystem;
    constexpr uint64_t kMib = 1024ull * 1024ull;
    const fs::path base = scratch("umem_cold");
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    CHECK(!ec);
    const std::string path = (base / "store.db").string();
    const fs::path slab = base / "universal_memory_slabs" / "payloads.bin";

    unsetenv("CYBER_UMEM_COLD_TIER");
    unsetenv("CYBER_UMEM_COLD_EVICT");
    unsetenv("CYBER_UMEM_COLD_THRESHOLD");
    unsetenv("CYBER_UMEM_COLD_BUDGET");

    std::string payload(200ull * 1024ull, '\0');
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>((i * 131u + 7u) & 0xFFu);
    }

    cyber::umem::UniversalMemory store;
    std::string err;
    CHECK(store.open(path, err));
    const std::string id = store.remember(
        make_unit("cold-project", "cold payload roundtrip", "slab tier", payload, {"cold"}), err);
    CHECK(!id.empty());
    CHECK(fs::exists(slab));
    if (fs::exists(slab)) {
        CHECK(fs::file_size(slab, ec) >= payload.size());
    }
    {
        const auto hits = store.recall("cold payload", 5);
        const auto* hit = find_unit(hits, id);
        CHECK(hit != nullptr);
        if (hit) CHECK(hit->result == payload); /* SHA verified on read-back */
    }
    store.close();

    /* Tamper with the first stored payload byte. */
    {
        std::fstream file(slab, std::ios::binary | std::ios::in | std::ios::out);
        CHECK(file.good());
        char byte = 0;
        file.seekg(0);
        file.read(&byte, 1);
        byte = static_cast<char>(byte ^ 0x5A);
        file.seekp(0);
        file.write(&byte, 1);
    }
    CHECK(store.open(path, err));
    {
        const auto hits = store.recall("cold payload", 5);
        const auto* hit = find_unit(hits, id);
        CHECK(hit != nullptr);
        if (hit) {
            CHECK(hit->result.rfind("RED:slab-sha-mismatch", 0) == 0);
        }
    }
    store.close();

    fs::remove(slab, ec);
    CHECK(store.open(path, err));
    {
        const auto hits = store.recall("cold payload", 5);
        const auto* hit = find_unit(hits, id);
        CHECK(hit != nullptr);
        if (hit) {
            CHECK(hit->result.rfind("NODATA:slab-missing", 0) == 0);
        }
    }
    store.close();
    fs::remove_all(base, ec);

    /* Differential RSS: the same 32 MiB corpus recalled with the eviction
     * cut-wire off (pages stay resident) and on (MADV_DONTNEED under budget). */
    const fs::path rss_base = scratch("umem_cold_rss");
    fs::remove_all(rss_base, ec);
    const auto run_corpus = [&](bool evict) -> uint64_t {
        const fs::path dir = rss_base / (evict ? "on" : "off");
        fs::create_directories(dir, ec);
        const std::string db = (dir / "store.db").string();
        setenv("CYBER_UMEM_COLD_EVICT", evict ? "on" : "off", 1);
        setenv("CYBER_UMEM_COLD_BUDGET", "8388608", 1);
        cyber::umem::UniversalMemory corpus;
        std::string e;
        CHECK(corpus.open(db, e));
        constexpr std::size_t kPayload = 256ull * 1024ull;
        constexpr int kUnits = 128; /* 32 MiB */
        std::vector<std::string> corpus_ids;
        for (int i = 0; i < kUnits; ++i) {
            std::string body(kPayload, static_cast<char>('a' + i % 26));
            body[0] = static_cast<char>(i & 0xFF);
            corpus_ids.push_back(corpus.remember(
                make_unit("corpus", "needle" + std::to_string(i), "corpus item", body, {"corpus"}),
                e));
            CHECK(!corpus_ids.back().empty());
        }
        const uint64_t baseline = read_vm_rss_bytes();
        uint64_t peak = 0;
        bool all_equal = true;
        for (int i = 0; i < kUnits; ++i) {
            const auto hits = corpus.recall("needle" + std::to_string(i), 1);
            const auto* hit = find_unit(hits, corpus_ids[static_cast<std::size_t>(i)]);
            if (hit == nullptr || hit->result.size() != kPayload ||
                hit->result[0] != static_cast<char>(i & 0xFF)) {
                all_equal = false;
            }
            peak = std::max(peak, read_vm_rss_bytes());
        }
        CHECK(all_equal);
        corpus.close();
        unsetenv("CYBER_UMEM_COLD_EVICT");
        unsetenv("CYBER_UMEM_COLD_BUDGET");
        return rss_above(peak, baseline);
    };
    const uint64_t no_evict = run_corpus(false);
    const uint64_t evict = run_corpus(true);
    /* The 64 MiB bound is a product bound on the evicting recall pass.  ASan
     * measured 19.7 MiB above baseline on this host (still under the native 64
     * MiB), so ASan needs no allowance.  TSan measured 72.7 MiB above baseline
     * (no-evict control 97 MiB), so a finite 32 MiB allowance gives a 96 MiB
     * TSan ceiling - above the measured eviction cost and below the no-evict
     * control, so a pass that stops evicting still fails. */
    const test_support::RssBudget kColdEvictRssBudget{64 * test_support::kMib,
                                                      0,
                                                      32 * test_support::kMib,
                                                      "cold-tier evict RSS delta"};
    kColdEvictRssBudget.report();
    std::printf("[RSS-BUDGET] %s: measured_delta=%.1f MiB effective_ceiling=%.1f MiB\n",
                kColdEvictRssBudget.label, static_cast<double>(evict) / 1048576.0,
                kColdEvictRssBudget.ceiling_mib());
    CHECK(evict < kColdEvictRssBudget.ceiling_bytes());
    CHECK(no_evict > evict + 8ull * kMib);
    /* Negative control (cut-wire): the ceiling is never below the native bound
     * and the strict comparison still rejects the ceiling and above it. */
    CHECK(kColdEvictRssBudget.ceiling_bytes() >= 64ull * kMib);
    CHECK(!((kColdEvictRssBudget.ceiling_bytes() + 1) < kColdEvictRssBudget.ceiling_bytes()));
    std::cout << "cold-tier RSS differential over 32 MiB: no-evict " << no_evict / kMib
              << " MiB, evict " << evict / kMib << " MiB above baseline\n";
    fs::remove_all(rss_base, ec);
}

} // namespace

int main() {
    using cyber::umem::SolvedUnit;
    using cyber::umem::UnitState;
    using cyber::umem::UniversalMemory;

    const std::string path = scratch("umem_test.db");
    cleanup(path);

    UniversalMemory store;
    std::string err;

    /* ------------------------------------------------------------------ */
    /* A: open, remember in project A, dedupe from project B.               */
    /* ------------------------------------------------------------------ */
    CHECK(store.open(path, err));
    CHECK(store.is_open());

    const SolvedUnit a = make_unit("cyber-harness", "Dedupe solved units in SQLite",
                                   "Normalize tokens and hash", "one row per unit",
                                   {"sqlite", "dedupe"}, UnitState::Candidate, 1000);
    const std::string id_a = store.remember(a, err);
    CHECK(!id_a.empty());
    CHECK(store.count(UnitState::Count) == 1);

    /* Same semantic unit remembered by project B: same id, no second row. */
    const SolvedUnit a_dup = make_unit("small_language", "  dedupe   SOLVED units in sqlite ",
                                      "normalize TOKENS and HASH", "one row per unit",
                                      {"sqlite", "dedupe"}, UnitState::Candidate, 5000);
    const std::string id_a_dup = store.remember(a_dup, err);
    CHECK(id_a_dup == id_a);
    CHECK(store.count(UnitState::Count) == 1);
    CHECK(store.per_project().size() == 1);
    CHECK(store.per_project().at("cyber-harness") == 1);

    const SolvedUnit b = make_unit("syntergic_gateway", "Cross project recall scoring",
                                   "Lexical overlap plus tag match", "ranked hits",
                                   {"recall", "scoring"}, UnitState::Candidate, 2000);
    const std::string id_b = store.remember(b, err);
    CHECK(!id_b.empty());
    CHECK(id_b != id_a);

    const SolvedUnit c = make_unit("Paneah", "Cross project recall scoring",
                                   "Deterministic ordering by id", "stable order", {"recall"},
                                   UnitState::Candidate, 3000);
    const std::string id_c = store.remember(c, err);
    CHECK(!id_c.empty());
    CHECK(id_c != id_b);

    const SolvedUnit d = make_unit("cyber-harness", "Unsafe speculative patch",
                                   "Skip verification", "unverified patch", {"patch"},
                                   UnitState::Candidate, 4000);
    const std::string id_d = store.remember(d, err);
    CHECK(!id_d.empty());
    CHECK(store.count(UnitState::Count) == 4);

    /* ------------------------------------------------------------------ */
    /* B: cross-project recall (no project filter exists by design).       */
    /* ------------------------------------------------------------------ */
    {
        const auto hits = store.recall("cross project recall scoring", 5);
        print_recall("cross project recall scoring", hits);
        CHECK(hits.size() == 2);
        if (hits.size() == 2) {
            CHECK(hits[0].id == id_b);
            CHECK(hits[1].id == id_c);
            CHECK(hits[0].project == "syntergic_gateway");
            CHECK(hits[1].project == "Paneah");
        }
    }

    /* ------------------------------------------------------------------ */
    /* C: promotion requires evidence.                                     */
    /* ------------------------------------------------------------------ */
    CHECK(!store.promote(id_a, "", err));
    CHECK(store.count(UnitState::Verified) == 0);
    CHECK(store.promote(id_a, "reproduced on 3 hosts", err));
    CHECK(store.count(UnitState::Verified) == 1);
    CHECK(store.promote(id_a, "reproduced on 3 hosts", err)); /* idempotent */
    CHECK(!store.promote(id_a, "different evidence", err));
    CHECK(!store.promote("does-not-exist", "evidence", err));

    /* ------------------------------------------------------------------ */
    /* D: supersede - excluded by default, visible on request.            */
    /* ------------------------------------------------------------------ */
    CHECK(store.supersede(id_a, id_c, err));
    {
        const auto current = store.recall("dedupe solved units sqlite", 10);
        CHECK(find_unit(current, id_a) == nullptr); /* never current */

        const auto with_super = store.recall("dedupe solved units sqlite", 10, true);
        const SolvedUnit* old = find_unit(with_super, id_a);
        CHECK(old != nullptr);
        if (old) {
            CHECK(old->state == UnitState::Superseded);
            CHECK(old->superseded_by == id_c);
        }
    }
    CHECK(!store.supersede(id_a, id_a, err));

    /* ------------------------------------------------------------------ */
    /* E: quarantine - excluded even when superseded are requested.       */
    /* ------------------------------------------------------------------ */
    CHECK(store.quarantine(id_d, "unsafe unverified patch", err));
    CHECK(store.count(UnitState::Quarantined) == 1);
    CHECK(store.recall("unsafe speculative patch", 10).empty());
    CHECK(store.recall("unsafe speculative patch", 10, true).empty());

    /* ------------------------------------------------------------------ */
    /* F: reuse counter.                                                   */
    /* ------------------------------------------------------------------ */
    CHECK(store.touch(id_b));
    CHECK(store.touch(id_b));
    CHECK(!store.touch("does-not-exist"));
    {
        const auto hits = store.recall("cross project recall", 5);
        const SolvedUnit* hit = find_unit(hits, id_b);
        CHECK(hit != nullptr);
        if (hit) CHECK(hit->reuse_count == 2);
    }

    /* ------------------------------------------------------------------ */
    /* G: persistence across reopen.                                       */
    /* ------------------------------------------------------------------ */
    const std::size_t total_before = store.count(UnitState::Count);
    std::vector<std::string> ids_before;
    for (const auto& u : store.recall("cross project recall", 5)) ids_before.push_back(u.id);
    const auto projects_before = store.per_project();

    store.close();
    CHECK(!store.is_open());
    CHECK(store.open(path, err));
    CHECK(store.count(UnitState::Count) == total_before);
    CHECK(store.per_project() == projects_before);
    CHECK(store.count(UnitState::Quarantined) == 1);
    {
        std::vector<std::string> ids_after;
        for (const auto& u : store.recall("cross project recall", 5)) ids_after.push_back(u.id);
        CHECK(ids_after == ids_before);
        const auto with_super = store.recall("dedupe solved units sqlite", 10, true);
        const SolvedUnit* old = find_unit(with_super, id_a);
        CHECK(old != nullptr);
        if (old) CHECK(old->state == UnitState::Superseded);
    }

    /* ------------------------------------------------------------------ */
    /* H: deterministic ids and ordering (timestamps excluded from id).   */
    /* ------------------------------------------------------------------ */
    {
        const std::string p1 = scratch("umem_det1.db");
        const std::string p2 = scratch("umem_det2.db");
        cleanup(p1);
        cleanup(p2);
        UniversalMemory s1;
        UniversalMemory s2;
        CHECK(s1.open(p1, err));
        CHECK(s2.open(p2, err));
        std::vector<std::string> ids1;
        std::vector<std::string> ids2;
        seed_deterministic_store(s1, 111, ids1);
        seed_deterministic_store(s2, 999999, ids2);
        CHECK(ids1 == ids2);
        CHECK(ids1.size() == 2);
        if (ids1.size() == 2) {
            CHECK(ids1[0] != ids1[1]);
            const auto r1 = s1.recall("alpha", 10);
            const auto r2 = s2.recall("alpha", 10);
            CHECK(r1.size() == 2);
            CHECK(r2.size() == 2);
            if (r1.size() == 2 && r2.size() == 2) {
                CHECK(r1[0].id == r2[0].id);
                CHECK(r1[1].id == r2[1].id);
                CHECK(r1[0].created_ns != r2[0].created_ns); /* only timestamp differs */
                CHECK(r1[0].sha256 == r2[0].sha256);
            }
        }
    }

    /* ------------------------------------------------------------------ */
    /* I: markdown export - ordered, current only, redacted.               */
    /* ------------------------------------------------------------------ */
    {
        const std::string md = scratch("umem_export.md");
        CHECK(store.export_markdown("all", md, err));
        const std::string text = read_file(md);
        CHECK(contains(text, "Cross project recall scoring"));
        CHECK(!contains(text, "Unsafe speculative patch")); /* quarantined */
        CHECK(!contains(text, "Dedupe solved units"));      /* superseded */
        CHECK(contains(text, "(unverified; redacted)"));
        const std::size_t paneah = text.find("## Paneah");
        const std::size_t syntergic = text.find("## syntergic_gateway");
        CHECK(paneah != std::string::npos);
        CHECK(syntergic != std::string::npos);
        if (paneah != std::string::npos && syntergic != std::string::npos) {
            CHECK(paneah < syntergic); /* project order is deterministic */
        }

        const std::string md2 = scratch("umem_export2.md");
        CHECK(store.export_markdown("all", md2, err));
        CHECK(read_file(md2) == text);

        const std::string filtered = scratch("umem_export_filtered.md");
        CHECK(store.export_markdown("syntergic_gateway", filtered, err));
        const std::string ftext = read_file(filtered);
        CHECK(contains(ftext, "Cross project recall scoring"));
        CHECK(!contains(ftext, "## Paneah"));
    }

    /* ------------------------------------------------------------------ */
    /* J: final census.                                                    */
    /* ------------------------------------------------------------------ */
    {
        const auto projects = store.per_project();
        CHECK(projects.size() == 3);
        CHECK(projects.at("cyber-harness") == 2);
        CHECK(projects.at("syntergic_gateway") == 1);
        CHECK(projects.at("Paneah") == 1);
        CHECK(store.count(UnitState::Candidate) == 2);
        CHECK(store.count(UnitState::Verified) == 0);
        CHECK(store.count(UnitState::Superseded) == 1);
        CHECK(store.count(UnitState::Quarantined) == 1);
        CHECK(store.count(UnitState::Count) == 4);

        std::cout << "\nper-project census\n";
        for (const auto& [project, n] : projects) {
            std::cout << "  " << project << ": " << n << "\n";
        }
    }

    /* ------------------------------------------------------------------ */
    /* J: MemorySink - the production caller of remember().                */
    /* ------------------------------------------------------------------ */
    {
        const std::string sink_path = scratch("umem_sink_test.db");
        cleanup(sink_path);
        UniversalMemory mem;
        CHECK(mem.open(sink_path, err));
        cyber::umem::MemorySink sink(mem);
        CHECK(sink.is_ready());

        cyber::umem::CycleRecord sealed;
        sealed.project     = "project-a";
        sealed.target      = "src/core/core.cpp";
        sealed.sealed      = true;
        sealed.receipt_sha = std::string(64, 'a');
        const auto sealed_write = sink.record_cycle(sealed, err);
        CHECK(!sealed_write.id.empty());
        CHECK(sealed_write.verified);
        CHECK(mem.count(UnitState::Verified) == 1);

        /* Re-running the same cycle dedupes. */
        const auto sealed_again = sink.record_cycle(sealed, err);
        CHECK(sealed_again.id == sealed_write.id);
        CHECK(mem.count(UnitState::Count) == 1);

        /* A sealed cycle without a receipt is never Verified. */
        cyber::umem::CycleRecord unreceipted = sealed;
        unreceipted.target = "src/core/other.cpp";
        unreceipted.receipt_sha.clear();
        const auto unreceipted_write = sink.record_cycle(unreceipted, err);
        CHECK(!unreceipted_write.id.empty());
        CHECK(!unreceipted_write.verified);
        CHECK(mem.count(UnitState::Verified) == 1);

        /* A refused cycle is a Candidate carrying its reason. */
        cyber::umem::CycleRecord refused = sealed;
        refused.target = "src/control/pipeline.cpp";
        refused.sealed = false;
        refused.receipt_sha.clear();
        refused.reason = "fortress denied mutation";
        const auto refused_write = sink.record_cycle(refused, err);
        CHECK(!refused_write.id.empty());
        CHECK(!refused_write.verified);
        CHECK(mem.count(UnitState::Candidate) == 2); /* unreceipted + refused */
        bool saw_reason = false;
        for (const auto& u : sink.recall("cycle pipeline", 10)) {
            if (u.id == refused_write.id &&
                u.result.find("fortress denied mutation") != std::string::npos) {
                saw_reason = true;
            }
        }
        CHECK(saw_reason);

        /* A research artifact written by project A is recalled from B: the
         * store is shared and recall has no project filter. */
        cyber::umem::ResearchRecord artifact;
        artifact.project       = "project-a";
        artifact.question_id   = "RQ-1";
        artifact.hypothesis_id = "h1";
        artifact.method        = "prototype:energy-cap";
        artifact.result        = "ok;primary=2.0";
        artifact.verdict       = "SUPPORTED";
        artifact.sha256        = std::string(64, 'b');
        artifact.shared        = true;
        const auto artifact_write = sink.record_artifact(artifact, err);
        CHECK(!artifact_write.id.empty());
        CHECK(artifact_write.verified);

        {
            /* project B only knows the shared store. */
            cyber::umem::MemorySink reader(mem);
            const auto hits = reader.recall("energy cap", 5);
            const auto* hit = find_unit(hits, artifact_write.id);
            CHECK(hit != nullptr);
            if (hit) {
                CHECK(hit->project == "project-a");
                CHECK(hit->state == UnitState::Verified);
                CHECK(std::find(hit->tags.begin(), hit->tags.end(), "shared") !=
                      hit->tags.end());
            }
        }

        /* A refuted artifact stays Candidate with its verdict tag. */
        cyber::umem::ResearchRecord refuted = artifact;
        refuted.hypothesis_id = "h2";
        refuted.method        = "prototype:wal-shard";
        refuted.result        = "rejected";
        refuted.verdict       = "REFUTED";
        refuted.sha256        = std::string(64, 'c');
        const auto refuted_write = sink.record_artifact(refuted, err);
        CHECK(!refuted_write.id.empty());
        CHECK(!refuted_write.verified);
        {
            const auto hits = sink.recall("wal shard", 5);
            const auto* hit = find_unit(hits, refuted_write.id);
            CHECK(hit != nullptr);
            if (hit) {
                CHECK(hit->state == UnitState::Candidate);
                CHECK(std::find(hit->tags.begin(), hit->tags.end(), "verdict:REFUTED") !=
                      hit->tags.end());
            }
        }

        /* Re-running the artifact dedupes. */
        CHECK(sink.record_artifact(artifact, err).id == artifact_write.id);

        mem.close();
        cleanup(sink_path);
    }

    /* ------------------------------------------------------------------ */
    /* K: cold payload tier - slab round-trip, typed failures, RSS bound.  */
    /* ------------------------------------------------------------------ */
    cold_tier();

    /* ------------------------------------------------------------------ */
    /* L: recall differential (indexed vs brute force, 1k then 10x)        */
    /* ------------------------------------------------------------------ */
    recall_differential();

    /* ------------------------------------------------------------------ */
    /* M: Plan 13 episodic-retrieval backend binding and cut-wire          */
    /* ------------------------------------------------------------------ */
    plan13_episodic_backend();

    if (g_fail == 0) {
        std::cout << "\nALL CHECKS PASSED\n";
        return 0;
    }
    std::cerr << "\n" << g_fail << " CHECK(S) FAILED\n";
    return 1;
}
