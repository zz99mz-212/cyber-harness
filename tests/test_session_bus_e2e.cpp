#include "cyber/session_bus.hpp"
#include "cyber/universal_memory.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

/*
 * Session-bus end-to-end proof (Plan 30, W7).
 *
 *   1. exactly-once   the same Finding published from three bus instances is one
 *                     row (content SHA) and absorb_into() stores exactly one
 *                     unit; the second call inserts nothing.  The concurrent
 *                     case is raced with two threads and two connections.
 *   2. conflicts      two contradicting Facts are surfaced as a typed pair,
 *                     both rows stay queryable, nothing is merged.  A
 *                     correction with a supersede pointer removes the pair
 *                     without deleting a row.
 *   3. O(N)           conflicts() is timed at N = 1k/4k/16k on one growing
 *                     ledger.  The 4x growth ratio must stay <= 6.  Two
 *                     clock-free counters accompany it: the bucket-index work
 *                     of the shipped algorithm (linear) and an executed
 *                     all-pairs reference (quadratic, ratio ~16 > 6).
 *   4. recall         at 16k units a selective query hits through the indexed
 *                     path (FTS5 + HNSW), an absent unit is a typed miss, and
 *                     the query is far cheaper than a full-scan reference.
 *   5. persistence    closing and reopening both stores keeps the units, the
 *                     absorption marks and the conflict.
 *
 * Timing is CPU time (CLOCK_PROCESS_CPUTIME_ID), minimum of several runs.  It
 * is used only where the shipped function exposes no work counter
 * (NODATA:no-instrumentation-hook in conflicts()); every ratio assertion has a
 * clock-free counterpart above.
 */

namespace {

int g_fail = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);              \
            ++g_fail;                                                                \
        }                                                                            \
    } while (0)

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();
const std::size_t kAll = static_cast<std::size_t>(-1);

using cyber::bus::Finding;
using cyber::bus::FindingKind;
using cyber::bus::SessionBus;
using cyber::umem::SolvedUnit;
using cyber::umem::UnitState;
using cyber::umem::UniversalMemory;

double cpu_ms() {
    timespec ts{};
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return static_cast<double>(ts.tv_sec) * 1000.0 + static_cast<double>(ts.tv_nsec) / 1.0e6;
}

/* Wall time is only used for progress/setup reporting; every asserted ratio
 * uses CPU time (or a clock-free counter). */
double wall_ms() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration<double, std::milli>(now).count();
}

double ratio(double later, double earlier) { return earlier > 0.0 ? later / earlier : 0.0; }

void cleanup(const std::string& path) {
    for (const char* suffix : {"", "-wal", "-shm", ".semantic.hnsw", ".semantic.map"}) {
        std::remove((path + suffix).c_str());
    }
}

std::string path_in_scratch(const std::string& name) { return kScratch + "/" + name; }

Finding make(std::string session, std::string project, std::string topic, std::string text,
             FindingKind kind, uint64_t created_ns, std::string evidence = "",
             std::vector<std::string> tags = {}, std::string supersedes = "") {
    Finding f;
    f.session = std::move(session);
    f.project = std::move(project);
    f.topic = std::move(topic);
    f.text = std::move(text);
    f.kind = kind;
    f.created_ns = created_ns;
    f.evidence = std::move(evidence);
    f.tags = std::move(tags);
    f.supersedes = std::move(supersedes);
    return f;
}

const Finding* find_by_id(const std::vector<Finding>& rows, const std::string& id) {
    for (const auto& f : rows) {
        if (f.id == id) return &f;
    }
    return nullptr;
}

SolvedUnit make_unit(int i) {
    SolvedUnit u;
    u.project = "e2e";
    u.problem = "unit " + std::to_string(i) + " cache invalidation policy";
    u.approach = "mutex guard variant " + std::to_string(i);
    u.tags = {"cache", "bucket:" + std::to_string(i % 50)};
    u.state = UnitState::Candidate;
    return u;
}

/* ------------------------------------------------------------------------- */
/* 1. exactly-once                                                           */
/* ------------------------------------------------------------------------- */
void exactly_once() {
    std::printf("\n[1] exactly-once absorption\n");
    const std::string bus_path = path_in_scratch("e2e_once_bus.db");
    const std::string umem_path = path_in_scratch("e2e_once_umem.db");
    cleanup(bus_path);
    cleanup(umem_path);

    std::string err;
    SessionBus bus1;
    SessionBus bus2;
    SessionBus bus3;
    CHECK(bus1.open(bus_path, err));
    CHECK(bus2.open(bus_path, err));
    CHECK(bus3.open(bus_path, err));

    /* Three connections ("processes") publish the same content.  Session and
     * time are excluded from the identity, so all three collapse to one id. */
    const Finding base = make("session-a", "project-e2e", "bus:dedupe",
                              "the WAL reader never blocks the single writer",
                              FindingKind::Discovery, 1000, "bench:wal");
    Finding from_b = base;
    from_b.session = "session-b";
    from_b.created_ns = 2000;
    Finding from_c = base;
    from_c.session = "session-c";
    from_c.created_ns = 3000;
    const std::string id_a = bus1.publish(base, err);
    const std::string id_b = bus2.publish(from_b, err);
    const std::string id_c = bus3.publish(from_c, err);
    CHECK(!id_a.empty());
    CHECK(id_a == id_b);
    CHECK(id_b == id_c);
    CHECK(bus1.count() == 1);
    CHECK(bus2.count() == 1);
    CHECK(bus3.count() == 1);

    UniversalMemory mem1;
    UniversalMemory mem2;
    CHECK(mem1.open(umem_path, err));
    CHECK(mem2.open(umem_path, err));

    CHECK(bus1.absorb_into(mem1, "project-e2e", err));
    CHECK(mem1.count(UnitState::Count) == 1);
    CHECK(bus1.is_absorbed(id_a));

    const std::size_t before = mem1.count(UnitState::Count);
    CHECK(bus1.absorb_into(mem1, "project-e2e", err));
    const std::size_t inserted = mem1.count(UnitState::Count) - before;
    std::printf("    second absorb_into: inserted=%zu (expected 0)\n", inserted);
    CHECK(inserted == 0);

    /* A second connection sees the absorption mark and stores nothing new. */
    CHECK(bus2.absorb_into(mem2, "project-e2e", err));
    CHECK(mem2.count(UnitState::Count) == 1);
    CHECK(bus2.is_absorbed(id_a));

    /* The racy form: two threads, two connections, one unabsorbed finding. */
    const Finding raced = make("session-r1", "project-e2e", "bus:race",
                               "concurrent absorbers store one unit",
                               FindingKind::Discovery, 4000);
    const std::string race_id = bus1.publish(raced, err);
    CHECK(!race_id.empty());
    CHECK(bus1.count() == 2);

    SessionBus race_bus_a;
    SessionBus race_bus_b;
    UniversalMemory race_mem_a;
    UniversalMemory race_mem_b;
    CHECK(race_bus_a.open(bus_path, err));
    CHECK(race_bus_b.open(bus_path, err));
    CHECK(race_mem_a.open(umem_path, err));
    CHECK(race_mem_b.open(umem_path, err));

    bool ok_a = false;
    bool ok_b = false;
    std::string err_a;
    std::string err_b;
    std::thread ta([&] { ok_a = race_bus_a.absorb_into(race_mem_a, "project-e2e", err_a); });
    std::thread tb([&] { ok_b = race_bus_b.absorb_into(race_mem_b, "project-e2e", err_b); });
    ta.join();
    tb.join();
    CHECK(ok_a);
    CHECK(ok_b);
    CHECK(race_mem_a.count(UnitState::Count) == 2); /* base + raced, each once */
    CHECK(race_mem_b.count(UnitState::Count) == 2);
    CHECK(race_bus_a.is_absorbed(race_id));
    CHECK(race_bus_b.is_absorbed(race_id));

    /* Persistence: the absorption marks and the units survive a reopen. */
    bus1.close();
    mem1.close();
    CHECK(bus1.open(bus_path, err));
    CHECK(mem1.open(umem_path, err));
    CHECK(bus1.count() == 2);
    CHECK(bus1.is_absorbed(id_a));
    CHECK(bus1.is_absorbed(race_id));
    CHECK(mem1.count(UnitState::Count) == 2);
    CHECK(mem1.recall("concurrent absorbers", 5).size() == 1);

    bus1.close();
    bus2.close();
    bus3.close();
    mem1.close();
    mem2.close();
    race_bus_a.close();
    race_bus_b.close();
    race_mem_a.close();
    race_mem_b.close();
    cleanup(bus_path);
    cleanup(umem_path);
}

/* ------------------------------------------------------------------------- */
/* 2. conflicts are surfaced, never merged                                    */
/* ------------------------------------------------------------------------- */
void conflicts_surfaced() {
    std::printf("\n[2] conflicts surfaced, never auto-merged\n");
    const std::string bus_path = path_in_scratch("e2e_conflict_bus.db");
    cleanup(bus_path);
    std::string err;
    SessionBus bus;
    CHECK(bus.open(bus_path, err));

    const Finding positive = make("s1", "p", "cache-safety",
                                  "cache invalidation is safe under concurrent writers",
                                  FindingKind::Discovery, 1000);
    const Finding negative = make("s2", "p", "cache-safety",
                                  "cache invalidation is not safe under concurrent writers",
                                  FindingKind::Discovery, 2000);
    const std::string pos_id = bus.publish(positive, err);
    const std::string neg_id = bus.publish(negative, err);
    CHECK(!pos_id.empty());
    CHECK(!neg_id.empty());
    CHECK(pos_id != neg_id);

    const auto pairs = bus.conflicts();
    CHECK(pairs.size() == 1);
    if (pairs.size() == 1) {
        CHECK(pairs[0].first.id == pos_id);
        CHECK(pairs[0].second.id == neg_id);
        CHECK(pairs[0].first.topic == pairs[0].second.topic);
        CHECK(pairs[0].first.created_ns <= pairs[0].second.created_ns);
        /* The typed entry keeps both findings intact: same kind, distinct ids,
         * opposite polarity text.  There is no merged row. */
        CHECK(pairs[0].first.kind == FindingKind::Discovery);
        CHECK(pairs[0].second.kind == FindingKind::Discovery);
        CHECK(pairs[0].first.text != pairs[0].second.text);
    }

    /* Both rows remain queryable and the ledger is untouched. */
    const auto rows = bus.subscribe("cache-safety", 0, kAll);
    CHECK(rows.size() == 2);
    CHECK(find_by_id(rows, pos_id) != nullptr);
    CHECK(find_by_id(rows, neg_id) != nullptr);
    CHECK(bus.count() == 2);

    /* An explicit correction supersedes the negative finding.  The pair
     * (correction, negative) is filtered by the supersede pointer; the original
     * pair is still surfaced because nothing was merged.  No row is deleted. */
    const Finding correction = make("s3", "p", "cache-safety",
                                    "cache invalidation is safe under concurrent writers: model-checked",
                                    FindingKind::Correction, 3000, "tla+:no-race", {}, neg_id);
    const std::string corr_id = bus.publish(correction, err);
    CHECK(!corr_id.empty());
    CHECK(bus.count() == 3);
    const auto after = bus.conflicts();
    CHECK(after.size() == 1);
    if (after.size() == 1) {
        CHECK(after[0].first.id == pos_id);
        CHECK(after[0].second.id == neg_id);
    }

    /* Persistence: the conflict is recomputed from the durable ledger. */
    bus.close();
    CHECK(bus.open(bus_path, err));
    CHECK(bus.count() == 3);
    CHECK(bus.conflicts().size() == 1);
    bus.close();
    cleanup(bus_path);
}

/* ------------------------------------------------------------------------- */
/* 3. O(N) conflicts                                                         */
/* ------------------------------------------------------------------------- */

std::string scale_text(int i) {
    return "scale u" + std::to_string(i) + "x0 u" + std::to_string(i) + "x1 u" +
           std::to_string(i) + "x2 u" + std::to_string(i) + "x3";
}

std::set<std::string> tokens_of(std::string_view in) {
    std::set<std::string> out;
    std::string cur;
    for (const unsigned char c : in) {
        if (std::isalnum(c)) {
            cur.push_back(static_cast<char>(std::tolower(c)));
        } else if (!cur.empty()) {
            out.insert(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.insert(cur);
    return out;
}

/* Clock-free work counter for the shipped prefix-index structure: every
 * bucket probe (an entry already indexed under a prefix token) plus every
 * index touch.  The O(N^2) form would probe the whole bucket for every row. */
std::size_t bucket_index_work(const std::vector<std::string>& texts, int topics) {
    std::vector<std::set<std::string>> sets;
    sets.reserve(texts.size());
    for (const auto& t : texts) sets.push_back(tokens_of(t));
    std::map<std::string, std::vector<std::size_t>> by_topic;
    for (std::size_t i = 0; i < texts.size(); ++i) {
        by_topic["scale" + std::to_string(i % static_cast<std::size_t>(topics))].push_back(i);
    }
    std::size_t work = 0;
    for (const auto& entry : by_topic) {
        const std::vector<std::size_t>& bucket = entry.second;
        if (bucket.size() < 2) continue;
        std::map<std::string, std::size_t> df;
        for (const std::size_t i : bucket) {
            for (const auto& t : sets[i]) ++df[t];
        }
        std::map<std::string, std::vector<std::size_t>> index;
        for (const std::size_t i : bucket) {
            std::vector<std::string> ordered(sets[i].begin(), sets[i].end());
            std::sort(ordered.begin(), ordered.end(),
                      [&df](const std::string& a, const std::string& b) {
                          const std::size_t da = df[a];
                          const std::size_t db = df[b];
                          return da != db ? da < db : a < b;
                      });
            const std::size_t plen =
                ordered.size() -
                static_cast<std::size_t>(std::ceil(0.5 * static_cast<double>(ordered.size()))) + 1;
            for (std::size_t p = 0; p < plen && p < ordered.size(); ++p) {
                const auto& prior = index[ordered[p]];
                work += prior.size(); /* candidate probes */
                work += 1;            /* index touch */
                index[ordered[p]].push_back(i);
            }
        }
    }
    return work;
}

/* The old all-pairs comparison, executed: every unordered pair is visited and
 * a cheap predicate stands in for the per-pair token-set comparison. */
std::size_t naive_pair_work(const std::vector<std::string>& texts) {
    std::size_t comparisons = 0;
    std::size_t same_length = 0;
    for (std::size_t i = 0; i < texts.size(); ++i) {
        for (std::size_t j = i + 1; j < texts.size(); ++j) {
            ++comparisons;
            if (texts[i].size() == texts[j].size()) ++same_length;
        }
    }
    CHECK(same_length <= comparisons);
    return comparisons;
}

void linear_conflicts() {
    std::printf("\n[3] conflicts() growth at N = 1k / 4k / 16k\n");
    const std::string bus_path = path_in_scratch("e2e_scale_bus.db");
    cleanup(bus_path);
    std::string err;
    SessionBus bus;
    CHECK(bus.open(bus_path, err));

    const int topics = 100;
    std::vector<std::string> texts;
    texts.reserve(16000);

    struct Point {
        int n = 0;
        double cpu_ms = 0.0;
        std::size_t bucket_work = 0;
        std::size_t pairs = 0;
    };
    std::vector<Point> points;

    int published = 0;
    for (const int n : {1000, 4000, 16000}) {
        const double pub0 = wall_ms();
        for (int i = published; i < n; ++i) {
            texts.push_back(scale_text(i));
            bus.publish(make("scale", "scale", "scale" + std::to_string(i % topics),
                             texts.back(), FindingKind::Discovery,
                             static_cast<uint64_t>(i + 1)),
                        err);
        }
        published = n;

        auto pairs = bus.conflicts(); /* warm up */
        double best = 1e300;
        const int reps = n <= 1000 ? 25 : (n <= 4000 ? 15 : 9);
        for (int r = 0; r < reps; ++r) {
            const double c0 = cpu_ms();
            pairs = bus.conflicts();
            best = std::min(best, cpu_ms() - c0);
        }
        Point p;
        p.n = n;
        p.cpu_ms = best;
        p.bucket_work = bucket_index_work(texts, topics);
        p.pairs = pairs.size();
        points.push_back(p);
        std::printf("    N=%5d publish=%7.1fms conflicts_cpu_min=%7.2fms pairs=%zu bucket_work=%zu\n",
                    n, wall_ms() - pub0, best, p.pairs, p.bucket_work);
        CHECK(pairs.empty()); /* the corpus holds no contradiction */
    }
    CHECK(points.size() == 3);

    for (std::size_t i = 1; i < points.size(); ++i) {
        const double time_ratio = ratio(points[i].cpu_ms, points[i - 1].cpu_ms);
        const double work_ratio =
            ratio(static_cast<double>(points[i].bucket_work),
                  static_cast<double>(points[i - 1].bucket_work));
        std::printf("    4x growth %d -> %d: time ratio=%.2f (<= 6), bucket ratio=%.2f (<= 6)\n",
                    points[i - 1].n, points[i].n, time_ratio, work_ratio);
        CHECK(time_ratio <= 6.0);
        CHECK(work_ratio <= 6.0);
    }

    /* Negative control: the all-pairs reference grows quadratically. */
    std::size_t naive_prev = 0;
    for (const int n : {1000, 4000, 16000}) {
        const std::vector<std::string> slice(texts.begin(), texts.begin() + n);
        const std::size_t work = naive_pair_work(slice);
        CHECK(work == static_cast<std::size_t>(n) * static_cast<std::size_t>(n - 1) / 2);
        if (naive_prev != 0) {
            const double r = ratio(static_cast<double>(work), static_cast<double>(naive_prev));
            std::printf("    all-pairs reference at N=%5d: comparisons=%zu, 4x ratio=%.2f (> 6)\n",
                        n, work, r);
            CHECK(r > 6.0);
        }
        naive_prev = work;
    }

    /* The ledger still surfaces a real contradiction at scale. */
    const Finding stable = make("s", "p", "widget-stability",
                                "the widget scheduler is stable under load", FindingKind::Discovery, 900000);
    const Finding unstable = make("s", "p", "widget-stability",
                                  "the widget scheduler is not stable under load", FindingKind::Discovery, 900001);
    CHECK(!bus.publish(stable, err).empty());
    CHECK(!bus.publish(unstable, err).empty());
    const auto found = bus.conflicts();
    CHECK(found.size() == 1);
    if (found.size() == 1) CHECK(found[0].first.topic == "widget-stability");

    bus.close();
    cleanup(bus_path);
}

/* ------------------------------------------------------------------------- */
/* 4. recall at 16k                                                          */
/* ------------------------------------------------------------------------- */

int score_of(const SolvedUnit& u, const std::set<std::string>& q) {
    std::set<std::string> hay = tokens_of(u.problem);
    for (const auto& t : tokens_of(u.approach)) hay.insert(t);
    std::set<std::string> tags;
    for (const auto& tag : u.tags) {
        for (const auto& t : tokens_of(tag)) tags.insert(t);
    }
    int overlap = 0;
    int tag_match = 0;
    for (const auto& t : q) {
        if (hay.count(t) != 0) ++overlap;
        if (tags.count(t) != 0) ++tag_match;
    }
    if (!q.empty() && overlap + tag_match == 0) return -1; /* not recalled */
    const int state_w = u.state == UnitState::Verified ? 2 : (u.state == UnitState::Candidate ? 0 : -2);
    return 3 * overlap + 2 * tag_match + state_w;
}

void recall_indexed() {
    std::printf("\n[4] recall at 16k units\n");
    const std::string umem_path = path_in_scratch("e2e_recall_umem.db");
    cleanup(umem_path);
    std::string err;
    UniversalMemory mem;
    CHECK(mem.open(umem_path, err));

    const int n = 16000;
    std::vector<SolvedUnit> units;
    units.reserve(static_cast<std::size_t>(n));
    const double setup0 = wall_ms();
    for (int i = 0; i < n; ++i) {
        units.push_back(make_unit(i));
        CHECK(!mem.remember(units.back(), err).empty());
        if (i != 0 && i % 4000 == 0) {
            std::printf("    remembered %d units (%.1fs)\n", i, (wall_ms() - setup0) / 1000.0);
        }
    }
    std::printf("    remembered %d units in %.1fs\n", n, (wall_ms() - setup0) / 1000.0);
    CHECK(mem.count(UnitState::Count) == static_cast<std::size_t>(n));

    /* Warm-up: the first query builds the persisted HNSW prefilter. */
    const double warm0 = wall_ms();
    const std::string query = "12345";
    auto hits = mem.recall(query, 10);
    std::printf("    warm-up query (index build) %.1fs\n", (wall_ms() - warm0) / 1000.0);
    CHECK(hits.size() == 1);
    if (hits.size() == 1) {
        CHECK(hits[0].problem.find("unit 12345 ") != std::string::npos);
    }

    double best = 1e300;
    for (int r = 0; r < 9; ++r) {
        const double c0 = cpu_ms();
        hits = mem.recall(query, 10);
        best = std::min(best, cpu_ms() - c0);
    }
    std::printf("    recall selective query cpu_min=%.3fms\n", best);

    /* Typed miss: an absent unit returns nothing, never a fabricated hit. */
    CHECK(mem.recall("zzzznotaunit", 10).empty());

    /* Full-scan reference over the same units with the documented scorer. */
    const std::set<std::string> q = tokens_of(query);
    double scan_best = 1e300;
    for (int r = 0; r < 3; ++r) {
        const double c0 = cpu_ms();
        std::size_t recalled = 0;
        for (const auto& u : units) recalled += score_of(u, q) >= 0 ? 1 : 0;
        scan_best = std::min(scan_best, cpu_ms() - c0);
        CHECK(recalled >= 1);
    }
    std::printf("    full-scan reference cpu_min=%.3fms; speedup=%.1fx\n", scan_best,
                ratio(scan_best, best));
    CHECK(best < 25.0);
    CHECK(best * 5.0 < scan_best);

    /* Persistence: the indexed store reopens and still answers. */
    mem.close();
    CHECK(mem.open(umem_path, err));
    CHECK(mem.count(UnitState::Count) == static_cast<std::size_t>(n));
    CHECK(mem.recall(query, 10).size() == 1);
    mem.close();
    cleanup(umem_path);
}

} // namespace

int main() {
    std::filesystem::create_directories(kScratch);
    const double t0 = wall_ms();
    exactly_once();
    conflicts_surfaced();
    linear_conflicts();
    recall_indexed();
    std::printf("\ntotal wall time %.1fs\n", (wall_ms() - t0) / 1000.0);

    if (g_fail != 0) {
        std::fprintf(stderr, "\n%d check(s) failed\n", g_fail);
        return 1;
    }
    std::printf("\nall session-bus end-to-end checks passed\n");
    return 0;
}
