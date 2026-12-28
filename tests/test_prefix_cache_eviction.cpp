/*
 * PrefixCache eviction / collision / invariance / bounded-memory checks
 * (Plan 30 MEM-04, PRV-07).
 *
 * What is proved here, and against which documented semantics:
 *
 *  (a) Exact hit/miss.  warm() then plan()/probe() returns exactly the stored
 *      token vector.  The API documents longest-common-prefix sharing of
 *      system+tools (header comment on PrefixCache): an equal system block
 *      with a different tools block reuses only the system tokens, and tools
 *      are atomic.  There is NO textual prefix matching: system_sha values are
 *      identities compared for exact equality, so "sysA" never matches
 *      "sysA-extra".  A different system block is a cold miss (NODATA).
 *
 *  (b) LRU.  Capacity 3, ten recorded operations mixing warm() and lookup().
 *      lookup() promotes the hit (documented); plan() is a pure read and does
 *      not.  The exact most-recent-first order is asserted after every op.
 *
 *  (c) Collision safety.  The store is keyed by the full four-column primary
 *      key (provider, model, system_sha, tools_sha) in SQLite, not by a 64-bit
 *      hash - there is no 64-bit hash in the key path at all (the only hash is
 *      SHA-256, 256 bit, in stable_prefix_sha256).  So instead of a hash
 *      bucket collision we use crafted fixtures that would alias under a
 *      lossy key: two keys whose naive "a|b|c|d" concatenation is identical,
 *      two keys sharing the same first AND last eight bytes, one key that is a
 *      string prefix of another, an embedded NUL, and same-system/different-
 *      tools.  Each entry must keep and return its own token vector.
 *
 *  (d) Volatile-key invariance.  stable_prefix_sha256() strips the documented
 *      volatile keys (age_ms, disk_free_gib, local_hour_24, active_slots,
 *      daemon_pid, rss_mib, gpu_temp_c, wall_ts_iso), so two prefixes
 *      differing only in telemetry are the SAME cache entry (hit), while a
 *      genuine content change is a different entry.
 *
 *  (e) Bounded memory.  2,048 inserts at capacity 1,024 (two full capacity
 *      loads): entry count is exactly 1,024, evictions exactly 1,024, RSS
 *      delta and store bytes are reported and bounded.  Each warm() is a
 *      durable synchronous=FULL WAL commit (~4 ms on the reference host), so
 *      the fixture is kept to two capacity loads rather than 100,000 inserts
 *      (which took 456 s while proving the same invariant).
 */

#include "cyber/prefix_cache.hpp"

#include "rss_budget.hpp"

#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

using cyber::control::PrefixCache;
using cyber::control::PrefixEntry;
using cyber::control::PrefixKey;
using cyber::control::PrefixPlan;
using cyber::control::PrefixProbe;

namespace {

int g_fail   = 0;
int g_checks = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        ++g_checks;                                                  \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

fs::path scratch_dir(const std::string& tag) {
    std::error_code ec;
    fs::path        base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_prefix_evict_" + tag + "_" +
                                std::to_string(::getpid()));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

PrefixKey key(const std::string& provider, const std::string& model,
              const std::string& system_sha, const std::string& tools_sha) {
    PrefixKey k;
    k.provider   = provider;
    k.model      = model;
    k.system_sha = system_sha;
    k.tools_sha  = tools_sha;
    return k;
}

/* The naive concatenation the escaped identity() replaced: two distinct keys
 * alias here.  Kept test-local so the fixture is explicit. */
std::string legacy_identity(const PrefixKey& k) {
    return k.provider + "|" + k.model + "|" + k.system_sha + "|" + k.tools_sha;
}

/* A 64-bit window of a string (little-endian, first or last eight bytes): the
 * lossy key a hash-bucket map would effectively use.  The collision fixture
 * makes two different prefixes equal under both windows. */
uint64_t window64_prefix(const std::string& s) {
    uint64_t v = 0;
    for (std::size_t i = 0; i < 8 && i < s.size(); ++i) {
        v |= static_cast<uint64_t>(static_cast<unsigned char>(s[i])) << (8 * i);
    }
    return v;
}

uint64_t window64_suffix(const std::string& s) {
    uint64_t v = 0;
    const std::size_t start = s.size() > 8 ? s.size() - 8 : 0;
    for (std::size_t i = start; i < s.size(); ++i) {
        v = (v << 8) | static_cast<uint64_t>(static_cast<unsigned char>(s[i]));
    }
    return v;
}

std::vector<std::string> order_of(const PrefixCache& cache) {
    std::vector<std::string> out;
    for (const PrefixEntry& e : cache.entries()) out.push_back(e.key.system_sha);
    return out;
}

void expect_order(const PrefixCache& cache, std::initializer_list<std::string> want, int line) {
    ++g_checks;
    const std::vector<std::string> got = order_of(cache);
    bool                           ok  = got.size() == want.size();
    if (ok) {
        std::size_t i = 0;
        for (const std::string& w : want) {
            if (got[i++] != w) { ok = false; break; }
        }
    }
    if (!ok) {
        std::cerr << "FAIL line " << line << ": LRU order\n  want:";
        for (const std::string& w : want) std::cerr << ' ' << w;
        std::cerr << "\n  got: ";
        for (const std::string& g : got) std::cerr << ' ' << g;
        std::cerr << '\n';
        ++g_fail;
    }
}

#define EXPECT_ORDER(cache, ...) expect_order(cache, {__VA_ARGS__}, __LINE__)

std::string tick_text(uint64_t tick) {
    std::string out;
    out += "T0 system: you are the cyber harness.\n";
    out += "{\"age_ms\":" + std::to_string(1'000 + tick * 37);
    out += ",\"disk_free_gib\":" + std::to_string(412 - tick);
    out += ",\"local_hour_24\":" + std::to_string((9 + tick) % 24);
    out += ",\"active_slots\":" + std::to_string(tick % 5);
    out += ",\"daemon_pid\":" + std::to_string(4'000 + tick);
    out += ",\"rss_mib\":" + std::to_string(120 + tick * 3);
    out += ",\"gpu_temp_c\":" + std::to_string(40 + tick);
    out += ",\"wall_ts_iso\":\"2026-12-16T00:" + std::to_string((10 + tick) % 60) + ":00Z\"}\n";
    out += "plain telemetry: age_ms=" + std::to_string(1'000 + tick * 37);
    out += " rss_mib=" + std::to_string(120 + tick * 3);
    out += " daemon_pid: " + std::to_string(4'000 + tick) + "\n";
    out += "MAG crosswalk: inference -> metrology.\n";
    return out;
}

uint64_t rss_kib() {
    std::ifstream in("/proc/self/statm");
    uint64_t      total_pages   = 0;
    uint64_t      resident      = 0;
    if (!(in >> total_pages >> resident)) return 0;
    const uint64_t page_kib = static_cast<uint64_t>(::sysconf(_SC_PAGESIZE)) / 1024;
    return resident * page_kib;
}

uint64_t file_bytes(const fs::path& path) {
    std::error_code ec;
    const auto      n = fs::file_size(path, ec);
    return ec ? 0 : static_cast<uint64_t>(n);
}

/* ------------------------------------------------------------------------- */
/* (a) Exact hit / miss                                                      */
/* ------------------------------------------------------------------------- */
void test_exact_hit_and_miss(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "exact.db").string(), err));

    const PrefixKey k = key("subq", "savant-1.4", "sysA", "toolsA");
    CHECK(cache.warm(k, 37, 11, "promptA", err));
    CHECK(cache.size() == 1);

    const std::vector<PrefixEntry> rows = cache.entries();
    CHECK(rows.size() == 1);
    CHECK(rows[0].key.identity() == k.identity());
    CHECK(rows[0].key.provider == "subq");
    CHECK(rows[0].key.model == "savant-1.4");
    CHECK(rows[0].key.system_sha == "sysA");
    CHECK(rows[0].key.tools_sha == "toolsA");
    CHECK(rows[0].system_tokens == 37);
    CHECK(rows[0].tools_tokens == 11);
    CHECK(rows[0].prompt_sha == "promptA");

    /* The identical key returns exactly the stored token vector. */
    const PrefixPlan same = cache.plan(k, 200);
    CHECK(same.hit);
    CHECK(same.reuse_tokens == 48);
    CHECK(same.new_tokens == 152);
    CHECK(same.reason == "hit");
    CHECK(same.provider == "subq");
    CHECK(same.model == "savant-1.4");

    const PrefixProbe probe = cache.probe(k, 200);
    CHECK(probe.hit);
    CHECK(probe.reuse_tokens == 48);
    CHECK(probe.new_tokens == 152);

    /* Documented prefix sharing: equal system block, different tools block
     * reuses only the system tokens (tools are atomic). */
    const PrefixPlan tools_diff = cache.plan(key("subq", "savant-1.4", "sysA", "toolsB"), 200);
    CHECK(tools_diff.hit);
    CHECK(tools_diff.reuse_tokens == 37);
    CHECK(tools_diff.new_tokens == 163);

    /* No textual prefix matching: system_sha identities compare exactly. */
    const PrefixPlan string_prefix =
        cache.plan(key("subq", "savant-1.4", "sysA-extra", "toolsA"), 200);
    CHECK(!string_prefix.hit);
    CHECK(string_prefix.reuse_tokens == 0);
    CHECK(string_prefix.new_tokens == 200);

    /* A different system block is a cold miss (NODATA), never a partial. */
    const PrefixPlan sys_diff = cache.plan(key("subq", "savant-1.4", "sysB", "toolsA"), 200);
    CHECK(!sys_diff.hit);
    CHECK(sys_diff.reuse_tokens == 0);
    CHECK(sys_diff.new_tokens == 200);
    CHECK(sys_diff.reason == "NODATA:prefix-cold");

    /* Provider and model scope the store. */
    CHECK(!cache.plan(key("lmstudio", "savant-1.4", "sysA", "toolsA"), 200).hit);
    CHECK(!cache.plan(key("subq", "snap-1.3", "sysA", "toolsA"), 200).hit);

    /* Prompt-indexed entry point resolves to the same entry. */
    const PrefixPlan by_prompt = cache.plan("promptA", "subq", "savant-1.4", 200);
    CHECK(by_prompt.hit);
    CHECK(by_prompt.reuse_tokens == 48);
    CHECK(by_prompt.new_tokens == 152);
    const PrefixPlan unknown_prompt = cache.plan("promptZ", "subq", "savant-1.4", 200);
    CHECK(!unknown_prompt.hit);
    CHECK(unknown_prompt.reason == "NODATA:prefix-cold");

    /* warm() on an existing key refreshes, it does not duplicate. */
    CHECK(cache.warm(k, 50, 20, "promptA2", err));
    CHECK(cache.size() == 1);
    CHECK(cache.entries()[0].prompt_sha == "promptA2");
    CHECK(cache.plan(k, 100).reuse_tokens == 70);

    /* Unknown prompt length: reuse is real, new-token count is typed absence. */
    const PrefixPlan no_len = cache.plan(k, 0);
    CHECK(no_len.hit);
    CHECK(no_len.reuse_tokens == 70);
    CHECK(no_len.new_tokens == 0);
    CHECK(no_len.reason == "NODATA:prompt-tokens-unknown");

    std::cout << "exact: stored=(sys 37, tools 11) reuse=48; refresh=(50,20) reuse=70; "
                 "tools-diff reuse=37; string-prefix miss\n";
    cache.close();
}

/* ------------------------------------------------------------------------- */
/* (b) LRU eviction, exact order over ten operations                          */
/* ------------------------------------------------------------------------- */
void test_lru_eviction_order(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "lru.db").string(), err));
    cache.set_capacity(3);
    CHECK(cache.capacity() == 3);

    auto K = [](const char* id) { return key("p", "m", id, "t"); };

    /* op 1..10; lookup() promotes, warm() inserts. Expected most-recent-first
     * order after each op is spelled out:                                    */
    CHECK(cache.warm(K("sys-A"), 10, 1, "pa", err));        /* 1: A          */
    EXPECT_ORDER(cache, "sys-A");
    CHECK(cache.warm(K("sys-B"), 10, 1, "pb", err));        /* 2: B A        */
    EXPECT_ORDER(cache, "sys-B", "sys-A");
    CHECK(cache.warm(K("sys-C"), 10, 1, "pc", err));        /* 3: C B A      */
    EXPECT_ORDER(cache, "sys-C", "sys-B", "sys-A");
    CHECK(cache.lookup(K("sys-A"), 100).hit);               /* 4: A C B      */
    EXPECT_ORDER(cache, "sys-A", "sys-C", "sys-B");
    CHECK(cache.warm(K("sys-D"), 10, 1, "pd", err));        /* 5: D A C (B)  */
    EXPECT_ORDER(cache, "sys-D", "sys-A", "sys-C");
    CHECK(cache.evictions() == 1);
    CHECK(cache.lookup(K("sys-C"), 100).hit);               /* 6: C D A      */
    EXPECT_ORDER(cache, "sys-C", "sys-D", "sys-A");
    CHECK(cache.warm(K("sys-E"), 10, 1, "pe", err));        /* 7: E C D (A)  */
    EXPECT_ORDER(cache, "sys-E", "sys-C", "sys-D");
    CHECK(cache.evictions() == 2);
    CHECK(cache.lookup(K("sys-D"), 100).hit);               /* 8: D E C      */
    EXPECT_ORDER(cache, "sys-D", "sys-E", "sys-C");
    CHECK(cache.warm(K("sys-F"), 10, 1, "pf", err));        /* 9: F D E (C)  */
    EXPECT_ORDER(cache, "sys-F", "sys-D", "sys-E");
    CHECK(cache.evictions() == 3);
    CHECK(cache.lookup(K("sys-E"), 100).hit);               /* 10: E F D     */
    EXPECT_ORDER(cache, "sys-E", "sys-F", "sys-D");

    CHECK(cache.size() == 3);
    CHECK(cache.evictions() == 3);

    /* Exactly B, A, C were evicted; D, E, F survive. */
    CHECK(!cache.plan(K("sys-B"), 100).hit);
    CHECK(!cache.plan(K("sys-A"), 100).hit);
    CHECK(!cache.plan(K("sys-C"), 100).hit);
    CHECK(cache.plan(K("sys-D"), 100).hit);
    CHECK(cache.plan(K("sys-E"), 100).hit);
    CHECK(cache.plan(K("sys-F"), 100).hit);

    /* plan() is a pure read: touching the LRU victim does not move it, so the
     * next insert still evicts D. */
    CHECK(cache.plan(K("sys-D"), 100).hit);
    EXPECT_ORDER(cache, "sys-E", "sys-F", "sys-D");
    CHECK(cache.warm(K("sys-B"), 10, 1, "pb2", err));
    EXPECT_ORDER(cache, "sys-B", "sys-E", "sys-F");
    CHECK(cache.evictions() == 4);
    CHECK(!cache.plan(K("sys-D"), 100).hit); /* re-insert of an evicted key ... */
    CHECK(cache.plan(K("sys-B"), 100).hit);  /* ... is a miss until warmed back */

    /* lookup() promotes; a miss promotes nothing. */
    CHECK(cache.lookup(K("sys-F"), 100).hit);
    EXPECT_ORDER(cache, "sys-F", "sys-B", "sys-E");
    CHECK(!cache.lookup(K("sys-Z"), 100).hit);
    EXPECT_ORDER(cache, "sys-F", "sys-B", "sys-E");
    CHECK(cache.warm(K("sys-H"), 10, 1, "ph", err));
    EXPECT_ORDER(cache, "sys-H", "sys-F", "sys-B");
    CHECK(cache.evictions() == 5);
    CHECK(!cache.plan(K("sys-E"), 100).hit);

    std::cout << "lru: 10 ops -> final order E F D; evicted B A C; evictions=3; "
                 "then plan(D) pure, warm(B) evicts D, lookup(F) promotes; evictions=5\n";
    cache.close();
}

/* ------------------------------------------------------------------------- */
/* (c) Collision safety: crafted fixtures that alias under a lossy key        */
/* ------------------------------------------------------------------------- */
void test_collision_disambiguation(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "collide.db").string(), err));
    cache.set_capacity(16);

    /* 1. Naive concatenation aliases: "a|b" + "c"  ==  "a" + "b|c". */
    const PrefixKey alias1 = key("a|b", "c", "sys-1", "tools-1");
    const PrefixKey alias2 = key("a", "b|c", "sys-1", "tools-1");
    CHECK(legacy_identity(alias1) == legacy_identity(alias2));
    CHECK(alias1.identity() != alias2.identity()); /* escaped identity is injective */
    CHECK(cache.warm(alias1, 101, 11, "prompt-1", err));
    CHECK(cache.warm(alias2, 202, 22, "prompt-2", err));
    CHECK(cache.plan(alias1, 1'000).reuse_tokens == 112);
    CHECK(cache.plan(alias2, 1'000).reuse_tokens == 224);
    CHECK(cache.plan("prompt-1", "a|b", "c", 1'000).reuse_tokens == 112);
    CHECK(cache.plan("prompt-2", "a", "b|c", 1'000).reuse_tokens == 224);

    /* 2. Same first eight bytes AND same last eight bytes: any 64-bit hash
     *    that samples a prefix or suffix window would collide. */
    const std::string win_a = "AAAAAAAA" "mid-1" "ZZZZZZZZ";
    const std::string win_b = "AAAAAAAA" "mid-2" "ZZZZZZZZ";
    CHECK(win_a != win_b);
    CHECK(win_a.size() == win_b.size());
    CHECK(window64_prefix(win_a) == window64_prefix(win_b));
    CHECK(window64_suffix(win_a) == window64_suffix(win_b));
    CHECK(cache.warm(key("win", "m", win_a, "t"), 31, 5, "pw-a", err));
    CHECK(cache.warm(key("win", "m", win_b, "t"), 47, 9, "pw-b", err));
    CHECK(cache.plan(key("win", "m", win_a, "t"), 1'000).reuse_tokens == 36);
    CHECK(cache.plan(key("win", "m", win_b, "t"), 1'000).reuse_tokens == 56);

    /* 3. One key is a string prefix of the other, and the longer one embeds a
     *    NUL: a length-truncating key would merge them. */
    const std::string short_sha = "AAAA";
    const std::string nul_sha("AAAA\0tail", 9);
    CHECK(nul_sha.size() == 9);
    CHECK(nul_sha.compare(0, short_sha.size(), short_sha) == 0);
    CHECK(cache.warm(key("nul", "m", short_sha, "t"), 5, 0, "pn-short", err));
    CHECK(cache.warm(key("nul", "m", nul_sha, "t"), 9, 0, "pn-nul", err));
    CHECK(cache.plan(key("nul", "m", short_sha, "t"), 100).reuse_tokens == 5);
    CHECK(cache.plan(key("nul", "m", nul_sha, "t"), 100).reuse_tokens == 9);
    CHECK(cache.plan("pn-short", "nul", "m", 100).reuse_tokens == 5);
    CHECK(cache.plan("pn-nul", "nul", "m", 100).reuse_tokens == 9);

    /* 4. Tools are one atomic block: same system, different tools keeps the
     *    system tokens and returns each entry's own tools tokens. */
    CHECK(cache.warm(key("tools", "m", "sys-T", "t1"), 10, 3, "pt-1", err));
    CHECK(cache.warm(key("tools", "m", "sys-T", "t2"), 10, 7, "pt-2", err));
    CHECK(cache.plan(key("tools", "m", "sys-T", "t1"), 100).reuse_tokens == 13);
    CHECK(cache.plan(key("tools", "m", "sys-T", "t2"), 100).reuse_tokens == 17);
    CHECK(cache.plan(key("tools", "m", "sys-T", "t3"), 100).reuse_tokens == 10);

    CHECK(cache.size() == 8);
    std::cout << "collision: alias-identity pair 112/224; window pair 36/56; "
                 "prefix+NUL pair 5/9; tools 13/17/10; entries=8\n";
    cache.close();
}

/* ------------------------------------------------------------------------- */
/* (d) Volatile-key invariance                                               */
/* ------------------------------------------------------------------------- */
void test_volatile_key_invariance(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "volatile.db").string(), err));

    const std::array<std::string, 8> volatile_keys = {
        "age_ms", "disk_free_gib", "local_hour_24", "active_slots",
        "daemon_pid", "rss_mib", "gpu_temp_c", "wall_ts_iso"};

    /* Each documented key individually: different values, same identity. */
    for (const std::string& k : volatile_keys) {
        const std::string a = "{\"" + k + "\":1} " + k + "=2 " + k + ": 3\n";
        const std::string b = "{\"" + k + "\":999} " + k + "=888 " + k + ": 777\n";
        CHECK(cyber::control::strip_prefix_volatile(a) ==
              cyber::control::strip_prefix_volatile(b));
        CHECK(cyber::control::stable_prefix_sha256(a) ==
              cyber::control::stable_prefix_sha256(b));
    }

    /* Word boundaries: "rss_mib_avg" is not "rss_mib". */
    CHECK(cyber::control::strip_prefix_volatile("rss_mib_avg=1") == "rss_mib_avg=1");
    CHECK(cyber::control::strip_prefix_volatile("rss_mib=1") != "rss_mib=1");
    /* Idempotent. */
    const std::string stripped = cyber::control::strip_prefix_volatile(tick_text(0));
    CHECK(cyber::control::strip_prefix_volatile(stripped) == stripped);

    /* All eight keys at once: ten ticks differ only in telemetry. */
    const std::string sha0 = cyber::control::stable_prefix_sha256(tick_text(0));
    CHECK(sha0.size() == 64);
    std::string sha_of_stripped;
    cyber::control::stable_prefix_sha256_of_stripped(stripped, sha_of_stripped);
    CHECK(sha_of_stripped == sha0);
    for (uint64_t tick = 1; tick < 10; ++tick) {
        CHECK(tick_text(tick) != tick_text(0)); /* raw text really changed */
        CHECK(cyber::control::stable_prefix_sha256(tick_text(tick)) == sha0);
    }

    /* Cache level: tick 0 and tick 1 are the SAME entry. */
    CHECK(cache.warm(key("p", "m", sha0, "tools"), 30, 5, "prompt-0", err));
    CHECK(cache.size() == 1);
    const std::string sha1 = cyber::control::stable_prefix_sha256(tick_text(1));
    const PrefixPlan  hit  = cache.plan(key("p", "m", sha1, "tools"), 100);
    CHECK(hit.hit);
    CHECK(hit.reuse_tokens == 35);
    CHECK(hit.new_tokens == 65);
    CHECK(cache.size() == 1);

    /* A genuine content change is a different entry: miss, then insert. */
    const std::string changed =
        cyber::control::stable_prefix_sha256(tick_text(0) + "Goal: change one stable byte.\n");
    CHECK(changed != sha0);
    CHECK(!cache.plan(key("p", "m", changed, "tools"), 100).hit);
    CHECK(cache.size() == 1);
    CHECK(cache.warm(key("p", "m", changed, "tools"), 10, 1, "prompt-c", err));
    CHECK(cache.size() == 2);

    /* Negative control: a numeric-looking key that is NOT on the list. */
    CHECK(cyber::control::stable_prefix_sha256("{\"monotonic_tick\":0}") !=
          cyber::control::stable_prefix_sha256("{\"monotonic_tick\":1}"));

    std::cout << "volatile: 8/8 keys invariant; sha=" << sha0.substr(0, 16)
              << "... same entry across ticks; genuine change -> new entry (size 2)\n";
    cache.close();
}

/* ------------------------------------------------------------------------- */
/* (e) Bounded memory: 2,048 inserts at capacity 1,024 (two full turns)      */
/* ------------------------------------------------------------------------- */
void test_bounded_memory(const fs::path& dir) {
    constexpr std::size_t kInserts  = 2'048;
    constexpr std::size_t kCapacity = 1'024;

    const fs::path db_path = dir / "bounded.db";
    PrefixCache    cache;
    std::string    err;
    CHECK(cache.open(db_path.string(), err));
    cache.set_capacity(kCapacity);

    const uint64_t rss_before_kib = rss_kib();
    const auto     started       = std::chrono::steady_clock::now();

    for (std::size_t i = 0; i < kInserts; ++i) {
        const PrefixKey k = key("p", "m", "s-" + std::to_string(i), "t");
        CHECK(cache.warm(k, 1 + i % 7, i % 3, "prompt-" + std::to_string(i), err));
        if (i != 0 && i % 512 == 0) {
            std::cout << "  bounded: " << i << " inserts, size=" << cache.size()
                      << ", evictions=" << cache.evictions() << "\n";
        }
    }

    const auto     elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - started)
                                    .count();
    const uint64_t rss_after_kib = rss_kib();
    const uint64_t rss_delta_kib = rss_after_kib > rss_before_kib
                                      ? rss_after_kib - rss_before_kib
                                      : 0;
    const uint64_t db_bytes = file_bytes(db_path);
    const uint64_t wal_bytes = file_bytes(db_path.string() + "-wal");
    const uint64_t shm_bytes = file_bytes(db_path.string() + "-shm");

    /* The bound is exact, not approximate. */
    CHECK(cache.capacity() == kCapacity);
    CHECK(cache.size() == kCapacity);
    CHECK(cache.entries().size() == kCapacity);
    CHECK(cache.evictions() == kInserts - kCapacity);

    /* Exactly the newest kCapacity entries survive. */
    const std::vector<PrefixEntry> rows = cache.entries();
    CHECK(rows.front().key.system_sha == "s-" + std::to_string(kInserts - 1));
    CHECK(rows.back().key.system_sha == "s-" + std::to_string(kInserts - kCapacity));
    for (std::size_t i = kInserts - kCapacity; i < kInserts; ++i) {
        CHECK(cache.plan(key("p", "m", "s-" + std::to_string(i), "t"), 100).hit);
    }
    for (const std::size_t i : {std::size_t{0}, std::size_t{1}, std::size_t{500},
                               kInserts - kCapacity - 1}) {
        CHECK(!cache.plan(key("p", "m", "s-" + std::to_string(i), "t"), 100).hit);
    }

    /* Footprint stays bounded: ~1k rows, not all kInserts rows.  The 64 MiB
     * product bound is unchanged; under ASan the delta also counts shadow,
     * redzones and the freed-chunk quarantine (measured 303.6 MiB on this
     * host), so a finite 384 MiB allowance gives a 448 MiB sanitizer ceiling.
     * Under TSan the measured delta is 324 KiB (rss_before=45,660 KiB,
     * rss_after=45,984 KiB; TSan's shadow is largely resident before the
     * measurement), so a finite 8 MiB allowance gives a 72 MiB TSan ceiling -
     * far above instrumentation noise and far below a real per-entry leak.
     * The native run keeps 64 MiB. */
    const test_support::RssBudget bounded_rss{64 * test_support::kMib,
                                              384 * test_support::kMib,
                                              8 * test_support::kMib,
                                              "prefix-cache bounded RSS delta"};
    bounded_rss.report();
    CHECK(rss_delta_kib < bounded_rss.ceiling_bytes() / 1024);
    CHECK(db_bytes + wal_bytes < 32 * 1024 * 1024);

    std::cout << "bounded: inserts=" << kInserts << " capacity=" << kCapacity
              << " entries=" << cache.size() << " evictions=" << cache.evictions()
              << " rss_before_kib=" << rss_before_kib
              << " rss_after_kib=" << rss_after_kib
              << " rss_delta_kib=" << rss_delta_kib
              << " db_bytes=" << db_bytes << " wal_bytes=" << wal_bytes
              << " shm_bytes=" << shm_bytes << " elapsed_ms=" << elapsed_ms << "\n";
    cache.close();
}

/* ------------------------------------------------------------------------- */
/* (f) Plan 13 KV-eviction backend binding and cut-wire                      */
/* ------------------------------------------------------------------------- */
void test_plan13_kv_eviction_backend(const fs::path& dir) {
    namespace ml = cyber::modellab;
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "plan13_evict.db").string(), err));

    /* Default: the classical LRU matched control, no frontier claim. */
    const ml::Plan13MemorySelection def = cache.eviction_backend();
    CHECK(def.use == ml::Plan13MemoryUse::KvEviction);
    CHECK(def.requested == ml::Plan13MemoryBackend::Lru);
    CHECK(def.selected == ml::Plan13MemoryBackend::Lru);
    CHECK(!def.retired);
    CHECK(!def.cutwire_red);
    CHECK(!def.advantage_claimed);
    CHECK(def.verdict == "CONTROL_SELECTED");

    /* Retired Hopfield is never selected, even when asked for. */
    const ml::Plan13MemorySelection retired =
        cache.set_eviction_backend(ml::Plan13MemoryBackend::Hopfield);
    CHECK(retired.retired);
    CHECK(retired.selected == ml::Plan13MemoryBackend::Lru);
    CHECK(!retired.cutwire_red);
    CHECK(!retired.advantage_claimed);
    CHECK(retired.disable_flag == "CYBER_PLAN13_HOPFIELD");
    CHECK(retired.verdict == "RETIRED");

    /* Forcing it is the typed RED cut-wire: selects nothing, claims nothing. */
    const ml::Plan13MemorySelection forced =
        cache.set_eviction_backend(ml::Plan13MemoryBackend::Hopfield, true);
    CHECK(forced.cutwire_red);
    CHECK(forced.selected == ml::Plan13MemoryBackend::None);
    CHECK(!forced.frontier_selected);
    CHECK(!forced.advantage_claimed);
    CHECK(forced.verdict == "RED:CW_A13_HOPFIELD_FREE_LUNCH");
    CHECK(cache.eviction_backend().cutwire_red);

    /* Under the RED record eviction stays on the LRU control and the bound
     * is still exact: the cut-wire removes the mechanism, not the cache. */
    cache.set_capacity(2);
    CHECK(cache.warm(key("p", "m", "s1", "t"), 1, 0, "p1", err));
    CHECK(cache.warm(key("p", "m", "s2", "t"), 1, 0, "p2", err));
    CHECK(cache.warm(key("p", "m", "s3", "t"), 1, 0, "p3", err));
    CHECK(cache.size() == 2);
    CHECK(cache.evictions() == 1);
    CHECK(!cache.plan(key("p", "m", "s1", "t"), 10).hit); /* oldest evicted */
    CHECK(cache.plan(key("p", "m", "s3", "t"), 10).hit);

    /* H2O is admissible to the selector but not implemented by this store:
     * typed NODATA, never LRU relabelled H2O. */
    const ml::Plan13MemorySelection h2o =
        cache.set_eviction_backend(ml::Plan13MemoryBackend::H2o);
    CHECK(h2o.selected == ml::Plan13MemoryBackend::None);
    CHECK(!h2o.advantage_claimed);
    CHECK(h2o.verdict == "NODATA:eviction-backend-not-implemented");

    /* SDM does not serve KV eviction: typed NODATA, never a guess. */
    const ml::Plan13MemorySelection wrong =
        cache.set_eviction_backend(ml::Plan13MemoryBackend::Sdm);
    CHECK(wrong.selected == ml::Plan13MemoryBackend::None);
    CHECK(wrong.verdict == "NODATA:invalid-config");

    /* Restoring the control is explicit and idempotent with the default. */
    const ml::Plan13MemorySelection back =
        cache.set_eviction_backend(ml::Plan13MemoryBackend::Lru);
    CHECK(back.selected == ml::Plan13MemoryBackend::Lru);
    CHECK(back.verdict == "CONTROL_SELECTED");
    CHECK(!back.cutwire_red);

    std::cout << "plan13 kv eviction: default=lru retired=hopfield->lru "
                 "forced=RED h2o=NODATA sdm=NODATA; bound held under RED\n";
    cache.close();
}

} // namespace

int main() {
    const fs::path dir = scratch_dir("suite");
    test_exact_hit_and_miss(dir);
    test_lru_eviction_order(dir);
    test_collision_disambiguation(dir);
    test_volatile_key_invariance(dir);
    test_bounded_memory(dir);
    test_plan13_kv_eviction_backend(dir);

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " of " << g_checks
                  << " prefix-cache eviction check(s) failed\n";
        return 1;
    }
    std::cout << "\nprefix cache eviction: all " << g_checks << " checks passed\n";
    return 0;
}
