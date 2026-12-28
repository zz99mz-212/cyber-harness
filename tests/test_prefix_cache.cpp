#include "cyber/prefix_cache.hpp"

#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <unistd.h>

#include <array>
#include <filesystem>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using cyber::control::PrefixCache;
using cyber::control::PrefixEntry;
using cyber::control::PrefixKey;
using cyber::control::PrefixPlan;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

fs::path scratch_dir(const std::string& tag) {
    static int counter = 0;
    std::error_code ec;
    fs::path base = "/tmp/opencode";
    if (!fs::is_directory(base, ec)) base = fs::temp_directory_path();
    const fs::path dir = base / ("cyber_prefix_" + tag + "_" + std::to_string(::getpid()) + "_" +
                                std::to_string(++counter));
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

void print_table(const std::string& title, const std::vector<PrefixEntry>& rows) {
    std::cout << "\n" << title << "\n";
    std::cout << "last_used provider model system_sha tools_sha prompt_sha sys_tok tool_tok\n";
    for (const auto& e : rows) {
        std::cout << e.last_used << "         " << e.key.provider << " " << e.key.model << " "
                  << e.key.system_sha << " " << e.key.tools_sha << " " << e.prompt_sha << " "
                  << e.system_tokens << "       " << e.tools_tokens << "\n";
    }
    if (rows.empty()) std::cout << "(empty)\n";
}

void print_plan(const std::string& label, const PrefixPlan& p) {
    std::cout << "plan " << label << ": provider=" << p.provider << " model=" << p.model
              << " reuse=" << p.reuse_tokens << " new=" << p.new_tokens
              << " ratio=" << p.reuse_ratio() << " hit=" << (p.hit ? "yes" : "no")
              << " reason=" << p.reason << "\n";
}

/* ------------------------------------------------------------------------- */

void test_reuse_and_miss(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "reuse.db").string(), err));

    const PrefixKey k = key("subq", "savant-1.4", "sysA", "toolsA");
    CHECK(cache.warm(k, 100, 50, "promptA", err));
    CHECK(cache.size() == 1);

    const PrefixPlan same = cache.plan(k, 500);
    print_plan("identical", same);
    CHECK(same.hit);
    CHECK(same.reuse_tokens == 150);
    CHECK(same.new_tokens == 350);

    /* Prompt-indexed entry point resolves to the same warm prefix. */
    const PrefixPlan by_prompt = cache.plan("promptA", "subq", "savant-1.4", 500);
    print_plan("promptA", by_prompt);
    CHECK(by_prompt.hit);
    CHECK(by_prompt.reuse_tokens == 150);

    /* Changed tools: the system block still matches, tools do not. */
    const PrefixPlan tools_miss = cache.plan(key("subq", "savant-1.4", "sysA", "toolsB"), 500);
    print_plan("changed-tools", tools_miss);
    CHECK(tools_miss.hit);
    CHECK(tools_miss.reuse_tokens == 100);
    CHECK(tools_miss.new_tokens == 400);

    /* Changed system: nothing is shared. */
    const PrefixPlan sys_miss = cache.plan(key("subq", "savant-1.4", "sysB", "toolsA"), 500);
    print_plan("changed-system", sys_miss);
    CHECK(!sys_miss.hit);
    CHECK(sys_miss.reuse_tokens == 0);
    CHECK(sys_miss.new_tokens == 500);

    /* Unknown prompt sha is cold. */
    const PrefixPlan cold = cache.plan("promptZ", "subq", "savant-1.4", 500);
    print_plan("unknown-prompt", cold);
    CHECK(!cold.hit);
    CHECK(cold.reason == "NODATA:prefix-cold");

    /* A different provider/model never shares warmth. */
    const PrefixPlan other = cache.plan(key("lmstudio", "gemma", "sysA", "toolsA"), 500);
    print_plan("other-provider", other);
    CHECK(!other.hit);

    /* Token count unknown: reuse is still reported, new stays typed absence. */
    const PrefixPlan no_len = cache.plan(k, 0);
    print_plan("no-prompt-length", no_len);
    CHECK(no_len.hit);
    CHECK(no_len.reason == "NODATA:prompt-tokens-unknown");

    cache.close();
}

void test_lru(const fs::path& dir) {
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "lru.db").string(), err));
    cache.set_capacity(2);

    CHECK(cache.warm(key("p", "m", "s1", "t"), 10, 1, "p1", err));
    CHECK(cache.warm(key("p", "m", "s2", "t"), 10, 1, "p2", err));
    CHECK(cache.warm(key("p", "m", "s3", "t"), 10, 1, "p3", err));
    CHECK(cache.size() == 2);
    CHECK(!cache.plan(key("p", "m", "s1", "t"), 100).hit); /* evicted */
    CHECK(cache.plan(key("p", "m", "s2", "t"), 100).hit);
    CHECK(cache.plan(key("p", "m", "s3", "t"), 100).hit);
    CHECK(cache.evictions() == 1);

    /* Touch s2, then insert s4: the untouched s3 is now the LRU victim. */
    CHECK(cache.warm(key("p", "m", "s2", "t"), 10, 1, "p2", err));
    CHECK(cache.warm(key("p", "m", "s4", "t"), 10, 1, "p4", err));
    CHECK(cache.size() == 2);
    CHECK(cache.plan(key("p", "m", "s2", "t"), 100).hit);
    CHECK(cache.plan(key("p", "m", "s4", "t"), 100).hit);
    CHECK(!cache.plan(key("p", "m", "s3", "t"), 100).hit);

    print_table("lru entries", cache.entries());
    cache.close();
}

void test_persistence(const fs::path& dir) {
    const std::string path = (dir / "persist.db").string();
    PrefixKey k = key("subq", "snap-1.3", "sysP", "toolsP");
    {
        PrefixCache cache;
        std::string err;
        CHECK(cache.open(path, err));
        CHECK(cache.warm(k, 42, 7, "promptP", err));
        CHECK(cache.warm(key("subq", "snap-1.3", "sysQ", "toolsQ"), 11, 3, "promptQ", err));
        cache.close();
    }
    PrefixCache cache;
    std::string err;
    CHECK(cache.open(path, err));
    CHECK(cache.size() == 2);
    const PrefixPlan p = cache.plan(k, 100);
    print_plan("after-reopen", p);
    CHECK(p.hit);
    CHECK(p.reuse_tokens == 49);
    CHECK(p.new_tokens == 51);

    /* The LRU clock resumes above persisted ticks. */
    CHECK(cache.warm(key("subq", "snap-1.3", "sysR", "toolsR"), 1, 1, "promptR", err));
    const auto rows = cache.entries();
    CHECK(rows.size() == 3);
    CHECK(rows.front().key.system_sha == "sysR");
    print_table("persisted entries", rows);
    cache.close();
}

void test_determinism(const fs::path& dir) {
    auto run = [&](const std::string& name) {
        PrefixCache cache;
        std::string err;
        CHECK(cache.open((dir / name).string(), err));
        cache.set_capacity(3);
        CHECK(cache.warm(key("p", "m", "s1", "t1"), 5, 2, "a", err));
        CHECK(cache.warm(key("p", "m", "s2", "t2"), 6, 3, "b", err));
        CHECK(cache.warm(key("p", "m", "s1", "t2"), 5, 4, "c", err));
        const auto rows = cache.entries();
        cache.close();
        return rows;
    };
    const auto a = run("det_a.db");
    const auto b = run("det_b.db");
    CHECK(a.size() == b.size());
    for (std::size_t i = 0; i < a.size() && i < b.size(); ++i) {
        CHECK(a[i].key.identity() == b[i].key.identity());
        CHECK(a[i].last_used == b[i].last_used);
        CHECK(a[i].prompt_sha == b[i].prompt_sha);
    }
    print_table("determinism run A", a);
    print_table("determinism run B", b);
}

/* CW_30_09 / MEM-03: the volatile-free prefix identity. Ten ticks differ only
 * in telemetry, so the stable prefix SHA is identical 10/10; a genuine prefix
 * change busts it. The raw telemetry-bearing text is the negative control. */
void test_volatile_prefix_invariance() {
    const std::string stable_head =
        "T0 system: you are the cyber harness.\nMAG outline: control -> memory.\n";
    const std::string stable_tail = "\nMAG crosswalk: inference -> metrology.\n";

    auto tick_text = [&](uint64_t tick) {
        std::ostringstream out;
        out << stable_head << "{\"age_ms\":" << (1'000 + tick * 37)
            << ",\"disk_free_gib\":" << (412 - tick)
            << ",\"local_hour_24\":" << ((9 + tick) % 24)
            << ",\"active_slots\":" << (tick % 5) << ",\"daemon_pid\":" << (4'000 + tick)
            << ",\"rss_mib\":" << (120 + tick * 3) << ",\"gpu_temp_c\":" << (40 + tick)
            << ",\"wall_ts_iso\":\"2026-12-15T00:" << ((10 + tick) % 60) << ":00Z\"}\n"
            << "plain telemetry: age_ms=" << (1'000 + tick * 37)
            << " rss_mib=" << (120 + tick * 3) << " daemon_pid: " << (4'000 + tick) << "\n"
            << stable_tail;
        return out.str();
    };

    const std::array<std::string, 8> keys = {"age_ms",   "disk_free_gib", "local_hour_24",
                                            "active_slots", "daemon_pid", "rss_mib",
                                            "gpu_temp_c", "wall_ts_iso"};

    const std::string raw0 = tick_text(0);
    const std::string stripped0 = cyber::control::strip_prefix_volatile(raw0);
    const std::string sha0 = cyber::control::stable_prefix_sha256(raw0);
    CHECK(sha0.size() == 64);

    /* Every volatile key's tick-0 value is gone from the stripped text, in the
     * JSON shape and in the plain shapes; the key itself survives. */
    const std::array<std::string, 8> tick0_json_values = {
        "\"age_ms\":1000",
        "\"disk_free_gib\":412",
        "\"local_hour_24\":9",
        "\"active_slots\":0",
        "\"daemon_pid\":4000",
        "\"rss_mib\":120",
        "\"gpu_temp_c\":40",
        "\"wall_ts_iso\":\"2026-12-15T00:10:00Z\""};
    for (const std::string& kv : tick0_json_values) {
        CHECK(stripped0.find(kv) == std::string::npos);
    }
    for (const std::string& key : keys) {
        CHECK(stripped0.find("\"" + key + "\"") != std::string::npos);
    }
    CHECK(stripped0.find("age_ms=1000") == std::string::npos);
    CHECK(stripped0.find("rss_mib=120") == std::string::npos);
    CHECK(stripped0.find("daemon_pid: 4000") == std::string::npos);
    CHECK(stripped0.find(stable_head) == 0);
    CHECK(stripped0.size() >= stable_tail.size());
    CHECK(stripped0.compare(stripped0.size() - stable_tail.size(), stable_tail.size(),
                            stable_tail) == 0);

    /* Idempotent: stripping an already-stripped prefix changes nothing. */
    CHECK(cyber::control::strip_prefix_volatile(stripped0) == stripped0);

    /* Ten ticks: identical stable bytes and identical stable SHA. */
    for (uint64_t tick = 1; tick < 10; ++tick) {
        CHECK(cyber::control::strip_prefix_volatile(tick_text(tick)) == stripped0);
        CHECK(cyber::control::stable_prefix_sha256(tick_text(tick)) == sha0);
    }
    /* Negative control: the raw identity changes every tick. */
    for (uint64_t tick = 1; tick < 10; ++tick) {
        CHECK(tick_text(tick) != raw0);
    }

    /* A genuine prefix change busts the identity. */
    CHECK(cyber::control::stable_prefix_sha256(raw0 + "\nGoal: change one stable byte.\n") !=
          sha0);
    CHECK(cyber::control::stable_prefix_sha256(stable_head + "Goal: new plan\n" +
                                              stable_tail) != sha0);
    /* A numeric-looking key that is NOT on the volatile list also busts it:
     * invariance is exactly the declared key set. */
    CHECK(cyber::control::stable_prefix_sha256(raw0 + "\"monotonic_tick\":0") !=
          cyber::control::stable_prefix_sha256(raw0 + "\"monotonic_tick\":1"));

    std::cout << "volatile prefix: stable_sha=" << sha0.substr(0, 16)
              << "... identical across 10 ticks; genuine change busts\n";
}

/* CW_PREFIX_CACHE_INVARIANCE at the assembly level: two assemblies of the
 * same task that differ only in volatile telemetry compile to the SAME stable
 * prefix SHA, and the second dispatch hits the KV prefix cache. The raw text
 * hash is the negative control: it changes every tick, so the invariance is
 * not vacuous. */
void test_context_manager_stable_prefix(const fs::path& dir) {
    using cyber::ctxm::ContextManager;
    using cyber::ctxm::LimitRegistry;
    using cyber::ctxm::Segment;
    using cyber::ctxm::SegmentKind;

    auto registry = std::make_shared<LimitRegistry>();
    registry->set_limit("subq", "savant-prefix", 4'000'000, 32'768);

    auto cache = std::make_shared<PrefixCache>();
    std::string err;
    CHECK(cache->open((dir / "ctxm_stable.db").string(), err));
    cache->set_capacity(16);

    const std::string stable_head =
        "T0 system: you are the cyber harness.\nMAG outline: control -> memory.\n";
    const std::string stable_tail = "\nMAG crosswalk: inference -> metrology.\n";
    auto prefix_text = [&](uint64_t tick) {
        std::ostringstream out;
        out << stable_head << "telemetry={\"age_ms\":" << (1'000 + tick * 37)
            << ",\"disk_free_gib\":" << (412 - tick)
            << ",\"local_hour_24\":" << ((9 + tick) % 24)
            << ",\"active_slots\":" << (tick % 5) << ",\"daemon_pid\":" << (4'000 + tick)
            << ",\"rss_mib\":" << (120 + tick * 3) << ",\"gpu_temp_c\":" << (40 + tick)
            << ",\"wall_ts_iso\":\"2026-12-15T00:" << (10 + tick) << ":00Z\"}\n"
            << stable_tail;
        return out.str();
    };

    auto assemble_with = [&](const std::string& system_text) {
        ContextManager mgr("subq", "savant-prefix", registry);
        mgr.set_prefix_cache(cache);
        Segment sys;
        sys.kind = SegmentKind::System;
        sys.id   = "t0:system";
        sys.text = system_text;
        CHECK(mgr.add(sys));
        Segment task;
        task.kind = SegmentKind::Task;
        task.id   = "task";
        task.text = "Goal: keep the KV prefix warm across ticks.";
        CHECK(mgr.add(task));
        std::string e;
        mgr.assemble({}, &e);
        return mgr.receipt();
    };
    auto stable_sha = [](const std::string& receipt) {
        const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
        if (!parsed.ok) return std::string{};
        std::string sha;
        (void)cyber::json::read_string(parsed.value, "stable_prefix_sha256", &sha);
        return sha;
    };
    auto prefix_hit = [](const std::string& receipt) {
        const cyber::json::ParseResult parsed = cyber::json::parse(receipt);
        if (!parsed.ok) return false;
        bool hit = false;
        (void)cyber::json::read_bool(parsed.value, "prefix_hit", &hit);
        return hit;
    };

    const std::string r0 = assemble_with(prefix_text(0));
    const std::string r1 = assemble_with(prefix_text(1));
    const std::string sha0 = stable_sha(r0);
    const std::string sha1 = stable_sha(r1);
    CHECK(sha0.size() == 64);
    CHECK(sha0 == sha1);      /* volatile-only difference: identical prefix */
    CHECK(!prefix_hit(r0));   /* the first dispatch is cold */
    CHECK(prefix_hit(r1));    /* the second dispatch reuses the warm prefix */
    CHECK(cache->size() == 1); /* one stable entry, not one per tick */

    /* Negative control: the raw T0 text really differs between the ticks. */
    CHECK(cyber::core::sha256_hex(prefix_text(0)) !=
          cyber::core::sha256_hex(prefix_text(1)));

    /* A genuine stable-prefix change busts the identity and misses. */
    const std::string r2 =
        assemble_with(prefix_text(1) + "\nGoal: change one stable byte.\n");
    CHECK(stable_sha(r2) != sha0);
    CHECK(!prefix_hit(r2));

    std::cout << "ctxm stable prefix: sha=" << sha0.substr(0, 16)
              << "... identical across volatile ticks; raw hash differs; "
              << "entries=" << cache->size() << "\n";
}

} // namespace

int main() {
    const fs::path dir = scratch_dir("suite");
    test_reuse_and_miss(dir);
    test_lru(dir);
    test_persistence(dir);
    test_determinism(dir);
    test_volatile_prefix_invariance();
    test_context_manager_stable_prefix(dir);

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " prefix-cache check(s) failed\n";
        return 1;
    }
    std::cout << "\nprefix cache: all checks passed\n";
    return 0;
}
