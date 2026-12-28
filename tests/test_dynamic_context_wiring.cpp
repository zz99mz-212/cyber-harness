/* P31-CTXWIRE - dynamic per-model context wiring.
 *
 * Proves, against the public surface only:
 *   1. 8k / 262k / 4M windows produce a MONOTONE BrainFog partition that always
 *      fits, and an 8k local model is never clamped UP to the old 36.8 KB cap;
 *   2. volatile telemetry (age_ms, disk_free_gib, local_hour_24, ...) does not
 *      change the stable prefix SHA - and hashing the RAW prefix does change
 *      (the non-vacuity control);
 *   3. a 10-tick simulation keeps one prefix entry and cached_prefix_tokens
 *      rises from the cold 0 to the warm system+tools estimate;
 *   4. the transport receipt exposes the stable prefix SHA, the window source
 *      and the tokenizer evidence (exact vs typed NODATA), and a provider with
 *      no known window keeps the conservative typed default.
 */

#include "cyber/context_manager.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/prefix_cache.hpp"
#include "cyber/provider_transport.hpp"

#include "scratch_root.hpp"

#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

test_support::ScratchRoot g_scratch;

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

fs::path scratch_dir(const char* name) {
    std::error_code ec;
    const fs::path dir = g_scratch.path() / ("cyber_ctxwire_" + std::string(name));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

uint64_t jnum(const cyber::json::Value& v, const char* key) {
    double d = -1.0;
    if (!cyber::json::read_number(v, key, &d) || d < 0.0) return ~0ull;
    return static_cast<uint64_t>(d);
}

std::string jstr(const cyber::json::Value& v, const char* key) {
    std::string s;
    cyber::json::read_string(v, key, &s);
    return s;
}

bool jbool(const cyber::json::Value& v, const char* key) {
    bool b = false;
    cyber::json::read_bool(v, key, &b);
    return b;
}

/* Receipt of the most recent assemble(), parsed. */
cyber::json::Value assemble_receipt(const cyber::ctxm::ContextManager& mgr) {
    const cyber::json::ParseResult parsed = cyber::json::parse(mgr.receipt());
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        std::cerr << "FAIL: receipt is not a JSON object: " << mgr.receipt() << "\n";
        ++g_fail;
        return cyber::json::Value{};
    }
    return parsed.value;
}

cyber::json::Value transport_receipt(const cyber::fleet::LlmCall& call) {
    const std::string text = cyber::fleet::provider_context_receipt_json(call);
    const cyber::json::ParseResult parsed = cyber::json::parse(text);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        std::cerr << "FAIL: transport receipt is not JSON: " << text << "\n";
        ++g_fail;
        return cyber::json::Value{};
    }
    return parsed.value;
}

/* One telemetry blob whose volatile values change every tick. */
std::string telemetry_json(uint64_t tick) {
    return std::string("{\"age_ms\":") + std::to_string(1000 + tick * 37) +
           ",\"disk_free_gib\":" + std::to_string(412 - tick) +
           ",\"local_hour_24\":" + std::to_string((9 + tick) % 24) +
           ",\"active_slots\":" + std::to_string(tick % 5) +
           ",\"daemon_pid\":" + std::to_string(4000 + tick) +
           ",\"rss_mib\":" + std::to_string(120 + tick * 3) +
           ",\"gpu_temp_c\":" + std::to_string(40 + tick) +
           ",\"wall_ts_iso\":\"2026-12-15T23:" + std::to_string(10 + tick) + ":00Z\"}";
}

/* ------------------------------------------------------------------------- */
/* 1. Monotone partition, always fitting, no UP-clamp on an 8k local model.    */
/* ------------------------------------------------------------------------- */

struct PartitionRow {
    uint64_t window = 0;
    uint64_t reserve = 0;
    uint64_t budget = 0;
    uint64_t hot = 0;
    uint64_t warm = 0;
    uint64_t cold = 0;
    uint64_t used = 0;
};

PartitionRow partition_for(uint64_t window, uint64_t reserve) {
    using namespace cyber::ctxm;
    auto registry = std::make_shared<LimitRegistry>();
    registry->set_limit("wired", "model", window, reserve);
    ContextManager mgr("wired", "model", registry);

    Segment system;
    system.id = "system";
    system.kind = SegmentKind::System;
    system.text = "T0 system: you are the cyber harness.";
    CHECK(mgr.add(system));

    Segment task;
    task.id = "task";
    task.kind = SegmentKind::Task;
    task.text = "Goal: wire the dynamic context partition.\n" + std::string(600, 'y');
    CHECK(mgr.add(task));

    AssembleOptions options;
    std::string err;
    const std::string out = mgr.assemble(options, &err);
    CHECK(!out.empty());
    CHECK(err.empty());

    const cyber::json::Value r = assemble_receipt(mgr);
    const cyber::json::Value* fog = r.find("brainfog");
    CHECK(fog != nullptr);
    PartitionRow row;
    row.window  = jnum(r, "window_tokens");
    row.budget  = jnum(r, "budget_tokens");
    row.used    = jnum(r, "used_tokens");
    if (fog != nullptr) {
        row.reserve = jnum(*fog, "output_reserve_tokens");
        row.hot     = jnum(*fog, "hot_tokens");
        row.warm    = jnum(*fog, "warm_tokens");
        row.cold    = jnum(*fog, "cold_citation_cap");
    }

    CHECK(row.window == window);
    CHECK(row.reserve == brainfog_output_reserve(static_cast<uint32_t>(window)));
    CHECK(row.budget == brainfog_usable_tokens(static_cast<uint32_t>(window)));
    /* Always fits: the assembled content never exceeds the model window or
     * its own budget, and the whole partition fits in the budget. */
    CHECK(row.budget <= window);
    CHECK(row.used <= row.budget);
    CHECK(row.hot + row.warm + row.cold <= row.budget);
    CHECK(row.cold > 0); /* cold citation slots exist */
    return row;
}

void test_partitions_monotone() {
    const uint64_t windows[] = {8'192, 262'144, 4'000'000};
    std::vector<PartitionRow> rows;
    for (uint64_t w : windows) {
        rows.push_back(partition_for(
            w, cyber::ctxm::brainfog_output_reserve(static_cast<uint32_t>(w))));
    }

    /* The 8k row really uses the policy reserve (8192) against an 8k window:
     * budget 0 in the registry, so assemble falls back DOWN to the BrainFog
     * usable share instead of clamping UP. */
    {
        using namespace cyber::ctxm;
        auto registry = std::make_shared<LimitRegistry>();
        registry->set_limit("wired", "small", 8'192, 8'192); /* the old fixed reserve */
        ContextManager mgr("wired", "small", registry);

        Segment big;
        big.id = "big";
        big.kind = SegmentKind::Task;
        big.text = std::string(20'000, 'a'); /* ~5,001 estimated tokens */
        CHECK(mgr.add(big));
        std::string err;
        const std::string out = mgr.assemble({}, &err);
        const cyber::json::Value r = assemble_receipt(mgr);
        CHECK(jstr(r, "budget_source") == "brainfog-fallback");
        CHECK(jnum(r, "budget_tokens") == 7'168); /* 8192 - 1024, not 0 */
        CHECK(jnum(r, "used_tokens") > 4'096);    /* beyond the old 4096 pipeline cap */
        CHECK(jnum(r, "used_tokens") <= 7'168);
        CHECK(jnum(r, "kept") == 1);
        CHECK(jnum(r, "truncated") == 0);
        CHECK(!out.empty());
        /* Not the old 36.8 KB UP-clamp. */
        CHECK(jnum(r, "budget_tokens") < 36'864);
        (void)err;
    }

    for (std::size_t i = 1; i < rows.size(); ++i) {
        CHECK(rows[i].reserve >= rows[i - 1].reserve);
        CHECK(rows[i].budget >= rows[i - 1].budget);
        CHECK(rows[i].hot >= rows[i - 1].hot);
        CHECK(rows[i].warm >= rows[i - 1].warm);
        CHECK(rows[i].used >= rows[i - 1].used);
    }
    /* Strict growth where the partition is not clamped. */
    CHECK(rows[1].hot > rows[0].hot);
    CHECK(rows[1].warm > rows[0].warm);
    CHECK(rows[2].budget > rows[1].budget);
    /* hot caps at 24k on a huge window; warm keeps scaling. */
    CHECK(rows[2].hot == 24'000);
    CHECK(rows[2].warm > rows[1].warm);
}

/* ------------------------------------------------------------------------- */
/* 2. Transport receipt: window source, fit, stable prefix SHA, tokenizer.    */
/* ------------------------------------------------------------------------- */

cyber::fleet::LlmCall make_call(uint64_t window, const std::string& system_text) {
    cyber::fleet::LlmCall call;
    call.spec.name = "wired";
    call.spec.kind = "subq";
    call.spec.base_url = "https://wired.example/v1";
    call.spec.api_key_env = "CYBER_CTXWIRE_UNUSED_KEY";
    call.model = "wired-model";
    if (window > 0) call.spec.model_windows[call.model] = window;
    call.messages.push_back(cyber::fleet::SubqMessage{"system", system_text});
    call.messages.push_back(cyber::fleet::SubqMessage{"user", "Summarize the partition."});
    call.context_tokens = 1024;
    return call;
}

void test_transport_receipt_windows() {
    const uint64_t windows[] = {8'192, 262'144, 4'000'000};
    std::vector<uint64_t> reserves;
    std::vector<uint64_t> budgets;
    for (uint64_t w : windows) {
        const cyber::fleet::LlmCall call =
            make_call(w, "T0 system: you are the cyber harness.");
        const cyber::json::Value r = transport_receipt(call);
        CHECK(jnum(r, "window_tokens") == w);
        CHECK(jstr(r, "window_source") == "model-window");
        CHECK(jnum(r, "output_reserve_tokens") ==
              cyber::ctxm::brainfog_output_reserve(static_cast<uint32_t>(w)));
        CHECK(jnum(r, "budget_tokens") ==
              cyber::ctxm::brainfog_usable_tokens(static_cast<uint32_t>(w)));
        CHECK(jnum(r, "budget_tokens") <= w);
        CHECK(jnum(r, "tokens_after") <= jnum(r, "budget_tokens"));
        CHECK(jbool(r, "fits"));
        reserves.push_back(jnum(r, "output_reserve_tokens"));
        budgets.push_back(jnum(r, "budget_tokens"));
    }
    for (std::size_t i = 1; i < std::size(windows); ++i) {
        CHECK(reserves[i] >= reserves[i - 1]);
        CHECK(budgets[i] >= budgets[i - 1]);
    }
}

void test_transport_unknown_window_typed_default() {
    cyber::fleet::LlmCall call = make_call(0, "T0 system.");
    call.spec.context_window_tokens = 0;
    const cyber::json::Value r = transport_receipt(call);
    CHECK(jnum(r, "window_tokens") == cyber::fleet::kUnknownProviderWindowTokens);
    CHECK(jstr(r, "window_source") == "NODATA:window-unknown");
    CHECK(jnum(r, "budget_tokens") <= cyber::fleet::kUnknownProviderWindowTokens);
}

/* ------------------------------------------------------------------------- */
/* 3. Volatile-key invariance of the stable prefix SHA (with a raw control).  */
/* ------------------------------------------------------------------------- */

void test_volatile_prefix_invariance() {
    const std::string head = "T0 system: you are the cyber harness.\nMAG: control -> memory.\n";
    const std::string tail = "\nMAG crosswalk: inference -> metrology.\n";
    auto system_text = [&](uint64_t tick) {
        return head + "telemetry=" + telemetry_json(tick) + tail;
    };

    std::vector<std::string> stable;
    std::vector<std::string> raw;
    std::vector<std::string> stripped;
    for (uint64_t tick = 0; tick < 10; ++tick) {
        const cyber::fleet::LlmCall call = make_call(262'144, system_text(tick));
        const cyber::json::Value r = transport_receipt(call);
        stable.push_back(jstr(r, "stable_prefix_sha256"));
        raw.push_back(cyber::core::sha256_hex(system_text(tick)));
        stripped.push_back(cyber::control::strip_prefix_volatile(system_text(tick)));
    }
    CHECK(!stable.front().empty());
    for (std::size_t i = 1; i < stable.size(); ++i) {
        /* The PrefixCache key (and the SHA the call plan exposes) is invariant. */
        CHECK(stable[i] == stable[0]);
        CHECK(stripped[i] == stripped[0]);
        /* Non-vacuity: without the volatile strip the identity busts. */
        CHECK(raw[i] != raw[0]);
    }
    /* The stable identity is the SHA of the stripped bytes, not of the raw.
     * prefix_key_of() joins the system block with a trailing newline. */
    CHECK(stable[0] == cyber::control::stable_prefix_sha256(system_text(0) + "\n"));
    CHECK(stable[0] != raw[0]);

    /* A semantic change in the stable part DOES change the identity. */
    const cyber::fleet::LlmCall changed =
        make_call(262'144, head + "Goal: different mission\n" + tail);
    CHECK(jstr(transport_receipt(changed), "stable_prefix_sha256") != stable[0]);
}

/* ------------------------------------------------------------------------- */
/* 4. Ten ticks through ContextManager::compile_prefix -> warmth rises.      */
/* ------------------------------------------------------------------------- */

void test_ten_tick_cached_prefix_rising() {
    using cyber::control::PrefixCache;

    const fs::path dir = scratch_dir("prefix");
    PrefixCache cache;
    std::string err;
    CHECK(cache.open((dir / "stable.db").string(), err));
    cache.set_capacity(16);

    auto registry = std::make_shared<cyber::ctxm::LimitRegistry>();
    registry->set_limit("subq", "savant-wire", 4'000'000, 32'768);
    cyber::ctxm::ContextManager mgr("subq", "savant-wire", registry);
    mgr.set_prefix_cache(std::make_shared<PrefixCache>(std::move(cache)));

    const std::string head = "T0 system: you are the cyber harness.\n";
    const std::string tail = "\nMAG: inference -> metrology.\n";
    auto prefix_text = [&](uint64_t tick) {
        return head + "telemetry=" + telemetry_json(tick) + tail;
    };
    const std::string tools = "tools:declared";

    std::vector<uint64_t> cached;
    std::vector<std::string> shas;
    for (uint64_t tick = 0; tick < 10; ++tick) {
        const cyber::ctxm::CompiledPrefix r =
            mgr.compile_prefix(prefix_text(tick), tools, 4'000 + tick * 250);
        cached.push_back(r.cached_prefix_tokens);
        shas.push_back(std::string(r.stable_prefix_sha256));
        if (tick > 0) {
            CHECK(r.hit);
            CHECK(std::string_view(r.reason) == "hit");
        }
    }
    CHECK(cached.front() == 0); /* tick 0 is cold */
    uint64_t previous = 0;
    for (std::size_t i = 0; i < cached.size(); ++i) {
        CHECK(cached[i] >= previous); /* never goes backwards */
        previous = cached[i];
        if (i > 0) CHECK(cached[i] == cached[1]); /* one warm identity */
    }
    CHECK(cached[1] > cached[0]); /* it really rose from the cold 0 */
    CHECK(mgr.prefix_cache()->size() == 1); /* one entry for ten telemetry ticks */
    for (std::size_t i = 1; i < shas.size(); ++i) CHECK(shas[i] == shas[0]);
}

/* ------------------------------------------------------------------------- */
/* 5. Tokenizer evidence: exact when a vocabulary is available, else NODATA. */
/* ------------------------------------------------------------------------- */

void test_tokenizer_evidence() {
    ::unsetenv("CYBER_TOKENIZER_VOCAB");
    const cyber::fleet::LlmCall call = make_call(262'144, "hello world: 42 tokens");
    const cyber::json::Value before = transport_receipt(call);
    CHECK(jstr(before, "tokenizer") == "NODATA:tokenizer-unavailable");
    CHECK(jnum(before, "tokens_before") > 0); /* an estimate exists, labelled */

    const fs::path dir = scratch_dir("vocab");
    const fs::path vocab = dir / "vocab.txt";
    {
        std::FILE* f = std::fopen(vocab.string().c_str(), "wb");
        CHECK(f != nullptr);
        if (f != nullptr) {
            std::fputs("hello\nworld\ntokens\n", f);
            std::fclose(f);
        }
    }
    ::setenv("CYBER_TOKENIZER_VOCAB", vocab.string().c_str(), 1);
    const cyber::json::Value after = transport_receipt(call);
    ::unsetenv("CYBER_TOKENIZER_VOCAB");
    CHECK(jstr(after, "tokenizer") == "MODEL:bpe");
    CHECK(jnum(after, "tokens_before") > 0);
}

} // namespace

int main() {
    test_partitions_monotone();
    test_transport_receipt_windows();
    test_transport_unknown_window_typed_default();
    test_volatile_prefix_invariance();
    test_ten_tick_cached_prefix_rising();
    test_tokenizer_evidence();

    if (g_fail != 0) {
        std::cerr << g_fail << " CHECK(s) FAILED\n";
        return 1;
    }
    std::cout << "ALL DYNAMIC CONTEXT WIRING TESTS PASSED\n";
    return 0;
}
