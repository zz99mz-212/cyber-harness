/*
 * Standalone tests for cyber::tune (per-(provider, model) AIMD dialing).
 *
 * Build (no build-file edits; compile the new TU into the test binary and link
 * the existing library):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_model_tuning.cpp \
 *       src/control/model_tuning.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/tune_test && /tmp/opencode/tune_test
 */

#include "cyber/model_tuning.hpp"

#include "cyber/tunables.hpp"

#include "scratch_root.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

using namespace cyber::tune;

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);         \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

constexpr uint64_t kT0 = 1'000'000'000ULL; /* 1s */

ModelOutcome ok_outcome(const char* provider, const char* model, uint64_t ts,
                        double latency_ms = 100.0, double tokens_out = 1.0) {
    ModelOutcome o;
    o.provider = provider;
    o.model = model;
    o.ok = true;
    o.latency_ms = latency_ms;
    o.tokens_out = tokens_out;
    o.tokens_in = 10.0;
    o.ts_ns = ts;
    return o;
}

ModelOutcome fail_outcome(const char* provider, const char* model, uint64_t ts,
                          bool timeout, bool rate_limited) {
    ModelOutcome o;
    o.provider = provider;
    o.model = model;
    o.ok = false;
    o.timeout = timeout;
    o.rate_limited = rate_limited;
    o.ts_ns = ts;
    return o;
}

uint32_t concurrency_of(const ModelTuner& t, const char* provider,
                        const char* model) {
    const auto s = t.state(provider, model);
    return s.has_value() ? s->concurrency_limit : 0;
}

void declare_tunable(TunableRegistry& reg, const char* name, double value,
                     double lo, double hi) {
    Tunable t;
    t.name          = name;
    t.group         = "model_tuner";
    t.unit          = "count";
    t.description   = "test knob";
    t.value         = value;
    t.default_value = value;
    t.min_value     = lo;
    t.max_value     = hi;
    std::string err;
    CHECK(reg.declare(t, &err));
}

/* ------------------------------------------------------------------ */

void test_aimd_convergence() {
    ModelTuner t;
    t.set_now_ns(kT0);

    /* Additive increase: 5 fast successes take 1 -> 6. */
    for (int i = 0; i < 5; ++i) {
        t.observe(ok_outcome("subq", "savant", kT0 + static_cast<uint64_t>(i)));
    }
    CHECK(concurrency_of(t, "subq", "savant") == 6);

    /* Multiplicative decrease on a timeout: 6 -> 3. */
    t.observe(fail_outcome("subq", "savant", kT0 + 10, true, false));
    CHECK(concurrency_of(t, "subq", "savant") == 3);

    /* Climb again: 3 + 2 = 5, then a 429 halves to 2. */
    t.observe(ok_outcome("subq", "savant", kT0 + 11));
    t.observe(ok_outcome("subq", "savant", kT0 + 12));
    CHECK(concurrency_of(t, "subq", "savant") == 5);
    t.observe(fail_outcome("subq", "savant", kT0 + 13, false, true));
    CHECK(concurrency_of(t, "subq", "savant") == 2);

    /* Slow but successful calls do not add concurrency. */
    t.observe(ok_outcome("subq", "savant", kT0 + 14, 9000.0));
    CHECK(concurrency_of(t, "subq", "savant") == 2);

    /* Floor: repeated failures never go below 1. */
    for (int i = 0; i < 20; ++i) {
        t.observe(fail_outcome("subq", "savant",
                               kT0 + 100 + static_cast<uint64_t>(i), true, false));
    }
    CHECK(concurrency_of(t, "subq", "savant") == 1);

    const auto s = t.state("subq", "savant");
    CHECK(s.has_value());
    CHECK(s->observations == 30);
    CHECK(s->successes == 8);
    CHECK(s->errors == 22);
    CHECK(s->timeouts == 21);
    CHECK(s->rate_limited == 1);
    CHECK(s->success_rate > 0.0 && s->success_rate < 1.0);
    CHECK(s->error_rate > 0.0 && s->error_rate < 1.0);
}

void test_cooldown_blocks_then_expires() {
    ModelTuner t;
    t.set_now_ns(kT0);

    t.observe(ok_outcome("subq", "savant", kT0));
    t.observe(fail_outcome("subq", "savant", kT0, true, false));

    const auto s = t.state("subq", "savant");
    CHECK(s.has_value());
    const uint64_t until = s->cooldown_until_ns;
    CHECK(until == kT0 + kCooldownMs * 1'000'000ULL);

    CHECK(!t.admit("subq", "savant", false));

    t.set_now_ns(until - 1);
    CHECK(!t.admit("subq", "savant", false));

    const Recommendation cooling = t.recommend("subq", "savant", false);
    CHECK(cooling.nodata == kCooldownRefusal);
    CHECK(cooling.concurrency >= kMinConcurrency); /* dial is still reported */
    CHECK(cooling.reason == "cooldown-active");

    t.set_now_ns(until);
    CHECK(t.admit("subq", "savant", false));
    t.release("subq", "savant");

    const Recommendation expired = t.recommend("subq", "savant", false);
    CHECK(expired.nodata.empty());
    CHECK(expired.concurrency >= kMinConcurrency);
}

void test_truncation_raises_max_tokens_with_cap() {
    ModelTuner t;
    t.set_now_ns(kT0);

    ModelOutcome o = ok_outcome("subq", "savant", kT0);
    o.truncated = true;

    CHECK(t.recommend("subq", "savant", false).max_tokens == kDefaultMaxTokens);
    t.observe(o);
    CHECK(t.recommend("subq", "savant", false).max_tokens == kDefaultMaxTokens * 2);

    for (int i = 0; i < 20; ++i) {
        o.ts_ns = kT0 + static_cast<uint64_t>(i + 1);
        t.observe(o);
    }
    CHECK(t.recommend("subq", "savant", false).max_tokens == kMaxMaxTokens);
    CHECK(t.state("subq", "savant")->truncated == 21);
}

void test_batch_and_context() {
    ModelTuner t;
    t.set_now_ns(kT0);

    /* 5000 tok/s is above kBatchRaiseTokensPerS: batch grows. */
    t.observe(ok_outcome("subq", "savant", kT0, 100.0, 500.0));
    CHECK(t.recommend("subq", "savant", false).batch_size == 2);

    ModelOutcome o = ok_outcome("subq", "savant", kT0 + 1);
    o.context_tokens = 9000;
    o.context_budget = 10000;
    t.observe(o);

    const auto s = t.state("subq", "savant");
    CHECK(s.has_value());
    CHECK(s->context_tokens_high_water == 9000);
    CHECK(s->context_fraction > 0.89 && s->context_fraction < 0.91);

    /* A smaller context does not lower the high-water mark. */
    ModelOutcome small = ok_outcome("subq", "savant", kT0 + 2);
    small.context_tokens = 100;
    small.context_budget = 10000;
    t.observe(small);
    CHECK(t.state("subq", "savant")->context_tokens_high_water == 9000);
    CHECK(t.recommend("subq", "savant", false).context_tokens == 9000);
}

void test_quiet_hours_matrix() {
    ModelTuner t;
    t.set_now_ns(kT0);

    /* Observe both so the only refusal is quiet hours, not no-observations. */
    t.observe(ok_outcome("lmstudio", "lfm2.5", kT0));
    t.observe(ok_outcome("subq", "savant", kT0));

    const Recommendation local_quiet = t.recommend("lmstudio", "lfm2.5", true);
    CHECK(local_quiet.concurrency == 0);
    CHECK(local_quiet.nodata == kLocalQuietHoursRefusal);
    CHECK(local_quiet.reason == "quiet-hours-local-model");

    const Recommendation local_awake = t.recommend("lmstudio", "lfm2.5", false);
    CHECK(local_awake.concurrency >= kMinConcurrency);
    CHECK(local_awake.nodata.empty());

    const Recommendation subq_quiet = t.recommend("subq", "savant", true);
    CHECK(subq_quiet.concurrency >= kMinConcurrency);
    CHECK(subq_quiet.nodata.empty());

    const Recommendation subq_awake = t.recommend("subq", "savant", false);
    CHECK(subq_awake.concurrency >= kMinConcurrency);
    CHECK(subq_awake.nodata.empty());

    /* Admission follows the same rule. */
    CHECK(!t.admit("lmstudio", "lfm2.5", true));
    CHECK(t.admit("subq", "savant", true));
    t.release("subq", "savant");
    CHECK(t.admit("lmstudio", "lfm2.5", false));
    t.release("lmstudio", "lfm2.5");

    /* Classification is case-insensitive and cloud is never local. */
    CHECK(is_local_provider("lmstudio"));
    CHECK(is_local_provider("LMStudio"));
    CHECK(is_local_provider("ollama"));
    CHECK(!is_local_provider("subq"));
    CHECK(!is_local_provider("SUbQ"));
}

void test_threaded_admission() {
    ModelTuner t;
    t.set_now_ns(kT0);

    /* 3 successes: limit 1 -> 4. */
    for (int i = 0; i < 3; ++i) {
        t.observe(ok_outcome("subq", "savant", kT0 + static_cast<uint64_t>(i)));
    }
    const uint32_t limit = concurrency_of(t, "subq", "savant");
    CHECK(limit == 4);

    std::atomic<int> active{0};
    std::atomic<int> max_seen{0};
    std::atomic<int> admitted{0};

    constexpr int kThreads = 8;
    constexpr int kIters = 40;
    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&] {
            for (int j = 0; j < kIters; ++j) {
                if (!t.admit("subq", "savant", false)) {
                    std::this_thread::yield();
                    continue;
                }
                admitted.fetch_add(1);
                const int cur = active.fetch_add(1) + 1;
                int prev = max_seen.load();
                while (cur > prev &&
                       !max_seen.compare_exchange_weak(prev, cur)) {
                }
                std::this_thread::sleep_for(std::chrono::microseconds(500));
                active.fetch_sub(1);
                t.release("subq", "savant");
            }
        });
    }
    for (auto& th : threads) th.join();

    std::printf("threaded admission: limit=%u measured_max=%d admitted=%d\n",
                limit, max_seen.load(), admitted.load());
    CHECK(admitted.load() > 0);
    CHECK(max_seen.load() <= static_cast<int>(limit));
    CHECK(max_seen.load() == static_cast<int>(limit));
}

std::vector<ModelOutcome> outcome_stream() {
    std::vector<ModelOutcome> v;
    uint64_t ts = kT0;
    for (int i = 0; i < 4; ++i) v.push_back(ok_outcome("subq", "savant", ts++));
    v.push_back(fail_outcome("subq", "savant", ts++, true, false));
    for (int i = 0; i < 2; ++i) v.push_back(ok_outcome("subq", "savant", ts++));
    v.push_back(fail_outcome("subq", "savant", ts++, false, true));
    for (int i = 0; i < 3; ++i) v.push_back(ok_outcome("subq", "savant", ts++));
    v.push_back(fail_outcome("subq", "savant", ts++, true, false));
    v.push_back(fail_outcome("subq", "savant", ts++, true, false));
    v.push_back(ok_outcome("subq", "savant", ts++));
    v.push_back(ok_outcome("lmstudio", "lfm2.5", ts++, 300.0, 50.0));
    v.push_back(fail_outcome("lmstudio", "lfm2.5", ts++, false, true));
    return v;
}

void test_determinism() {
    const auto stream = outcome_stream();

    ModelTuner a;
    ModelTuner b;
    a.set_now_ns(kT0);
    b.set_now_ns(kT0);
    for (const auto& o : stream) a.observe(o);
    for (const auto& o : stream) b.observe(o);

    CHECK(a.to_json() == b.to_json());
    CHECK(a.recommend("subq", "savant", false).concurrency ==
          b.recommend("subq", "savant", false).concurrency);

    /* Canonical: models sorted by (provider, model). */
    const std::string json = a.to_json();
    CHECK(json.rfind("{\"version\":1,\"models\":[", 0) == 0);
    CHECK(json.find("\"provider\":\"lmstudio\"") <
          json.find("\"provider\":\"subq\""));
}

void test_no_zero_without_refusal() {
    ModelTuner t;
    t.set_now_ns(kT0);

    /* Unobserved: default dial with typed absence, never zero. */
    const Recommendation fresh = t.recommend("subq", "savant", false);
    CHECK(fresh.concurrency >= kMinConcurrency);
    CHECK(fresh.nodata == kNoObservations);

    for (int i = 0; i < 100; ++i) {
        t.observe(fail_outcome("subq", "savant",
                               kT0 + static_cast<uint64_t>(i), true, false));
    }
    CHECK(concurrency_of(t, "subq", "savant") == kMinConcurrency);

    /* After cooldown expires, no refusal and positive concurrency. */
    t.set_now_ns(kT0 + 100ULL * kCooldownMs * 1'000'000ULL + kCooldownMs * 1'000'000ULL);
    const Recommendation r = t.recommend("subq", "savant", false);
    CHECK(r.concurrency >= kMinConcurrency);
    CHECK(r.nodata.empty());

    /* The one zero is the typed quiet-hours refusal. */
    t.observe(ok_outcome("lmstudio", "lfm2.5", kT0));
    const Recommendation q = t.recommend("lmstudio", "lfm2.5", true);
    CHECK(q.concurrency == 0);
    CHECK(!q.nodata.empty());
}

void test_save_load_roundtrip() {
    ModelTuner t;
    t.set_now_ns(kT0);
    for (const auto& o : outcome_stream()) t.observe(o);

    const std::string path = kScratch + "/tune_state.json";
    std::string err;
    CHECK(t.save(path, &err));
    CHECK(err.empty());

    ModelTuner loaded;
    CHECK(loaded.load(path, &err));
    CHECK(err.empty());
    CHECK(loaded.to_json() == t.to_json());

    /* A saved/loaded tuner keeps dialing identically. */
    const Recommendation before = t.recommend("subq", "savant", false);
    const Recommendation after = loaded.recommend("subq", "savant", false);
    CHECK(before.concurrency == after.concurrency);
    CHECK(before.batch_size == after.batch_size);
    CHECK(before.max_tokens == after.max_tokens);
    CHECK(before.context_tokens == after.context_tokens);

    /* Malformed input is refused and leaves the state untouched. */
    const std::string good = loaded.to_json();
    CHECK(!loaded.from_json("{not json", &err));
    CHECK(!err.empty());
    CHECK(loaded.to_json() == good);

    CHECK(!loaded.load(kScratch + "/does-not-exist.json", &err));
    CHECK(!err.empty());
}

/* Bounds declared through the tunables registry govern every dial. */
void test_bounds_from_tunables() {
    ModelTuner t;
    t.set_now_ns(kT0);

    TunableRegistry reg;
    declare_tunable(reg, "model_tuner.concurrency.min", 1.0, 0.0, 100.0);
    declare_tunable(reg, "model_tuner.concurrency.max", 4.0, 0.0, 100.0);
    declare_tunable(reg, "model_tuner.concurrency.floor", 2.0, 0.0, 100.0);
    declare_tunable(reg, "model_tuner.batch_size.min", 1.0, 0.0, 100.0);
    declare_tunable(reg, "model_tuner.batch_size.max", 3.0, 0.0, 100.0);
    declare_tunable(reg, "model_tuner.max_tokens.min", 512.0, 0.0, 100000.0);
    declare_tunable(reg, "model_tuner.max_tokens.max", 1024.0, 0.0, 100000.0);
    declare_tunable(reg, "model_tuner.max_tokens.floor", 768.0, 0.0, 100000.0);

    std::string err;
    CHECK(t.apply_tunable_bounds(reg, &err) == 3);
    CHECK(err.empty());

    /* Fast successes push every dial up, but never past the declared max. */
    for (int i = 0; i < 50; ++i) {
        t.observe(ok_outcome("subq", "savant", kT0 + static_cast<uint64_t>(i),
                             10.0, 5000.0));
    }
    auto s = t.state("subq", "savant");
    CHECK(s.has_value());
    CHECK(s->concurrency_limit <= 4);
    CHECK(s->concurrency_limit >= 2);
    CHECK(s->batch_size <= 3);
    CHECK(s->max_tokens >= 768);
    CHECK(s->max_tokens <= 1024);

    /* Failures halve the dial but the floor is absolute. */
    for (int i = 0; i < 50; ++i) {
        t.observe(fail_outcome("subq", "savant",
                               kT0 + 100 + static_cast<uint64_t>(i), true, false));
    }
    s = t.state("subq", "savant");
    CHECK(s->concurrency_limit == 2);

    /* Truncation doubles max_tokens but the max holds. */
    ModelOutcome trunc = ok_outcome("subq", "savant", kT0 + 1000);
    trunc.truncated = true;
    for (int i = 0; i < 5; ++i) {
        trunc.ts_ns = kT0 + 1000 + static_cast<uint64_t>(i);
        t.observe(trunc);
    }
    CHECK(t.recommend("subq", "savant", false).max_tokens == 1024);
}

/* A proposal is clamped into [max(min, floor), max]; the floor always wins. */
void test_floor_never_proposed() {
    ModelTuner t;
    std::string err;
    CHECK(t.set_knob_bounds("concurrency", 1.0, 8.0, 5.0, &err));
    CHECK(err.empty());
    CHECK(t.clamp_proposal("concurrency", 0.0) == 5.0);
    CHECK(t.clamp_proposal("concurrency", 3.9) == 5.0);
    CHECK(t.clamp_proposal("concurrency", 6.0) == 6.0);
    CHECK(t.clamp_proposal("concurrency", 100.0) == 8.0);

    /* Invalid bounds are refused and leave the previous ones intact. */
    CHECK(!t.set_knob_bounds("concurrency", 1.0, 4.0, 5.0, &err));
    CHECK(!err.empty());
    CHECK(t.knob_bounds("concurrency").floor == 5.0);
    CHECK(!t.set_knob_bounds("no-such-knob", 0.0, 1.0, 0.0, &err));
}

/* Every outcome lands in the ledger with its token breakdown; cached tokens
 * stay a separate field and are never folded into prompt tokens. */
void test_outcome_ledger_tokens() {
    ModelTuner t;
    t.set_now_ns(kT0);

    const std::string path = kScratch + "/tune_outcome_ledger.jsonl";
    std::error_code ec;
    std::filesystem::remove(path, ec);

    std::string err;
    CHECK(t.set_outcome_ledger(path, &err));
    CHECK(err.empty());

    ModelOutcome o = ok_outcome("subq", "savant", kT0);
    o.tokens_in     = 10.0;
    o.tokens_out    = 4.0;
    o.tokens_cached = 6.0;
    t.observe(o);

    const std::string ledger = t.outcome_ledger();
    CHECK(ledger.find("\"prompt_tokens\":10") != std::string::npos);
    CHECK(ledger.find("\"completion_tokens\":4") != std::string::npos);
    CHECK(ledger.find("\"cached_tokens\":6") != std::string::npos);
    /* Not subtracted (4) and not added (16): cached is its own field. */
    CHECK(ledger.find("\"prompt_tokens\":4") == std::string::npos);
    CHECK(ledger.find("\"prompt_tokens\":16") == std::string::npos);

    std::ifstream in(path);
    const std::string persisted{std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>()};
    CHECK(persisted == ledger);

    /* Every recorded outcome appends exactly one row. */
    t.observe(ok_outcome("subq", "savant", kT0 + 1));
    std::size_t rows = 0;
    for (const char c : t.outcome_ledger()) rows += (c == '\n') ? 1 : 0;
    CHECK(rows == 2);
    CHECK(t.outcome_ledger_error().empty());
}

RuntimeHardwareSnapshot make_8gb_hw() {
    RuntimeHardwareSnapshot hw;
    constexpr uint64_t k8GiB = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.vram_total_bytes = k8GiB;
    hw.vram_free_bytes = k8GiB;
    hw.ram_total_bytes = 32ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.ram_available_bytes = 24ULL * 1024ULL * 1024ULL * 1024ULL;
    hw.cpu_threads = 16;
    hw.vram_detected = true;
    hw.gpu_device_path = "/sys/class/drm/card1/device";
    return hw;
}

void test_runtime_tuner_workloads_and_models() {
    const RuntimeHardwareSnapshot hw = make_8gb_hw();

    /* Small 1.25 GB lfm2 on 8 GiB VRAM scales all the way up to 131072
     * (full 128K native) with no artificial 64K cap and full GPU offload. */
    RuntimeModelDescriptor lfm2;
    lfm2.model_id = "lfm2.5-1.2b-instruct";
    lfm2.arch = "lfm2";
    lfm2.weights_bytes = 1'250'000'000ULL;
    lfm2.max_context_length = 131072;
    lfm2.is_thinking = false;

    const RuntimeLoadProfile lfm_long =
        solve_runtime_load_profile(hw, lfm2, RuntimeWorkloadClass::LongContext);
    const RuntimeLoadProfile lfm_batch =
        solve_runtime_load_profile(hw, lfm2, RuntimeWorkloadClass::BatchParallel);

    CHECK(lfm_long.context_length == 131072);
    CHECK(lfm_long.max_parallel == 1);
    CHECK(lfm_long.gpu_offload_ratio == 1.0);
    CHECK(lfm_long.lms_load_args.find("--gpu max") != std::string::npos);
    CHECK(lfm_long.lms_load_args.find("--context-length 131072") != std::string::npos);
    CHECK(lfm_long.llama_server_args.find("-ngl 99") != std::string::npos);
    CHECK(lfm_long.llama_server_args.find("--cache-type-k q8_0") != std::string::npos);
    CHECK(lfm_long.max_tokens == 8192);
    CHECK(lfm_long.max_tokens <= lfm_long.context_length / 2);
    CHECK(lfm_long.n_batch == 1024);
    CHECK(lfm_long.n_ubatch == 512);
    CHECK(lfm_long.n_threads == 4);
    CHECK(lfm_long.n_threads_batch == 8);
    CHECK(lfm_long.kv_unified);
    CHECK(lfm_long.continuous_batching);
    CHECK(lfm_long.llama_server_args.find("--kv-unified") != std::string::npos);
    CHECK(lfm_long.llama_server_args.find(" -cb ") != std::string::npos);
    CHECK(lfm_long.llama_server_args.find("-t 4 -tb 8") != std::string::npos);
    CHECK(lfm_long.nodata.empty());

    /* With 1M declared window on 8 GiB VRAM, scales to highest power-of-2
     * fitting in real usable VRAM (262144 for lfm2 q8_0: 4 GiB KV + 1.25 GB). */
    RuntimeModelDescriptor lfm2_1m = lfm2;
    lfm2_1m.max_context_length = 1048576;
    const RuntimeLoadProfile lfm_1m_long =
        solve_runtime_load_profile(hw, lfm2_1m, RuntimeWorkloadClass::LongContext);
    CHECK(lfm_1m_long.context_length == 262144);
    CHECK(lfm_1m_long.weights_bytes + lfm_1m_long.estimated_kv_bytes <=
          lfm_1m_long.usable_vram_bytes);
    CHECK(lfm_1m_long.gpu_offload_ratio == 1.0);

    /* Differential sensitivity: LongContext favors higher ctx & lower parallel
     * than BatchParallel on the same model and hardware. */
    CHECK(lfm_batch.max_parallel > lfm_long.max_parallel);
    CHECK(lfm_batch.max_parallel >= 2 && lfm_batch.max_parallel <= 8);
    CHECK(lfm_long.context_length > lfm_batch.context_length);
    CHECK(lfm_batch.receipt_sha256 != lfm_long.receipt_sha256);

    /* Larger 6.33 GB gemma4 on 8 GiB VRAM respects 12% headroom & thinking tokens. */
    RuntimeModelDescriptor gemma4;
    gemma4.model_id = "google/gemma-4-e4b";
    gemma4.arch = "gemma4";
    gemma4.weights_bytes = 6'330'000'000ULL;
    gemma4.max_context_length = 131072;
    gemma4.is_thinking = false; /* auto-detected from arch/model_id */

    const RuntimeLoadProfile g4_chat =
        solve_runtime_load_profile(hw, gemma4, RuntimeWorkloadClass::ChatFast);
    const RuntimeLoadProfile g4_reason =
        solve_runtime_load_profile(hw, gemma4, RuntimeWorkloadClass::ReasoningDeep);
    const RuntimeLoadProfile g4_long =
        solve_runtime_load_profile(hw, gemma4, RuntimeWorkloadClass::LongContext);
    const RuntimeLoadProfile g4_batch =
        solve_runtime_load_profile(hw, gemma4, RuntimeWorkloadClass::BatchParallel);

    CHECK(g4_chat.weights_bytes + g4_chat.estimated_kv_bytes <= g4_chat.usable_vram_bytes);
    CHECK(g4_chat.usable_vram_bytes < hw.vram_free_bytes);
    CHECK(g4_chat.max_tokens >= 4096);
    CHECK(g4_chat.max_tokens <= g4_chat.context_length / 2);
    CHECK(g4_reason.max_tokens >= 4096);
    CHECK(g4_reason.max_tokens <= g4_reason.context_length / 2);
    CHECK(g4_long.context_length > g4_batch.context_length);
    CHECK(g4_batch.max_parallel > g4_long.max_parallel);

    /* Giant model exceeds 88% free VRAM -> partial offload ratio < 1.0. */
    RuntimeModelDescriptor giant;
    giant.model_id = "huge-32b";
    giant.arch = "qwen35";
    giant.weights_bytes = 20'000'000'000ULL;
    giant.max_context_length = 65536;
    const RuntimeLoadProfile giant_p =
        solve_runtime_load_profile(hw, giant, RuntimeWorkloadClass::ChatFast);
    CHECK(giant_p.gpu_offload_ratio >= 0.0 && giant_p.gpu_offload_ratio < 1.0);
    CHECK(giant_p.lms_load_args.find("--gpu max") == std::string::npos);
    CHECK(giant_p.max_parallel == 1);
    CHECK(giant_p.context_length <= 8192);

    /* KV bytes/token scales by architecture and cache type. */
    CHECK(estimate_kv_bytes_per_token("lfm2", "f16") == 32ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("lfm2", "q8_0") == 16ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("nemotron_h", "f16") == 24ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("gemma4", "q8_0") == 40ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("unknown_arch", "q4_k_m") == 64ULL * 1024ULL);
}

void test_runtime_tuner_kv_guard_and_adaptation() {
    const RuntimeHardwareSnapshot hw = make_8gb_hw();
    RuntimeModelDescriptor model;
    model.model_id = "lfm2.5-1.2b";
    model.arch = "lfm2";
    model.weights_bytes = 1'250'000'000ULL;
    model.max_context_length = 65536;

    /* Plan 36 KV-cache divergence guard: refuse q4_k_m (case-insensitive). */
    const RuntimeLoadProfile guarded =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast, "Q4_K_M");
    CHECK(guarded.kv_cache_type == "q8_0");
    CHECK(guarded.kv_q4km_blocked);
    CHECK(guarded.rationale.find("Q4_K_M") != std::string::npos);
    CHECK(guarded.llama_server_args.find("q4_k_m") == std::string::npos);
    CHECK(guarded.llama_server_args.find("Q4_K_M") == std::string::npos);

    /* Truncation doubles max_tokens up to context_length / 2 (no artificial cap). */
    RuntimeTelemetryFeedback trunc_fb;
    trunc_fb.truncated = true;
    const RuntimeLoadProfile after_trunc = adapt_runtime_profile(guarded, trunc_fb, hw);
    CHECK(after_trunc.max_tokens == guarded.max_tokens * 2);
    CHECK(after_trunc.max_tokens <= after_trunc.context_length / 2);
    CHECK(after_trunc.receipt_sha256 != guarded.receipt_sha256);

    /* Large 262K window allows doubling past kMaxMaxTokens (65536) up to 131072. */
    RuntimeModelDescriptor model_262k = model;
    model_262k.max_context_length = 262144;
    RuntimeLoadProfile large_trunc =
        solve_runtime_load_profile(hw, model_262k, RuntimeWorkloadClass::LongContext);
    CHECK(large_trunc.context_length == 262144);
    for (int i = 0; i < 6; ++i) {
        large_trunc = adapt_runtime_profile(large_trunc, trunc_fb, hw);
    }
    CHECK(large_trunc.max_tokens == 131072);

    /* OOM cascade: first halves parallel -> then halves ctx -> then lowers offload ratio. */
    RuntimeLoadProfile cur =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::BatchParallel);
    CHECK(cur.max_parallel >= 2);
    const uint32_t init_parallel = cur.max_parallel;
    RuntimeTelemetryFeedback oom_fb;
    oom_fb.ok = false;
    oom_fb.oom = true;

    cur = adapt_runtime_profile(cur, oom_fb, hw);
    CHECK(cur.max_parallel == init_parallel / 2);
    CHECK(cur.n_batch == 512);
    CHECK(cur.n_ubatch == 256);

    while (cur.max_parallel > 1) {
        cur = adapt_runtime_profile(cur, oom_fb, hw);
    }
    const uint32_t ctx_before = cur.context_length;
    CHECK(ctx_before > 4096);
    cur = adapt_runtime_profile(cur, oom_fb, hw);
    CHECK(cur.context_length == ctx_before / 2);

    while (cur.context_length > 4096) {
        cur = adapt_runtime_profile(cur, oom_fb, hw);
    }
    const double ratio_before = cur.gpu_offload_ratio;
    cur = adapt_runtime_profile(cur, oom_fb, hw);
    CHECK(cur.gpu_offload_ratio < ratio_before);
    CHECK(cur.gpu_offload_ratio >= 0.0);

    /* Healthy feedback with ample VRAM steps up parallel for non-LongContext. */
    RuntimeLoadProfile step_in = cur;
    step_in.workload = RuntimeWorkloadClass::ChatFast;
    step_in.max_parallel = 2;
    step_in.n_batch = 512;
    step_in.n_ubatch = 256;
    RuntimeTelemetryFeedback healthy_fb;
    healthy_fb.ok = true;
    healthy_fb.latency_ms = 250.0;
    healthy_fb.vram_used_bytes = hw.vram_total_bytes / 2;
    const RuntimeLoadProfile stepped = adapt_runtime_profile(step_in, healthy_fb, hw);
    CHECK(stepped.max_parallel == 3);
    CHECK(stepped.n_batch == 1024);
    CHECK(stepped.n_ubatch == 512);
    CHECK(stepped.receipt_sha256 != step_in.receipt_sha256);

    /* Determinism & tamper sensitivity of receipt_sha256 + canonical JSON. */
    const RuntimeLoadProfile a =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast, "q8_0");
    const RuntimeLoadProfile b =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast, "q8_0");
    CHECK(a.receipt_sha256.size() == 64);
    CHECK(a.receipt_sha256 == b.receipt_sha256);
    CHECK(serialize_runtime_profile_json(a) == serialize_runtime_profile_json(b));

    RuntimeModelDescriptor model_changed = model;
    model_changed.weights_bytes += 1;
    const RuntimeLoadProfile c =
        solve_runtime_load_profile(hw, model_changed, RuntimeWorkloadClass::ChatFast, "q8_0");
    CHECK(c.receipt_sha256 != a.receipt_sha256);

    /* Live probe returns consistent bounds. */
    const RuntimeHardwareSnapshot live = probe_local_hardware();
    CHECK(live.cpu_threads >= 1);
    if (live.vram_detected) {
        CHECK(live.vram_total_bytes > 0);
        CHECK(live.vram_free_bytes <= live.vram_total_bytes);
        CHECK(live.nodata.empty());
    } else {
        CHECK(live.nodata == "NODATA:gpu-sysfs-unavailable");
    }
}

void test_runtime_tuner_flash_attn_and_arch_matrix() {
    const RuntimeHardwareSnapshot hw = make_8gb_hw();

    /* Flash-Attention ON vs OFF strictly reduces KV bytes/tok on every arch. */
    const char* arches[] = {"lfm2", "gemma3", "gemma4", "qwen35", "nemotron_h", "unknown_arch"};
    for (const char* arch : arches) {
        const uint64_t q8_fa_on  = estimate_kv_bytes_per_token(arch, "q8_0", true);
        const uint64_t q8_fa_off = estimate_kv_bytes_per_token(arch, "q8_0", false);
        const uint64_t f16_fa_on  = estimate_kv_bytes_per_token(arch, "f16", true);
        const uint64_t f16_fa_off = estimate_kv_bytes_per_token(arch, "f16", false);
        CHECK(q8_fa_off > q8_fa_on);
        CHECK(f16_fa_off > f16_fa_on);
        CHECK(f16_fa_on == q8_fa_on * 2ULL);
    }
    CHECK(estimate_kv_bytes_per_token("qwen35", "f16", true) == 112ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("qwen35", "q8_0", true) == 56ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("gemma3", "f16", true) == 96ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("gemma3", "q8_0", true) == 48ULL * 1024ULL);
    CHECK(estimate_kv_bytes_per_token("nemotron_h", "q8_0", true) == 12ULL * 1024ULL);

    /* Differential: flipping flash_attn_enabled ON -> OFF shrinks max sustainable ctx. */
    RuntimeModelDescriptor lfm2_1m;
    lfm2_1m.model_id = "lfm2.5-1.2b-instruct";
    lfm2_1m.arch = "lfm2";
    lfm2_1m.weights_bytes = 1'250'000'000ULL;
    lfm2_1m.max_context_length = 1048576;

    const RuntimeLoadProfile fa_on = solve_runtime_load_profile(
        hw, lfm2_1m, RuntimeWorkloadClass::LongContext, "q8_0", true, "Vulkan0");
    const RuntimeLoadProfile fa_off = solve_runtime_load_profile(
        hw, lfm2_1m, RuntimeWorkloadClass::LongContext, "q8_0", false, "Vulkan0");
    CHECK(fa_on.flash_attn_enabled);
    CHECK(!fa_off.flash_attn_enabled);
    CHECK(fa_on.context_length == 262144);
    CHECK(fa_off.context_length < fa_on.context_length);
    CHECK(fa_on.llama_server_args.find("-fa on --device Vulkan0 -ngl 99") != std::string::npos);
    CHECK(fa_on.llama_server_args.find("--cache-type-k q8_0 --cache-type-v q8_0") != std::string::npos);
    CHECK(fa_off.llama_server_args.find("-fa off --device Vulkan0 -ngl 99") != std::string::npos);
    CHECK(fa_on.receipt_sha256 != fa_off.receipt_sha256);

    const std::string json_on = serialize_runtime_profile_json(fa_on);
    CHECK(json_on.find("\"flash_attn_enabled\":true") != std::string::npos);
    CHECK(json_on.find("\"vulkan_device\":\"Vulkan0\"") != std::string::npos);
    CHECK(json_on.find("\"kv_q4km_blocked\":true") != std::string::npos);
    CHECK(json_on.find("\"receipt_sha256\":\"") != std::string::npos);

    /* Small 2 GiB VRAM card enforces >= 512 MiB headroom (stricter than 88%). */
    RuntimeHardwareSnapshot small_hw = hw;
    small_hw.vram_total_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    small_hw.vram_free_bytes  = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    const RuntimeLoadProfile small_p =
        solve_runtime_load_profile(small_hw, lfm2_1m, RuntimeWorkloadClass::ChatFast, "Q4_K_M");
    CHECK(small_hw.vram_free_bytes - small_p.usable_vram_bytes >= kMinVramHeadroomBytes);
    CHECK(small_p.kv_cache_type == "q8_0");
    CHECK(small_p.llama_server_args.find("q4_k_m") == std::string::npos);

    /* VRAM pressure (< 512 MiB free) triggers relief cascade even when fb.ok == true. */
    RuntimeHardwareSnapshot low_vram = hw;
    low_vram.vram_free_bytes = 256ULL * 1024ULL * 1024ULL;
    RuntimeLoadProfile bp =
        solve_runtime_load_profile(hw, lfm2_1m, RuntimeWorkloadClass::BatchParallel);
    CHECK(bp.max_parallel >= 2);
    const uint32_t bp_parallel_before = bp.max_parallel;
    RuntimeTelemetryFeedback ok_fb;
    ok_fb.ok = true;
    ok_fb.latency_ms = 200.0;
    const RuntimeLoadProfile pressured = adapt_runtime_profile(bp, ok_fb, low_vram);
    CHECK(pressured.max_parallel == bp_parallel_before / 2);
    CHECK(pressured.rationale.find("vram_pressure->") != std::string::npos);

    /* Rate-limited feedback halves max_parallel. */
    RuntimeTelemetryFeedback rl_fb;
    rl_fb.ok = false;
    rl_fb.rate_limited = true;
    const RuntimeLoadProfile after_rl = adapt_runtime_profile(bp, rl_fb, hw);
    CHECK(after_rl.max_parallel == bp_parallel_before / 2);
    CHECK(after_rl.rationale.find("rate_limited->") != std::string::npos);
}

void test_runtime_tuner_kv_compression_mode_and_live_telemetry() {
    const RuntimeHardwareSnapshot hw = make_8gb_hw();
    RuntimeModelDescriptor model;
    model.model_id = "lfm2.5-1.2b-instruct";
    model.arch = "lfm2";
    model.weights_bytes = 1'250'000'000ULL;
    model.max_context_length = 131072;

    /* kv_compression_mode transitions: FA+q8_0, FA+f16, FA off, blocked Q4_K_M. */
    const RuntimeLoadProfile p_q8_fa = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::BatchParallel, "q8_0", true, "Vulkan0");
    const RuntimeLoadProfile p_f16_fa = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::BatchParallel, "f16", true, "Vulkan0");
    const RuntimeLoadProfile p_fa_off = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::BatchParallel, "q8_0", false, "Vulkan0");
    const RuntimeLoadProfile p_q4_blocked = solve_runtime_load_profile(
        hw, model, RuntimeWorkloadClass::BatchParallel, "Q4_K_M", true, "Vulkan0");

    CHECK(p_q8_fa.kv_compression_mode == "q8_0_fa_snapshot_compressed");
    CHECK(p_f16_fa.kv_compression_mode == "q8_0_fa");
    CHECK(p_fa_off.kv_compression_mode == "none");
    CHECK(p_q4_blocked.kv_compression_mode == "q8_0_fa_snapshot_compressed");
    CHECK(p_q8_fa.receipt_sha256 != p_f16_fa.receipt_sha256);
    CHECK(p_q8_fa.receipt_sha256 != p_fa_off.receipt_sha256);

    /* JSON places kv_compression_mode right before receipt_sha256, keeping all keys. */
    const std::string json = serialize_runtime_profile_json(p_q8_fa);
    const std::string kv_token =
        "\"kv_compression_mode\":\"q8_0_fa_snapshot_compressed\",\"receipt_sha256\":\"";
    CHECK(json.find(kv_token) != std::string::npos);
    CHECK(json.find("\"flash_attn_enabled\":true") != std::string::npos);
    CHECK(json.find("\"kv_q4km_blocked\":true") != std::string::npos);
    CHECK(json.find("\"nodata\":\"\"") != std::string::npos);

    /* Live KV VRAM telemetry differential: flip kv_health_valid OFF -> ON. */
    CHECK(p_q8_fa.max_parallel >= 2);
    const uint32_t init_parallel = p_q8_fa.max_parallel;
    const uint32_t init_batch = p_q8_fa.n_batch;

    RuntimeTelemetryFeedback fb_invalid;
    fb_invalid.ok = true;
    fb_invalid.latency_ms = 200.0;
    fb_invalid.kv_health_valid = false;
    fb_invalid.live_kv_state_bytes = 256ULL * 1024ULL * 1024ULL;
    fb_invalid.live_vram_free_bytes = 128ULL * 1024ULL * 1024ULL; /* ignored when invalid */
    const RuntimeLoadProfile no_relief = adapt_runtime_profile(p_q8_fa, fb_invalid, hw);
    CHECK(no_relief.max_parallel >= init_parallel);
    CHECK(no_relief.rationale.find("live_kv_vram_pressure->") == std::string::npos);

    RuntimeTelemetryFeedback fb_low_live = fb_invalid;
    fb_low_live.kv_health_valid = true;
    const RuntimeLoadProfile relief = adapt_runtime_profile(p_q8_fa, fb_low_live, hw);
    CHECK(relief.max_parallel == init_parallel / 2);
    CHECK(relief.n_batch == std::max(256u, init_batch / 2u));
    CHECK(relief.rationale.find("live_kv_vram_pressure->") != std::string::npos);
    CHECK(relief.rationale.find("live_kv_state_bytes=268435456") != std::string::npos);
    CHECK(relief.kv_compression_mode == "q8_0_fa_snapshot_compressed");
    CHECK(relief.receipt_sha256 != no_relief.receipt_sha256);

    /* Ample live VRAM does not trigger relief. */
    RuntimeTelemetryFeedback fb_ample_live = fb_low_live;
    fb_ample_live.live_vram_free_bytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    const RuntimeLoadProfile ample = adapt_runtime_profile(p_q8_fa, fb_ample_live, hw);
    CHECK(ample.max_parallel >= init_parallel);
    CHECK(ample.rationale.find("live_kv_vram_pressure->") == std::string::npos);

    /* Live KV telemetry triggers relief even when sysfs hw.vram_detected is false. */
    RuntimeHardwareSnapshot no_sysfs_hw;
    no_sysfs_hw.vram_detected = false;
    no_sysfs_hw.cpu_threads = 8;
    const RuntimeLoadProfile no_sysfs_relief =
        adapt_runtime_profile(p_q8_fa, fb_low_live, no_sysfs_hw);
    CHECK(no_sysfs_relief.max_parallel == init_parallel / 2);
    CHECK(no_sysfs_relief.rationale.find("live_kv_vram_pressure->") != std::string::npos);
}

void test_runtime_tuner_hpc_flags_and_ccx_threads() {
    RuntimeHardwareSnapshot hw = make_8gb_hw();
    RuntimeModelDescriptor model;
    model.model_id = "lfm2.5-1.2b-instruct";
    model.arch = "lfm2";
    model.weights_bytes = 1'250'000'000ULL;
    model.max_context_length = 65536;

    /* >= 8 threads (16T): Zen+ single-CCX decode optimum t=4, prefill tb=8. */
    hw.cpu_threads = 16;
    const RuntimeLoadProfile p16 =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(p16.n_threads == 4);
    CHECK(p16.n_threads_batch == 8);
    CHECK(p16.kv_unified);
    CHECK(p16.continuous_batching);
    CHECK(p16.llama_server_args.find("-fa on") != std::string::npos);
    CHECK(p16.llama_server_args.find("--device Vulkan0") != std::string::npos);
    CHECK(p16.llama_server_args.find("--kv-unified") != std::string::npos);
    CHECK(p16.llama_server_args.find(" -cb ") != std::string::npos);
    CHECK(p16.llama_server_args.find("-t 4 -tb 8") != std::string::npos);

    const std::string j16 = serialize_runtime_profile_json(p16);
    CHECK(j16.find("\"n_threads\":4") != std::string::npos);
    CHECK(j16.find("\"n_threads_batch\":8") != std::string::npos);
    CHECK(j16.find("\"kv_unified\":true") != std::string::npos);
    CHECK(j16.find("\"continuous_batching\":true") != std::string::npos);

    /* Boundary: 8 threads -> t=4, tb=4. */
    hw.cpu_threads = 8;
    const RuntimeLoadProfile p8 =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(p8.n_threads == 4);
    CHECK(p8.n_threads_batch == 4);
    CHECK(p8.llama_server_args.find("-t 4 -tb 4") != std::string::npos);

    /* < 8 threads (4T): t = tb = 2. */
    hw.cpu_threads = 4;
    const RuntimeLoadProfile p4 =
        solve_runtime_load_profile(hw, model, RuntimeWorkloadClass::ChatFast);
    CHECK(p4.n_threads == 2);
    CHECK(p4.n_threads_batch == 2);
    CHECK(p4.llama_server_args.find("-t 2 -tb 2") != std::string::npos);
    CHECK(p4.receipt_sha256 != p16.receipt_sha256);
    CHECK(p4.receipt_sha256 != p8.receipt_sha256);

    /* Flipping kv_unified / continuous_batching removes flags on rebuild. */
    RuntimeLoadProfile toggled = p16;
    toggled.kv_unified = false;
    toggled.continuous_batching = false;
    RuntimeTelemetryFeedback noop_fb;
    noop_fb.ok = true;
    noop_fb.latency_ms = 9999.0; /* avoid healthy parallel bump */
    const RuntimeLoadProfile rebuilt = adapt_runtime_profile(toggled, noop_fb, make_8gb_hw());
    CHECK(rebuilt.llama_server_args.find("--kv-unified") == std::string::npos);
    CHECK(rebuilt.llama_server_args.find(" -cb ") == std::string::npos);
    CHECK(rebuilt.receipt_sha256 != p16.receipt_sha256);
}

void print_convergence_table() {
    ModelTuner t;
    t.set_now_ns(kT0);
    std::printf("\nconvergence table (concurrency over the outcome stream)\n");
    std::printf("%-4s %-22s %-6s %-6s %-6s\n", "#", "event", "conc", "batch", "max_tok");
    uint64_t ts = kT0;
    /* '+': success, 'T': timeout, 'R': rate-limit. */
    const char kinds[] = {'+', '+', '+', '+', 'T', '+', '+',
                          'R', '+', '+', '+', 'T', 'T', '+'};
    for (int i = 0; i < 14; ++i) {
        const char kind = kinds[i];
        if (kind == '+') {
            t.observe(ok_outcome("subq", "savant", ts++));
        } else {
            t.observe(fail_outcome("subq", "savant", ts++, kind == 'T', kind == 'R'));
        }
        const Recommendation r = t.recommend("subq", "savant", false);
        const char* name = kind == '+' ? "ok" : (kind == 'T' ? "timeout" : "429");
        std::printf("%-4d %-22s %-6u %-6u %-6u\n", i, name, r.concurrency,
                    r.batch_size, r.max_tokens);
    }
}

void print_quiet_hours_matrix() {
    ModelTuner t;
    t.set_now_ns(kT0);
    t.observe(ok_outcome("lmstudio", "lfm2.5", kT0));
    t.observe(ok_outcome("subq", "savant", kT0));
    std::printf("\nquiet-hours matrix\n");
    std::printf("%-12s %-8s %-6s %-8s %s\n", "provider", "quiet", "conc", "admit", "nodata");
    const char* providers[] = {"lmstudio", "subq"};
    for (const char* p : providers) {
        const char* model = p[0] == 'l' ? "lfm2.5" : "savant";
        for (int q = 0; q < 2; ++q) {
            const bool quiet = q == 1;
            const Recommendation r = t.recommend(p, model, quiet);
            const bool admitted = t.admit(p, model, quiet);
            if (admitted) t.release(p, model);
            std::printf("%-12s %-8s %-6u %-8s %s\n", p, quiet ? "yes" : "no",
                        r.concurrency, admitted ? "yes" : "no",
                        r.nodata.empty() ? "-" : r.nodata.c_str());
        }
    }
}

} // namespace

int main() {
    test_aimd_convergence();
    test_cooldown_blocks_then_expires();
    test_truncation_raises_max_tokens_with_cap();
    test_batch_and_context();
    test_quiet_hours_matrix();
    test_threaded_admission();
    test_determinism();
    test_no_zero_without_refusal();
    test_save_load_roundtrip();
    test_bounds_from_tunables();
    test_floor_never_proposed();
    test_outcome_ledger_tokens();
    test_runtime_tuner_workloads_and_models();
    test_runtime_tuner_kv_guard_and_adaptation();
    test_runtime_tuner_flash_attn_and_arch_matrix();
    test_runtime_tuner_kv_compression_mode_and_live_telemetry();
    test_runtime_tuner_hpc_flags_and_ccx_threads();

    print_convergence_table();
    print_quiet_hours_matrix();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
