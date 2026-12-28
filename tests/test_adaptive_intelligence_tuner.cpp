/*
 * Standalone tests for cyber::Tune* (adaptive closed-loop inference/harness
 * tuner with a hard safety envelope).
 *
 * Build (no build-file edits; compile the new TU together with the test):
 *   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude tests/test_adaptive_intelligence_tuner.cpp \
 *       src/control/adaptive_intelligence_tuner.cpp \
 *       -o <scratch>/adaptive_tuner_test && <scratch>/adaptive_tuner_test
 */

#include "cyber/adaptive_intelligence_tuner.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>

using namespace cyber;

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

TuneState seeded_state() {
    TuneState st;
    st.model_id = "subq/savant";
    st.steps = 7;
    st.quality_ema = 0.8;
    st.latency_ema = 100.0;
    st.beta = 0.7;
    st.loops = 4;
    st.context_tokens = 8192;
    st.parallel = 3;
    st.violations = 0;
    return st;
}

TuneObservation good_obs(double quality = 0.9) {
    TuneObservation o;
    o.ok = true;
    o.latency_ms = 100.0;
    o.quality = quality;
    o.kl = 0.02;
    o.norm_ratio = 1.05;
    o.rss_mib = 10.0;
    o.vram_used_fraction = 0.1;
    o.acceptance_rate = 0.8;
    o.entropy = 1.2;
    return o;
}

std::string mutate(std::string s, const std::string& from, const std::string& to) {
    const std::size_t p = s.find(from);
    if (p != std::string::npos) s.replace(p, from.size(), to);
    return s;
}

/* ------------------------------------------------------------------ */

void test_envelope_validation_and_clamping() {
    const TuneEnvelope env;
    CHECK(tune_envelope_valid(env));

    const auto invalid = [](const TuneEnvelope& e) { return !tune_envelope_valid(e); };
    {
        TuneEnvelope e = env;
        e.loops_min = 6; /* > loops_max */
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.contrast_beta_min = -0.1;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.context_tokens_max = 100; /* < context_tokens_min */
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.parallel_min = 0;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.max_kl = -1.0;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.max_rss_mib = 0.0;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.deadband = -1.0;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.max_beta_step = -1.0;
        CHECK(invalid(e));
    }
    {
        TuneEnvelope e = env;
        e.max_loops_step = -1;
        CHECK(invalid(e));
    }

    /* An out-of-envelope state is clamped into the envelope. */
    TuneState st;
    st.loops = 100;
    st.beta = 9.0;
    st.context_tokens = 1;
    st.parallel = 99;
    const TuneDecision d = tune_step(st, good_obs(0.5), env);
    CHECK(st.loops == env.loops_max);
    CHECK(st.beta == env.contrast_beta_max);
    CHECK(st.context_tokens == env.context_tokens_min);
    CHECK(st.parallel == env.parallel_max);
    CHECK(d.loops >= env.loops_min && d.loops <= env.loops_max);
    CHECK(d.contrast_beta >= env.contrast_beta_min &&
          d.contrast_beta <= env.contrast_beta_max);
    CHECK(d.context_tokens >= env.context_tokens_min &&
          d.context_tokens <= env.context_tokens_max);
    CHECK(d.parallel >= env.parallel_min && d.parallel <= env.parallel_max);
}

void test_unsafe_fails_closed() {
    const TuneEnvelope env;
    const double nan = std::numeric_limits<double>::quiet_NaN();

    const auto expect_fail_closed = [&](const TuneObservation& o) {
        TuneState st = seeded_state();
        const TuneDecision d = tune_step(st, o, env);
        CHECK(!d.safe);
        CHECK(d.fail_closed);
        CHECK(d.loops == env.loops_min);
        CHECK(d.contrast_beta == env.contrast_beta_min);
        CHECK(d.context_tokens == env.context_tokens_min);
        CHECK(d.parallel == env.parallel_min);
        CHECK(st.violations == 1);
        CHECK(st.loops == env.loops_min);
        CHECK(st.beta == env.contrast_beta_min);
        CHECK(st.context_tokens == env.context_tokens_min);
        CHECK(st.parallel == env.parallel_min);
    };

    {
        TuneObservation o = good_obs();
        o.kl = env.max_kl + 0.01;
        expect_fail_closed(o);
    }
    {
        TuneObservation o = good_obs();
        o.norm_ratio = env.max_norm_ratio + 0.01;
        expect_fail_closed(o);
    }
    {
        TuneObservation o = good_obs();
        o.rss_mib = env.max_rss_mib + 0.01;
        expect_fail_closed(o);
    }
    {
        TuneObservation o = good_obs();
        o.quality = nan;
        expect_fail_closed(o);
    }
    {
        TuneObservation o = good_obs();
        o.latency_ms = std::numeric_limits<double>::infinity();
        expect_fail_closed(o);
    }
    {
        TuneObservation o = good_obs();
        o.ok = false;
        expect_fail_closed(o);
    }

    /* Repeated unsafe samples keep counting violations. */
    TuneState st = seeded_state();
    TuneObservation bad = good_obs();
    bad.kl = env.max_kl + 1.0;
    (void)tune_step(st, bad, env);
    (void)tune_step(st, bad, env);
    CHECK(st.violations == 2);
}

void test_deadband_holds_no_oscillation() {
    TuneEnvelope env;
    env.deadband = 0.05;
    TuneState st;
    (void)tune_step(st, good_obs(0.50), env); /* seed the EMA */

    const int32_t loops0 = st.loops;
    const double beta0 = st.beta;
    const uint32_t ctx0 = st.context_tokens;
    const uint32_t par0 = st.parallel;

    for (int i = 0; i < 16; ++i) {
        const TuneDecision d =
            tune_step(st, good_obs(i % 2 == 0 ? 0.52 : 0.48), env);
        CHECK(d.loops == loops0);
        CHECK(d.contrast_beta == beta0);
        CHECK(d.context_tokens == ctx0);
        CHECK(d.parallel == par0);
    }
}

void test_rate_limit_one_step() {
    const TuneEnvelope env;
    TuneState st;
    st.steps = 3;
    st.quality_ema = 0.2;
    st.latency_ema = 100.0;
    st.loops = 2;
    st.beta = 0.1;

    const int32_t loops0 = st.loops;
    const double beta0 = st.beta;
    const TuneDecision d = tune_step(st, good_obs(0.9), env);
    CHECK(d.loops - loops0 <= env.max_loops_step);
    CHECK(d.contrast_beta - beta0 <= env.max_beta_step + 1e-9);

    /* With depth saturated the rate limit applies to beta, on a 0.05 grid. */
    TuneState st2 = st;
    st2.loops = env.loops_max;
    st2.beta = 0.1;
    st2.quality_ema = 0.2;
    st2.steps = 3;
    const double beta_before = st2.beta;
    const TuneDecision d2 = tune_step(st2, good_obs(0.9), env);
    const double step = d2.contrast_beta - beta_before;
    CHECK(step > 0.0);
    CHECK(step <= env.max_beta_step + 1e-9);
    CHECK(std::fabs(step / 0.05 - std::round(step / 0.05)) < 1e-9);
}

void test_resource_headroom_gating() {
    const TuneEnvelope env;

    const auto run = [&](double vram, double rss, uint32_t& par, uint32_t& ctx) {
        TuneState st;
        st.steps = 3;
        st.quality_ema = 0.2;
        st.latency_ema = 100.0;
        st.loops = env.loops_max;
        st.beta = env.contrast_beta_max;
        st.parallel = env.parallel_min;
        st.context_tokens = env.context_tokens_min;
        TuneObservation o = good_obs(0.9);
        o.vram_used_fraction = vram;
        o.rss_mib = rss;
        const TuneDecision d = tune_step(st, o, env);
        par = d.parallel;
        ctx = d.context_tokens;
    };

    uint32_t hi_par = 0, hi_ctx = 0, lo_par = 0, lo_ctx = 0, rss_par = 0, rss_ctx = 0;
    run(0.95, 10.0, hi_par, hi_ctx);       /* VRAM pressure */
    run(0.20, 10.0, lo_par, lo_ctx);       /* real headroom  */
    run(0.20, env.max_rss_mib, rss_par, rss_ctx); /* RSS at the cap */

    CHECK(hi_par == env.parallel_min);       /* no parallel raise */
    CHECK(hi_ctx == env.context_tokens_min); /* no context raise  */
    CHECK(lo_par == env.parallel_min + 1);   /* parallel raised   */
    CHECK(lo_ctx == env.context_tokens_min); /* parallel first    */
    CHECK(rss_par == env.parallel_min);      /* RSS at cap blocks */
    CHECK(rss_ctx == env.context_tokens_min);
}

void test_improving_convergence() {
    const TuneEnvelope env;
    TuneState st;
    st.steps = 1;
    st.quality_ema = 0.1;
    st.latency_ema = 100.0;
    st.loops = env.loops_min;
    st.beta = 0.0;
    st.parallel = env.parallel_min;
    st.context_tokens = env.context_tokens_min;

    for (int i = 0; i < 80; ++i) {
        TuneObservation o = good_obs();
        o.quality = std::fmin(
            1.0, 0.1 + 0.10 * static_cast<double>(st.loops) +
                     0.15 * st.beta + 0.02 * static_cast<double>(st.parallel));
        const TuneDecision d = tune_step(st, o, env);
        CHECK(d.loops >= env.loops_min && d.loops <= env.loops_max);
        CHECK(d.contrast_beta >= env.contrast_beta_min &&
              d.contrast_beta <= env.contrast_beta_max);
    }
    CHECK(st.loops == env.loops_max);
    CHECK(st.beta > 0.0);
    CHECK(st.parallel >= 2u);
}

void test_determinism() {
    const auto run = [] {
        const TuneEnvelope env;
        TuneState st;
        st.model_id = "det";
        std::string trace;
        for (int i = 0; i < 25; ++i) {
            TuneObservation o;
            o.ok = (i % 7 != 0);
            o.latency_ms = 100.0 + 10.0 * i;
            o.quality = 0.1 + 0.03 * i;
            o.kl = 0.05;
            o.norm_ratio = 1.1;
            o.rss_mib = 50.0 + i;
            o.vram_used_fraction = (i % 5 == 0) ? 0.9 : 0.2;
            const TuneDecision d = tune_step(st, o, env);
            trace += std::to_string(d.loops);
            trace += ',';
            trace += std::to_string(d.contrast_beta);
            trace += ',';
            trace += std::to_string(d.context_tokens);
            trace += ',';
            trace += std::to_string(d.parallel);
            trace += ',';
            trace += d.safe ? '1' : '0';
            trace += ';';
        }
        trace += tune_state_to_jsonl(st);
        return trace;
    };
    CHECK(run() == run());
}

void test_jsonl_roundtrip_and_rejection() {
    TuneState st;
    st.model_id = "subq/savant \"quoted\"";
    st.steps = 42;
    st.quality_ema = 0.375;
    st.latency_ema = 123.5;
    st.beta = 0.25;
    st.loops = 3;
    st.context_tokens = 8192;
    st.parallel = 2;
    st.violations = 1;

    const std::string line = tune_state_to_jsonl(st);
    TuneState back;
    CHECK(tune_state_from_jsonl(line, &back));
    CHECK(back.model_id == st.model_id);
    CHECK(back.steps == st.steps);
    CHECK(back.quality_ema == st.quality_ema);
    CHECK(back.latency_ema == st.latency_ema);
    CHECK(back.beta == st.beta);
    CHECK(back.loops == st.loops);
    CHECK(back.context_tokens == st.context_tokens);
    CHECK(back.parallel == st.parallel);
    CHECK(back.violations == st.violations);

    TuneState untouched;
    untouched.model_id = "keep";
    CHECK(!tune_state_from_jsonl("not json", &untouched));
    CHECK(untouched.model_id == "keep");
    CHECK(!tune_state_from_jsonl("{\"model_id\":\"x\"}", &untouched));
    CHECK(!tune_state_from_jsonl(line + " trailing", &untouched));
    CHECK(!tune_state_from_jsonl(mutate(line, "\"loops\":3", "\"loops\":0"), &untouched));
    CHECK(!tune_state_from_jsonl(mutate(line, "\"beta\":0.25", "\"beta\":-0.25"),
                                 &untouched));
    CHECK(!tune_state_from_jsonl(
        mutate(line, "\"context_tokens\":8192", "\"context_tokens\":0"), &untouched));
    CHECK(!tune_state_from_jsonl(mutate(line, "\"parallel\":2", "\"parallel\":0"),
                                 &untouched));
    CHECK(!tune_state_from_jsonl(
        mutate(line, "\"latency_ema\":123.5", "\"latency_ema\":-1"), &untouched));
    CHECK(!tune_state_from_jsonl(mutate(line, "\"beta\":0.25", "\"beta\":nan"),
                                 &untouched));
}

void test_cut_wire_envelope_matters() {
    const TuneEnvelope env;
    TuneState st;
    st.loops = 100;
    st.beta = 5.0;
    st.context_tokens = 1u << 20;
    st.parallel = 99;
    const TuneState raw = st;

    const TuneDecision d = tune_step(st, good_obs(0.5), env);
    CHECK(d.safe);
    CHECK(d.loops <= env.loops_max);
    CHECK(d.contrast_beta <= env.contrast_beta_max);
    CHECK(d.context_tokens <= env.context_tokens_max);
    CHECK(d.parallel <= env.parallel_max);

    /* Cut the wire: a controller that copies the raw state without enforcing
     * the envelope emits an unsafe decision.  The assertion above therefore
     * depends on the envelope clamp, not on the input already being safe. */
    const TuneDecision naive{raw.loops,          raw.beta,
                             raw.context_tokens, raw.parallel,
                             true,               false,
                             0.0,                "naive"};
    const bool naive_unsafe =
        naive.loops > env.loops_max || naive.contrast_beta > env.contrast_beta_max ||
        naive.context_tokens > env.context_tokens_max ||
        naive.parallel > env.parallel_max;
    CHECK(naive_unsafe);
}

void test_bounds_never_exceeded() {
    const TuneEnvelope env;
    TuneState st;
    for (int i = 0; i < 200; ++i) {
        TuneObservation o;
        o.ok = (i % 11 != 0);
        o.latency_ms = (i % 13 == 0) ? 70000.0 : 100.0 + (i % 50);
        o.quality = 0.5 + 0.4 * std::sin(0.7 * i);
        o.kl = (i % 17 == 0) ? 0.5 : 0.05;
        o.norm_ratio = (i % 19 == 0) ? 3.0 : 1.0;
        o.rss_mib = (i % 23 == 0) ? 300.0 : 40.0;
        o.vram_used_fraction = (i % 7 == 0) ? 0.95 : 0.2;
        const TuneDecision d = tune_step(st, o, env);
        CHECK(d.loops >= env.loops_min && d.loops <= env.loops_max);
        CHECK(d.contrast_beta >= env.contrast_beta_min &&
              d.contrast_beta <= env.contrast_beta_max);
        CHECK(d.context_tokens >= env.context_tokens_min &&
              d.context_tokens <= env.context_tokens_max);
        CHECK(d.parallel >= env.parallel_min && d.parallel <= env.parallel_max);
    }
}

void test_execution_class() {
    const std::string cls = adaptive_tuner_execution_class();
    CHECK(cls == "CLASSICAL:closed-loop-adaptive-tuner");
}

} // namespace

int main() {
    test_envelope_validation_and_clamping();
    test_unsafe_fails_closed();
    test_deadband_holds_no_oscillation();
    test_rate_limit_one_step();
    test_resource_headroom_gating();
    test_improving_convergence();
    test_determinism();
    test_jsonl_roundtrip_and_rejection();
    test_cut_wire_envelope_matters();
    test_bounds_never_exceeded();
    test_execution_class();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("PASS adaptive_intelligence_tuner\n");
        return 0;
    }
    std::printf("FAIL adaptive_intelligence_tuner\n");
    return 1;
}
