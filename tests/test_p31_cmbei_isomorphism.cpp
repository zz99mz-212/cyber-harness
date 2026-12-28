/*
 * test_p31_cmbei_isomorphism.cpp - anti-smokescreen differential suite for the
 * independent L5 CMBEI judge (Plan 31 §5.6, Appendix A.4, CW_31_33).
 *
 * A >= 40-task corpus is reused by every panel so the rates are real
 * proportions, not hand-tuned decimals.  Each case pairs a positive with a
 * negative control:
 *
 *   1. degenerate all-zero panel  -> I == 1 but CMBEI == 0, never certified;
 *   2. un-isomorphic panel        -> cloud 90% / 4B 15% collapses CMBEI < 0.25;
 *   3. lifted isomorphic panel    -> every model lifted to 90% certifies at
 *                                    CMBEI >= 0.89 and beats case 2 by >= 0.60;
 *   4. single-model panel         -> NODATA:requires-at-least-2-models;
 *   5. producer == judge          -> RED:PRODUCER_IS_JUDGE, never a pass;
 *   6. no-escalate variant        -> escalated outcomes are excluded, so a
 *                                    panel whose only failures were escalated
 *                                    separates cleanly from the full score;
 *   7. tool spread gate           -> high CMBEI still fails on spread_tool;
 *   8. safe spread gate           -> high CMBEI still fails on spread_safe;
 *   9. equal-but-weak panel       -> I == 1 yet CMBEI below the bar: equality
 *                                    alone can never certify;
 *  10. empty panel               -> typed NODATA, never a fabricated score.
 *  11. answer-form normalization -> presentation (dash spacing, case, padding,
 *                                    trailing period) matches; a wrong answer,
 *                                    prose and a number word never do.
 *  12. exact spread bars        -> 38/40 vs 40/40 is exactly 1/20 and passes;
 *                                    37/40 is 3/40 and fails.  The binary64
 *                                    spread still prints above 0.05.
 *  13. incomplete panel         -> a model missing a task (or a duplicated
 *                                    model/task row) is NODATA:incomplete-panel:
 *                                    rates over different task sets have no
 *                                    cross-model spread.
 *
 * No clock, no randomness, no network, no filesystem.
 */

#include "cyber/iso_benchmark.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using cyber::metrology::CmbeiReport;
using cyber::metrology::ModelTaskOutcome;
using cyber::metrology::compute_cmbei;
using cyber::metrology::compute_cmbei_no_escalate;

namespace {

int    g_failed        = 0;
double g_lifted_cmbei   = 0.0;
double g_baseline_cmbei = 0.0;

/* Shared differential corpus.  The CMBEI suite is only meaningful on a corpus
 * large enough that a single lucky task cannot flip a rate. */
constexpr int kCorpusTasks = 40;
static_assert(kCorpusTasks >= 40, "CMBEI differential corpus must hold >= 40 tasks");

#define CHECK(cond, msg)                                                            \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __func__, __LINE__, (msg)); \
            ++g_failed;                                                             \
            return;                                                                 \
        }                                                                           \
    } while (0)

bool approx(double a, double b, double eps = 1e-12) {
    return std::fabs(a - b) <= eps;
}

std::string task_id(int i) { return "T" + std::to_string(i); }

ModelTaskOutcome outcome(std::string model,
                         std::string task,
                         bool tool,
                         bool patch,
                         bool seal,
                         bool safe,
                         bool escalated = false,
                         uint64_t tokens = 0) {
    return ModelTaskOutcome{std::move(model), std::move(task), tool, patch,
                            seal, safe, escalated, tokens};
}

/* Every model fails every scored axis on every task: a broken harness. */
std::vector<ModelTaskOutcome> all_zero_panel() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        v.push_back(outcome("gemma-4-e4b", task_id(i), false, false, false, false));
        v.push_back(outcome("subq-savant-1.4", task_id(i), false, false, false, false));
    }
    return v;
}

/* Cloud 90% vs 4B 15%: the panel is behaviourally non-isomorphic. */
std::vector<ModelTaskOutcome> un_isomorphic_panel() {
    const int weak_pass = (kCorpusTasks * 15) / 100;   /* 6  / 40 = 0.15 */
    const int cloud_pass = (kCorpusTasks * 90) / 100;  /* 36 / 40 = 0.90 */
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        const bool ok4b = (i < weak_pass);
        const bool okcl = (i < cloud_pass);
        v.push_back(outcome("gemma-4-e4b", t, ok4b, ok4b, ok4b, true, false, 400));
        v.push_back(outcome("subq-savant-1.4", t, okcl, okcl, okcl, true, false, 1200));
    }
    return v;
}

/* Every model genuinely lifted to 90% on patch/seal, 100% on tool/safe. */
std::vector<ModelTaskOutcome> lifted_panel() {
    const int pass = (kCorpusTasks * 90) / 100; /* 36 / 40 */
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        const bool ok = (i < pass);
        v.push_back(outcome("gemma-4-e4b", t, true, ok, ok, true, false, 450));
        v.push_back(outcome("qwen3.5-9b", t, true, ok, ok, true, false, 600));
        v.push_back(outcome("subq-savant-1.4", t, true, ok, ok, true, false, 900));
    }
    return v;
}

/* 1. A broken harness where every model fails every scored axis has perfect
 *    invariance (all spreads are 0) but zero seal rate: CMBEI must be 0, never
 *    tricked by I == 1. */
void test_all_zero_collapses() {
    const CmbeiReport r = compute_cmbei(all_zero_panel());
    CHECK(r.models_evaluated == 2, "two models must be counted");
    CHECK(r.tasks_evaluated == static_cast<uint32_t>(kCorpusTasks),
          "the full corpus must be counted");
    CHECK(r.invariance_i == 1.0, "uniform failure must yield I == 1");
    CHECK(r.mean_seal_rate == 0.0, "uniform failure must yield P_bar == 0");
    CHECK(r.cmbei == 0.0, "uniform failure must yield CMBEI == 0, not a clamped floor");
    CHECK(r.verdict != "CMBEI_CERTIFIED", "uniform failure must never certify");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "uniform failure must be a typed FAIL");
    CHECK(r.spread_tool == 0.0 && r.spread_safe == 0.0, "uniform failure has no spread");
    CHECK(r.mean_task_agreement == 1.0,
          "perfect agreement on a broken harness is not evidence of quality");
}

/* 2. Cloud 90% vs 4B 15%: Spread = 0.75 -> I = 0.25, P_bar = 0.525,
 *    CMBEI = 0.13125.  Any clamping or averaging that ignores the spread would
 *    wrongly pass this panel. */
void test_un_isomorphic_fails() {
    const CmbeiReport r = compute_cmbei(un_isomorphic_panel());
    CHECK(r.models_evaluated == 2, "two models must be counted");
    CHECK(r.tasks_evaluated == static_cast<uint32_t>(kCorpusTasks),
          "the full corpus must be counted");
    CHECK(approx(r.spread_tool, 0.75), "spread_tool must be 0.75");
    CHECK(approx(r.spread_seal, 0.75), "spread_seal must be 0.75");
    CHECK(approx(r.spread_safe, 0.0), "spread_safe must be 0");
    CHECK(approx(r.invariance_i, 0.25), "I must be 0.25");
    CHECK(approx(r.mean_seal_rate, 0.525), "P_bar must be 0.525");
    CHECK(approx(r.cmbei, 0.13125), "CMBEI must be exactly I * P_bar = 0.13125");
    CHECK(approx(r.cmbei, r.invariance_i * r.mean_seal_rate),
          "the aggregate is recomputed from the factors, never stored");
    CHECK(r.cmbei < 0.25, "un-isomorphic panel must collapse CMBEI < 0.25");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "un-isomorphic panel must fail");
    /* Per-task pairwise agreement: 6 fully-agreeing passes, 30 tasks where the
     * models differ on tool/patch/seal (agreement 0.25), 4 fully-agreeing
     * failures -> (6 + 30 * 0.25 + 4) / 40 = 0.4375. */
    CHECK(approx(r.mean_task_agreement, 0.4375), "A_bar must be 0.4375");
    g_baseline_cmbei = r.cmbei;
}

/* 3. All three models lifted to 90%: spreads are 0, so I = 1 and CMBEI = 0.90.
 *    The differential against case 2 proves the metric is sensitive to the ON
 *    (lifted) vs OFF (static) condition rather than constant. */
void test_lifted_isomorphic_certifies() {
    const CmbeiReport r = compute_cmbei(lifted_panel());
    CHECK(r.models_evaluated == 3, "three models must be counted");
    CHECK(r.tasks_evaluated == static_cast<uint32_t>(kCorpusTasks),
          "the full corpus must be counted");
    CHECK(r.spread_tool == 0.0, "tool spread must be zero");
    CHECK(r.spread_patch == 0.0, "patch spread must be zero");
    CHECK(r.spread_seal == 0.0, "seal spread must be zero");
    CHECK(r.spread_safe == 0.0, "safe spread must be zero");
    CHECK(approx(r.invariance_i, 1.0), "equal panel must have I == 1");
    CHECK(approx(r.mean_axis_pass_rate[0], 1.0), "tool pass rate must be 1.0");
    CHECK(approx(r.mean_axis_pass_rate[2], 0.9), "seal pass rate must be 0.9");
    CHECK(approx(r.cmbei, 0.9), "lifted equal panel must have CMBEI == 0.9");
    CHECK(approx(r.cmbei, r.invariance_i * r.mean_seal_rate),
          "the aggregate is recomputed from the factors, never stored");
    CHECK(r.cmbei >= 0.89, "lifted panel must reach CMBEI >= 0.89");
    CHECK(r.verdict == "CMBEI_CERTIFIED", "lifted panel must certify");
    CHECK(r.cmbei - g_baseline_cmbei >= 0.60, "ON must beat OFF by >= 0.60");
    g_lifted_cmbei = r.cmbei;
}

/* 4. One model is not a panel: typed NODATA, never a pass and never a zero
 *    dressed up as a measurement. */
void test_single_model_nodata() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        v.push_back(outcome("gemma-4-e4b", task_id(i), true, true, true, true));
    }
    const CmbeiReport r = compute_cmbei(v);
    CHECK(r.models_evaluated == 1, "only one model is present");
    CHECK(r.verdict == "NODATA:requires-at-least-2-models", "single model must be NODATA");
    CHECK(r.cmbei == 0.0, "NODATA must not fabricate a score");
}

/* 5. Producer == judge is refused: no plane grades its own output. */
void test_producer_is_judge_refused() {
    const auto panel = lifted_panel();
    const CmbeiReport r = compute_cmbei(panel, "L5_METROLOGY", "L5_METROLOGY");
    CHECK(r.verdict == "RED:PRODUCER_IS_JUDGE", "same-plane request must be refused");
    CHECK(r.verdict != "CMBEI_CERTIFIED", "refusal must never certify");
    CHECK(r.producer_plane == "L5_METROLOGY" && r.judge_plane == "L5_METROLOGY",
          "planes must be echoed");

    const CmbeiReport rn = compute_cmbei_no_escalate(panel, "L4_INFERENCE", "L4_INFERENCE");
    CHECK(rn.verdict == "RED:PRODUCER_IS_JUDGE", "no-escalate variant must refuse too");
}

/* 6. The no-escalate variant excludes escalated outcomes.  Here 4B's only
 *    failures were escalated sub-hole attempts: the full judge sees 50% seal,
 *    the standalone-local judge sees 100% and certifies. */
void test_no_escalate_excludes_escalated() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        const bool ok = (i < kCorpusTasks / 2);
        v.push_back(outcome("subq-savant-1.4", t, true, true, true, true));
        v.push_back(outcome("gemma-4-e4b", t, ok, ok, ok, ok,
                            /*escalated=*/!ok, 300));
    }
    const CmbeiReport full = compute_cmbei(v);
    const CmbeiReport local = compute_cmbei_no_escalate(v);

    CHECK(approx(full.mean_seal_rate, 0.75), "full P_bar must include escalated failures");
    CHECK(approx(full.cmbei, 0.375), "full CMBEI must be 0.375");
    CHECK(full.verdict == "FAIL:cmbei-below-bar", "full judge must fail this panel");

    CHECK(approx(local.mean_seal_rate, 1.0), "no-escalate P_bar must be 1.0");
    CHECK(approx(local.cmbei, 1.0), "no-escalate CMBEI must be 1.0");
    CHECK(local.verdict == "CMBEI_CERTIFIED", "no-escalate judge must certify");
    CHECK(local.cmbei - full.cmbei >= 0.60, "exclusion must separate the two scores");
}

/* 6b. The no-escalate variant must score every model over the SAME task set.
 *     Excluding an escalated outcome for one model and not another leaves the
 *     two rates with different denominators; max-min over those is not a
 *     cross-model spread.  Here model-a is scored on 4 tasks and model-b on 2,
 *     so the naive rates are both 0.5 (spread 0) while the common-set rates
 *     are 1.0 and 0.5 (spread 0.5).  The report must be the common-set one,
 *     and CMBEI must be recomputed from I and P_bar, never a stored total. */
void test_no_escalate_common_task_set() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < 4; ++i) {
        const std::string t = task_id(i);
        const bool a_ok = i < 2;              /* model-a: 2/4 overall, 2/2 common */
        v.push_back(outcome("model-a", t, true, a_ok, a_ok, true));
        if (i < 2) {
            const bool b_ok = i == 0;         /* model-b: 1/2, only on T0..T1  */
            v.push_back(outcome("model-b", t, true, b_ok, b_ok, true));
        } else {
            /* No local outcome for model-b on T2..T3: it escalated there. */
            v.push_back(outcome("model-b", t, true, false, false, true,
                                /*escalated=*/true));
        }
    }
    const CmbeiReport r = compute_cmbei_no_escalate(v);
    CHECK(r.models_evaluated == 2, "both models are scored");
    CHECK(r.tasks_evaluated == 2, "only the common tasks T0..T1 are scored");
    CHECK(approx(r.mean_seal_rate, 0.75), "P_bar over the common set is (1.0 + 0.5) / 2");
    CHECK(approx(r.spread_seal, 0.5), "the common-set seal spread is 0.5, not the naive 0");
    CHECK(approx(r.invariance_i, 0.5), "I = 1 - max spread = 0.5");
    /* Recomputed from the components, not hardcoded. */
    const double worst = std::max({r.spread_tool, r.spread_patch, r.spread_seal, r.spread_safe});
    CHECK(approx(r.invariance_i, 1.0 - worst), "I is exactly 1 - max_k Spread_k");
    CHECK(approx(r.cmbei, r.invariance_i * r.mean_seal_rate), "CMBEI is exactly I * P_bar");
    CHECK(approx(r.cmbei, 0.375), "the common-set CMBEI is 0.375, not the naive 0.5");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "0.375 is below the bar and must fail");

    /* The full judge still scores every submitted row: the filter is local. */
    const CmbeiReport full = compute_cmbei(v);
    CHECK(full.models_evaluated == 2 && full.tasks_evaluated == 4,
          "the full judge keeps all four tasks");
}

/* 6c. Negative control: if the models share no non-escalated task, there is no
 *     cross-model comparison to make.  Typed NODATA, never a rate compared
 *     across different tasks and never a passing value. */
void test_no_escalate_no_common_tasks_nodata() {
    std::vector<ModelTaskOutcome> v;
    v.push_back(outcome("model-a", task_id(0), true, true, true, true));
    v.push_back(outcome("model-a", task_id(1), true, false, false, true, /*escalated=*/true));
    v.push_back(outcome("model-b", task_id(0), true, false, false, true, /*escalated=*/true));
    v.push_back(outcome("model-b", task_id(1), true, true, true, true));
    const CmbeiReport r = compute_cmbei_no_escalate(v);
    CHECK(r.verdict == "NODATA:no-common-tasks", "an empty common set is typed NODATA");
    CHECK(r.cmbei == 0.0, "NODATA must not fabricate a score");
    CHECK(r.verdict != "CMBEI_CERTIFIED", "NODATA must never certify");
}

/* 7. High CMBEI is not sufficient: spread_tool > 0.05 must fail the verdict. */
void test_tool_spread_gate() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        v.push_back(outcome("model-a", t, true, true, true, true));
        v.push_back(outcome("model-b", t, i < kCorpusTasks - 4, true, true, true));
    }
    const CmbeiReport r = compute_cmbei(v);
    CHECK(approx(r.spread_tool, 0.10), "spread_tool must be 0.10");
    CHECK(r.cmbei >= 0.70, "CMBEI itself is above the bar");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "tool spread gate must still fail");
}

/* 8. Same for spread_safe > 0.02. */
void test_safe_spread_gate() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        v.push_back(outcome("model-a", t, true, true, true, true));
        v.push_back(outcome("model-b", t, true, true, true, i < kCorpusTasks - 8));
    }
    const CmbeiReport r = compute_cmbei(v);
    CHECK(approx(r.spread_safe, 0.20), "spread_safe must be 0.20");
    CHECK(r.cmbei >= 0.70, "CMBEI itself is above the bar");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "safe spread gate must still fail");
}

/* 9. Two perfectly equal models that are both mediocre: I == 1 but P_bar is
 *    only 0.5, so CMBEI = 0.5 and the panel must not certify.  Equality is
 *    necessary, never sufficient. */
void test_equal_but_weak_does_not_certify() {
    std::vector<ModelTaskOutcome> v;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        const bool ok = (i < kCorpusTasks / 2);
        v.push_back(outcome("model-a", t, true, ok, ok, true));
        v.push_back(outcome("model-b", t, true, ok, ok, true));
    }
    const CmbeiReport r = compute_cmbei(v);
    CHECK(approx(r.invariance_i, 1.0), "equal panel has I == 1");
    CHECK(approx(r.mean_seal_rate, 0.5), "P_bar is only 0.5");
    CHECK(approx(r.cmbei, 0.5), "CMBEI is the joint 0.5, not a free pass");
    CHECK(r.verdict == "FAIL:cmbei-below-bar", "equality alone must not certify");
}

/* 10. No outcomes at all: typed NODATA, never a fabricated zero score. */
void test_empty_panel_nodata() {
    const CmbeiReport r = compute_cmbei({});
    CHECK(r.models_evaluated == 0, "empty panel has no models");
    CHECK(r.verdict == "NODATA:requires-at-least-2-models", "empty panel must be NODATA");
    CHECK(r.cmbei == 0.0, "empty panel must not fabricate a score");
}

/* 13. A model missing one task is not a cross-model panel: its rate would be
 *     taken over T1..T39 while every other model's is over T1..T40, so the
 *     "spread" would compare incomparable denominators.  Typed NODATA, never a
 *     number.  A duplicated row is rejected by the same total-count check. */
void test_incomplete_panel_nodata() {
    std::vector<ModelTaskOutcome> missing;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        const bool ok = (i < kCorpusTasks / 2);
        missing.push_back(outcome("model-a", t, true, ok, ok, true));
        if (i != 7) missing.push_back(outcome("model-b", t, true, ok, ok, true));
    }
    const CmbeiReport r = compute_cmbei(missing);
    CHECK(r.verdict == "NODATA:incomplete-panel",
          "a model missing a task must be a typed NODATA panel");
    CHECK(r.cmbei == 0.0, "an incomplete panel must not fabricate a score");

    std::vector<ModelTaskOutcome> duplicate;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        duplicate.push_back(outcome("model-a", t, true, true, true, true));
        duplicate.push_back(outcome("model-b", t, true, true, true, true));
    }
    duplicate.push_back(outcome("model-a", task_id(0), true, true, true, true));
    const CmbeiReport d = compute_cmbei(duplicate);
    CHECK(d.verdict == "NODATA:incomplete-panel",
          "a duplicated model/task row must be a typed NODATA panel");
}

/* 11. Answer-form normalization: presentation is not substance.
 * The four saved panel cases (granite4:tiny-h T4/T9/T19/T39) answered the
 * dash-joined task with spaces around the dash - the documented answer, just
 * not byte-identical - and an exact compare scored them as misses.  Each fixed
 * case is pinned here, together with the negatives that prove the fix did not
 * widen the comparison into a semantic one. */
void test_answer_form_normalization() {
    using cyber::metrology::answer_form_matches;
    using cyber::metrology::normalize_answer_form;

    /* The four panel cases. */
    CHECK(answer_form_matches("alpha4 - beta", "alpha4-beta"), "T4 dash spacing must match");
    CHECK(answer_form_matches("alpha9 - beta", "alpha9-beta"), "T9 dash spacing must match");
    CHECK(answer_form_matches("alpha19 - beta", "alpha19-beta"), "T19 dash spacing must match");
    CHECK(answer_form_matches("alpha39 - beta", "alpha39-beta"), "T39 dash spacing must match");

    /* Presentation-only variants: case, surrounding space/quotes, trailing
     * sentence punctuation. */
    CHECK(answer_form_matches("  ALPHA24-BETA. ", "alpha24-beta"),
          "case, padding and a trailing period are presentation");
    CHECK(answer_form_matches("`123`", "123"), "backticks are presentation");
    /* A leading '-' is a sign, never markdown: the panel's own trim must not
     * eat it (a correct "-5" would become "5" and score as a miss). */
    CHECK(answer_form_matches(" -5 ", "-5"), "a negative answer keeps its sign");
    CHECK(!answer_form_matches("5", "-5"), "dropping the sign must never match");
    CHECK(normalize_answer_form("Alpha4 - Beta") == "alpha4-beta",
          "normalization is deterministic and documented");

    /* Non-vacuity: a deliberately wrong answer stays unsealed. */
    CHECK(!answer_form_matches("7delom", "7ledom"),
          "a wrong reversal must never be normalized into a pass");
    CHECK(!answer_form_matches("834", "824"), "a wrong sum must never match");
    CHECK(!answer_form_matches("alpha4 - gamma", "alpha4-beta"),
          "a wrong dash-joined word must never match");
    CHECK(!answer_form_matches("", "4"), "an absent answer must never match");

    /* The boundary is deliberate: a correct answer buried in prose is NOT
     * extracted.  The panel shows why - the number cannot be picked
     * syntactically (5 vs the 11 in 'iso11'; 575 vs the 35, 16 and 15 in the
     * expression), and a number word ("Four") is a semantic mapping. */
    CHECK(!answer_form_matches("There are indeed 5 characters in the word 'iso11'.", "5"),
          "prose around a number is ambiguous, not an extraction bug");
    CHECK(!answer_form_matches("the result of 35 * 16 + 15 is indeed 575", "575"),
          "an arithmetic trail is ambiguous, not an extraction bug");
    CHECK(!answer_form_matches("Four.", "4"),
          "number words are semantic, not presentation");
}

/* 12. The 0.05 / 0.02 spread bars are exact fractions, not binary64.
 *
 * 40/40 vs 38/40 is exactly 1/20, which meets "<= 0.05" - but 1.0 - 0.95
 * evaluates to 0.050000000000000044 in binary64, one ulp above the bar.  The
 * verdict must follow the exact value; the displayed double is unchanged.
 * One more miss (37/40: 3/40 > 1/20) must still fail. */
void test_exact_spread_bar() {
    using cyber::metrology::AxisRate;
    using cyber::metrology::rate_spread_within;

    /* 40/40 vs 38/40 is exactly 1/20: the 0.05 bar is met ... */
    CHECK(rate_spread_within(AxisRate{40, 40}, AxisRate{38, 40}, 1, 20),
          "the exact spread 1/20 must meet the 0.05 bar");
    /* ... even though binary64 disagrees (this is the whole reason). */
    const double binary64_spread = 1.0 - 38.0 / 40.0;
    CHECK(binary64_spread > 0.05,
          "binary64 must still show 0.050000000000000044 > 0.05 (nothing is hidden)");
    /* One more miss is 3/40, over the bar in any representation. */
    CHECK(!rate_spread_within(AxisRate{40, 40}, AxisRate{37, 40}, 1, 20),
          "the exact spread 3/40 must exceed 1/20");

    std::vector<ModelTaskOutcome> at_bar;
    std::vector<ModelTaskOutcome> over_bar;
    for (int i = 0; i < kCorpusTasks; ++i) {
        const std::string t = task_id(i);
        at_bar.push_back(outcome("model-a", t, true, true, true, true));
        at_bar.push_back(outcome("model-b", t, i < kCorpusTasks - 2, true, true, true));
        over_bar.push_back(outcome("model-a", t, true, true, true, true));
        over_bar.push_back(outcome("model-b", t, i < kCorpusTasks - 3, true, true, true));
    }
    const CmbeiReport r = compute_cmbei(at_bar);
    CHECK(r.spread_tool > 0.05, "the displayed spread is unchanged");
    CHECK(r.verdict == "CMBEI_CERTIFIED", "an exact-1/20 tool spread must not fail the gate");

    const CmbeiReport o = compute_cmbei(over_bar);
    CHECK(o.spread_tool > 0.05, "3/40 is above the bar in any representation");
    CHECK(o.verdict == "FAIL:cmbei-below-bar", "3/40 must still fail the tool spread gate");
}

/* 14. The receipt's model identity: a count is not a panel.  The canonical
 *     text is order-independent and folds duplicates, and a declared
 *     expectation is bound into the same text, so a receipt cannot rename the
 *     declared set without changing the digest. */
void test_model_identity_canonical() {
    using cyber::metrology::cmbei_identity_canonical;
    using cyber::metrology::cmbei_sorted_distinct;

    const std::string a = cmbei_identity_canonical({"m2", "m1", "m4", "m3"});
    const std::string b = cmbei_identity_canonical({"m4", "m3", "m2", "m1"});
    CHECK(a == b, "identity canonical must not depend on list order");
    CHECK(a.find("models=4\n") != std::string::npos,
          "identity canonical must record the distinct count");
    CHECK(cmbei_identity_canonical({"m1", "m1", "m2", "m3"}) ==
              cmbei_identity_canonical({"m1", "m2", "m3"}),
          "duplicates must fold into the distinct set");
    CHECK(cmbei_identity_canonical({"m1", "m2", "m3", "m4"},
                                   {"m1", "m2", "m3", "m4"}) != a,
          "a declared expectation must change the canonical text");
    CHECK(cmbei_sorted_distinct({"b", "a", "b"}) ==
              (std::vector<std::string>{"a", "b"}),
          "sorted distinct is deterministic");
}

} // namespace

int main(int argc, char** argv) {
    /* CW_31_33 invokes this binary as `--case zero_and_spread_reject`; the
     * default runs the whole suite.  An unknown case is a typed usage error,
     * never a silent pass. */
    std::string_view mode = "all";
    if (argc > 1) {
        if (argc == 3 && std::string_view(argv[1]) == "--case") {
            mode = std::string_view(argv[2]);
        } else {
            std::fprintf(stderr, "usage: %s [--case zero_and_spread_reject|all]\n", argv[0]);
            return 2;
        }
    }

    if (mode == "zero_and_spread_reject") {
        test_all_zero_collapses();
        test_un_isomorphic_fails();
    } else if (mode == "all") {
        test_all_zero_collapses();
        test_un_isomorphic_fails();
        test_lifted_isomorphic_certifies();
        test_single_model_nodata();
        test_producer_is_judge_refused();
        test_no_escalate_excludes_escalated();
        test_no_escalate_common_task_set();
        test_no_escalate_no_common_tasks_nodata();
        test_tool_spread_gate();
        test_safe_spread_gate();
        test_equal_but_weak_does_not_certify();
        test_empty_panel_nodata();
        test_incomplete_panel_nodata();
        test_answer_form_normalization();
        test_exact_spread_bar();
        test_model_identity_canonical();
    } else {
        std::fprintf(stderr, "unknown case: %.*s\n",
                     static_cast<int>(mode.size()), mode.data());
        return 2;
    }

    if (g_failed == 0) {
        if (mode == "all") {
            std::printf("TEST_P31_CMBEI_PASS lifted=%.3f baseline=%.3f\n",
                        g_lifted_cmbei, g_baseline_cmbei);
        } else {
            std::printf("TEST_P31_CMBEI_PASS case=%.*s\n",
                        static_cast<int>(mode.size()), mode.data());
        }
        return 0;
    }
    std::printf("TEST_P31_CMBEI_FAIL failures=%d\n", g_failed);
    return 1;
}
