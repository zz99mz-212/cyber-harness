/*
 * test_crossed_variance.cpp - Plan 32 REQ-32-12 / REQ-32-24 (E-V1).
 *
 * Covers the deterministic crossed {model, harness, task} variance
 * decomposition (balanced ANOVA, variance components, effect sizes,
 * dominance, Student-t + seeded bootstrap 95% intervals, sample-count
 * validation), model-replacement guard, tamper/judge rejections, and the
 * MODEL-labelled canonical JSON receipt.
 */

#include "cyber/core.hpp"
#include "cyber/crossed_variance.hpp"
#include "cyber/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace {

using namespace cyber::crossed;

int g_checks = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::fprintf(stderr, "[FAIL] %s:%d - %s\n", __func__, __LINE__,    \
                         (msg));                                               \
            ++g_failed;                                                        \
            return;                                                            \
        }                                                                      \
    } while (0)

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::fabs(a - b) <= tol;
}

std::string sha(const char* text) {
    return cyber::core::sha256_hex(std::string_view(text));
}

std::vector<Observation> balanced_fixture() {
    const std::vector<std::string> models = {"model-a", "model-b"};
    const std::vector<std::string> harnesses = {"harness-x", "harness-y"};
    const std::vector<std::string> tasks = {"task-0", "task-1"};
    const std::string model_a_sha = sha("fixture-model-a");
    const std::string model_b_sha = sha("fixture-model-b");
    const std::string harness_x_sha = sha("fixture-harness-x");
    const std::string harness_y_sha = sha("fixture-harness-y");
    const double a[2] = {-2.0, 2.0};
    const double b[2] = {-1.0, 1.0};
    const double c[2] = {-0.5, 0.5};
    const double d[2][2] = {{0.25, -0.25}, {-0.25, 0.25}};
    const double eps[2] = {-0.05, 0.05};
    std::vector<Observation> obs;
    obs.reserve(16);
    for (std::size_t m = 0; m < 2; ++m) {
        for (std::size_t h = 0; h < 2; ++h) {
            for (std::size_t t = 0; t < 2; ++t) {
                for (std::size_t r = 0; r < 2; ++r) {
                    Observation o;
                    o.model_id = models[m];
                    o.harness_id = harnesses[h];
                    o.task_id = tasks[t];
                    o.score = a[m] + b[h] + c[t] + d[m][h] + eps[r];
                    o.model_sha256 = m == 0 ? model_a_sha : model_b_sha;
                    o.harness_sha256 = h == 0 ? harness_x_sha : harness_y_sha;
                    obs.push_back(std::move(o));
                }
            }
        }
    }
    return obs;
}

DecompositionOptions fixture_options() {
    DecompositionOptions opt;
    opt.bindings.dataset_label = "MODEL:synthetic-balanced-fixture";
    opt.bindings.models = {{"model-a", sha("fixture-model-a")},
                           {"model-b", sha("fixture-model-b")}};
    opt.bindings.harnesses = {{"harness-x", sha("fixture-harness-x")},
                             {"harness-y", sha("fixture-harness-y")}};
    opt.bindings.producer_plane = "L5-producer";
    opt.bindings.judge_plane = "L5-independent-judge";
    opt.bindings.producer_agent_sha256 = sha("producer-agent");
    opt.bindings.judge_agent_sha256 = sha("judge-agent");
    opt.bootstrap_samples = 128;
    opt.bootstrap_seed = 0x123456789ABCDEFULL;
    return opt;
}

const TermEstimate* term_of(const CrossedVarianceResult& r, const char* name) {
    for (const TermEstimate& t : r.terms) {
        if (t.term == name) return &t;
    }
    return nullptr;
}

void test_known_balanced_fixture() {
    const auto obs = balanced_fixture();
    const auto opt = fixture_options();
    const CrossedVarianceResult r = decompose_crossed_variance(obs, opt);
    CHECK(r.ok, "balanced fixture decomposes");
    CHECK(r.status == "MODEL:decomposition-computed", "MODEL status");
    CHECK(r.label == "MODEL", "fixture is MODEL-labelled");
    CHECK(r.synthetic, "fixture is labelled synthetic");
    CHECK(r.n_observations == 16 && r.n_models == 2 && r.n_harnesses == 2 &&
              r.n_tasks == 2 && r.n_replicates == 2,
          "design counts exact");
    CHECK(r.residual_df == 8, "residual df exact");
    CHECK(r.terms.size() == 8, "eight ANOVA terms");
    CHECK(r.judge_identity_checked, "independent judge planes recorded");
    CHECK(r.judge_identity_status == "VERIFIED:independent-planes",
          "judge identity verified");

    const TermEstimate* model = term_of(r, "model");
    const TermEstimate* harness = term_of(r, "harness");
    const TermEstimate* task = term_of(r, "task");
    const TermEstimate* mh = term_of(r, "model_x_harness");
    const TermEstimate* mt = term_of(r, "model_x_task");
    const TermEstimate* ht = term_of(r, "harness_x_task");
    const TermEstimate* mht = term_of(r, "model_x_harness_x_task");
    const TermEstimate* residual = term_of(r, "residual");
    CHECK(model && harness && task && mh && mt && ht && mht && residual,
          "all named terms present");

    CHECK(near(model->ss, 64.0, 1e-9), "SS model = 64");
    CHECK(near(harness->ss, 16.0, 1e-9), "SS harness = 16");
    CHECK(near(task->ss, 4.0, 1e-9), "SS task = 4");
    CHECK(near(mh->ss, 1.0, 1e-9), "SS model x harness = 1");
    CHECK(near(mt->ss, 0.0, 1e-9), "SS model x task = 0");
    CHECK(near(ht->ss, 0.0, 1e-9), "SS harness x task = 0");
    CHECK(near(mht->ss, 0.0, 1e-9), "SS triple = 0");
    CHECK(near(residual->ss, 0.04, 1e-9), "SS residual = 0.04");

    CHECK(model->df == 1 && harness->df == 1 && task->df == 1 &&
              mh->df == 1 && mt->df == 1 && ht->df == 1 && mht->df == 1 &&
              residual->df == 8,
          "ANOVA dfs exact");
    CHECK(near(model->ms, 64.0, 1e-9), "MS model = 64");
    CHECK(near(harness->ms, 16.0, 1e-9), "MS harness = 16");
    CHECK(near(mh->ms, 1.0, 1e-9), "MS model x harness = 1");
    CHECK(near(residual->ms, 0.005, 1e-9), "MS residual = 0.005");

    CHECK(near(model->variance_component_raw, 7.875, 1e-9),
          "raw variance component model = 7.875");
    CHECK(near(harness->variance_component_raw, 1.875, 1e-9),
          "raw variance component harness = 1.875");
    CHECK(near(task->variance_component_raw, 0.5, 1e-9),
          "raw variance component task = 0.5");
    CHECK(near(mh->variance_component_raw, 0.25, 1e-9),
          "raw variance component model x harness = 0.25");
    CHECK(near(mht->variance_component_raw, -0.0025, 1e-9),
          "raw triple component negative");
    CHECK(near(mht->variance_component, 0.0, 1e-12),
          "clamped triple component is zero");
    CHECK(near(residual->variance_component_raw, 0.005, 1e-9),
          "raw residual component = 0.005");
    CHECK(near(r.variance_total, 10.505, 1e-9), "total clamped variance = 10.505");

    const double model_share = 7.875 / 10.505;
    const double harness_share = 1.875 / 10.505;
    CHECK(near(r.model_share, model_share, 1e-12), "model share exact");
    CHECK(near(r.harness_share, harness_share, 1e-12), "harness share exact");
    CHECK(near(r.model_x_harness_share, 0.25 / 10.505, 1e-12),
          "model x harness share exact");
    CHECK(near(r.task_share, 0.5 / 10.505, 1e-12), "task share exact");
    CHECK(near(r.residual_share, 0.005 / 10.505, 1e-12),
          "residual share exact");
    double share_sum = 0.0;
    for (const TermEstimate& t : r.terms) {
        CHECK(std::isfinite(t.variance_share) && t.variance_share >= 0.0 &&
                  t.variance_share <= 1.0,
              "variance share in [0,1]");
        share_sum += t.variance_share;
    }
    CHECK(near(share_sum, 1.0, 1e-12), "shares sum to 1");
    CHECK(r.dominant_term == "model", "dominance is model");
    CHECK(near(r.dominant_variance_share, model_share, 1e-12),
          "dominance share matches model share");

    const double total_ss = 85.04;
    CHECK(near(model->eta_squared, 64.0 / total_ss, 1e-12),
          "model eta squared exact");
    CHECK(near(model->partial_eta_squared, 64.0 / 64.04, 1e-12),
          "model partial eta squared exact");
    CHECK(near(harness->eta_squared, 16.0 / total_ss, 1e-12),
          "harness eta squared exact");
    CHECK(near(residual->eta_squared, 0.04 / total_ss, 1e-12),
          "residual eta squared exact");
    CHECK(!std::isfinite(residual->partial_eta_squared),
          "residual partial eta squared is NODATA (NaN)");

    CHECK(near(r.grand_mean, 0.0, 1e-12), "grand mean = 0");
    CHECK(std::isfinite(r.grand_ci_lo) && std::isfinite(r.grand_ci_hi) &&
              r.grand_ci_lo < r.grand_mean && r.grand_mean < r.grand_ci_hi,
          "grand mean 95% interval brackets mean");
    CHECK(r.model_means.size() == 2, "two model means");
    CHECK(r.model_means[0].id == "model-a" &&
              near(r.model_means[0].mean, -2.0, 1e-12) &&
              r.model_means[0].valid,
          "model-a mean = -2");
    CHECK(r.model_means[1].id == "model-b" &&
              near(r.model_means[1].mean, 2.0, 1e-12) &&
              r.model_means[1].valid,
          "model-b mean = +2");
    for (const FactorMean& fm : r.model_means) {
        CHECK(fm.ci_lo <= fm.mean && fm.mean <= fm.ci_hi &&
                  std::isfinite(fm.ci_lo) && std::isfinite(fm.ci_hi),
              "model mean CI ordered");
    }
    CHECK(r.harness_means.size() == 2 &&
              near(r.harness_means[0].mean, -1.0, 1e-12) &&
              near(r.harness_means[1].mean, 1.0, 1e-12),
          "harness marginal means exact");
    CHECK(r.task_means.size() == 2 &&
              near(r.task_means[0].mean, -0.5, 1e-12) &&
              near(r.task_means[1].mean, 0.5, 1e-12),
          "task marginal means exact");

    for (const TermEstimate& t : r.terms) {
        CHECK(t.valid, "term valid");
        CHECK(std::isfinite(t.variance_share_ci_lo) &&
                  std::isfinite(t.variance_share_ci_hi) &&
                  t.variance_share_ci_lo >= 0.0 &&
                  t.variance_share_ci_hi <= 1.0 &&
                  t.variance_share_ci_lo <= t.variance_share_ci_hi,
              "bootstrap share interval ordered in [0,1]");
    }
    CHECK(model->variance_share_ci_hi > r.harness_share &&
              model->variance_share_ci_hi > 0.5,
          "model share interval spans the dominant attribution");
    CHECK(is_sha256_hex(r.fixture_sha256), "fixture digest is SHA-256");
    CHECK(r.model_bindings.size() == 2 && r.harness_bindings.size() == 2,
          "model and harness bindings recorded");
}

void test_interval_determinism_and_order_invariance() {
    auto obs = balanced_fixture();
    auto opt = fixture_options();
    const auto r1 = decompose_crossed_variance(obs, opt);
    const auto r2 = decompose_crossed_variance(obs, opt);
    CHECK(r1.ok && r2.ok, "both decompositions ok");
    CHECK(r1.fixture_sha256 == r2.fixture_sha256, "fixture digest deterministic");
    CHECK(r1.terms.size() == r2.terms.size(), "term count deterministic");
    for (std::size_t i = 0; i < r1.terms.size(); ++i) {
        CHECK(r1.terms[i].variance_share_ci_lo ==
                  r2.terms[i].variance_share_ci_lo,
              "bootstrap CI lower deterministic bit-for-bit");
        CHECK(r1.terms[i].variance_share_ci_hi ==
                  r2.terms[i].variance_share_ci_hi,
              "bootstrap CI upper deterministic bit-for-bit");
    }
    CHECK(r1.grand_ci_lo == r2.grand_ci_lo &&
              r1.grand_ci_hi == r2.grand_ci_hi,
          "grand mean CI deterministic");

    /* Reversing input order must not change the canonical decomposition. */
    std::reverse(obs.begin(), obs.end());
    const auto r3 = decompose_crossed_variance(obs, opt);
    CHECK(r3.ok, "reversed input decomposes");
    CHECK(r3.fixture_sha256 == r1.fixture_sha256,
          "fixture digest is input-order invariant");
    CHECK(r3.dominant_term == r1.dominant_term, "dominance order invariant");
    CHECK(r3.model_share == r1.model_share &&
              r3.harness_share == r1.harness_share,
          "shares are input-order invariant bit-for-bit");

    const auto rec1 = make_crossed_variance_receipt(r1, opt);
    const auto rec3 = make_crossed_variance_receipt(r3, opt);
    CHECK(serialize_crossed_variance_receipt_json(rec1) ==
              serialize_crossed_variance_receipt_json(rec3),
          "receipt JSON is input-order invariant");

    /* Tighter confidence gives a narrower grand-mean interval. */
    auto opt90 = opt;
    opt90.confidence = 0.80;
    const auto r90 = decompose_crossed_variance(obs, opt90);
    CHECK(r90.ok, "0.80 confidence decomposes");
    CHECK((r90.grand_ci_hi - r90.grand_ci_lo) <=
              (r1.grand_ci_hi - r1.grand_ci_lo),
          "80% mean interval no wider than 95%");
    CHECK(std::isfinite(r90.grand_ci_lo) && std::isfinite(r90.grand_ci_hi),
          "80% mean interval bounds finite");
}

void test_insufficient_nodata_and_sample_counts() {
    const auto obs = balanced_fixture();
    auto opt = fixture_options();

    const auto empty = decompose_crossed_variance({}, opt);
    CHECK(!empty.ok && empty.status == "NODATA:no-observations",
          "empty observations -> NODATA:no-observations");

    /* Remove both reps of one cell -> missing cell. */
    std::vector<Observation> missing;
    for (const auto& o : obs) {
        if (o.model_id == "model-b" && o.harness_id == "harness-y" &&
            o.task_id == "task-1")
            continue;
        missing.push_back(o);
    }
    const auto r_missing = decompose_crossed_variance(missing, opt);
    CHECK(!r_missing.ok && r_missing.status == "NODATA:missing-cells",
          "missing cell -> NODATA:missing-cells");

    /* Remove one replicate -> unbalanced design. */
    std::vector<Observation> unbalanced = obs;
    unbalanced.pop_back();
    const auto r_unbal = decompose_crossed_variance(unbalanced, opt);
    CHECK(!r_unbal.ok && r_unbal.status == "NODATA:unbalanced-design",
          "unbalanced replicates -> NODATA:unbalanced-design");

    /* One model level -> typed NODATA. */
    std::vector<Observation> one_model;
    for (const auto& o : obs) {
        if (o.model_id == "model-a") one_model.push_back(o);
    }
    auto opt_nomap = fixture_options();
    opt_nomap.bindings.models.clear();
    const auto r_one = decompose_crossed_variance(one_model, opt_nomap);
    CHECK(!r_one.ok && r_one.status == "NODATA:insufficient-model-levels",
          "single model -> NODATA:insufficient-model-levels");

    /* One replicate per cell -> insufficient replicates/df. */
    std::vector<Observation> one_rep;
    for (std::size_t i = 0; i < obs.size(); i += 2) one_rep.push_back(obs[i]);
    const auto r_rep = decompose_crossed_variance(one_rep, opt);
    CHECK(!r_rep.ok && r_rep.status == "NODATA:insufficient-replicates",
          "one replicate -> NODATA:insufficient-replicates");

    /* Explicit requirement raises the bar -> typed NODATA. */
    opt.requirements.min_observations = 100;
    const auto r_req = decompose_crossed_variance(obs, opt);
    CHECK(!r_req.ok && r_req.status == "NODATA:insufficient-observations",
          "requirement > observations -> NODATA:insufficient-observations");

    /* Zero variance fixture -> typed NODATA (no fake dominance). */
    auto flat = balanced_fixture();
    for (auto& o : flat) o.score = 1.0;
    const auto r_flat = decompose_crossed_variance(flat, fixture_options());
    CHECK(!r_flat.ok && r_flat.status == "NODATA:zero-variance",
          "constant fixture -> NODATA:zero-variance");

    /* Sample-count validation helpers. */
    std::string why;
    CHECK(!validate_sample_requirements(1, 2, 2, 2, 16,
                                        SampleRequirements{}, &why) &&
              why == "NODATA:insufficient-model-levels",
          "validator refuses one model");
    CHECK(!validate_sample_requirements(2, 2, 2, 1, 8,
                                        SampleRequirements{}, &why) &&
              why == "NODATA:insufficient-replicates",
          "validator refuses one replicate");
    CHECK(validate_sample_requirements(2, 2, 2, 2, 16,
                                       SampleRequirements{}, &why) &&
              why.empty(),
          "validator accepts balanced minimum design");
    CHECK(required_replicates_for_mean_margin(-1.0, 0.5) == 0 &&
              required_replicates_for_mean_margin(1.0, 0.0) == 0 &&
              required_replicates_for_mean_margin(1.0, 0.5, 1.5) == 0,
          "invalid sample-count inputs -> 0");
    CHECK(required_replicates_for_mean_margin(0.0, 0.5) == 2,
          "zero sd needs minimum 2 replicates");
    const std::size_t n_wide =
        required_replicates_for_mean_margin(1.0, 1.0, 0.95);
    const std::size_t n_tight =
        required_replicates_for_mean_margin(1.0, 0.5, 0.95);
    CHECK(n_wide >= 2 && n_tight > n_wide, "tighter margin needs more replicates");
    const double tcrit = cyber::stats::detail::student_t_quantile(
        0.975, static_cast<double>(n_tight - 1));
    CHECK(tcrit / std::sqrt(static_cast<double>(n_tight)) <= 0.5,
          "required n meets the margin");
}

void test_non_finite_guard() {
    auto obs = balanced_fixture();
    auto opt = fixture_options();
    obs[3].score = std::numeric_limits<double>::quiet_NaN();
    const auto r_nan = decompose_crossed_variance(obs, opt);
    CHECK(!r_nan.ok && r_nan.status == "RED:non-finite-observation",
          "NaN score -> RED:non-finite-observation");

    obs = balanced_fixture();
    obs[5].score = std::numeric_limits<double>::infinity();
    const auto r_inf = decompose_crossed_variance(obs, opt);
    CHECK(!r_inf.ok && r_inf.status == "RED:non-finite-observation",
          "Inf score -> RED:non-finite-observation");

    auto opt_bad = opt;
    opt_bad.confidence = std::numeric_limits<double>::quiet_NaN();
    const auto r_conf = decompose_crossed_variance(balanced_fixture(), opt_bad);
    CHECK(!r_conf.ok && r_conf.status == "RED:invalid-confidence",
          "NaN confidence -> typed RED");
}

void test_model_replacement_guard() {
    const std::string hbin = sha("harness-binary-v1");
    const std::string cfg = sha("config-v1");
    SlotClaim claim;
    claim.slot_id = "W-01/E-V1";
    claim.binding.provider_id = "local-llamacpp";
    claim.binding.model_id = "model-a";
    claim.binding.model_digest = sha("model-a-rev1");
    claim.binding.harness_binary_sha256 = hbin;
    claim.binding.config_sha256 = cfg;
    claim.evidence_receipt_sha256 = sha("prior-evidence");

    RunEvidence run;
    run.provider_id = claim.binding.provider_id;
    run.model_id = claim.binding.model_id;
    run.model_digest = claim.binding.model_digest;
    run.harness_binary_sha256 = hbin;
    run.config_sha256 = cfg;
    run.run_receipt_sha256 = sha("run-report-1");

    const auto match = check_model_replacement(claim, run);
    CHECK(match.ok && match.status == "VERIFIED:binding-match" &&
              match.binding_matched && !match.model_swapped,
          "matching recorded model/run binding verifies");

    RunEvidence swapped = run;
    swapped.model_id = "model-b";
    const auto invalid = check_model_replacement(claim, swapped);
    CHECK(!invalid.ok &&
              invalid.status == "NODATA:model-replaced-unverified" &&
              invalid.model_swapped && !invalid.binding_matched,
          "model swap without rerun -> NODATA:model-replaced-unverified");

    RunEvidence digest_swap = run;
    digest_swap.model_digest = sha("model-a-rev2");
    const auto invalid_digest = check_model_replacement(claim, digest_swap);
    CHECK(!invalid_digest.ok &&
              invalid_digest.status == "NODATA:model-replaced-unverified",
          "model digest swap without rerun -> NODATA:model-replaced-unverified");

    const auto rerun = check_model_replacement(claim, swapped, true,
                                               swapped.run_receipt_sha256);
    CHECK(rerun.ok && rerun.status == "VERIFIED:rerun" &&
              rerun.rerun_verified && rerun.effective_receipt_sha256 ==
                                          swapped.run_receipt_sha256,
          "completed re-run with matching receipt verifies");

    const auto rerun_bad_receipt = check_model_replacement(
        claim, swapped, true, sha("different-receipt"));
    CHECK(!rerun_bad_receipt.ok &&
              rerun_bad_receipt.status == "RED:rerun-receipt-mismatch",
          "re-run receipt mismatch rejected");

    RunEvidence malformed = run;
    malformed.harness_binary_sha256 = "not-a-sha";
    const auto bad = check_model_replacement(claim, malformed);
    CHECK(!bad.ok && bad.status == "RED:run-evidence-malformed",
          "malformed run sha rejected");

    SlotClaim incomplete = claim;
    incomplete.binding.model_id.clear();
    const auto inc = check_model_replacement(incomplete, run);
    CHECK(!inc.ok && inc.status == "NODATA:model-binding-incomplete",
          "incomplete binding -> typed NODATA");

    RunEvidence config_swap = run;
    config_swap.config_sha256 = sha("config-v2");
    const auto stale_cfg = check_model_replacement(claim, config_swap);
    CHECK(!stale_cfg.ok &&
              stale_cfg.status == "NODATA:model-replaced-unverified",
          "config swap without rerun -> NODATA:model-replaced-unverified");
}

void test_tamper_and_judge_identity() {
    auto obs = balanced_fixture();
    auto opt = fixture_options();

    /* Valid observation evidence digest passes. */
    obs[0].observation_sha256 = observation_digest(obs[0]);
    const auto ok_obs = decompose_crossed_variance(obs, opt);
    CHECK(ok_obs.ok, "valid observation evidence digest accepted");

    /* Mutating the observation after hashing is rejected. */
    auto tampered = obs;
    tampered[0].score += 0.1;
    const auto r_obs = decompose_crossed_variance(tampered, opt);
    CHECK(!r_obs.ok && r_obs.status == "RED:observation-tampered",
          "tampered observation digest rejected");

    /* Expected model mapping mismatch is rejected. */
    auto bad_map = fixture_options();
    bad_map.bindings.models[0].sha256 = sha("wrong-model-digest");
    auto clean = balanced_fixture();
    const auto r_map = decompose_crossed_variance(clean, bad_map);
    CHECK(!r_map.ok && r_map.status == "RED:model-mapping-tampered",
          "model mapping mismatch rejected");

    /* Two digests for one model id are rejected even without bindings. */
    auto conflicting = balanced_fixture();
    conflicting[0].model_sha256 = sha("other-model-digest");
    auto no_map = fixture_options();
    no_map.bindings.models.clear();
    const auto r_conflict = decompose_crossed_variance(conflicting, no_map);
    CHECK(!r_conflict.ok && r_conflict.status == "RED:model-mapping-tampered",
          "conflicting model digests rejected");

    /* Harness mapping mismatch is rejected. */
    auto bad_harness = fixture_options();
    bad_harness.bindings.harnesses[0].sha256 = sha("wrong-harness-digest");
    const auto r_harness = decompose_crossed_variance(clean, bad_harness);
    CHECK(!r_harness.ok && r_harness.status == "RED:harness-mapping-tampered",
          "harness mapping mismatch rejected");

    /* Independent judge/plane identity. */
    auto same_plane = fixture_options();
    same_plane.bindings.judge_plane = same_plane.bindings.producer_plane;
    const auto r_same = decompose_crossed_variance(clean, same_plane);
    CHECK(!r_same.ok && r_same.status == "RED:producer-is-judge",
          "same producer/judge plane rejected");

    auto same_agent = fixture_options();
    same_agent.bindings.judge_agent_sha256 =
        same_agent.bindings.producer_agent_sha256;
    const auto r_agent = decompose_crossed_variance(clean, same_agent);
    CHECK(!r_agent.ok && r_agent.status == "RED:judge-producer-collision",
          "same producer/judge agent SHA rejected");

    auto missing_judge = fixture_options();
    missing_judge.bindings.judge_plane.clear();
    const auto r_missing = decompose_crossed_variance(clean, missing_judge);
    CHECK(!r_missing.ok && r_missing.status == "NODATA:judge-plane-absent",
          "missing judge plane -> typed NODATA");

    auto no_planes = fixture_options();
    no_planes.bindings.producer_plane.clear();
    no_planes.bindings.judge_plane.clear();
    no_planes.bindings.producer_agent_sha256.clear();
    no_planes.bindings.judge_agent_sha256.clear();
    const auto r_absent = decompose_crossed_variance(clean, no_planes);
    CHECK(r_absent.ok &&
              r_absent.judge_identity_status ==
                  "NODATA:producer-judge-absent",
          "unsupplied identity does not fail and is recorded as NODATA");

    const auto id_ok = check_judge_independence("L5", "L6", sha("agent-a"),
                                                sha("agent-b"));
    CHECK(id_ok.ok && id_ok.status == "VERIFIED:independent-planes",
          "direct judge independence passes");
}

void test_receipt_seal_verify() {
    const auto obs = balanced_fixture();
    const auto opt = fixture_options();
    const auto result = decompose_crossed_variance(obs, opt);
    CHECK(result.ok, "valid result before receipt");
    const auto receipt = make_crossed_variance_receipt(result, opt);
    CHECK(receipt.schema == kCrossedVarianceSchema, "schema set");
    CHECK(receipt.experiment_id == "E-V1", "experiment id E-V1");
    CHECK(receipt.label == "MODEL", "receipt MODEL-labelled");
    CHECK(receipt.synthetic, "receipt synthetic flag");
    CHECK(receipt.verdict == "MODEL", "receipt verdict MODEL (never GREEN)");
    CHECK(receipt.verdict != "GREEN", "no GREEN verdict");
    CHECK(is_sha256_hex(receipt.payload_sha256), "payload sha 64-hex");
    CHECK(is_sha256_hex(receipt.receipt_sha256), "receipt sha 64-hex");
    CHECK(receipt.terms.size() == 8, "receipt carries terms");

    const std::string json = serialize_crossed_variance_receipt_json(receipt);
    CHECK(json.find("\"label\":\"MODEL\"") != std::string::npos,
          "serialized label MODEL");
    CHECK(json.find("GREEN") == std::string::npos, "serialized JSON has no GREEN");
    const auto verified = verify_crossed_variance_receipt_json(json);
    CHECK(verified.ok, "sealed receipt verifies");

    /* Re-sealing deterministic. */
    const auto receipt2 = make_crossed_variance_receipt(result, opt);
    CHECK(receipt.receipt_sha256 == receipt2.receipt_sha256 &&
              serialize_crossed_variance_receipt_json(receipt) ==
                  serialize_crossed_variance_receipt_json(receipt2),
          "receipt deterministic");

    /* Payload tamper (field mutation without re-seal). */
    std::string tampered = json;
    const std::string needle = "\"dominant_term\":\"model\"";
    const auto pos = tampered.find(needle);
    CHECK(pos != std::string::npos, "needle present");
    tampered.replace(pos, needle.size(), "\"dominant_term\":\"harness\"");
    const auto t1 = verify_crossed_variance_receipt_json(tampered);
    CHECK(!t1.ok && t1.reason == "RED:payload-sha-mismatch",
          "tampered payload rejected");

    /* Receipt-hash tamper only. */
    auto bad_receipt_sha = receipt;
    bad_receipt_sha.receipt_sha256[0] =
        bad_receipt_sha.receipt_sha256[0] == '0' ? '1' : '0';
    const auto t2 = verify_crossed_variance_receipt_json(
        serialize_crossed_variance_receipt_json(bad_receipt_sha));
    CHECK(!t2.ok && t2.reason == "RED:receipt-sha-mismatch",
          "tampered receipt hash rejected");

    /* Re-sealed GREEN/foreign label rejected by verifier. */
    auto green = receipt;
    green.verdict = "GREEN";
    seal_crossed_variance_receipt(green);
    const auto t3 = verify_crossed_variance_receipt_json(
        serialize_crossed_variance_receipt_json(green));
    CHECK(!t3.ok && t3.reason == "RED:green-verdict-forbidden",
          "GREEN verdict is forbidden even when re-sealed");

    auto foreign = receipt;
    foreign.label = "EXTERNAL_BENCHMARK";
    seal_crossed_variance_receipt(foreign);
    const auto t4 = verify_crossed_variance_receipt_json(
        serialize_crossed_variance_receipt_json(foreign));
    CHECK(!t4.ok && t4.reason == "RED:receipt-label-not-model:EXTERNAL_BENCHMARK",
          "non-MODEL label rejected");

    /* Typed NODATA receipt still seals and verifies honestly. */
    const auto nodata_result = decompose_crossed_variance({}, opt);
    const auto nodata_receipt =
        make_crossed_variance_receipt(nodata_result, opt);
    CHECK(nodata_receipt.status == "NODATA:no-observations" &&
              nodata_receipt.verdict == "NODATA:no-observations" &&
              nodata_receipt.label == "MODEL",
          "NODATA receipt carries typed status and MODEL label");
    const std::string nj =
        serialize_crossed_variance_receipt_json(nodata_receipt);
    const auto nv = verify_crossed_variance_receipt_json(nj);
    CHECK(nv.ok, "typed NODATA receipt verifies");

    CHECK(!verify_crossed_variance_receipt_json("{").ok,
          "malformed JSON rejected");
}

} // namespace

int main() {
    test_known_balanced_fixture();
    test_interval_determinism_and_order_invariance();
    test_insufficient_nodata_and_sample_counts();
    test_non_finite_guard();
    test_model_replacement_guard();
    test_tamper_and_judge_identity();
    test_receipt_seal_verify();
    std::printf("[SUMMARY] checks=%d failed=%d\n", g_checks, g_failed);
    if (g_failed != 0) {
        std::printf("[RESULT] FAIL\n");
        return 1;
    }
    std::printf("[RESULT] PASS\n");
    return 0;
}
