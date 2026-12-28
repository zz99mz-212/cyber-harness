/*
 * test_model_iso_profile.cpp - cyber::iso Layer 2 (Plan 31, REQ-31-24).
 *
 *   - an unobserved model carries the Beta(1, 1) prior lower bound and the
 *     typed absence NODATA:uncalibrated;
 *   - a model that fails 30% of observations has a strictly lower capability
 *     LCB than a healthy one;
 *   - the effective context cliff moves down when high-context bins fail;
 *   - the split-conformal q_hat equals a hand-sorted residual quantile;
 *   - save -> destroy -> load is byte-identical (canonical SHA-256).
 */

#include "cyber/model_iso_profile.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::iso;

namespace {

int g_failed = 0;
int g_checks = 0;

void expect(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        std::cerr << "  [FAIL] " << what << "\n";
        ++g_failed;
    }
}

bool nearly_equal(double a, double b, double eps = 1e-12) {
    const double scale =
        std::max(1.0, std::max(std::abs(a), std::abs(b)));
    return std::abs(a - b) <= eps * scale;
}

IsoObservation make_obs(const std::string& provider, const std::string& model,
                        uint64_t prompt_tokens, bool sealed, double predicted) {
    IsoObservation obs;
    obs.provider             = provider;
    obs.model                = model;
    obs.prompt_tokens        = prompt_tokens;
    obs.reasoning_tokens     = 10;
    obs.code_tokens          = 100;
    obs.tool_ir_valid        = sealed;
    obs.patch_applied_cleanly = sealed;
    obs.compiled_first_try   = sealed;
    obs.hallucinated_symbol  = !sealed;
    obs.p6_sealed            = sealed;
    obs.predicted_p_seal     = predicted;
    return obs;
}

void test_prior_and_unobserved() {
    std::cout << "prior_and_unobserved\n";

    const BetaPosterior prior{};
    expect(prior.trials() == 0, "Beta(1,1) has zero trials");
    expect(nearly_equal(prior.mean(), 0.5), "Beta(1,1) mean is 0.5");
    expect(nearly_equal(prior.stddev(), std::sqrt(1.0 / 12.0)),
           "Beta(1,1) stddev is sqrt(1/12)");
    expect(nearly_equal(prior.lcb(), 0.5 - 1.645 * std::sqrt(1.0 / 12.0)),
           "Beta(1,1) LCB is mean - z*stddev");
    expect(prior.lcb() > 0.0 && prior.lcb() < 0.5,
           "prior LCB is non-vacuous");

    BetaPosterior updated{};
    updated.update(true);
    expect(updated.trials() == 1, "one update is one trial");
    expect(nearly_equal(updated.mean(), 2.0 / 3.0), "one success mean is 2/3");
    expect(updated.lcb() > prior.lcb(), "evidence raises the LCB");

    const ModelIsoProfile fresh{};
    expect(fresh.effective_context_cliff == 0,
           "default cliff is 0 (NODATA:uncalibrated)");
    expect(!fresh.context_cliff_calibrated(),
           "default profile is not calibrated");

    CalibrationMatrix matrix;
    const ModelIsoProfile unseen =
        matrix.profile_or_conservative_prior("acme", "never-seen");
    expect(unseen.calibration_state == "NODATA:uncalibrated",
           "unobserved model is NODATA:uncalibrated");
    expect(!unseen.capability_index().has_value(),
           "unobserved model has no capability index (never 0.5/0.9)");
    expect(!unseen.context_cliff_calibrated(),
           "conservative prior is not a calibration");
    expect(unseen.live_observations == 0, "unobserved model has zero observations");
    expect(!unseen.probed, "unobserved model was never probed");

    const double expected =
        0.30 * prior.lcb() + 0.25 * prior.lcb() + 0.20 * prior.lcb() +
        0.15 * prior.lcb() + 0.10 * prior.lcb();
    expect(nearly_equal(unseen.capability_lcb(), expected),
           "unobserved capability LCB equals the prior lower bound");
    expect(unseen.capability_lcb() > 0.0 && unseen.capability_lcb() < 0.5,
           "prior capability LCB is non-vacuous");

    const ModelIsoProfile other =
        matrix.profile_or_conservative_prior("acme", "also-unseen");
    expect(nearly_equal(other.capability_lcb(), unseen.capability_lcb()),
           "every unobserved model shares the same prior LCB");
}

void test_degraded_lower_lcb() {
    std::cout << "degraded_lower_lcb\n";

    CalibrationMatrix healthy;
    CalibrationMatrix degraded;
    for (int i = 0; i < 100; ++i) {
        IsoObservation obs = make_obs("p", "healthy", 1024, true, 0.9);
        healthy.observe(obs);

        obs.model = "degraded";
        const bool fail = (i % 10) < 3; /* exactly 30% failures */
        obs.tool_ir_valid         = !fail;
        obs.patch_applied_cleanly = !fail;
        obs.compiled_first_try    = !fail;
        obs.hallucinated_symbol   = fail;
        obs.p6_sealed             = !fail;
        degraded.observe(obs);
    }

    const ModelIsoProfile h =
        healthy.profile_or_conservative_prior("p", "healthy");
    const ModelIsoProfile d =
        degraded.profile_or_conservative_prior("p", "degraded");

    expect(h.live_observations == 100 && d.live_observations == 100,
           "both models saw 100 observations");
    expect(h.calibration_state == "MEASURED" &&
               d.calibration_state == "MEASURED",
           "observed models are MEASURED");
    expect(d.capability_lcb() < h.capability_lcb(),
           "30% failures lower the capability LCB");
    expect(h.capability_index().has_value() && d.capability_index().has_value(),
           "observed models expose a capability index");
    expect(*d.capability_index() < *h.capability_index(),
           "degraded capability index is lower");
    expect(h.capability_lcb() > 0.9, "healthy LCB is high");
    expect(d.capability_lcb() < 0.75, "degraded LCB is clearly lower");
    expect(d.ast_patch_accuracy.trials() == 100 &&
               h.ast_patch_accuracy.trials() == 100,
           "each observation is one posterior trial");
    expect(d.first_try_compile.mean() < h.first_try_compile.mean(),
           "degraded first-try compile mean is lower");
}

void test_context_cliff() {
    std::cout << "context_cliff\n";

    CalibrationMatrix matrix;
    ModelIsoProfile probe;
    probe.provider              = "p";
    probe.model                 = "cliff";
    probe.nominal_window_tokens = 262144;
    matrix.record_probe(probe);

    for (int i = 0; i < 6; ++i) {
        matrix.observe(make_obs("p", "cliff", 4096, true, 0.9));
    }
    const ModelIsoProfile low_ctx =
        matrix.profile_or_conservative_prior("p", "cliff");
    expect(low_ctx.effective_context_cliff == 262144,
           "no degraded high bin keeps the nominal cliff");
    expect(low_ctx.ctx_bin_accuracy[0].trials() == 6,
           "low-context successes land in bin 0");

    for (int i = 0; i < 5; ++i) {
        matrix.observe(make_obs("p", "cliff", 65536, false, 0.9));
    }
    const ModelIsoProfile high_ctx =
        matrix.profile_or_conservative_prior("p", "cliff");
    expect(high_ctx.ctx_bin_accuracy[4].trials() == 5,
           "high-context failures land in bin 4");
    expect(high_ctx.effective_context_cliff == kContextBinUpperTokens[3],
           "cliff moves down to the bin below the degraded one");
    expect(high_ctx.effective_context_cliff < low_ctx.effective_context_cliff,
           "cliff strictly decreased");
    expect(high_ctx.context_cliff_calibrated(),
           "a measured cliff is calibrated");
}

void test_conformal_q_hat() {
    std::cout << "conformal_q_hat\n";

    CalibrationMatrix matrix;
    const double predicted[] = {0.5, 0.25, 0.75, 0.9, 0.9};
    const bool   sealed[]    = {false, false, false, true, true};
    for (size_t i = 0; i < 5; ++i) {
        matrix.observe(make_obs("p", "conformal", 4096, sealed[i], predicted[i]));
    }

    /* Residuals: 0.5, 0.25, 0.75, 0, 0 -> sorted 0, 0, 0.25, 0.5, 0.75.
     * n = 5, rank = ceil(0.90 * 6) = 6 -> index 5 clamped to 4 -> 0.75. */
    const ModelIsoProfile five =
        matrix.profile_or_conservative_prior("p", "conformal");
    expect(five.conformal_q_hat == 0.75,
           "q_hat matches the hand-sorted residual quantile");
    expect(matrix.residual_count("p", "conformal") == 5,
           "residual series keeps every sample");

    matrix.observe(make_obs("p", "conformal", 4096, false, 1.0));
    const ModelIsoProfile six =
        matrix.profile_or_conservative_prior("p", "conformal");
    expect(six.conformal_q_hat == 1.0,
           "a larger residual moves q_hat to the new maximum");
    expect(six.conformal_q_hat > five.conformal_q_hat,
           "q_hat strictly increased");
}

void test_round_trip() {
    std::cout << "save_load_round_trip\n";

    auto matrix = std::make_unique<CalibrationMatrix>();

    ModelIsoProfile probe;
    probe.provider                    = "prov\"ider";
    probe.model                       = "mod\\el\n";
    probe.dialect                     = DialectFamily::SubqSavantReasoning;
    probe.reasoning_channel           = ReasoningChannel::SeparateField;
    probe.supports_wire_grammar        = true;
    probe.supports_wire_json_schema    = false;
    probe.supports_reasoning_effort    = true;
    probe.allowed_efforts             = {"low", "high", "max"};
    probe.fixed_temperature           = 1.0;
    probe.nominal_window_tokens       = 131072;
    probe.effective_context_cliff     = 65536;
    probe.effective_horizon_steps     = 6;
    probe.calibrated_hole_cap_tok     = 512;
    probe.tool_ir_compliance          = BetaPosterior{11.0, 3.0};
    probe.ast_patch_accuracy          = BetaPosterior{7.0, 5.0};
    probe.diff_anchor_accuracy        = BetaPosterior{9.0, 2.0};
    probe.first_try_compile           = BetaPosterior{13.0, 4.0};
    probe.non_hallucination           = BetaPosterior{17.0, 1.0};
    for (size_t i = 0; i < kContextBins; ++i) {
        probe.ctx_bin_accuracy[i].alpha = 1.0 + static_cast<double>(i);
        probe.ctx_bin_accuracy[i].beta  = 2.0 + static_cast<double>(i);
    }
    probe.conformal_q_hat               = 0.375;
    probe.mean_reasoning_overhead_ratio = 0.125;
    probe.probed                       = true;
    probe.live_observations            = 42;
    probe.probe_receipt_sha256         = "deadbeef";
    probe.calibration_state            = "MEASURED";
    matrix->record_probe(probe);

    /* A second profile grown purely from observations, with residuals in
     * several context bins. */
    for (int i = 0; i < 12; ++i) {
        matrix->observe(make_obs("p2", "grown", 1024ULL << (i % 5), (i % 3) != 0,
                                 0.25 * static_cast<double>(i % 4)));
    }

    CalibrationMatrix empty;
    CalibrationMatrix empty_again;
    const std::string before = matrix->canonical_sha256();
    const std::string json   = matrix->to_json();
    expect(!before.empty(), "canonical SHA-256 is non-empty");
    expect(empty.canonical_sha256() == empty_again.canonical_sha256(),
           "canonical SHA-256 is deterministic");
    expect(before != empty.canonical_sha256(), "populated matrix differs from empty");
    expect(matrix->profile_count() == 2, "two profiles recorded");
    expect(matrix->residual_count("p2", "grown") == 12,
           "residual series serialised");

    matrix.reset();
    auto loaded = CalibrationMatrix::from_json(json);
    expect(loaded != nullptr, "canonical JSON loads");
    if (loaded != nullptr) {
        expect(loaded->to_json() == json, "JSON round trip is byte-identical");
        expect(loaded->canonical_sha256() == before,
               "canonical SHA-256 survives destroy -> load");
        expect(loaded->profile_count() == 2, "profile count survives");
        expect(loaded->residual_count("p2", "grown") == 12,
               "residual series survives");
        const ModelIsoProfile restored =
            loaded->profile_or_conservative_prior(probe.provider, probe.model);
        expect(restored.dialect == probe.dialect, "dialect survives");
        expect(restored.reasoning_channel == probe.reasoning_channel,
               "reasoning channel survives");
        expect(restored.fixed_temperature.has_value() &&
                   *restored.fixed_temperature == 1.0,
               "fixed temperature survives");
        expect(restored.ctx_bin_accuracy[7].alpha == 8.0 &&
                   restored.ctx_bin_accuracy[7].beta == 9.0,
               "context bin posteriors survive");
    }

    /* File save -> destroy -> load. */
    std::filesystem::path path = "/tmp/opencode";
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    if (ec) path = std::filesystem::temp_directory_path(ec);
    path /= "model_iso_profile_roundtrip.json";
    auto for_file = CalibrationMatrix::from_json(json);
    expect(for_file != nullptr, "rebuilt matrix for file round trip");
    if (for_file != nullptr) {
        expect(for_file->save(path.string()), "matrix saves to disk");
        for_file.reset();
        auto from_file = CalibrationMatrix::load(path.string());
        expect(from_file != nullptr, "matrix loads from disk");
        if (from_file != nullptr) {
            expect(from_file->canonical_sha256() == before,
                   "file round trip is byte-identical");
        }
        std::filesystem::remove(path, ec);
    }

    /* Typed failure: never a partially parsed matrix. */
    expect(CalibrationMatrix::from_json("not json") == nullptr,
           "garbage is rejected");
    expect(CalibrationMatrix::from_json("{\"schema\":\"wrong\"}") == nullptr,
           "schema mismatch is rejected");
    expect(CalibrationMatrix::from_json(json.substr(0, json.size() / 2)) == nullptr,
           "truncated document is rejected");
    expect(!CalibrationMatrix::load("/tmp/opencode/does-not-exist.json"),
           "absent file loads nothing");
}

void test_save_json_contract_roundtrip() {
    std::cout << "save_json_load_json_contracts\n";

    CalibrationMatrix matrix;

    // Fixture 1: a probed, measured profile with a calibrated cliff.
    ModelIsoProfile probed;
    probed.provider                 = "subq";
    probed.model                    = "savant-1.4";
    probed.dialect                  = DialectFamily::SubqSavantReasoning;
    probed.reasoning_channel        = ReasoningChannel::SeparateField;
    probed.supports_reasoning_effort = true;
    probed.allowed_efforts          = {"low", "high", "max"};
    probed.fixed_temperature        = 1.0;
    probed.nominal_window_tokens    = 131072;
    probed.effective_context_cliff  = 65536;
    probed.effective_horizon_steps   = 6;
    probed.calibrated_hole_cap_tok   = 512;
    probed.tool_ir_compliance       = BetaPosterior{11.0, 3.0};
    probed.ast_patch_accuracy       = BetaPosterior{7.0, 5.0};
    probed.diff_anchor_accuracy     = BetaPosterior{9.0, 2.0};
    probed.first_try_compile        = BetaPosterior{13.0, 4.0};
    probed.non_hallucination        = BetaPosterior{17.0, 1.0};
    probed.probed                   = true;
    probed.live_observations        = 42;
    probed.probe_receipt_sha256     = "deadbeef";
    probed.calibration_state        = "MEASURED";
    matrix.record_probe(probed);

    // Fixture 2: a conservative, still-uncalibrated profile.
    ModelIsoProfile uncalibrated;
    uncalibrated.provider = "openai";
    uncalibrated.model    = "compat-unseen";
    uncalibrated.dialect  = DialectFamily::OpenAiCompatBearer;
    matrix.record_probe(uncalibrated);

    // Fixture 3: a profile grown purely from live observations.
    for (int i = 0; i < 12; ++i) {
        matrix.observe(make_obs("llama", "cpp-grown", 1024ULL << (i % 5),
                                (i % 3) != 0, 0.25 * static_cast<double>(i % 4)));
    }

    const std::string before_sha = matrix.canonical_sha256();
    const std::string document   = matrix.save_json();
    expect(!document.empty(), "save_json returns a document");

    auto restored = CalibrationMatrix::load_json(document);
    expect(restored != nullptr, "load_json accepts the document");
    if (restored == nullptr) return;

    expect(restored->canonical_sha256() == before_sha,
           "canonical SHA-256 is identical after save_json -> load_json");
    expect(restored->save_json() == document, "saved document is byte-identical");
    expect(restored->profile_count() == 3, "three fixture profiles survive");

    const char* providers[] = {"subq", "openai", "llama"};
    const char* models[]    = {"savant-1.4", "compat-unseen", "cpp-grown"};
    for (size_t i = 0; i < 3; ++i) {
        const ModelIsoProfile a =
            matrix.profile_or_conservative_prior(providers[i], models[i]);
        const ModelIsoProfile b =
            restored->profile_or_conservative_prior(providers[i], models[i]);
        expect(a.calibration_state == b.calibration_state, "state contract survives");
        expect(nearly_equal(a.capability_lcb(), b.capability_lcb()),
               "capability LCB contract survives");
        expect(a.capability_index().has_value() == b.capability_index().has_value(),
               "capability index presence survives");
        if (a.capability_index().has_value()) {
            expect(nearly_equal(*a.capability_index(), *b.capability_index()),
                   "capability index value survives");
        }
        expect(a.context_cliff_calibrated() == b.context_cliff_calibrated(),
               "context cliff contract survives");
    }
}

} // namespace

int main() {
    std::cout << "model_iso_profile tests\n";
    test_prior_and_unobserved();
    test_degraded_lower_lcb();
    test_context_cliff();
    test_conformal_q_hat();
    test_round_trip();
    test_save_json_contract_roundtrip();
    std::cout << "Summary: " << (g_checks - g_failed) << " passed, " << g_failed
              << " failed (" << g_checks << " checks)\n";
    return g_failed == 0 ? 0 : 1;
}
