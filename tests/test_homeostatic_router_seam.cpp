// SPDX-License-Identifier: MIT
// New owned P2-H4 test: opt-in default-OFF homeostatic router seam cutwires.
#include "cyber/homeostatic_router_seam.hpp"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace cyber::router::homeostatic;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("FAIL: %s\n", name);
    }
}

HomeostaticProfile prof(const std::string& provider, const std::string& model, double tps,
                        uint64_t weights, double q, double fact, double arith, double instr,
                        double story, double load_ms = 100.0, uint32_t ctx = 4096) {
    HomeostaticProfile p;
    p.provider = provider;
    p.model = model;
    p.tier = (weights > 1000000ULL) ? 1 : 0;
    p.context_length = ctx;
    p.weights_bytes = weights;
    p.load_ms = load_ms;
    p.tokens_per_sec = tps;
    p.quality = q;
    p.family_quality[0] = fact;
    p.family_quality[1] = arith;
    p.family_quality[2] = instr;
    p.family_quality[3] = story;
    return p;
}

HomeostaticSeamConfig base_cfg() {
    HomeostaticSeamConfig c;
    c.enabled = true;
    c.require_telemetry = true;
    c.fail_closed = true;
    c.profiles.push_back(prof("lmstudio", "small-4b", 197.0, 19000000ULL, 0.75, 0.875, 0.125, 0.875, 0.875, 131.0));
    c.profiles.push_back(prof("lmstudio", "large-1b", 3.83, 1246255456ULL, 1.0, 0.875, 0.875, 0.875, 0.875, 2253.0));
    return c;
}

HomeostaticTelemetry good_tel() {
    HomeostaticTelemetry t;
    t.load_valid = true;
    t.loadavg_1m = 16.0;
    t.ncpu = 16;
    t.mem_valid = true;
    t.mem_total_bytes = 38ULL << 30;
    t.mem_available_bytes = 20ULL << 30;
    t.cpu_temp_valid = true;
    t.cpu_temp_c = 68.0;
    t.gpu_temp_valid = true;
    t.gpu_temp_c = 30.0;
    return t;
}

std::vector<HomeostaticCandidate> cands() {
    return {{"lmstudio", "small-4b", 40.0, "fit"}, {"cloud", "other", 50.0, "fit"},
            {"lmstudio", "large-1b", 20.0, "fit"}};
}

} // namespace

int main() {
    // 1. Default OFF cutwire: env unset/off => applied=false, no I/O.

    unsetenv("CYBER_HOMEOSTATIC_ROUTER");
    unsetenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG");
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        const auto r = route_from_env(req, cands());
        check(!r.applied, "env-unset-identity");
        check(!r.ok && !r.refused, "env-unset-no-refusal");
        check(r.reason == "OK:seam-disabled-identity", "env-unset-reason");
        check(r.selected_index == -1, "env-unset-no-selection");
    }
    setenv("CYBER_HOMEOSTATIC_ROUTER", "0", 1);
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        const auto r = route_from_env(req, cands());
        check(!r.applied, "env-zero-identity");
    }
    // 2. Enabled without config => fail-closed typed refusal.
    setenv("CYBER_HOMEOSTATIC_ROUTER", "1", 1);
    unsetenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG");
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        const auto r = route_from_env(req, cands());
        check(r.applied && r.refused && !r.ok, "env-on-missing-config-refused");
        check(r.reason == "NODATA:homeostatic-router-config-missing", "env-on-missing-config-reason");
        check(!r.receipt_sha256.empty(), "env-on-missing-config-receipt");
    }
    // 3. Unreadable / invalid config fail-closed.
    setenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG", "/tmp/cyber_harness_definitely-not-a-config-p2h4.tsv", 1);
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        const auto r = route_from_env(req, cands());
        check(r.applied && r.refused && r.reason == "NODATA:homeostatic-router-config-unreadable",
              "env-unreadable-config-refused");
    }
    const std::string bad_path = "/tmp/cyber_harness_p2h4_bad_seam_config.tsv";
    {
        std::ofstream f(bad_path, std::ios::trunc);
        f << "lmstudio|small-4b|0|4096|19000000|131|197|0.75\n";
    }
    setenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG", bad_path.c_str(), 1);
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        const auto r = route_from_env(req, cands());
        check(r.applied && r.refused && r.reason == "RED:homeostatic-config-invalid-profile-line",
              "env-bad-config-refused");
    }
    // 4. Config validation cutwires.
    {
        HomeostaticSeamConfig c = base_cfg();
        c.enabled = false;
        check(!config_valid(c), "config-disabled-invalid");
        c = base_cfg();
        c.fail_closed = false;
        std::string e;
        check(!config_valid(c, &e) && e == "RED:homeostatic-fail-closed-required",
              "config-fail-closed-required");
        c = base_cfg();
        c.profiles.clear();
        check(!config_valid(c), "config-empty-profiles");
        c = base_cfg();
        c.deny_cpu_temp_c = 70.0;
        c.soft_cpu_temp_c = 80.0;
        check(!config_valid(c), "config-threshold-order");
        c = base_cfg();
        c.max_load_per_core = 5.0;
        c.deny_load_per_core = 4.0;
        check(!config_valid(c), "config-load-order");
        c = base_cfg();
        c.profiles[0].tokens_per_sec = 0.0;
        check(!config_valid(c), "config-bad-profile-tps");
        c = base_cfg();
        c.profiles[0].weights_bytes = 0;
        check(!config_valid(c), "config-bad-profile-weights");
    }
    // 5. Config parser valid TSV + comments.
    {
        const std::string path = "/tmp/cyber_harness_p2h4_good_seam_config.tsv";
        {
            std::ofstream f(path, std::ios::trunc);
            f << "# P2-H4 test profiles\n";
            f << "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            f << "lmstudio|large-1b|1|128000|1246255456|2253|3.83|1.0|0.875,0.875,0.875,0.875\n";
        }
        HomeostaticSeamConfig c;
        std::string e;
        const bool ok = detail::parse_config_text([&]() {
            std::ifstream f(path);
            std::stringstream ss;
            ss << f.rdbuf();
            return ss.str();
        }(), c, &e);
        check(ok, "config-parse-valid");
        check(c.profiles.size() == 2 && c.profiles[1].model == "large-1b", "config-parse-fields");
    }
    // 6. Telemetry fail-closed cutwires (injected telemetry).
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        const auto c = base_cfg();
        auto t = good_tel();
        t.mem_valid = false;
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.applied && r.refused && r.reason == "NODATA:telemetry-missing-memory", "telemetry-missing-mem");
        t = good_tel();
        t.cpu_temp_valid = false;
        t.gpu_temp_valid = false;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:telemetry-missing-temperature", "telemetry-missing-temp");
        t = good_tel();
        t.load_valid = false;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:telemetry-missing-load", "telemetry-missing-load");
    }
    // 7. Hard thermal/load/memory deny never selects a model.
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        const auto c = base_cfg();
        auto t = good_tel();
        t.cpu_temp_c = 95.0;
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "RED:thermal-trip" && r.selected_index == -1, "hard-thermal-deny");
        t = good_tel();
        t.gpu_temp_c = 95.0;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "RED:thermal-trip", "hard-gpu-thermal-deny");
        t = good_tel();
        t.loadavg_1m = 16.0 * 4.5;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:load-denied", "hard-load-deny");
        t = good_tel();
        t.mem_available_bytes = 128ULL << 20;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:memory-insufficient", "hard-memory-deny");
    }
    // 8. Normal selection: arithmetic -> large; fact -> small (cost-aware); only matched rows.
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        const auto c = base_cfg();
        const auto t = good_tel();
        const auto cs = cands();
        auto r = apply_homeostatic_seam(req, cs, t, c);
        check(r.applied && r.ok && !r.refused, "fact-admitted");
        check(r.selected_model == "small-4b", "fact-selects-small");
        check(r.selected_index == 0, "fact-selected-index-maps-input");
        req.task_class = "arithmetic_math";
        r = apply_homeostatic_seam(req, cs, t, c);
        check(r.ok && r.selected_model == "large-1b", "arith-selects-large");
        // cloud candidate is never selected because no configured profile matches it.
        for (int i = 0; i < 4; ++i) {
            req.task_class = (i == 0) ? "fact_qa" : (i == 1) ? "arithmetic" : (i == 2) ? "instruction" : "story";
            r = apply_homeostatic_seam(req, cs, t, c);
            check(r.ok && r.selected_provider == "lmstudio" && r.selected_model != "other",
                  "only-matched-ranked-candidates");
        }
        // no matching candidates => typed refusal.
        std::vector<HomeostaticCandidate> only_cloud = {{"cloud", "other", 1.0, "fit"}};
        r = apply_homeostatic_seam(req, only_cloud, t, c);
        check(r.refused && r.reason == "NODATA:homeostatic-no-matching-model", "no-matching-model-refusal");
    }
    // 9. Load pressure fallback selects smallest feasible; fallback off refuses.
    {
        HomeostaticRequest req;
        req.task_class = "arithmetic";
        req.context_tokens = 64;
        auto c = base_cfg();
        auto t = good_tel();
        t.loadavg_1m = 16.0 * 2.6; // > max_load_per_core 2.45, < deny 4.0
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.ok && r.fallback && r.admission == "load-fallback", "load-pressure-fallback");
        check(r.selected_model == "small-4b", "load-fallback-smallest");
        c.fallback_on_load_pressure = false;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:load-fallback-unavailable", "load-fallback-disabled-refused");
    }
    // 10. Memory pressure fallback.
    {
        HomeostaticRequest req;
        req.task_class = "arithmetic";
        req.context_tokens = 64;
        auto c = base_cfg();
        auto t = good_tel();
        t.mem_total_bytes = 1ULL << 30;
        t.mem_available_bytes = 600ULL << 20; // >= min 512MiB but large weights+headroom won't fit
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.ok && r.fallback && r.memory_pressure, "memory-pressure-fallback");
        check(r.selected_model == "small-4b", "memory-fallback-smallest");
        c.fallback_on_memory_pressure = false;
        r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:memory-fallback-unavailable", "memory-fallback-disabled");
    }
    // 11. Soft thermal pressure adds cost penalty (does not deny).
    {
        HomeostaticRequest req;
        req.task_class = "arithmetic";
        req.context_tokens = 64;
        auto c = base_cfg();
        auto t = good_tel();
        t.cpu_temp_c = 85.0; // >= soft 82, < deny 90
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.ok && r.thermal_pressure && r.admission == "thermal-throttled-admitted",
              "soft-thermal-admitted");
    }
    // 12. Context infeasible / empty candidates / deterministic receipt / mutation.
    {
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 200000;
        const auto c = base_cfg();
        const auto t = good_tel();
        auto r = apply_homeostatic_seam(req, cands(), t, c);
        check(r.refused && r.reason == "NODATA:homeostatic-no-matching-model", "context-infeasible");
        req.context_tokens = 64;
        r = apply_homeostatic_seam(req, {}, t, c);
        check(r.refused, "empty-candidates-refused");
        const auto r1 = apply_homeostatic_seam(req, cands(), t, c);
        const auto r2 = apply_homeostatic_seam(req, cands(), t, c);
        check(r1.ok && r2.ok && r1.receipt_sha256 == r2.receipt_sha256, "deterministic-receipt");
        check(r1.receipt_sha256.size() == 64, "receipt-sha256-len");
        auto t2 = t;
        t2.cpu_temp_c = 70.0;
        const auto r3 = apply_homeostatic_seam(req, cands(), t2, c);
        check(r3.receipt_sha256 != r1.receipt_sha256, "receipt-mutation-detected");
    }
    // 13. Enabled valid config through production env entry reads live telemetry.
    {
        const std::string path = "/tmp/cyber_harness_p2h4_good_seam_config.tsv";
        {
            std::ofstream f(path, std::ios::trunc);
            f << "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            f << "lmstudio|large-1b|1|128000|1246255456|2253|3.83|1.0|0.875,0.875,0.875,0.875\n";
        }
        setenv("CYBER_HOMEOSTATIC_ROUTER", "1", 1);
        setenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG", path.c_str(), 1);
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        const auto r = route_from_env(req, cands());
        check(r.applied, "env-valid-applied");
        check(r.reason != "OK:seam-disabled-identity", "env-valid-not-identity");
        check(!r.receipt_sha256.empty(), "env-valid-receipt");
        // Refusal or admission both honest depending on live host telemetry.
        check((r.ok && r.selected_model == "small-4b") || r.refused, "env-valid-fail-closed-or-ok");
    }

    // 14. P2-H5 additive feature-quality / safe-minimum / dwell / budget cutwires.
    {
        const std::string fcfg_path = "/tmp/cyber_harness_p2h5_good_feature_config.tsv";
        {
            std::ofstream f(fcfg_path, std::ios::trunc);
            f << "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            f << "lmstudio|large-1b|1|128000|1246255456|2253|3.83|1.0|0.875,0.875,0.875,0.875\n";
            f << "@model|lmstudio|small-4b|-2.0|0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n";
            f << "@model|lmstudio|large-1b|2.0|0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n";
            f << "@policy|0.10|0|0|0|1.0\n";
        }
        HomeostaticSeamConfig c;
        std::string e;
        const std::string text = [&]() { std::ifstream f(fcfg_path); std::stringstream ss; ss << f.rdbuf(); return ss.str(); }();
        const bool ok = detail::parse_config_text(text, c, &e);
        check(ok, "feature-config-parse-valid");
        check(ok && c.feature_policy_enabled && c.quality_margin == 0.10, "feature-config-policy-fields");
        check(ok && c.profiles[0].has_feature_model && c.profiles[1].has_feature_model, "feature-config-models");
        HomeostaticRequest req;
        req.task_class = "fact_qa";
        req.context_tokens = 64;
        req.feature_count = 16;
        for (int i = 0; i < 16; ++i) req.features[i] = 0.0;
        const auto t = good_tel();
        const auto cs = cands();
        auto r = apply_homeostatic_seam(req, cs, t, c);
        check(r.applied && r.ok, "feature-policy-admitted");
        check(r.selected_model == "large-1b", "feature-policy-picks-higher-quality-outside-margin");
        check(r.selected_predicted_quality > 0.8, "feature-policy-quality-reported");
        // Mutation of feature vector changes receipt (features are receipt-bound).
        auto req_mut = req;
        req_mut.features[0] = 0.25;
        const auto r_mut = apply_homeostatic_seam(req_mut, cs, t, c);
        check(r_mut.receipt_sha256 != r.receipt_sha256, "feature-receipt-mutation-sensitive");
        // Safe minimum: wider margin admits cheap small as within margin.
        auto c_wide = c;
        c_wide.quality_margin = 0.80;
        r = apply_homeostatic_seam(req, cs, t, c_wide);
        check(r.ok && r.selected_model == "small-4b", "feature-policy-safe-minimum-within-margin");
        // Dwell gate: resident large (candidate index 2) within margin, safe-minimum small blocked.
        req.previous_model_index = 2;
        req.requests_since_switch = 0;
        auto c_dwell = c_wide;
        c_dwell.min_dwell_requests = 2;
        r = apply_homeostatic_seam(req, cs, t, c_dwell);
        check(r.ok && r.selected_model == "large-1b" && r.dwell_gated, "feature-policy-dwell-blocks-downshift");
        req.requests_since_switch = 2;
        r = apply_homeostatic_seam(req, cs, t, c_dwell);
        check(r.ok && r.selected_model == "small-4b" && !r.dwell_gated, "feature-policy-dwell-releases");
        // Rolling switch cap blocks when window count reached.
        req.requests_since_switch = 10;
        req.switches_in_window = 4;
        auto c_win = c_wide;
        c_win.min_dwell_requests = 0;
        c_win.max_switches_per_window = 4;
        c_win.switch_window_requests = 20;
        r = apply_homeostatic_seam(req, cs, t, c_win);
        check(r.ok && r.selected_model == "large-1b" && r.dwell_gated, "feature-policy-switch-cap-blocks");
        // Budget gate: large cannot fit budget -> budget fallback to small; if
        // even small cannot fit -> typed budget refusal with no model.
        req.previous_model_index = -1;
        req.remaining_budget_ms = 400.0;
        r = apply_homeostatic_seam(req, cs, t, c);
        check(r.ok && r.selected_model == "small-4b" && r.budget_gated,
              "feature-policy-budget-aware-fallback-to-small");
        req.remaining_budget_ms = 5.0;
        r = apply_homeostatic_seam(req, cs, t, c);
        check(r.refused && !r.ok && r.selected_index == -1 &&
              r.reason == "NODATA:homeostatic-budget-exhausted" && r.budget_gated,
              "feature-policy-budget-exhausted-refusal");
        req.remaining_budget_ms = -1.0;
        // Config validation rejects malformed @model / @policy lines.
        {
            std::string bad = "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            bad += "@model|lmstudio|small-4b|0|1,2,3\n";
            HomeostaticSeamConfig bc; std::string be;
            check(!detail::parse_config_text(bad, bc, &be) &&
                  be == "RED:homeostatic-feature-model-weight-count", "feature-config-bad-weight-count");
            bad = "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            bad += "@model|lmstudio|missing|0|0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n";
            check(!detail::parse_config_text(bad, bc, &be) &&
                  be == "RED:homeostatic-feature-model-unknown-profile", "feature-config-unknown-profile");
            bad = "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n";
            bad += "@policy|2.0|0|0|0|1.0\n";
            check(!detail::parse_config_text(bad, bc, &be), "feature-config-bad-policy-margin");
        }
        // Legacy 9-col configs leave enhanced path disabled (unchanged baseline).
        {
            const std::string legacy = "lmstudio|small-4b|0|4096|19000000|131|197|0.75|0.875,0.125,0.875,0.875\n"
                                       "lmstudio|large-1b|1|128000|1246255456|2253|3.83|1.0|0.875,0.875,0.875,0.875\n";
            HomeostaticSeamConfig lc; std::string le;
            check(detail::parse_config_text(legacy, lc, &le) && !lc.feature_policy_enabled,
                  "legacy-config-feature-policy-disabled");
        }
        std::remove(fcfg_path.c_str());
    }

    unsetenv("CYBER_HOMEOSTATIC_ROUTER");
    unsetenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG");
    std::remove(bad_path.c_str());
    std::remove("/tmp/cyber_harness_p2h4_good_seam_config.tsv");
    std::printf("test_homeostatic_router_seam: passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
