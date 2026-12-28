/*
 * Plan 13 REQ-A13-03/04 matched-control tests for SDM and Hopfield.
 *
 * The model lab is compiled into this TU (same convention as
 * tests/test_model_lab.cpp), so the new harness is tested against the
 * production source file without touching shared build files.
 */

#include "cyber/capability.hpp"
#include "cyber/model_lab.hpp"

#include "../src/cognitive/model_lab.cpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::modellab;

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

SdmControlConfig sdm_tie_config() {
    SdmControlConfig c;
    c.address_bits = 32;
    c.data_bits = 8;
    c.locations = 8;
    c.hamming_radius = 32;
    c.stored_patterns = 1;
    c.trials = 8;
    c.noise_flips = 0;
    c.seed = 0x13A13D3DULL;
    c.control_lists = 4;
    c.control_nprobe = 2;
    c.sesoi = 0.02;
    c.alpha = 0.05;
    c.min_samples = 8;
    return c;
}

SdmControlConfig sdm_control_wins_config() {
    SdmControlConfig c;
    c.address_bits = 16;
    c.data_bits = 8;
    c.locations = 8;
    c.hamming_radius = 16;
    c.stored_patterns = 8;
    c.trials = 8;
    c.noise_flips = 0;
    c.seed = 0x13A13D40ULL;
    c.control_lists = 4;
    c.control_nprobe = 2;
    c.sesoi = 0.02;
    c.alpha = 0.05;
    c.min_samples = 8;
    return c;
}

HopfieldControlConfig hopfield_base_config() {
    HopfieldControlConfig c;
    c.key_dim = 8;
    c.pattern_slots = 16;
    c.stream_length = 8;
    c.distinct_items = 8;
    c.queries = 16;
    c.query_noise = 0.0;
    c.beta = 8.0f;
    c.hopfield_min_prob = 0.5f;
    c.control_min_cosine = 0.5f;
    c.seed = 0x13A13F1EULL;
    c.sesoi = 0.02;
    c.alpha = 0.05;
    c.min_samples = 8;
    return c;
}

void test_sdm_matched_equal_bytes_and_determinism() {
    const SdmControlConfig cfg = sdm_tie_config();
    const SdmControlResult a = evaluate_sdm_against_control(cfg);
    const SdmControlResult b = evaluate_sdm_against_control(cfg);

    CHECK(a.evaluated);
    CHECK(a.sdm_valid);
    CHECK(a.control_valid);
    CHECK(a.bytes_matched);
    CHECK(!a.cutwire_red);
    CHECK(a.sdm_bytes > 0);
    CHECK(a.control_bytes == a.sdm_bytes);
    CHECK(a.samples == cfg.trials);
    CHECK(a.tost.valid);
    CHECK(a.sdm_recall_cp.valid);
    CHECK(a.control_recall_cp.valid);
    CHECK(a.sdm_recall_cp.lo <= a.sdm_recall + 1e-12);
    CHECK(a.sdm_recall <= a.sdm_recall_cp.hi + 1e-12);
    CHECK(a.control_recall_cp.lo <= a.control_recall + 1e-12);
    CHECK(a.control_recall <= a.control_recall_cp.hi + 1e-12);
    CHECK(a.all_finite);
    CHECK(std::isfinite(a.sdm_recall));
    CHECK(std::isfinite(a.control_recall));
    CHECK(std::isfinite(a.mean_recall_diff));
    CHECK(std::isfinite(a.sdm_work_units_per_query));
    CHECK(std::isfinite(a.control_work_units_per_query));
    CHECK(std::isfinite(a.sdm_latency_us_per_query) &&
          a.sdm_latency_us_per_query >= 0.0);
    CHECK(std::isfinite(a.control_latency_us_per_query) &&
          a.control_latency_us_per_query >= 0.0);
    CHECK(a.claim_tag.find("no_quantum_speedup_claimed") != std::string::npos);

    /* One stored pattern with all locations active is recovered exactly by
     * both; the paired difference is 0 -> TOST equivalence, no win claim. */
    CHECK(a.sdm_recall == 1.0);
    CHECK(a.control_recall == 1.0);
    CHECK(a.verdict == "TIE_WITHIN_SESOI");
    CHECK(a.tost.non_inferior);
    CHECK(!a.advantage_claimed);
    CHECK(a.retire_recommended);

    /* Determinism of the deterministic fields and verdict. */
    CHECK(a.verdict == b.verdict);
    CHECK(a.sdm_hits == b.sdm_hits);
    CHECK(a.control_hits == b.control_hits);
    CHECK(a.total_probes == b.total_probes);
    CHECK(a.sdm_bytes == b.sdm_bytes);
    CHECK(a.control_bytes == b.control_bytes);
    CHECK(a.sdm_recall == b.sdm_recall);
    CHECK(a.control_recall == b.control_recall);
    CHECK(a.mean_recall_diff == b.mean_recall_diff);
    CHECK(a.tost.p_lower == b.tost.p_lower);
    CHECK(a.tost.p_upper == b.tost.p_upper);
    CHECK(a.tost.ci_lo == b.tost.ci_lo);
    CHECK(a.tost.ci_hi == b.tost.ci_hi);
    CHECK(a.sdm_work_units_per_query == b.sdm_work_units_per_query);
    CHECK(a.control_work_units_per_query == b.control_work_units_per_query);
}

void test_sdm_decoy_more_bytes_rejected() {
    const SdmControlConfig cfg = sdm_tie_config();
    const SdmControlResult matched = evaluate_sdm_against_control(cfg);
    CHECK(matched.sdm_bytes > 1);

    /* Decoy: SDM keeps its bytes while the control receives one byte less. */
    SdmControlConfig decoy = cfg;
    decoy.control_byte_budget = matched.sdm_bytes - 1;
    const SdmControlResult r = evaluate_sdm_against_control(decoy);
    CHECK(r.verdict == kPlan13RedSdmBytesUnmatched);
    CHECK(std::string(kPlan13RedSdmBytesUnmatched) ==
          "RED:CW_A13_SDM_BYTES_UNMATCHED");
    CHECK(r.cutwire_red);
    CHECK(!r.bytes_matched);
    CHECK(!r.advantage_claimed);
    CHECK(r.retire_recommended);
    CHECK(!r.evaluated);
    CHECK(r.control_bytes < r.sdm_bytes);
    CHECK(r.control_bytes == matched.sdm_bytes - 1);
    CHECK(r.sdm_bytes == matched.sdm_bytes);

    /* Control given more bytes is also not an equal-byte comparison. */
    SdmControlConfig over = cfg;
    over.control_byte_budget = matched.sdm_bytes + 64;
    const SdmControlResult r2 = evaluate_sdm_against_control(over);
    CHECK(r2.verdict == kPlan13NoDataControlBytesUnmatched);
    CHECK(!r2.bytes_matched);
    CHECK(!r2.cutwire_red);
    CHECK(!r2.advantage_claimed);
    CHECK(!r2.evaluated);
}

void test_sdm_control_wins_and_tost_inequality() {
    const SdmControlConfig cfg = sdm_control_wins_config();
    const SdmControlResult r = evaluate_sdm_against_control(cfg);
    CHECK(r.evaluated);
    CHECK(r.bytes_matched);
    CHECK(r.tost.valid);
    CHECK(r.control_recall > r.sdm_recall);
    CHECK(r.mean_recall_diff < -cfg.sesoi);
    CHECK(r.tost.ci_hi < -cfg.sesoi);
    CHECK(!r.tost.non_inferior);
    CHECK(r.verdict == "CONTROL_WINS");
    CHECK(!r.advantage_claimed);
    CHECK(r.retire_recommended);
    CHECK(!r.cutwire_red);
    CHECK(r.all_finite);
}

void test_sdm_nodata_paths() {
    SdmControlConfig cfg = sdm_tie_config();

    cfg.control_enabled = false;
    const SdmControlResult not_run = evaluate_sdm_against_control(cfg);
    CHECK(not_run.verdict == kPlan13NoDataControlNotRun);
    CHECK(std::string(kPlan13NoDataControlNotRun) == "NODATA:control-not-run");
    CHECK(!not_run.evaluated);
    CHECK(!not_run.advantage_claimed);
    CHECK(!not_run.cutwire_red);
    CHECK(!not_run.all_finite);

    cfg = sdm_tie_config();
    cfg.trials = 3; /* below min_samples=8 */
    const SdmControlResult tiny = evaluate_sdm_against_control(cfg);
    CHECK(tiny.verdict == kPlan13NoDataInsufficientSamples);
    CHECK(std::string(kPlan13NoDataInsufficientSamples) ==
          "NODATA:insufficient-samples");
    CHECK(!tiny.evaluated);
    CHECK(!tiny.advantage_claimed);
    CHECK(!tiny.cutwire_red);

    cfg = sdm_tie_config();
    cfg.sesoi = std::numeric_limits<double>::quiet_NaN();
    const SdmControlResult nan_sesoi = evaluate_sdm_against_control(cfg);
    CHECK(nan_sesoi.verdict == kPlan13NoDataInvalidConfig);
    CHECK(!nan_sesoi.evaluated);
    CHECK(!nan_sesoi.advantage_claimed);

    cfg = sdm_tie_config();
    cfg.alpha = 0.75;
    const SdmControlResult bad_alpha = evaluate_sdm_against_control(cfg);
    CHECK(bad_alpha.verdict == kPlan13NoDataInvalidConfig);

    cfg = sdm_tie_config();
    cfg.address_bits = 0;
    const SdmControlResult bad_bits = evaluate_sdm_against_control(cfg);
    CHECK(bad_bits.verdict == kPlan13NoDataInvalidConfig);
}

void test_hopfield_equal_kv_bytes_free_lunch_and_determinism() {
    const HopfieldControlConfig cfg = hopfield_base_config();
    const HopfieldControlResult a = evaluate_hopfield_against_controls(cfg);
    const HopfieldControlResult b = evaluate_hopfield_against_controls(cfg);

    CHECK(a.evaluated);
    CHECK(a.hopfield_valid);
    CHECK(a.lru_valid);
    CHECK(a.h2o_valid);
    CHECK(a.bytes_matched);
    CHECK(a.hopfield_bytes > 0);
    CHECK(a.lru_bytes == a.hopfield_bytes);
    CHECK(a.h2o_bytes == a.hopfield_bytes);
    CHECK(a.samples == cfg.queries);
    CHECK(a.tost_vs_lru.valid);
    CHECK(a.tost_vs_h2o.valid);
    CHECK(a.hopfield_utility_cp.valid);
    CHECK(a.lru_utility_cp.valid);
    CHECK(a.h2o_utility_cp.valid);
    CHECK(a.hopfield_utility_cp.lo <= a.hopfield_utility + 1e-12);
    CHECK(a.hopfield_utility <= a.hopfield_utility_cp.hi + 1e-12);
    CHECK(a.all_finite);
    CHECK(a.claim_tag.find("no_quantum_speedup_claimed") != std::string::npos);

    /* Equal bytes and no matched TOST/SESOI advantage -> RED free lunch and a
     * retire recommendation; a claim is never emitted. */
    CHECK(a.cutwire_red);
    CHECK(a.retire_recommended);
    CHECK(!a.advantage_claimed);
    CHECK(a.verdict == kPlan13RedHopfieldFreeLunch);
    CHECK(std::string(kPlan13RedHopfieldFreeLunch) ==
          "RED:CW_A13_HOPFIELD_FREE_LUNCH");
    if (a.advantage_claimed) {
        CHECK(a.bytes_matched);
        CHECK(a.tost_vs_lru.valid && a.tost_vs_h2o.valid);
        CHECK(a.samples >= cfg.min_samples);
    }

    CHECK(a.verdict == b.verdict);
    CHECK(a.hopfield_hits == b.hopfield_hits);
    CHECK(a.lru_hits == b.lru_hits);
    CHECK(a.h2o_hits == b.h2o_hits);
    CHECK(a.hopfield_bytes == b.hopfield_bytes);
    CHECK(a.lru_bytes == b.lru_bytes);
    CHECK(a.h2o_bytes == b.h2o_bytes);
    CHECK(a.hopfield_utility == b.hopfield_utility);
    CHECK(a.lru_utility == b.lru_utility);
    CHECK(a.h2o_utility == b.h2o_utility);
    CHECK(a.mean_diff_vs_lru == b.mean_diff_vs_lru);
    CHECK(a.mean_diff_vs_h2o == b.mean_diff_vs_h2o);
    CHECK(a.tost_vs_lru.ci_lo == b.tost_vs_lru.ci_lo);
    CHECK(a.tost_vs_h2o.ci_lo == b.tost_vs_h2o.ci_lo);
}

void test_hopfield_control_wins_and_free_lunch() {
    HopfieldControlConfig cfg = hopfield_base_config();
    cfg.beta = 1.0f;
    cfg.hopfield_min_prob = 0.9f;
    const HopfieldControlResult r = evaluate_hopfield_against_controls(cfg);
    CHECK(r.evaluated);
    CHECK(r.bytes_matched);
    CHECK(r.tost_vs_lru.valid);
    CHECK(r.tost_vs_h2o.valid);
    CHECK(r.hopfield_utility < r.lru_utility);
    CHECK(r.hopfield_utility < r.h2o_utility);
    CHECK(r.mean_diff_vs_lru < -cfg.sesoi);
    CHECK(r.mean_diff_vs_h2o < -cfg.sesoi);
    CHECK(r.cutwire_red);
    CHECK(r.retire_recommended);
    CHECK(!r.advantage_claimed);
    CHECK(r.verdict == kPlan13RedHopfieldFreeLunch);
    CHECK(r.reason == "control-wins-at-equal-kv-bytes");
    CHECK(r.all_finite);
}

void test_hopfield_decoy_and_nodata_paths() {
    const HopfieldControlConfig base = hopfield_base_config();
    const HopfieldControlResult matched = evaluate_hopfield_against_controls(base);
    CHECK(matched.hopfield_bytes > 1);

    /* Decoy: Hopfield has more KV bytes than the control -> RED free lunch. */
    HopfieldControlConfig decoy = base;
    decoy.control_byte_budget = matched.hopfield_bytes - 1;
    const HopfieldControlResult under = evaluate_hopfield_against_controls(decoy);
    CHECK(under.verdict == kPlan13RedHopfieldFreeLunch);
    CHECK(under.cutwire_red);
    CHECK(under.retire_recommended);
    CHECK(!under.bytes_matched);
    CHECK(!under.advantage_claimed);
    CHECK(!under.evaluated);
    CHECK(under.lru_bytes < under.hopfield_bytes);

    /* Explicit control slots that exceed Hopfield bytes are unmatched NODATA. */
    HopfieldControlConfig over_slots = base;
    over_slots.lru_slots = base.pattern_slots + 1;
    const HopfieldControlResult over =
        evaluate_hopfield_against_controls(over_slots);
    CHECK(over.verdict == kPlan13NoDataControlBytesUnmatched);
    CHECK(!over.bytes_matched);
    CHECK(!over.advantage_claimed);
    CHECK(!over.evaluated);

    HopfieldControlConfig off = base;
    off.control_enabled = false;
    const HopfieldControlResult not_run = evaluate_hopfield_against_controls(off);
    CHECK(not_run.verdict == kPlan13NoDataControlNotRun);
    CHECK(!not_run.evaluated);
    CHECK(!not_run.advantage_claimed);
    CHECK(!not_run.cutwire_red);

    HopfieldControlConfig tiny = base;
    tiny.queries = 3; /* below min_samples=8 */
    const HopfieldControlResult small =
        evaluate_hopfield_against_controls(tiny);
    CHECK(small.verdict == kPlan13NoDataInsufficientSamples);
    CHECK(!small.evaluated);
    CHECK(!small.advantage_claimed);
    CHECK(!small.cutwire_red);

    HopfieldControlConfig nan = base;
    nan.sesoi = std::numeric_limits<double>::quiet_NaN();
    CHECK(evaluate_hopfield_against_controls(nan).verdict ==
          kPlan13NoDataInvalidConfig);

    HopfieldControlConfig inf_beta = base;
    inf_beta.beta = std::numeric_limits<float>::infinity();
    CHECK(evaluate_hopfield_against_controls(inf_beta).verdict ==
          kPlan13NoDataInvalidConfig);

    HopfieldControlConfig bad_noise = base;
    bad_noise.query_noise = -0.5;
    CHECK(evaluate_hopfield_against_controls(bad_noise).verdict ==
          kPlan13NoDataInvalidConfig);

    HopfieldControlConfig bad_alpha = base;
    bad_alpha.alpha = 0.0;
    CHECK(evaluate_hopfield_against_controls(bad_alpha).verdict ==
          kPlan13NoDataInvalidConfig);
}

void test_retirement_record_is_typed_and_closed() {
    const Plan13Mechanism mechanisms[] = {Plan13Mechanism::Sdm,
                                          Plan13Mechanism::Hopfield};
    for (const Plan13Mechanism mechanism : mechanisms) {
        const Plan13Retirement r = plan13_retirement(mechanism);
        CHECK(r.mechanism == mechanism);
        CHECK(r.state == Plan13MechanismState::Retired);
        CHECK(!r.production_enabled);
        CHECK(!r.advantage_allowed);
        CHECK(!plan13_mechanism_enabled(mechanism));
        CHECK(std::string(r.disable_flag).rfind("CYBER_PLAN13_", 0) == 0);
        CHECK(std::string(r.verdict) != "GREEN");
        CHECK(std::string(r.verdict).find("ADVANTAGE") == std::string::npos);
        CHECK(std::string(r.reason) != "advantage");
        CHECK(std::string(plan13_mechanism_state_name(r.state)) == "Retired");
    }

    /* The record is the same decision the matched controls produced. */
    SdmControlConfig sdm_cfg = sdm_tie_config();
    const SdmControlResult sdm = evaluate_sdm_against_control(sdm_cfg);
    CHECK(sdm.retire_recommended);
    CHECK(!sdm.advantage_claimed);
    CHECK(std::string(plan13_retirement(Plan13Mechanism::Sdm).verdict) ==
          sdm.verdict);

    HopfieldControlConfig hop_cfg = hopfield_base_config();
    const HopfieldControlResult hop =
        evaluate_hopfield_against_controls(hop_cfg);
    CHECK(hop.retire_recommended);
    CHECK(!hop.advantage_claimed);
    CHECK(std::string(plan13_retirement(Plan13Mechanism::Hopfield).verdict) ==
          hop.verdict);

    /* An unknown mechanism is quarantined NODATA, never silently enabled. */
    const Plan13Retirement unknown = plan13_retirement(Plan13Mechanism::Count);
    CHECK(unknown.state == Plan13MechanismState::Quarantined);
    CHECK(!unknown.production_enabled);
    CHECK(!unknown.advantage_allowed);
    CHECK(!plan13_mechanism_enabled(Plan13Mechanism::Count));
    CHECK(std::string(unknown.verdict) == "NODATA:unknown-mechanism");
}

void test_production_selector_retires_frontier_paths() {
    /* Default routing: a retired mechanism falls back to its matched control. */
    const Plan13MemorySelection sdm_route = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::Sdm);
    CHECK(sdm_route.frontier_requested);
    CHECK(!sdm_route.frontier_selected);
    CHECK(sdm_route.retired);
    CHECK(!sdm_route.cutwire_red);
    CHECK(!sdm_route.advantage_claimed);
    CHECK(sdm_route.selected == Plan13MemoryBackend::IvfHnsw);
    CHECK(sdm_route.verdict == "RETIRED");
    CHECK(sdm_route.disable_flag == "CYBER_PLAN13_SDM");

    const Plan13MemorySelection hop_route = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Hopfield);
    CHECK(hop_route.frontier_requested);
    CHECK(!hop_route.frontier_selected);
    CHECK(hop_route.retired);
    CHECK(!hop_route.cutwire_red);
    CHECK(!hop_route.advantage_claimed);
    CHECK(hop_route.selected == Plan13MemoryBackend::Lru);
    CHECK(hop_route.verdict == "RETIRED");
    CHECK(hop_route.disable_flag == "CYBER_PLAN13_HOPFIELD");

    /* The classical controls are selected directly, never as a frontier win. */
    const Plan13MemorySelection ivf = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::IvfHnsw);
    CHECK(ivf.selected == Plan13MemoryBackend::IvfHnsw);
    CHECK(!ivf.frontier_requested && !ivf.retired);
    CHECK(!ivf.advantage_claimed && !ivf.cutwire_red);
    const Plan13MemorySelection lru = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Lru);
    CHECK(lru.selected == Plan13MemoryBackend::Lru);
    const Plan13MemorySelection h2o = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::H2o);
    CHECK(h2o.selected == Plan13MemoryBackend::H2o);

    /* Forcing a retired mechanism is the matching cut-wire: RED, no backend,
     * no advantage. */
    const Plan13MemorySelection sdm_forced = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::Sdm, true);
    CHECK(sdm_forced.cutwire_red);
    CHECK(!sdm_forced.advantage_claimed);
    CHECK(!sdm_forced.frontier_selected);
    CHECK(sdm_forced.selected == Plan13MemoryBackend::None);
    CHECK(sdm_forced.verdict == "RED:CW_A13_TOST_UNGATED");

    const Plan13MemorySelection hop_forced = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Hopfield, true);
    CHECK(hop_forced.cutwire_red);
    CHECK(!hop_forced.advantage_claimed);
    CHECK(!hop_forced.frontier_selected);
    CHECK(hop_forced.selected == Plan13MemoryBackend::None);
    CHECK(hop_forced.verdict == kPlan13RedHopfieldFreeLunch);

    /* Unpaired use/backend is typed NODATA, not a guessed route. */
    const Plan13MemorySelection wrong_use = plan13_select_memory_backend(
        Plan13MemoryUse::EpisodicRetrieval, Plan13MemoryBackend::Hopfield);
    CHECK(wrong_use.verdict == "NODATA:invalid-config");
    CHECK(wrong_use.selected == Plan13MemoryBackend::None);
    CHECK(!wrong_use.advantage_claimed);
    const Plan13MemorySelection wrong_backend = plan13_select_memory_backend(
        Plan13MemoryUse::KvEviction, Plan13MemoryBackend::Sdm);
    CHECK(wrong_backend.verdict == "NODATA:invalid-config");
    CHECK(wrong_backend.selected == Plan13MemoryBackend::None);

    /* Exhaustive no-false-advantage sweep: no use, backend or force flag may
     * ever yield an advantage claim, and a retired frontier is never selected. */
    const Plan13MemoryUse uses[] = {Plan13MemoryUse::EpisodicRetrieval,
                                    Plan13MemoryUse::KvEviction};
    const Plan13MemoryBackend backends[] = {
        Plan13MemoryBackend::None,     Plan13MemoryBackend::Sdm,
        Plan13MemoryBackend::Hopfield, Plan13MemoryBackend::IvfHnsw,
        Plan13MemoryBackend::Lru,      Plan13MemoryBackend::H2o};
    for (const Plan13MemoryUse use : uses) {
        for (const Plan13MemoryBackend backend : backends) {
            for (const bool force : {false, true}) {
                const Plan13MemorySelection sel =
                    plan13_select_memory_backend(use, backend, force);
                CHECK(!sel.advantage_claimed);
                CHECK(!(sel.retired && sel.frontier_selected));
                if (sel.frontier_selected) {
                    CHECK(sel.selected == Plan13MemoryBackend::Sdm ||
                          sel.selected == Plan13MemoryBackend::Hopfield);
                }
                if (sel.cutwire_red) {
                    CHECK(sel.selected == Plan13MemoryBackend::None);
                    CHECK(sel.retired);
                }
                CHECK(!std::string(plan13_memory_use_name(sel.use)).empty());
                CHECK(!std::string(plan13_memory_backend_name(sel.selected))
                           .empty());
            }
        }
    }
}

void test_production_capability_probes_observe_controls() {
    using namespace cyber::capability;
    const char* const ids[] = {
        "cognitive.sdm_equal_byte_control",
        "cognitive.hopfield_equal_kv_control",
    };
    const CapabilityRegistry shipped = build_default_registry();
    CapabilityRegistry probe_reg;
    for (const char* id : ids) {
        const Capability* found = nullptr;
        for (const auto& cap : shipped.all()) {
            if (cap.id == id) { found = &cap; break; }
        }
        CHECK(found != nullptr);
        CHECK(found->probe == ProbeKind::Behaviour);
        CHECK(found->state == CapState::NoData);
        CHECK(found->nodata_reason == "behaviour-probe-not-run-in-this-process");
        if (found != nullptr) probe_reg.add(*found);
    }

    SelfCheckProbes probes;
    const SelfCheckReport report = run_self_check(probe_reg, probes);
    CHECK(report.ok);
    CHECK(report.admissible == 2);
    CHECK(report.nodata == 0);
    CHECK(report.exit_code == 0);

    std::string receipts[2];
    for (size_t i = 0; i < 2; ++i) {
        const std::string id = ids[i];
        const std::string key = "\"id\":\"" + id + "\"";
        const size_t at = report.json.find(key);
        CHECK(at != std::string::npos);
        if (at == std::string::npos) continue;
        const size_t close = report.json.find('}', at);
        CHECK(close != std::string::npos);
        const std::string seg = report.json.substr(at, close - at);
        CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos);
        CHECK(seg.find("\"probe_kind\":\"Behaviour\"") != std::string::npos);
        const size_t rk = seg.find("\"receipt\":\"");
        CHECK(rk != std::string::npos);
        if (rk != std::string::npos) {
            const size_t rs = rk + 11;
            const size_t re = seg.find('"', rs);
            receipts[i] = seg.substr(rs, re - rs);
            CHECK(receipts[i].size() == 64);
            for (const char c : receipts[i]) {
                CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
            }
        }
    }
    CHECK(receipts[0] != receipts[1]);
    CHECK(!receipts[0].empty() && !receipts[1].empty());

    /* The observation is deterministic: a second run binds the same state. */
    const SelfCheckReport again = run_self_check(probe_reg, probes);
    CHECK(again.ok);
    for (size_t i = 0; i < 2; ++i) {
        const std::string key = "\"id\":\"" + std::string(ids[i]) + "\"";
        const size_t at = again.json.find(key);
        CHECK(at != std::string::npos);
        if (at == std::string::npos) continue;
        const size_t close = again.json.find('}', at);
        const std::string seg = again.json.substr(at, close - at);
        const size_t rk = seg.find("\"receipt\":\"");
        CHECK(rk != std::string::npos);
        if (rk != std::string::npos) {
            const size_t rs = rk + 11;
            const size_t re = seg.find('"', rs);
            CHECK(seg.substr(rs, re - rs) == receipts[i]);
        }
    }
}

} // namespace

int main() {
    test_sdm_matched_equal_bytes_and_determinism();
    test_sdm_decoy_more_bytes_rejected();
    test_sdm_control_wins_and_tost_inequality();
    test_sdm_nodata_paths();
    test_hopfield_equal_kv_bytes_free_lunch_and_determinism();
    test_hopfield_control_wins_and_free_lunch();
    test_hopfield_decoy_and_nodata_paths();
    test_retirement_record_is_typed_and_closed();
    test_production_selector_retires_frontier_paths();
    test_production_capability_probes_observe_controls();

    std::printf("plan13 sdm/hopfield controls: %d checks, %d failures\n",
                g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
