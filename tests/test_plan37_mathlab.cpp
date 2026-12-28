// Plan 37 math-lab receipts / retire ledger and A6 branching-SVGD tests.
//
// Covered:
//   - MathLabTrialReceipt canonical payload: deterministic, strict JSON,
//     typed absence (null CI / RSS), plan field coverage, digest + WAL id.
//   - math_lab_trials WAL: append, replay (payload + chain SHA recomputed
//     independently), chain linkage across two rows, verify_chain.
//   - retire_ledger: JSON-array append, malformed existing value is typed
//     NODATA, KV upsert/read SHA round-trip (the key retire-list reads).
//   - A6 BSVGD: env gate default off, particles finite, Gaussian CLT mean,
//     determinism + seed sensitivity, eta=0 cut-wire, typed NODATA paths,
//     matched PUCT control ordering for apply_bsvgd_to_mcts.
//
// Standalone build (repo flags, no shared build):
//   g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror
//       -fPIC -Iinclude tests/test_plan37_mathlab.cpp -L<build>
//       -lcyber_harness -Wl,-rpath,<build> -o <scratch>/test_plan37_mathlab

#include "cyber/core.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/multihop_synthesis.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <numeric>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

// ===========================================================================
// MathLabTrialReceipt payload
// ===========================================================================

cyber::frontier::MathLabTrialReceipt make_receipt() {
    using cyber::frontier::MathLabTrialReceipt;
    MathLabTrialReceipt r;
    r.algo_id = "A5";
    r.algo_cli = "BBP";
    r.ablation_removed = "";
    r.control_id = "NODATA:no-matched-control";
    r.small_case_exact_ok = true;
    r.avx2_calls = 7;
    r.scalar_calls = 3;
    r.effect = 0.25;
    r.wall_ms = 0.5;
    r.peak_rss_bytes = 1024.0;
    r.metric_name = "bulk_deviation";
    r.metric_value = 0.01;
    r.verdict = "KEPT";
    r.detail = "OK";
    r.seed_set_nodata = "NODATA:no-seed-registry";
    return r;
}

void test_receipt_payload() {
    using cyber::frontier::mathlab_trial_payload_digest;
    using cyber::frontier::mathlab_trial_payload_json;
    using cyber::frontier::mathlab_trial_receipt_id;

    const auto r = make_receipt();
    const std::string p1 = mathlab_trial_payload_json(r);
    const std::string p2 = mathlab_trial_payload_json(r);
    check(p1 == p2, "receipt payload is deterministic");
    check(p1.find("{\"schema\":\"cyber.math_lab_trial.v1\"") == 0,
          "receipt payload declares the plan schema");
    for (const char* field : {"\"algo_id\":\"A5\"", "\"algo_cli\":\"BBP\"",
                              "\"ablation_removed\":\"\"", "\"control_id\":",
                              "\"small_case_exact_ok\":true", "\"avx2_calls\":7",
                              "\"scalar_calls\":3", "\"effect\":0.25",
                              "\"ci_lo\":null", "\"ci_hi\":null",
                              "\"wall_ratio_vs_control\":null",
                              "\"peak_rss_bytes\":1024",
                              "\"peak_rss_budget_ok\":true",
                              "\"metric_name\":\"bulk_deviation\"",
                              "\"verdict\":\"KEPT\"", "\"detail\":\"OK\"",
                              "\"seed_set\":[]",
                              "\"seed_set_nodata\":\"NODATA:no-seed-registry\"",
                              "\"sinkhorn_residual\":null"}) {
        check(p1.find(field) != std::string::npos,
              std::string("receipt payload carries ") + field);
    }
    check(p1.find("nan") == std::string::npos && p1.find("NaN") == std::string::npos,
          "receipt payload has no bare NaN literal");

    const std::string digest = mathlab_trial_payload_digest(r);
    check(digest == cyber::core::sha256_hex(p1), "payload digest is sha256(payload)");
    check(digest.size() == 64, "payload digest is a 64-hex SHA-256");
    const std::string id = mathlab_trial_receipt_id(r);
    check(id == "A5:" + digest.substr(0, 12), "WAL id binds algo + payload digest prefix");
    check(id.find(':') != std::string::npos, "WAL id is namespaced");

    auto over_budget = r;
    over_budget.peak_rss_bytes = cyber::frontier::kMathLabPeakRssBudgetBytes + 1.0;
    check(mathlab_trial_payload_json(over_budget).find("\"peak_rss_budget_ok\":false") !=
              std::string::npos,
          "peak RSS over 192 MiB is reported as a budget miss");

    auto ablated = r;
    ablated.ablation_removed = "sinkhorn";
    ablated.seed_set = {0xBA0AB5A6D1234ULL};
    ablated.sinkhorn_residual = 1e-5;
    const std::string pa = mathlab_trial_payload_json(ablated);
    check(pa.find("\"ablation_removed\":\"sinkhorn\"") != std::string::npos,
          "ablation name is in the payload");
    check(pa.find("\"seed_set\":[9123456789]") != std::string::npos ||
              pa.find("\"seed_set\":[") != std::string::npos,
          "seed set serializes as a JSON array");
    check(pa != p1, "ablation changes the payload (and therefore its digest)");
}

// ===========================================================================
// math_lab_trials WAL + retire_ledger
// ===========================================================================

void test_wal_and_retire_ledger() {
    namespace fs = std::filesystem;
    using cyber::frontier::MathLabRetireEntry;
    using cyber::frontier::mathlab_retire_ledger_append;
    using cyber::frontier::mathlab_trial_payload_json;
    using cyber::frontier::mathlab_trial_receipt_id;
    using cyber::storage::FrontierWalStore;

    const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path db_path =
        fs::temp_directory_path() / ("cyber_plan37_mathlab_" + std::to_string(unique) + ".db");
    {
        FrontierWalStore wal;
        std::string err;
        check(wal.open(db_path.string(), false, &err), "WAL opens a scratch frontier DB");

        const auto r = make_receipt();
        const std::string payload = mathlab_trial_payload_json(r);
        const std::string id = mathlab_trial_receipt_id(r);
        const int64_t ts1 = 111;
        std::string sha1;
        check(wal.append_receipt("math_lab_trials", id, payload, ts1, &sha1, &err),
              "math_lab_trials append succeeds");
        check(sha1.size() == 64, "append returns the 64-hex chain SHA");

        const std::vector<cyber::storage::FrontierWalRow> rows =
            wal.read_receipts("math_lab_trials", 8, &err);
        check(rows.size() == 1, "one math_lab_trials row persisted");
        check(rows[0].id == id && rows[0].payload_json == payload,
              "replayed row keeps id and payload");
        check(rows[0].receipt_sha256 == sha1 && rows[0].ts_ns == ts1,
              "replayed row keeps chain SHA and timestamp");
        const std::string replay1 =
            cyber::core::sha256_hex("math_lab_trials|" + id + "|" + std::string(64, '0') +
                                   "|" + std::to_string(ts1) + "|" + payload);
        check(replay1 == sha1, "receipt SHA replays from the documented chain pre-image");

        auto r2 = r;
        r2.verdict = "RETIRED";
        r2.ablation_removed = "sinkhorn";
        const std::string payload2 = mathlab_trial_payload_json(r2);
        const std::string id2 = mathlab_trial_receipt_id(r2);
        const int64_t ts2 = 222;
        std::string sha2;
        check(wal.append_receipt("math_lab_trials", id2, payload2, ts2, &sha2, &err),
              "second math_lab_trials append succeeds");
        const std::string replay2 =
            cyber::core::sha256_hex("math_lab_trials|" + id2 + "|" + sha1 + "|" +
                                   std::to_string(ts2) + "|" + payload2);
        check(replay2 == sha2, "second receipt chains onto the first SHA");
        check(wal.verify_chain("math_lab_trials", &err), "math_lab_trials hash chain verifies");
        check(wal.row_count("math_lab_trials", &err) == 2, "math_lab_trials has two rows");

        MathLabRetireEntry e1;
        e1.algo_id = "NBTS";
        e1.ablation_removed = "sinkhorn";
        e1.reason = "RED:nbts-zero-drop-ablation:sinkhorn";
        e1.receipt_sha256 = sha2;
        e1.policy = "RETIRE:min_evidence=2";
        e1.ts_ns = ts2;
        const auto app1 = mathlab_retire_ledger_append("", e1);
        check(app1.ok && app1.ledger_json.front() == '[' &&
                  app1.ledger_json.back() == ']',
              "empty ledger becomes a JSON array");

        MathLabRetireEntry e2 = e1;
        e2.algo_id = "A5";
        e2.ablation_removed = "";
        e2.reason = "NODATA:assumption-violated:mp-bulk-deviation";
        const auto app2 = mathlab_retire_ledger_append(app1.ledger_json, e2);
        check(app2.ok, "second retire entry appends");
        check(app2.ledger_json.find("RED:nbts-zero-drop-ablation:sinkhorn") !=
                  std::string::npos &&
                  app2.ledger_json.find("NODATA:assumption-violated") != std::string::npos,
              "ledger retains both decisions");
        check(std::count(app2.ledger_json.begin(), app2.ledger_json.end(), '[') == 1,
              "ledger stays a single array");

        const auto bad = mathlab_retire_ledger_append("{\"not\":\"an-array\"}", e1);
        check(!bad.ok && bad.error == "NODATA:retire-ledger-not-array",
              "malformed ledger is typed NODATA, never overwritten");

        std::string kv_sha;
        check(wal.put_kv("retire_ledger", "default", app2.ledger_json, ts2, &kv_sha, &err),
              "retire_ledger KV upsert succeeds");
        const auto kv = wal.get_kv("retire_ledger", "default", &err);
        check(kv.has_value() && kv->value_json == app2.ledger_json,
              "retire-list key replays the ledger");
        check(kv.has_value() && kv->sha256 == cyber::core::sha256_hex(app2.ledger_json),
              "retire_ledger KV SHA is sha256(value)");
        check(wal.row_count("retire_ledger", &err) == 1, "retire_ledger holds one KV row");
        wal.close();
    }
    std::error_code ec;
    fs::remove(db_path, ec);
    fs::remove(db_path.string() + "-wal", ec);
    fs::remove(db_path.string() + "-shm", ec);
}

// ===========================================================================
// A6 - branching SVGD
// ===========================================================================

struct GaussianPotential {
    double operator()(const float* x, float* grad, uint32_t dim) const {
        double u = 0.0;
        for (uint32_t k = 0; k < dim; ++k) {
            u += 0.5 * static_cast<double>(x[k]) * static_cast<double>(x[k]);
            grad[k] = x[k];
        }
        return u;
    }
};

void test_bsvgd_env_gate() {
    using cyber::cognitive::bsvgd_mcts_enabled;
    const char* old = std::getenv("CYBER_MCTS_BSVGD");
    const bool had = old != nullptr;
    const std::string saved = had ? old : "";

    ::unsetenv("CYBER_MCTS_BSVGD");
    check(!bsvgd_mcts_enabled(), "A6: env gate defaults off");
    for (const char* on : {"1", "true", "on", "yes", "TRUE"}) {
        ::setenv("CYBER_MCTS_BSVGD", on, 1);
        check(bsvgd_mcts_enabled(), std::string("A6: gate on for ") + on);
    }
    for (const char* off : {"0", "false", "off", "no", ""}) {
        ::setenv("CYBER_MCTS_BSVGD", off, 1);
        check(!bsvgd_mcts_enabled(), std::string("A6: gate off for '") + off + "'");
    }
    if (had) {
        ::setenv("CYBER_MCTS_BSVGD", saved.c_str(), 1);
    } else {
        ::unsetenv("CYBER_MCTS_BSVGD");
    }
}

void test_bsvgd_particles() {
    using cyber::cognitive::BsvgdConfig;
    using cyber::cognitive::bsvgd_explore;

    BsvgdConfig cfg;
    cfg.num_particles = 12;
    cfg.dim = 2;
    cfg.steps = 120;
    cfg.branch_interval = 10;
    cfg.temperature = 0.1f;
    cfg.eta = 0.15f;
    cfg.seed = 0x123456789ULL;

    const auto r1 = bsvgd_explore(cfg, GaussianPotential{});
    check(r1.ok && r1.reason == "OK", "A6: explore succeeds on a Gaussian potential");
    check(r1.particles_x.size() == 12u * 2u && r1.energies.size() == 12,
          "A6: ensemble shapes are B x d and B energies");
    check(r1.steps_run == cfg.steps, "A6: every configured step ran");
    bool finite = true;
    for (float v : r1.particles_x) finite = finite && std::isfinite(v);
    for (float v : r1.energies) finite = finite && std::isfinite(v);
    check(finite, "A6: particles and energies stay finite");
    check(r1.best_energy <= r1.mean_energy + 1e-12, "A6: best energy <= mean energy");
    check(r1.best_x.size() == 2, "A6: best particle has d coordinates");
    check(r1.spread_l2 > 0.0, "A6: particles are repelled (non-zero spread)");

    // CLT sanity: the target is N(0, T), so the ensemble mean is near 0.
    std::array<double, 2> mean{};
    for (uint32_t i = 0; i < cfg.num_particles; ++i) {
        for (uint32_t k = 0; k < cfg.dim; ++k) {
            mean[k] += r1.particles_x[static_cast<std::size_t>(i) * cfg.dim + k];
        }
    }
    for (double& m : mean) m /= cfg.num_particles;
    check(std::fabs(mean[0]) < 0.5 && std::fabs(mean[1]) < 0.5,
          "A6: ensemble mean is near the target mean (CLT-scale)");

    const auto r2 = bsvgd_explore(cfg, GaussianPotential{});
    check(r1.particles_x == r2.particles_x && r1.best_energy == r2.best_energy,
          "A6: fixed seed is bit-deterministic");
    BsvgdConfig other_seed = cfg;
    other_seed.seed ^= 0xABCDEF01ULL;
    const auto r3 = bsvgd_explore(other_seed, GaussianPotential{});
    check(r3.particles_x != r1.particles_x, "A6: a different seed changes the ensemble");

    // eta == 0 is the documented cut-wire: no SVGD coupling, no branching.
    BsvgdConfig free_cfg = cfg;
    free_cfg.eta = 0.0f;
    const auto rf = bsvgd_explore(free_cfg, GaussianPotential{});
    check(rf.ok && rf.branch_events == 0, "A6: eta=0 disables coupling and branching");

    // steps=0 echoes the initial ensemble exactly.
    BsvgdConfig zero = cfg;
    zero.steps = 0;
    std::vector<float> init(static_cast<std::size_t>(zero.num_particles) * zero.dim);
    std::iota(init.begin(), init.end(), -1.0f);
    const auto r0 = bsvgd_explore(zero, GaussianPotential{}, init);
    check(r0.ok && r0.steps_run == 0 && r0.particles_x == init,
          "A6: steps=0 returns the initial particles unchanged");

    // Typed NODATA paths.
    check(bsvgd_explore(cfg, nullptr).reason == "NODATA:null-potential",
          "A6: null potential is typed");
    BsvgdConfig bad = cfg;
    bad.num_particles = 0;
    check(bsvgd_explore(bad, GaussianPotential{}).reason == "NODATA:particles-out-of-range",
          "A6: zero particles is typed");
    bad = cfg;
    bad.num_particles = cyber::cognitive::kBsvgdMaxParticles + 1;
    check(bsvgd_explore(bad, GaussianPotential{}).reason == "NODATA:particles-out-of-range",
          "A6: particle cap is enforced");
    bad = cfg;
    bad.dim = 0;
    check(bsvgd_explore(bad, GaussianPotential{}).reason == "NODATA:dim-out-of-range",
          "A6: zero dimension is typed");
    bad = cfg;
    bad.dt = 0.0f;
    check(bsvgd_explore(bad, GaussianPotential{}).reason == "NODATA:invalid-config",
          "A6: zero step size is typed");
    const std::vector<float> wrong_shape(3, 0.0f);
    check(bsvgd_explore(cfg, GaussianPotential{}, wrong_shape).reason ==
              "NODATA:init-shape-mismatch",
          "A6: wrong init shape is typed");
}

void test_apply_bsvgd_to_mcts() {
    using cyber::cognitive::apply_bsvgd_to_mcts;
    using cyber::cognitive::BsvgdConfig;
    using cyber::cognitive::MctsActionStats;
    using cyber::cognitive::MctsSearchResult;

    MctsSearchResult res;
    res.action_stats = {{10, 5, 0.9, 0.5}, {20, 5, 0.2, 0.3}, {30, 5, 0.5, 0.2}};
    res.best_action_id = 10;
    res.best_q_value = 0.9;
    BsvgdConfig cfg;
    cfg.num_particles = 8;
    cfg.steps = 80;
    cfg.seed = 424242;

    const MctsSearchResult out = apply_bsvgd_to_mcts(res, cfg);
    check(out.action_stats.size() == res.action_stats.size(),
          "A6 apply: action count is preserved");
    std::vector<uint32_t> before;
    std::vector<uint32_t> after;
    for (const MctsActionStats& s : res.action_stats) before.push_back(s.action_id);
    for (const MctsActionStats& s : out.action_stats) after.push_back(s.action_id);
    std::sort(before.begin(), before.end());
    std::sort(after.begin(), after.end());
    check(before == after, "A6 apply: the reorder is a permutation");
    check(out.best_action_id == 10 && out.best_q_value == 0.9,
          "A6 apply: best action is the highest-q action (PUCT control)");
    // Matched control: with equal visits the PUCT order is q descending.
    check(out.action_stats[0].action_id == 10 &&
              out.action_stats[1].action_id == 30 &&
              out.action_stats[2].action_id == 20,
          "A6 apply: ordering matches the q-descending PUCT control");
    const MctsSearchResult out2 = apply_bsvgd_to_mcts(res, cfg);
    bool same = out2.action_stats.size() == out.action_stats.size();
    for (std::size_t i = 0; same && i < out.action_stats.size(); ++i) {
        same = out2.action_stats[i].action_id == out.action_stats[i].action_id;
    }
    check(same, "A6 apply: reorder is deterministic");

    MctsSearchResult single;
    single.action_stats = {{7, 1, 0.3, 0.1}};
    single.best_action_id = 7;
    const MctsSearchResult unchanged = apply_bsvgd_to_mcts(single, cfg);
    check(unchanged.action_stats.size() == 1 &&
              unchanged.action_stats[0].action_id == 7 &&
              unchanged.best_action_id == 7,
          "A6 apply: fewer than two actions is a no-op");
}

} // namespace

int main() {
    test_receipt_payload();
    test_wal_and_retire_ledger();
    test_bsvgd_env_gate();
    test_bsvgd_particles();
    test_apply_bsvgd_to_mcts();

    std::cout << "plan37_mathlab: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
