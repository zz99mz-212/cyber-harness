#include "cyber/reason/discovery_engines.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>
#include <vector>

using cyber::reason::DiscoveryClaim;
using cyber::reason::DiscoveryEdge;
using cyber::reason::DiscoveryEngineId;
using cyber::reason::DiscoveryFinding;
using cyber::reason::DiscoveryHypothesis;
using cyber::reason::DiscoveryInput;
using cyber::reason::DiscoveryObservation;
using cyber::reason::DiscoveryRouter;
using cyber::reason::DiscoveryText;
using cyber::reason::ExpectedContract;
using cyber::reason::ModeAdapterId;
using cyber::reason::NumericSeries;

namespace {

int g_failures = 0;

void check(bool cond, const std::string& msg) {
  if (!cond) {
    std::fprintf(stderr, "FAIL: %s\n", msg.c_str());
    ++g_failures;
  }
}

bool is_hex64(const std::string& s) {
  if (s.size() != 64u) return false;
  for (char c : s) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    if (!ok) return false;
  }
  return true;
}

bool finding_differs(const DiscoveryFinding& a, const DiscoveryFinding& b) {
  return std::fabs(a.score - b.score) > 1e-6 ||
         a.evidence_items != b.evidence_items ||
         a.receipt_sha256 != b.receipt_sha256;
}

DiscoveryInput build_rich_input() {
  DiscoveryInput in;
  in.query = "root cause of latency shift and transfer failure";
  in.source_domain = "alpha";
  in.target_domain = "beta";

  // Domain alpha graph (feed-forward + bridge + isolated node + aliases)
  in.edges = {
      {"gateway", "auth", "calls", "trace_a", "alpha", 1.0, 1000, false, true},
      {"gateway", "cache", "calls", "trace_a", "alpha", 1.0, 1010, false, false},
      {"auth", "cache", "reads", "trace_a", "alpha", 1.0, 1020, false, false},
      {"cache", "db_primary", "writes", "trace_a", "alpha", 1.0, 1030, false, false},
      {"db_primary", "replica", "replicates", "trace_a", "alpha", 1.0, 1040, false, false},
      {"cache", "db_primary", "writes", "trace_b", "alpha", 1.0, 1030, true, false},   // direct conflict
      {"replica", "gateway", "depends", "trace_b", "alpha", 1.0, 1045, true, false},  // frustrated cycle
      {"db_primary", "db-primary", "syncs", "trace_b", "alpha", 1.0, 1050, false, false},
      {"api_gw", "auth_svc", "calls", "trace_c", "beta", 1.0, 2000, false, false},
      {"api_gw", "memcache", "calls", "trace_c", "beta", 1.0, 2010, false, false},
      {"auth_svc", "memcache", "reads", "trace_c", "beta", 1.0, 2020, false, false},
      {"memcache", "store", "writes", "trace_c", "beta", 1.0, 2030, false, false},
      {"store", "backup", "replicates", "trace_c", "beta", 1.0, 2040, false, false},
      {"store", "metrics", "emits", "trace_c", "beta", 1.0, 2050, false, false},
      {"backup", "metrics", "before", "trace_c", "beta", 1.0, 2060, false, false},
      {"metrics", "backup", "before", "trace_c", "beta", 1.0, 2070, false, false},
  };

  in.reference_edges = {
      {"gateway", "auth", "calls", "ref", "alpha", 1.0, 500, false, false},
      {"gateway", "cache", "calls", "ref", "alpha", 1.0, 510, false, false},
      {"auth", "cache", "reads", "ref", "alpha", 1.0, 520, false, false},
      {"cache", "db_primary", "writes", "ref", "alpha", 1.0, 530, false, false},
  };

  in.observations = {
      {"o1", "gateway", "status", "ok", "src1", "alpha", 1000, 900, 1200, 1.0, 1.0, true, false},
      {"o2", "gateway", "status", "degraded", "src2", "alpha", 1050, 1000, 1300, 1.0, 15.0, true, true},
      {"o3", "gateway", "status", "ok", "src1_echo", "alpha", 1000, 900, 1200, 1.0, 1.0, true, false},
      {"o4", "orphan_node", "tag", "lonely", "src1", "alpha", 2500, 0, 0, 1.0, 2.0, true, false},
      {"o5", "orphan_node", "tag", "lonely", "src1_echo", "alpha", 2500, 0, 0, 1.0, 2.0, true, false},
      {"o6", "auth", "latency", "fast", "src2", "alpha", 1100, 1000, 1500, 1.0, 3.0, true, false},
      {"o7", "auth", "latency", "slow", "src3", "beta", 3600, 1200, 1600, 1.0, 9.0, true, true},
      {"o8", "cache", "latency", "fast", "src3", "alpha", 1150, 0, 0, 1.0, 2.5, true, false},
  };

  // Numeric series: driver (X) -> mediated (Z) -> effect (Y), plus regime shift and conservation pair
  NumericSeries x, z, y, lag_y, shift, cons_a, cons_b;
  x.name = "load";
  x.domain = "alpha";
  z.name = "queue";
  z.domain = "alpha";
  y.name = "latency";
  y.domain = "alpha";
  lag_y.name = "alert_rate";
  lag_y.domain = "alpha";
  shift.name = "error_burst";
  shift.domain = "alpha";
  cons_a.name = "pool_used";
  cons_a.domain = "alpha";
  cons_b.name = "pool_free";
  cons_b.domain = "alpha";

  const int n = 24;
  for (int i = 0; i < n; ++i) {
    const double t = static_cast<double>(i);
    const double xi = 10.0 + t * 1.5 + std::sin(t * 0.9) * 2.0;
    const double zi = 2.0 * xi + 3.0 + ((i % 3 == 0) ? 0.1 : -0.1);
    const double yi = 1.5 * zi - 4.0 + ((i % 2 == 0) ? 0.15 : -0.15);
    x.values.push_back(xi);
    z.values.push_back(zi);
    y.values.push_back(yi);
    shift.values.push_back(i < 12 ? 1.0 + 0.1 * (i % 3) : 20.0 + 0.1 * (i % 3));
    cons_a.values.push_back(40.0 + t);
    cons_b.values.push_back(60.0 - t);
  }
  // lag_y[t+3] = x[t]  (x leads lag_y by +3 steps)
  for (int i = 0; i < n; ++i) {
    const int src_idx = std::max(0, i - 3);
    lag_y.values.push_back(3.0 * x.values[static_cast<std::size_t>(src_idx)] + 1.0);
  }
  in.numeric_series = {x, z, y, lag_y, shift, cons_a, cons_b};

  // Same-name drifted series in target domain beta for D12
  NumericSeries x_beta;
  x_beta.name = "load";
  x_beta.domain = "beta";
  for (int i = 0; i < n; ++i) x_beta.values.push_back(x.values[static_cast<std::size_t>(i)] + 50.0);
  in.numeric_series.push_back(x_beta);

  in.texts = {
      {"t1", "doc1", "alpha", "gateway cache timeout latency burst"},
      {"t2", "doc2", "alpha", "gateway cache timeout retry queue"},
      {"t3", "doc3", "beta", "completely novel zephyr qubit telemetry anomaly"},
  };

  in.claims = {
      {"c1", "cache pressure caused latency spike", "src1", "alpha", "latency_spike", 1, 0.9, {}, {"c2"}},
      {"c2", "network jitter caused latency spike", "src2", "alpha", "latency_spike", -1, 0.8, {}, {"c1"}},
      {"c3", "replica lag confirmed after burst", "src3", "alpha", "replica_lag", 1, 0.85, {"c1"}, {}},
      {"c4", "both cache and network interact", "src4", "alpha", "latency_spike", 0, 0.75, {"c1", "c2"}, {}},
  };

  in.hypotheses = {
      {"h1", "cache eviction", 1.0, {{"hit_rate", "drop"}, {"cpu", "high"}, {"dns", "ok"}}},
      {"h2", "dns timeout", 1.0, {{"hit_rate", "flat"}, {"cpu", "low"}, {"dns", "fail"}}},
      {"h3", "gc pause", 1.0, {{"hit_rate", "flat"}, {"cpu", "high"}, {"dns", "ok"}}},
  };

  in.expected_contracts = {
      {"gateway", "calls", "alpha", 2},
      {"auth", "verifies_token", "alpha", 1},  // intentionally missing
  };

  return in;
}

}  // namespace

int main() {
  DiscoveryRouter router;
  const DiscoveryInput empty;
  const DiscoveryInput rich = build_rich_input();

  // 1. Verify all 26 engines exist, have distinct names/codes, emit typed
  //    NODATA on empty input (except D22 which audits NODATA), and emit real
  //    input-sensitive OK results on rich input.
  std::set<std::string> seen_codes;
  const auto engines = DiscoveryRouter::all_engines();
  check(engines.size() == 26u, "expected 26 discovery engines");

  for (DiscoveryEngineId id : engines) {
    const std::string code = DiscoveryRouter::engine_code(id);
    check(seen_codes.insert(code).second, "duplicate engine code: " + code);

    const DiscoveryFinding f_empty = router.run_engine(id, empty);
    check(is_hex64(f_empty.receipt_sha256), code + " empty receipt hex64");
    if (id == DiscoveryEngineId::D22_Unknown) {
      check(f_empty.status == "OK", "D22 empty should audit NODATA with OK");
      check(f_empty.score > 0.9, "D22 empty should report high unknown ratio");
      check(!f_empty.evidence_items.empty(), "D22 empty should list NODATA items");
    } else {
      check(f_empty.status.rfind("NODATA:", 0) == 0,
            code + " empty input must return typed NODATA:, got: " + f_empty.status);
      check(f_empty.score == 0.0, code + " empty NODATA score must be 0");
    }

    const DiscoveryFinding f_rich = router.run_engine(id, rich);
    check(f_rich.status == "OK",
          code + " rich input must return OK, got: " + f_rich.status);
    check(is_hex64(f_rich.receipt_sha256), code + " rich receipt hex64");
    if (id == DiscoveryEngineId::D22_Unknown) {
      check(f_rich.score == 0.0,
            "D22 fully populated rich input should have 0.0 unknown ratio");
    } else {
      check(!f_rich.evidence_items.empty(),
            code + " rich input must emit evidence items");
    }
    check(f_rich.receipt_sha256 != f_empty.receipt_sha256,
          code + " receipt must move between empty and rich");

    // Determinism check: identical call produces identical SHA-256 receipt
    const DiscoveryFinding f_rich2 = router.run_engine(id, rich);
    check(f_rich.receipt_sha256 == f_rich2.receipt_sha256,
          code + " receipt must be deterministic");
    check(std::fabs(f_rich.score - f_rich2.score) < 1e-12,
          code + " score must be deterministic");
  }

  // 2. Targeted differential sensitivity checks ("flip knob -> output moves")
  // D4: independent noise vs correlated chain
  {
    DiscoveryInput indep;
    NumericSeries a, b, c;
    a.name = "a"; b.name = "b"; c.name = "c";
    for (int i = 0; i < 24; ++i) {
      a.values.push_back(std::sin(i * 1.1));
      b.values.push_back(std::cos(i * 2.7));
      c.values.push_back(std::sin(i * 4.3));
    }
    indep.numeric_series = {a, b, c};
    const auto f_ind = router.run_engine(DiscoveryEngineId::D4_CausalSkeleton, indep);
    const auto f_dep = router.run_engine(DiscoveryEngineId::D4_CausalSkeleton, rich);
    check(finding_differs(f_ind, f_dep), "D4 must distinguish independent vs correlated series");
    check(f_dep.score > f_ind.score, "D4 score must be higher on correlated chain");
  }

  // D11: stationary vs step-shift series
  {
    DiscoveryInput stat;
    NumericSeries s;
    s.name = "flat";
    for (int i = 0; i < 24; ++i) s.values.push_back(10.0 + ((i % 2 == 0) ? 0.01 : -0.01));
    stat.numeric_series = {s};
    const auto f_stat = router.run_engine(DiscoveryEngineId::D11_Regime, stat);
    const auto f_shift = router.run_engine(DiscoveryEngineId::D11_Regime, rich);
    check(f_shift.score > f_stat.score + 0.4, "D11 must detect regime shift over stationary");
  }

  // D25: verify lag recovery at +3 steps
  {
    DiscoveryInput lag_in;
    NumericSeries a, b;
    a.name = "driver";
    b.name = "follower";
    for (int i = 0; i < 24; ++i) {
      a.values.push_back(std::sin(i * 0.65) + 0.2 * i);
    }
    for (int i = 0; i < 24; ++i) {
      b.values.push_back(a.values[static_cast<std::size_t>(std::max(0, i - 3))] * 2.0);
    }
    lag_in.numeric_series = {a, b};
    const auto f_lag = router.run_engine(DiscoveryEngineId::D25_Lag, lag_in);
    check(f_lag.status == "OK" && f_lag.score > 0.90, "D25 peak |r| must exceed 0.90");
    bool saw_lag3 = false;
    for (const auto& ev : f_lag.evidence_items) {
      if (ev.find("best_lag=3") != std::string::npos) saw_lag3 = true;
    }
    check(saw_lag3, "D25 must recover exact lag=3");
  }

  // D7: verify Dung grounded extension resolves unattacked claim as IN
  {
    DiscoveryInput d7_in;
    d7_in.claims = {
        {"root", "axiom", "s", "d", "t", 1, 1.0, {}, {"mid"}},
        {"mid", "rebutted", "s", "d", "t", -1, 1.0, {}, {"leaf"}},
        {"leaf", "reinstated", "s", "d", "t", 1, 1.0, {}, {}},
    };
    const auto f = router.run_engine(DiscoveryEngineId::D7_Argument, d7_in);
    check(f.status == "OK" && std::fabs(f.score - (2.0 / 3.0)) < 1e-6,
          "D7 reinstatement grounded extension must mark 2/3 IN");
  }

  // D16: verify clean graph vs conflicted graph moves score
  {
    DiscoveryInput clean;
    clean.edges = {{"a", "b", "r", "s", "d", 1.0, 1, false, false}};
    const auto f_clean = router.run_engine(DiscoveryEngineId::D16_Contradiction, clean);
    const auto f_conf = router.run_engine(DiscoveryEngineId::D16_Contradiction, rich);
    check(f_clean.score == 0.0 && f_conf.score > 0.0,
          "D16 must report 0 on clean graph and >0 on conflicted graph");
  }

  // D22: empty vs partial vs rich input moves unknown ratio monotonically downward
  {
    DiscoveryInput partial;
    partial.edges = {{"a", "b", "calls", "", "alpha", 1.0, 0, false, false}};
    const auto f_e = router.run_engine(DiscoveryEngineId::D22_Unknown, empty);
    const auto f_p = router.run_engine(DiscoveryEngineId::D22_Unknown, partial);
    const auto f_r = router.run_engine(DiscoveryEngineId::D22_Unknown, rich);
    check(f_r.score < f_p.score && f_p.score < f_e.score,
          "D22 unknown ratio must strictly drop: empty > partial > rich");
    check(!f_p.evidence_items.empty(),
          "D22 partial input must emit typed NODATA items");
    bool saw_incomplete = false;
    for (const auto& item : f_p.evidence_items) {
      if (item.rfind("NODATA:", 0) != 0) check(false, "D22 item must start with NODATA:");
      if (item.find("missing-source-provenance") != std::string::npos) saw_incomplete = true;
    }
    check(saw_incomplete, "D22 partial input must flag missing-source-provenance");
  }

  // D24: verify bridge detection on barbell graph vs triangle
  {
    DiscoveryInput barbell, tri;
    barbell.edges = {
        {"a", "b", "r", "s", "d", 1.0, 1, false, false},
        {"b", "c", "r", "s", "d", 1.0, 1, false, false},
        {"c", "a", "r", "s", "d", 1.0, 1, false, false},
        {"c", "d", "r", "s", "d", 1.0, 1, false, false},  // cut-edge
        {"d", "e", "r", "s", "d", 1.0, 1, false, false},
        {"e", "f", "r", "s", "d", 1.0, 1, false, false},
        {"f", "d", "r", "s", "d", 1.0, 1, false, false},
    };
    tri.edges = {
        {"a", "b", "r", "s", "d", 1.0, 1, false, false},
        {"b", "c", "r", "s", "d", 1.0, 1, false, false},
        {"c", "a", "r", "s", "d", 1.0, 1, false, false},
    };
    const auto f_bb = router.run_engine(DiscoveryEngineId::D24_BridgeSubstrate, barbell);
    const auto f_tr = router.run_engine(DiscoveryEngineId::D24_BridgeSubstrate, tri);
    check(f_bb.score > 0.0 && f_tr.score == 0.0,
          "D24 must find bridge on barbell and 0 on triangle");
  }

  // 3. Single-field tamper sensitivity on receipt SHA-256
  {
    DiscoveryInput tampered = rich;
    tampered.edges[0].weight = 2.0;
    const auto f0 = router.run_engine(DiscoveryEngineId::D1_RoleIndex, rich);
    const auto f1 = router.run_engine(DiscoveryEngineId::D1_RoleIndex, tampered);
    check(f0.receipt_sha256 != f1.receipt_sha256,
          "single-field tamper must alter SHA-256 receipt");
  }

  // 4. Exercise ALL 19 mode adapters E01..E19 and verify union covers all 26 engines
  std::set<DiscoveryEngineId> covered_by_modes;
  std::set<std::string> seen_mode_codes;
  const auto modes = DiscoveryRouter::all_modes();
  check(modes.size() == 19u, "expected 19 mode adapters");

  for (ModeAdapterId m : modes) {
    const std::string mc = DiscoveryRouter::mode_code(m);
    check(seen_mode_codes.insert(mc).second, "duplicate mode code: " + mc);

    const auto b1 = router.route_and_execute(m, rich);
    const auto b2 = router.route_and_execute(m, rich);
    check(b1.executed_count > 0, mc + " must execute >=1 engine");
    check(b1.ok_count == b1.executed_count, mc + " all engines should be OK on rich input");
    check(b1.disabled_count == 0, mc + " expected 0 disabled initially");
    check(is_hex64(b1.combined_receipt_sha256), mc + " combined receipt hex64");
    check(b1.combined_receipt_sha256 == b2.combined_receipt_sha256,
          mc + " combined receipt must be deterministic");

    const auto b_empty = router.route_and_execute(m, empty);
    check(b_empty.combined_receipt_sha256 != b1.combined_receipt_sha256,
          mc + " combined receipt must differ on empty vs rich input");

    for (const auto& f : b1.findings) covered_by_modes.insert(f.engine_id);
  }
  check(covered_by_modes.size() == 26u,
        "mode adapters E01..E19 must collectively cover all 26 engines");

  // 5. Per-engine ON/OFF ablation switch
  {
    const auto target_eng = DiscoveryEngineId::D16_Contradiction;
    const auto before = router.route_and_execute(ModeAdapterId::E01_Deduce, rich);
    router.set_engine_enabled(target_eng, false);
    check(!router.is_engine_enabled(target_eng), "engine should report disabled");

    const auto single_off = router.run_engine(target_eng, rich);
    check(single_off.status == "DISABLED", "disabled run_engine must return DISABLED");
    check(single_off.evidence_items.empty(), "disabled engine must emit no evidence");

    const auto after = router.route_and_execute(ModeAdapterId::E01_Deduce, rich);
    check(after.disabled_count == 1u, "bundle must record disabled_count == 1");
    check(after.executed_count + 1u == before.executed_count,
          "bundle must exclude disabled engine from executed findings");
    for (const auto& f : after.findings) {
      check(f.engine_id != target_eng, "disabled engine must be excluded from bundle.findings");
    }
    check(after.combined_receipt_sha256 != before.combined_receipt_sha256,
          "toggling engine OFF must change combined receipt SHA-256");

    router.set_engine_enabled(target_eng, true);
    const auto restored = router.route_and_execute(ModeAdapterId::E01_Deduce, rich);
    check(restored.combined_receipt_sha256 == before.combined_receipt_sha256,
          "restoring engine ON must reproduce original receipt SHA-256");
  }

  // 6. Query classifier select_mode()
  check(router.select_mode("estimate time lag between signals") == ModeAdapterId::E19_LagAnalysis, "select_mode lag");
  check(router.select_mode("detect regime shift in latency") == ModeAdapterId::E17_RegimeShift, "select_mode regime");
  check(router.select_mode("find contradictions in claims") == ModeAdapterId::E08_Contradiction, "select_mode contradiction");
  check(router.select_mode("check abi drift across versions") == ModeAdapterId::E10_AbiDrift, "select_mode abi_drift");
  check(router.select_mode("show blindspots and missing coverage") == ModeAdapterId::E12_Blindspot, "select_mode blindspot");
  check(router.select_mode("verify cross-domain transfer") == ModeAdapterId::E18_Transfer, "select_mode transfer");

  if (g_failures > 0) {
    std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_failures);
    return 1;
  }
  std::printf("PASS: 26 engines, 19 mode adapters, ablation, NODATA, receipts verified.\n");
  return 0;
}
