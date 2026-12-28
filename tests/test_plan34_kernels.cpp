/* Plan 34 kernel tests (R42):
 *   TSKE (frontier_tempering), NB-OF + exact-H1 subordination (frontier_ctqw),
 *   TT-MPS EinSort ordering guard, PSL advisory + subordination, Kron-Schur
 *   (frontier_plan34_kernels).
 *
 * Standalone build (private directory, never shared build/):
 *   g++ -std=c++23 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -Iinclude tests/test_plan34_kernels.cpp \
 *       src/cognitive/frontier_tempering.cpp \
 *       src/cognitive/frontier_ctqw.cpp \
 *       src/cognitive/frontier_plan34_kernels.cpp \
 *       -Lbuild -lcyber_harness -Wl,-rpath,"$PWD/build" \
 *       -lpthread -ldl -o /tmp/opencode/r42/build/test_plan34_kernels
 */

#include "cyber/frontier_ctqw.hpp"
#include "cyber/frontier_plan34_kernels.hpp"
#include "cyber/frontier_tempering.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using namespace cyber::frontier;

namespace {

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char* what) {
  ++g_checks;
  if (!cond) {
    std::printf("FAIL: %s\n", what);
    ++g_failures;
  }
}

bool near(double a, double b, double tol = 1e-9) {
  return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

/* ------------------------------------------------------------------------- */
/* TSKE fixtures                                                             */
/* ------------------------------------------------------------------------- */
TskeModel make_tske_model(bool zero_local, bool zero_dim) {
  TskeModel m;
  m.sites.resize(3);
  for (auto& s : m.sites) {
    s.num_states = 2;
    s.local_energy = {0.0, zero_local ? 0.0 : 0.5};
  }
  /* Two edges with non-trivial restrictions. */
  TskeEdge e0;
  e0.u = 0;
  e0.v = 1;
  e0.dim = zero_dim ? 0u : 1u;
  if (!zero_dim) {
    e0.rho_uv = {0.0, 1.5};
    e0.rho_vu = {0.25, 1.0};
  }
  m.edges.push_back(e0);
  TskeEdge e1;
  e1.u = 1;
  e1.v = 2;
  e1.dim = zero_dim ? 0u : 2u;
  if (!zero_dim) {
    e1.rho_uv = {0.0, 0.0, 1.0, -0.5};
    e1.rho_vu = {0.5, 0.5, 0.5, 0.5};
  }
  m.edges.push_back(e1);
  return m;
}

void test_tske() {
  TskeModel model = make_tske_model(false, false);
  std::string why;
  check(tske_model_valid(model, &why), "TSKE model valid");

  const std::vector<uint32_t> s{1u, 0u, 1u};
  /* Independent oracle. */
  double d_oracle = 0.0;
  {
    const double u0 = model.edges[0].rho_uv[1];
    const double v0 = model.edges[0].rho_vu[0];
    d_oracle += (u0 - v0) * (u0 - v0);
    for (uint32_t k = 0; k < 2; ++k) {
      const double u1 = model.edges[1].rho_uv[0 * 2 + k];
      const double v1 = model.edges[1].rho_vu[1 * 2 + k];
      d_oracle += (u1 - v1) * (u1 - v1);
    }
  }
  check(near(tske_defect(model, s), d_oracle, 1e-12), "TSKE defect matches oracle");
  check(near(tske_local_energy(model, s), 1.0, 1e-12), "TSKE local energy sum");

  std::vector<uint32_t> bad_state{2u, 0u, 0u};
  check(std::isnan(tske_defect(model, bad_state)), "TSKE invalid state -> NaN");
  TskeModel bad_model;
  check(!tske_model_valid(bad_model, &why) && why == "empty-model",
        "TSKE empty model rejected");

  TskeParams p;
  p.num_replicas = 4;
  p.t_min = 0.25;
  p.t_max = 4.0;
  p.sweeps = 40;
  p.moves_per_sweep = 2;
  p.seed = 0x1234ABCDULL;
  const TskeResult r1 = tske_run(model, p);
  const TskeResult r2 = tske_run(model, p);
  check(r1.ok && r1.detail == "OK", "TSKE run ok");
  check(r1.receipt_sha256 == r2.receipt_sha256 && r1.best_state == r2.best_state,
        "TSKE deterministic receipt");
  check(r1.swap_accepts <= r1.swap_proposals &&
            r1.move_accepts <= r1.move_proposals &&
            r1.move_proposals == 40u * 4u * 2u,
        "TSKE counters consistent");
  check(std::isfinite(r1.best_defect) && r1.best_defect >= 0.0,
        "TSKE best defect finite nonnegative");
  check(r1.canonical_payload.find("sheaf-defect-only") != std::string::npos,
        "TSKE receipt names defect-only swap statistic");

  TskeParams bad = p;
  bad.num_replicas = 0;
  check(!tske_run(model, bad).ok &&
            tske_run(model, bad).detail == "NODATA:zero-replicas",
        "TSKE zero replicas -> typed NODATA");
  bad = p;
  bad.t_min = 2.0;
  bad.t_max = 1.0;
  check(!tske_run(model, bad).ok &&
            tske_run(model, bad).detail == "NODATA:invalid-temperature-ladder",
        "TSKE inverted ladder -> typed NODATA");
  bad = p;
  bad.start_state = {0u, 5u, 0u};
  check(!tske_run(model, bad).ok &&
            tske_run(model, bad).detail.find("NODATA:invalid-start-state") == 0,
        "TSKE invalid start state -> typed NODATA");

  /* Degeneracy: zero local energy => TSKE reduces identically to plain PT on
   * the flattened defect energy (same seed, same events). */
  TskeModel flat = make_tske_model(true, false);
  const TskeResult t0 = tske_run(flat, p);
  const TskeResult c0 = tske_plain_pt_run(flat, p);
  check(t0.ok && c0.ok, "TSKE/plain degeneracy runs ok");
  check(t0.move_proposals == c0.move_proposals &&
            t0.move_accepts == c0.move_accepts &&
            t0.swap_proposals == c0.swap_proposals &&
            t0.swap_accepts == c0.swap_accepts &&
            t0.best_state == c0.best_state &&
            t0.replica_defects == c0.replica_defects,
        "TSKE degeneracy: zero local energy == plain PT on flattened defect");

  /* Degeneracy: trivial gluing (dim=0 => D==0) and zero local energy reduces
   * identically to plain PT (all swaps accepted, same trajectory). */
  TskeModel trivial = make_tske_model(true, true);
  check(tske_defect(trivial, s) == 0.0, "TSKE trivial gluing defect == 0");
  const TskeResult tr = tske_run(trivial, p);
  const TskeResult tc = tske_plain_pt_run(trivial, p);
  check(tr.ok && tc.ok && tr.swap_accepts == tr.swap_proposals &&
            tr.swap_accepts == tc.swap_accepts &&
            tr.move_accepts == tc.move_accepts &&
            tr.best_state == tc.best_state,
        "TSKE trivial gluing == plain PT");

  /* Swap acceptance uses D only: with D==0 and non-zero local energy, TSKE
   * accepts every swap, while the flattened control rejects some. */
  TskeModel local_only = make_tske_model(false, true);
  TskeParams p2;
  p2.num_replicas = 2;
  p2.t_min = 0.5;
  p2.t_max = 2.0;
  p2.sweeps = 60;
  p2.moves_per_sweep = 3;
  p2.seed = 0xBEEFULL;
  bool found_reject = false;
  for (uint64_t seed = 1; seed <= 16 && !found_reject; ++seed) {
    p2.seed = seed * 7919ULL;
    const TskeResult a = tske_run(local_only, p2);
    const TskeResult b = tske_plain_pt_run(local_only, p2);
    check(a.ok && b.ok, "TSKE local-only runs ok");
    check(a.swap_accepts == a.swap_proposals,
          "TSKE D==0 swap acceptance uses D only (always accepts)");
    if (b.swap_accepts < b.swap_proposals) found_reject = true;
  }
  check(found_reject, "matched control rejects swaps when local energy differs");
}

/* ------------------------------------------------------------------------- */
/* NB-OF fixtures                                                            */
/* ------------------------------------------------------------------------- */
void test_nbof() {
  std::vector<std::pair<std::size_t, std::size_t>> edges{
      {0, 1}, {1, 2}, {2, 3}, {3, 0}, {1, 3}};
  std::vector<std::size_t> seeds{0};
  NbofOptions opt;
  opt.alpha = 0.85;
  opt.t = 1.0;
  opt.degree = 16;
  const NbofResult r1 = run_nb_of_ranking(edges, 4, seeds, opt);
  const NbofResult r2 = run_nb_of_ranking(edges, 4, seeds, opt);
  check(r1.ok && r1.reason == "OK", "NB-OF ok");
  check(r1.degree_used == 16 && r1.matvecs == 16, "NB-OF q<=64 matvec count");
  check(r1.node_score.size() == 4 && r1.order.size() == 4,
        "NB-OF node scores/order size");
  check(r1.node_score == r2.node_score && r1.order == r2.order,
        "NB-OF deterministic");
  double total = 0.0;
  bool nonfinite = false;
  for (double v : r1.node_score) {
    if (!std::isfinite(v) || v < 0.0) nonfinite = true;
    total += v;
  }
  check(!nonfinite && total > 0.0, "NB-OF scores finite nonnegative");
  check(near(total, r1.mass, 1e-12), "NB-OF mass = sum scores");
  check(r1.node_score[1] > 0.0, "NB-OF mass spreads past seed");

  NbofOptions cap = opt;
  cap.degree = 65;
  const NbofResult rcap = run_nb_of_ranking(edges, 4, seeds, cap);
  check(!rcap.ok && rcap.reason == "NODATA:degree-exceeds-64",
        "NB-OF degree > 64 fails closed");
  cap.degree = 64;
  const NbofResult r64 = run_nb_of_ranking(edges, 4, seeds, cap);
  check(r64.ok && r64.degree_used == 64 && r64.matvecs == 64,
        "NB-OF degree 64 allowed");
  cap.degree = 0;
  const NbofResult rdef = run_nb_of_ranking(edges, 4, seeds, cap);
  check(rdef.ok && rdef.degree_used == 16, "NB-OF default degree 16");

  NbofOptions bad = opt;
  bad.alpha = 1.5;
  check(!run_nb_of_ranking(edges, 4, seeds, bad).ok,
        "NB-OF alpha out of range fails");
  bad = opt;
  bad.t = -1.0;
  check(!run_nb_of_ranking(edges, 4, seeds, bad).ok,
        "NB-OF negative t fails");
  check(!run_nb_of_ranking(edges, 0, seeds, opt).ok,
        "NB-OF empty graph fails");
  check(!run_nb_of_ranking({}, 4, seeds, opt).ok,
        "NB-OF empty edges fails");

  /* Matched control: churn baseline. */
  const std::vector<double> churn = nb_of_control_churn(edges, 4, seeds);
  check(churn.size() == 4 && near(churn[0], 1.125, 1e-12),
        "NB-OF churn control deterministic");
  check(churn != r1.node_score, "NB-OF differs from churn control");

  /* Exact subordination: missing certificate -> typed NODATA, never promoted. */
  ExactCokerDelta missing;
  missing.present = false;
  const NbofSubordination no_cert = nb_of_subordinate_to_exact(r1, missing);
  check(!no_cert.ok && no_cert.reason == "NODATA:exact-coker-missing" &&
            no_cert.advisory_order.empty(),
        "NB-OF missing exact certificate -> NODATA:exact-coker-missing");

  /* Injection: heuristic ranking prefers a patch, exact H1 > 0 refuses. */
  ExactCokerDelta obstructed;
  obstructed.present = true;
  obstructed.dim_h1 = 2;
  const NbofSubordination refused = nb_of_subordinate_to_exact(r1, obstructed);
  check(refused.ok && refused.refused && refused.reason == "REFUSE:sheaf-h1" &&
            refused.advisory_order.empty(),
        "NB-OF exact H1>0 refuses and suppresses advisory order");

  /* Injection opposite direction: exact certificate incomplete/negative. */
  ExactCokerDelta invalid;
  invalid.present = true;
  invalid.dim_h1 = -1;
  check(!nb_of_subordinate_to_exact(r1, invalid).ok &&
            nb_of_subordinate_to_exact(r1, invalid).reason ==
                "NODATA:invalid-exact-coker",
        "NB-OF negative exact dim -> typed NODATA");

  /* Exact H1 == 0 allows, attaching heuristic only as advisory order. */
  ExactCokerDelta clear;
  clear.present = true;
  clear.dim_h1 = 0;
  const NbofSubordination admitted = nb_of_subordinate_to_exact(r1, clear);
  check(admitted.ok && !admitted.refused &&
            admitted.reason == "OK:exact-h1-zero" &&
            admitted.advisory_order == r1.order,
        "NB-OF exact H1==0 allows with advisory order");

  /* Heuristic failure does not override exact refusal or missing cert. */
  NbofResult failed;
  failed.ok = false;
  failed.reason = "NODATA:test";
  check(nb_of_subordinate_to_exact(failed, obstructed).refused,
        "NB-OF exact refusal independent of heuristic state");
}

/* ------------------------------------------------------------------------- */
/* TT-MPS EinSort tests                                                      */
/* ------------------------------------------------------------------------- */
void test_tt_mps() {
  TtMpsModel model;
  model.sites.resize(2);
  model.sites[0].rank_left = 1;
  model.sites[0].physical = 2;
  model.sites[0].rank_right = 1;
  model.sites[0].data = {0.6, 0.8};
  model.sites[1].rank_left = 1;
  model.sites[1].physical = 2;
  model.sites[1].rank_right = 1;
  model.sites[1].data = {1.0, -0.5};

  model.einsort_order = {0, 1};
  const TtMpsResult r01 = tt_mps_einsort_contract(model);
  check(r01.ok && r01.reason == "OK", "TT-MPS contract ok");
  const std::vector<double> direct{0.6, -0.3, 0.8, -0.4};
  bool match = r01.dense.size() == direct.size();
  if (match) {
    for (std::size_t i = 0; i < direct.size(); ++i) {
      if (!near(r01.dense[i], direct[i], 1e-12)) match = false;
    }
  }
  check(match, "TT-MPS matches independent dense contraction");
  check(!r01.order_receipt_sha256.empty(),
        "TT-MPS ordering receipt hash present");

  model.einsort_order = {1, 0};
  const TtMpsResult r10 = tt_mps_einsort_contract(model);
  check(r10.ok && r10.dense.size() == 4, "TT-MPS transposed order ok");
  bool transposed = true;
  for (int d0 = 0; d0 < 2; ++d0) {
    for (int d1 = 0; d1 < 2; ++d1) {
      const double expected = direct[d0 * 2 + d1];
      const double got = r10.dense[d1 * 2 + d0];
      if (!near(got, expected, 1e-12)) transposed = false;
    }
  }
  check(transposed, "TT-MPS dense follows explicit EinSort order");
  check(r10.order_receipt_sha256 != r01.order_receipt_sha256,
        "TT-MPS order receipt binds site order");

  model.einsort_order.clear();
  const TtMpsResult unstated = tt_mps_einsort_contract(model);
  check(!unstated.ok && unstated.reason == "NODATA:ordering-unstated",
        "CW_34_13: missing EinSort ordering -> NODATA:ordering-unstated");

  model.einsort_order = {0, 0};
  const TtMpsResult dupe = tt_mps_einsort_contract(model);
  check(!dupe.ok && dupe.reason == "NODATA:ordering-invalid",
        "TT-MPS duplicate ordering -> NODATA:ordering-invalid");

  TtMpsModel rank_bad = model;
  rank_bad.einsort_order = {0, 1};
  rank_bad.sites[0].rank_right = 33;
  check(!tt_mps_einsort_contract(rank_bad).ok &&
            tt_mps_einsort_contract(rank_bad).reason == "NODATA:rank-exceeds-32",
        "TT-MPS rank > 32 fails closed");

  TtMpsModel bond_bad = model;
  bond_bad.einsort_order = {0, 1};
  bond_bad.sites[0].rank_right = 2;
  bond_bad.sites[0].data.assign(4, 0.5);
  check(!tt_mps_einsort_contract(bond_bad).ok &&
            tt_mps_einsort_contract(bond_bad).reason == "NODATA:bond-mismatch",
        "TT-MPS bond mismatch fails closed");
}

/* ------------------------------------------------------------------------- */
/* PSL advisory tests                                                        */
/* ------------------------------------------------------------------------- */
void test_psl() {
  std::vector<PslEdge> pre{{0, 1, 1.0, 1.0, 1.0},
                           {1, 2, 1.0, 1.0, 1.0},
                           {2, 0, 1.0, 1.0, 1.0}};
  std::vector<PslEdge> post{{0, 1, 1.0, 1.0, 1.0},
                            {1, 2, 1.0, 1.0, 1.0}};
  const std::vector<double> thr{0.5};
  const PslResult ps = psl_advisory_score(3, pre, post, thr);
  check(ps.ok && ps.reason == "OK", "PSL advisory ok");
  check(ps.gaps_pre.size() == 1 && ps.gaps_post.size() == 1,
        "PSL gaps sized");
  check(near(ps.gaps_pre[0], 3.0, 1e-6), "PSL K3 spectral gap = 3");
  check(near(ps.gaps_post[0], 1.0, 1e-6), "PSL path spectral gap = 1");
  check(near(ps.advisory_risk, 2.0 / 3.0, 1e-6), "PSL advisory risk 2/3");
  check(ps.advisory_label == "ADVISORY_ONLY", "PSL labeled advisory only");

  /* Matched control: identical pre/post yields zero risk. */
  const PslResult same = psl_advisory_score(3, pre, pre, thr);
  check(same.ok && same.advisory_risk <= 1e-9, "PSL identical control risk 0");

  /* Advisory must never override exact H^1 in either direction. */
  Plan34ExactH1 exact_clear;
  exact_clear.present = true;
  exact_clear.dim_h1 = 0;
  const PslGateResult allow = psl_subordinate_to_exact(ps, exact_clear);
  check(allow.ok && !allow.refused && allow.reason == "OK:exact-h1-zero",
        "CW_34_14: high PSL risk cannot override exact H1==0 allow");

  Plan34ExactH1 exact_obstructed;
  exact_obstructed.present = true;
  exact_obstructed.dim_h1 = 1;
  const PslResult zero_risk = psl_advisory_score(3, pre, pre, thr);
  const PslGateResult refuse =
      psl_subordinate_to_exact(zero_risk, exact_obstructed);
  check(refuse.ok && refuse.refused && refuse.reason == "REFUSE:sheaf-h1",
        "CW_34_14: zero PSL risk cannot override exact H1>0 refusal");

  Plan34ExactH1 missing;
  check(!psl_subordinate_to_exact(ps, missing).ok &&
            psl_subordinate_to_exact(ps, missing).reason ==
                "NODATA:exact-h1-missing",
        "PSL missing exact H1 certificate -> typed NODATA");

  check(!psl_advisory_score(0, pre, post, thr).ok,
        "PSL empty graph fails");
  check(!psl_advisory_score(3, pre, post, {}).ok,
        "PSL no thresholds fails");
  std::vector<PslEdge> bad_edge{{0, 9, 1.0, 1.0, 1.0}};
  check(!psl_advisory_score(3, bad_edge, post, thr).ok,
        "PSL out-of-range edge fails");
}

/* ------------------------------------------------------------------------- */
/* Kron-Schur tests                                                          */
/* ------------------------------------------------------------------------- */
void test_kron_schur() {
  /* boundary {0}; interior {1,2}. */
  const std::vector<double> a{2.0, 1.0, 0.0, 1.0, 4.0, 1.0, 0.0, 1.0, 3.0};
  const KronSchurResult r = kron_schur_complement(a, 3, 1);
  check(r.ok && r.reason == "OK", "Kron-Schur ok");
  check(r.boundary_n == 1 && r.interior_n == 2 && r.schur.size() == 1,
        "Kron-Schur dimensions");
  check(near(r.schur[0], 19.0 / 11.0, 1e-11), "Kron-Schur exact 3x3 value");
  check(r.pivots_used == 2, "Kron-Schur pivots");

  /* Diagonal boundary 2 matrix: interior is diagonal, effective boundary is
   * just the diagonal boundary block. */
  const std::vector<double> diag{1, 0, 0, 0,
                                 0, 2, 0, 0,
                                 0, 0, 3, 0,
                                 0, 0, 0, 4};
  const KronSchurResult d = kron_schur_complement(diag, 4, 2);
  check(d.ok && d.schur.size() == 4 && near(d.schur[0], 1.0) &&
            near(d.schur[1], 0.0) && near(d.schur[2], 0.0) &&
            near(d.schur[3], 2.0),
        "Kron-Schur diagonal block exact");

  /* Singular interior block -> typed NODATA. */
  const std::vector<double> singular{2, 1, 1, 1, 2, 2, 1, 2, 2};
  const KronSchurResult s = kron_schur_complement(singular, 3, 1);
  check(!s.ok && s.reason == "NODATA:uninvertible-interior",
        "Kron-Schur singular interior -> NODATA:uninvertible-interior");

  /* Identity interior + zero coupling reduces to boundary block. */
  const std::vector<double> decoupled{5, 0, 0, 0, 1, 0, 0, 0, 1};
  const KronSchurResult dec = kron_schur_complement(decoupled, 3, 1);
  check(dec.ok && near(dec.schur[0], 5.0, 1e-12),
        "Kron-Schur decoupled boundary exact");

  std::vector<double> nanm = a;
  nanm[4] = std::nan("");
  check(!kron_schur_complement(nanm, 3, 1).ok,
        "Kron-Schur nonfinite matrix rejected");
  check(!kron_schur_complement(a, 3, 4).ok,
        "Kron-Schur boundary > n rejected");
}

/* ------------------------------------------------------------------------- */
/* Mayer-Vietoris exact seam tests                                            */
/* ------------------------------------------------------------------------- */
void test_mayer_vietoris() {
  /* Triangle: rank 2, h0 = 1, h1 = 1, Euler 0 == n - m. */
  MvComplex triangle;
  triangle.num_vertices = 3;
  triangle.edges = {{0, 1, 1, 1}, {1, 2, 1, 1}, {2, 0, 1, 1}};
  const MvCohomology tri = mv_exact_cohomology(triangle);
  check(tri.ok && tri.reason == "OK", "MV triangle ok");
  check(tri.rank_delta0 == 2 && tri.dim_h0 == 1 && tri.dim_h1 == 1,
        "MV triangle exact rank/h0/h1");
  check(tri.euler_verified && tri.euler_h0_minus_h1 == 0,
        "REQ-34-11: MV triangle Euler self-audit");
  check(!tri.cert_sha256.empty(), "MV certificate hash present");

  /* Path: acyclic, h1 = 0. */
  MvComplex path;
  path.num_vertices = 4;
  path.edges = {{0, 1, 1, 1}, {1, 2, 1, 1}, {2, 3, 1, 1}};
  const MvCohomology pa = mv_exact_cohomology(path);
  check(pa.ok && pa.dim_h0 == 1 && pa.dim_h1 == 0, "MV path h0=1 h1=0");

  /* CW_34_01 identity-transport control: a twisted 2-vertex sheaf has h1 = 0
   * while the identity/constant baseline has h1 = 1. */
  MvComplex twisted;
  twisted.num_vertices = 2;
  twisted.edges = {{0, 1, 1, 1}, {0, 1, 1, -1}};
  const MvCohomology tw = mv_exact_cohomology(twisted);
  check(tw.ok && tw.dim_h0 == 0 && tw.dim_h1 == 0,
        "MV twisted parallel-edge sheaf h1=0");
  const MvIdentityBaseline base = mv_identity_baseline(twisted);
  check(base.ok && base.constant_sheaf_h1 == 1 && base.sheaf_h1 == 0 &&
            !base.matches_identity,
        "CW_34_01: identity transport changes H1 to the constant baseline");
  const MvIdentityBaseline tri_base = mv_identity_baseline(triangle);
  check(tri_base.ok && tri_base.matches_identity,
        "MV untwisted sheaf matches identity baseline");

  MvComplex bad_edge;
  bad_edge.num_vertices = 2;
  bad_edge.edges = {{0, 3, 1, 1}};
  check(!mv_exact_cohomology(bad_edge).ok &&
            mv_exact_cohomology(bad_edge).reason == "NODATA:invalid-edge",
        "MV out-of-range edge fails closed");

  /* Mayer-Vietoris split: square (A) + triangle fan (B) sharing a path. */
  MvComplex sa;
  sa.num_vertices = 4;
  sa.edges = {{0, 1, 1, 1}, {1, 2, 1, 1}, {2, 3, 1, 1}, {3, 0, 1, 1}};
  MvComplex sb;
  sb.num_vertices = 4;
  sb.edges = {{2, 0, 1, 1}, {2, 3, 1, 1}, {3, 0, 1, 1}};
  const MvSplitReport split = mv_split_report(sa, sb);
  check(split.ok && split.reason == "OK:mv-exact", "MV split exact");
  check(split.seam_edges == 2, "MV seam size = shared edges");
  check(split.part_a.dim_h1 == 1 && split.part_b.dim_h1 == 1 &&
            split.intersection.dim_h1 == 0 && split.unioned.dim_h1 == 2,
        "MV component H1 dims");
  check(split.connecting_rank == 0, "MV connecting rank exact");
  check(split.predicted_h1 == 2 && split.exact_h1 == 2 && split.drift == 0,
        "REQ-34-02: MV prediction equals exact union H1 (0 drift)");

  MvComplex short_vertices;
  short_vertices.num_vertices = 3;
  check(!mv_split_report(sa, short_vertices).ok &&
            mv_split_report(sa, short_vertices).reason ==
                "NODATA:vertex-count-mismatch",
        "MV vertex-count mismatch fails closed");

  /* Good cover: A and B share the spanning 6-cycle; each adds one diagonal
   * (A: 0-2, B: 1-3).  H0(A), H0(B), H0(I) are all 1-dimensional. */
  const std::vector<MvEdge> cycle_edges{
      {0, 1, 1, 1}, {1, 2, 1, 1}, {2, 3, 1, 1},
      {3, 4, 1, 1}, {4, 5, 1, 1}, {5, 0, 1, 1}};
  MvComplex ga;
  ga.num_vertices = 6;
  ga.edges = cycle_edges;
  ga.edges.push_back({0, 2, 1, 1});
  MvComplex gb;
  gb.num_vertices = 6;
  gb.edges = cycle_edges;
  gb.edges.push_back({1, 3, 1, 1});
  const MvGoodCoverPrediction gc = mv_predict_good_cover(ga, gb);
  check(gc.ok && gc.reason == "OK:good-cover" && gc.good_cover,
        "MV good-cover fast path admitted");
  check(gc.h1_a == 2 && gc.h1_b == 2 && gc.h1_intersection == 1 &&
            gc.predicted_h1 == 3,
        "REQ-34-02: good-cover MV prediction without ranking X");
  std::vector<MvEdge> gx_edges = cycle_edges;
  gx_edges.push_back({0, 2, 1, 1});
  gx_edges.push_back({1, 3, 1, 1});
  const MvCohomology gx = mv_exact_cohomology(MvComplex{6, gx_edges});
  check(gx.ok && static_cast<std::int64_t>(gx.dim_h1) == gc.predicted_h1,
        "MV good-cover prediction equals exact union H1");
  const MvGoodCoverPrediction not_good =
      mv_predict_good_cover(ga, MvComplex{6, {{4, 5, 1, 1}}});
  check(!not_good.ok && not_good.reason == "NODATA:not-a-good-cover",
        "MV non-good cover fails closed instead of guessing");

  /* Incremental seam: remove edge 0-1, add diagonal 0-2, then revert. */
  const MvSeamReport seam =
      mv_incremental_seam(sa, {{0, 2, 1, 1}}, {{0, 1, 1, 1}});
  check(seam.ok && seam.reason == "OK:seam-exact", "MV incremental seam exact");
  check(seam.before.dim_h1 == 1 && seam.after.dim_h1 == 1,
        "MV seam before/after H1");
  check(seam.drift == 0 && seam.round_trip_exact,
        "REQ-34-02: MV seam 0 drift and exact accept/revert round trip");
  check(seam.split.seam_edges == 0, "MV seam intersection empty for new edge");

  const MvSeamReport missing =
      mv_incremental_seam(sa, {}, {{0, 1, 1, 1}, {0, 1, 1, 1}});
  check(!missing.ok && missing.reason == "NODATA:remove-not-present",
        "MV removing an absent edge fails closed");

  /* AVX2 twin: bit-identical to the scalar oracle (no reduction reorder). */
  mv_reset_dispatch_counters();
  const std::vector<double> xv{1.0, 2.0, 3.0, 4.0};
  const MvApplyResult ay = mv_delta0_apply(sa, xv, true);
  const MvApplyResult sy = mv_delta0_apply(sa, xv, false);
  check(ay.ok && sy.ok && ay.y.size() == sa.edges.size(),
        "MV coboundary apply ok");
  check(std::memcmp(ay.y.data(), sy.y.data(),
                    sizeof(double) * ay.y.size()) == 0,
        "REQ-34-07: MV AVX2/scalar bit-identical");
  if (mv_avx2_available()) {
    check(ay.used_avx2 && mv_avx2_calls() == 1 && mv_scalar_calls() == 1,
          "REQ-34-07: MV runtime AVX2 dispatch counters");
  } else {
    check(!ay.used_avx2 && mv_avx2_calls() == 0 && mv_scalar_calls() == 2,
          "CW_34_09: MV scalar fallback only without AVX2");
  }
  check(!mv_delta0_apply(sa, {1.0, 2.0}, true).ok,
        "MV apply wrong vector size fails closed");
  check(!mv_delta0_apply(sa, {1.0, 2.0, 3.0, std::nan("")}, true).ok,
        "MV apply non-finite vector fails closed");
}

/* ------------------------------------------------------------------------- */
/* Unified M1 tests                                                          */
/* ------------------------------------------------------------------------- */
M1Options make_m1_options() {
  M1Options o;
  o.exact_h1.present = true;
  o.exact_h1.dim_h1 = 0;
  o.exact_h1.cert_sha256 = "test-cert";
  o.mv_base.num_vertices = 4;
  o.mv_base.edges = {{0, 1, 1, 1}, {1, 2, 1, 1}, {2, 3, 1, 1}, {3, 0, 1, 1}};
  o.mv_add = {{0, 2, 1, 1}};
  o.mv_remove = {{0, 1, 1, 1}};
  o.wilson_cycle = {LinkMatrixSO8::identity()};
  o.psl_pre = {{0, 1, 1.0, 1.0, 1.0},
               {1, 2, 1.0, 1.0, 1.0},
               {2, 0, 1.0, 1.0, 1.0}};
  o.psl_post = o.psl_pre;
  o.psl_thresholds = {0.5};
  o.admm_observed = {1.0, 2.0, 3.0, 4.0};
  o.admm_lambda = 0.1;
  o.admm_rho = 1.0;
  o.admm_iterations = 64;
  return o;
}

void test_m1_unified() {
  const M1Options o = make_m1_options();
  const M1Report r = m1_unified_report(o);
  check(r.ok && !r.refused && r.decision == "OK:exact-h1-zero",
        "M1 exact H1==0 allows");
  check(r.mv_ok && r.mv_drift == 0 && r.mv_round_trip_exact,
        "M1 MV seam exact with 0 drift");
  check(r.wilson_ok && near(r.wilson_s_w, 0.0, 1e-12),
        "M1 SO(8) Wilson identity holonomy S_W = 0");
  check(r.psl_ok && near(r.psl_advisory_risk, 0.0, 1e-9),
        "M1 PSL advisory attached");
  check(r.admm_ok && std::isfinite(r.admm_objective) &&
            r.admm_primal_residual < 1e-3,
        "M1 advisory ADMM converges");
  check(r.advisory_complete, "M1 all requested components complete");

  /* CW_34_14: exact H1 > 0 refuses even with zero advisory risk. */
  M1Options obstructed = o;
  obstructed.exact_h1.dim_h1 = 1;
  const M1Report rr = m1_unified_report(obstructed);
  check(rr.ok && rr.refused && rr.decision == "REFUSE:sheaf-h1",
        "CW_34_14: exact H1>0 refuses");

  /* CW_34_14 opposite direction: high PSL risk cannot flip exact H1 == 0. */
  M1Options risky = make_m1_options();
  risky.mv_base.num_vertices = 3;
  risky.mv_base.edges = {{0, 1, 1, 1}, {1, 2, 1, 1}, {2, 0, 1, 1}};
  risky.mv_add.clear();
  risky.mv_remove.clear();
  risky.psl_post = {{0, 1, 1.0, 1.0, 1.0}, {1, 2, 1.0, 1.0, 1.0}};
  risky.admm_observed = {1.0, 2.0, 3.0};
  const M1Report high = m1_unified_report(risky);
  check(high.ok && high.decision == "OK:exact-h1-zero" &&
            high.psl_advisory_risk > 0.5,
        "CW_34_14: high PSL risk cannot override exact H1==0");

  /* Missing / invalid exact certificate is typed NODATA, never promoted. */
  M1Options missing = make_m1_options();
  missing.exact_h1.present = false;
  const M1Report rm = m1_unified_report(missing);
  check(!rm.ok && rm.decision == "NODATA:exact-h1-missing",
        "M1 missing exact H1 -> NODATA");
  M1Options invalid = make_m1_options();
  invalid.exact_h1.dim_h1 = -1;
  const M1Report ri = m1_unified_report(invalid);
  check(!ri.ok && ri.decision == "NODATA:invalid-exact-h1",
        "M1 negative exact H1 -> NODATA");

  /* A broken MV seam is a hard NODATA (exact bookkeeping, not advisory). */
  M1Options broken = make_m1_options();
  broken.mv_base.edges = {{0, 9, 1, 1}};
  const M1Report rbroken = m1_unified_report(broken);
  check(!rbroken.ok && rbroken.decision == "NODATA:invalid-edge",
        "M1 MV failure -> typed NODATA");

  /* Advisory failure never changes the exact verdict. */
  M1Options bad_admm = make_m1_options();
  bad_admm.admm_observed = {1.0, 2.0}; /* size mismatch */
  const M1Report rbad = m1_unified_report(bad_admm);
  check(rbad.ok && rbad.decision == "OK:exact-h1-zero" && !rbad.admm_ok &&
            !rbad.advisory_complete,
        "M1 advisory failure cannot change exact verdict");

  /* ADMM guards. */
  check(!admm_consensus_advisory(0, {}, {}, 0.1, 1.0, 8).ok,
        "ADMM empty graph fails");
  check(!admm_consensus_advisory(3, {}, {1.0, 2.0}, 0.1, 1.0, 8).ok,
        "ADMM observed size mismatch fails");
  check(!admm_consensus_advisory(3, {}, {1.0, 2.0, 3.0}, -1.0, 1.0, 8).ok,
        "ADMM negative lambda fails");
  check(!admm_consensus_advisory(3, {}, {1.0, 2.0, 3.0}, 0.1, 0.0, 8).ok,
        "ADMM zero rho fails");
  check(!admm_consensus_advisory(3, {}, {1.0, 2.0, std::nan("")}, 0.1, 1.0, 8).ok,
        "ADMM non-finite observed fails");
}

/* ------------------------------------------------------------------------- */
/* TT-MPS AVX2 twin tests                                                    */
/* ------------------------------------------------------------------------- */
void test_tt_mps_avx2() {
  TtMpsModel model;
  model.sites.resize(3);
  model.sites[0].rank_left = 1;
  model.sites[0].rank_right = 3;
  model.sites[0].physical = 2;
  model.sites[1].rank_left = 3;
  model.sites[1].rank_right = 5;
  model.sites[1].physical = 2;
  model.sites[2].rank_left = 5;
  model.sites[2].rank_right = 1;
  model.sites[2].physical = 2;
  uint32_t k = 0;
  for (TtMpsTensor& t : model.sites) {
    t.data.resize(static_cast<std::size_t>(t.rank_left) * t.physical *
                  t.rank_right);
    for (double& v : t.data) {
      v = std::sin(0.37 * static_cast<double>(k++)) + 0.1;
    }
  }
  model.einsort_order = {2, 0, 1}; /* non-trivial explicit ordering */

  tt_mps_reset_dispatch_counters();
  const TtMpsResult ra = tt_mps_einsort_contract(model, true);
  const TtMpsResult rs = tt_mps_einsort_contract(model, false);
  check(ra.ok && rs.ok && ra.dense.size() == rs.dense.size(),
        "TT-MPS AVX2/scalar both ok");
  check(std::memcmp(ra.dense.data(), rs.dense.data(),
                    sizeof(double) * ra.dense.size()) == 0,
        "REQ-34-07: TT-MPS AVX2/scalar bit-identical (rank 5 tail covered)");
  if (tt_mps_avx2_available()) {
    check(tt_mps_avx2_calls() == 1 && tt_mps_scalar_calls() == 1,
          "REQ-34-07: TT-MPS runtime AVX2 dispatch counters");
  } else {
    check(tt_mps_avx2_calls() == 0 && tt_mps_scalar_calls() == 2,
          "CW_34-09: TT-MPS scalar fallback only without AVX2");
  }
  double norm = 0.0;
  for (double v : ra.dense) norm += v * v;
  check(std::isfinite(norm) && norm > 0.0, "TT-MPS dense contraction finite");
}

} // namespace

int main() {
  test_tske();
  test_nbof();
  test_tt_mps();
  test_tt_mps_avx2();
  test_psl();
  test_kron_schur();
  test_mayer_vietoris();
  test_m1_unified();
  std::printf("test_plan34_kernels: %d checks, %d failures\n", g_checks,
              g_failures);
  return g_failures == 0 ? 0 : 1;
}
