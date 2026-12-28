#pragma once

/* ============================================================================
 * Plan 31 Wave 11 · E03 · Magnetic-Hamiltonian Continuous-Time Quantum Walk
 * (CTQW) interference engine  (lane P31-L11.4, CW_31_23).
 *
 * CLASSICAL CPU DISCLAIMER: this is classical complex sparse linear algebra
 * (Chebyshev polynomial approximation of a matrix exponential). There is no
 * quantum state, no physical Born rule and no quantum speedup claimed. The
 * "walk" is a unitary complex linear recurrence over a graph.
 *
 * Signed Hermitian Magnetic Hamiltonian over a directed graph:
 *
 *     H_uv = -w_uv * exp(i*phi_uv)      (u != v)
 *     H_vu = conj(H_uv)
 *     H_uu = V_u                        (real diagonal evidence potential)
 *
 * Phase encoding:
 *   Structural edge   phi = 0            (undirected contain/own relation)
 *   DirectedCall edge phi = +2*pi/8      (u -> v; reverse gets -2*pi/8)
 *   Contradicts edge  phi = pi           (destructive sign inversion)
 *
 * Evolution psi(t) = exp(-i H t) psi(0) is evaluated with the exact
 * Chebyshev-Bessel expansion over Htilde = (H - b I) / a:
 *
 *   psi(t) = exp(-i b t) [ J_0(a t) T_0(Htilde) psi(0)
 *                         + 2 sum_{k>=1} (-i)^k J_k(a t) T_k(Htilde) psi(0) ]
 *   T_0 = psi(0), T_1 = Htilde psi(0), T_{k+1} = 2 Htilde T_k - T_{k-1}
 *   K = ceil(1.36 |a t| + 28)
 *
 * a, b come from Gershgorin circles on H, so spec(Htilde) is inside [-1, 1]
 * and the Chebyshev recurrence is stable.
 *
 * Precision: the product implementation stores split real/imaginary weights
 * as double and accumulates the recurrence in double. The plan's float32
 * sketch can only guarantee | ||psi||_2 - 1 | < 1e-4; the double path is
 * reported honestly through CtqwResult::l2_norm_error (measured, never
 * asserted) and CtqwResult::ok is only true when the measured error is below
 * kCtqwUnitarityFloor. The engine never prints "GREEN"; it returns numbers.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "cyber/capability.hpp"

namespace cyber::frontier {

inline constexpr double kCtqwPi = 3.141592653589793238462643383279502884;
/* Chiral phase for a directed call edge: 2*pi/8 (one eighth turn). */
inline constexpr double kCtqwChiralPhase = 2.0 * kCtqwPi / 8.0;
/* Contradicts edges invert the sign: exp(i*pi) = -1. */
inline constexpr double kCtqwContradictsPhase = kCtqwPi;
/* Hard floor the plan allows for a float32 path. The double path is expected
 * to be far tighter; this constant only defines when CtqwResult::ok may be
 * true, it is not a claim about the measured value. */
inline constexpr double kCtqwUnitarityFloor = 1e-4;
/* What the double-accumulation path is asserted against in its own tests. */
inline constexpr double kCtqwDoubleUnitarityTarget = 1e-9;

enum class CtqwEdgeKind : std::uint8_t {
  Structural = 0,   /* phi = 0 */
  DirectedCall = 1, /* phi = +2*pi/8 forward, -2*pi/8 reverse */
  Contradicts = 2,  /* phi = pi */
};

/* Signed phase of the u -> v matrix entry for one logical edge.
 * `forward` selects the stored direction; the reverse entry uses the
 * conjugate phase (for Contradicts and Structural the two coincide). */
double ctqw_edge_phase(CtqwEdgeKind kind, bool forward) noexcept;

struct MagneticEdge {
  std::uint32_t u{0};
  std::uint32_t v{0};
  double weight{1.0}; /* magnitude; a negative value adds pi to the phase */
  CtqwEdgeKind kind{CtqwEdgeKind::Structural};
};

/* Split-SoA complex CSR. w_re/w_im hold the off-diagonal entries already
 * divided by the spectral scale a; diag_re holds (V_u - b)/a. */
struct alignas(64) MagneticCsr {
  std::uint32_t num_nodes{0};
  std::vector<std::uint32_t> row_ptr;
  std::vector<std::uint32_t> col_idx;
  std::vector<double> w_re;    /* Re(H_uv) / a */
  std::vector<double> w_im;    /* Im(H_uv) / a */
  std::vector<double> diag_re; /* (V_u - b) / a */
  double a{1.0};              /* spectral half-width */
  double b{0.0};              /* spectral center */
  std::uint64_t nonzeros{0};
  std::uint32_t dropped_edges{0}; /* typed absence: self-loops folded, bad indices dropped */
};

struct CtqwOptions {
  /* 0 => K = ceil(1.36 |a t| + 28). A non-zero value is an explicit cap. */
  std::uint32_t max_k{0};
  /* Use the AVX2 split-SoA complex FMA path when the TU was built with it. */
  bool use_avx2{true};
};

struct CtqwResult {
  std::vector<double> psi_re;
  std::vector<double> psi_im;
  /* | ||psi(t)||_2 - ||psi(0)||_2 | measured from the returned vectors. */
  double l2_norm_error{0.0};
  double input_norm{0.0};
  /* Upper bound 2 * sum_{k>K} (|z|/2)^k / k! on the truncated Bessel tail
   * (|J_k(z)| <= (|z|/2)^k/k! and ||T_k(Htilde)|| <= 1). */
  double bessel_tail_bound{0.0};
  std::uint32_t k_used{0};
  bool avx2_path{false};
  /* True only when the measured norm error is finite and below the plan's
   * float floor. It never means "the unitarity target was reached". */
  bool ok{false};
};

/* False when this translation unit was compiled without -mavx2. */
bool ctqw_avx2_available() noexcept;

/* Builds the Hermitian Magnetic CSR from logical edges. Each edge contributes
 * H_uv = -w exp(i phi) and H_vu = conj(H_uv). Self-loops contribute their real
 * part to the diagonal. a, b come from Gershgorin bounds. `potentials` is the
 * real diagonal V_u (missing entries are 0). */
MagneticCsr build_magnetic_csr(std::uint32_t num_nodes,
                               const std::vector<MagneticEdge>& edges,
                               const std::vector<double>& potentials = {});

/* K = ceil(1.36 |a t| + 28), with a finite cap for pathological inputs. */
std::uint32_t chebyshev_order(double a, double t) noexcept;

/* psi(t) = exp(-i H t) psi(0). init_re/init_im must each have num_nodes
 * entries; a size mismatch returns an empty, ok=false result. */
CtqwResult evolve_ctqw_chebyshev(const MagneticCsr& H,
                                const std::vector<double>& init_re,
                                const std::vector<double>& init_im,
                                double t,
                                const CtqwOptions& options = {});

struct CtqwScoreResult {
  std::vector<double> score; /* s_v = (1/S) sum_s |psi_v(t_s)|^2 */
  double max_norm_error{0.0};
  std::uint32_t samples{0};
};

/* Time-averaged L2 score (a purely classical squared-modulus weight). */
CtqwScoreResult ctqw_time_averaged_score(const MagneticCsr& H,
                                        const std::vector<double>& init_re,
                                        const std::vector<double>& init_im,
                                        const std::vector<double>& times,
                                        const CtqwOptions& options = {});

/* Matched classical control: personalized PageRank on the nonnegative
 * magnitude graph |H|, random-walk orientation, teleport alpha to `seed`.
 * Returns a probability vector (sum 1) or an empty vector for an invalid
 * seed / empty graph. Equal-SpMV control: `iterations` is the power-iteration
 * count, directly comparable to the Chebyshev order. */
std::vector<double> ppr_baseline(const MagneticCsr& H, std::uint32_t seed,
                                double alpha = 0.85,
                                std::uint32_t iterations = 64);

/* Interference excess Delta_int(v) = s_v - ppr_v (element-wise, min length). */
std::vector<double> interference_excess(const std::vector<double>& score,
                                        const std::vector<double>& ppr);

/* Stable descending ranking; ties keep ascending index order. */
std::vector<std::uint32_t> rank_descending(const std::vector<double>& values);

/* Classical CPU non-backtracking chiral continuous-time walk (CTQW) ranking
 * over a graph represented as directed edge pairs (u, v).
 *
 * When `enable_nonbacktracking` is true, evolution runs on the Hermitian
 * directed-arc space with u -> v -> u ping-pong transitions strictly forbidden
 * and pivot-degree normalization (1/sqrt(deg_nb(v))) so high-degree hubs act as
 * unit-norm splitters rather than trapping wells. Readout sums |psi_{u->v}|^2
 * over incoming arcs of node v, time-averaged with the Golden-ratio Cesàro
 * schedule over (0, gamma_time].
 *
 * Matched classical controls:
 *   - `enable_nonbacktracking = false` runs the standard backtracking node-space
 *     magnetic CTQW over the same seed set and time span.
 *   - `chiral_phi = 0.0` removes the directional phase (real symmetric walk).
 *
 * Classical linear algebra only; no quantum state or speedup is claimed. */
std::vector<double> run_nonbacktracking_ctqw_ranking(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes,
    double chiral_phi,
    double gamma_time,
    bool enable_nonbacktracking);

/* ============================================================================
 * Plan 34 §3.3 Tempered Non-Backtracking Obstruction Flow (NB-OF, REQ-34-14).
 *
 * CLASSICAL CPU KERNEL ONLY: deterministic directed-edge Hashimoto transport
 * and a Chebyshev heat kernel.  No quantum state, random walk speedup, or
 * quantum claim.  The resulting ranking is an ADVISORY HEURISTIC and is
 * strictly subordinate to exact integer dim coker(delta): callers must pass
 * the exact certificate through nb_of_subordinate_to_exact(); a missing
 * certificate returns NODATA and the heuristic is never promoted.
 *
 *   Arc a=(u->v); non-backtracking transport to b=(v->w), w != u.
 *   Row-normalized P_a,b = 1 / rho(v)  (rho(v) = max(1, out_arcs(v))) so
 *   high-degree hubs are mitigated and every row sum is <= 1.
 *   K_t^(alpha) = exp(-t (I - alpha P)) applied implicitly by a Chebyshev
 *   polynomial of degree q <= 64 (Bessel coefficients; no dense matrix).
 * ========================================================================== */
inline constexpr uint32_t kNbofMaxDegree = 64u;

struct NbofOptions {
  double alpha{0.85};   /* damping in [0,1] */
  double t{1.0};        /* heat time >= 0 */
  uint32_t degree{16};  /* Chebyshev degree; 0 -> 16; > 64 -> typed NODATA */
};

struct NbofResult {
  bool ok{false};
  std::string reason;                    /* "OK" or NODATA:<reason> */
  std::vector<double> arc_score;         /* kernel state on arcs */
  std::vector<double> node_score;        /* incoming-arc readout per node */
  std::vector<std::uint32_t> order;      /* descending heuristic rank */
  std::uint32_t degree_used{0};
  std::uint32_t matvecs{0};
  double mass{0.0};
};

/* Rank nodes by the NB-OF heat kernel from seed_nodes. */
NbofResult run_nb_of_ranking(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes,
    const NbofOptions& options = {});

/* Matched classical control: churn baseline (seed mass + inverse out-degree)
 * over the same directed graph and seeds. */
std::vector<double> nb_of_control_churn(
    const std::vector<std::pair<std::size_t, std::size_t>>& edges,
    std::size_t num_nodes,
    const std::vector<std::size_t>& seed_nodes);

/* Exact integer obstruction certificate from the exact sparse sheaf pipeline.
 * dim_h1 is dim coker(delta) (the exact H^1 dimension, >= 0). */
struct ExactCokerDelta {
  bool present{false};
  std::int64_t dim_h1{0};
  std::string cert_sha256;
};

struct NbofSubordination {
  bool ok{false};
  std::string reason;                    /* OK:... / REFUSE:... / NODATA:... */
  bool refused{false};
  std::int64_t exact_dim_h1{0};
  std::vector<std::uint32_t> advisory_order; /* empty unless exact present */
};

/* Subordinate the heuristic ranking to the exact dim coker(delta).
 *   !present            -> ok=false, NODATA:exact-coker-missing
 *   dim_h1 < 0          -> ok=false, NODATA:invalid-exact-coker
 *   dim_h1 > 0          -> ok=true, refused=true, REFUSE:sheaf-h1
 *   dim_h1 == 0         -> ok=true, refused=false, OK:exact-h1-zero
 * The exact integer value decides; the heuristic can never flip it. */
NbofSubordination nb_of_subordinate_to_exact(const NbofResult& ranking,
                                             const ExactCokerDelta& exact);

/* ---------------------------------------------------------------------------
 * Registration hook (Plan 24 capability registry).
 *
 * This lane may not edit build_default_registry(), so the entry is provided
 * here and an integrator adds it with register_ctqw_capability(registry).
 * The entry is deliberately NoData: there is no shipped call path yet, and a
 * probe that has not run must never promote itself.
 * ------------------------------------------------------------------------- */
inline cyber::capability::Capability ctqw_capability() {
  cyber::capability::Capability cap;
  cap.id = "cognitive.frontier.ctqw";
  cap.entry_point = "cyber::frontier::evolve_ctqw_chebyshev";
  cap.production_binary = "NODATA:no-shipped-call-path";
  cap.telemetry = "frontier.ctqw.unitarity_error";
  cap.test_ids = {"test_frontier_ctqw"};
  cap.state = cyber::capability::CapState::NoData;
  cap.probe = cyber::capability::ProbeKind::CallPath;
  cap.nodata_reason = "NODATA:not-wired-in-shipped-binary";
  return cap;
}

inline void register_ctqw_capability(cyber::capability::CapabilityRegistry& registry) {
  registry.add(ctqw_capability());
}

/* Runs a tiny fixed evolution and checks the measured norm invariant. This is
 * a CallPath-style probe: it only returns true when the real propagator ran in
 * this process. `norm_error` receives the measured value. */
bool ctqw_self_check(double* norm_error = nullptr) noexcept;

} // namespace cyber::frontier
