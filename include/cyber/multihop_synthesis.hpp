#pragma once

#include "cyber/live_kg.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

/*
 * Multi-branch interference scoring (classical).
 *
 * Several candidate answers for the same question are treated as complex
 * amplitudes
 *
 *     z_b = r_b * exp(i * theta_b)
 *
 * where r_b is the verifier score in [0, 1] and theta_b is a deterministic
 * phase derived from the pairwise agreement vector. Agreement is signed:
 * +1 means the two branches assert the same thing, -1 means they contradict,
 * 0 means no evidence either way. The consensus field is
 *
 *     Z = sum_b z_b          power_b = Re(z_b * conj(Z)) = z_b . Z
 *
 * so agreeing branches add constructively, contradictory ones cancel (a lone
 * branch is unchanged: power = r^2). Z itself is the consensus field; power_b
 * is that field's projection on branch b, which makes the ranking
 * discriminating instead of assigning every branch the same |Z|^2. This is an
 * INTERFERENCE HEURISTIC
 * over classical numbers: it is not a quantum amplitude simulation and it
 * claims no quantum speedup. It only reorders already-produced candidates;
 * it never invents one.
 */

namespace cyber::cognitive {

struct BranchCandidate {
    std::string id;
    /* Verifier score r_b. Clamped to [0, 1]; NaN is treated as 0. */
    double verifier_score = 0.0;
};

/* agreement[b][j] in [-1, 1]. Missing or out-of-range entries are clamped;
 * the diagonal is forced to +1. Returns the branches in rank order. */
std::vector<BranchInterferenceScore> rank_branches_by_interference(
    const std::vector<BranchCandidate>& branches,
    const std::vector<std::vector<double>>& agreement);

/* Opt-in MCTS post-selection flag: CYBER_MCTS_INTERFERENCE in
 * {1,true,on,yes} enables re-ranking of root actions after search. Default
 * off: MCTS edges carry no pairwise agreement signal, so the derived
 * agreement below is a heuristic and is not applied silently. */
bool mcts_interference_enabled();

/* Re-orders MctsSearchResult::action_stats by the interference ranking and
 * updates best_action_id/best_q_value. Agreement is supplied explicitly. */
MctsSearchResult apply_interference_to_mcts(
    MctsSearchResult result,
    const std::vector<std::vector<double>>& agreement);

/* Same, deriving agreement from the root q-values:
 * a_ij = clamp(1 - 2 * |q_i - q_j|, -1, 1). Deterministic.
 * This is a HEURISTIC agreement: q-values are scalar rewards, not evidence
 * that two branches assert the same thing. */
MctsSearchResult apply_interference_to_mcts_auto(MctsSearchResult result);

/* ============================================================================
 * Measured pairwise agreement from branch content
 *
 * A root branch leaves more behind than its q-value: the states it actually
 * expanded (expanded_states) and the leaf evaluations it obtained
 * (leaf_evaluations, one mean value per distinct state). Agreement is derived
 * from that content:
 *
 *   S_i  = set(expanded_states_i) union set(leaf states_i)
 *   J_ij = |S_i n S_j| / |S_i u S_j|            (Jaccard; 0 if both empty)
 *   E_ij = states evaluated as a leaf by both i and j
 *   D_ij = mean_{s in E_ij} min(1, |v_i(s) - v_j(s)|)
 *
 *   a_ij = 1 - 2 * D_ij     if E_ij is non-empty   (value agreement)
 *        = 2 * J_ij - 1    if E_ij is empty and J_ij > 0 (path overlap)
 *        = 0               otherwise  (NODATA:no-shared-content)
 *
 * a_ij in [-1, 1]: +1 same content and same leaf values, -1 contradictory
 * leaf values, 0 orthogonal (no shared evidence, which contributes no
 * interference term). The diagonal is +1 and the matrix is symmetric. This is
 * a MEASURED relation over recorded branch content, not a q-value heuristic.
 * ========================================================================== */
struct BranchTrace {
    uint32_t action_id = 0;
    /* Distinct states reached below this root edge (sorted, deduplicated). */
    std::vector<uint64_t> expanded_states;
    /* Mean leaf value per distinct leaf state (sorted by state). */
    std::vector<std::pair<uint64_t, double>> leaf_evaluations;
};

/* a_ij as defined above, with the configurable metric (AgreementMetricConfig,
 * declared in live_kg.hpp):
 *
 *   v_ij = 1 - 2 * D_ij                    (value evidence, shared leaves)
 *   p_ij = 2 * J_ij - 1                    (path evidence, shared states)
 *   a_ij = (w_v * v + w_p * p) / (w_v + w_p)   when both are available
 *        = v                              when only value evidence exists
 *        = p                              when only path evidence exists
 *        = 0                              otherwise, or when J < min_shared_evidence
 *
 * Defaults (w_v = 1, w_p = 0, min_shared_evidence = 0) reproduce the original
 * value-first rule. Deterministic and order-independent. */
double branch_trace_agreement(const BranchTrace& a, const BranchTrace& b,
                              const AgreementMetricConfig& config = {});

/* Symmetric n x n matrix, diagonal +1. */
std::vector<std::vector<double>> branch_agreement_matrix(
    const std::vector<BranchTrace>& traces,
    const AgreementMetricConfig& config = {});

/* Stable FNV-1a digest over the matrix (dimensions + values quantized to
 * 1e-9), so a receipt can carry the matrix compactly. */
uint64_t agreement_matrix_digest(const std::vector<std::vector<double>>& agreement) noexcept;

/* True iff at least two traces carry content and some pair shares a state,
 * i.e. agreement is actually measured rather than absent for every pair. */
bool branch_agreement_measured(const std::vector<BranchTrace>& traces);

/* Cut-wire for the old PUCT-only root selection: CYBER_MCTS_PUCT_ONLY in
 * {1,true,on,yes} restores it. Measured interference is otherwise on by
 * default whenever branch_agreement_measured() is true. */
bool mcts_puct_only();

struct MctsInterferenceOutcome {
    MctsSearchResult        result;
    MctsInterferenceReceipt receipt;
};

/* Root selection with measured interference. Traces are matched to
 * result.action_stats by action_id; a missing trace is empty content. When the
 * cut-wire is set or no agreement is measured the PUCT order is returned
 * unchanged and the receipt says NotApplied. Agreement is exactly the matrix
 * from branch_agreement_matrix(): no q-values enter it. */
MctsInterferenceOutcome select_root_with_interference(
    MctsSearchResult result,
    const std::vector<BranchTrace>& traces,
    bool cut_wire_puct_only,
    const AgreementMetricConfig& config = {});

/* ============================================================================
 * Symplectic BAOAB + Non-Local Branching IMQ-SVGD (Wave 4A / K1, Plan 37 A6)
 *
 * Fixed L1D-resident ensemble (B <= 16 particles, d <= 64 dimensions,
 * <= 16 KB footprint) using the inverse multiquadric (IMQ) kernel:
 *
 *   k(x, y) = (1 + ||x - y||^2 / h^2)^{-1/2}
 *
 * Combines:
 *   - Symplectic BAOAB Langevin integration with splitmix64 Box-Muller noise
 *   - SVGD repulsive/consensus kernel drift scaled by eta (eta == 0 turns
 *     SVGD coupling and birth-death branching off)
 *   - Non-local birth-death branching every m_b steps
 *
 * Classical CPU algorithm only; no quantum speedup claimed.
 * ========================================================================== */
inline constexpr uint32_t kBsvgdMaxParticles = 16u;
inline constexpr uint32_t kBsvgdMaxDim       = 64u;

struct alignas(64) BsvgdEnsemble {
    /* 16 * 64 * 4 = 4096 B each => 12 KB + small metadata < 16 KB L1D. */
    std::array<float, kBsvgdMaxParticles * kBsvgdMaxDim> x{};
    std::array<float, kBsvgdMaxParticles * kBsvgdMaxDim> p{};
    std::array<float, kBsvgdMaxParticles * kBsvgdMaxDim> grad{};
    std::array<float, kBsvgdMaxParticles * kBsvgdMaxParticles> kernel{};
    std::array<float, kBsvgdMaxParticles> energy{};
    std::array<float, kBsvgdMaxParticles> weight{};
};
static_assert(sizeof(BsvgdEnsemble) <= 16u * 1024u,
              "BsvgdEnsemble must remain <= 16 KB L1D-resident");

struct BsvgdConfig {
    uint32_t num_particles   = 16u;  /* B <= 16 */
    uint32_t dim             = 4u;   /* d <= 64 */
    uint32_t steps           = 80u;
    uint32_t branch_interval = 10u;  /* m_b steps between birth-death checks */
    float    dt              = 0.05f;
    float    gamma           = 1.0f; /* BAOAB friction */
    float    temperature     = 0.1f; /* O-step thermal scale (>= 0) */
    float    eta             = 0.15f;/* SVGD step size (0 => coupling OFF) */
    float    bandwidth       = 1.0f; /* IMQ bandwidth h (> 0) */
    float    branch_jitter   = 0.05f;
    uint64_t seed            = 0xBA0AB5A6D1234ULL;
    bool     enable_branching = true;
};

struct BsvgdResult {
    std::vector<float> best_x;
    std::vector<float> particles_x; /* row-major B x d */
    std::vector<float> energies;    /* size B */
    double   best_energy      = 0.0;
    double   mean_energy      = 0.0;
    double   spread_l2        = 0.0; /* RMS distance of particles from centroid */
    uint32_t best_particle    = 0;
    uint32_t branch_events    = 0;
    uint32_t steps_run        = 0;
    bool     ok               = false;
    std::string reason; /* "OK" | "NODATA:<reason>" */
};

/* Potential oracle: computes U(x) and writes gradient dU/dx into out_grad. */
using BsvgdPotentialFn = std::function<double(const float* x, float* out_grad, uint32_t dim)>;

BsvgdResult bsvgd_explore(const BsvgdConfig& cfg,
                          const BsvgdPotentialFn& potential_fn,
                          const std::vector<float>& init_particles = {});

/* Opt-in flag for BSVGD exploration hook inside GNNPUCTMCTS::search():
 * CYBER_MCTS_BSVGD in {1,true,on,yes}. Default off so existing MCTS receipts
 * are unchanged unless explicitly requested. */
bool bsvgd_mcts_enabled();

/* Applies a lightweight BSVGD exploration pass over root action score modes
 * and returns the updated MctsSearchResult. */
MctsSearchResult apply_bsvgd_to_mcts(MctsSearchResult result,
                                     const BsvgdConfig& cfg = {});

} // namespace cyber::cognitive
