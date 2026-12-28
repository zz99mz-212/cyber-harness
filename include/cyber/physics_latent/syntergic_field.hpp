#pragma once

// Clean-room classical embedding-space physics primitives:
//   - Module A (cyber::synfield): Pinned Laplacian equilibrium field solver,
//     FAS-AMR multigrid solver, spectral diagnostics, holographic capacity.
//   - Module B (cyber::ghrr): GHRR 4x4 non-commutative unitary matrix binding,
//     FHRR phase superposition, role permutation, Wilson plaquette holonomy.
//   - Module C (cyber::settle): 4-energy coupled settling solver with Banach
//     contraction certification and fail-closed guards.
//   - Module D (cyber::synfield): Sparse echo-state reservoir with online RLS
//     readout projection into arbitrary host embedding dimensions.
//
// All kernels are deterministic classical CPU algorithms with runtime AVX2+FMA
// dispatch and exact scalar fallback oracles. No compile-time SIMD macro gates.
// No quantum speedup or physical spacetime claims.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::synfield {

struct FieldConfig {
    uint32_t n = 256;       // Ring/graph node count (> 0)
    uint32_t deg = 4;       // Even regular degree; radius = deg / 2 < n
    float a = 0.15f;        // Laplacian coupling strength (> 0)
    uint32_t iters = 16;    // Jacobi relaxation sweeps per step (> 0)
    float mu = 0.15f;       // RMS normalization blend in [0, 1]
    float c = 1.0f;         // Target RMS scale
    uint32_t n_pins = 0;    // Number of Dirichlet pin constraints (<= n)
};

struct FieldMetrics {
    double dirichlet_energy = 0.0;
    double ipr = 0.0;
    double rhat_wh = 0.0;
    double curvature_kappa = 0.0;
    double residual = 0.0;
    uint32_t sweeps = 0;
    uint64_t nan_seen = 0;
    uint64_t avx2_calls = 0;
    uint64_t scalar_calls = 0;
    uint32_t rms_zero = 0;
};

struct CapacityPrediction {
    double var = 0.0;
    double snr = 0.0;
    double m_knee = 0.0;
    double bits = 0.0;
};

struct MultigridResult {
    int rc = 0;
    FieldMetrics metrics{};
    uint32_t levels = 0;
    uint32_t vcycles = 0;
    uint64_t mg_work_nodes = 0;
    uint64_t single_work_nodes = 0;
    double mg_time_ms = 0.0;
    double single_time_ms = 0.0;
    double work_speedup = 1.0;
    double wall_speedup = 1.0;
    double single_residual = 0.0;
};

// Runtime CPU capability probe (AVX2 + FMA).
bool avx2_available() noexcept;

// Spectral helpers for pinned ring Laplacian (I + a L) y = rhs.
double field_gain(double a, double lambda) noexcept;
double field_lambda_max(uint32_t deg) noexcept;
std::size_t field_scratch_floats(uint32_t n) noexcept;
double field_rms(const float* x, std::size_t n) noexcept;
double field_cosine(const float* a, const float* b, std::size_t n) noexcept;

// Single equilibrium step: returns 0 on success, 1 on non-finite input, 2 on bad arg.
int field_step_scalar(const FieldConfig& cfg, const float* s, const float* u,
                      const int32_t* pin_idx, const float* pin_val,
                      float* out, float* scratch, FieldMetrics* metrics) noexcept;

int field_step_avx2(const FieldConfig& cfg, const float* s, const float* u,
                    const int32_t* pin_idx, const float* pin_val,
                    float* out, float* scratch, FieldMetrics* metrics) noexcept;

int field_step(const FieldConfig& cfg, const float* s, const float* u,
               const int32_t* pin_idx, const float* pin_val,
               float* out, float* scratch, FieldMetrics* metrics) noexcept;

// Single-level iterative equilibrium solve.
// mode == 0: single call to field_step with cfg.iters sweeps.
// mode == 1: cfg.iters outer calls of 1 sweep each.
int field_settle(const FieldConfig& cfg, const float* s0, const float* u,
                 const int32_t* pin_idx, const float* pin_val,
                 int mode, float* out, float* scratch, FieldMetrics* metrics) noexcept;

// Recursive coarse-to-fine FAS-AMR multigrid solve for (I + a L) y = rhs(s0, u).
// Also optionally runs a matched single-level Jacobi baseline on the same RHS
// to report genuine un-clamped work_speedup and wall_speedup.
MultigridResult field_multigrid_settle(
    const FieldConfig& cfg, const float* s0, const float* u,
    const int32_t* pin_idx, const float* pin_val,
    float* out, double tol = 1e-5, uint32_t max_vcycles = 32,
    uint32_t pre_smooth = 2, uint32_t post_smooth = 2,
    bool benchmark_single_level = true, uint32_t max_single_sweeps = 4000);

// Exact spectral diagnostics on floating-point field vectors.
double compute_ipr(const float* x, std::size_t n) noexcept;
double compute_rhat_wh(const float* x, std::size_t n, bool drop_dc = true) noexcept;
double compute_dirichlet_energy(const float* x, std::size_t n, uint32_t deg) noexcept;
double compute_curvature_kappa(const float* x, std::size_t n, uint32_t deg) noexcept;
void populate_field_metrics(const FieldConfig& cfg, const float* x,
                            FieldMetrics& metrics) noexcept;

CapacityPrediction predict_holographic_capacity(uint32_t m_items, uint32_t d) noexcept;

// Module D: Sparse random recurrent reservoir + online RLS/Ridge readout.
struct ReservoirConfig {
    std::size_t in_dim = 64;
    std::size_t res_dim = 128;
    std::size_t out_dim = 2048;
    float spectral_radius = 0.85f;   // Strictly in (0, 1)
    float leak_rate = 0.5f;          // In (0, 1]
    float input_scale = 0.45f;       // Scaling on dense input projection W_in
    std::size_t fan_in = 8;          // Nonzeros per row of sparse W_res
    float ridge_lambda = 1e-2f;      // Initial RLS regularization (> 0)
    float rls_forgetting = 1.0f;     // In (0, 1]; 1.0 = exact growing-window RLS
    uint64_t seed = 0x51A5E4E5E401ULL;
    bool preserve_l2_norm = true;    // Rescale projected vector to ||x||_2
};

class SparseReservoirProjector {
public:
    SparseReservoirProjector() = default;

    bool init(const ReservoirConfig& cfg, std::string* err = nullptr);
    bool initialized() const noexcept { return ok_; }
    const ReservoirConfig& config() const noexcept { return cfg_; }
    double measured_spectral_radius() const noexcept { return measured_rho_; }

    void reset_state() noexcept;

    // Encode input vector x[in_dim] into reservoir state h_out[res_dim].
    // When stateless == true, uses zero previous state (does not mutate internal state).
    bool encode_reservoir(const float* x, float* h_out, bool stateless = true) const noexcept;
    bool encode_reservoir_step(const float* x, float* h_out) noexcept;

    // Online Recursive Least Squares (Sherman-Morrison) readout update.
    // X: [n_samples, in_dim] row-major, Y: [n_samples, out_dim] row-major.
    bool fit_rls_batch(const float* X, const float* Y, std::size_t n_samples,
                       bool stateless = true,
                       double* mse_before = nullptr,
                       double* mse_after = nullptr);

    // Project x[in_dim] -> y_out[out_dim]. Applies L2-norm preservation when
    // cfg.preserve_l2_norm == true (and ||x||_2 > 0).
    bool project(const float* x, float* y_out, bool stateless = true) const noexcept;
    bool project_step(const float* x, float* y_out) noexcept;

    // Raw projection bypassing L2-norm rescaling (useful for regression metrics).
    bool project_raw(const float* x, float* y_out, bool stateless = true) const noexcept;

    uint64_t rls_updates() const noexcept { return rls_updates_; }

private:
    void compute_features(const float* x, const float* h_prev, float* h_out) const noexcept;
    void readout_matmul(const float* h_bias, float* y_out) const noexcept;

    ReservoirConfig cfg_{};
    bool ok_ = false;
    double measured_rho_ = 0.0;
    uint64_t rls_updates_ = 0;

    // Dense input projection W_in [res_dim, in_dim]
    std::vector<float> w_in_;
    // Sparse recurrent matrix W_res in CSR format [res_dim, res_dim]
    std::vector<std::size_t> row_ptr_;
    std::vector<uint32_t> col_idx_;
    std::vector<float> val_;
    // Mutable recurrent state [res_dim]
    std::vector<float> state_;
    // Readout weights W_out [out_dim, res_dim + 1] (last col = bias)
    std::vector<float> w_out_;
    // Inverse covariance matrix P [(res_dim + 1), (res_dim + 1)]
    std::vector<double> p_inv_;
};

} // namespace cyber::synfield

namespace cyber::ghrr {

inline constexpr std::size_t kGhrrM = 4;
inline constexpr std::size_t kGhrrBlock = kGhrrM * kGhrrM;  // 16 complex entries
inline constexpr std::size_t kGhrrDefaultD = 256;
inline constexpr std::size_t kGhrrDefaultEffDim = kGhrrBlock * kGhrrDefaultD;  // 4096

struct AblationFlags {
    bool disable_ghrr = false;        // Replace 4x4 unitary multiply with commutative diagonal phase
    bool disable_fhrr_phase = false;  // Zero imaginary phase components (no phase interference)
    bool disable_permute = false;     // Make permute_role() the identity transform
    bool disable_residual = false;    // Drop residual identity/subject skip mixing
};

struct GhrrHypervector {
    std::size_t d = 0;
    std::size_t m = kGhrrM;
    std::vector<float> re;  // size d * 16, row-major 4x4 per slot
    std::vector<float> im;  // size d * 16, row-major 4x4 per slot

    std::size_t effdim() const noexcept { return m * m * d; }
    bool valid() const noexcept {
        return m == kGhrrM && d > 0 && re.size() == d * kGhrrBlock && im.size() == d * kGhrrBlock;
    }

    static GhrrHypervector identity(std::size_t d = kGhrrDefaultD);
    double max_unitarity_error() const noexcept;
};

struct PlaquetteReport {
    double frobenius_error = 0.0;       // Mean over slots of ||U_ab * U_bc * U_ca - I||_F
    double max_slot_error = 0.0;        // Max over slots
    double normalized_curvature = 0.0;  // frobenius_error / (2 * sqrt(m))
    bool consistent = false;            // frobenius_error < consistency_tol
};

// Deterministic unitary symbol encoding.
GhrrHypervector encode_symbol(std::string_view symbol,
                              std::size_t d = kGhrrDefaultD,
                              const AblationFlags& ablate = {});

GhrrHypervector encode_symbol_id(uint64_t seed,
                                 std::size_t d = kGhrrDefaultD,
                                 const AblationFlags& ablate = {});

// Conjugate transpose U^H per 4x4 slot.
GhrrHypervector dagger(const GhrrHypervector& a);

// Non-commutative 4x4 unitary matrix binding A * B (commutative diagonal when disable_ghrr).
GhrrHypervector bind(const GhrrHypervector& a,
                     const GhrrHypervector& b,
                     const AblationFlags& ablate = {});

// Left unbinding: A^H * AB recovers B.
GhrrHypervector unbind(const GhrrHypervector& ab,
                       const GhrrHypervector& a,
                       const AblationFlags& ablate = {});

// Right unbinding: AB * B^H recovers A.
GhrrHypervector unbind_right(const GhrrHypervector& ab,
                             const GhrrHypervector& b,
                             const AblationFlags& ablate = {});

// Unitary phase superposition via weighted sum + Newton-Schulz polar projection onto U(4).
GhrrHypervector bundle_superpose(const std::vector<GhrrHypervector>& items,
                                 const std::vector<float>& weights = {},
                                 const AblationFlags& ablate = {});

// Cyclic role permutation over slots (identity when disable_permute).
GhrrHypervector permute_role(const GhrrHypervector& h,
                             int64_t shift,
                             const AblationFlags& ablate = {});

// Residual identity/anchor blend projected back onto U(4) (returns delta when disable_residual).
GhrrHypervector residual_mix(const GhrrHypervector& base,
                             const GhrrHypervector& delta,
                             float alpha,
                             const AblationFlags& ablate = {});

// Normalized real-trace similarity in [-1, 1]: (1 / (m * d)) sum_s Re Tr(A_s^H B_s).
double similarity(const GhrrHypervector& a, const GhrrHypervector& b) noexcept;

// Scoped relational triple binding: subj * perm(rel,1) * perm(obj,2) * perm(t,3) * perm(file,4)
// with optional residual skip blend onto subj (controlled by ablate.disable_residual).
GhrrHypervector bind_triple_with_scope(const GhrrHypervector& subj,
                                       const GhrrHypervector& rel,
                                       const GhrrHypervector& obj,
                                       uint64_t t_bucket,
                                       uint64_t file_id,
                                       const AblationFlags& ablate = {});

// Wilson plaquette gauge holonomy over a 3-cycle: ||U_ab * U_bc * U_ca - I||_F.
PlaquetteReport compute_plaquette_holonomy(const GhrrHypervector& u_ab,
                                           const GhrrHypervector& u_bc,
                                           const GhrrHypervector& u_ca,
                                           double consistency_tol = 1e-3) noexcept;

// Runtime-dispatched complex 4x4 matrix multiply helpers (exposed for parity tests).
void matmul4c_scalar(const float* a_re, const float* a_im,
                     const float* b_re, const float* b_im,
                     float* c_re, float* c_im) noexcept;
void matmul4c_avx2(const float* a_re, const float* a_im,
                   const float* b_re, const float* b_im,
                   float* c_re, float* c_im) noexcept;

} // namespace cyber::ghrr

namespace cyber::settle {

enum class SettleStatus : int {
    Ok = 0,
    MaxIters = 1,
    NotContractive = 2,
    NoDataSpectrum = 3,
    NonFinite = 4,
    UndefinedResidual = 5,
    BadArg = 6
};

struct EnergyWeights {
    double lambda_head = 0.5;
    double lambda_bind = 0.05;
    double lambda_plaq = 0.01;
};

struct SettleConfig {
    int32_t k_max = 64;
    float gamma = 0.5f;         // Damping in (0, 1]
    float tol = 1e-5f;          // Relative residual tolerance (> 0)
    float fep_alpha = 0.5f;     // Prior precision for E_FEP
    float hopfield_beta = 1.5f; // Inverse temperature for Modern Hopfield head
    float step_size = 0.25f;    // Gradient step size eta for fixed-point map T(z)
};

struct SettleInputs {
    const float* prior = nullptr;               // [n], optional (zeros if null)
    const float* hopfield_memories = nullptr;   // [num_memories, n], optional
    std::size_t num_memories = 0;
    const float* bind_target = nullptr;         // [n], optional (GHRR unbound target)
    // Optional Wilson plaquette cycle links: z is interpreted as U_ca when
    // n == plaq_u_ab->d * kGhrrBlock * 2 (interleaved per slot: 16 re, 16 im).
    const ghrr::GhrrHypervector* plaq_u_ab = nullptr;
    const ghrr::GhrrHypervector* plaq_u_bc = nullptr;
    // Contraction certificate parameters (Banach fixed-point theorem).
    bool spectrum_known = true;
    float mu_lipschitz = 0.5f;
};

struct SettleEnergy {
    double total = 0.0;
    double e_fep = 0.0;
    double e_hopfield = 0.0;
    double e_unbind = 0.0;
    double e_plaq = 0.0;
    uint64_t nan_seen = 0;
};

struct SettleReport {
    SettleStatus status = SettleStatus::BadArg;
    int32_t k_used = 0;
    bool res_valid = false;
    bool rho_valid = false;
    float res_init = 0.0f;
    float res_final = 0.0f;
    float rho = 0.0f;
    double energy_init = 0.0;
    double energy_final = 0.0;
    double e_fep = 0.0;
    double e_hopfield = 0.0;
    double e_unbind = 0.0;
    double e_plaq = 0.0;
    uint64_t nan_seen = 0;
};

// Certify Banach contraction rate rho = (1 - gamma) + gamma * mu < 1.
// Returns 0 if contractive, 1 bad arg, 2 no spectrum data, 3 not contractive.
int certify_contraction(float gamma, bool spectrum_known, float mu, float* rho_out) noexcept;

// Evaluate the 4-energy objective and each component at latent state z[n].
SettleStatus evaluate_four_energy(const float* z, std::size_t n,
                                  const EnergyWeights& weights,
                                  const SettleConfig& cfg,
                                  const SettleInputs& inputs,
                                  SettleEnergy* out) noexcept;

// Relax latent state z[n] under:
//   E(z) = E_FEP(z) + lambda_head * E_Hopfield(z)
//        + lambda_bind * E_GHRR_Unbind(z) + lambda_plaq * E_Wilson_Plaquette(z)
// Enforces byte-overlap rejection, NaN rejection, and fail-closed NotContractive abort.
// scratch must hold at least 4 * n floats (fz, z_next, z0, grad).
SettleStatus settle_four_energy(float* z, float* scratch, std::size_t n,
                                const EnergyWeights& weights,
                                const SettleConfig& cfg,
                                const SettleInputs& inputs,
                                SettleReport* report) noexcept;

} // namespace cyber::settle
