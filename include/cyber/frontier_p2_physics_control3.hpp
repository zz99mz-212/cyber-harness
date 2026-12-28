#pragma once

/* ============================================================================
 * P2-PHY3: owned private Phase-2 R&D extension of the physics-grounded control
 * frontier. New standalone module (does not edit P2-PHY1/P2-PHY2 files or
 * receipts).
 *
 * CLASSICAL CPU DOUBLE-PRECISION ARITHMETIC ONLY. All "physics"/"energy"
 * labels denote classical structured dynamical models / energy functions;
 * no quantum or physical speedup claim. Deterministic splitmix64 streams; no
 * wall-clock or host-state dependence in any computed metric.
 * ========================================================================== */

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace cyber::frontier::p2physics3 {

inline constexpr int kMaxDim = 6;
inline constexpr int kMaxFault = 6;

struct Rng {
    std::uint64_t state{0x9E3779B97F4A7C15ULL};
    explicit Rng(std::uint64_t seed = 0) noexcept;
    std::uint64_t next() noexcept;
    double unit() noexcept;
    double normal() noexcept;
    double symmetric() noexcept;
};

std::uint64_t mix64(std::uint64_t x) noexcept;
double clampd(double v, double lo, double hi) noexcept;

/* Task families:
 * 0 linear oscillator, 1 nonlinear inverted pendulum, 2 coupled 2-mass network,
 * 3 two-node thermal flow (partial observes node 0 only), 4 underactuated
 * cart-pole, 5 bistable forced-free Duffing oscillator,
 * 6 three-node thermal ring (partial observes node 0 only),
 * 7 three-mass spring chain (positions-only partial). */
struct TaskSpec3 {
    int family{0};
    int regime{0};
    int split{0};
    double params[8]{};
    double dt{0.05};
    int state_dim{2};
    int horizon{48};
    double u_max{2.5};
    double state_bound{5.0};
    double goal[kMaxDim]{};
    double obs_noise_std{0.0};
    double proc_noise_std{0.0};
    int partial{0};      /* 0 full, 1 mechanical positions-only, 2 thermal node0-only */
    int delay_steps{0};  /* 0 or 1 actuator delay in fault/delay regimes */
    int fault_step{-1};  /* -1 none */
    double fault_act_loss{1.0};
    double fault_dist[kMaxFault]{};
    double fault_drift{0.0};
    double fault_omega{0.7};
    std::uint64_t noise_seed{0};
    /* PHY3 robustness extensions */
    double slew_max{0.0};           /* 0 = unlimited command slew per step */
    double obs_bias[kMaxDim]{};     /* constant sensor bias */
    double adv_amp{0.0};            /* unmodeled sinusoidal adversarial disturbance */
    double adv_omega{0.9};
};

TaskSpec3 make_task3(int family, std::uint64_t seed, int split /*0 dev,1 confirm*/,
                     int regime /*0..7*/);
void sample_initial_state3(const TaskSpec3& spec, std::uint64_t seed, double* x);
void system_step3(const TaskSpec3& spec, const double* x, double u, int step,
                  double* x_next);

struct ObsState3 {
    double prev_pos[3]{0.0, 0.0, 0.0};
    bool has_prev{false};
};

/* Deterministic observation encoder shared by all arms. Full: state + obs bias + noise.
 * Partial mechanical: observed positions (even indices) with bias/noise, velocities by
 * finite difference of consecutive observed positions (clipped +/-10); first step 0.
 * Partial thermal: node 0 observed with bias/noise, other node features = 0.0 (hidden). */
void encode_feature3(const TaskSpec3& spec, const double* x, int step,
                     ObsState3& obs, double* feat);
double stage_cost3(const TaskSpec3& spec, const double* x, double u);
double primary_error3(const TaskSpec3& spec, const double* x);
bool constraint_violated3(const TaskSpec3& spec, const double* x);
double system_energy3(const TaskSpec3& spec, const double* x);
double energy_work3(const TaskSpec3& spec, const double* x, double u);
void energy_grad3(const TaskSpec3& spec, const double* x, double* grad);

struct Dataset3 {
    int dim{0};
    int family{0};
    double dt{0.05};
    int n{0};
    std::vector<double> feat;          /* n*dim clean states */
    std::vector<double> action;        /* n exploration actions */
    std::vector<double> next_feat;     /* n*dim clean next states */
    std::vector<double> oracle_action; /* oracle action normalized by u_max */
    std::vector<int> cont;             /* 1 if next row continues from this next state */
};

Dataset3 make_dataset3(const TaskSpec3& in_dist_spec, std::uint64_t seed,
                       int n_transitions);

double oracle_action3(const TaskSpec3& spec, const double* x);

/* Structured physics model (nominal family-specific template fitted from data;
 * family 4 stores an identified local affine model; families 6/7 store a general
 * identified linear model A(dim*dim), B(dim), c(dim) in c[0..47]). */
struct PhysicsModel3 {
    int family{0};
    int dim{0};
    double dt{0.05};
    double c[64]{};
    bool valid{false};
};
PhysicsModel3 fit_physics_model3(const Dataset3& data, const TaskSpec3& spec);
void physics_predict3(const PhysicsModel3& p, const double* x, double u,
                      double* x_next);

struct AffineModel3 {
    int dim{0};
    int family{0};
    double dt{0.05};
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double c[kMaxDim]{};
    bool valid{false};
};
AffineModel3 fit_affine_model3(const Dataset3& data, const TaskSpec3& spec);
AffineModel3 fit_affine_model_local3(const Dataset3& data, const TaskSpec3& spec);
void affine_predict3(const AffineModel3& m, const double* x, double u,
                     double* x_next);

/* Random-Fourier-feature Bayesian GP residual (posterior mean + uncertainty). */
struct RffGpModel3 {
    int dim{0};
    int M{0};
    bool valid{false};
    double dt{0.05};
    double u_max{2.5};
    double W[32][kMaxDim + 1]{};
    double b[32]{};
    double w[32][kMaxDim]{};
    double Ainv[32][32]{};
    double sigma3[kMaxDim]{};
    double state_scale[kMaxDim]{};
};
RffGpModel3 fit_rff_gp_residual3(const Dataset3& data, const TaskSpec3& spec,
                                 const PhysicsModel3& phys, int M,
                                 std::uint64_t seed);
void rff_gp_predict_residual3(const RffGpModel3& m, const double* x, double u,
                              double* out_mean, double* out_q);

enum class Mechanism : int {
    PhysicsEnergy = 0,
    HybridResidual = 1,
    HybridRffGpMpc = 2,
    EnergyShapingHybrid = 3,
    NeuralOdeResidual = 4,
    PinnResidual = 5,
    ActiveInference = 6,
    LatentKf = 7,
    Homeostatic = 8,
    AdaptiveHybridOnline = 9,
    MpcAffine = 10,
    MlpImitation = 11,
    Looped = 12,
    MlpSurrogate = 13,
    ModelFreeEs = 14,
    ReactivePid = 15,
    Random = 16,
    Oracle = 17,
};

struct ControllerConfig3 {
    Mechanism mechanism{Mechanism::Random};
    std::string variant;
    int loop_k{4};
    int hidden{0};
    int planner_horizon{5};
    int planner_samples{25};
    int planner_iters{1};
    double epistemic_weight{0.0};
    double uncertainty_weight{0.02};
    double pinn_weight{0.5};
    double lr{0.01};
    int epochs{100};
    /* PHY3 robustness/tuning flags */
    bool robust_clip{false};
    bool local_affine{false};
    bool delta_surrogate{false};
    bool sat_aware{false};
    bool tuned_kf{false};
    bool combine_residual{false};
    bool gated_kf{false};
    double kf_q{0.002};
    double kf_r{0.0025};
    double trust_scale{4.0};
    double adapt_gain{0.12};
    double sat_gain_scale{0.65};
    /* test/cut-wire hooks (default off) */
    bool cut_physics_zero{false};
    bool cut_no_integral{false};
    bool cut_no_adapt{false};
    bool cut_kf_no_update{false};
    bool cut_residual_zero{false};
    bool cut_rff_zero{false};
    bool cut_uncertainty_zero{false};
    bool cut_ode_euler{false};
    bool cut_no_clip{false};
};

struct TrainInfo3 {
    int param_count{0};
    int env_steps_used{0};
    int epochs_run{0};
    bool trained{false};
    double initial_loss{0.0};
    double final_loss{0.0};
};

struct ComputeInfo3 {
    long long model_evals{0};
    long long planner_evals{0};
    long long act_calls{0};
};

class Controller3 {
  public:
    Controller3();
    ~Controller3();
    Controller3(Controller3&&) noexcept;
    Controller3& operator=(Controller3&&) noexcept;
    Controller3(const Controller3&) = delete;
    Controller3& operator=(const Controller3&) = delete;

    bool init(const ControllerConfig3& cfg, const TaskSpec3& train_spec,
              const Dataset3& data, std::uint64_t seed);
    void reset_eval(const TaskSpec3& eval_spec, std::uint64_t eval_seed);
    double act(const double* feature);
    TrainInfo3 train_info() const;
    ComputeInfo3 compute_info() const;
    int param_count() const;
    const std::string& variant() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct ArmSpec3 {
    std::string name;
    Mechanism mechanism;
    std::string variant;
    bool is_treatment{false};
    bool is_ablation{false};
    bool is_oracle{false};
};
const std::vector<ArmSpec3>& arm_catalog3();
ControllerConfig3 config_for_arm3(const ArmSpec3& arm);

/* Public helpers for unit tests / cut-wires. */
int mlp_policy_param_count3(int dim, int hidden);
int looped_param_count3(int dim, int hidden);
double state_scale3(int family, int dim, int idx);
void builtin_oracle_physics3(const TaskSpec3& spec, PhysicsModel3& out);

} // namespace cyber::frontier::p2physics3
