#pragma once

/* ============================================================================
 * P2-PHY2: owned private Phase-2 R&D extension of the physics-grounded control
 * frontier. New standalone module (does not edit P2-PHY1 files or receipts).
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

namespace cyber::frontier::p2physics2 {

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
 * cart-pole, 5 bistable forced-free Duffing oscillator. */
struct TaskSpec2 {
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
    int delay_steps{0};  /* 0 or 1 actuator delay in fault regime */
    int fault_step{-1};  /* -1 none */
    double fault_act_loss{1.0};
    double fault_dist[kMaxFault]{};
    double fault_drift{0.0};
    double fault_omega{0.7};
    std::uint64_t noise_seed{0};
};

TaskSpec2 make_task2(int family, std::uint64_t seed, int split /*0 dev,1 confirm*/,
                     int regime /*0 in_dist,1 partial_noisy,2 ood,3 fault_delay*/);
void sample_initial_state2(const TaskSpec2& spec, std::uint64_t seed, double* x);
void system_step2(const TaskSpec2& spec, const double* x, double u, int step,
                  double* x_next);

struct ObsState2 {
    double prev_pos[3]{0.0, 0.0, 0.0};
    bool has_prev{false};
};

/* Deterministic observation encoder shared by all arms. Full: state + obs noise.
 * Partial mechanical: observed positions (even indices) with noise, velocities by
 * finite difference of consecutive observed positions (clipped +/-10); first step 0.
 * Partial thermal: node 0 observed with noise, node 1 feature = 0.0 (hidden). */
void encode_feature2(const TaskSpec2& spec, const double* x, int step,
                     ObsState2& obs, double* feat);
double stage_cost2(const TaskSpec2& spec, const double* x, double u);
double primary_error2(const TaskSpec2& spec, const double* x);
bool constraint_violated2(const TaskSpec2& spec, const double* x);
double system_energy2(const TaskSpec2& spec, const double* x);
double energy_work2(const TaskSpec2& spec, const double* x, double u);
void energy_grad2(const TaskSpec2& spec, const double* x, double* grad);

struct Dataset2 {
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

Dataset2 make_dataset2(const TaskSpec2& in_dist_spec, std::uint64_t seed,
                       int n_transitions);

double oracle_action2(const TaskSpec2& spec, const double* x);

/* Structured physics model (nominal family-specific template fitted from data;
 * family 4 stores an identified local affine model in c[0..23]). */
struct PhysicsModel2 {
    int family{0};
    int dim{0};
    double dt{0.05};
    double c[32]{};
    bool valid{false};
};
PhysicsModel2 fit_physics_model2(const Dataset2& data, const TaskSpec2& spec);
void physics_predict2(const PhysicsModel2& p, const double* x, double u,
                      double* x_next);

struct AffineModel2 {
    int dim{0};
    int family{0};
    double dt{0.05};
    double A[kMaxDim][kMaxDim]{};
    double B[kMaxDim]{};
    double c[kMaxDim]{};
    bool valid{false};
};
AffineModel2 fit_affine_model2(const Dataset2& data, const TaskSpec2& spec);
void affine_predict2(const AffineModel2& m, const double* x, double u,
                     double* x_next);

/* Random-Fourier-feature Bayesian GP residual (posterior mean + uncertainty). */
struct RffGpModel2 {
    int dim{0};
    int M{0};
    bool valid{false};
    double dt{0.05};
    double u_max{2.5};
    double W[32][kMaxDim + 1]{};
    double b[32]{};
    double w[32][kMaxDim]{};
    double Ainv[32][32]{};
    double sigma2[kMaxDim]{};
    double state_scale[kMaxDim]{};
};
RffGpModel2 fit_rff_gp_residual2(const Dataset2& data, const TaskSpec2& spec,
                                 const PhysicsModel2& phys, int M,
                                 std::uint64_t seed);
void rff_gp_predict_residual2(const RffGpModel2& m, const double* x, double u,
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

struct ControllerConfig2 {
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
    /* test/cut-wire hooks (default off) */
    bool cut_physics_zero{false};
    bool cut_no_integral{false};
    bool cut_no_adapt{false};
    bool cut_kf_no_update{false};
    bool cut_residual_zero{false};
};

struct TrainInfo2 {
    int param_count{0};
    int env_steps_used{0};
    int epochs_run{0};
    bool trained{false};
    double initial_loss{0.0};
    double final_loss{0.0};
};

class Controller2 {
  public:
    Controller2();
    ~Controller2();
    Controller2(Controller2&&) noexcept;
    Controller2& operator=(Controller2&&) noexcept;
    Controller2(const Controller2&) = delete;
    Controller2& operator=(const Controller2&) = delete;

    bool init(const ControllerConfig2& cfg, const TaskSpec2& train_spec,
              const Dataset2& data, std::uint64_t seed);
    void reset_eval(const TaskSpec2& eval_spec, std::uint64_t eval_seed);
    double act(const double* feature);
    TrainInfo2 train_info() const;
    int param_count() const;
    const std::string& variant() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct ArmSpec2 {
    std::string name;
    Mechanism mechanism;
    std::string variant;
    bool is_treatment{false};
    bool is_oracle{false};
};
const std::vector<ArmSpec2>& arm_catalog2();
ControllerConfig2 config_for_arm2(const ArmSpec2& arm);

/* Public helpers for unit tests / cut-wires. */
int mlp_policy_param_count2(int dim, int hidden);
int looped_param_count2(int dim, int hidden);
double state_scale2(int family, int dim, int idx);
void builtin_oracle_physics2(const TaskSpec2& spec, PhysicsModel2& out);

} // namespace cyber::frontier::p2physics2
