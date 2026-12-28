#pragma once

/* ============================================================================
 * P2-PHY1: owned deterministic C++ benchmark + classical physics/energy-based
 * control models for Phase-2 R&D (Plans 34/44/35).
 *
 * CLASSICAL CPU DOUBLE-PRECISION ARITHMETIC ONLY. No quantum/physical speedup
 * claim; all "physics" labels denote classical structured dynamical models,
 * energy functions, or control priors. Deterministic splitmix64 streams; no
 * wall-clock or host-state dependence in any computed metric.
 *
 * New owned module: private R&D only, not registered in Make/CMake, no
 * production caller, no existing lane/receipt modified.
 * ========================================================================== */

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace cyber::frontier::p2physics {

inline constexpr int kMaxDim = 4;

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

/* Task families: 0 linear oscillator, 1 nonlinear inverted pendulum,
 * 2 coupled oscillator network, 3 two-node thermal flow. */
struct TaskSpec {
    int family{0};
    double params[8]{};
    double dt{0.05};
    int state_dim{2};
    int horizon{48};
    double u_max{2.5};
    double state_bound{5.0};
    double goal[kMaxDim]{};
    double obs_noise_std{0.0};
    double proc_noise_std{0.0};
    int partial{0}; /* 0 full observation, 1 positions-only (mechanical) */
    std::uint64_t noise_seed{0};
};

TaskSpec make_task(int family, std::uint64_t seed, int split /*0 dev,1 confirm*/,
                   int regime /*0 in_dist, 1 partial/noisy, 2 ood*/);
void sample_initial_state(const TaskSpec& spec, std::uint64_t seed, double* x);
void system_step(const TaskSpec& spec, const double* x, double u, int step,
                 double* x_next);

struct ObsState {
    double prev_pos[2]{0.0, 0.0};
    bool has_prev{false};
};

/* Deterministic observation encoder shared by every arm: fills feat[0..state_dim).
 * full observation: feat = x + obs noise; partial mechanical: positions observed
 * with noise, velocities estimated by finite difference from previous observed
 * position (clipped +/-8), initial velocity estimate 0. */
void encode_feature(const TaskSpec& spec, const double* x, int step,
                    ObsState& obs, double* feat);

double stage_cost(const TaskSpec& spec, const double* x, double u);
double primary_error(const TaskSpec& spec, const double* x);
bool constraint_violated(const TaskSpec& spec, const double* x);
double system_energy(const TaskSpec& spec, const double* x);
double oracle_action(const TaskSpec& spec, const double* x);

struct Dataset {
    int dim{0};
    int n{0};
    int family{0};
    double dt{0.05};
    std::vector<double> feat;          /* n*dim */
    std::vector<double> action;        /* n exploration actions */
    std::vector<double> next_feat;     /* n*dim */
    std::vector<double> oracle_action; /* n oracle action labels at visited states */
};

Dataset make_dataset(const TaskSpec& in_dist_spec, std::uint64_t seed,
                     int n_transitions);

enum class Mechanism : int {
    PhysicsEnergy = 0,
    Mpc = 1,
    ActiveInference = 2,
    EquilibriumProp = 3,
    Homeostatic = 4,
    PinnMpc = 5,
    MlpImitation = 6,
    Looped = 7,
    ModelFreeEs = 8,
    MlpSurrogateMpc = 9,
    ReactivePid = 10,
    Random = 11,
    Oracle = 12,
};

struct ControllerConfig {
    Mechanism mechanism{Mechanism::Random};
    std::string variant;
    int loop_k{4};
    double ep_beta{1.0};
    double phys_weight{0.0};
    int hidden{0};        /* 0 => mechanism default */
    int planner_horizon{6};
    int planner_samples{32};
    int planner_iters{2};
    double epistemic_weight{0.15};
    double complexity_weight{0.02};
    double lr{0.01};
    int epochs{100};
    /* test/cut-wire hooks (default off) */
    bool cut_physics_zero{false};
    bool cut_no_integral{false};
};

struct TrainInfo {
    int param_count{0};
    double initial_loss{0.0};
    double final_loss{0.0};
    bool trained{false};
    int epochs_run{0};
    int env_steps_used{0};
};

class Controller {
  public:
    Controller();
    ~Controller();
    Controller(Controller&&) noexcept;
    Controller& operator=(Controller&&) noexcept;
    Controller(const Controller&) = delete;
    Controller& operator=(const Controller&) = delete;

    bool init(const ControllerConfig& cfg, const TaskSpec& train_spec,
              const Dataset& data, std::uint64_t seed);
    void reset_eval(const TaskSpec& eval_spec, std::uint64_t eval_seed);
    double act(const double* feature);
    TrainInfo train_info() const;
    int param_count() const;
    const std::string& variant() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* Mechanism-name helpers and arm catalog used by the driver / judge. */
struct ArmSpec {
    std::string name;
    Mechanism mechanism;
    std::string variant;
    bool is_treatment{false};
    bool is_oracle{false};
};
const std::vector<ArmSpec>& arm_catalog();
ControllerConfig config_for_arm(const ArmSpec& arm);

/* Public helpers for unit tests/cut-wires. */
struct PhysicsParams {
    int family{0};
    int dim{0};
    double dt{0.05};
    double c[8]{}; /* family-specific identified coefficients; zeroed => invalid */
    bool valid{false};
};
PhysicsParams fit_physics_parameters(const Dataset& data, int family, double dt);
void physics_predict(const PhysicsParams& p, const double* x, double u,
                     double* x_next);
bool eval_surrogate_mlp(const std::vector<double>& weights, int dim,
                        int hidden, const double* x, double u, double u_max,
                        double* out);
int surrogate_param_count(int dim, int hidden);

} // namespace cyber::frontier::p2physics
