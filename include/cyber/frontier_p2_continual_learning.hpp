#pragma once

// -----------------------------------------------------------------------------
// frontier_p2_continual_learning.hpp - P2-CL1 Phase-2 R&D primitives for
// continual / lifelong adaptation and catastrophic forgetting on a synthetic
// heterogeneous task suite (classification, regression, algorithmic rules).
//
// Clean-room C++17, deterministic SplitMix64 only, classical CPU arithmetic.
// Private R&D testbench: not a live-LLM claim, not wired into production.
// No filesystem/network/time/thread/GPU/secret access.
//
// Provides:
//   * deterministic PRNG + normal sampler;
//   * 8-task heterogeneous suite generator (train/test/OOD; fixed rules,
//     seeded input distributions) with configurable sizes;
//   * fixed 2-hidden tanh MLP trainer primitives (forward/backward/Adam);
//   * exact LoRA adapter forward/backward (base frozen or trainable);
//   * balanced/class-stratified replay buffer and uniform reservoir buffer;
//   * loss/score helpers for classification (softmax CE) and regression (MSE).
// -----------------------------------------------------------------------------

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cyber {
namespace frontier {
namespace p2cl1 {

// ---------------------------------------------------------------------------
// Deterministic RNG (SplitMix64) + standard normal via Box-Muller
// ---------------------------------------------------------------------------
struct Rng {
    std::uint64_t state;
    bool has_spare = false;
    double spare = 0.0;

    explicit Rng(std::uint64_t seed);
    std::uint64_t next_u64();
    double uniform();                 // [0,1)
    double uniform(double lo, double hi);
    double normal();                  // N(0,1)
    int uniform_int(int n);           // [0,n), n>0
    double normal_with_sd(double sd);
    void shuffle(std::vector<int> & v);
};

std::uint64_t mix_seed(std::uint64_t a, std::uint64_t b);

// ---------------------------------------------------------------------------
// Task suite
// ---------------------------------------------------------------------------
constexpr int kTaskDim = 8;
constexpr int kTaskOut = 8;
constexpr int kNumTasks = 8;
constexpr int kNumOrders = 3;

enum class LossKind { Classification, Regression };

struct TaskSpec {
    int id = 0;
    std::string name;
    LossKind loss = LossKind::Classification;
    int active = 0;  // active classes (cls) or active output dims (reg)
    std::array<double, kTaskDim> mean{};
};

struct Dataset {
    int n = 0;
    std::vector<double> x;  // n * kTaskDim
    std::vector<double> y;  // n * kTaskOut

    const double * xrow(int i) const { return &x[static_cast<std::size_t>(i) * kTaskDim]; }
    const double * yrow(int i) const { return &y[static_cast<std::size_t>(i) * kTaskOut]; }
};

struct Task {
    TaskSpec spec;
    Dataset train;
    Dataset test;
    Dataset ood;
};

const std::array<TaskSpec, kNumTasks> & task_specs();
std::vector<Task> generate_task_suite(std::uint64_t seed, int n_train = 128,
                                      int n_test = 128, int n_ood = 128);
std::vector<int> make_task_order(int order_index);  // 0 canonical, 1/2 fixed shuffles

// ---------------------------------------------------------------------------
// 2-hidden tanh MLP [din -> h1 -> h2 -> dout], linear output
// ---------------------------------------------------------------------------
struct MlpConfig {
    int din = 8;
    int h1 = 20;
    int h2 = 20;
    int dout = 8;
};

struct MlpLayout {
    int w1 = 0, b1 = 0, w2 = 0, b2 = 0, w3 = 0, b3 = 0, total = 0;
};

MlpLayout mlp_layout(const MlpConfig & cfg);
int mlp_param_count(const MlpConfig & cfg);
int mlp_macs(const MlpConfig & cfg);
std::vector<double> mlp_init(const MlpConfig & cfg, Rng & rng);

struct MlpCache {
    std::vector<double> z1, a1, z2, a2, out;
};

void mlp_forward(const MlpConfig & cfg, const double * theta, const double * x,
                 MlpCache & cache);
// Accumulates (does not clear) gradient into grad (size total).
void mlp_backward(const MlpConfig & cfg, const double * theta, const double * x,
                  const MlpCache & cache, const double * dout,
                  std::vector<double> & grad);

// ---------------------------------------------------------------------------
// LoRA adapter applied to all three weight matrices of the MLP
//   W_eff = W_base + (1/r) * B * A,  A: r x in, B: out x r.
// Layout: A1(r*din), B1(h1*r), A2(r*h1), B2(h2*r), A3(r*h2), B3(dout*r).
// Initialization: A ~ N(0, 1/sqrt(in)), B = 0 (so initial adapter is identity).
// ---------------------------------------------------------------------------
struct LoraLayout {
    int a1 = 0, b1 = 0, a2 = 0, b2 = 0, a3 = 0, b3 = 0, total = 0;
};

LoraLayout lora_layout(const MlpConfig & cfg, int rank);
int lora_param_count(const MlpConfig & cfg, int rank);
int lora_extra_macs(const MlpConfig & cfg, int rank);
std::vector<double> lora_init(const MlpConfig & cfg, int rank, Rng & rng);

struct LoraCache {
    std::vector<double> z1, a1, z2, a2, out;
    std::vector<double> kin1, kin2;  // A1 x, A2 a1
};

void lora_forward(const MlpConfig & cfg, const double * base,
                  const double * adapter, int rank, const double * x,
                  LoraCache & cache);
// grad_base may be nullptr (frozen base). Accumulates into provided vectors.
void lora_backward(const MlpConfig & cfg, const double * base,
                   const double * adapter, int rank, const double * x,
                   const LoraCache & cache, const double * dout,
                   std::vector<double> * grad_base,
                   std::vector<double> & grad_adapter);

// Prompt/prefix tuning: per-task additive prompt biases on all three layers.
int prompt_param_count(const MlpConfig & cfg);  // h1 + h2 + dout
void prompt_effective_theta(const MlpConfig & cfg, const double * base,
                            const double * prompt, std::vector<double> & out_theta);
void prompt_extract_grad(const MlpConfig & cfg, const std::vector<double> & grad_theta,
                         std::vector<double> & grad_prompt);

// ---------------------------------------------------------------------------
// Loss / metric helpers
// ---------------------------------------------------------------------------
// Writes gradient wrt model output (size kTaskOut; inactive dims zeroed) and
// returns scalar sample loss (CE for classification, MSE over active dims for
// regression). target is the row y in the task dataset.
double sample_loss_grad(const TaskSpec & spec, const double * out,
                        const double * target, double * dout);
double sample_loss_value(const TaskSpec & spec, const double * out,
                         const double * target);
// KD: MSE over active output dims between student and teacher outputs.
double kd_loss_grad(const TaskSpec & spec, const double * student,
                    const double * teacher, double * dout);
// Regression R2 score in [0,1] clamped; classification accuracy in [0,1].
double regression_score(const TaskSpec & spec, const Dataset & ds,
                        const std::vector<double> & predictions);
// Softmax over active classes; fills probs[0..active-1].
void softmax_active(const double * logits, int active, double * probs);

// ---------------------------------------------------------------------------
// Replay buffers
// ---------------------------------------------------------------------------
struct BufferSample {
    std::array<double, kTaskDim> x{};
    std::array<double, kTaskOut> y{};
    int task = -1;
};

class BalancedReplayBuffer {
public:
    explicit BalancedReplayBuffer(int capacity_per_task);

    // Stores up to capacity_per_task samples for task: class-stratified for
    // classification (equal per active class), uniform-without-replacement for
    // regression. Deterministic given rng. Existing task entries are replaced.
    void add_task(int task, const Dataset & data, const TaskSpec & spec, Rng & rng);

    // Round-robin across available tasks (equal task counts up to rounding) and
    // uniform within each task's stored buffer. Returns pointers into storage.
    std::vector<const BufferSample *> sample_balanced(
        int num, const std::vector<int> & available_tasks, Rng & rng) const;

    int capacity_per_task() const { return cap_per_task_; }
    int stored_for_task(int task) const;
    const std::vector<BufferSample> & stored(int task) const;
    int total_samples() const;
    std::size_t bytes() const;  // exact fp64 bytes stored (x+y)

private:
    int cap_per_task_ = 0;
    std::vector<std::vector<BufferSample>> per_task_;
};

class ReservoirBuffer {
public:
    explicit ReservoirBuffer(int capacity);

    void add(const BufferSample & sample, Rng & rng);
    std::vector<const BufferSample *> sample(int num, Rng & rng) const;

    int capacity() const { return cap_; }
    int size() const { return static_cast<int>(items_.size()); }
    int seen() const { return seen_; }
    std::size_t bytes() const;

private:
    int cap_ = 0;
    int seen_ = 0;
    std::vector<BufferSample> items_;
};

// ---------------------------------------------------------------------------
// Adam optimizer
// ---------------------------------------------------------------------------
class Adam {
public:
    Adam() = default;
    explicit Adam(int n, double lr = 0.01, double beta1 = 0.9,
                  double beta2 = 0.999, double eps = 1e-8);

    void step(std::vector<double> & theta, const std::vector<double> & grad);
    int step_count() const { return t_; }
    double lr() const { return lr_; }

private:
    double lr_ = 0.01, beta1_ = 0.9, beta2_ = 0.999, eps_ = 1e-8;
    int t_ = 0;
    std::vector<double> m_, v_;
};

}  // namespace p2cl1
}  // namespace frontier
}  // namespace cyber
