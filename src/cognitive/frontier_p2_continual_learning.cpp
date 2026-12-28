#include "cyber/frontier_p2_continual_learning.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>

namespace cyber {
namespace frontier {
namespace p2cl1 {

namespace {
constexpr double kPi = 3.14159265358979323846;
}

// ---------------------------------------------------------------------------
// RNG
// ---------------------------------------------------------------------------
Rng::Rng(std::uint64_t seed) : state(seed) {}

std::uint64_t Rng::next_u64() {
    state += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double Rng::uniform() {
    return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
}

double Rng::uniform(double lo, double hi) { return lo + (hi - lo) * uniform(); }

double Rng::normal() {
    if (has_spare) {
        has_spare = false;
        return spare;
    }
    const double u1 = (static_cast<double>(next_u64() >> 11) + 0.5) *
                      (1.0 / 9007199254740992.0);
    const double u2 = (static_cast<double>(next_u64() >> 11) + 0.5) *
                      (1.0 / 9007199254740992.0);
    const double r = std::sqrt(-2.0 * std::log(u1));
    const double theta = 2.0 * kPi * u2;
    spare = r * std::sin(theta);
    has_spare = true;
    return r * std::cos(theta);
}

int Rng::uniform_int(int n) {
    if (n <= 1) return 0;
    return static_cast<int>(next_u64() % static_cast<std::uint64_t>(n));
}

double Rng::normal_with_sd(double sd) { return normal() * sd; }

void Rng::shuffle(std::vector<int> & v) {
    for (int i = static_cast<int>(v.size()) - 1; i > 0; --i) {
        const int j = uniform_int(i + 1);
        std::swap(v[static_cast<std::size_t>(i)], v[static_cast<std::size_t>(j)]);
    }
}

std::uint64_t mix_seed(std::uint64_t a, std::uint64_t b) {
    std::uint64_t z = a + 0x9E3779B97F4A7C15ULL + (b << 6) + (b >> 2);
    z ^= z >> 30;
    z *= 0xBF58476D1CE4E5B9ULL;
    z ^= z >> 27;
    z *= 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

// ---------------------------------------------------------------------------
// Task suite
// ---------------------------------------------------------------------------
const std::array<TaskSpec, kNumTasks> & task_specs() {
    static const std::array<TaskSpec, kNumTasks> specs = [] {
        std::array<TaskSpec, kNumTasks> s;
        s[0].id = 0;
        s[0].name = "cls_xor4";
        s[0].loss = LossKind::Classification;
        s[0].active = 4;
        s[0].mean = {0.6, -0.4, 0.2, 0.0, 0.0, 0.0, 0.0, 0.0};
        s[1].id = 1;
        s[1].name = "cls_mixed3";
        s[1].loss = LossKind::Classification;
        s[1].active = 3;
        s[1].mean = {0.0, 0.0, 0.5, 0.5, -0.3, 0.0, 0.0, 0.0};
        s[2].id = 2;
        s[2].name = "cls_shift4";
        s[2].loss = LossKind::Classification;
        s[2].active = 4;
        s[2].mean = {-0.5, 0.5, 0.3, 0.1, 0.0, 0.0, 0.0, 0.0};
        s[3].id = 3;
        s[3].name = "reg_linear4";
        s[3].loss = LossKind::Regression;
        s[3].active = 4;
        s[3].mean = {0.2, 0.3, -0.2, 0.4, 0.1, -0.1, 0.0, 0.0};
        s[4].id = 4;
        s[4].name = "reg_quad4";
        s[4].loss = LossKind::Regression;
        s[4].active = 4;
        s[4].mean = {0.0, 0.2, 0.4, -0.3, 0.5, 0.0, 0.0, 0.0};
        s[5].id = 5;
        s[5].name = "alg_parity6";
        s[5].loss = LossKind::Classification;
        s[5].active = 2;
        s[5].mean = {0.1, -0.1, 0.2, 0.3, -0.2, 0.4, -0.3, 0.1};
        s[6].id = 6;
        s[6].name = "alg_majority5";
        s[6].loss = LossKind::Classification;
        s[6].active = 2;
        s[6].mean = {0.0, 0.1, -0.1, 0.2, 0.3, 0.1, 0.2, -0.2};
        s[7].id = 7;
        s[7].name = "reg_interact4";
        s[7].loss = LossKind::Regression;
        s[7].active = 4;
        s[7].mean = {0.2, -0.2, 0.1, 0.3, 0.2, -0.1, 0.1, 0.2};
        return s;
    }();
    return specs;
}

namespace {

void write_label(const TaskSpec & spec, const double * x, double * y) {
    for (int j = 0; j < kTaskOut; ++j) y[j] = 0.0;
    const int t = spec.id;
    if (t == 0 || t == 2) {
        const int b0 = x[0] > 0.0 ? 1 : 0;
        const int b1 = x[1] > 0.0 ? 1 : 0;
        const int b2 = x[2] > 0.0 ? 1 : 0;
        int cls = 2 * (b0 ^ b1) + b2;
        if (t == 2) cls = (cls + 1) % 4;
        y[cls] = 1.0;
    } else if (t == 1) {
        const int s = (x[3] > 0.0 ? 1 : 0) + (x[4] > 0.0 ? 1 : 0) +
                      (x[5] > 0.0 ? 1 : 0);
        const int cls = s >= 3 ? 0 : (s <= 0 ? 1 : 2);
        y[cls] = 1.0;
    } else if (t == 3) {
        for (int d = 0; d < 4; ++d) {
            double v = 0.0;
            for (int j = 0; j < kTaskDim; ++j) {
                const double w =
                    0.55 * std::sin(1.3 * (d + 1) + 0.7 * (j + 1));
                v += w * x[j];
            }
            y[d] = v;
        }
    } else if (t == 4) {
        y[0] = 0.5 * (x[0] * x[0] - 1.0) + 0.4 * x[1] * x[2] - 0.3 * x[3];
        y[1] = 0.6 * std::sin(x[4]) + 0.3 * x[5] * x[6];
        y[2] = 0.4 * std::cos(x[6]) - 0.2 * x[7] * x[7];
        y[3] = 0.3 * x[0] * x[7] + 0.2 * x[2];
    } else if (t == 5) {
        int parity = 0;
        for (int j = 0; j < 6; ++j) parity += x[j] > 0.0 ? 1 : 0;
        y[parity % 2] = 1.0;
    } else if (t == 6) {
        int cnt = 0;
        for (int j = 0; j < 5; ++j) cnt += x[j] > 0.0 ? 1 : 0;
        y[cnt >= 3 ? 1 : 0] = 1.0;
    } else {
        y[0] = x[0] * x[1] + 0.5 * x[2];
        y[1] = x[2] * x[3] - 0.4 * x[4];
        y[2] = x[5] * x[6] + 0.3 * x[7];
        y[3] = 0.5 * x[0] - 0.3 * x[1] * x[3] + 0.2 * x[4] * x[5];
    }
}

Dataset make_split(const TaskSpec & spec, std::uint64_t seed, int n,
                   std::uint64_t salt, bool ood) {
    Dataset ds;
    ds.n = n;
    ds.x.resize(static_cast<std::size_t>(n) * kTaskDim);
    ds.y.resize(static_cast<std::size_t>(n) * kTaskOut);
    Rng rng(mix_seed(mix_seed(seed, salt), static_cast<std::uint64_t>(spec.id)));
    for (int i = 0; i < n; ++i) {
        double * xr = &ds.x[static_cast<std::size_t>(i) * kTaskDim];
        for (int d = 0; d < kTaskDim; ++d) {
            double x = spec.mean[d] + rng.normal();
            if (ood) {
                x = spec.mean[d] + 0.5 * ((d & 1) ? 1.0 : -1.0) +
                    1.5 * rng.normal();
            }
            xr[d] = x;
        }
        write_label(spec, xr, &ds.y[static_cast<std::size_t>(i) * kTaskOut]);
    }
    return ds;
}

}  // namespace

std::vector<Task> generate_task_suite(std::uint64_t seed, int n_train,
                                      int n_test, int n_ood) {
    const auto & specs = task_specs();
    std::vector<Task> out;
    out.reserve(kNumTasks);
    for (int t = 0; t < kNumTasks; ++t) {
        Task task;
        task.spec = specs[static_cast<std::size_t>(t)];
        task.train = make_split(task.spec, seed, n_train, 0xC1A00101ULL, false);
        task.test = make_split(task.spec, seed, n_test, 0xC1A00102ULL, false);
        task.ood = make_split(task.spec, seed, n_ood, 0xC1A00103ULL, true);
        out.push_back(std::move(task));
    }
    return out;
}

std::vector<int> make_task_order(int order_index) {
    std::vector<int> order(kNumTasks);
    for (int i = 0; i < kNumTasks; ++i) order[static_cast<std::size_t>(i)] = i;
    if (order_index == 0) return order;
    const std::uint64_t s =
        order_index == 1 ? 0x51A7E001ULL : 0x51A7E002ULL;
    Rng rng(s);
    rng.shuffle(order);
    return order;
}

// ---------------------------------------------------------------------------
// MLP
// ---------------------------------------------------------------------------
MlpLayout mlp_layout(const MlpConfig & cfg) {
    MlpLayout l;
    l.w1 = 0;
    l.b1 = l.w1 + cfg.din * cfg.h1;
    l.w2 = l.b1 + cfg.h1;
    l.b2 = l.w2 + cfg.h1 * cfg.h2;
    l.w3 = l.b2 + cfg.h2;
    l.b3 = l.w3 + cfg.h2 * cfg.dout;
    l.total = l.b3 + cfg.dout;
    return l;
}

int mlp_param_count(const MlpConfig & cfg) { return mlp_layout(cfg).total; }

int mlp_macs(const MlpConfig & cfg) {
    return cfg.din * cfg.h1 + cfg.h1 * cfg.h2 + cfg.h2 * cfg.dout;
}

std::vector<double> mlp_init(const MlpConfig & cfg, Rng & rng) {
    const MlpLayout l = mlp_layout(cfg);
    std::vector<double> th(static_cast<std::size_t>(l.total), 0.0);
    const double sd1 = std::sqrt(2.0 / (cfg.din + cfg.h1));
    const double sd2 = std::sqrt(2.0 / (cfg.h1 + cfg.h2));
    const double sd3 = std::sqrt(2.0 / (cfg.h2 + cfg.dout));
    for (int o = 0; o < cfg.h1; ++o)
        for (int i = 0; i < cfg.din; ++i)
            th[static_cast<std::size_t>(l.w1 + o * cfg.din + i)] =
                rng.normal_with_sd(sd1);
    for (int o = 0; o < cfg.h2; ++o)
        for (int i = 0; i < cfg.h1; ++i)
            th[static_cast<std::size_t>(l.w2 + o * cfg.h1 + i)] =
                rng.normal_with_sd(sd2);
    for (int o = 0; o < cfg.dout; ++o)
        for (int i = 0; i < cfg.h2; ++i)
            th[static_cast<std::size_t>(l.w3 + o * cfg.h2 + i)] =
                rng.normal_with_sd(sd3);
    return th;
}

void mlp_forward(const MlpConfig & cfg, const double * theta, const double * x,
                 MlpCache & c) {
    const MlpLayout l = mlp_layout(cfg);
    c.z1.assign(static_cast<std::size_t>(cfg.h1), 0.0);
    c.a1.assign(static_cast<std::size_t>(cfg.h1), 0.0);
    c.z2.assign(static_cast<std::size_t>(cfg.h2), 0.0);
    c.a2.assign(static_cast<std::size_t>(cfg.h2), 0.0);
    c.out.assign(static_cast<std::size_t>(cfg.dout), 0.0);
    for (int o = 0; o < cfg.h1; ++o) {
        double z = theta[l.b1 + o];
        const double * w = &theta[l.w1 + o * cfg.din];
        for (int i = 0; i < cfg.din; ++i) z += w[i] * x[i];
        c.z1[static_cast<std::size_t>(o)] = z;
        c.a1[static_cast<std::size_t>(o)] = std::tanh(z);
    }
    for (int o = 0; o < cfg.h2; ++o) {
        double z = theta[l.b2 + o];
        const double * w = &theta[l.w2 + o * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i) z += w[i] * c.a1[static_cast<std::size_t>(i)];
        c.z2[static_cast<std::size_t>(o)] = z;
        c.a2[static_cast<std::size_t>(o)] = std::tanh(z);
    }
    for (int o = 0; o < cfg.dout; ++o) {
        double z = theta[l.b3 + o];
        const double * w = &theta[l.w3 + o * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i) z += w[i] * c.a2[static_cast<std::size_t>(i)];
        c.out[static_cast<std::size_t>(o)] = z;
    }
}

void mlp_backward(const MlpConfig & cfg, const double * theta, const double * x,
                  const MlpCache & c, const double * dout,
                  std::vector<double> & grad) {
    const MlpLayout l = mlp_layout(cfg);
    if (grad.size() != static_cast<std::size_t>(l.total))
        throw std::invalid_argument("mlp_backward: grad size mismatch");
    std::vector<double> dz2(static_cast<std::size_t>(cfg.h2), 0.0);
    std::vector<double> da2(static_cast<std::size_t>(cfg.h2), 0.0);
    for (int o = 0; o < cfg.dout; ++o) {
        const double d = dout[o];
        grad[static_cast<std::size_t>(l.b3 + o)] += d;
        double * gw = &grad[static_cast<std::size_t>(l.w3 + o * cfg.h2)];
        for (int i = 0; i < cfg.h2; ++i)
            gw[i] += d * c.a2[static_cast<std::size_t>(i)];
        const double * w = &theta[l.w3 + o * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i)
            da2[static_cast<std::size_t>(i)] += d * w[i];
    }
    for (int i = 0; i < cfg.h2; ++i) {
        const double a = c.a2[static_cast<std::size_t>(i)];
        dz2[static_cast<std::size_t>(i)] = da2[static_cast<std::size_t>(i)] * (1.0 - a * a);
    }
    std::vector<double> da1(static_cast<std::size_t>(cfg.h1), 0.0);
    for (int o = 0; o < cfg.h2; ++o) {
        const double d = dz2[static_cast<std::size_t>(o)];
        grad[static_cast<std::size_t>(l.b2 + o)] += d;
        double * gw = &grad[static_cast<std::size_t>(l.w2 + o * cfg.h1)];
        for (int i = 0; i < cfg.h1; ++i)
            gw[i] += d * c.a1[static_cast<std::size_t>(i)];
        const double * w = &theta[l.w2 + o * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i)
            da1[static_cast<std::size_t>(i)] += d * w[i];
    }
    for (int i = 0; i < cfg.h1; ++i) {
        const double a = c.a1[static_cast<std::size_t>(i)];
        const double dz = da1[static_cast<std::size_t>(i)] * (1.0 - a * a);
        grad[static_cast<std::size_t>(l.b1 + i)] += dz;
        double * gw = &grad[static_cast<std::size_t>(l.w1 + i * cfg.din)];
        for (int j = 0; j < cfg.din; ++j) gw[j] += dz * x[j];
    }
}

// ---------------------------------------------------------------------------
// LoRA
// ---------------------------------------------------------------------------
LoraLayout lora_layout(const MlpConfig & cfg, int rank) {
    LoraLayout l;
    l.a1 = 0;
    l.b1 = l.a1 + rank * cfg.din;
    l.a2 = l.b1 + cfg.h1 * rank;
    l.b2 = l.a2 + rank * cfg.h1;
    l.a3 = l.b2 + cfg.h2 * rank;
    l.b3 = l.a3 + rank * cfg.h2;
    l.total = l.b3 + cfg.dout * rank;
    return l;
}

int lora_param_count(const MlpConfig & cfg, int rank) {
    return lora_layout(cfg, rank).total;
}

int lora_extra_macs(const MlpConfig & cfg, int rank) {
    return (rank * cfg.din + cfg.h1 * rank) + (rank * cfg.h1 + cfg.h2 * rank) +
           (rank * cfg.h2 + cfg.dout * rank);
}

std::vector<double> lora_init(const MlpConfig & cfg, int rank, Rng & rng) {
    const LoraLayout l = lora_layout(cfg, rank);
    std::vector<double> a(static_cast<std::size_t>(l.total), 0.0);
    const double sd1 = std::sqrt(1.0 / cfg.din);
    const double sd2 = std::sqrt(1.0 / cfg.h1);
    const double sd3 = std::sqrt(1.0 / cfg.h2);
    for (int k = 0; k < rank; ++k) {
        for (int i = 0; i < cfg.din; ++i)
            a[static_cast<std::size_t>(l.a1 + k * cfg.din + i)] =
                rng.normal_with_sd(sd1);
        for (int i = 0; i < cfg.h1; ++i)
            a[static_cast<std::size_t>(l.a2 + k * cfg.h1 + i)] =
                rng.normal_with_sd(sd2);
        for (int i = 0; i < cfg.h2; ++i)
            a[static_cast<std::size_t>(l.a3 + k * cfg.h2 + i)] =
                rng.normal_with_sd(sd3);
    }
    // B entries remain zero.
    return a;
}

void lora_forward(const MlpConfig & cfg, const double * base,
                  const double * adapter, int rank, const double * x,
                  LoraCache & c) {
    const MlpLayout bl = mlp_layout(cfg);
    const LoraLayout al = lora_layout(cfg, rank);
    const double inv_r = 1.0 / rank;
    c.z1.assign(static_cast<std::size_t>(cfg.h1), 0.0);
    c.a1.assign(static_cast<std::size_t>(cfg.h1), 0.0);
    c.z2.assign(static_cast<std::size_t>(cfg.h2), 0.0);
    c.a2.assign(static_cast<std::size_t>(cfg.h2), 0.0);
    c.out.assign(static_cast<std::size_t>(cfg.dout), 0.0);
    c.kin1.assign(static_cast<std::size_t>(rank), 0.0);
    c.kin2.assign(static_cast<std::size_t>(rank), 0.0);
    for (int k = 0; k < rank; ++k) {
        double s = 0.0;
        const double * arow = &adapter[al.a1 + k * cfg.din];
        for (int i = 0; i < cfg.din; ++i) s += arow[i] * x[i];
        c.kin1[static_cast<std::size_t>(k)] = s;
    }
    for (int o = 0; o < cfg.h1; ++o) {
        double z = base[bl.b1 + o];
        const double * w = &base[bl.w1 + o * cfg.din];
        for (int i = 0; i < cfg.din; ++i) z += w[i] * x[i];
        const double * brow = &adapter[al.b1 + o * rank];
        for (int k = 0; k < rank; ++k)
            z += inv_r * brow[k] * c.kin1[static_cast<std::size_t>(k)];
        c.z1[static_cast<std::size_t>(o)] = z;
        c.a1[static_cast<std::size_t>(o)] = std::tanh(z);
    }
    for (int k = 0; k < rank; ++k) {
        double s = 0.0;
        const double * arow = &adapter[al.a2 + k * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i)
            s += arow[i] * c.a1[static_cast<std::size_t>(i)];
        c.kin2[static_cast<std::size_t>(k)] = s;
    }
    for (int o = 0; o < cfg.h2; ++o) {
        double z = base[bl.b2 + o];
        const double * w = &base[bl.w2 + o * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i) z += w[i] * c.a1[static_cast<std::size_t>(i)];
        const double * brow = &adapter[al.b2 + o * rank];
        for (int k = 0; k < rank; ++k)
            z += inv_r * brow[k] * c.kin2[static_cast<std::size_t>(k)];
        c.z2[static_cast<std::size_t>(o)] = z;
        c.a2[static_cast<std::size_t>(o)] = std::tanh(z);
    }
    std::vector<double> kin3(static_cast<std::size_t>(rank), 0.0);
    for (int k = 0; k < rank; ++k) {
        double s = 0.0;
        const double * arow = &adapter[al.a3 + k * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i)
            s += arow[i] * c.a2[static_cast<std::size_t>(i)];
        kin3[static_cast<std::size_t>(k)] = s;
    }
    for (int o = 0; o < cfg.dout; ++o) {
        double z = base[bl.b3 + o];
        const double * w = &base[bl.w3 + o * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i) z += w[i] * c.a2[static_cast<std::size_t>(i)];
        const double * brow = &adapter[al.b3 + o * rank];
        for (int k = 0; k < rank; ++k)
            z += inv_r * brow[k] * kin3[static_cast<std::size_t>(k)];
        c.out[static_cast<std::size_t>(o)] = z;
    }
}

void lora_backward(const MlpConfig & cfg, const double * base,
                   const double * adapter, int rank, const double * x,
                   const LoraCache & c, const double * dout,
                   std::vector<double> * grad_base,
                   std::vector<double> & grad_adapter) {
    const MlpLayout bl = mlp_layout(cfg);
    const LoraLayout al = lora_layout(cfg, rank);
    const double inv_r = 1.0 / rank;
    std::vector<double> a3in(static_cast<std::size_t>(rank), 0.0);
    for (int k = 0; k < rank; ++k) {
        double s = 0.0;
        const double * arow = &adapter[al.a3 + k * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i)
            s += arow[i] * c.a2[static_cast<std::size_t>(i)];
        a3in[static_cast<std::size_t>(k)] = s;
    }
    std::vector<double> tmpB3(static_cast<std::size_t>(rank), 0.0);
    for (int o = 0; o < cfg.dout; ++o) {
        const double d = dout[o];
        const double * brow = &adapter[al.b3 + o * rank];
        for (int k = 0; k < rank; ++k) {
            tmpB3[static_cast<std::size_t>(k)] += d * brow[k];
            grad_adapter[static_cast<std::size_t>(al.b3 + o * rank + k)] +=
                inv_r * d * a3in[static_cast<std::size_t>(k)];
        }
        if (grad_base) {
            (*grad_base)[static_cast<std::size_t>(bl.b3 + o)] += d;
            double * gw = &(*grad_base)[static_cast<std::size_t>(bl.w3 + o * cfg.h2)];
            for (int i = 0; i < cfg.h2; ++i)
                gw[i] += d * c.a2[static_cast<std::size_t>(i)];
        }
    }
    for (int k = 0; k < rank; ++k) {
        for (int j = 0; j < cfg.h2; ++j) {
            grad_adapter[static_cast<std::size_t>(al.a3 + k * cfg.h2 + j)] +=
                inv_r * tmpB3[static_cast<std::size_t>(k)] *
                c.a2[static_cast<std::size_t>(j)];
        }
    }
    std::vector<double> da2(static_cast<std::size_t>(cfg.h2), 0.0);
    for (int o = 0; o < cfg.dout; ++o) {
        const double d = dout[o];
        const double * w = &base[bl.w3 + o * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i)
            da2[static_cast<std::size_t>(i)] += d * w[i];
    }
    for (int k = 0; k < rank; ++k) {
        const double * arow = &adapter[al.a3 + k * cfg.h2];
        for (int i = 0; i < cfg.h2; ++i)
            da2[static_cast<std::size_t>(i)] +=
                inv_r * tmpB3[static_cast<std::size_t>(k)] * arow[i];
    }
    std::vector<double> dz2(static_cast<std::size_t>(cfg.h2), 0.0);
    for (int i = 0; i < cfg.h2; ++i) {
        const double a = c.a2[static_cast<std::size_t>(i)];
        dz2[static_cast<std::size_t>(i)] = da2[static_cast<std::size_t>(i)] * (1.0 - a * a);
    }
    std::vector<double> tmpB2(static_cast<std::size_t>(rank), 0.0);
    for (int o = 0; o < cfg.h2; ++o) {
        const double d = dz2[static_cast<std::size_t>(o)];
        const double * brow = &adapter[al.b2 + o * rank];
        for (int k = 0; k < rank; ++k) {
            tmpB2[static_cast<std::size_t>(k)] += d * brow[k];
            grad_adapter[static_cast<std::size_t>(al.b2 + o * rank + k)] +=
                inv_r * d * c.kin2[static_cast<std::size_t>(k)];
        }
        if (grad_base) {
            (*grad_base)[static_cast<std::size_t>(bl.b2 + o)] += d;
            double * gw = &(*grad_base)[static_cast<std::size_t>(bl.w2 + o * cfg.h1)];
            for (int i = 0; i < cfg.h1; ++i)
                gw[i] += d * c.a1[static_cast<std::size_t>(i)];
        }
    }
    for (int k = 0; k < rank; ++k) {
        for (int j = 0; j < cfg.h1; ++j) {
            grad_adapter[static_cast<std::size_t>(al.a2 + k * cfg.h1 + j)] +=
                inv_r * tmpB2[static_cast<std::size_t>(k)] *
                c.a1[static_cast<std::size_t>(j)];
        }
    }
    std::vector<double> da1(static_cast<std::size_t>(cfg.h1), 0.0);
    for (int o = 0; o < cfg.h2; ++o) {
        const double d = dz2[static_cast<std::size_t>(o)];
        const double * w = &base[bl.w2 + o * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i)
            da1[static_cast<std::size_t>(i)] += d * w[i];
    }
    for (int k = 0; k < rank; ++k) {
        const double * arow = &adapter[al.a2 + k * cfg.h1];
        for (int i = 0; i < cfg.h1; ++i)
            da1[static_cast<std::size_t>(i)] +=
                inv_r * tmpB2[static_cast<std::size_t>(k)] * arow[i];
    }
    std::vector<double> dz1(static_cast<std::size_t>(cfg.h1), 0.0);
    for (int i = 0; i < cfg.h1; ++i) {
        const double a = c.a1[static_cast<std::size_t>(i)];
        dz1[static_cast<std::size_t>(i)] = da1[static_cast<std::size_t>(i)] * (1.0 - a * a);
    }
    std::vector<double> tmpB1(static_cast<std::size_t>(rank), 0.0);
    for (int o = 0; o < cfg.h1; ++o) {
        const double d = dz1[static_cast<std::size_t>(o)];
        const double * brow = &adapter[al.b1 + o * rank];
        for (int k = 0; k < rank; ++k) {
            tmpB1[static_cast<std::size_t>(k)] += d * brow[k];
            grad_adapter[static_cast<std::size_t>(al.b1 + o * rank + k)] +=
                inv_r * d * c.kin1[static_cast<std::size_t>(k)];
        }
        if (grad_base) {
            (*grad_base)[static_cast<std::size_t>(bl.b1 + o)] += d;
            double * gw = &(*grad_base)[static_cast<std::size_t>(bl.w1 + o * cfg.din)];
            for (int i = 0; i < cfg.din; ++i) gw[i] += d * x[i];
        }
    }
    for (int k = 0; k < rank; ++k) {
        for (int j = 0; j < cfg.din; ++j) {
            grad_adapter[static_cast<std::size_t>(al.a1 + k * cfg.din + j)] +=
                inv_r * tmpB1[static_cast<std::size_t>(k)] * x[j];
        }
    }
}

// ---------------------------------------------------------------------------
// Prompt / prefix tuning
// ---------------------------------------------------------------------------
int prompt_param_count(const MlpConfig & cfg) {
    return cfg.h1 + cfg.h2 + cfg.dout;
}

void prompt_effective_theta(const MlpConfig & cfg, const double * base,
                            const double * prompt, std::vector<double> & out) {
    const MlpLayout l = mlp_layout(cfg);
    out.assign(base, base + l.total);
    for (int i = 0; i < cfg.h1; ++i)
        out[static_cast<std::size_t>(l.b1 + i)] += prompt[i];
    for (int i = 0; i < cfg.h2; ++i)
        out[static_cast<std::size_t>(l.b2 + i)] += prompt[cfg.h1 + i];
    for (int i = 0; i < cfg.dout; ++i)
        out[static_cast<std::size_t>(l.b3 + i)] +=
            prompt[cfg.h1 + cfg.h2 + i];
}

void prompt_extract_grad(const MlpConfig & cfg, const std::vector<double> & grad_theta,
                         std::vector<double> & grad_prompt) {
    const MlpLayout l = mlp_layout(cfg);
    grad_prompt.assign(static_cast<std::size_t>(prompt_param_count(cfg)), 0.0);
    for (int i = 0; i < cfg.h1; ++i)
        grad_prompt[static_cast<std::size_t>(i)] =
            grad_theta[static_cast<std::size_t>(l.b1 + i)];
    for (int i = 0; i < cfg.h2; ++i)
        grad_prompt[static_cast<std::size_t>(cfg.h1 + i)] =
            grad_theta[static_cast<std::size_t>(l.b2 + i)];
    for (int i = 0; i < cfg.dout; ++i)
        grad_prompt[static_cast<std::size_t>(cfg.h1 + cfg.h2 + i)] =
            grad_theta[static_cast<std::size_t>(l.b3 + i)];
}

// ---------------------------------------------------------------------------
// Loss / metric helpers
// ---------------------------------------------------------------------------
void softmax_active(const double * logits, int active, double * probs) {
    double mx = -std::numeric_limits<double>::infinity();
    for (int c = 0; c < active; ++c)
        if (logits[c] > mx) mx = logits[c];
    double s = 0.0;
    for (int c = 0; c < active; ++c) {
        probs[c] = std::exp(logits[c] - mx);
        s += probs[c];
    }
    if (s <= 0.0 || !std::isfinite(s)) {
        for (int c = 0; c < active; ++c) probs[c] = 1.0 / active;
        return;
    }
    for (int c = 0; c < active; ++c) probs[c] /= s;
}

double sample_loss_grad(const TaskSpec & spec, const double * out,
                        const double * target, double * dout) {
    for (int j = 0; j < kTaskOut; ++j) dout[j] = 0.0;
    if (spec.loss == LossKind::Classification) {
        int cls = 0;
        for (int c = 1; c < spec.active; ++c)
            if (target[c] > target[cls]) cls = c;
        double probs[8] = {0.0};
        softmax_active(out, spec.active, probs);
        for (int c = 0; c < spec.active; ++c)
            dout[c] = probs[c] - (c == cls ? 1.0 : 0.0);
        const double p = probs[cls] > 1e-300 ? probs[cls] : 1e-300;
        return -std::log(p);
    }
    double se = 0.0;
    for (int c = 0; c < spec.active; ++c) {
        const double d = out[c] - target[c];
        se += d * d;
        dout[c] = 2.0 * d / spec.active;
    }
    return se / spec.active;
}

double sample_loss_value(const TaskSpec & spec, const double * out,
                         const double * target) {
    if (spec.loss == LossKind::Classification) {
        int cls = 0;
        for (int c = 1; c < spec.active; ++c)
            if (target[c] > target[cls]) cls = c;
        double probs[8] = {0.0};
        softmax_active(out, spec.active, probs);
        const double p = probs[cls] > 1e-300 ? probs[cls] : 1e-300;
        return -std::log(p);
    }
    double se = 0.0;
    for (int c = 0; c < spec.active; ++c) {
        const double d = out[c] - target[c];
        se += d * d;
    }
    return se / spec.active;
}

double kd_loss_grad(const TaskSpec & spec, const double * student,
                    const double * teacher, double * dout) {
    for (int j = 0; j < kTaskOut; ++j) dout[j] = 0.0;
    double se = 0.0;
    for (int c = 0; c < spec.active; ++c) {
        const double d = student[c] - teacher[c];
        se += d * d;
        dout[c] = 2.0 * d / spec.active;
    }
    return se / spec.active;
}

double regression_score(const TaskSpec & spec, const Dataset & ds,
                        const std::vector<double> & predictions) {
    if (ds.n <= 0 || predictions.size() <
                         static_cast<std::size_t>(ds.n) * kTaskOut)
        return 0.0;
    double sum_y = 0.0;
    const double cnt = static_cast<double>(ds.n) * spec.active;
    for (int i = 0; i < ds.n; ++i) {
        const double * y = ds.yrow(i);
        for (int c = 0; c < spec.active; ++c) sum_y += y[c];
    }
    const double mean_y = sum_y / cnt;
    double var = 0.0;
    double mse = 0.0;
    for (int i = 0; i < ds.n; ++i) {
        const double * y = ds.yrow(i);
        const double * p = &predictions[static_cast<std::size_t>(i) * kTaskOut];
        for (int c = 0; c < spec.active; ++c) {
            var += (y[c] - mean_y) * (y[c] - mean_y);
            const double d = p[c] - y[c];
            mse += d * d;
        }
    }
    if (var <= 1e-12) return 0.0;
    const double r2 = 1.0 - (mse / var);
    if (!std::isfinite(r2)) return 0.0;
    if (r2 < 0.0) return 0.0;
    if (r2 > 1.0) return 1.0;
    return r2;
}

// ---------------------------------------------------------------------------
// Replay buffers
// ---------------------------------------------------------------------------
BalancedReplayBuffer::BalancedReplayBuffer(int capacity_per_task)
    : cap_per_task_(capacity_per_task),
      per_task_(static_cast<std::size_t>(kNumTasks)) {}

int BalancedReplayBuffer::stored_for_task(int task) const {
    if (task < 0 || task >= kNumTasks) return 0;
    return static_cast<int>(per_task_[static_cast<std::size_t>(task)].size());
}

const std::vector<BufferSample> & BalancedReplayBuffer::stored(int task) const {
    if (task < 0 || task >= kNumTasks)
        throw std::invalid_argument("BalancedReplayBuffer::stored bad task");
    return per_task_[static_cast<std::size_t>(task)];
}

int BalancedReplayBuffer::total_samples() const {
    int total = 0;
    for (const auto & v : per_task_) total += static_cast<int>(v.size());
    return total;
}

std::size_t BalancedReplayBuffer::bytes() const {
    return static_cast<std::size_t>(total_samples()) * (kTaskDim + kTaskOut) *
           sizeof(double);
}

void BalancedReplayBuffer::add_task(int task, const Dataset & data,
                                    const TaskSpec & spec, Rng & rng) {
    if (task < 0 || task >= kNumTasks)
        throw std::invalid_argument("BalancedReplayBuffer::add_task bad task");
    auto & dst = per_task_[static_cast<std::size_t>(task)];
    dst.clear();
    if (cap_per_task_ <= 0 || data.n <= 0) return;
    std::vector<int> chosen;
    if (spec.loss == LossKind::Classification) {
        const int K = spec.active > 0 ? spec.active : 1;
        const int base = cap_per_task_ / K;
        const int rem = cap_per_task_ % K;
        std::vector<std::vector<int>> by_class(static_cast<std::size_t>(K));
        for (int i = 0; i < data.n; ++i) {
            const double * y = data.yrow(i);
            int cls = 0;
            for (int c = 1; c < K; ++c)
                if (y[c] > y[cls]) cls = c;
            by_class[static_cast<std::size_t>(cls)].push_back(i);
        }
        for (int c = 0; c < K; ++c) {
            auto & v = by_class[static_cast<std::size_t>(c)];
            rng.shuffle(v);
            const int quota = base + (c < rem ? 1 : 0);
            const int take = std::min(quota, static_cast<int>(v.size()));
            for (int j = 0; j < take; ++j) chosen.push_back(v[static_cast<std::size_t>(j)]);
        }
    } else {
        std::vector<int> idx(static_cast<std::size_t>(data.n));
        for (int i = 0; i < data.n; ++i) idx[static_cast<std::size_t>(i)] = i;
        rng.shuffle(idx);
        const int take = std::min(cap_per_task_, data.n);
        for (int j = 0; j < take; ++j) chosen.push_back(idx[static_cast<std::size_t>(j)]);
    }
    std::sort(chosen.begin(), chosen.end());
    for (int i : chosen) {
        BufferSample s;
        s.task = task;
        for (int d = 0; d < kTaskDim; ++d)
            s.x[static_cast<std::size_t>(d)] = data.xrow(i)[d];
        for (int d = 0; d < kTaskOut; ++d)
            s.y[static_cast<std::size_t>(d)] = data.yrow(i)[d];
        dst.push_back(s);
    }
}

std::vector<const BufferSample *> BalancedReplayBuffer::sample_balanced(
    int num, const std::vector<int> & available_tasks, Rng & rng) const {
    std::vector<const BufferSample *> out;
    if (num <= 0 || available_tasks.empty()) return out;
    std::vector<int> nonempty;
    for (int t : available_tasks) {
        if (t >= 0 && t < kNumTasks &&
            !per_task_[static_cast<std::size_t>(t)].empty())
            nonempty.push_back(t);
    }
    if (nonempty.empty()) return out;
    out.reserve(static_cast<std::size_t>(num));
    for (int s = 0; s < num; ++s) {
        const int t = nonempty[static_cast<std::size_t>(s) % nonempty.size()];
        const auto & v = per_task_[static_cast<std::size_t>(t)];
        const int idx = rng.uniform_int(static_cast<int>(v.size()));
        out.push_back(&v[static_cast<std::size_t>(idx)]);
    }
    return out;
}

ReservoirBuffer::ReservoirBuffer(int capacity) : cap_(capacity) {}

std::size_t ReservoirBuffer::bytes() const {
    return items_.size() * (kTaskDim + kTaskOut) * sizeof(double);
}

void ReservoirBuffer::add(const BufferSample & sample, Rng & rng) {
    if (cap_ <= 0) return;
    ++seen_;
    if (static_cast<int>(items_.size()) < cap_) {
        items_.push_back(sample);
        return;
    }
    const int j = rng.uniform_int(seen_);
    if (j < cap_) items_[static_cast<std::size_t>(j)] = sample;
}

std::vector<const BufferSample *> ReservoirBuffer::sample(int num, Rng & rng) const {
    std::vector<const BufferSample *> out;
    if (num <= 0 || items_.empty()) return out;
    out.reserve(static_cast<std::size_t>(num));
    for (int s = 0; s < num; ++s) {
        const int idx = rng.uniform_int(static_cast<int>(items_.size()));
        out.push_back(&items_[static_cast<std::size_t>(idx)]);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Adam
// ---------------------------------------------------------------------------
Adam::Adam(int n, double lr, double beta1, double beta2, double eps)
    : lr_(lr), beta1_(beta1), beta2_(beta2), eps_(eps), t_(0),
      m_(static_cast<std::size_t>(n), 0.0),
      v_(static_cast<std::size_t>(n), 0.0) {}

void Adam::step(std::vector<double> & theta, const std::vector<double> & grad) {
    if (theta.size() != grad.size() || theta.size() != m_.size())
        throw std::invalid_argument("Adam::step size mismatch");
    ++t_;
    const double b1t = 1.0 - std::pow(beta1_, t_);
    const double b2t = 1.0 - std::pow(beta2_, t_);
    for (std::size_t i = 0; i < theta.size(); ++i) {
        const double g = grad[i];
        m_[i] = beta1_ * m_[i] + (1.0 - beta1_) * g;
        v_[i] = beta2_ * v_[i] + (1.0 - beta2_) * g * g;
        const double mh = m_[i] / b1t;
        const double vh = v_[i] / b2t;
        theta[i] -= lr_ * mh / (std::sqrt(vh) + eps_);
    }
}

}  // namespace p2cl1
}  // namespace frontier
}  // namespace cyber
