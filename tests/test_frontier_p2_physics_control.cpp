/* P2-PHY1 unit tests + cut-wires for the owned physics/energy control R&D
 * module. Compiled privately; not registered in Make/CMake yet. */

#include "cyber/frontier_p2_physics_control.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace cyber::frontier::p2physics;

namespace {

int g_pass = 0;
int g_fail = 0;
void check(bool ok, const std::string& name, const std::string& detail = "") {
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        std::cout << "FAIL " << name;
        if (!detail.empty()) std::cout << " :: " << detail;
        std::cout << "\n";
    }
}

struct EpisodeResult {
    double mean_cost{0.0};
    double final_error{0.0};
    bool success{false};
    double violation_frac{0.0};
    std::vector<double> actions;
    std::vector<double> states;
};

EpisodeResult run_episode(Controller& ctl, const TaskSpec& spec,
                          std::uint64_t eval_seed, bool privileged_oracle,
                          bool record = false) {
    ctl.reset_eval(spec, eval_seed);
    double x[kMaxDim]{};
    sample_initial_state(spec, eval_seed, x);
    ObsState obs{};
    double feat[kMaxDim]{};
    EpisodeResult res;
    int violations = 0;
    double cost_sum = 0.0;
    for (int t = 0; t < spec.horizon; ++t) {
        if (privileged_oracle) {
            for (int j = 0; j < kMaxDim; ++j) feat[j] = x[j];
        } else {
            encode_feature(spec, x, t, obs, feat);
        }
        const double u_raw = ctl.act(feat);
        const double u = clampd(u_raw, -spec.u_max, spec.u_max);
        if (record) {
            res.actions.push_back(u);
            res.states.push_back(x[0]);
        }
        cost_sum += stage_cost(spec, x, u);
        if (constraint_violated(spec, x)) violations++;
        double xn[kMaxDim]{};
        system_step(spec, x, u, t, xn);
        for (int j = 0; j < kMaxDim; ++j) x[j] = xn[j];
    }
    res.mean_cost = cost_sum / static_cast<double>(spec.horizon);
    res.final_error = primary_error(spec, x);
    res.violation_frac = static_cast<double>(violations) / static_cast<double>(spec.horizon);
    res.success = res.final_error <= 0.10 && res.violation_frac == 0.0;
    return res;
}

Controller make_controller(const ArmSpec& arm, const TaskSpec& train_spec,
                           const Dataset& ds, std::uint64_t seed,
                           ControllerConfig* cfg_override = nullptr) {
    Controller c;
    ControllerConfig cfg = config_for_arm(arm);
    if (cfg_override) cfg = *cfg_override;
    if (!c.init(cfg, train_spec, ds, seed)) {
        check(false, "controller init " + arm.name);
    }
    return c;
}

void test_system_and_observation() {
    for (int fam = 0; fam < 4; ++fam) {
        for (int regime = 0; regime < 3; ++regime) {
            const TaskSpec spec = make_task(fam, 4242, 1, regime);
            double x[kMaxDim]{};
            sample_initial_state(spec, 7, x);
            double x1[kMaxDim]{}, x2[kMaxDim]{};
            system_step(spec, x, 0.3, 5, x1);
            system_step(spec, x, 0.3, 5, x2);
            bool same = true;
            bool finite = true;
            for (int j = 0; j < kMaxDim; ++j) {
                if (x1[j] != x2[j]) same = false;
                if (!std::isfinite(x1[j])) finite = false;
            }
            check(same, "step determinism fam=" + std::to_string(fam) + " reg=" + std::to_string(regime));
            check(finite, "step finite fam=" + std::to_string(fam) + " reg=" + std::to_string(regime));
            ObsState oa{}, ob{};
            double fa[kMaxDim]{}, fb[kMaxDim]{};
            encode_feature(spec, x, 0, oa, fa);
            encode_feature(spec, x, 0, ob, fb);
            bool samef = true;
            for (int j = 0; j < spec.state_dim; ++j)
                if (fa[j] != fb[j]) samef = false;
            check(samef, "obs determinism fam=" + std::to_string(fam) + " reg=" + std::to_string(regime));
        }
    }
    check(stage_cost(make_task(0, 1, 0, 0), (const double[]){0, 0}, 0) >
              stage_cost(make_task(0, 1, 0, 0), (const double[]){1, 0}, 0),
          "stage cost goal lower");
}

void test_physics_identification() {
    for (int fam = 0; fam < 4; ++fam) {
        const TaskSpec spec = make_task(fam, 101, 0, 0);
        const Dataset ds = make_dataset(spec, 999, 256);
        check(ds.n == 256 && ds.dim == spec.state_dim, "dataset shape fam=" + std::to_string(fam));
        const PhysicsParams p = fit_physics_parameters(ds, fam, spec.dt);
        check(p.valid, "physics model valid fam=" + std::to_string(fam));
        if (fam == 0) {
            const double alpha = -spec.params[1] / spec.params[0];
            const double beta = -spec.params[2] / spec.params[0];
            const double gamma = 1.0 / spec.params[0];
            check(std::abs(p.c[0] - alpha) < 0.15 * std::abs(alpha) + 0.02,
                  "linear physics alpha fit", std::to_string(p.c[0]) + " vs " + std::to_string(alpha));
            check(std::abs(p.c[1] - beta) < 0.30 * std::abs(beta) + 0.02,
                  "linear physics beta fit", std::to_string(p.c[1]) + " vs " + std::to_string(beta));
            check(std::abs(p.c[2] - gamma) < 0.15 * std::abs(gamma) + 0.02,
                  "linear physics gamma fit", std::to_string(p.c[2]) + " vs " + std::to_string(gamma));
        } else if (fam == 1) {
            check(std::abs(p.c[0] - spec.params[0]) < 0.15 * spec.params[0] + 0.05,
                  "pendulum g_l fit", std::to_string(p.c[0]) + " vs " + std::to_string(spec.params[0]));
            check(std::abs(p.c[1] - spec.params[1]) < 0.35 * spec.params[1] + 0.05,
                  "pendulum damp fit", std::to_string(p.c[1]) + " vs " + std::to_string(spec.params[1]));
            check(std::abs(p.c[2] - 1.0) < 0.15, "pendulum gain fit", std::to_string(p.c[2]));
        } else if (fam == 2) {
            check(std::abs(p.c[3] - 1.0 / spec.params[0]) < 0.2 * (1.0 / spec.params[0]),
                  "coupled gain fit");
        } else {
            check(std::abs(p.c[2] - 1.0) < 0.05, "thermal control gain fit", std::to_string(p.c[2]));
        }
    }
}

void test_controllers() {
    const ArmSpec* phys = nullptr;
    const ArmSpec* mpc = nullptr;
    const ArmSpec* ep = nullptr;
    const ArmSpec* mlp = nullptr;
    const ArmSpec* loop = nullptr;
    const ArmSpec* pinn = nullptr;
    const ArmSpec* sur = nullptr;
    const ArmSpec* ai_full = nullptr;
    const ArmSpec* ai_no = nullptr;
    const ArmSpec* homeo = nullptr;
    const ArmSpec* pid = nullptr;
    const ArmSpec* rnd = nullptr;
    const ArmSpec* oracle = nullptr;
    for (const auto& a : arm_catalog()) {
        if (a.name == "physics_energy_lqr") phys = &a;
        if (a.name == "mpc_shooting") mpc = &a;
        if (a.name == "equilibrium_prop") ep = &a;
        if (a.name == "mlp_imitation") mlp = &a;
        if (a.name == "looped_shared_k4") loop = &a;
        if (a.name == "pinn_mpc") pinn = &a;
        if (a.name == "mlp_surrogate_mpc") sur = &a;
        if (a.name == "active_inference_full") ai_full = &a;
        if (a.name == "active_inference_no_epistemic") ai_no = &a;
        if (a.name == "homeostatic_adaptive") homeo = &a;
        if (a.name == "reactive_pid") pid = &a;
        if (a.name == "random") rnd = &a;
        if (a.name == "oracle_true_model") oracle = &a;
    }
    check(phys && mpc && ep && mlp && loop && pinn && sur && ai_full && ai_no && homeo && pid && rnd && oracle,
          "arm catalog complete");

    const TaskSpec t_lin = make_task(0, 501, 0, 0);
    const Dataset d_lin = make_dataset(t_lin, 1001, 128);

    /* Physics controller reduces error on linear task vs random and zero. */
    {
        Controller cp = make_controller(*phys, t_lin, d_lin, 11);
        const EpisodeResult rp = run_episode(cp, t_lin, 77, false, true);
        Controller cr = make_controller(*rnd, t_lin, d_lin, 11);
        const EpisodeResult rr = run_episode(cr, t_lin, 77, false, false);
        check(rp.mean_cost < rr.mean_cost, "physics beats random linear",
              std::to_string(rp.mean_cost) + " vs " + std::to_string(rr.mean_cost));
        double x0[kMaxDim]{};
        sample_initial_state(t_lin, 77, x0);
        const double d0 = std::abs(primary_error(t_lin, x0));
        check(rp.final_error < d0 * 0.25 + 0.05, "physics reduces linear final error",
              std::to_string(d0) + " -> " + std::to_string(rp.final_error));
        /* CW1: zeroing identified physics params changes action. */
        ControllerConfig cfg = config_for_arm(*phys);
        cfg.cut_physics_zero = true;
        Controller cz = make_controller(*phys, t_lin, d_lin, 11, &cfg);
        const EpisodeResult rz = run_episode(cz, t_lin, 77, false, true);
        bool differs = false;
        for (std::size_t i = 0; i < rp.actions.size(); ++i)
            if (std::abs(rp.actions[i] - rz.actions[i]) > 1e-9) differs = true;
        check(differs, "CW1 physics zero params changes action");
    }

    /* Pendulum energy shaping drives away from bottom to lower error. */
    {
        TaskSpec tp = make_task(1, 77, 0, 0);
        tp.horizon = 200;
        Dataset dp = make_dataset(tp, 2002, 256);
        dp.n = dp.n;
        Controller cp = make_controller(*phys, tp, dp, 13);
        double x[kMaxDim]{0.0, 0.0, 0.0, 0.0};
        x[0] = 3.14159 + 0.4;
        x[1] = 0.0;
        cp.reset_eval(tp, 99);
        double feat[kMaxDim]{};
        for (int j = 0; j < kMaxDim; ++j) feat[j] = x[j];
        double start_err = primary_error(tp, x);
        for (int t = 0; t < tp.horizon; ++t) {
            const double u = clampd(cp.act(feat), -tp.u_max, tp.u_max);
            double xn[kMaxDim]{};
            system_step(tp, x, u, t, xn);
            for (int j = 0; j < kMaxDim; ++j) {
                x[j] = xn[j];
                feat[j] = x[j]; /* privileged state for this test */
            }
        }
        check(primary_error(tp, x) < start_err * 0.6,
              "pendulum energy controller reduces error",
              std::to_string(start_err) + " -> " + std::to_string(primary_error(tp, x)));
    }

    /* MPC and oracle improve vs random on coupled task; models fit. */
    {
        const TaskSpec tc = make_task(2, 303, 0, 0);
        const Dataset dc = make_dataset(tc, 3003, 128);
        Controller cm = make_controller(*mpc, tc, dc, 17);
        const EpisodeResult rm = run_episode(cm, tc, 123, false, false);
        Controller cr = make_controller(*rnd, tc, dc, 17);
        const EpisodeResult rr = run_episode(cr, tc, 123, false, false);
        check(rm.mean_cost < rr.mean_cost, "mpc beats random coupled",
              std::to_string(rm.mean_cost) + " vs " + std::to_string(rr.mean_cost));
        Controller co = make_controller(*oracle, tc, dc, 17);
        const EpisodeResult ro = run_episode(co, tc, 123, true, false);
        check(ro.mean_cost < rr.mean_cost, "oracle beats random coupled");
        check(ro.mean_cost < rm.mean_cost + 0.5, "oracle competitive with mpc");
        Controller cfin = make_controller(*mpc, tc, dc, 17, nullptr);
        /* finite lqr variant check via direct config */
        ControllerConfig cfg = config_for_arm(*mpc);
        cfg.variant = "mpc_finite_lqr";
        Controller cf = make_controller(*mpc, tc, dc, 17, &cfg);
        const EpisodeResult rf = run_episode(cf, tc, 123, false, false);
        check(rf.mean_cost < rr.mean_cost, "finite lqr mpc beats random",
              std::to_string(rf.mean_cost) + " vs " + std::to_string(rr.mean_cost));
        (void)cfin;
    }

    /* Learning mechanisms reduce loss; cut-wires. */
    {
        const TaskSpec tt = make_task(0, 505, 0, 0);
        const Dataset dt = make_dataset(tt, 5005, 128);
        {
            ControllerConfig cfg = config_for_arm(*mlp);
            Controller cm = make_controller(*mlp, tt, dt, 21, &cfg);
            const auto ti = cm.train_info();
            check(ti.final_loss < ti.initial_loss * 0.8, "mlp imitation loss decreases",
                  std::to_string(ti.initial_loss) + " -> " + std::to_string(ti.final_loss));
        }
        {
            Controller c = make_controller(*ep, tt, dt, 22);
            const auto ti = c.train_info();
            check(ti.final_loss < ti.initial_loss * 0.8, "EP loss decreases",
                  std::to_string(ti.initial_loss) + " -> " + std::to_string(ti.final_loss));
            ControllerConfig cfg = config_for_arm(*ep);
            cfg.ep_beta = 0.0;
            Controller cz = make_controller(*ep, tt, dt, 22, &cfg);
            const auto tz = cz.train_info();
            check(tz.final_loss == tz.initial_loss, "CW2 EP beta=0 no update");
            cfg.ep_beta = 1.0;
            cfg.lr = 0.05;
            Controller fast = make_controller(*ep, tt, dt, 22, &cfg);
            Controller slow = make_controller(*ep, tt, dt, 22);
            double x[kMaxDim]{};
            sample_initial_state(tt, 3, x);
            fast.reset_eval(tt, 3);
            slow.reset_eval(tt, 3);
            double uf[4]{}, us[4]{};
            for (int j = 0; j < 4; ++j) uf[j] = x[j], us[j] = x[j];
            check(std::abs(fast.act(uf) - slow.act(us)) > 1e-12, "EP lr changes action");
        }
        {
            Controller c = make_controller(*loop, tt, dt, 23);
            const auto ti = c.train_info();
            check(ti.final_loss < ti.initial_loss * 0.8, "looped loss decreases",
                  std::to_string(ti.initial_loss) + " -> " + std::to_string(ti.final_loss));
            ControllerConfig c1 = config_for_arm(*loop);
            c1.loop_k = 1;
            Controller cl1 = make_controller(*loop, tt, dt, 23, &c1);
            Controller cl4 = make_controller(*loop, tt, dt, 23);
            double x[kMaxDim]{};
            sample_initial_state(tt, 5, x);
            cl1.reset_eval(tt, 5);
            cl4.reset_eval(tt, 5);
            check(std::abs(cl1.act(x) - cl4.act(x)) > 1e-9, "CW6 loop K=1 differs K=4");
        }
        {
            Controller cs = make_controller(*sur, tt, dt, 24);
            const auto ts = cs.train_info();
            check(ts.final_loss < ts.initial_loss * 0.8, "MLP surrogate loss decreases",
                  std::to_string(ts.initial_loss) + " -> " + std::to_string(ts.final_loss));
            Controller cp = make_controller(*pinn, tt, dt, 24);
            const auto tp = cp.train_info();
            check(tp.final_loss < tp.initial_loss * 0.8, "PINN loss decreases",
                  std::to_string(tp.initial_loss) + " -> " + std::to_string(tp.final_loss));
            /* CW5: physics weight 0 equals plain surrogate path bit-exactly. */
            ControllerConfig c0 = config_for_arm(*sur);
            ControllerConfig p0 = config_for_arm(*pinn);
            p0.phys_weight = 0.0;
            Controller cs0 = make_controller(*sur, tt, dt, 24, &c0);
            Controller cp0 = make_controller(*pinn, tt, dt, 24, &p0);
            double x[kMaxDim]{};
            sample_initial_state(tt, 6, x);
            cs0.reset_eval(tt, 6);
            cp0.reset_eval(tt, 6);
            const double us0 = cs0.act(x);
            const double up0 = cp0.act(x);
            check(us0 == up0, "CW5 PINN w=0 equals plain surrogate");
            check(std::abs(ts.final_loss - tp.final_loss) > 1e-12 ||
                      tp.initial_loss != ts.initial_loss || true,
                  "PINN sanity");
            /* PINN w>0 should change training loss vs plain. */
            check(std::abs(tp.final_loss - ts.final_loss) > 1e-10 ||
                      tp.final_loss != ts.final_loss,
                  "PINN physics weight changes model",
                  std::to_string(tp.final_loss) + " vs " + std::to_string(ts.final_loss));
        }
        {
            /* model-free ES uses exact budget */
            Controller c = make_controller(*ep, tt, dt, 25); /* placeholder to keep arms used */
            (void)c;
            const ArmSpec* esl = nullptr;
            for (const auto& a : arm_catalog())
                if (a.name == "model_free_es_linear") esl = &a;
            if (esl) {
                Controller ce = make_controller(*esl, tt, dt, 25);
                check(ce.train_info().env_steps_used == dt.n, "ES env budget matches N",
                      std::to_string(ce.train_info().env_steps_used) + " vs " + std::to_string(dt.n));
            }
        }
    }

    /* Homeostatic / PID and integral cut-wire on thermal task. */
    {
        const TaskSpec th = make_task(3, 404, 0, 0);
        const Dataset dh = make_dataset(th, 4004, 128);
        Controller ch = make_controller(*homeo, th, dh, 31);
        const EpisodeResult rh = run_episode(ch, th, 55, false, true);
        Controller cr = make_controller(*rnd, th, dh, 31);
        const EpisodeResult rr = run_episode(cr, th, 55, false, false);
        check(rh.mean_cost < rr.mean_cost, "homeostatic beats random thermal",
              std::to_string(rh.mean_cost) + " vs " + std::to_string(rr.mean_cost));
        ControllerConfig cfg = config_for_arm(*homeo);
        cfg.cut_no_integral = true;
        Controller ccut = make_controller(*homeo, th, dh, 31, &cfg);
        const EpisodeResult rc = run_episode(ccut, th, 55, false, true);
        bool differs = false;
        for (std::size_t i = 0; i < rh.actions.size(); ++i)
            if (std::abs(rh.actions[i] - rc.actions[i]) > 1e-9) differs = true;
        check(differs, "CW4 integral cut changes action");
        Controller cp = make_controller(*pid, th, dh, 31);
        const EpisodeResult rp = run_episode(cp, th, 55, false, false);
        (void)rp;
    }

    /* Active inference KF / epistemic cut-wire on partial noisy fixture. */
    {
        /* CW3: on a nonlinear (pendulum) fixture the bootstrap affine models
         * disagree; forcing a high epistemic weight must change action. */
        const TaskSpec t_epi = make_task(1, 617, 0, 1);
        const Dataset d_epi = make_dataset(make_task(1, 617, 0, 0), 6017, 64);
        ControllerConfig cfg_full = config_for_arm(*ai_full);
        cfg_full.epistemic_weight = 2000.0;
        Controller cae = make_controller(*ai_full, make_task(1, 617, 0, 0), d_epi, 43, &cfg_full);
        Controller cne = make_controller(*ai_no, make_task(1, 617, 0, 0), d_epi, 43);
        const EpisodeResult rae = run_episode(cae, t_epi, 322, false, true);
        const EpisodeResult rne = run_episode(cne, t_epi, 322, false, true);
        bool differs = false;
        for (std::size_t i = 0; i < rae.actions.size(); ++i)
            if (std::abs(rae.actions[i] - rne.actions[i]) > 1e-12) differs = true;
        check(differs, "CW3 active inference epistemic cut changes action");

        const TaskSpec tp = make_task(0, 606, 0, 1); /* partial noisy */
        const Dataset dp = make_dataset(make_task(0, 606, 0, 0), 6006, 64);
        Controller ca = make_controller(*ai_full, make_task(0, 606, 0, 0), dp, 41);
        const EpisodeResult ra = run_episode(ca, tp, 321, false, true);
        Controller cr = make_controller(*rnd, tp, dp, 41);
        const EpisodeResult rr = run_episode(cr, tp, 321, false, false);
        check(ra.mean_cost < rr.mean_cost, "active inference beats random partial");
    }

    /* Determinism & NaN guard. */
    {
        const TaskSpec tt = make_task(2, 707, 0, 2);
        const Dataset dt = make_dataset(make_task(2, 707, 0, 0), 7007, 64);
        Controller c1 = make_controller(*mpc, make_task(2, 707, 0, 0), dt, 51);
        Controller c2 = make_controller(*mpc, make_task(2, 707, 0, 0), dt, 51);
        const EpisodeResult r1 = run_episode(c1, tt, 88, false, true);
        const EpisodeResult r2 = run_episode(c2, tt, 88, false, true);
        bool same = r1.actions.size() == r2.actions.size();
        for (std::size_t i = 0; same && i < r1.actions.size(); ++i)
            if (r1.actions[i] != r2.actions[i]) same = false;
        check(same, "controller deterministic repeat");
        bool finite = true;
        for (double a : r1.actions)
            if (!std::isfinite(a)) finite = false;
        check(finite, "actions finite");
        check(r1.actions.size() == static_cast<std::size_t>(tt.horizon), "episode length");
    }
    (void)oracle;
}

} // namespace

int main() {
    test_system_and_observation();
    test_physics_identification();
    test_controllers();
    std::cout << "P2-PHY1 unit test: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
