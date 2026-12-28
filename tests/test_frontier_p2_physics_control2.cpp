/* P2-PHY2 owned unit tests / cut-wires. Private build only. */

#include "cyber/frontier_p2_physics_control2.hpp"

#include <cmath>
#include <cstdio>
#include <limits>
#include <cstdint>
#include <string>
#include <vector>

using namespace cyber::frontier::p2physics2;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool ok, const char* what) {
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        std::printf("FAIL: %s\n", what);
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

std::uint64_t seed_for(int idx) {
    return mix64(0x9001ULL ^ (static_cast<std::uint64_t>(idx) * 0x9E3779B97F4A7C15ULL));
}

void run_controller(Controller2& c, const TaskSpec2& spec, std::uint64_t eval_seed,
                    std::vector<double>* actions, int steps = 28) {
    c.reset_eval(spec, eval_seed);
    double x[kMaxDim]{};
    sample_initial_state2(spec, eval_seed, x);
    ObsState2 obs{};
    double feat[kMaxDim]{};
    for (int t = 0; t < steps; ++t) {
        encode_feature2(spec, x, t, obs, feat);
        const double u = clampd(c.act(feat), -spec.u_max, spec.u_max);
        if (actions) actions->push_back(u);
        double xn[kMaxDim]{};
        system_step2(spec, x, u, t, xn);
        for (int j = 0; j < kMaxDim; ++j) x[j] = xn[j];
    }
}

bool actions_equal(const std::vector<double>& a, const std::vector<double>& b,
                   double tol = 1e-10) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!std::isfinite(a[i]) || !std::isfinite(b[i])) return false;
        if (std::abs(a[i] - b[i]) > tol) return false;
    }
    return true;
}

bool actions_differ(const std::vector<double>& a, const std::vector<double>& b,
                    double tol = 1e-9) {
    if (a.size() != b.size()) return true;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::abs(a[i] - b[i]) > tol) return true;
    }
    return false;
}

} // namespace

int main() {
    /* RNG / utility determinism */
    {
        Rng r1(7), r2(7);
        bool same = true;
        for (int i = 0; i < 10; ++i) {
            if (r1.next() != r2.next()) same = false;
        }
        check(same, "Rng deterministic");
        check(mix64(1) == mix64(1), "mix64 deterministic");
        check(clampd(std::numeric_limits<double>::quiet_NaN(), -1.0, 1.0) == -1.0,
              "clamp NaN guards");
        check(clampd(5.0, -1.0, 2.0) == 2.0, "clamp upper");
    }

    /* Task / regime / observation/encoder checks */
    for (int fam = 0; fam < 6; ++fam) {
        const std::uint64_t seed = seed_for(1000);
        for (int reg = 0; reg < 4; ++reg) {
            const TaskSpec2 s = make_task2(fam, seed, 0, reg);
            check(s.state_dim >= 2 && s.state_dim <= kMaxDim, "task dim valid");
            check(s.horizon > 20 && s.u_max > 0.0 && s.dt > 0.0, "task params valid");
            double x[kMaxDim]{};
            sample_initial_state2(s, 1234, x);
            bool fin = true;
            for (int i = 0; i < s.state_dim; ++i)
                if (!std::isfinite(x[i])) fin = false;
            check(fin, "initial state finite");
            double xn[kMaxDim]{};
            system_step2(s, x, 0.25, 0, xn);
            bool fin2 = true;
            for (int i = 0; i < s.state_dim; ++i)
                if (!std::isfinite(xn[i])) fin2 = false;
            check(fin2, "system step finite");
            check(std::isfinite(stage_cost2(s, x, 0.1)) && stage_cost2(s, x, 0.1) >= 0.0,
                  "stage cost finite nonneg");
            check(std::isfinite(primary_error2(s, x)) && primary_error2(s, x) >= 0.0,
                  "primary error valid");
            check(std::isfinite(system_energy2(s, x)), "energy finite");
        }
        const TaskSpec2 s_part = make_task2(fam, seed, 0, 1);
        const TaskSpec2 s_fault = make_task2(fam, seed, 0, 3);
        if (fam == 3) {
            check(s_part.partial == 2, "thermal partial implemented (node0 only)");
            check(s_fault.partial == 0, "thermal full in fault regime");
        } else {
            check(s_part.partial == 1, "mechanical partial positions-only");
        }
        check(s_fault.delay_steps == 1 && s_fault.fault_step > 0, "fault regime fields");
        /* fault changes dynamics at/after fault step */
        double x[kMaxDim]{};
        sample_initial_state2(s_fault, 77, x);
        TaskSpec2 clean = s_fault;
        clean.fault_step = -1;
        clean.delay_steps = 0;
        clean.proc_noise_std = 0.0;
        clean.obs_noise_std = 0.0;
        double a1[kMaxDim]{}, a2[kMaxDim]{};
        system_step2(s_fault, x, 0.3, s_fault.fault_step, a1);
        system_step2(clean, x, 0.3, s_fault.fault_step, a2);
        double diff = 0.0;
        for (int i = 0; i < s_fault.state_dim; ++i)
            diff += std::abs(a1[i] - a2[i]);
        check(diff > 1e-6, "fault changes dynamics");
        /* energy gradient matches finite differences */
        double grad[kMaxDim]{};
        energy_grad2(s_fault, x, grad);
        bool gok = true;
        for (int j = 0; j < s_fault.state_dim; ++j) {
            double xp[kMaxDim]{}, xm[kMaxDim]{};
            for (int i = 0; i < kMaxDim; ++i) { xp[i] = x[i]; xm[i] = x[i]; }
            xp[j] += 1e-5;
            xm[j] -= 1e-5;
            const double fd = (system_energy2(s_fault, xp) - system_energy2(s_fault, xm)) / 2e-5;
            if (!near(grad[j], fd, 1e-4)) gok = false;
        }
        check(gok, "energy_grad matches finite difference");
    }

    /* Feature encoders */
    {
        const TaskSpec2 sf = make_task2(0, seed_for(1000), 0, 0);
        double x[kMaxDim] = {0.3, -0.4, 0, 0, 0, 0};
        ObsState2 obs{};
        double feat[kMaxDim]{};
        encode_feature2(sf, x, 0, obs, feat);
        check(near(feat[0], 0.3, 1e-12) && near(feat[1], -0.4, 1e-12),
              "full clean feature equals state");
        TaskSpec2 sm = make_task2(0, seed_for(1000), 0, 1);
        sm.obs_noise_std = 0.0;
        ObsState2 obs2{};
        double x0[kMaxDim] = {0.2, 1.0, 0, 0, 0, 0};
        encode_feature2(sm, x0, 0, obs2, feat);
        const double p0 = feat[0];
        check(near(feat[1], 0.0, 1e-12), "partial first velocity estimate zero");
        double x1[kMaxDim] = {p0 + sm.dt * 0.5, 0.0, 0, 0, 0, 0};
        encode_feature2(sm, x1, 1, obs2, feat);
        check(std::abs(feat[1] - 0.5) < 0.02, "partial finite-diff velocity");
        TaskSpec2 st = make_task2(3, seed_for(1000), 0, 1);
        st.obs_noise_std = 0.0;
        ObsState2 obs3{};
        double xt[kMaxDim] = {0.5, 0.7, 0, 0, 0, 0};
        encode_feature2(st, xt, 0, obs3, feat);
        check(near(feat[0], 0.5, 1e-12) && near(feat[1], 0.0, 1e-12),
              "thermal partial hides node1");
        check(constraint_violated2(sf, x) == false, "nominal state valid");
        double bad[kMaxDim] = {std::numeric_limits<double>::quiet_NaN(), 0, 0, 0, 0, 0};
        check(constraint_violated2(sf, bad), "NaN constraint violation");
        double big[kMaxDim] = {9.0, 0, 0, 0, 0, 0};
        check(constraint_violated2(sf, big), "bound constraint violation");
    }

    /* Dataset / physics identification / affine / RFF GP */
    std::vector<Dataset2> ds_by_fam(6);
    for (int fam = 0; fam < 6; ++fam) {
        const std::uint64_t seed = seed_for(1000);
        const TaskSpec2 tr = make_task2(fam, seed, 0, 0);
        ds_by_fam[static_cast<std::size_t>(fam)] = make_dataset2(tr, mix64(seed ^ 0xD47A0001ULL), 128);
        const Dataset2& ds = ds_by_fam[static_cast<std::size_t>(fam)];
        check(ds.n == 128 && ds.dim == tr.state_dim, "dataset size/dim");
        Dataset2 ds2 = make_dataset2(tr, mix64(seed ^ 0xD47A0001ULL), 128);
        check(ds.feat == ds2.feat && ds.action == ds2.action, "dataset deterministic");
        bool oa_ok = true;
        for (double v : ds.oracle_action)
            if (!std::isfinite(v) || v < -1.0001 || v > 1.0001) oa_ok = false;
        check(oa_ok, "oracle labels normalized in [-1,1]");
        PhysicsModel2 p = fit_physics_model2(ds, tr);
        check(p.valid, "physics model valid");
        double mse = 0.0;
        for (int i = 0; i < ds.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(ds.dim);
            double xn[kMaxDim]{};
            physics_predict2(p, &ds.feat[o], ds.action[static_cast<std::size_t>(i)], xn);
            for (int j = 0; j < ds.dim; ++j)
                mse += (xn[j] - ds.next_feat[o + static_cast<std::size_t>(j)]) *
                       (xn[j] - ds.next_feat[o + static_cast<std::size_t>(j)]);
        }
        mse /= static_cast<double>(ds.n * ds.dim);
        if (fam == 4) check(mse < 0.5, "cartpole local physics fit reasonable");
        else check(mse < 1e-4, "structured physics fit recovers dynamics");
        PhysicsModel2 truep{};
        builtin_oracle_physics2(tr, truep);
        check(truep.valid, "builtin oracle physics valid");
        double xo[kMaxDim]{};
        sample_initial_state2(tr, 99, xo);
        double xp1[kMaxDim]{}, xp2[kMaxDim]{};
        physics_predict2(p, xo, 0.4, xp1);
        physics_predict2(truep, xo, 0.4, xp2);
        bool finp = true;
        for (int j = 0; j < ds.dim; ++j)
            if (!std::isfinite(xp1[j]) || !std::isfinite(xp2[j])) finp = false;
        check(finp, "physics/true prediction finite");
        AffineModel2 am = fit_affine_model2(ds, tr);
        check(am.valid, "affine model valid");
        double xa[kMaxDim]{};
        affine_predict2(am, xo, 0.2, xa);
        bool fina = true;
        for (int j = 0; j < ds.dim; ++j) if (!std::isfinite(xa[j])) fina = false;
        check(fina, "affine prediction finite");
        RffGpModel2 gp = fit_rff_gp_residual2(ds, tr, p, 24, 12345 + fam);
        check(gp.valid && gp.M >= 4, "RFF GP valid");
        double rm[kMaxDim]{}, q1 = 0.0, q2 = 0.0;
        rff_gp_predict_residual2(gp, xo, 0.1, rm, &q1);
        double xo2[kMaxDim]{};
        sample_initial_state2(tr, 12345, xo2);
        double rm2[kMaxDim]{};
        rff_gp_predict_residual2(gp, xo2, -1.1, rm2, &q2);
        bool finr = true;
        for (int j = 0; j < ds.dim; ++j) if (!std::isfinite(rm[j])) finr = false;
        check(finr && q1 >= 0.0 && q2 >= 0.0, "RFF GP prediction/q nonneg finite");
        check(std::abs(q1 - q2) > 1e-9, "RFF GP q state-dependent");
    }

    /* Arm catalog / arm smoke + determinism */
    const auto& arms = arm_catalog2();
    check(arms.size() == 20, "arm catalog size 20");
    int oracle_count = 0;
    for (const auto& a : arms) if (a.is_oracle) oracle_count++;
    check(oracle_count == 1, "single oracle arm");
    {
        const TaskSpec2 tr = make_task2(0, seed_for(1000), 0, 0);
        const Dataset2& ds = ds_by_fam[0];
        const TaskSpec2 ev = make_task2(0, seed_for(1000), 0, 0);
        bool all_ok = true;
        for (const auto& arm : arms) {
            ControllerConfig2 cfg = config_for_arm2(arm);
            cfg.epochs = std::min(cfg.epochs, 25);
            Controller2 c;
            bool ok = c.init(cfg, tr, ds, 777);
            if (!ok) { all_ok = false; continue; }
            std::vector<double> acts;
            run_controller(c, ev, 4242, &acts, 12);
            if (acts.size() != 12) all_ok = false;
            for (double u : acts)
                if (!std::isfinite(u) || std::abs(u) > ev.u_max + 1e-9) all_ok = false;
            if (arm.is_oracle) check(c.train_info().trained, "oracle trained flag");
            if (!arm.is_oracle) check(c.train_info().trained, "arm trained flag");
        }
        check(all_ok, "all 20 arms init/act finite bounded");
        /* Determinism for representative arms */
        for (const char* nm : {"physics_energy_lqr", "hybrid_physics_residual_lqr",
                               "latent_kf_lqr", "mlp_imitation", "looped_shared_k4",
                               "model_free_es_mlp", "active_inference_no_epistemic"}) {
            const ArmSpec2* arm = nullptr;
            for (const auto& a : arms) if (a.name == nm) arm = &a;
            if (!arm) { check(false, "arm lookup"); continue; }
            ControllerConfig2 cfg = config_for_arm2(*arm);
            cfg.epochs = std::min(cfg.epochs, 25);
            Controller2 c1, c2;
            c1.init(cfg, tr, ds, 321);
            c2.init(cfg, tr, ds, 321);
            std::vector<double> a1, a2;
            run_controller(c1, ev, 888, &a1, 16);
            run_controller(c2, ev, 888, &a2, 16);
            check(actions_equal(a1, a2, 1e-12), "controller deterministic repeat");
        }
        /* Param counts / accounting */
        Controller2 es;
        ControllerConfig2 ecfg = config_for_arm2(arms[16]); /* model_free_es_mlp */
        ecfg.epochs = 1;
        check(es.init(ecfg, tr, ds, 999), "ES init");
        check(es.train_info().env_steps_used == 4096, "ES exact 4096 env steps accounting");
        check(es.param_count() == mlp_policy_param_count2(2, 4), "ES param count formula");
        check(looped_param_count2(4, 6) == 73 && looped_param_count2(2, 6) == 61,
              "looped param formula");
    }

    /* Cut-wires */
    {
        const std::uint64_t seed0 = seed_for(1000);
        const std::uint64_t seed1 = seed_for(1001);
        const TaskSpec2 tr0 = make_task2(0, seed0, 0, 0);
        const TaskSpec2 ev0 = make_task2(0, seed0, 0, 0);
        const TaskSpec2 tr4 = make_task2(4, seed1, 0, 0);
        const TaskSpec2 ev4 = make_task2(4, seed1, 0, 0);
        const TaskSpec2 tr3 = make_task2(3, seed0, 0, 0);
        const TaskSpec2 ev3p = make_task2(3, seed0, 0, 1);

        auto get_arm = [&](const std::string& nm) -> ArmSpec2 {
            for (const auto& a : arms) if (a.name == nm) return a;
            return {};
        };
        auto make_cfg = [&](const std::string& nm, int ep = 25) {
            ControllerConfig2 cfg = config_for_arm2(get_arm(nm));
            cfg.epochs = ep;
            return cfg;
        };
        /* CW1 physics zero changes physics action */
        {
            ControllerConfig2 cfg = make_cfg("physics_energy_lqr", 10);
            Controller2 c1, c2;
            c1.init(cfg, tr0, ds_by_fam[0], 55);
            cfg.cut_physics_zero = true;
            c2.init(cfg, tr0, ds_by_fam[0], 55);
            std::vector<double> a1, a2;
            run_controller(c1, ev0, 111, &a1, 20);
            run_controller(c2, ev0, 111, &a2, 20);
            check(actions_differ(a1, a2), "CW1 zero physics params changes action");
        }
        /* CW2 residual zero equals physics base */
        {
            ControllerConfig2 cp = make_cfg("physics_energy_lqr", 20);
            Controller2 c_phys;
            c_phys.init(cp, tr4, ds_by_fam[4], 56);
            ControllerConfig2 ch = make_cfg("hybrid_physics_residual_lqr", 20);
            ch.cut_residual_zero = true;
            Controller2 c_h;
            c_h.init(ch, tr4, ds_by_fam[4], 56);
            std::vector<double> a1, a2;
            run_controller(c_phys, ev4, 222, &a1, 24);
            run_controller(c_h, ev4, 222, &a2, 24);
            check(actions_equal(a1, a2, 1e-9), "CW2 residual zero equals physics action");
        }
        /* CW3 neural-ODE RK2 residual differs from Euler residual on nonlinear cartpole */
        {
            ControllerConfig2 c1 = make_cfg("hybrid_physics_residual_lqr", 50);
            ControllerConfig2 c2 = make_cfg("neural_ode_residual_lqr", 50);
            Controller2 h, n;
            h.init(c1, tr4, ds_by_fam[4], 57);
            n.init(c2, tr4, ds_by_fam[4], 57);
            std::vector<double> a1, a2;
            run_controller(h, ev4, 333, &a1, 30);
            run_controller(n, ev4, 333, &a2, 30);
            check(actions_differ(a1, a2, 1e-8), "CW3 neural-ODE RK2 differs from Euler residual");
        }
        /* CW4 KF no-update changes latent KF action on thermal partial */
        {
            ControllerConfig2 cfg = make_cfg("latent_kf_lqr", 10);
            Controller2 c1, c2;
            c1.init(cfg, tr3, ds_by_fam[3], 58);
            cfg.cut_kf_no_update = true;
            c2.init(cfg, tr3, ds_by_fam[3], 58);
            std::vector<double> a1, a2;
            run_controller(c1, ev3p, 444, &a1, 30);
            run_controller(c2, ev3p, 444, &a2, 30);
            check(actions_differ(a1, a2, 1e-7), "CW4 KF measurement update cut changes thermal partial action");
        }
        /* CW5 epistemic weight zero equivalence and high-weight difference */
        {
            ControllerConfig2 ce = config_for_arm2(get_arm("active_inference_no_epistemic"));
            ce.epochs = 10;
            Controller2 c0, c1, c2;
            c0.init(ce, tr0, ds_by_fam[0], 59);
            ControllerConfig2 ce2 = ce;
            ce2.variant = "active_inference_epistemic";
            ce2.epistemic_weight = 0.0;
            c1.init(ce2, tr0, ds_by_fam[0], 59);
            ce2.epistemic_weight = 1.5;
            c2.init(ce2, tr0, ds_by_fam[0], 59);
            std::vector<double> a0, a1, a2;
            run_controller(c0, ev0, 555, &a0, 30);
            run_controller(c1, ev0, 555, &a1, 30);
            run_controller(c2, ev0, 555, &a2, 30);
            check(actions_equal(a0, a1, 1e-12), "CW5 epistemic weight 0 equals no-epistemic");
            check(actions_differ(a0, a2, 1e-8), "CW5 forced high epistemic weight changes action");
        }
        /* CW6 homeostatic integral cut changes action */
        {
            const TaskSpec2 ev3 = make_task2(3, seed0, 0, 0);
            ControllerConfig2 cfg = make_cfg("homeostatic_fixed_pi", 0);
            Controller2 c1, c2;
            c1.init(cfg, tr3, ds_by_fam[3], 60);
            cfg.cut_no_integral = true;
            c2.init(cfg, tr3, ds_by_fam[3], 60);
            std::vector<double> a1, a2;
            run_controller(c1, ev3, 666, &a1, 30);
            run_controller(c2, ev3, 666, &a2, 30);
            check(actions_differ(a1, a2, 1e-7), "CW6 homeostatic integral cut changes action");
        }
        /* CW7 adaptive homeostatic cut vs adaptive and fixed */
        {
            const TaskSpec2 ev3f = make_task2(3, seed0, 0, 3);
            ControllerConfig2 cfg = make_cfg("homeostatic_adaptive_v2", 0);
            Controller2 ca, cf, cc;
            ca.init(cfg, tr3, ds_by_fam[3], 61);
            ControllerConfig2 cf_cfg = make_cfg("homeostatic_fixed_pi", 0);
            cf.init(cf_cfg, tr3, ds_by_fam[3], 61);
            cfg.cut_no_adapt = true;
            cc.init(cfg, tr3, ds_by_fam[3], 61);
            std::vector<double> aa, af, ac;
            run_controller(ca, ev3f, 777, &aa, 34);
            run_controller(cf, ev3f, 777, &af, 34);
            run_controller(cc, ev3f, 777, &ac, 34);
            check(actions_differ(aa, ac, 1e-7), "CW7 adaptive no-adapt cut changes action");
            check(actions_differ(aa, af, 1e-7), "CW7 adaptive differs from fixed PI");
        }
        /* CW8 MLP imitation vs looped K4 differs; PINN weight 0 equals hybrid */
        {
            const TaskSpec2 ev1 = make_task2(4, seed1, 0, 0);
            ControllerConfig2 ci = make_cfg("mlp_imitation", 25);
            ControllerConfig2 cl = make_cfg("looped_shared_k4", 25);
            Controller2 ci_ctl, cl_ctl;
            ci_ctl.init(ci, tr4, ds_by_fam[4], 62);
            cl_ctl.init(cl, tr4, ds_by_fam[4], 62);
            std::vector<double> ai, al;
            run_controller(ci_ctl, ev1, 888, &ai, 20);
            run_controller(cl_ctl, ev1, 888, &al, 20);
            check(actions_differ(ai, al, 1e-8), "CW8 MLP imitation vs looped K4 differ");
            ControllerConfig2 ch = make_cfg("hybrid_physics_residual_lqr", 30);
            Controller2 h;
            h.init(ch, tr4, ds_by_fam[4], 63);
            ControllerConfig2 cp = make_cfg("pinn_residual_lqr", 30);
            cp.pinn_weight = 0.0;
            Controller2 p0;
            p0.init(cp, tr4, ds_by_fam[4], 63);
            std::vector<double> ah, ap0;
            run_controller(h, ev1, 999, &ah, 24);
            run_controller(p0, ev1, 999, &ap0, 24);
            check(actions_equal(ah, ap0, 1e-9), "CW8 PINN weight 0 equals hybrid residual");
        }
        /* CW9 NaN/Inf feature guard and oracle/random bounds */
        {
            const TaskSpec2 ev0 = make_task2(0, seed0, 0, 0);
            for (const char* nm : {"physics_energy_lqr", "hybrid_physics_residual_lqr",
                                   "latent_kf_lqr", "homeostatic_adaptive_v2",
                                   "active_inference_no_epistemic"}) {
                ControllerConfig2 cfg = make_cfg(nm, 10);
                Controller2 c;
                c.init(cfg, tr0, ds_by_fam[0], 64);
                c.reset_eval(ev0, 123);
                double badf[kMaxDim] = {std::numeric_limits<double>::quiet_NaN(), 0, 0, 0, 0, 0};
                const double u = c.act(badf);
                check(std::isfinite(u) && std::abs(u) <= ev0.u_max + 1e-9,
                      "CW9 NaN feature guard finite bounded action");
            }
        }
    }

    std::printf("P2-PHY2 unit test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
