/* P2-PHY3 owned unit tests / cut-wires. Private build only. */

#include "cyber/frontier_p2_physics_control3.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

using namespace cyber::frontier::p2physics3;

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

void run_controller(Controller3& c, const TaskSpec3& spec, std::uint64_t eval_seed,
                    std::vector<double>* actions, int steps = 28) {
    c.reset_eval(spec, eval_seed);
    double x[kMaxDim]{};
    sample_initial_state3(spec, eval_seed, x);
    ObsState3 obs{};
    double feat[kMaxDim]{};
    for (int t = 0; t < steps; ++t) {
        encode_feature3(spec, x, t, obs, feat);
        const double u = clampd(c.act(feat), -spec.u_max, spec.u_max);
        if (actions) actions->push_back(u);
        double xn[kMaxDim]{};
        system_step3(spec, x, u, t, xn);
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
        Rng r1(7), r3(7);
        bool same = true;
        for (int i = 0; i < 10; ++i)
            if (r1.next() != r3.next()) same = false;
        check(same, "Rng deterministic");
        check(mix64(1) == mix64(1), "mix64 deterministic");
        check(clampd(std::numeric_limits<double>::quiet_NaN(), -1.0, 1.0) == -1.0,
              "clamp NaN guards");
        check(clampd(5.0, -1.0, 2.0) == 2.0, "clamp upper");
    }

    /* Task / regime / observation/encoder checks over 8 families x 8 regimes */
    for (int fam = 0; fam < 8; ++fam) {
        const std::uint64_t seed = seed_for(1000);
        for (int reg = 0; reg < 8; ++reg) {
            const TaskSpec3 s = make_task3(fam, seed, 0, reg);
            check(s.state_dim >= 2 && s.state_dim <= kMaxDim, "task dim valid");
            check(s.horizon > 20 && s.u_max > 0.0 && s.dt > 0.0, "task params valid");
            double x[kMaxDim]{};
            sample_initial_state3(s, 1234, x);
            bool fin = true;
            for (int i = 0; i < s.state_dim; ++i)
                if (!std::isfinite(x[i])) fin = false;
            check(fin, "initial state finite");
            double xn[kMaxDim]{};
            system_step3(s, x, 0.25, 0, xn);
            bool fin3 = true;
            for (int i = 0; i < s.state_dim; ++i)
                if (!std::isfinite(xn[i])) fin3 = false;
            check(fin3, "system step finite");
            check(std::isfinite(stage_cost3(s, x, 0.1)) && stage_cost3(s, x, 0.1) >= 0.0,
                  "stage cost finite nonneg");
            check(std::isfinite(primary_error3(s, x)) && primary_error3(s, x) >= 0.0,
                  "primary error valid");
            check(std::isfinite(system_energy3(s, x)), "energy finite");
        }
        const TaskSpec3 base = make_task3(fam, seed, 0, 0);
        const TaskSpec3 s_part = make_task3(fam, seed, 0, 1);
        const TaskSpec3 s_fault = make_task3(fam, seed, 0, 3);
        const TaskSpec3 s_sat = make_task3(fam, seed, 0, 4);
        const TaskSpec3 s_long = make_task3(fam, seed, 0, 5);
        const TaskSpec3 s_noise = make_task3(fam, seed, 0, 6);
        const TaskSpec3 s_mis = make_task3(fam, seed, 0, 7);
        if (fam == 3 || fam == 6) {
            check(s_part.partial == 2, "thermal partial observes node0 only");
            check(s_noise.partial == 2, "thermal high-noise partial observes node0 only");
        } else {
            check(s_part.partial == 1, "mechanical partial positions-only");
            check(s_noise.partial == 1, "mechanical high-noise partial positions-only");
        }
        check(s_fault.delay_steps == 1 && s_fault.fault_step > 0, "fault regime fields");
        check(s_sat.u_max < 0.99 * base.u_max && s_sat.slew_max > 0.0,
              "saturation regime reduces u_max and sets slew");
        check(s_long.horizon >= 2 * base.horizon - 1, "long-horizon regime doubles horizon");
        check(s_noise.obs_noise_std > 0.05, "high-noise regime noise floor");
        check(s_mis.delay_steps == 1 && s_mis.adv_amp > 0.0 &&
                  std::abs(s_mis.obs_bias[0]) > 1e-6 && s_mis.fault_step > 0,
              "mismatch-adversarial regime has delay/bias/adv/fault");
        /* fault changes dynamics at/after fault step */
        double x[kMaxDim]{};
        sample_initial_state3(s_fault, 77, x);
        TaskSpec3 clean = s_fault;
        clean.fault_step = -1;
        clean.delay_steps = 0;
        clean.proc_noise_std = 0.0;
        clean.obs_noise_std = 0.0;
        double a1[kMaxDim]{}, a2[kMaxDim]{};
        system_step3(s_fault, x, 0.3, s_fault.fault_step, a1);
        system_step3(clean, x, 0.3, s_fault.fault_step, a2);
        double diff = 0.0;
        for (int i = 0; i < s_fault.state_dim; ++i)
            diff += std::abs(a1[i] - a2[i]);
        check(diff > 1e-6, "fault changes dynamics");
        /* mismatch adversary changes clean dynamics (adv/bias) */
        TaskSpec3 mis_clean = s_mis;
        mis_clean.adv_amp = 0.0;
        mis_clean.fault_step = -1;
        mis_clean.obs_bias[0] = 0.0;
        system_step3(s_mis, x, 0.3, 5, a1);
        system_step3(mis_clean, x, 0.3, 5, a2);
        double dmis = 0.0;
        for (int i = 0; i < s_mis.state_dim; ++i)
            dmis += std::abs(a1[i] - a2[i]);
        check(dmis > 1e-6, "adversarial disturbance changes dynamics");
        /* energy gradient matches finite differences for all families */
        double grad[kMaxDim]{};
        energy_grad3(s_fault, x, grad);
        bool gok = true;
        for (int j = 0; j < s_fault.state_dim; ++j) {
            double xp[kMaxDim]{}, xm[kMaxDim]{};
            for (int i = 0; i < kMaxDim; ++i) { xp[i] = x[i]; xm[i] = x[i]; }
            xp[j] += 1e-5;
            xm[j] -= 1e-5;
            const double fd = (system_energy3(s_fault, xp) - system_energy3(s_fault, xm)) / 2e-5;
            if (!near(grad[j], fd, 1e-4)) gok = false;
        }
        check(gok, "energy_grad matches finite difference");
    }

    /* Feature encoders / bias / partial masking */
    {
        const TaskSpec3 sf = make_task3(0, seed_for(1000), 0, 0);
        double x[kMaxDim] = {0.3, -0.4, 0, 0, 0, 0};
        ObsState3 obs{};
        double feat[kMaxDim]{};
        encode_feature3(sf, x, 0, obs, feat);
        check(near(feat[0], 0.3, 1e-12) && near(feat[1], -0.4, 1e-12),
              "full clean feature equals state");
        TaskSpec3 sm = make_task3(0, seed_for(1000), 0, 1);
        sm.obs_noise_std = 0.0;
        ObsState3 obs3{};
        double x0[kMaxDim] = {0.2, 1.0, 0, 0, 0, 0};
        encode_feature3(sm, x0, 0, obs3, feat);
        const double p0 = feat[0];
        check(near(feat[1], 0.0, 1e-12), "partial first velocity estimate zero");
        double x1[kMaxDim] = {p0 + sm.dt * 0.5, 0.0, 0, 0, 0, 0};
        encode_feature3(sm, x1, 1, obs3, feat);
        check(std::abs(feat[1] - 0.5) < 0.02, "partial finite-diff velocity");
        TaskSpec3 st = make_task3(3, seed_for(1000), 0, 1);
        st.obs_noise_std = 0.0;
        ObsState3 obs3b{};
        double xt[kMaxDim] = {0.5, 0.7, 0.9, 0, 0, 0};
        encode_feature3(st, xt, 0, obs3b, feat);
        check(near(feat[0], 0.5, 1e-12) && near(feat[1], 0.0, 1e-12),
              "thermal partial hides node1");
        TaskSpec3 st6 = make_task3(6, seed_for(1000), 0, 1);
        st6.obs_noise_std = 0.0;
        ObsState3 obs6{};
        double x6[kMaxDim] = {0.5, 0.7, 0.9, 0, 0, 0};
        double f6[kMaxDim]{};
        encode_feature3(st6, x6, 0, obs6, f6);
        check(near(f6[0], 0.5, 1e-12) && near(f6[1], 0.0, 1e-12) &&
                  near(f6[2], 0.0, 1e-12),
              "3-node thermal partial hides nodes 1,2");
        TaskSpec3 st7 = make_task3(7, seed_for(1000), 0, 1);
        st7.obs_noise_std = 0.0;
        ObsState3 obs7{};
        double x7[kMaxDim] = {0.1, 1.0, 0.2, 2.0, 0.3, 3.0};
        double f7[kMaxDim]{};
        encode_feature3(st7, x7, 0, obs7, f7);
        check(near(f7[0], 0.1, 1e-12) && near(f7[2], 0.2, 1e-12) &&
                  near(f7[4], 0.3, 1e-12) && near(f7[1], 0.0, 1e-12),
              "3-mass chain partial observes all positions first velocity zero");
        TaskSpec3 sb = make_task3(0, seed_for(1000), 0, 7);
        sb.obs_noise_std = 0.0;
        ObsState3 obsb{};
        double xb[kMaxDim] = {0.0, 0.0, 0, 0, 0, 0};
        encode_feature3(sb, xb, 0, obsb, feat);
        check(near(feat[0], sb.obs_bias[0], 1e-12), "mismatch obs_bias applied");
        check(constraint_violated3(sf, x) == false, "nominal state valid");
        double bad[kMaxDim] = {std::numeric_limits<double>::quiet_NaN(), 0, 0, 0, 0, 0};
        check(constraint_violated3(sf, bad), "NaN constraint violation");
        double big[kMaxDim] = {9.0, 0, 0, 0, 0, 0};
        check(constraint_violated3(sf, big), "bound constraint violation");
    }

    /* Dataset / physics identification / affine / RFF GP for all 8 families */
    std::vector<Dataset3> ds_by_fam(8);
    for (int fam = 0; fam < 8; ++fam) {
        const std::uint64_t seed = seed_for(1000);
        const TaskSpec3 tr = make_task3(fam, seed, 0, 0);
        ds_by_fam[static_cast<std::size_t>(fam)] =
            make_dataset3(tr, mix64(seed ^ 0xD47A0001ULL), 128);
        const Dataset3& ds = ds_by_fam[static_cast<std::size_t>(fam)];
        check(ds.n == 128 && ds.dim == tr.state_dim, "dataset size/dim");
        Dataset3 ds3 = make_dataset3(tr, mix64(seed ^ 0xD47A0001ULL), 128);
        check(ds.feat == ds3.feat && ds.action == ds3.action, "dataset deterministic");
        bool oa_ok = true;
        for (double v : ds.oracle_action)
            if (!std::isfinite(v) || v < -1.0001 || v > 1.0001) oa_ok = false;
        check(oa_ok, "oracle labels normalized in [-1,1]");
        PhysicsModel3 p = fit_physics_model3(ds, tr);
        check(p.valid, "physics model valid");
        double mse = 0.0;
        for (int i = 0; i < ds.n; ++i) {
            const std::size_t o = static_cast<std::size_t>(i) * static_cast<std::size_t>(ds.dim);
            double xn[kMaxDim]{};
            physics_predict3(p, &ds.feat[o], ds.action[static_cast<std::size_t>(i)], xn);
            for (int j = 0; j < ds.dim; ++j)
                mse += (xn[j] - ds.next_feat[o + static_cast<std::size_t>(j)]) *
                       (xn[j] - ds.next_feat[o + static_cast<std::size_t>(j)]);
        }
        mse /= static_cast<double>(ds.n * ds.dim);
        if (fam == 4) check(mse < 0.5, "cartpole local physics fit reasonable");
        else check(mse < 1e-4, "structured physics fit recovers dynamics");
        PhysicsModel3 truep{};
        builtin_oracle_physics3(tr, truep);
        check(truep.valid, "builtin oracle physics valid");
        double xo[kMaxDim]{};
        sample_initial_state3(tr, 99, xo);
        double xp1[kMaxDim]{}, xp3[kMaxDim]{};
        physics_predict3(p, xo, 0.4, xp1);
        physics_predict3(truep, xo, 0.4, xp3);
        bool finp = true;
        for (int j = 0; j < ds.dim; ++j)
            if (!std::isfinite(xp1[j]) || !std::isfinite(xp3[j])) finp = false;
        check(finp, "physics/true prediction finite");
        AffineModel3 am = fit_affine_model3(ds, tr);
        AffineModel3 alm = fit_affine_model_local3(ds, tr);
        check(am.valid && alm.valid, "affine/local affine model valid");
        double xa[kMaxDim]{};
        affine_predict3(alm, xo, 0.2, xa);
        bool fina = true;
        for (int j = 0; j < ds.dim; ++j) if (!std::isfinite(xa[j])) fina = false;
        check(fina, "affine prediction finite");
        RffGpModel3 gp = fit_rff_gp_residual3(ds, tr, p, 24, 12345 + fam);
        check(gp.valid && gp.M >= 4, "RFF GP valid");
        double rm[kMaxDim]{}, q1 = 0.0, q3 = 0.0;
        rff_gp_predict_residual3(gp, xo, 0.1, rm, &q1);
        double xo3[kMaxDim]{};
        sample_initial_state3(tr, 12345, xo3);
        double rm3[kMaxDim]{};
        rff_gp_predict_residual3(gp, xo3, -1.1, rm3, &q3);
        bool finr = true;
        for (int j = 0; j < ds.dim; ++j) if (!std::isfinite(rm[j])) finr = false;
        check(finr && q1 >= 0.0 && q3 >= 0.0, "RFF GP prediction/q nonneg finite");
        if (fam == 4) check(std::abs(q1 - q3) > 1e-9, "RFF GP q state-dependent on residual-carrying family");
    }

    /* Arm catalog / arm smoke + determinism */
    const auto& arms = arm_catalog3();
    check(arms.size() == 28, "arm catalog size 28");
    int oracle_count = 0, ablation_count = 0, treatment_count = 0;
    for (const auto& a : arms) {
        if (a.is_oracle) oracle_count++;
        if (a.is_ablation) ablation_count++;
        if (a.is_treatment) treatment_count++;
    }
    check(oracle_count == 1, "single oracle arm");
    check(ablation_count == 7, "seven ablation arms");
    check(treatment_count == 8, "eight treatment arms");
    {
        const TaskSpec3 tr = make_task3(0, seed_for(1000), 0, 0);
        const Dataset3& ds = ds_by_fam[0];
        const TaskSpec3 ev = make_task3(0, seed_for(1000), 0, 0);
        bool all_ok = true;
        for (const auto& arm : arms) {
            ControllerConfig3 cfg = config_for_arm3(arm);
            cfg.epochs = std::min(cfg.epochs, 25);
            Controller3 c;
            bool ok = c.init(cfg, tr, ds, 777);
            if (!ok) { all_ok = false; continue; }
            std::vector<double> acts;
            run_controller(c, ev, 4242, &acts, 12);
            if (acts.size() != 12) all_ok = false;
            for (double u : acts)
                if (!std::isfinite(u) || std::abs(u) > ev.u_max + 1e-9) all_ok = false;
            check(c.train_info().trained, "arm trained flag");
            const ComputeInfo3 ci = c.compute_info();
            if (ci.act_calls != 12) all_ok = false;
        }
        check(all_ok, "all 28 arms init/act finite bounded and compute-counted");
        /* Determinism for representative/new arms */
        for (const char* nm : {"physics_energy_lqr", "robust_clipped_physics_lqr",
                               "robust_clipped_mpc", "clipped_mlp_surrogate_lqr",
                               "hybrid_physics_residual_lqr", "hybrid_rff_gp_mpc_v2",
                               "neural_ode_residual_lqr_v2", "latent_kf_lqr_v2",
                               "hybrid_kf_robust_lqr", "sat_aware_hybrid_lqr",
                               "mlp_imitation", "looped_shared_k4",
                               "model_free_es_mlp"}) {
            const ArmSpec3* arm = nullptr;
            for (const auto& a : arms) if (a.name == nm) arm = &a;
            if (!arm) { check(false, "arm lookup"); continue; }
            ControllerConfig3 cfg = config_for_arm3(*arm);
            cfg.epochs = std::min(cfg.epochs, 25);
            Controller3 c1, c3;
            c1.init(cfg, tr, ds, 321);
            c3.init(cfg, tr, ds, 321);
            std::vector<double> a1, a3;
            run_controller(c1, ev, 888, &a1, 16);
            run_controller(c3, ev, 888, &a3, 16);
            check(actions_equal(a1, a3, 1e-12), "controller deterministic repeat");
        }
        /* Param counts / accounting */
        const ArmSpec3* es_arm = nullptr;
        for (const auto& a : arms) if (a.name == "model_free_es_mlp") es_arm = &a;
        Controller3 es;
        ControllerConfig3 ecfg = config_for_arm3(*es_arm);
        ecfg.epochs = 1;
        check(es.init(ecfg, tr, ds, 999), "ES init");
        check(es.train_info().env_steps_used == 4096, "ES exact 4096 env steps accounting");
        check(es.param_count() == mlp_policy_param_count3(2, 4), "ES param count formula");
        check(looped_param_count3(4, 6) == 73 && looped_param_count3(2, 6) == 61,
              "looped param formula");
        /* New families 6/7 controller smoke: latent KF + robust hybrid + oracle */
        for (int fam : {6, 7}) {
            const TaskSpec3 trn = make_task3(fam, seed_for(1000), 0, 0);
            const TaskSpec3 evn = make_task3(fam, seed_for(1000), 0, 1);
            for (const char* nm : {"latent_kf_lqr_v2", "hybrid_kf_robust_lqr",
                                   "robust_clipped_physics_lqr", "oracle_true_model"}) {
                const ArmSpec3* arm = nullptr;
                for (const auto& a : arms) if (a.name == nm) arm = &a;
                ControllerConfig3 cfg = config_for_arm3(*arm);
                cfg.epochs = std::min(cfg.epochs, 20);
                Controller3 c;
                check(c.init(cfg, trn, ds_by_fam[static_cast<std::size_t>(fam)], 424), "new family init");
                std::vector<double> acts;
                run_controller(c, evn, 515, &acts, 14);
                bool ok = acts.size() == 14;
                for (double u : acts)
                    if (!std::isfinite(u) || std::abs(u) > evn.u_max + 1e-9) ok = false;
                check(ok, "new 3-node/6D family arm act finite bounded");
            }
        }
    }

    /* Cut-wires */
    {
        const std::uint64_t seed0 = seed_for(1000);
        const std::uint64_t seed1 = seed_for(1001);
        const TaskSpec3 tr0 = make_task3(0, seed0, 0, 0);
        const TaskSpec3 ev0 = make_task3(0, seed0, 0, 0);
        const TaskSpec3 ev4part = make_task3(4, seed1, 0, 1);
        const TaskSpec3 tr4 = make_task3(4, seed1, 0, 0);
        const TaskSpec3 ev4 = make_task3(4, seed1, 0, 0);
        const TaskSpec3 tr3 = make_task3(3, seed0, 0, 0);
        const TaskSpec3 ev3p = make_task3(3, seed0, 0, 1);
        const TaskSpec3 tr6 = make_task3(6, seed0, 0, 0);
        const TaskSpec3 ev6p = make_task3(6, seed0, 0, 1);

        auto get_arm = [&](const std::string& nm) -> ArmSpec3 {
            for (const auto& a : arms) if (a.name == nm) return a;
            return {};
        };
        auto make_cfg = [&](const std::string& nm, int ep = 25) {
            ControllerConfig3 cfg = config_for_arm3(get_arm(nm));
            cfg.epochs = ep;
            return cfg;
        };
        /* CW1 physics zero changes physics action */
        {
            ControllerConfig3 cfg = make_cfg("physics_energy_lqr", 10);
            Controller3 c1, c3;
            c1.init(cfg, tr0, ds_by_fam[0], 55);
            cfg.cut_physics_zero = true;
            c3.init(cfg, tr0, ds_by_fam[0], 55);
            std::vector<double> a1, a3;
            run_controller(c1, ev0, 111, &a1, 20);
            run_controller(c3, ev0, 111, &a3, 20);
            check(actions_differ(a1, a3), "CW1 zero physics params changes action");
        }
        /* CW2 residual zero equals physics base on cartpole */
        {
            ControllerConfig3 cp = make_cfg("physics_energy_lqr", 20);
            Controller3 c_phys;
            c_phys.init(cp, tr4, ds_by_fam[4], 56);
            ControllerConfig3 ch = make_cfg("hybrid_physics_residual_lqr", 20);
            ch.cut_residual_zero = true;
            Controller3 c_h;
            c_h.init(ch, tr4, ds_by_fam[4], 56);
            std::vector<double> a1, a3;
            run_controller(c_phys, ev4, 222, &a1, 24);
            run_controller(c_h, ev4, 222, &a3, 24);
            check(actions_equal(a1, a3, 1e-9), "CW2 residual zero equals physics action");
        }
        /* CW3 neural-ODE RK2 differs from Euler residual on nonlinear cartpole */
        {
            ControllerConfig3 c1 = make_cfg("neural_ode_residual_lqr_v2", 50);
            ControllerConfig3 c3 = make_cfg("ablation_ode_euler", 50);
            Controller3 h, n;
            h.init(c1, tr4, ds_by_fam[4], 57);
            n.init(c3, tr4, ds_by_fam[4], 57);
            std::vector<double> a1, a3;
            run_controller(h, ev4, 333, &a1, 30);
            run_controller(n, ev4, 333, &a3, 30);
            check(actions_differ(a1, a3, 1e-8), "CW3 neural-ODE RK2 differs from Euler residual");
        }
        /* CW4 KF no-update cut changes partial thermal action */
        {
            ControllerConfig3 cfg = make_cfg("latent_kf_lqr_v2", 10);
            Controller3 c1, c3;
            c1.init(cfg, tr3, ds_by_fam[3], 58);
            cfg.cut_kf_no_update = true;
            c3.init(cfg, tr3, ds_by_fam[3], 58);
            std::vector<double> a1, a3;
            run_controller(c1, ev3p, 444, &a1, 30);
            run_controller(c3, ev3p, 444, &a3, 30);
            check(actions_differ(a1, a3, 1e-7), "CW4 KF update cut changes thermal partial action");
            /* new 3-node ring partial KF too */
            Controller3 c6a, c6b;
            c6a.init(make_cfg("latent_kf_lqr_v2", 10), tr6, ds_by_fam[6], 59);
            ControllerConfig3 c6cfg = make_cfg("latent_kf_lqr_v2", 10);
            c6cfg.cut_kf_no_update = true;
            c6b.init(c6cfg, tr6, ds_by_fam[6], 59);
            std::vector<double> a6, b6;
            run_controller(c6a, ev6p, 445, &a6, 24);
            run_controller(c6b, ev6p, 445, &b6, 24);
            check(actions_differ(a6, b6, 1e-7), "CW4 KF update cut changes 3-node ring partial action");
        }
        /* CW5 robust clipping / saturation-aware cut changes action */
        {
            const Dataset3 ds4b = make_dataset3(
                tr4, mix64(seed1 ^ (5ULL * 0xD47A0001ULL) ^ (128ULL * 0x1000003ULL)), 128);
            ControllerConfig3 c1 = make_cfg("robust_clipped_physics_lqr", 10);
            ControllerConfig3 c3 = make_cfg("physics_energy_lqr", 10);
            Controller3 a, b;
            a.init(c1, tr4, ds4b, 60);
            b.init(c3, tr4, ds4b, 60);
            std::vector<double> aa, bb;
            run_controller(a, ev4part, 777, &aa, 24);
            run_controller(b, ev4part, 777, &bb, 24);
            check(actions_differ(aa, bb, 1e-8), "CW5 robust clipping differs from plain physics");
            ControllerConfig3 s1 = make_cfg("sat_aware_hybrid_lqr", 25);
            ControllerConfig3 s3 = make_cfg("ablation_sat_no_clip", 25);
            Controller3 sc, sn;
            sc.init(s1, tr4, ds_by_fam[4], 61);
            sn.init(s3, tr4, ds_by_fam[4], 61);
            std::vector<double> asc, asn;
            run_controller(sc, ev4part, 778, &asc, 24);
            run_controller(sn, ev4part, 778, &asn, 24);
            check(actions_differ(asc, asn, 1e-8), "CW5 sat-aware clip cut changes action");
        }
        /* CW6 RFF uncertainty cut changes planner action */
        {
            ControllerConfig3 c1 = make_cfg("hybrid_rff_gp_mpc_v2", 10);
            ControllerConfig3 c3 = make_cfg("ablation_rff_no_uncertainty", 10);
            Controller3 a, b;
            a.init(c1, tr4, ds_by_fam[4], 62);
            b.init(c3, tr4, ds_by_fam[4], 62);
            std::vector<double> aa, bb;
            run_controller(a, ev4, 779, &aa, 24);
            run_controller(b, ev4, 779, &bb, 24);
            check(actions_differ(aa, bb, 1e-8), "CW6 RFF uncertainty cut changes planner action");
        }
        /* CW7 homeostatic integral/adapt cuts and adaptive vs fixed */
        {
            const TaskSpec3 ev3 = make_task3(3, seed0, 0, 0);
            const TaskSpec3 ev3f = make_task3(3, seed0, 0, 3);
            ControllerConfig3 cfg = make_cfg("homeostatic_adaptive_v3", 0);
            Controller3 ca, cf, ci, cn;
            ca.init(cfg, tr3, ds_by_fam[3], 63);
            ControllerConfig3 cf_cfg = make_cfg("homeostatic_fixed_pi", 0);
            cf.init(cf_cfg, tr3, ds_by_fam[3], 63);
            ControllerConfig3 ci_cfg = make_cfg("ablation_homeo_no_integral", 0);
            ci.init(ci_cfg, tr3, ds_by_fam[3], 63);
            ControllerConfig3 cn_cfg = make_cfg("ablation_homeo_no_adapt", 0);
            cn.init(cn_cfg, tr3, ds_by_fam[3], 63);
            std::vector<double> aa, af, ai, an;
            run_controller(ca, ev3, 666, &aa, 30);
            run_controller(cf, ev3, 666, &af, 30);
            run_controller(ci, ev3, 666, &ai, 30);
            run_controller(cn, ev3f, 666, &an, 34);
            run_controller(ca, ev3f, 666, &aa, 34);
            run_controller(cf, ev3f, 666, &af, 34);
            check(actions_differ(ai, aa, 1e-7) || actions_differ(ai, af, 1e-7),
                  "CW7 homeostatic integral cut changes action");
            check(actions_differ(an, aa, 1e-7), "CW7 adaptive no-adapt cut changes action");
            check(actions_differ(aa, af, 1e-7), "CW7 adaptive v3 differs from fixed PI");
        }
        /* CW8 hybrid-KF vs latent KF and MLP imitation vs looped */
        {
            ControllerConfig3 c1 = make_cfg("latent_kf_lqr_v2", 25);
            ControllerConfig3 c3 = make_cfg("hybrid_kf_robust_lqr", 25);
            Controller3 a, b;
            a.init(c1, tr4, ds_by_fam[4], 64);
            b.init(c3, tr4, ds_by_fam[4], 64);
            std::vector<double> aa, bb;
            run_controller(a, ev4, 880, &aa, 20);
            run_controller(b, ev4, 880, &bb, 20);
            check(actions_differ(aa, bb, 1e-8), "CW8 combined residual KF differs from latent KF");
            const TaskSpec3 ev1 = make_task3(4, seed1, 0, 0);
            ControllerConfig3 cim = make_cfg("mlp_imitation", 25);
            ControllerConfig3 clo = make_cfg("looped_shared_k4", 25);
            Controller3 im, lo;
            im.init(cim, tr4, ds_by_fam[4], 65);
            lo.init(clo, tr4, ds_by_fam[4], 65);
            std::vector<double> ai, al;
            run_controller(im, ev1, 881, &ai, 20);
            run_controller(lo, ev1, 881, &al, 20);
            check(actions_differ(ai, al, 1e-8), "CW8 MLP imitation vs looped K4 differ");
        }
        /* CW9 NaN/Inf feature guard and compute counters */
        {
            const TaskSpec3 ev0 = make_task3(0, seed0, 0, 0);
            for (const char* nm : {"physics_energy_lqr", "hybrid_physics_residual_lqr",
                                   "hybrid_rff_gp_mpc_v2", "latent_kf_lqr_v2",
                                   "hybrid_kf_robust_lqr", "homeostatic_adaptive_v3",
                                   "robust_clipped_mpc", "clipped_mlp_surrogate_lqr"}) {
                ControllerConfig3 cfg = make_cfg(nm, 10);
                Controller3 c;
                c.init(cfg, tr0, ds_by_fam[0], 66);
                c.reset_eval(ev0, 123);
                double badf[kMaxDim] = {std::numeric_limits<double>::quiet_NaN(), 0, 0, 0, 0, 0};
                const double u = c.act(badf);
                check(std::isfinite(u) && std::abs(u) <= ev0.u_max + 1e-9,
                      "CW9 NaN feature guard finite bounded action");
            }
            ControllerConfig3 cfg = make_cfg("hybrid_rff_gp_mpc_v2", 10);
            Controller3 c;
            c.init(cfg, tr0, ds_by_fam[0], 67);
            std::vector<double> acts;
            run_controller(c, ev0, 124, &acts, 8);
            const ComputeInfo3 ci = c.compute_info();
            check(ci.act_calls == 8 && ci.model_evals > 0 && ci.planner_evals > 0,
                  "CW9 compute counters populated for planner arm");
        }
        /* CW10 new-family oracle physics matches true dynamics */
        {
            const TaskSpec3 tr7 = make_task3(7, seed_for(1000), 0, 0);
            PhysicsModel3 op{};
            builtin_oracle_physics3(tr7, op);
            double x[kMaxDim]{};
            sample_initial_state3(tr7, 31, x);
            double p1[kMaxDim]{}, p2[kMaxDim]{};
            physics_predict3(op, x, 0.7, p1);
            TaskSpec3 clean = tr7;
            clean.adv_amp = 0.0;
            clean.proc_noise_std = 0.0;
            system_step3(clean, x, 0.7, 0, p2);
            double err = 0.0;
            for (int j = 0; j < tr7.state_dim; ++j) err += std::abs(p1[j] - p2[j]);
            check(err < 1e-9, "CW10 3-mass chain oracle physics matches true step");
            const TaskSpec3 tr6 = make_task3(6, seed_for(1000), 0, 0);
            PhysicsModel3 op6{};
            builtin_oracle_physics3(tr6, op6);
            double x6[kMaxDim]{};
            sample_initial_state3(tr6, 32, x6);
            physics_predict3(op6, x6, 0.5, p1);
            TaskSpec3 c6 = tr6;
            c6.adv_amp = 0.0;
            c6.proc_noise_std = 0.0;
            system_step3(c6, x6, 0.5, 0, p2);
            double err6 = 0.0;
            for (int j = 0; j < tr6.state_dim; ++j) err6 += std::abs(p1[j] - p2[j]);
            check(err6 < 1e-9, "CW10 3-node ring oracle physics matches true step");
        }
    }

    std::printf("P2-PHY3 unit test: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
