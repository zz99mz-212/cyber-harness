#include "cyber/physics_latent/syntergic_field.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* msg, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL [line %d]: %s\n", line, msg);
        ++g_failures;
    }
}

#define CHECK(cond) check((cond), #cond, __LINE__)

struct TestRng {
    uint64_t s;
    explicit TestRng(uint64_t seed) : s(seed) {}
    uint64_t next() {
        uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    float sym() {
        return static_cast<float>(static_cast<double>(next() >> 40) * (2.0 / 16777216.0) - 1.0);
    }
};

double vec_norm(const float* x, std::size_t n) {
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) s += static_cast<double>(x[i]) * static_cast<double>(x[i]);
    return std::sqrt(s);
}

double vec_mse(const float* a, const float* b, std::size_t n) {
    double s = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double d = static_cast<double>(a[i]) - static_cast<double>(b[i]);
        s += d * d;
    }
    return s / static_cast<double>(n);
}

double vec_cos(const float* a, const float* b, std::size_t n) {
    double ab = 0.0, aa = 0.0, bb = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        ab += static_cast<double>(a[i]) * static_cast<double>(b[i]);
        aa += static_cast<double>(a[i]) * static_cast<double>(a[i]);
        bb += static_cast<double>(b[i]) * static_cast<double>(b[i]);
    }
    return (aa > 0.0 && bb > 0.0) ? (ab / (std::sqrt(aa) * std::sqrt(bb))) : 0.0;
}

void test_module_a_field_and_parity() {
    using namespace cyber::synfield;
    std::printf("=== Module A: Field Solver, Parity, Multigrid & Diagnostics ===\n");

    const bool has_avx2 = avx2_available();
    std::printf("  runtime avx2_available = %s\n", has_avx2 ? "true" : "false");

    // Test both aligned power-of-2 and unaligned tail size.
    for (uint32_t n : {256u, 261u}) {
        FieldConfig cfg;
        cfg.n = n;
        cfg.deg = 4;
        cfg.a = 0.25f;
        cfg.iters = 12;
        cfg.mu = 0.2f;
        cfg.c = 1.0f;
        cfg.n_pins = 3;

        TestRng rng(1234ULL + n);
        std::vector<float> s(n), u(n);
        for (uint32_t i = 0; i < n; ++i) {
            s[i] = std::sin(2.0f * 3.14159265f * static_cast<float>(i) / static_cast<float>(n))
                   + 0.2f * rng.sym();
            u[i] = 0.5f * rng.sym();
        }
        int32_t pin_idx[3] = {0, static_cast<int32_t>(n / 3), static_cast<int32_t>(2 * n / 3)};
        float pin_val[3] = {1.5f, -0.75f, 0.25f};

        std::vector<float> out_sc(n), out_av(n), out_dp(n);
        std::vector<float> scr(field_scratch_floats(n));
        FieldMetrics m_sc, m_av, m_dp;

        CHECK(field_step_scalar(cfg, s.data(), u.data(), pin_idx, pin_val,
                                out_sc.data(), scr.data(), &m_sc) == 0);
        CHECK(field_step_avx2(cfg, s.data(), u.data(), pin_idx, pin_val,
                              out_av.data(), scr.data(), &m_av) == 0);
        CHECK(field_step(cfg, s.data(), u.data(), pin_idx, pin_val,
                         out_dp.data(), scr.data(), &m_dp) == 0);

        double max_diff = 0.0;
        for (uint32_t i = 0; i < n; ++i) {
            max_diff = std::max(max_diff, std::fabs(static_cast<double>(out_sc[i]) -
                                                    static_cast<double>(out_av[i])));
        }
        std::printf("  n=%u avx2_vs_scalar max_diff=%.3e\n", n, max_diff);
        CHECK(max_diff < 1e-5);
        CHECK(m_sc.scalar_calls == 1u);
        if (has_avx2) {
            CHECK(m_av.avx2_calls == 1u);
            CHECK(m_dp.avx2_calls == 1u);
        }
        for (int k = 0; k < 3; ++k) {
            CHECK(out_av[static_cast<std::size_t>(pin_idx[k])] == pin_val[k]);
        }
    }

    // NaN fail-closed check.
    {
        FieldConfig cfg;
        cfg.n = 64;
        std::vector<float> s(64, 0.5f), out(64), scr(field_scratch_floats(64));
        s[17] = std::numeric_limits<float>::quiet_NaN();
        FieldMetrics m;
        CHECK(field_step(cfg, s.data(), nullptr, nullptr, nullptr,
                         out.data(), scr.data(), &m) == 1);
        CHECK(m.nan_seen > 0);
    }

    // Single-level settle modes 0 & 1 + differential knob sensitivity on coupling 'a'.
    {
        FieldConfig cfg;
        cfg.n = 256;
        cfg.deg = 4;
        cfg.a = 0.1f;
        cfg.iters = 20;
        cfg.mu = 0.15f;
        cfg.c = 1.0f;
        std::vector<float> s0(256), out_lo(256), out_hi(256), out_m1(256);
        std::vector<float> scr(field_scratch_floats(256));
        for (uint32_t i = 0; i < 256; ++i) {
            const float x = static_cast<float>(i) / 256.0f;
            s0[i] = std::sin(2.0f * 3.14159265f * x) + 0.5f * std::sin(24.0f * 3.14159265f * x);
        }
        FieldMetrics m0, m1, mhi;
        CHECK(field_settle(cfg, s0.data(), nullptr, nullptr, nullptr, 0,
                           out_lo.data(), scr.data(), &m0) == 0);
        CHECK(field_settle(cfg, s0.data(), nullptr, nullptr, nullptr, 1,
                           out_m1.data(), scr.data(), &m1) == 0);
        CHECK(std::isfinite(m0.residual) && std::isfinite(m0.dirichlet_energy));
        CHECK(std::isfinite(m1.residual));
        cfg.a = 1.5f;
        CHECK(field_settle(cfg, s0.data(), nullptr, nullptr, nullptr, 0,
                           out_hi.data(), scr.data(), &mhi) == 0);
        const double diff_e = m0.dirichlet_energy - mhi.dirichlet_energy;
        std::printf("  coupling knob: E_D(a=0.1)=%.4f, E_D(a=1.5)=%.4f\n",
                    m0.dirichlet_energy, mhi.dirichlet_energy);
        CHECK(diff_e > 10.0);
    }

    // FAS-AMR Multigrid convergence & genuine speedup vs single-level Jacobi.
    {
        FieldConfig cfg;
        cfg.n = 512;
        cfg.deg = 2;
        cfg.a = 8.0f;
        cfg.iters = 16;
        cfg.n_pins = 2;
        std::vector<float> s0(cfg.n), u(cfg.n, 0.0f), out_mg(cfg.n);
        for (uint32_t i = 0; i < cfg.n; ++i) {
            const float x = 2.0f * 3.14159265f * static_cast<float>(i) / static_cast<float>(cfg.n);
            s0[i] = std::sin(x) + 0.35f * std::cos(3.0f * x) + 0.15f * std::sin(19.0f * x);
            u[i] = 0.25f * std::sin(x);
        }
        int32_t pin_idx[2] = {0, 256};
        float pin_val[2] = {1.0f, -1.0f};
        auto mr = field_multigrid_settle(cfg, s0.data(), u.data(), pin_idx, pin_val,
                                         out_mg.data(), 1e-4, 40, 2, 2, true, 6000);
        std::printf("  FAS-MG: rc=%d levels=%u vcycles=%u res=%.3e single_res=%.3e "
                    "work_speedup=%.2fx wall_speedup=%.2fx (mg=%.3fms single=%.3fms)\n",
                    mr.rc, mr.levels, mr.vcycles, mr.metrics.residual, mr.single_residual,
                    mr.work_speedup, mr.wall_speedup, mr.mg_time_ms, mr.single_time_ms);
        CHECK(mr.rc == 0);
        CHECK(mr.levels >= 3u);
        CHECK(mr.metrics.residual < 1e-4);
        CHECK(out_mg[0] == 1.0f && out_mg[256] == -1.0f);
        CHECK(mr.work_speedup > 2.0);
        CHECK(mr.wall_speedup > 1.0);
    }

    // Spectral diagnostics exactness.
    {
        const std::size_t n = 64;
        std::vector<float> unif(n, 1.0f), spike(n, 0.0f), alt(n), wh_mode(n);
        spike[7] = 3.0f;
        for (std::size_t i = 0; i < n; ++i) {
            alt[i] = (i & 1u) ? -1.0f : 1.0f;
            // Walsh-Hadamard mode of frequency k=4: parity of (i & 4)
            wh_mode[i] = ((i & 4u) != 0) ? -1.0f : 1.0f;
        }
        const double ipr_u = compute_ipr(unif.data(), n);
        const double ipr_s = compute_ipr(spike.data(), n);
        CHECK(std::fabs(ipr_u - 1.0 / static_cast<double>(n)) < 1e-12);
        CHECK(std::fabs(ipr_s - 1.0) < 1e-12);

        const double rhat_wh_pure = compute_rhat_wh(wh_mode.data(), n, true);
        TestRng rng(99);
        std::vector<float> noise(n);
        for (float& v : noise) v = rng.sym();
        const double rhat_wh_noise = compute_rhat_wh(noise.data(), n, true);
        std::printf("  rhat_wh: pure=%.6f noise=%.4f\n", rhat_wh_pure, rhat_wh_noise);
        CHECK(std::fabs(rhat_wh_pure - 1.0) < 1e-12);
        CHECK(rhat_wh_noise < 0.25);

        CHECK(std::fabs(compute_dirichlet_energy(unif.data(), n, 2)) < 1e-12);
        CHECK(std::fabs(compute_curvature_kappa(alt.data(), n, 2) - 4.0) < 1e-12);

        auto cap = predict_holographic_capacity(10, 100);
        CHECK(std::fabs(cap.var - 0.1) < 1e-12);
        CHECK(std::fabs(cap.snr - 0.1) < 1e-12);
        CHECK(std::fabs(cap.m_knee - 30.0) < 1e-12);
        CHECK(std::fabs(cap.bits - 50.0) < 1e-12);
    }
}

void test_module_b_ghrr_and_holonomy() {
    using namespace cyber::ghrr;
    std::printf("=== Module B: GHRR 4x4 Unitary Binding, Ablations & Holonomy ===\n");

    const std::size_t d = 64;
    AblationFlags base{};
    const auto a = encode_symbol("alpha_entity", d, base);
    const auto b = encode_symbol("beta_relation", d, base);
    const auto c = encode_symbol("gamma_object", d, base);
    const auto distractor = encode_symbol("unrelated_distractor", d, base);

    CHECK(a.valid() && b.valid() && c.valid());
    CHECK(a.effdim() == 16 * d);
    CHECK(a.max_unitarity_error() < 1e-5);
    CHECK(b.max_unitarity_error() < 1e-5);
    CHECK(std::fabs(similarity(a, a) - 1.0) < 1e-5);

    // matmul4c AVX2 vs scalar parity.
    {
        float cr_s[16], ci_s[16], cr_a[16], ci_a[16];
        matmul4c_scalar(a.re.data(), a.im.data(), b.re.data(), b.im.data(), cr_s, ci_s);
        matmul4c_avx2(a.re.data(), a.im.data(), b.re.data(), b.im.data(), cr_a, ci_a);
        double md = 0.0;
        for (int i = 0; i < 16; ++i) {
            md = std::max(md, std::fabs(static_cast<double>(cr_s[i]) - static_cast<double>(cr_a[i])));
            md = std::max(md, std::fabs(static_cast<double>(ci_s[i]) - static_cast<double>(ci_a[i])));
        }
        std::printf("  matmul4c avx2_vs_scalar max_diff=%.3e\n", md);
        CHECK(md < 1e-5);
    }

    // Non-commutativity & exact unbinding.
    const auto ab = bind(a, b, base);
    const auto ba = bind(b, a, base);
    const double sim_ab_ba = similarity(ab, ba);
    const double sim_unb_left = similarity(unbind(ab, a, base), b);
    const double sim_unb_right = similarity(unbind_right(ab, b, base), a);
    std::printf("  GHRR non-comm sim(AB,BA)=%.4f  unbind_L=%.6f  unbind_R=%.6f\n",
                sim_ab_ba, sim_unb_left, sim_unb_right);
    CHECK(ab.max_unitarity_error() < 1e-4);
    CHECK(sim_ab_ba < 0.35);
    CHECK(sim_unb_left > 0.9999);
    CHECK(sim_unb_right > 0.9999);

    // Superposition retrieval.
    const auto bundle = bundle_superpose({a, b, c}, {1.0f, 1.0f, 1.0f}, base);
    const double s_a = similarity(bundle, a);
    const double s_b = similarity(bundle, b);
    const double s_c = similarity(bundle, c);
    const double s_d = similarity(bundle, distractor);
    std::printf("  bundle sim: A=%.4f B=%.4f C=%.4f distractor=%.4f\n", s_a, s_b, s_c, s_d);
    CHECK(bundle.max_unitarity_error() < 1e-4);
    CHECK(s_a > 0.45 && s_b > 0.45 && s_c > 0.45);
    CHECK(std::fabs(s_d) < 0.15);

    // Differential ablation checks: ALL 4 flags MUST move output measurably!
    const auto triple_base = bind_triple_with_scope(a, b, c, 7, 42, base);
    {
        AblationFlags f_ng;
        f_ng.disable_ghrr = true;
        const auto a_ng = encode_symbol("alpha_entity", d, f_ng);
        const auto b_ng = encode_symbol("beta_relation", d, f_ng);
        const auto ab_ng = bind(a_ng, b_ng, f_ng);
        const auto ba_ng = bind(b_ng, a_ng, f_ng);
        const double comm_sim = similarity(ab_ng, ba_ng);
        const double shift = std::fabs(similarity(ab, ab_ng) - 1.0);
        std::printf("  ablate disable_ghrr: comm_sim=%.6f delta_from_base=%.4f\n", comm_sim, shift);
        CHECK(comm_sim > 0.9999);
        CHECK(shift > 0.2);
    }
    {
        AblationFlags f_nf;
        f_nf.disable_fhrr_phase = true;
        const auto ab_nf = bind(a, b, f_nf);
        double max_im = 0.0;
        for (float v : ab_nf.im) max_im = std::max(max_im, std::fabs(static_cast<double>(v)));
        const double shift = std::fabs(similarity(ab, ab_nf) - 1.0);
        std::printf("  ablate disable_fhrr_phase: max_im=%.3e delta_from_base=%.4f\n",
                    max_im, shift);
        CHECK(max_im == 0.0);
        CHECK(shift > 0.2);
    }
    {
        AblationFlags f_np;
        f_np.disable_permute = true;
        const auto p_base = permute_role(a, 1, base);
        const auto p_off = permute_role(a, 1, f_np);
        const auto triple_np = bind_triple_with_scope(a, b, c, 7, 42, f_np);
        std::printf("  ablate disable_permute: sim(perm,A)=%.4f vs %.4f, triple_sim=%.4f\n",
                    similarity(p_base, a), similarity(p_off, a),
                    similarity(triple_base, triple_np));
        CHECK(std::fabs(similarity(p_base, a)) < 0.2);
        CHECK(std::fabs(similarity(p_off, a) - 1.0) < 1e-6);
        CHECK(similarity(triple_base, triple_np) < 0.9);
    }
    {
        AblationFlags f_nr;
        f_nr.disable_residual = true;
        const auto triple_nr = bind_triple_with_scope(a, b, c, 7, 42, f_nr);
        const double sim_tr = similarity(triple_base, triple_nr);
        const double sim_subj_base = similarity(triple_base, a);
        const double sim_subj_nr = similarity(triple_nr, a);
        std::printf("  ablate disable_residual: triple_sim=%.4f subj_sim %.4f -> %.4f\n",
                    sim_tr, sim_subj_base, sim_subj_nr);
        CHECK(sim_tr < 0.99);
        CHECK(sim_subj_base > sim_subj_nr + 0.05);
    }

    // Wilson plaquette gauge holonomy.
    {
        const auto u_ab = encode_symbol("node_a->node_b", d, base);
        const auto u_bc = encode_symbol("node_b->node_c", d, base);
        const auto u_ca_ok = dagger(bind(u_ab, u_bc, base));
        const auto u_ca_bad = encode_symbol("contradictory_edge", d, base);

        auto h_ok = compute_plaquette_holonomy(u_ab, u_bc, u_ca_ok);
        auto h_bad = compute_plaquette_holonomy(u_ab, u_bc, u_ca_bad);

        // Mildly perturbed edge check.
        auto u_ca_pert = u_ca_ok;
        u_ca_pert.re[0] += 0.15f;
        auto h_pert = compute_plaquette_holonomy(u_ab, u_bc, u_ca_pert);

        std::printf("  plaquette: ok=%.3e (consistent=%d) pert=%.4f bad=%.4f (consistent=%d)\n",
                    h_ok.frobenius_error, h_ok.consistent ? 1 : 0,
                    h_pert.frobenius_error,
                    h_bad.frobenius_error, h_bad.consistent ? 1 : 0);
        CHECK(h_ok.frobenius_error < 1e-4);
        CHECK(h_ok.consistent);
        CHECK(h_pert.frobenius_error > 0.001 && h_pert.frobenius_error < h_bad.frobenius_error);
        CHECK(h_bad.frobenius_error > 0.5);
        CHECK(!h_bad.consistent);
    }
}

void test_module_c_four_energy_settle() {
    using namespace cyber::settle;
    using namespace cyber::ghrr;
    std::printf("=== Module C: 4-Energy Coupled Settling Solver ===\n");

    const std::size_t d = 4;
    const std::size_t n = d * kGhrrBlock * 2u;  // 128 floats encoding U_ca slots

    const auto u_ab = encode_symbol("settle_ab", d);
    const auto u_bc = encode_symbol("settle_bc", d);
    const auto u_ca_consistent = dagger(bind(u_ab, u_bc));
    const auto u_ca_init = encode_symbol("noisy_candidate", d);

    std::vector<float> z_init(n), prior(n), bind_target(n), mems(2 * n);
    for (std::size_t s = 0; s < d; ++s) {
        const std::size_t off = s * kGhrrBlock;
        const std::size_t zoff = s * kGhrrBlock * 2u;
        for (std::size_t i = 0; i < kGhrrBlock; ++i) {
            z_init[zoff + i] = u_ca_init.re[off + i];
            z_init[zoff + kGhrrBlock + i] = u_ca_init.im[off + i];
            prior[zoff + i] = 0.5f * u_ca_consistent.re[off + i];
            prior[zoff + kGhrrBlock + i] = 0.5f * u_ca_consistent.im[off + i];
            bind_target[zoff + i] = u_ca_consistent.re[off + i];
            bind_target[zoff + kGhrrBlock + i] = u_ca_consistent.im[off + i];
            mems[zoff + i] = u_ca_consistent.re[off + i];
            mems[zoff + kGhrrBlock + i] = u_ca_consistent.im[off + i];
            mems[n + zoff + i] = -u_ca_init.re[off + i];
            mems[n + zoff + kGhrrBlock + i] = -u_ca_init.im[off + i];
        }
    }

    EnergyWeights w;
    w.lambda_head = 0.5;
    w.lambda_bind = 0.2;
    w.lambda_plaq = 0.4;

    SettleConfig cfg;
    cfg.k_max = 120;
    cfg.gamma = 0.6f;
    cfg.tol = 1e-4f;
    cfg.fep_alpha = 0.4f;
    cfg.hopfield_beta = 1.5f;
    cfg.step_size = 0.2f;

    SettleInputs in;
    in.prior = prior.data();
    in.hopfield_memories = mems.data();
    in.num_memories = 2;
    in.bind_target = bind_target.data();
    in.plaq_u_ab = &u_ab;
    in.plaq_u_bc = &u_bc;
    in.spectrum_known = true;
    in.mu_lipschitz = 0.4f;

    std::vector<float> z = z_init;
    std::vector<float> scratch(4 * n);
    SettleReport rep;
    const auto st = settle_four_energy(z.data(), scratch.data(), n, w, cfg, in, &rep);

    const double sum_check = rep.e_fep + w.lambda_head * rep.e_hopfield +
                             w.lambda_bind * rep.e_unbind + w.lambda_plaq * rep.e_plaq;
    std::printf("  settle: status=%d k=%d rho=%.3f E: %.4f -> %.4f res: %.4f -> %.4f\n",
                static_cast<int>(st), rep.k_used, rep.rho,
                rep.energy_init, rep.energy_final, rep.res_init, rep.res_final);
    CHECK(st == SettleStatus::Ok);
    CHECK(rep.rho_valid && rep.rho < 1.0f);
    CHECK(rep.energy_final < rep.energy_init);
    CHECK(rep.res_valid && rep.res_final < rep.res_init);
    CHECK(std::fabs(rep.energy_final - sum_check) < 1e-9);
    CHECK(rep.nan_seen == 0);

    // Differential knob test: turning lambda_plaq up MUST reduce final plaquette energy.
    std::vector<float> z_no_plaq = z_init, z_hi_plaq = z_init;
    EnergyWeights w0 = w, w2 = w;
    w0.lambda_plaq = 0.0;
    w2.lambda_plaq = 2.0;
    SettleReport r0, r2;
    CHECK(settle_four_energy(z_no_plaq.data(), scratch.data(), n, w0, cfg, in, &r0) ==
          SettleStatus::Ok);
    CHECK(settle_four_energy(z_hi_plaq.data(), scratch.data(), n, w2, cfg, in, &r2) ==
          SettleStatus::Ok);
    SettleEnergy ep0, ep2;
    CHECK(evaluate_four_energy(z_no_plaq.data(), n, w, cfg, in, &ep0) == SettleStatus::Ok);
    CHECK(evaluate_four_energy(z_hi_plaq.data(), n, w, cfg, in, &ep2) == SettleStatus::Ok);
    std::printf("  plaquette knob: E_plaq(lam=0)=%.4f vs E_plaq(lam=2)=%.4f\n",
                ep0.e_plaq, ep2.e_plaq);
    CHECK(ep2.e_plaq < ep0.e_plaq * 0.5);

    // Fail-closed: non-contractive abort leaves z untouched.
    {
        std::vector<float> z_bad = z_init;
        SettleInputs in_nc = in;
        in_nc.mu_lipschitz = 1.25f;
        SettleConfig cfg_nc = cfg;
        cfg_nc.gamma = 1.0f;
        SettleReport r_nc;
        CHECK(settle_four_energy(z_bad.data(), scratch.data(), n, w, cfg_nc, in_nc, &r_nc) ==
              SettleStatus::NotContractive);
        CHECK(r_nc.rho >= 1.0f);
        CHECK(std::memcmp(z_bad.data(), z_init.data(), n * sizeof(float)) == 0);
    }

    // Fail-closed: missing spectrum.
    {
        std::vector<float> z_ns = z_init;
        SettleInputs in_ns = in;
        in_ns.spectrum_known = false;
        SettleReport r_ns;
        CHECK(settle_four_energy(z_ns.data(), scratch.data(), n, w, cfg, in_ns, &r_ns) ==
              SettleStatus::NoDataSpectrum);
        CHECK(std::memcmp(z_ns.data(), z_init.data(), n * sizeof(float)) == 0);
    }

    // Fail-closed: NaN rejection leaves z untouched.
    {
        std::vector<float> z_nan = z_init;
        z_nan[5] = std::numeric_limits<float>::quiet_NaN();
        SettleReport r_nan;
        CHECK(settle_four_energy(z_nan.data(), scratch.data(), n, w, cfg, in, &r_nan) ==
              SettleStatus::NonFinite);
        CHECK(r_nan.nan_seen == 1u);
        CHECK(std::isnan(z_nan[5]));
    }

    // Fail-closed: overlapping buffer rejection & zero-state UndefinedResidual.
    {
        std::vector<float> z_z(n, 0.0f);
        SettleReport r_ov, r_zr;
        CHECK(settle_four_energy(z_z.data(), z_z.data(), n, w, cfg, in, &r_ov) ==
              SettleStatus::BadArg);
        CHECK(settle_four_energy(z_z.data(), scratch.data(), n, w, cfg, in, &r_zr) ==
              SettleStatus::UndefinedResidual);
    }
}

void test_module_d_sparse_reservoir() {
    using namespace cyber::synfield;
    std::printf("=== Module D: Sparse Reservoir + Online RLS Readout ===\n");

    ReservoirConfig cfg;
    cfg.in_dim = 32;
    cfg.res_dim = 96;
    cfg.out_dim = 2048;
    cfg.spectral_radius = 0.85f;
    cfg.leak_rate = 0.6f;
    cfg.input_scale = 0.45f;
    cfg.fan_in = 8;
    cfg.ridge_lambda = 1e-3f;
    cfg.rls_forgetting = 1.0f;
    cfg.seed = 0xC0FFEE123456ULL;
    cfg.preserve_l2_norm = true;

    SparseReservoirProjector proj;
    std::string err;
    CHECK(proj.init(cfg, &err));
    CHECK(proj.initialized());
    CHECK(proj.measured_spectral_radius() > 0.0 && proj.measured_spectral_radius() < 1.0);

    // Construct a synthetic orthogonal-like cross-space map in_dim=32 -> out_dim=2048.
    TestRng rng(20261222ULL);
    std::vector<float> M(cfg.out_dim * cfg.in_dim);
    for (std::size_t i = 0; i < cfg.out_dim * cfg.in_dim; ++i) M[i] = rng.sym();

    const std::size_t n_train = 180;
    const std::size_t n_test = 40;
    auto make_dataset = [&](std::size_t ns, std::vector<float>& X, std::vector<float>& Y) {
        X.resize(ns * cfg.in_dim);
        Y.resize(ns * cfg.out_dim);
        for (std::size_t s = 0; s < ns; ++s) {
            float* xr = X.data() + s * cfg.in_dim;
            float* yr = Y.data() + s * cfg.out_dim;
            for (std::size_t j = 0; j < cfg.in_dim; ++j) xr[j] = rng.sym();
            const double xnorm = vec_norm(xr, cfg.in_dim);
            for (std::size_t o = 0; o < cfg.out_dim; ++o) {
                double acc = 0.0;
                const float* mr = M.data() + o * cfg.in_dim;
                for (std::size_t j = 0; j < cfg.in_dim; ++j) acc += static_cast<double>(mr[j]) * xr[j];
                yr[o] = static_cast<float>(acc);
            }
            const double ynorm = vec_norm(yr, cfg.out_dim);
            const float sc = (ynorm > 0.0) ? static_cast<float>(xnorm / ynorm) : 0.0f;
            for (std::size_t o = 0; o < cfg.out_dim; ++o) yr[o] *= sc;
        }
    };

    std::vector<float> X_tr, Y_tr, X_te, Y_te;
    make_dataset(n_train, X_tr, Y_tr);
    make_dataset(n_test, X_te, Y_te);

    // Held-out baseline MSE before training.
    double te_mse_before = 0.0;
    std::vector<float> pred(cfg.out_dim);
    for (std::size_t s = 0; s < n_test; ++s) {
        CHECK(proj.project(X_te.data() + s * cfg.in_dim, pred.data(), true));
        te_mse_before += vec_mse(pred.data(), Y_te.data() + s * cfg.out_dim, cfg.out_dim);
    }
    te_mse_before /= static_cast<double>(n_test);

    double tr_mse_before = 0.0, tr_mse_after = 0.0;
    CHECK(proj.fit_rls_batch(X_tr.data(), Y_tr.data(), n_train, true,
                             &tr_mse_before, &tr_mse_after));
    CHECK(proj.rls_updates() == n_train);

    double te_mse_after = 0.0, te_cos_mean = 0.0, max_norm_err = 0.0;
    for (std::size_t s = 0; s < n_test; ++s) {
        const float* x = X_te.data() + s * cfg.in_dim;
        const float* y = Y_te.data() + s * cfg.out_dim;
        CHECK(proj.project(x, pred.data(), true));
        te_mse_after += vec_mse(pred.data(), y, cfg.out_dim);
        te_cos_mean += vec_cos(pred.data(), y, cfg.out_dim);
        max_norm_err = std::max(max_norm_err,
                                std::fabs(vec_norm(pred.data(), cfg.out_dim) -
                                          vec_norm(x, cfg.in_dim)));
    }
    te_mse_after /= static_cast<double>(n_test);
    te_cos_mean /= static_cast<double>(n_test);

    const double tr_drop = 1.0 - (tr_mse_after / tr_mse_before);
    const double te_drop = 1.0 - (te_mse_after / te_mse_before);
    std::printf("  RLS train MSE: %.4e -> %.4e (drop %.2f%%)\n",
                tr_mse_before, tr_mse_after, tr_drop * 100.0);
    std::printf("  RLS test  MSE: %.4e -> %.4e (drop %.2f%%, mean_cos=%.4f, max_norm_err=%.3e)\n",
                te_mse_before, te_mse_after, te_drop * 100.0, te_cos_mean, max_norm_err);
    CHECK(tr_drop > 0.90);
    CHECK(te_drop > 0.90);
    CHECK(te_cos_mean > 0.95);
    CHECK(max_norm_err < 1e-4);

    // Seed sensitivity: different seed produces different reservoir encoding.
    ReservoirConfig cfg2 = cfg;
    cfg2.seed ^= 0x9999ULL;
    SparseReservoirProjector proj2;
    CHECK(proj2.init(cfg2, &err));
    std::vector<float> h1(cfg.res_dim), h2(cfg.res_dim);
    CHECK(proj.encode_reservoir(X_te.data(), h1.data(), true));
    CHECK(proj2.encode_reservoir(X_te.data(), h2.data(), true));
    CHECK(vec_mse(h1.data(), h2.data(), cfg.res_dim) > 1e-3);
}

}  // namespace

int main() {
    test_module_a_field_and_parity();
    test_module_b_ghrr_and_holonomy();
    test_module_c_four_energy_settle();
    test_module_d_sparse_reservoir();

    if (g_failures == 0) {
        std::printf("ALL SYNTERGIC FIELD TESTS PASSED (0 failures)\n");
        return 0;
    }
    std::fprintf(stderr, "FAILED with %d failure(s)\n", g_failures);
    return 1;
}
