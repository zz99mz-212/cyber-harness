#include "cyber/embedding_bridge.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <random>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

bool approx(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

std::vector<double> make_orthogonal(uint32_t d, uint64_t seed) {
    /* Deterministic Givens rotation product in SO(d). */
    std::mt19937_64 rng(seed);
    std::uniform_real_distribution<double> ang(-3.14159265358979323846,
                                               3.14159265358979323846);
    std::vector<double> R(static_cast<size_t>(d) * d, 0.0);
    for (uint32_t i = 0; i < d; ++i) R[static_cast<size_t>(i) * d + i] = 1.0;
    for (uint32_t i = 0; i < d; ++i) {
        for (uint32_t j = i + 1; j < d; ++j) {
            const double th = ang(rng);
            const double c = std::cos(th);
            const double s = std::sin(th);
            for (uint32_t r = 0; r < d; ++r) {
                double& ri = R[static_cast<size_t>(r) * d + i];
                double& rj = R[static_cast<size_t>(r) * d + j];
                const double ni = c * ri - s * rj;
                const double nj = s * ri + c * rj;
                ri = ni;
                rj = nj;
            }
        }
    }
    return R;
}

std::vector<double> matmul_dd(const std::vector<double>& A,
                              const std::vector<double>& B,
                              uint32_t m, uint32_t k, uint32_t n) {
    std::vector<double> C(static_cast<size_t>(m) * n, 0.0);
    for (uint32_t i = 0; i < m; ++i) {
        for (uint32_t t = 0; t < k; ++t) {
            const double a = A[static_cast<size_t>(i) * k + t];
            for (uint32_t j = 0; j < n; ++j) {
                C[static_cast<size_t>(i) * n + j] += a * B[static_cast<size_t>(t) * n + j];
            }
        }
    }
    return C;
}

void test_avx2_scalar_parity() {
    using namespace cyber::bridge;
    std::mt19937 rng(42);
    std::uniform_real_distribution<float> dist(-2.0f, 2.0f);

    const uint32_t rows = 17;
    const uint32_t cols = 71; /* non-multiple of 8 and 32 to exercise tails */
    std::vector<float> A(static_cast<size_t>(rows) * cols);
    std::vector<float> x(cols);
    for (float& v : A) v = dist(rng);
    for (float& v : x) v = dist(rng);

    std::vector<float> y_s(rows, 0.0f), y_a(rows, 0.0f);
    reset_dispatch_counters();
    matvec_fp32(A.data(), x.data(), y_s.data(), rows, cols, /*force_scalar=*/true);
    matvec_fp32(A.data(), x.data(), y_a.data(), rows, cols, /*force_scalar=*/false);
    const auto cnt = get_dispatch_counters();
    expect(cnt.scalar_calls == 1, "force_scalar increments scalar_calls");
    if (cnt.cpu_has_avx2_fma) {
        expect(cnt.avx2_calls == 1, "AVX2 path increments avx2_calls");
    } else {
        expect(cnt.scalar_calls == 2, "fallback increments scalar_calls when no AVX2");
    }
    for (uint32_t i = 0; i < rows; ++i) {
        expect(approx(y_s[i], y_a[i], 1e-5), "matvec_fp32 AVX2/scalar parity <= 1e-5");
    }

    /* Q8_0 parity */
    const auto wq = quantize_q8_0(A.data(), rows, cols);
    std::vector<float> qy_s(rows, 0.0f), qy_a(rows, 0.0f);
    matvec_q8_0_scalar(wq.data(), x.data(), qy_s.data(), rows, cols);
    matvec_q8_0_avx2(wq.data(), x.data(), qy_a.data(), rows, cols);
    for (uint32_t i = 0; i < rows; ++i) {
        expect(approx(qy_s[i], qy_a[i], 1e-5), "matvec_q8_0 AVX2/scalar parity <= 1e-5");
    }

    /* RMSNorm radius calibration parity */
    std::vector<float> rs = x;
    std::vector<float> ra = x;
    const double ratio_s = rmsnorm_radius_calibrate_scalar(rs.data(), cols, 1.5);
    const double ratio_a = rmsnorm_radius_calibrate_avx2(ra.data(), cols, 1.5);
    expect(approx(ratio_s, ratio_a, 1e-5), "rmsnorm ratio AVX2/scalar parity <= 1e-5");
    expect(approx(ratio_a, 1.0, 1e-5), "rmsnorm calibrated ratio matches target 1.0");
    for (uint32_t i = 0; i < cols; ++i) {
        expect(approx(rs[i], ra[i], 1e-5), "rmsnorm vector AVX2/scalar parity <= 1e-5");
    }
}

void test_avx2_4row_differential_and_timing() {
    using namespace cyber::bridge;
    struct Shape { uint32_t rows; uint32_t cols; };
    const Shape shapes[] = {{17, 29}, {63, 97}, {256, 256}, {512, 512}};

    std::mt19937 rng(2026);
    std::uniform_real_distribution<float> dist(-2.0f, 2.0f);

    for (const Shape& sh : shapes) {
        /* Scale A by 1/sqrt(cols) so |y| ~ O(1) and FP32 absolute diff <= 1e-5
         * stays well above IEEE-754 ULP noise even at cols=512. */
        const float inv_sqrt_c = 1.0f / std::sqrt(static_cast<float>(sh.cols));
        std::vector<float> A(static_cast<size_t>(sh.rows) * sh.cols);
        std::vector<float> x(sh.cols);
        for (float& v : A) v = dist(rng) * inv_sqrt_c;
        for (float& v : x) v = dist(rng);

        std::vector<float> yf_s(sh.rows, 0.0f), yf_a(sh.rows, 0.0f);
        reset_dispatch_counters();
        matvec_fp32(A.data(), x.data(), yf_s.data(), sh.rows, sh.cols, /*force_scalar=*/true);
        matvec_fp32(A.data(), x.data(), yf_a.data(), sh.rows, sh.cols, /*force_scalar=*/false);
        const auto cnt_f = get_dispatch_counters();
        expect(cnt_f.scalar_calls == 1, "fp32 force_scalar increments scalar_calls");
        if (cnt_f.cpu_has_avx2_fma) {
            expect(cnt_f.avx2_calls == 1, "fp32 AVX2 increments avx2_calls");
        } else {
            expect(cnt_f.scalar_calls == 2, "fp32 fallback increments scalar_calls");
        }
        double max_diff_f = 0.0;
        for (uint32_t i = 0; i < sh.rows; ++i) {
            expect(std::isfinite(yf_a[i]) && std::isfinite(yf_s[i]), "fp32 outputs finite");
            max_diff_f = std::max(max_diff_f, std::abs(static_cast<double>(yf_s[i]) - static_cast<double>(yf_a[i])));
        }
        if (max_diff_f > 1e-5) {
            std::fprintf(stderr, "FAIL: fp32 (%u,%u) max_diff=%g > 1e-5\n", sh.rows, sh.cols, max_diff_f);
            ++g_failures;
        }

        const auto wq = quantize_q8_0(A.data(), sh.rows, sh.cols);
        std::vector<float> yq_s(sh.rows, 0.0f), yq_a(sh.rows, 0.0f);
        reset_dispatch_counters();
        matvec_q8_0(wq.data(), x.data(), yq_s.data(), sh.rows, sh.cols, /*force_scalar=*/true);
        matvec_q8_0(wq.data(), x.data(), yq_a.data(), sh.rows, sh.cols, /*force_scalar=*/false);
        const auto cnt_q = get_dispatch_counters();
        expect(cnt_q.scalar_calls == 1, "q8_0 force_scalar increments scalar_calls");
        if (cnt_q.cpu_has_avx2_fma) {
            expect(cnt_q.avx2_calls == 1, "q8_0 AVX2 increments avx2_calls");
        } else {
            expect(cnt_q.scalar_calls == 2, "q8_0 fallback increments scalar_calls");
        }
        double max_diff_q = 0.0;
        for (uint32_t i = 0; i < sh.rows; ++i) {
            expect(std::isfinite(yq_a[i]) && std::isfinite(yq_s[i]), "q8_0 outputs finite");
            max_diff_q = std::max(max_diff_q, std::abs(static_cast<double>(yq_s[i]) - static_cast<double>(yq_a[i])));
        }
        if (max_diff_q > 1e-5) {
            std::fprintf(stderr, "FAIL: q8_0 (%u,%u) max_diff=%g > 1e-5\n", sh.rows, sh.cols, max_diff_q);
            ++g_failures;
        }
        std::printf("diff (%u,%u): fp32 max_diff=%.3e | q8_0 max_diff=%.3e\n",
                    sh.rows, sh.cols, max_diff_f, max_diff_q);
    }

    /* Unscaled [-2, 2] 512x512 accuracy check against double ground truth +
     * timing report (AVX2 vs scalar speedup ratio). */
    const uint32_t n = 512;
    const int iters = 200;
    std::vector<float> A(static_cast<size_t>(n) * n);
    std::vector<float> x(n);
    for (float& v : A) v = dist(rng);
    for (float& v : x) v = dist(rng);
    const auto wq = quantize_q8_0(A.data(), n, n);
    std::vector<float> y(n, 0.0f);

    matvec_fp32(A.data(), x.data(), y.data(), n, n, /*force_scalar=*/false);
    double max_rel_avx_f64 = 0.0;
    for (uint32_t r = 0; r < n; ++r) {
        double ref = 0.0;
        double abs_sum = 0.0;
        for (uint32_t c = 0; c < n; ++c) {
            const double prod = static_cast<double>(A[static_cast<size_t>(r) * n + c]) *
                                static_cast<double>(x[c]);
            ref += prod;
            abs_sum += std::abs(prod);
        }
        /* Higham dot-product forward error bound normalized by sum(|a_c * x_c|). */
        const double rel = std::abs(static_cast<double>(y[r]) - ref) / std::max(1.0, abs_sum);
        max_rel_avx_f64 = std::max(max_rel_avx_f64, rel);
    }
    expect(max_rel_avx_f64 <= 1e-6, "unscaled 512x512 fp32 AVX2 rel err vs fp64 <= 1e-6");

    volatile float sink = 0.0f;
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        matvec_fp32(A.data(), x.data(), y.data(), n, n, /*force_scalar=*/true);
        sink = y[0];
    }
    const auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        matvec_fp32(A.data(), x.data(), y.data(), n, n, /*force_scalar=*/false);
        sink = y[0];
    }
    const auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        matvec_q8_0(wq.data(), x.data(), y.data(), n, n, /*force_scalar=*/true);
        sink = y[0];
    }
    const auto t3 = std::chrono::steady_clock::now();
    for (int i = 0; i < iters; ++i) {
        matvec_q8_0(wq.data(), x.data(), y.data(), n, n, /*force_scalar=*/false);
        sink = y[0];
    }
    const auto t4 = std::chrono::steady_clock::now();
    (void)sink;

    const double fp32_s = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double fp32_a = std::chrono::duration<double, std::milli>(t2 - t1).count();
    const double q8_s   = std::chrono::duration<double, std::milli>(t3 - t2).count();
    const double q8_a   = std::chrono::duration<double, std::milli>(t4 - t3).count();
    std::printf("512x512 timing (%d iters): fp32 scalar=%.2fms avx2=%.2fms (%.2fx) | "
                "q8_0 scalar=%.2fms avx2=%.2fms (%.2fx)\n",
                iters, fp32_s, fp32_a, fp32_s / std::max(fp32_a, 1e-9),
                q8_s, q8_a, q8_s / std::max(q8_a, 1e-9));
}

void test_procrustes_recovery_and_composition() {
    using namespace cyber::bridge;
    const uint32_t d = 6;
    const uint32_t n = 48;

    /* Refusal tests */
    std::vector<double> tiny(15u * d, 1.0);
    auto r_small = fit_procrustes_bridge(tiny.data(), tiny.data(), 15, d, d);
    expect(!r_small.ok && r_small.nodata_reason == "NODATA:insufficient-anchors",
           "procrustes refuses < 16 anchors");

    std::vector<double> bad(n * d, 1.0);
    bad[7] = std::numeric_limits<double>::quiet_NaN();
    auto r_nan = fit_procrustes_bridge(bad.data(), bad.data(), n, d, d);
    expect(!r_nan.ok && r_nan.nodata_reason == "NODATA:non-finite",
           "procrustes refuses NaN anchors");

    /* Exact rotation + global scale recovery */
    std::mt19937_64 rng(123);
    std::normal_distribution<double> nd(0.0, 1.0);
    std::vector<double> A(static_cast<size_t>(n) * d);
    for (double& v : A) v = nd(rng);

    const std::vector<double> R1 = make_orthogonal(d, 7);
    const std::vector<double> R2 = make_orthogonal(d, 19);
    const double s1 = 2.5;
    const double s2 = 0.8;

    std::vector<double> B(static_cast<size_t>(n) * d, 0.0);
    std::vector<double> C(static_cast<size_t>(n) * d, 0.0);
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t r = 0; r < d; ++r) {
            double v = 0.0;
            for (uint32_t c = 0; c < d; ++c) {
                v += R1[static_cast<size_t>(r) * d + c] * A[static_cast<size_t>(i) * d + c];
            }
            B[static_cast<size_t>(i) * d + r] = s1 * v;
        }
    }
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t r = 0; r < d; ++r) {
            double v = 0.0;
            for (uint32_t c = 0; c < d; ++c) {
                v += R2[static_cast<size_t>(r) * d + c] * B[static_cast<size_t>(i) * d + c];
            }
            C[static_cast<size_t>(i) * d + r] = s2 * v;
        }
    }

    auto b_ab = fit_procrustes_bridge(A.data(), B.data(), n, d, d, 0.0, "ab");
    auto b_bc = fit_procrustes_bridge(B.data(), C.data(), n, d, d, 0.0, "bc");
    auto b_ac = fit_procrustes_bridge(A.data(), C.data(), n, d, d, 0.0, "ac");
    expect(b_ab.ok && b_bc.ok && b_ac.ok, "procrustes fits succeed");
    expect(approx(b_ab.global_scale, s1, 1e-6), "Plato's Key scalar s1 recovered");
    expect(b_ab.fit_residual < 1e-8, "procrustes residual near zero");

    for (size_t i = 0; i < R1.size(); ++i) {
        expect(approx(b_ab.matrix[i], R1[i], 1e-6), "Procrustes recovers exact rotation R1");
    }

    const auto Q_comp = matmul_dd(b_bc.matrix, b_ab.matrix, d, d, d);
    for (size_t i = 0; i < Q_comp.size(); ++i) {
        expect(approx(Q_comp[i], b_ac.matrix[i], 1e-5),
               "Procrustes composition Q_BC * Q_AB == Q_AC");
    }
    expect(approx(b_bc.global_scale * b_ab.global_scale, b_ac.global_scale, 1e-5),
           "Procrustes composition scale s_BC * s_AB == s_AC");

    /* Rectangular d_src != d_dst and ZCA whitening */
    std::vector<double> Y_rect(static_cast<size_t>(n) * 10);
    for (double& v : Y_rect) v = nd(rng);
    auto b_tall = fit_procrustes_bridge(A.data(), Y_rect.data(), n, d, 10, 1e-2, "tall");
    auto b_wide = fit_procrustes_bridge(Y_rect.data(), A.data(), n, 10, d, 0.0, "wide");
    expect(b_tall.ok && !b_tall.whiten_src.empty(), "rectangular tall + ZCA whitening ok");
    expect(b_wide.ok, "rectangular wide Procrustes ok");
}

void test_ridge_and_gw_ot_sensitivity() {
    using namespace cyber::bridge;
    std::mt19937_64 rng(99);
    std::normal_distribution<double> nd(0.0, 1.0);

    const uint32_t n = 16;
    const uint32_t d = 4;
    std::vector<double> X(static_cast<size_t>(n) * d);
    std::vector<double> Y_iso(static_cast<size_t>(n) * d);
    std::vector<double> Y_pert(static_cast<size_t>(n) * d);
    for (double& v : X) v = nd(rng);
    const auto R = make_orthogonal(d, 31);
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t r = 0; r < d; ++r) {
            double s = 0.0;
            for (uint32_t c = 0; c < d; ++c) {
                s += R[static_cast<size_t>(r) * d + c] * X[static_cast<size_t>(i) * d + c];
            }
            Y_iso[static_cast<size_t>(i) * d + r] = s;
            /* Perturb geometry differentially (stretch + non-isometric noise). */
            Y_pert[static_cast<size_t>(i) * d + r] =
                s * (1.0 + 0.5 * static_cast<double>(r)) + ((i % 2 == 0) ? 3.0 : -1.5);
        }
    }

    auto ridge = fit_ridge_wa_bridge(X.data(), Y_iso.data(), n, d, d, 1e-4);
    expect(ridge.ok && ridge.fit_residual < 1e-3, "ridge Wa fits linear map accurately");

    /* Differential sensitivity for Unbalanced GW-OT */
    auto gw_iso  = fit_unbalanced_gw_bridge(X.data(), Y_iso.data(), n, n, d, d, 0.05f, 2.0f, 8);
    auto gw_pert = fit_unbalanced_gw_bridge(X.data(), Y_pert.data(), n, n, d, d, 0.05f, 2.0f, 8);
    auto gw_tau  = fit_unbalanced_gw_bridge(X.data(), Y_iso.data(), n, n, d, d, 0.25f, 0.2f, 8);
    expect(gw_iso.ok && gw_pert.ok && gw_tau.ok, "GW-OT fits succeed");
    expect(std::abs(gw_iso.fit_residual - gw_pert.fit_residual) > 1e-3,
           "GW-OT fit_residual responds differentially to target geometry");
    double mat_diff = 0.0;
    for (size_t i = 0; i < gw_iso.matrix.size(); ++i) {
        mat_diff += std::abs(gw_iso.matrix[i] - gw_tau.matrix[i]);
    }
    expect(mat_diff > 1e-3, "GW-OT matrix responds differentially to (eps, tau) knob");
}

void test_tangent_projection_roundtrip_and_tamper() {
    using namespace cyber::bridge;
    /* Poincare log map at origin */
    const double px[3] = {0.2, -0.1, 0.15};
    double tangent[3]{};
    expect(poincare_log_map_origin(px, 3, 1.0, tangent), "poincare interior succeeds");
    const double pout[3] = {0.8, 0.8, 0.0};
    expect(!poincare_log_map_origin(pout, 3, 1.0, tangent),
           "poincare rejects point outside unit ball");

    /* Fisher prewhitening */
    const double F[4] = {4.0, 0.0, 0.0, 9.0};
    const double fx[2] = {2.0, 3.0};
    double fout[2]{};
    expect(fisher_prewhiten_apply(fx, F, 2, 0.0, fout), "fisher prewhiten succeeds");
    expect(approx(fout[0], 1.0, 1e-9) && approx(fout[1], 1.0, 1e-9),
           "fisher diagonal F^{-1/2} x exact");

    /* Build a calibrated bridge and test RMSNorm ON vs OFF */
    const uint32_t d = 8;
    const uint32_t n = 24;
    std::mt19937_64 rng(777);
    std::normal_distribution<double> nd(0.0, 1.0);
    std::vector<double> X(static_cast<size_t>(n) * d);
    std::vector<double> Y(static_cast<size_t>(n) * d);
    for (size_t i = 0; i < X.size(); ++i) {
        X[i] = nd(rng);
        Y[i] = X[i] * 3.0; /* 3x target scale */
    }
    BridgeTransform bt = fit_procrustes_bridge(X.data(), Y.data(), n, d, d, 0.0, "rms_test");
    expect(bt.ok, "rms test bridge ok");

    /* Override scale to 5x to test RMSNorm ON vs OFF clearly */
    bt.global_scale = bt.global_scale * 5.0;
    bt.envelope.target_rms = 1.0;
    bt.envelope.enable_rmsnorm_calibration = true;
    bt.calibration_sha256 = compute_bridge_calibration_sha256(bt);

    std::vector<float> tokens(static_cast<size_t>(4) * d, 0.0f);
    for (size_t i = 0; i < tokens.size(); ++i) tokens[i] = static_cast<float>(nd(rng));

    auto proj_on = project_soft_tokens(bt, tokens.data(), 4);
    expect(proj_on.ok, "proj ON ok");
    expect(proj_on.rms_ratio >= 0.85 && proj_on.rms_ratio <= 1.15,
           "RMSNorm ON matches target radius in [0.85, 1.15]");

    BridgeTransform bt_off = bt;
    bt_off.envelope.enable_rmsnorm_calibration = false;
    bt_off.calibration_sha256 = compute_bridge_calibration_sha256(bt_off);
    auto proj_off = project_soft_tokens(bt_off, tokens.data(), 4);
    expect(proj_off.ok, "proj OFF ok");
    expect(proj_off.rms_ratio > 2.0, "RMSNorm OFF leaves uncalibrated scale > 2.0");

    /* NaN input fails closed */
    std::vector<float> nan_tok = tokens;
    nan_tok[2] = std::numeric_limits<float>::quiet_NaN();
    auto proj_nan = project_soft_tokens(bt, nan_tok.data(), 4);
    expect(!proj_nan.ok && proj_nan.nodata_reason == "NODATA:non-finite-input",
           "project_soft_tokens fails closed on NaN");

    /* Single-byte calibration_sha256 tamper rejection */
    BridgeTransform bt_tamper = bt;
    bt_tamper.calibration_sha256[0] =
        (bt_tamper.calibration_sha256[0] == 'a') ? 'b' : 'a';
    auto proj_tamper = project_soft_tokens(bt_tamper, tokens.data(), 4);
    expect(!proj_tamper.ok && proj_tamper.nodata_reason == "NODATA:seal-tampered",
           "single-byte calibration_sha256 tamper rejected");

    /* MQuant outlier check */
    BridgeTransform bt_out = bt;
    bt_out.matrix.assign(static_cast<size_t>(d) * d, 0.0);
    for (uint32_t i = 0; i < d; ++i) bt_out.matrix[static_cast<size_t>(i) * d + i] = 1.0;
    bt_out.mu_src.clear();
    bt_out.mu_dst.clear();
    bt_out.global_scale = 1.0;
    bt_out.envelope.enable_rmsnorm_calibration = false;
    bt_out.envelope.enable_outlier_check = true;
    bt_out.envelope.fail_on_outlier = true;
    bt_out.envelope.max_outlier_sigma = 6.0;
    bt_out.d_src = 64;
    bt_out.d_dst = 64;
    bt_out.matrix.assign(64u * 64u, 0.0);
    for (uint32_t i = 0; i < 64; ++i) bt_out.matrix[static_cast<size_t>(i) * 64u + i] = 1.0;
    bt_out.calibration_sha256 = compute_bridge_calibration_sha256(bt_out);
    std::vector<float> spike(64, 0.0f);
    spike[0] = 100.0f; /* z = sqrt(63) > 6.0 */
    auto proj_spike = project_soft_tokens(bt_out, spike.data(), 1);
    expect(!proj_spike.ok && proj_spike.outlier_detected &&
               proj_spike.nodata_reason == "NODATA:mquant-outlier",
           "MQuant outlier check detects spike > 6 sigma and fails closed");

    /* Canonical JSON round-trip equivalence + tamper rejection */
    const std::string json = serialize_bridge_json(bt);
    const BridgeTransform loaded = deserialize_bridge_json(json);
    expect(loaded.ok, "JSON round-trip deserialize ok");
    expect(loaded.calibration_sha256 == bt.calibration_sha256,
           "JSON round-trip preserves exact SHA-256");
    expect(serialize_bridge_json(loaded) == json,
           "JSON round-trip is byte-exact");

    std::string tampered_json = json;
    const size_t sha_pos = tampered_json.find("\"calibration_sha256\":\"");
    expect(sha_pos != std::string::npos, "JSON contains calibration_sha256");
    if (sha_pos != std::string::npos) {
        const size_t ch_pos = sha_pos + std::string("\"calibration_sha256\":\"").size();
        tampered_json[ch_pos] = (tampered_json[ch_pos] == '0') ? '1' : '0';
        const BridgeTransform bad_loaded = deserialize_bridge_json(tampered_json);
        expect(!bad_loaded.ok && bad_loaded.nodata_reason == "NODATA:seal-tampered",
               "JSON single-byte seal tamper rejected");
    }

    /* Bottleneck Q8_0 MLP path */
    BridgeTransform mlp;
    mlp.bridge_id = "mlp_q8";
    mlp.geometry = GeometryKind::BottleneckMlpQ8;
    mlp.tier = BridgeTier::TierB_GrayBox;
    mlp.d_src = 32;
    mlp.d_dst = 32;
    mlp.mlp_q8.d_src = 32;
    mlp.mlp_q8.hidden = 16;
    mlp.mlp_q8.d_dst = 32;
    std::vector<float> w1(16u * 32u, 0.05f), w2(32u * 16u, 0.05f);
    mlp.mlp_q8.w1 = quantize_q8_0(w1.data(), 16, 32);
    mlp.mlp_q8.w2 = quantize_q8_0(w2.data(), 32, 16);
    mlp.calibration_sha256 = compute_bridge_calibration_sha256(mlp);
    mlp.ok = true;
    std::vector<float> mtok(32, 1.0f);
    auto mres = project_soft_tokens(mlp, mtok.data(), 1);
    expect(mres.ok && mres.soft_tokens.size() == 32, "Q8_0 MLP projection ok");
}

} // namespace

int main() {
    test_avx2_scalar_parity();
    test_avx2_4row_differential_and_timing();
    test_procrustes_recovery_and_composition();
    test_ridge_and_gw_ot_sensitivity();
    test_tangent_projection_roundtrip_and_tamper();
    if (g_failures != 0) {
        std::fprintf(stderr, "test_embedding_bridge: %d failure(s)\n", g_failures);
        return 1;
    }
    std::puts("test_embedding_bridge: ALL PASSED");
    return 0;
}
