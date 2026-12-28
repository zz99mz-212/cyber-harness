#include "cyber/tensor_train.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double signed_unit() noexcept { return 2.0 * uniform() - 1.0; }
};

cyber::tt::DenseTensor random_dense(const std::vector<size_t>& shape, uint64_t seed) {
    size_t n = 1;
    for (size_t d : shape) n *= d;
    cyber::tt::DenseTensor out;
    out.shape = shape;
    out.data.resize(n);
    Rng rng{seed};
    for (float& v : out.data) v = static_cast<float>(rng.signed_unit());
    return out;
}

void test_reshape_and_validation() {
    using namespace cyber::tt;
    DenseTensor one;
    one.shape = {24};
    one.data.resize(24);
    for (size_t i = 0; i < 24; ++i) one.data[i] = static_cast<float>(i);
    DenseResult r = reshape_dense(one, {2, 3, 4});
    check(r.ok(), "1D->3D reshape should succeed");
    check(r.tensor.shape == std::vector<size_t>({2, 3, 4}), "reshape shape mismatch");
    check(r.tensor.data == one.data, "reshape must preserve row-major data");
    check(!reshape_dense(one, {2, 3, 5}).ok(), "reshape size mismatch must fail");
    check(reshape_dense(one, {2, 3, 5}).status == TtStatus::ShapeMismatch,
          "reshape mismatch must be typed ShapeMismatch");
    check(reshape_dense(one, {}).status == TtStatus::InvalidShape,
          "empty target shape must be InvalidShape");
    check(validate_dense(one) == TtStatus::Ok, "valid dense rejected");
    DenseTensor bad_shape;
    bad_shape.shape = {};
    bad_shape.data = {1.0f};
    check(validate_dense(bad_shape) == TtStatus::InvalidShape, "empty shape not rejected");
    DenseTensor mismatch;
    mismatch.shape = {2, 3};
    mismatch.data = {1, 2, 3, 4, 5};
    check(validate_dense(mismatch) == TtStatus::ShapeMismatch, "shape/data mismatch not rejected");
    DenseTensor zero_dim;
    zero_dim.shape = {2, 0, 3};
    zero_dim.data = {};
    check(validate_dense(zero_dim) == TtStatus::InvalidShape, "zero dim not rejected");
}

void test_low_rank_exact_2d() {
    using namespace cyber::tt;
    /* A = u1 v1^T + u2 v2^T has rank 2 exactly. */
    const std::vector<double> u1 = {1.0, 0.5, -0.25, 0.0};
    const std::vector<double> u2 = {0.0, 1.0, 0.75, -0.5};
    const std::vector<double> v1 = {1.0, -1.0, 0.5, 0.25, 2.0};
    const std::vector<double> v2 = {0.25, 0.75, -0.5, 1.0, -0.25};
    DenseTensor a;
    a.shape = {4, 5};
    a.data.assign(20, 0.0f);
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = 0; j < 5; ++j) {
            a.data[i * 5 + j] =
                static_cast<float>(u1[i] * v1[j] + u2[i] * v2[j]);
        }
    }
    TensorTrain tt = TensorTrain::from_dense(a, 4, 1e-6);
    check(tt.ok(), "low-rank TT should be valid");
    check(tt.cores.size() == 2, "2D TT must have 2 cores");
    check(tt.cores[0].right_rank() <= 2, "low-rank bond rank should be <= 2");
    const double err = tt.measured_error(a);
    check(err < 1e-4, "low-rank exact reconstruction error should be ~0");
    check(tt.analytic_bound < 1e-4, "low-rank discarded energy should be ~0");
    check(tt.bound_holds(a), "low-rank analytic bound should hold");

    /* 3D exact rank-2 tensor from two separable terms. */
    const std::vector<double> p1 = {1.0, -0.5, 0.25};
    const std::vector<double> q1 = {0.5, 1.0, -0.25, 0.75};
    const std::vector<double> r1 = {-1.0, 0.5};
    const std::vector<double> p2 = {0.25, 0.75, 1.0};
    const std::vector<double> q2 = {-0.5, 0.25, 1.0, 0.5};
    const std::vector<double> r2 = {0.5, 1.0};
    DenseTensor b;
    b.shape = {3, 4, 2};
    b.data.assign(24, 0.0f);
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = 0; j < 4; ++j) {
            for (size_t k = 0; k < 2; ++k) {
                const double val = p1[i] * q1[j] * r1[k] + p2[i] * q2[j] * r2[k];
                b.data[(i * 4 + j) * 2 + k] = static_cast<float>(val);
            }
        }
    }
    TensorTrain tt3 = TensorTrain::from_dense(b, 4, 1e-6);
    check(tt3.ok(), "3D low-rank TT should be valid");
    check(tt3.cores.size() == 3, "3D TT must have 3 cores");
    check(tt3.measured_error(b) < 1e-4, "3D low-rank reconstruction error should be ~0");
    for (const TtCore& core : tt3.cores) {
        check(core.left_rank() <= 2 && core.right_rank() <= 2, "3D low-rank ranks <= 2");
    }
    check(tt3.bound_holds(b), "3D low-rank analytic bound should hold");
}

void test_random_bound_every_chi() {
    using namespace cyber::tt;
    DenseTensor a = random_dense({4, 5}, 0xB0A7DULL);
    SvdSpectrum spec = singular_values_2d(a);
    check(spec.ok(), "SVD spectrum should be valid");
    check(spec.singular_values.size() == 4, "4x5 spectrum length must be 4");
    for (size_t i = 1; i < spec.singular_values.size(); ++i) {
        check(spec.singular_values[i - 1] >= spec.singular_values[i] - 1e-12,
              "singular values must be descending");
    }
    const double norm = frobenius_norm(a);
    for (size_t chi = 1; chi <= 4; ++chi) {
        TensorTrain tt = TensorTrain::from_dense(a, chi, 1e-12);
        check(tt.ok(), "TT with chi=" + std::to_string(chi) + " should be valid");
        double tail_sq = 0.0;
        for (size_t i = chi; i < spec.singular_values.size(); ++i) {
            tail_sq += spec.singular_values[i] * spec.singular_values[i];
        }
        const double spectral_bound = std::sqrt(tail_sq);
        const double measured = tt.measured_error(a);
        check(measured <= spectral_bound + 1e-5 * norm + 1e-7,
              "measured error exceeds sqrt(sum_{i>chi} sigma_i^2) at chi=" +
                  std::to_string(chi));
        check(tt.analytic_bound <= spectral_bound + 1e-9,
              "TT certificate bound exceeds spectral tail at chi=" + std::to_string(chi));
        check(tt.bound_holds(a), "TT bound_holds failed at chi=" + std::to_string(chi));
        if (tail_sq > 1e-8) {
            check(std::fabs(tt.analytic_bound - spectral_bound) < 1e-7,
                  "2D TT analytic bound must equal the single-bond spectral tail");
        }
    }

    /* 3D random tensor: measured error must stay under the multi-bond
     * certificate. */
    DenseTensor t3 = random_dense({3, 4, 5}, 0x3D123ULL);
    const double norm3 = frobenius_norm(t3);
    double prev_err = std::numeric_limits<double>::infinity();
    for (size_t chi : {size_t{1}, size_t{2}, size_t{3}}) {
        TensorTrain tt = TensorTrain::from_dense(t3, chi, 1e-12);
        check(tt.ok(), "3D TT chi=" + std::to_string(chi) + " valid");
        const double err = tt.measured_error(t3);
        check(err <= tt.analytic_bound + 1e-5 * norm3 + 1e-7,
              "3D measured error exceeds certificate at chi=" + std::to_string(chi));
        check(tt.bound_holds(t3), "3D bound_holds failed at chi=" + std::to_string(chi));
        check(err <= prev_err + 1e-6, "3D error should not increase with chi");
        prev_err = err;
    }
}

void test_determinism_and_round() {
    using namespace cyber::tt;
    DenseTensor a = random_dense({3, 4, 3}, 0xD37E4DULL);
    TensorTrain t1 = TensorTrain::from_dense(a, 2, 1e-4);
    TensorTrain t2 = TensorTrain::from_dense(a, 2, 1e-4);
    check(t1.ok() && t2.ok(), "deterministic TT build valid");
    check(t1.cores.size() == t2.cores.size(), "core count differs across runs");
    bool identical = t1.shape == t2.shape && t1.analytic_bound == t2.analytic_bound;
    for (size_t k = 0; k < t1.cores.size() && identical; ++k) {
        identical = t1.cores[k].dims == t2.cores[k].dims &&
                    t1.cores[k].data == t2.cores[k].data;
    }
    check(identical, "TT-SVD must be bit-deterministic for the same input");

    DenseTensor b = random_dense({3, 4, 3}, 0xD37E4DULL);
    check(a.data == b.data, "RNG not reproducible for the same seed");

    TensorTrain r = t1.round(1, 1e-3);
    check(r.ok(), "round(1, 1e-3) should succeed");
    check(r.status == TtStatus::Ok, "round status Ok");
    DenseTensor t1_dense = t1.to_dense();
    check(r.measured_error(t1_dense) <= r.analytic_bound + 1e-5 * frobenius_norm(t1_dense) + 1e-7,
          "rounded TT bound violated");
    check(r.bound_holds(t1_dense), "rounded TT bound_holds failed");
    check(r.validate() == TtStatus::Ok, "rounded TT validate");
}

void test_rank1_cutwire() {
    using namespace cyber::tt;
    DenseTensor a = random_dense({4, 4, 4}, 0xCAFE1ULL);
    TensorTrain full = TensorTrain::from_dense(a, 4, 1e-12);
    TensorTrain r2 = full.round(2, 1e-12);
    TensorTrain r1 = full.round(1, 1e-12);
    check(full.ok() && r2.ok() && r1.ok(), "rank sweep valid");
    const double e_full = full.measured_error(a);
    const double e_r2 = r2.measured_error(a);
    const double e_r1 = r1.measured_error(a);
    check(e_r1 > e_r2 + 1e-4, "rank-1 cut-wire must change/raise error");
    check(e_r2 > e_full - 1e-6, "rank truncation cannot reduce error");
    check(r1.bound_holds(a), "rank-1 analytic bound violated");
    check(r2.bound_holds(a), "rank-2 analytic bound violated");
    std::printf("  [receipt] rank sweep 4x4x4: full_err=%.6f r2_err=%.6f r1_err=%.6f\n",
                e_full, e_r2, e_r1);
}

void test_invalid_and_tamper_guards() {
    using namespace cyber::tt;
    DenseTensor a = random_dense({2, 3}, 7);
    check(TensorTrain::from_dense(a, 2, 0.0).status == TtStatus::InvalidTolerance,
          "eps=0 must be InvalidTolerance");
    check(TensorTrain::from_dense(a, 2, -1e-3).status == TtStatus::InvalidTolerance,
          "eps<0 must be InvalidTolerance");
    check(TensorTrain::from_dense(a, 2, std::numeric_limits<double>::quiet_NaN()).status ==
              TtStatus::InvalidTolerance,
          "eps=NaN must be InvalidTolerance");
    check(TensorTrain::from_dense(a, 0, 1e-3).status == TtStatus::InvalidRankCap,
          "rank cap 0 must fail typed");
    check(TensorTrain::from_dense(a, kMaxRankCap + 1, 1e-3).status == TtStatus::InvalidRankCap,
          "rank above global cap must fail typed");

    DenseTensor nan = a;
    nan.data[2] = std::numeric_limits<float>::quiet_NaN();
    check(TensorTrain::from_dense(nan, 2, 1e-3).status == TtStatus::NonFinite,
          "NaN input must be NonFinite");
    DenseTensor inf = a;
    inf.data[0] = std::numeric_limits<float>::infinity();
    check(TensorTrain::from_dense(inf, 2, 1e-3).status == TtStatus::NonFinite,
          "Inf input must be NonFinite");
    DenseTensor bad = a;
    bad.data.pop_back();
    check(TensorTrain::from_dense(bad, 2, 1e-3).status == TtStatus::ShapeMismatch,
          "shape/data mismatch must be typed");
    DenseTensor huge;
    huge.shape = {2048, 2048};
    huge.data = {1.0f};
    check(TensorTrain::from_dense(huge, 2, 1e-3).status == TtStatus::SizeCapExceeded,
          "oversize dense input must be SizeCapExceeded");

    DenseTensor one_d = random_dense({5}, 9);
    TensorTrain tt1 = TensorTrain::from_dense(one_d, 1, 1e-3);
    check(tt1.ok(), "1D TT valid");
    check(tt1.measured_error(one_d) == 0.0, "1D TT exact");
    check(tt1.cores.size() == 1 && tt1.cores[0].dims ==
              std::array<size_t, 4>({1, 5, 1, 0}), "1D core layout");
    check(tt1.round(1, 0.0).status == TtStatus::InvalidTolerance,
          "round eps<=0 typed failure");
    check(tt1.round(0, 1e-3).status == TtStatus::InvalidRankCap,
          "round rank 0 typed failure");

    TensorTrain base = TensorTrain::from_dense(a, 2, 1e-4);
    check(base.ok(), "base TT valid");
    TensorTrain tampered = base;
    tampered.cores[0].data[0] = std::numeric_limits<float>::quiet_NaN();
    check(tampered.validate() == TtStatus::NonFinite, "tampered NaN core not caught");
    check(!tampered.to_dense_checked().ok(), "tampered to_dense must fail closed");
    tampered = base;
    tampered.cores[0].dims[2] = 3;
    check(tampered.validate() != TtStatus::Ok, "tampered core dims not caught");
    tampered = base;
    tampered.cores[0].data.pop_back();
    check(tampered.validate() == TtStatus::ShapeMismatch, "truncated core data not caught");
    tampered = base;
    tampered.cores[0].dims[2] = kMaxRankCap + 1;
    tampered.cores[0].dims[0] = 1;
    check(tampered.validate() == TtStatus::RankCapExceeded || tampered.validate() != TtStatus::Ok,
          "tampered rank cap not caught");
    tampered = base;
    tampered.status = TtStatus::InvalidShape;
    check(!tampered.ok(), "explicit error status not propagated");
}

cyber::tt::DenseTensor nan_dense_for_test() {
    cyber::tt::DenseTensor d;
    d.shape = {2, 2};
    d.data = {1.0f, std::numeric_limits<float>::quiet_NaN(), 0.0f, 1.0f};
    return d;
}

void test_compression_ratio_and_int8_control() {
    using namespace cyber::tt;
    /* Rank-1 tensor of shape 4x4x4: cores 1x4x1 + 1x4x1 + 1x4x1 = 12 floats
     * vs 64 dense floats. */
    DenseTensor a;
    a.shape = {4, 4, 4};
    a.data.resize(64);
    const double p[4] = {1.0, -0.5, 0.25, 2.0};
    const double q[4] = {0.5, 1.0, -0.25, 0.75};
    const double r[4] = {-1.0, 0.5, 0.25, -0.75};
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = 0; j < 4; ++j) {
            for (size_t k = 0; k < 4; ++k) {
                a.data[(i * 4 + j) * 4 + k] = static_cast<float>(p[i] * q[j] * r[k]);
            }
        }
    }
    TensorTrain tt = TensorTrain::from_dense(a, 1, 1e-6);
    check(tt.ok(), "rank-1 tensor valid");
    check(tt.cores.size() == 3, "rank-1 tensor has 3 cores");
    check(tt.storage_floats() == 12, "rank-1 storage floats should be 12");
    check(tt.storage_bytes() == 12 * sizeof(float), "rank-1 storage bytes should be 48");
    check(tt.dense_bytes() == 64 * sizeof(float), "dense bytes should be 256");
    check(std::fabs(tt.compression_ratio() - (256.0 / 48.0)) < 1e-9,
          "compression ratio computation wrong");
    check(tt.measured_error(a) < 1e-5, "rank-1 exact reconstruction error ~0");

    /* Matched byte comparison receipt on a low-rank 8x8 fixture. */
    DenseTensor m;
    m.shape = {8, 8};
    m.data.resize(64);
    for (size_t i = 0; i < 8; ++i) {
        for (size_t j = 0; j < 8; ++j) {
            const double ui = std::cos(0.3 * static_cast<double>(i) + 0.1);
            const double vj = std::sin(0.2 * static_cast<double>(j) - 0.4);
            m.data[i * 8 + j] = static_cast<float>(ui * vj);
        }
    }
    Int8Quantized q8 = quantize_int8(m);
    check(q8.ok(), "int8 quantization valid");
    check(q8.bytes() == 64 + 8 * sizeof(float), "int8 per-row byte accounting");
    DenseTensor deq = q8.dequantize();
    check(deq.shape == m.shape && deq.data.size() == m.data.size(), "dequantize shape");
    double qerr_sq = 0.0;
    for (size_t i = 0; i < m.data.size(); ++i) {
        const double d = static_cast<double>(m.data[i]) - static_cast<double>(deq.data[i]);
        qerr_sq += d * d;
    }
    const double qerr = std::sqrt(qerr_sq);

    /* Choose the smallest TT rank whose bytes do not exceed int8 bytes. */
    size_t matched_rank = 0;
    TensorTrain matched;
    for (size_t chi = 1; chi <= 4; ++chi) {
        TensorTrain cand = TensorTrain::from_dense(m, chi, 1e-9);
        if (!cand.ok()) continue;
        if (cand.storage_bytes() <= q8.bytes()) {
            matched_rank = chi;
            matched = std::move(cand);
        }
    }
    check(matched_rank > 0, "no TT rank fits inside int8 byte budget (unexpected)");
    const double tterr = matched.measured_error(m);
    check(matched.bound_holds(m), "matched TT bound violated");
    check(tterr < qerr, "on low-rank fixture TT should beat per-row int8 at equal bytes");
    std::printf("  [receipt] 8x8 low-rank fixture: dense=%zuB tt(rank=%zu)=%zuB err=%.6f "
                "int8=%zuB err=%.6f; classical_cpu_deterministic; %s\n",
                m.data.size() * sizeof(float), matched_rank, matched.storage_bytes(), tterr,
                q8.bytes(), qerr, kQuantumClaim);

    Int8Quantized qnan = quantize_int8(nan_dense_for_test());
    check(qnan.status == TtStatus::NonFinite, "int8 NaN guard");
}

void test_dense_svd_truncation() {
    using namespace cyber::tt;
    DenseTensor a = random_dense({4, 5}, 0x5511ULL);
    const double norm = frobenius_norm(a);
    SvdTruncation tr = svd_truncate_2d(a, 2);
    check(tr.ok(), "2D dense SVD truncation valid");
    check(tr.kept_rank == 2, "kept rank should be 2");
    check(tr.measured_error <= tr.tail_bound + 1e-5 * norm + 1e-7,
          "dense SVD truncation error exceeds tail bound");
    const SvdSpectrum spec = singular_values_2d(a);
    double tail_sq = 0.0;
    for (size_t i = 2; i < spec.singular_values.size(); ++i) {
        tail_sq += spec.singular_values[i] * spec.singular_values[i];
    }
    check(std::fabs(tr.tail_bound - std::sqrt(tail_sq)) < 1e-9,
          "dense SVD tail bound mismatch");
    check(svd_truncate_2d(a, 0).status == TtStatus::InvalidRankCap,
          "dense SVD rank 0 typed failure");
    DenseTensor cube = random_dense({2, 2, 2}, 1);
    check(svd_truncate_2d(cube, 1).status == TtStatus::InvalidShape,
          "dense SVD requires 2D");
}

} // namespace

int main() {
    test_reshape_and_validation();
    test_low_rank_exact_2d();
    test_random_bound_every_chi();
    test_determinism_and_round();
    test_rank1_cutwire();
    test_invalid_and_tamper_guards();
    test_compression_ratio_and_int8_control();
    test_dense_svd_truncation();

    std::printf("=== test_tensor_train summary: %d passed, %d failed ===\n", g_passed,
                g_failed);
    return g_failed == 0 ? 0 : 1;
}
