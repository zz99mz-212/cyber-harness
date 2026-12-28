// Plan 37 T1/S1 bounded single-host benchmark (NOISY; no speedup claim).
//
// Measures, per size, the median of `reps` x `iters` wall-clock runs for:
//   - split-radix SoA FFT scalar twin   (this lane)
//   - split-radix SoA FFT AVX2 twin     (this lane, when available)
//   - existing mixed-radix SoA FFT     (frontier_spectral_codec, scalar/AVX2)
// and the S1 sampler seam apply() at vocab 32000 / 128256 with the default
// filter set and with top-k=64 + top-p.
//
// Output is machine-readable key=value lines.  Timings are single-host and
// noisy by nature; they are evidence of magnitude only, never a speedup claim.

#include "cyber/frontier_nbts_killline.hpp"
#include "cyber/frontier_sampler_seam.hpp"
#include "cyber/frontier_split_radix_fft.hpp"
#include "cyber/frontier_spectral_codec.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

template <typename Fn>
double median_ms(Fn&& fn, int reps, int iters) {
    std::vector<double> samples;
    samples.reserve(static_cast<std::size_t>(reps));
    for (int r = 0; r < reps; ++r) {
        const auto t0 = Clock::now();
        for (int i = 0; i < iters; ++i) fn();
        const auto t1 = Clock::now();
        samples.push_back(
            std::chrono::duration<double, std::milli>(t1 - t0).count() /
            static_cast<double>(iters));
    }
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
}

std::vector<float> signal(std::size_t n, std::uint64_t seed) {
    std::vector<float> v(n);
    std::uint64_t s = seed;
    for (std::size_t i = 0; i < n; ++i) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        v[i] = static_cast<float>(static_cast<std::int32_t>(s >> 40) % 1000) / 1000.0f;
    }
    return v;
}

} // namespace

int main() {
    using namespace cyber::frontier;
    std::printf("host=%s\n", "single-host; timings noisy; no speedup claim");

    for (const std::size_t n : {256u, 1024u, 4096u, 16384u}) {
        const std::vector<float> re0 = signal(n, 0x51 + n);
        const std::vector<float> im0 = signal(n, 0x52 + n);
        std::vector<float> re = re0, im = im0;

        SplitRadixPlan plan(n);
        const double sr_s = median_ms([&] {
            re = re0;
            im = im0;
            plan.run_scalar(re.data(), im.data());
        }, 7, 200);
        std::printf("fft_split_radix_scalar_n=%zu_ms=%.6f\n", n, sr_s);

        if (split_radix_avx2_available()) {
            const double sr_v = median_ms([&] {
                re = re0;
                im = im0;
                plan.run_avx2(re.data(), im.data());
            }, 7, 200);
            std::printf("fft_split_radix_avx2_n=%zu_ms=%.6f\n", n, sr_v);
        } else {
            std::printf("fft_split_radix_avx2_n=%zu_ms=NODATA:avx2-unavailable\n", n);
        }

        const double mr_s = median_ms([&] {
            re = re0;
            im = im0;
            fft_soa_scalar(re.data(), im.data(), n, false);
        }, 7, 200);
        std::printf("fft_mixed_radix_scalar_n=%zu_ms=%.6f\n", n, mr_s);
        if (split_radix_avx2_available()) {
            const double mr_v = median_ms([&] {
                re = re0;
                im = im0;
                fft_soa(re.data(), im.data(), n, false);
            }, 7, 200);
            std::printf("fft_mixed_radix_avx2_n=%zu_ms=%.6f\n", n, mr_v);
        }

        double norm2 = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            norm2 += static_cast<double>(re0[i]) * re0[i] +
                     static_cast<double>(im0[i]) * im0[i];
        }
        const double norm = std::sqrt(norm2);
        std::size_t logn = 0;
        for (std::size_t t = n; t > 1; t >>= 1) ++logn;
        if (n <= 1024) {
            const double err = split_radix_max_abs_error_vs_dft(re0.data(), im0.data(), n);
            // Normalised by eps * sqrt(log2 n) * ||x||_2 (standard FFT bound shape).
            const double ratio = err / (1.1920929e-7 * std::sqrt(static_cast<double>(logn)) *
                                        std::max(norm, 1e-30));
            std::printf("fft_split_radix_dft_err_n=%zu_err=%.9g_norm_ratio=%.6f\n", n,
                        err, ratio);
        }
        // Cross-check against the independent mixed-radix implementation.
        {
            std::vector<float> a = re0, b = im0, c = re0, d = im0;
            plan.run_scalar(a.data(), b.data());
            fft_soa_scalar(c.data(), d.data(), n, false);
            double worst = 0.0;
            for (std::size_t i = 0; i < n; ++i) {
                worst = std::max(worst, std::fabs(static_cast<double>(a[i]) - c[i]));
                worst = std::max(worst, std::fabs(static_cast<double>(b[i]) - d[i]));
            }
            std::printf("fft_split_vs_mixed_maxdiff_n=%zu_diff=%.9g_rel=%.9g\n", n, worst,
                        worst / std::max(norm, 1e-30));
        }
    }

    for (const std::size_t vocab : {32000u, 128256u}) {
        std::vector<CyberLlamaTokenData> base(vocab);
        std::uint64_t s = 0xBEEF + vocab;
        for (std::size_t i = 0; i < vocab; ++i) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            base[i] = CyberLlamaTokenData{static_cast<std::int32_t>(i),
                                          static_cast<float>(static_cast<std::int32_t>(s >> 40) % 2000) / 100.0f,
                                          0.0f};
        }
        std::vector<CyberLlamaTokenData> work = base;
        CyberLlamaTokenDataArray arr{work.data(), work.size(), false};
        SamplerSeam seam;
        const double ms = median_ms([&] {
            work = base;
            arr = CyberLlamaTokenDataArray{work.data(), work.size(), false};
            seam.apply(&arr);
        }, 5, 20);
        std::printf("sampler_default_vocab=%zu_ms=%.6f_internal_ms=%.6f_kept=%u_reason=%s\n",
                    vocab, ms, seam.last_result().elapsed_ms,
                    seam.last_result().tokens_kept, seam.last_result().reason);
    }

    for (const std::size_t vocab : {32000u, 128256u}) {
        std::vector<CyberLlamaTokenData> base(vocab);
        std::uint64_t s = 0xF00D + vocab;
        for (std::size_t i = 0; i < vocab; ++i) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            base[i] = CyberLlamaTokenData{static_cast<std::int32_t>(i),
                                          static_cast<float>(static_cast<std::int32_t>(s >> 40) % 2000) / 100.0f,
                                          0.0f};
        }
        std::vector<CyberLlamaTokenData> work = base;
        CyberSamplerSeamConfig cfg;
        cfg.enable_top_k = true;
        cfg.top_k = 64;
        cfg.enable_top_p = true;
        cfg.top_p = 0.95f;
        SamplerSeam seam(cfg);
        const double ms = median_ms([&] {
            work = base;
            CyberLlamaTokenDataArray arr{work.data(), work.size(), false};
            seam.apply(&arr);
        }, 5, 20);
        std::printf("sampler_topk64_topp_vocab=%zu_ms=%.6f_internal_ms=%.6f_kept=%u_reason=%s\n",
                    vocab, ms, seam.last_result().elapsed_ms,
                    seam.last_result().tokens_kept, seam.last_result().reason);
    }
    // NBTS closure: full 4-component composite, 4 ablations, PUCT kill line.
    {
        NbtsKilllineConfig kc;
        const NbtsKilllineReport rep = nbts_killline_eval(kc);
        std::printf("nbts_instances=%u nbts_success=%u puct_success=%u effect=%.6f "
                    "ci_lo=%.6f ci_hi=%.6f wall_ratio=%.6f nbts_ms=%.6f puct_ms=%.6f "
                    "puct_c=%.3f\n",
                    rep.instances, rep.nbts_success, rep.puct_success, rep.effect,
                    rep.ci_lo, rep.ci_hi, rep.wall_ratio, rep.nbts_wall_ms,
                    rep.puct_wall_ms, rep.puct_c_used);
        for (std::size_t c = 0; c < 4; ++c) {
            std::printf("nbts_ablation=%zu drop=%.6f token=%s\n", c,
                        rep.ablation_drop[c], rep.ablation_token[c].c_str());
        }
        std::printf("nbts_cutwires identity=%d nb_mask_zero_backtracks=%d "
                    "nb_ablation_backtrack_bare=%d nb_ablation_backtrack_with_tropical=%d "
                    "sinkhorn_used=%u sinkhorn_fallback=%u\n",
                    rep.identity_control_collapsed ? 1 : 0,
                    rep.nb_mask_zero_backtracks ? 1 : 0,
                    rep.nb_ablation_emits_backtrack ? 1 : 0,
                    rep.nb_ablation_emits_backtrack_with_tropical ? 1 : 0,
                    rep.sinkhorn_used_instances, rep.sinkhorn_fallback_instances);
        std::printf("nbts_verdict=%s detail=%s\n", rep.verdict.c_str(),
                    rep.detail.c_str());
    }
    return 0;
}
