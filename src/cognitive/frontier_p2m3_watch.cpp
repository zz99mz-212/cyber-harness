// P2-M3 Phase-2 calibrated / adaptive / CUSUM / ensemble watchdogs R&D.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m3_math_quant.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>

namespace cyber::frontier::p2m3 {

namespace {

constexpr double kPi = 3.1415926535897932384626433832795;

struct Feat {
    double flip_rate{0.0};
    double slope{0.0};
    double ratio{0.0};
    double conc{0.0};
    double corr{0.0};
    double entropy{1.0};
    double r2{0.0};
    double change{0.0};
    std::uint32_t peak_k{0};
};

Feat compute_feat(const double (*ring)[kM3WatchMaxDim], std::size_t head,
                  std::size_t cap, std::size_t start, std::size_t len,
                  std::size_t d) noexcept {
    Feat f;
    if (len < 2 || d == 0) return f;
    auto at = [&](std::size_t i, std::size_t j) -> double {
        return ring[(head + start + i) % cap][j];
    };
    std::size_t flips = 0;
    for (std::size_t i = 1; i < len; ++i)
        if ((at(i, 0) >= 0.0) != (at(i - 1, 0) >= 0.0)) ++flips;
    f.flip_rate = static_cast<double>(flips) /
                  static_cast<double>(len - 1);
    double mean_i = 0.0, mean_y = 0.0;
    double ylog[kM3WatchMaxWindow]{};
    double first_norm = 0.0, last_norm = 0.0;
    double sum_y = 0.0, sum_y2 = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        double n2 = 0.0;
        for (std::size_t j = 0; j < d; ++j) {
            const double v = at(i, j);
            n2 += v * v;
        }
        const double nrm = std::sqrt(n2);
        if (i == 0) first_norm = nrm;
        if (i + 1 == len) last_norm = nrm;
        ylog[i] = std::log(nrm + 1e-12);
        mean_i += static_cast<double>(i);
        mean_y += ylog[i];
        sum_y += ylog[i];
        sum_y2 += ylog[i] * ylog[i];
    }
    mean_i /= static_cast<double>(len);
    mean_y /= static_cast<double>(len);
    double num = 0.0, den = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        const double dx = static_cast<double>(i) - mean_i;
        num += dx * (ylog[i] - mean_y);
        den += dx * dx;
    }
    f.slope = den > 0.0 ? num / den : 0.0;
    f.ratio = first_norm > 1e-12 ? last_norm / first_norm : 0.0;
    double ss_tot = sum_y2 - static_cast<double>(len) * mean_y * mean_y;
    double ss_res = 0.0;
    for (std::size_t i = 0; i < len; ++i) {
        const double pred = mean_y + f.slope *
            (static_cast<double>(i) - mean_i);
        const double e = ylog[i] - pred;
        ss_res += e * e;
    }
    f.r2 = ss_tot > 1e-12 ? std::max(0.0, std::min(1.0, 1.0 - ss_res / ss_tot))
                          : 1.0;
    /* Change score: first-half vs second-half log-norm slope and flip-rate
     * distance (normalized). */
    const std::size_t h = len / 2;
    if (h >= 2) {
        auto half_stats = [&](std::size_t s, std::size_t n, double& sl,
                              double& fr) {
            double mi = 0.0, my = 0.0;
            double yl[kM3WatchMaxWindow]{};
            for (std::size_t i = 0; i < n; ++i) {
                double n2 = 0.0;
                for (std::size_t j = 0; j < d; ++j) {
                    const double v = at(s + i, j);
                    n2 += v * v;
                }
                yl[i] = std::log(std::sqrt(n2) + 1e-12);
                mi += static_cast<double>(i);
                my += yl[i];
            }
            mi /= static_cast<double>(n);
            my /= static_cast<double>(n);
            double nu = 0.0, de = 0.0;
            for (std::size_t i = 0; i < n; ++i) {
                const double dx = static_cast<double>(i) - mi;
                nu += dx * (yl[i] - my);
                de += dx * dx;
            }
            sl = de > 0.0 ? nu / de : 0.0;
            std::size_t fl = 0;
            for (std::size_t i = 1; i < n; ++i)
                if ((at(s + i, 0) >= 0.0) !=
                    (at(s + i - 1, 0) >= 0.0)) ++fl;
            fr = n > 1 ? static_cast<double>(fl) /
                             static_cast<double>(n - 1) : 0.0;
        };
        double sl1 = 0, fr1 = 0, sl2 = 0, fr2 = 0;
        half_stats(0, h, sl1, fr1);
        half_stats(len - h, h, sl2, fr2);
        f.change = std::fabs(fr2 - fr1) + 3.0 * std::fabs(sl2 - sl1);
    }
    /* centered per-dimension DFT concentration + spectral entropy */
    const std::size_t nbins = len / 2;
    if (nbins == 0) return f;
    double power[kM3WatchMaxWindow / 2]{};
    for (std::size_t j = 0; j < d; ++j) {
        double meanx = 0.0;
        for (std::size_t i = 0; i < len; ++i) meanx += at(i, j);
        meanx /= static_cast<double>(len);
        for (std::size_t k = 1; k <= nbins; ++k) {
            const double omega =
                2.0 * kPi * static_cast<double>(k) /
                static_cast<double>(len);
            const double cw = std::cos(omega);
            const double sw = std::sin(omega);
            double c = 1.0, s = 0.0;
            double re = 0.0, im = 0.0;
            for (std::size_t i = 0; i < len; ++i) {
                const double xc = at(i, j) - meanx;
                re += xc * c;
                im += xc * s;
                const double nc = c * cw - s * sw;
                const double ns = s * cw + c * sw;
                c = nc;
                s = ns;
            }
            power[k] += re * re + im * im;
        }
    }
    double total_contrib = 0.0, peak_contrib = 0.0;
    std::size_t peak_k = 0;
    double contribs[kM3WatchMaxWindow / 2]{};
    for (std::size_t k = 1; k <= nbins; ++k) {
        const double contrib =
            (k == nbins && len % 2 == 0) ? power[k] : 2.0 * power[k];
        contribs[k] = contrib;
        total_contrib += contrib;
        if (contrib > peak_contrib) {
            peak_contrib = contrib;
            peak_k = k;
        }
    }
    f.conc = total_contrib > 0.0 ? peak_contrib / total_contrib : 0.0;
    if (total_contrib > 0.0 && nbins > 1) {
        double ent = 0.0;
        for (std::size_t k = 1; k <= nbins; ++k) {
            const double p = contribs[k] / total_contrib;
            if (p > 1e-15) ent -= p * std::log(p);
        }
        f.entropy = ent / std::log(static_cast<double>(nbins));
    } else {
        f.entropy = nbins <= 1 ? 0.0 : 1.0;
    }
    f.peak_k = static_cast<std::uint32_t>(peak_k);
    if (peak_k > 0) {
        std::size_t lag = static_cast<std::size_t>(
            std::llround(static_cast<double>(len) /
                         static_cast<double>(peak_k)));
        if (lag < 1) lag = 1;
        if (lag >= len) lag = len - 1;
        double best_corr = 0.0;
        for (std::size_t j = 0; j < d; ++j) {
            double meanx = 0.0;
            for (std::size_t i = 0; i < len; ++i) meanx += at(i, j);
            meanx /= static_cast<double>(len);
            double s1 = 0.0, s2 = 0.0, s12 = 0.0;
            for (std::size_t i = lag; i < len; ++i) {
                const double a = at(i, j) - meanx;
                const double b = at(i - lag, j) - meanx;
                s1 += a * a;
                s2 += b * b;
                s12 += a * b;
            }
            const double denom = std::sqrt(s1 * s2);
            if (denom > 0.0) {
                const double c = s12 / denom;
                if (std::fabs(c) > best_corr) best_corr = std::fabs(c);
            }
        }
        f.corr = best_corr;
    }
    return f;
}

bool cfg_valid(const M3WatchConfig& c) noexcept {
    if (c.window < 6 || c.window > kM3WatchMaxWindow || c.window % 2 != 0)
        return false;
    if (c.short_window < 6 || c.short_window >= c.window ||
        c.short_window % 2 != 0)
        return false;
    if (c.consec_on < 1 || c.consec_on > 64) return false;
    if (c.consec_off < 1 || c.consec_off > 64) return false;
    auto unit = [](double v) { return std::isfinite(v) && v > 0.0 && v <= 1.0; };
    if (!unit(c.conc)) return false;
    if (!unit(c.flip_thr)) return false;
    if (!std::isfinite(c.min_ratio) || c.min_ratio < 0.0) return false;
    if (!std::isfinite(c.slope_floor) || c.slope_floor > 0.0) return false;
    if (!std::isfinite(c.slope_threshold)) return false;
    if (!std::isfinite(c.growth_ratio) || c.growth_ratio <= 1.0) return false;
    if (!unit(c.corr_thr)) return false;
    if (!unit(c.entropy_max)) return false;
    if (!std::isfinite(c.r2_min) || c.r2_min < 0.0 || c.r2_min > 1.0)
        return false;
    if (!std::isfinite(c.score_thr) || c.score_thr < 0.0) return false;
    if (!std::isfinite(c.adapt_gain) || c.adapt_gain <= 0.0 ||
        c.adapt_gain > 0.5)
        return false;
    if (!std::isfinite(c.cusum_k) || c.cusum_k < 0.0) return false;
    if (!std::isfinite(c.cusum_h) || c.cusum_h <= 0.0) return false;
    if (!std::isfinite(c.min_norm) || c.min_norm < 0.0) return false;
    if (!std::isfinite(c.change_max) || c.change_max < 0.0) return false;
    if (!unit(c.burst_flip_thr)) return false;
    switch (c.kind) {
        case M3WatchKind::FusionConservative:
        case M3WatchKind::FusionAdaptive:
        case M3WatchKind::CusumRegime:
        case M3WatchKind::EnsembleVote:
        case M3WatchKind::LatchedConservative:
        case M3WatchKind::MultiscalePeak:
            return true;
    }
    return false;
}

} // namespace

const char* m3_watch_kind_name(M3WatchKind kind) noexcept {
    switch (kind) {
        case M3WatchKind::FusionConservative:
            return "m3_fusion_conservative";
        case M3WatchKind::FusionAdaptive: return "m3_fusion_adaptive";
        case M3WatchKind::CusumRegime: return "m3_cusum_regime";
        case M3WatchKind::EnsembleVote: return "m3_ensemble_vote";
        case M3WatchKind::LatchedConservative:
            return "m3_latched_conservative";
        case M3WatchKind::MultiscalePeak: return "m3_multiscale_peak";
    }
    return "unknown";
}

M3Watchdog::M3Watchdog(M3WatchConfig cfg) noexcept : cfg_(cfg) {
    valid_ = cfg_valid(cfg_);
    for (std::size_t i = 0; i < kM3WatchMaxWindow; ++i)
        for (std::size_t j = 0; j < kM3WatchMaxDim; ++j) ring_[i][j] = 0.0;
}

void M3Watchdog::reset() noexcept {
    head_ = 0;
    count_ = 0;
    consec_hits_ = 0;
    consec_clean_ = 0;
    tripped_ = false;
    ewma_flip_ = ewma_slope_ = ewma_conc_ = 0.0;
    cusum_flip_ = cusum_slope_ = 0.0;
    prev_flip_ = prev_slope_ = 0.0;
    ewma_init_ = false;
}

M3WatchVerdict M3Watchdog::push(const double* state, std::size_t dim) noexcept {
    M3WatchVerdict v;
    if (!valid_ || state == nullptr || dim != 2 ||
        dim > kM3WatchMaxDim) {
        v.invalid = true;
        v.reason = "NODATA:invalid-config";
        return v;
    }
    for (std::size_t j = 0; j < dim; ++j) {
        if (!std::isfinite(state[j])) {
            v.nan_rejected = true;
            v.reason = "NODATA:non-finite";
            return v;
        }
    }
    for (std::size_t j = 0; j < dim; ++j) ring_[head_][j] = state[j];
    head_ = (head_ + 1) % cfg_.window;
    if (count_ < cfg_.window) ++count_;
    if (count_ < cfg_.window) {
        v.insufficient = true;
        v.trip = tripped_;
        v.reason = "NODATA:watch-warmup";
        return v;
    }
    const std::size_t W = cfg_.window;
    const std::size_t S = cfg_.short_window;
    const Feat full = compute_feat(ring_, head_, W, 0, W, dim);
    const Feat sh = compute_feat(ring_, head_, W, W - S, S, dim);
    v.flip_rate = full.flip_rate;
    v.slope = full.slope;
    v.growth_ratio = full.ratio;
    v.concentration = full.conc;
    v.short_concentration = sh.conc;
    v.correlation = full.corr;
    v.entropy = full.entropy;
    v.norm_r2 = full.r2;
    v.change_score = full.change;

    const std::size_t nbins = W / 2;
    const bool is_nyquist = (full.peak_k == nbins && W % 2 == 0);
    v.period = full.peak_k > 0
        ? static_cast<std::uint32_t>(std::max<std::size_t>(
              1, static_cast<std::size_t>(std::llround(
                     static_cast<double>(W) /
                     static_cast<double>(full.peak_k)))))
        : 0;

    /* Adaptive baseline (causal EWMA updated only from complete windows). */
    if (!ewma_init_) {
        ewma_flip_ = full.flip_rate;
        ewma_slope_ = full.slope;
        ewma_conc_ = full.conc;
        ewma_init_ = true;
    }
    const double g = cfg_.adapt_gain;
    const double delta_flip = full.flip_rate - ewma_flip_;
    const double delta_slope = full.slope - ewma_slope_;
    const double delta_conc = full.conc - ewma_conc_;
    cusum_flip_ = std::max(0.0, cusum_flip_ + delta_flip - cfg_.cusum_k * 0.25);
    cusum_slope_ = std::max(0.0, cusum_slope_ +
                            delta_slope - cfg_.cusum_k * 0.01);
    ewma_flip_ = (1.0 - g) * ewma_flip_ + g * full.flip_rate;
    ewma_slope_ = (1.0 - g) * ewma_slope_ + g * full.slope;
    ewma_conc_ = (1.0 - g) * ewma_conc_ + g * full.conc;

    const bool short_peak_ok = sh.peak_k > 0 && full.peak_k > 0 &&
        [&]() {
            const std::size_t expected = static_cast<std::size_t>(
                std::llround(static_cast<double>(full.peak_k) *
                             static_cast<double>(S) /
                             static_cast<double>(W)));
            const std::size_t diff = sh.peak_k > expected
                ? sh.peak_k - expected : expected - sh.peak_k;
            return diff <= 1;
        }();
    const bool short_ok = !cfg_.require_short_agree ||
        (sh.conc >= cfg_.conc * 0.85 && short_peak_ok);
    const bool short_flip_ok = !cfg_.require_short_agree ||
        (sh.flip_rate >= cfg_.flip_thr * 0.85 && sh.conc >= cfg_.conc * 0.80);
    const bool entropy_ok = full.entropy <= cfg_.entropy_max;
    const bool signal_ok = full.ratio >= cfg_.min_ratio;
    const bool stable_ok = full.change <= cfg_.change_max;
    const bool sh_stable = sh.change <= cfg_.change_max * 1.5;

    const bool growth_ev = full.slope > cfg_.slope_threshold &&
                           full.ratio > cfg_.growth_ratio &&
                           full.r2 >= cfg_.r2_min;
    const bool flip_ev = full.flip_rate > cfg_.flip_thr &&
                         full.conc >= cfg_.conc &&
                         signal_ok && entropy_ok && stable_ok &&
                         full.r2 >= cfg_.r2_min * 0.15 &&
                         (is_nyquist || full.flip_rate > 0.85);
    const bool periodic_ev = full.conc >= cfg_.conc &&
                             full.corr >= cfg_.corr_thr &&
                             full.slope > cfg_.slope_floor &&
                             signal_ok && entropy_ok && short_ok &&
                             stable_ok && sh_stable && !is_nyquist &&
                             full.r2 >= cfg_.r2_min &&
                             sh.r2 >= cfg_.r2_min * 0.8;
    const bool short_ev = short_flip_ok && sh.ratio >= cfg_.min_ratio &&
                          (sh.peak_k == S / 2 && S % 2 == 0) &&
                          sh.entropy <= cfg_.entropy_max &&
                          sh.r2 >= cfg_.r2_min * 0.8;
    const bool burst_flip_ev = sh.flip_rate >= cfg_.burst_flip_thr &&
                               sh.conc >= cfg_.conc &&
                               sh.corr >= cfg_.corr_thr * 0.8 &&
                               sh.ratio >= cfg_.min_ratio &&
                               sh.entropy <= cfg_.entropy_max &&
                               sh.r2 >= cfg_.r2_min * 0.8 &&
                               (sh.peak_k == S / 2 && S % 2 == 0);
    bool micro_flip_ev = false;
    if (W >= 12) {
        const Feat micro = compute_feat(ring_, head_, W, W - 6, 6, dim);
        micro_flip_ev = micro.flip_rate >= 0.85 &&
                        micro.conc >= 0.80 &&
                        micro.corr >= 0.80 &&
                        micro.ratio >= cfg_.min_ratio &&
                        micro.r2 >= 0.50 &&
                        micro.entropy <= 0.35 &&
                        micro.peak_k == 3;
    }
    const double score =
        (flip_ev ? 1.0 : 0.0) + (periodic_ev ? 1.0 : 0.0) +
        (growth_ev ? 1.0 : 0.0) + (short_ev ? 0.5 : 0.0) +
        (burst_flip_ev ? 0.5 : 0.0) + (micro_flip_ev ? 0.5 : 0.0);
    v.score = score;
    v.confidence = std::min(1.0, 0.25 * score +
        ((full.conc > cfg_.conc) ? 0.25 : 0.0) +
        ((full.r2 > cfg_.r2_min) ? 0.25 : 0.0));

    bool raw = false;
    switch (cfg_.kind) {
        case M3WatchKind::FusionConservative:
        case M3WatchKind::LatchedConservative:
            raw = flip_ev || periodic_ev || growth_ev ||
                  burst_flip_ev || micro_flip_ev;
            break;
        case M3WatchKind::FusionAdaptive: {
            /* Adaptive thresholds shift by the slow EWMA baseline; persistent
             * coherent anomalies still clear the gates while slowly drifting
             * benign baselines raise the bar slightly. */
            const double conc_eff = std::min(0.85,
                cfg_.conc + std::max(0.0, (ewma_conc_ - 0.25) * g));
            const double flip_eff = std::min(0.95,
                cfg_.flip_thr + std::max(0.0, (ewma_flip_ - 0.5) * g));
            const bool flip_a = full.flip_rate > flip_eff &&
                full.conc >= conc_eff && signal_ok &&
                (is_nyquist || full.flip_rate > 0.85);
            const bool per_a = full.conc >= conc_eff &&
                full.corr >= cfg_.corr_thr &&
                full.slope > cfg_.slope_floor && signal_ok &&
                entropy_ok && short_ok && !is_nyquist;
            const bool change_a = full.change > cfg_.cusum_k &&
                (flip_a || per_a);
            raw = flip_a || per_a || growth_ev || change_a ||
                  burst_flip_ev || micro_flip_ev ||
                  cusum_flip_ > cfg_.cusum_h ||
                  cusum_slope_ > cfg_.cusum_h * 0.02;
            break;
        }
        case M3WatchKind::CusumRegime: {
            const bool regime = flip_ev || periodic_ev || growth_ev;
            const bool cusum_alert =
                cusum_flip_ > cfg_.cusum_h ||
                cusum_slope_ > cfg_.cusum_h * 0.02;
            raw = regime || (cusum_alert && (flip_ev || periodic_ev ||
                                             short_ev || growth_ev));
            break;
        }
        case M3WatchKind::EnsembleVote: {
            double votes = 0.0;
            if (entropy_ok) {
                if (flip_ev) votes += 1.0;
                if (periodic_ev) votes += 1.0;
                if (short_ev) votes += 0.5;
                if (burst_flip_ev) votes += 0.5;
                if (micro_flip_ev) votes += 0.5;
            }
            if (growth_ev) votes += 1.0;
            raw = votes >= cfg_.score_thr - 1e-12;
            break;
        }
        case M3WatchKind::MultiscalePeak: {
            const bool flip_ms = flip_ev && short_flip_ok;
            const bool per_ms = periodic_ev && short_ok &&
                                sh.corr >= cfg_.corr_thr * 0.85;
            raw = flip_ms || per_ms || growth_ev || burst_flip_ev ||
                  micro_flip_ev || (short_ev && (flip_ev || periodic_ev));
            break;
        }
    }
    v.raw_hit = raw;
    if (raw) {
        ++consec_hits_;
        consec_clean_ = 0;
        if (consec_hits_ >= cfg_.consec_on) tripped_ = true;
    } else {
        consec_hits_ = 0;
        if (tripped_) {
            ++consec_clean_;
            if (consec_clean_ >= cfg_.consec_off) tripped_ = false;
        }
    }
    v.consec_hits = consec_hits_;
    v.consec_clean = consec_clean_;
    v.trip = tripped_;
    v.insufficient = false;
    if (raw) {
        if (flip_ev && is_nyquist) v.reason = "TRIP:flip-cycle";
        else if (growth_ev) v.reason = "TRIP:instability";
        else v.reason = "TRIP:periodic-or-change";
    } else {
        v.reason = tripped_ ? "LATCH:clearing" : "OK:benign";
    }
    prev_flip_ = full.flip_rate;
    prev_slope_ = full.slope;
    (void)delta_conc;
    return v;
}

M3WatchVerdict M3Watchdog::push_pair(double x0, double x1) noexcept {
    const double s[2] = {x0, x1};
    return push(s, 2);
}

} // namespace cyber::frontier::p2m3
