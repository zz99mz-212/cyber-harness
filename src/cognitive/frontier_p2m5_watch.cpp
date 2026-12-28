// P2-M5 principled calibrated watchdog / anomaly detector R&D module.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m5_math_quant.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <string>

namespace cyber::frontier::p2m5 {

using cyber::frontier::p2m3::M3WatchConfig;
using cyber::frontier::p2m3::M3WatchKind;
using cyber::frontier::p2m3::M3WatchVerdict;
using cyber::frontier::p2m3::M3Watchdog;

namespace {

M3WatchConfig feature_cfg() noexcept {
    M3WatchConfig c;
    c.kind = M3WatchKind::FusionConservative;
    c.window = 24;
    c.short_window = 12;
    c.consec_on = 2;
    c.consec_off = 2;
    c.conc = 0.42;
    c.flip_thr = 0.70;
    c.min_ratio = 0.02;
    c.slope_floor = -0.03;
    c.slope_threshold = 0.04879016416943201;
    c.growth_ratio = 1.5;
    c.corr_thr = 0.5;
    c.entropy_max = 0.55;
    c.r2_min = 0.65;
    c.score_thr = 1.0;
    c.adapt_gain = 0.05;
    c.cusum_k = 0.4;
    c.cusum_h = 4.0;
    c.change_max = 0.35;
    c.burst_flip_thr = 0.50;
    c.require_short_agree = true;
    c.min_norm = 1e-9;
    return c;
}

void map_features(const M3WatchVerdict& v, double* f) noexcept {
    f[0] = v.flip_rate;
    f[1] = v.slope;
    f[2] = std::log(std::max(v.growth_ratio, 1e-6));
    f[3] = v.concentration;
    f[4] = v.short_concentration;
    f[5] = v.correlation;
    f[6] = 1.0 - v.entropy;
    const double sp = v.slope > 0.0 ? v.slope / (v.slope + 0.02) : 0.0;
    f[7] = v.norm_r2 * sp;
    f[8] = v.change_score;
    f[9] = (v.period >= 3u && v.period <= 8u) ? v.concentration : 0.0;
}

inline std::uint64_t splitmix_next(std::uint64_t& s) noexcept {
    std::uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

bool read_file_first(const char* path, std::string& out) noexcept {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    if (!std::getline(f, line)) return false;
    out = line;
    return true;
}

constexpr std::size_t kSpectralIdx[6] = {3, 4, 5, 6, 7, 9};
constexpr std::size_t kBaseKinds = 6;

} // namespace

const char* p5_watch_kind_name(P5WatchKind kind) noexcept {
    switch (kind) {
        case P5WatchKind::Ewma: return "p5_ewma";
        case P5WatchKind::PageHinkley: return "p5_page_hinkley";
        case P5WatchKind::Cusum: return "p5_cusum";
        case P5WatchKind::Spectral: return "p5_spectral";
        case P5WatchKind::Logistic: return "p5_logistic";
        case P5WatchKind::Rnn: return "p5_rnn";
        case P5WatchKind::Hybrid: return "p5_hybrid";
        case P5WatchKind::Random: return "p5_random_control";
    }
    return "unknown";
}

std::int32_t p5_quantize_score(double score) noexcept {
    if (!std::isfinite(score)) return kP5ScoreSentinel;
    const double q = std::round(score * kP5ScoreScale);
    if (q > 900000000.0) return 900000000;
    if (q < -900000000.0) return -900000000;
    return static_cast<std::int32_t>(q);
}

bool p5_model_valid(const P5WatchModel& m) noexcept {
    auto finite = [](double v) { return std::isfinite(v); };
    if (!finite(m.ewma_alpha) || m.ewma_alpha <= 0.0 || m.ewma_alpha > 1.0)
        return false;
    if (!finite(m.ph_delta) || m.ph_delta < 0.0) return false;
    if (!finite(m.cusum_k) || m.cusum_k < 0.0) return false;
    if (m.kind == P5WatchKind::Random) return true;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
        if (!finite(m.calib.mean[j]) || !finite(m.calib.scale[j]) ||
            m.calib.scale[j] <= 1e-9)
            return false;
    }
    if (m.kind == P5WatchKind::Logistic || m.kind == P5WatchKind::Rnn ||
        m.kind == P5WatchKind::Hybrid) {
        for (std::size_t j = 0; j < kP5NumFeatures; ++j)
            if (!finite(m.logit_w[j])) return false;
        if (!finite(m.logit_b)) return false;
    }
    if (m.kind == P5WatchKind::Rnn || m.kind == P5WatchKind::Hybrid) {
        if (m.hidden < 1u || m.hidden > kP5MaxHidden) return false;
        for (std::size_t h = 0; h < kP5MaxHidden; ++h) {
            if (!finite(m.rnn_b[h]) || !finite(m.rnn_wo[h])) return false;
            for (std::size_t j = 0; j < kP5NumFeatures; ++j)
                if (!finite(m.rnn_wx[h][j])) return false;
            for (std::size_t k = 0; k < kP5MaxHidden; ++k)
                if (!finite(m.rnn_wh[h][k])) return false;
        }
        if (!finite(m.rnn_bo)) return false;
    }
    if (m.kind == P5WatchKind::Hybrid) {
        for (std::size_t d = 0; d < kBaseKinds; ++d) {
            if (!finite(m.hyb_center[d]) || !finite(m.hyb_scale[d]) ||
                m.hyb_scale[d] <= 1e-9)
                return false;
        }
    }
    return true;
}

/* ------------------------------ features --------------------------------- */
struct P5FeatureExtractor::Impl {
    M3Watchdog feat;
    std::size_t count{0};
    Impl() : feat(feature_cfg()) {}
};

P5FeatureExtractor::P5FeatureExtractor() noexcept : impl_(new Impl()) {}
P5FeatureExtractor::~P5FeatureExtractor() { delete impl_; }

void P5FeatureExtractor::reset() noexcept {
    if (!impl_) return;
    impl_->feat.reset();
    impl_->count = 0;
}

std::size_t P5FeatureExtractor::sample_count() const noexcept {
    return impl_ ? impl_->count : 0;
}

bool P5FeatureExtractor::push_pair(double x0, double x1,
                                   P5RawFeatures& out) noexcept {
    out = P5RawFeatures{};
    if (!impl_) return false;
    const double st[2] = {x0, x1};
    const M3WatchVerdict v = impl_->feat.push(st, 2);
    if (v.invalid || v.nan_rejected) return false;
    ++impl_->count;
    if (v.insufficient) return false;
    map_features(v, out.f);
    out.valid = true;
    return true;
}

/* ------------------------------ watchdog --------------------------------- */
struct P5Watchdog::Impl {
    P5WatchModel model{};
    bool valid{false};
    std::int32_t threshold_q{0};
    std::size_t consec_on{2};
    std::size_t consec_off{8};
    P5FeatureExtractor extractor;
    std::size_t count{0};
    std::size_t valid_count{0};
    double ewma[kP5NumFeatures]{};
    double ph_sum[kP5NumFeatures]{};
    double ph_min[kP5NumFeatures]{};
    double cusum[kP5NumFeatures]{};
    double h[kP5MaxHidden]{};
    std::uint64_t rng_state{0x9E3779B97F4A7C15ULL};
    bool tripped{false};
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};

    void reset_state() noexcept {
        count = 0;
        valid_count = 0;
        for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
            ewma[j] = 0.0;
            ph_sum[j] = 0.0;
            ph_min[j] = 0.0;
            cusum[j] = 0.0;
        }
        for (std::size_t i = 0; i < kP5MaxHidden; ++i) h[i] = 0.0;
        rng_state = model.random_seed ? model.random_seed
                                      : 0x9E3779B97F4A7C15ULL;
        tripped = false;
        consec_hits = 0;
        consec_clean = 0;
    }
};

P5Watchdog::P5Watchdog(const P5WatchModel& model, std::int32_t threshold_q,
                       std::size_t consec_on,
                       std::size_t consec_off) noexcept
    : impl_(new Impl()) {
    if (!impl_) return;
    Impl& im = *impl_;
    im.model = model;
    im.threshold_q = threshold_q;
    im.consec_on = consec_on;
    im.consec_off = consec_off;
    im.valid = p5_model_valid(model) && consec_on >= 1 && consec_on <= 64 &&
               consec_off >= 1 && consec_off <= 64 &&
               threshold_q > kP5ScoreSentinel + 1;
    im.reset_state();
}

P5Watchdog::~P5Watchdog() { delete impl_; }

P5Watchdog::P5Watchdog(P5Watchdog&& o) noexcept : impl_(o.impl_) {
    o.impl_ = nullptr;
}

P5Watchdog& P5Watchdog::operator=(P5Watchdog&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_;
        o.impl_ = nullptr;
    }
    return *this;
}

void P5Watchdog::reset() noexcept {
    if (!impl_) return;
    impl_->extractor.reset();
    impl_->reset_state();
}

bool P5Watchdog::config_valid() const noexcept {
    return impl_ != nullptr && impl_->valid;
}

std::size_t P5Watchdog::sample_count() const noexcept {
    return impl_ ? impl_->count : 0;
}

std::int32_t P5Watchdog::threshold_q() const noexcept {
    return impl_ ? impl_->threshold_q : 0;
}

P5WatchVerdict P5Watchdog::push_pair(double x0, double x1) noexcept {
    P5RawFeatures raw;
    if (impl_) {
        ++impl_->count;
        const bool ok = impl_->extractor.push_pair(x0, x1, raw);
        if (!ok) {
            P5WatchVerdict v;
            if (!impl_->valid) {
                v.config_rejected = true;
                v.invalid = true;
                v.reason = "NODATA:invalid-config";
                return v;
            }
            if (!std::isfinite(x0) || !std::isfinite(x1)) {
                v.nan_rejected = true;
                v.reason = "NODATA:non-finite";
                return v;
            }
            v.insufficient = true;
            v.trip = impl_->tripped;
            v.threshold_q = impl_->threshold_q;
            v.score = 0.0;
            v.score_q = kP5ScoreSentinel;
            v.reason = "NODATA:watch-warmup";
            return v;
        }
    }
    return push_raw_features(raw);
}

P5WatchVerdict P5Watchdog::push_raw_features(const P5RawFeatures& raw) noexcept {
    P5WatchVerdict out;
    out.config_rejected = true;
    if (!impl_ || !impl_->valid) {
        out.invalid = true;
        out.reason = "NODATA:invalid-config";
        return out;
    }
    Impl& im = *impl_;
    out.config_rejected = false;
    out.threshold_q = im.threshold_q;
    if (!raw.valid) {
        out.insufficient = true;
        out.trip = im.tripped;
        out.score = 0.0;
        out.score_q = kP5ScoreSentinel;
        out.reason = "NODATA:watch-warmup";
        return out;
    }
    for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
        if (!std::isfinite(raw.f[j])) {
            out.nan_rejected = true;
            out.reason = "NODATA:non-finite";
            return out;
        }
    }
    ++im.valid_count;

    std::uint64_t rs = im.rng_state;
    const double rnd_unit =
        static_cast<double>(splitmix_next(rs) >> 11) *
        (1.0 / 9007199254740992.0);
    im.rng_state = rs;

    double z[kP5NumFeatures]{};
    if (im.model.kind != P5WatchKind::Random) {
        for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
            const double v = (raw.f[j] - im.model.calib.mean[j]) /
                             im.model.calib.scale[j];
            z[j] = std::max(-kP5ZClip, std::min(kP5ZClip, v));
        }
    }

    /* EWMA (multivariate, positive part) */
    for (std::size_t j = 0; j < kP5NumFeatures; ++j)
        im.ewma[j] = (1.0 - im.model.ewma_alpha) * im.ewma[j] +
                     im.model.ewma_alpha * z[j];
    double s_ewma = 0.0;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j)
        s_ewma = std::max(s_ewma, im.ewma[j]);

    /* Page-Hinkley (positive shifts) */
    double s_ph = 0.0;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
        im.ph_sum[j] += z[j] - im.model.ph_delta;
        im.ph_min[j] = std::min(im.ph_min[j], im.ph_sum[j]);
        s_ph = std::max(s_ph, im.ph_sum[j] - im.ph_min[j]);
    }

    /* One-sided CUSUM */
    double s_cusum = 0.0;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
        im.cusum[j] = std::max(0.0, im.cusum[j] + z[j] - im.model.cusum_k);
        s_cusum = std::max(s_cusum, im.cusum[j]);
    }

    /* Spectral distance over spectral indices (positive parts L2) */
    double s_spec = 0.0;
    for (std::size_t k = 0; k < 6u; ++k) {
        const double zj = std::max(0.0, z[kSpectralIdx[k]]);
        s_spec += zj * zj;
    }
    s_spec = std::sqrt(s_spec);

    /* Logistic */
    double s_logit = im.model.logit_b;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j)
        s_logit += im.model.logit_w[j] * z[j];

    /* Tiny Elman RNN */
    const std::size_t H = im.model.hidden;
    double hprev[kP5MaxHidden];
    for (std::size_t h = 0; h < kP5MaxHidden; ++h) hprev[h] = im.h[h];
    for (std::size_t h = 0; h < H; ++h) {
        double a = im.model.rnn_b[h];
        for (std::size_t j = 0; j < kP5NumFeatures; ++j)
            a += im.model.rnn_wx[h][j] * z[j];
        for (std::size_t k = 0; k < H; ++k)
            a += im.model.rnn_wh[h][k] * hprev[k];
        im.h[h] = std::tanh(a);
    }
    double s_rnn = im.model.rnn_bo;
    for (std::size_t h = 0; h < H; ++h)
        s_rnn += im.model.rnn_wo[h] * im.h[h];

    double base[kBaseKinds] = {s_ewma, s_ph, s_cusum, s_spec, s_logit, s_rnn};
    double score = 0.0;
    switch (im.model.kind) {
        case P5WatchKind::Ewma: score = s_ewma; break;
        case P5WatchKind::PageHinkley: score = s_ph; break;
        case P5WatchKind::Cusum: score = s_cusum; break;
        case P5WatchKind::Spectral: score = s_spec; break;
        case P5WatchKind::Logistic: score = s_logit; break;
        case P5WatchKind::Rnn: score = s_rnn; break;
        case P5WatchKind::Hybrid: {
            score = 0.0;
            for (std::size_t d = 0; d < kBaseKinds; ++d) {
                const double v = (base[d] - im.model.hyb_center[d]) /
                                 im.model.hyb_scale[d];
                score = std::max(score, std::max(0.0, v));
            }
            break;
        }
        case P5WatchKind::Random: score = rnd_unit * 10.0; break;
    }
    const std::int32_t q = p5_quantize_score(score);
    out.score = score;
    out.score_q = q;
    out.insufficient = false;
    const bool raw_hit = q > im.threshold_q;
    out.raw_hit = raw_hit;
    if (raw_hit) {
        ++im.consec_hits;
        im.consec_clean = 0;
        if (im.consec_hits >= im.consec_on) im.tripped = true;
    } else {
        im.consec_hits = 0;
        if (im.tripped) {
            ++im.consec_clean;
            if (im.consec_clean >= im.consec_off) im.tripped = false;
        }
    }
    out.consec_hits = im.consec_hits;
    out.consec_clean = im.consec_clean;
    out.trip = im.tripped;
    out.reason = raw_hit ? (im.tripped ? "TRIP" : "PENDING")
                         : (im.tripped ? "LATCH" : "OK");
    return out;
}

void p5_simulate_latch(const std::int32_t* score_q, std::size_t n,
                       std::int32_t threshold_q, std::size_t consec_on,
                       std::size_t consec_off, std::uint64_t& lo,
                       std::uint64_t& hi) noexcept {
    lo = 0;
    hi = 0;
    bool trip = false;
    std::size_t hits = 0;
    std::size_t clean = 0;
    for (std::size_t t = 0; t < n; ++t) {
        const bool raw = score_q[t] > threshold_q;
        if (raw) {
            ++hits;
            clean = 0;
            if (hits >= consec_on) trip = true;
        } else {
            hits = 0;
            if (trip) {
                ++clean;
                if (clean >= consec_off) trip = false;
            }
        }
        if (trip) {
            if (t < 64u) lo |= (1ULL << t);
            else if (t < 96u) hi |= (1ULL << (t - 64u));
        }
    }
}

std::int32_t p5_calibrate_threshold(std::vector<std::int32_t> values,
                                    double alpha) {
    if (values.empty()) return 0;
    std::sort(values.begin(), values.end());
    if (!std::isfinite(alpha) || alpha <= 0.0) return values.back();
    if (alpha >= 1.0) return values.front();
    const std::size_t n = values.size();
    const std::size_t m = static_cast<std::size_t>(
        std::floor(alpha * static_cast<double>(n)));
    const std::size_t idx = (m >= n) ? 0u : (n - 1u - m);
    return values[idx];
}

/* --------------------------- telemetry seam ------------------------------ */
bool p5_read_proc_telemetry(P5TelemetrySample& out) noexcept {
    out = P5TelemetrySample{};
    std::string line;
    if (read_file_first("/proc/loadavg", line)) {
        char* end = nullptr;
        const double v = std::strtod(line.c_str(), &end);
        if (end != line.c_str() && std::isfinite(v)) {
            out.load1 = v;
            out.load_ok = true;
        }
    }
    std::ifstream f("/proc/stat");
    std::string l;
    while (f && std::getline(f, l)) {
        if (l.rfind("cpu ", 0) == 0) {
            unsigned long long v[8]{};
            const int n = std::sscanf(l.c_str() + 4,
                "%llu %llu %llu %llu %llu %llu %llu %llu",
                &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            if (n >= 4) {
                const unsigned long long idle = v[3] + (n > 4 ? v[4] : 0);
                unsigned long long total = 0;
                for (int i = 0; i < (n < 8 ? n : 8); ++i) total += v[i];
                static thread_local bool have_prev = false;
                static thread_local unsigned long long prev_total = 0;
                static thread_local unsigned long long prev_idle = 0;
                double busy = 0.0;
                if (have_prev && total > prev_total) {
                    const double dt = static_cast<double>(total - prev_total);
                    const double di = static_cast<double>(idle - prev_idle);
                    busy = std::max(0.0, std::min(1.0, 1.0 - di / dt));
                } else if (total > 0) {
                    busy = std::max(0.0, std::min(1.0,
                        1.0 - static_cast<double>(idle) /
                              static_cast<double>(total)));
                }
                prev_total = total;
                prev_idle = idle;
                have_prev = true;
                out.busy_frac = busy;
                out.stat_ok = true;
            }
            break;
        }
    }
    if (!out.load_ok && !out.stat_ok) {
        out.nodata = "NODATA:proc-unavailable";
        return false;
    }
    out.nodata = "OK";
    return true;
}

void P5TelemetryNormalizer::push(const P5TelemetrySample& s,
                                 double* state2) const noexcept {
    if (!state2) return;
    const double lx = s.load_ok
        ? (s.load1 - load_center) / (load_scale > 1e-9 ? load_scale : 1.0)
        : 0.0;
    const double bx = s.stat_ok
        ? (s.busy_frac - busy_center) /
              (busy_scale > 1e-9 ? busy_scale : 1.0)
        : 0.0;
    state2[0] = lx;
    state2[1] = bx;
}

P5HostMonitor::P5HostMonitor(const P5WatchModel& model,
                             std::int32_t threshold_q,
                             const P5TelemetryNormalizer& norm) noexcept
    : wd_(model, threshold_q, 2, 8), norm_(norm), enabled_(false),
      valid_(wd_.config_valid()) {}

void P5HostMonitor::set_enabled(bool enabled) noexcept { enabled_ = enabled; }
bool P5HostMonitor::enabled() const noexcept { return enabled_; }
bool P5HostMonitor::config_valid() const noexcept {
    return valid_ && wd_.config_valid();
}

P5WatchVerdict P5HostMonitor::poll() noexcept {
    P5WatchVerdict v;
    v.threshold_q = wd_.threshold_q();
    if (!enabled_) {
        v.reason = "NODATA:monitor-disabled";
        v.insufficient = true;
        v.score_q = kP5ScoreSentinel;
        return v;
    }
    P5TelemetrySample s;
    if (!p5_read_proc_telemetry(s)) {
        v.reason = s.nodata;
        v.insufficient = true;
        v.score_q = kP5ScoreSentinel;
        return v;
    }
    double st[2];
    norm_.push(s, st);
    return wd_.push_pair(st[0], st[1]);
}

} // namespace cyber::frontier::p2m5
