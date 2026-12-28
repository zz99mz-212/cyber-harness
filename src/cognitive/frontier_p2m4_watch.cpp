// P2-M4 generalized watchdog policies + read-only host telemetry seam.
// Classical CPU arithmetic only; new unowned R&D module; no production wiring.

#include "cyber/frontier_p2m4_math_quant.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <limits>
#include <new>
#include <optional>
#include <string>

namespace cyber::frontier::p2m4 {

using cyber::frontier::p2m3::M3WatchConfig;
using cyber::frontier::p2m3::M3Watchdog;
using cyber::frontier::p2m3::M3WatchVerdict;

namespace {

M3WatchConfig make_raw_config(const M3WatchConfig& src,
                              std::size_t window,
                              std::size_t short_window) noexcept {
    M3WatchConfig c = src;
    c.kind = cyber::frontier::p2m3::M3WatchKind::FusionConservative;
    c.window = window;
    c.short_window = short_window;
    /* Bypass M3 latch so P4 owns hysteresis cleanly. */
    c.consec_on = 1;
    c.consec_off = 1;
    return c;
}

bool m3_cfg_ok(const M3WatchConfig& c) noexcept {
    M3Watchdog probe(c);
    return probe.config_valid();
}

bool p4_cfg_valid(const P4WatchConfig& c) noexcept {
    if (c.consec_on < 1 || c.consec_on > 64) return false;
    if (c.consec_off < 1 || c.consec_off > 64) return false;
    if (c.off_short < 1 || c.off_short > 64) return false;
    if (c.off_long < 1 || c.off_long > 64) return false;
    if (c.off_short > c.off_long) return false;
    if (!m3_cfg_ok(make_raw_config(c.primary, c.primary.window,
                                   c.primary.short_window)))
        return false;
    auto aux_ok = [&](std::size_t w, std::size_t s) {
        if (w < 6 || w > cyber::frontier::p2m3::kM3WatchMaxWindow ||
            w % 2 != 0 || s < 6 || s >= w || s % 2 != 0)
            return false;
        return m3_cfg_ok(make_raw_config(c.primary, w, s));
    };
    switch (c.policy) {
        case P4WatchKind::FixedLatch:
        case P4WatchKind::AdaptiveClear:
            return true;
        case P4WatchKind::DualAnd:
        case P4WatchKind::DualOr:
            return aux_ok(c.aux_window, c.aux_short);
        case P4WatchKind::MultiVote2:
            return aux_ok(c.aux_window, c.aux_short) &&
                   aux_ok(c.aux2_window, c.aux2_short);
    }
    return false;
}

bool read_file_first(const char* path, std::string& out) noexcept {
    std::ifstream f(path);
    if (!f) return false;
    std::string line;
    if (!std::getline(f, line)) return false;
    out = line;
    return true;
}

} // namespace

const char* p4_watch_kind_name(P4WatchKind kind) noexcept {
    switch (kind) {
        case P4WatchKind::FixedLatch: return "explicit_p4_fixed_latch";
        case P4WatchKind::DualAnd: return "explicit_p4_dual_and";
        case P4WatchKind::DualOr: return "explicit_p4_dual_or";
        case P4WatchKind::MultiVote2: return "explicit_p4_multivote2";
        case P4WatchKind::AdaptiveClear: return "explicit_p4_adaptive_clear";
    }
    return "unknown";
}

struct P4Watchdog::Impl {
    P4WatchConfig cfg{};
    bool valid{false};
    std::optional<M3Watchdog> primary;
    std::optional<M3Watchdog> aux1;
    std::optional<M3Watchdog> aux2;
    std::size_t count{0};
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};
    bool trip{false};
};

P4Watchdog::P4Watchdog(const P4WatchConfig& cfg) noexcept : impl_(nullptr) {
    impl_ = new Impl();
    if (!impl_) return;
    Impl& im = *impl_;
    im.cfg = cfg;
    im.valid = p4_cfg_valid(cfg);
    if (im.valid) {
        im.primary.emplace(make_raw_config(cfg.primary,
                                           cfg.primary.window,
                                           cfg.primary.short_window));
        if (cfg.policy == P4WatchKind::DualAnd ||
            cfg.policy == P4WatchKind::DualOr ||
            cfg.policy == P4WatchKind::MultiVote2) {
            im.aux1.emplace(make_raw_config(cfg.primary, cfg.aux_window,
                                            cfg.aux_short));
        }
        if (cfg.policy == P4WatchKind::MultiVote2) {
            im.aux2.emplace(make_raw_config(cfg.primary, cfg.aux2_window,
                                            cfg.aux2_short));
        }
    }
}

P4Watchdog::~P4Watchdog() { delete impl_; }

P4Watchdog::P4Watchdog(P4Watchdog&& o) noexcept
    : impl_(o.impl_) { o.impl_ = nullptr; }

P4Watchdog& P4Watchdog::operator=(P4Watchdog&& o) noexcept {
    if (this != &o) {
        delete impl_;
        impl_ = o.impl_;
        o.impl_ = nullptr;
    }
    return *this;
}

void P4Watchdog::reset() noexcept {
    if (!impl_) return;
    Impl& im = *impl_;
    if (im.primary) im.primary->reset();
    if (im.aux1) im.aux1->reset();
    if (im.aux2) im.aux2->reset();
    im.count = 0;
    im.consec_hits = 0;
    im.consec_clean = 0;
    im.trip = false;
}

bool P4Watchdog::config_valid() const noexcept {
    return impl_ != nullptr && impl_->valid;
}

std::size_t P4Watchdog::sample_count() const noexcept {
    return impl_ ? impl_->count : 0;
}

P4WatchVerdict P4Watchdog::push(const double* state, std::size_t dim) noexcept {
    P4WatchVerdict out;
    out.config_rejected = true;
    if (!impl_ || !impl_->valid) {
        out.invalid = true;
        out.reason = "NODATA:invalid-config";
        return out;
    }
    Impl& im = *impl_;
    if (state == nullptr || dim != 2) {
        out.invalid = true;
        out.config_rejected = false;
        out.reason = "NODATA:dim-mismatch";
        return out;
    }
    for (std::size_t j = 0; j < dim; ++j) {
        if (!std::isfinite(state[j])) {
            out.nan_rejected = true;
            out.config_rejected = false;
            out.reason = "NODATA:non-finite";
            return out;
        }
    }
    ++im.count;
    const M3WatchVerdict pv = im.primary->push(state, dim);
    out.config_rejected = false;
    if (pv.invalid) {
        out.invalid = true;
        out.reason = "NODATA:inner-invalid";
        return out;
    }
    if (pv.insufficient || im.count < im.cfg.primary.window) {
        out.insufficient = true;
        out.trip = im.trip;
        out.reason = "NODATA:watch-warmup";
        return out;
    }
    bool raw = pv.raw_hit;
    if (im.cfg.policy == P4WatchKind::DualAnd ||
        im.cfg.policy == P4WatchKind::DualOr) {
        const M3WatchVerdict av = im.aux1->push(state, dim);
        if (av.insufficient || im.count < im.cfg.aux_window) {
            out.insufficient = true;
            out.trip = im.trip;
            out.reason = "NODATA:watch-warmup-aux";
            return out;
        }
        if (im.cfg.policy == P4WatchKind::DualAnd)
            raw = pv.raw_hit && av.raw_hit;
        else
            raw = pv.raw_hit || av.raw_hit;
    } else if (im.cfg.policy == P4WatchKind::MultiVote2) {
        const M3WatchVerdict av = im.aux1->push(state, dim);
        const M3WatchVerdict bv = im.aux2->push(state, dim);
        if (av.insufficient || bv.insufficient ||
            im.count < im.cfg.aux2_window) {
            out.insufficient = true;
            out.trip = im.trip;
            out.reason = "NODATA:watch-warmup-aux2";
            return out;
        }
        const int votes = (pv.raw_hit ? 1 : 0) + (av.raw_hit ? 1 : 0) +
                          (bv.raw_hit ? 1 : 0);
        raw = votes >= 2;
    }

    out.raw_hit = raw;
    out.flip_rate = pv.flip_rate;
    out.slope = pv.slope;
    out.growth_ratio = pv.growth_ratio;
    out.concentration = pv.concentration;
    out.entropy = pv.entropy;
    out.norm_r2 = pv.norm_r2;
    out.score = pv.score;

    if (raw) {
        ++im.consec_hits;
        im.consec_clean = 0;
        if (im.consec_hits >= im.cfg.consec_on) im.trip = true;
    } else {
        im.consec_hits = 0;
        if (im.trip) {
            ++im.consec_clean;
            if (im.cfg.policy == P4WatchKind::AdaptiveClear) {
                const bool quiet = pv.score <= 1e-12;
                if ((quiet && im.consec_clean >= im.cfg.off_short) ||
                    im.consec_clean >= im.cfg.off_long)
                    im.trip = false;
            } else if (im.consec_clean >= im.cfg.consec_off) {
                im.trip = false;
            }
        }
    }
    out.consec_hits = im.consec_hits;
    out.consec_clean = im.consec_clean;
    out.trip = im.trip;
    out.insufficient = false;
    if (raw) {
        out.reason = im.trip ? (im.cfg.policy == P4WatchKind::AdaptiveClear
                                    ? "TRIP:adaptive-clear"
                                    : "TRIP:raw-policy")
                             : "TRIP:pending-consec";
    } else {
        out.reason = im.trip ? "LATCH:clearing" : "OK:benign";
    }
    return out;
}

P4WatchVerdict P4Watchdog::push_pair(double x0, double x1) noexcept {
    const double s[2] = {x0, x1};
    return push(s, 2);
}

/* --------------------------- telemetry seam ------------------------------- */
bool p4_read_proc_telemetry(P4TelemetrySample& out) noexcept {
    out = P4TelemetrySample{};
    std::string line;
    if (read_file_first("/proc/loadavg", line)) {
        char* end = nullptr;
        const double v = std::strtod(line.c_str(), &end);
        if (end != line.c_str() && std::isfinite(v)) {
            out.load1 = v;
            out.load_ok = true;
        }
    }
    if (read_file_first("/proc/stat", line)) {
        /* Find the aggregate cpu line and compute busy fraction from the
         * delta vs the previous thread-local snapshot. */
        std::ifstream f("/proc/stat");
        std::string l;
        while (std::getline(f, l)) {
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
                    out.idle_frac = 1.0 - busy;
                    out.stat_ok = true;
                }
                break;
            }
        }
    }
    double freq_sum = 0.0;
    int freq_n = 0;
    if (DIR* d = opendir("/sys/devices/system/cpu")) {
        while (struct dirent* e = readdir(d)) {
            if (std::strncmp(e->d_name, "cpu", 3) != 0) continue;
            const bool digit = e->d_name[3] >= '0' && e->d_name[3] <= '9';
            if (!digit) continue;
            std::string p = std::string("/sys/devices/system/cpu/") +
                            e->d_name +
                            "/cpufreq/scaling_cur_freq";
            std::string v;
            if (read_file_first(p.c_str(), v)) {
                const double khz = std::strtod(v.c_str(), nullptr);
                if (khz > 0.0) { freq_sum += khz / 1000.0; ++freq_n; }
            }
        }
        closedir(d);
    }
    if (freq_n > 0) {
        out.freq_mhz = freq_sum / static_cast<double>(freq_n);
        out.freq_ok = true;
    }
    double tsum = 0.0;
    int tn = 0;
    if (DIR* d = opendir("/sys/class/thermal")) {
        while (struct dirent* e = readdir(d)) {
            if (std::strncmp(e->d_name, "thermal_zone", 12) != 0) continue;
            std::string p = std::string("/sys/class/thermal/") +
                            e->d_name + "/temp";
            std::string v;
            if (read_file_first(p.c_str(), v)) {
                const double c = std::strtod(v.c_str(), nullptr) / 1000.0;
                if (std::isfinite(c)) { tsum += c; ++tn; }
            }
        }
        closedir(d);
    }
    if (tn > 0) {
        out.thermal_c = tsum / static_cast<double>(tn);
        out.thermal_ok = true;
    }
    if (!out.load_ok && !out.stat_ok) {
        out.nodata = "NODATA:proc-unavailable";
        return false;
    }
    if (!out.thermal_ok) out.nodata = "NODATA:no-thermal";
    else out.nodata = "OK";
    return true;
}

void P4TelemetryNormalizer::push(const P4TelemetrySample& s,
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

P4HostMonitor::P4HostMonitor(const P4WatchConfig& cfg,
                             const P4TelemetryNormalizer& norm) noexcept
    : wd_(cfg), norm_(norm), enabled_(false),
      valid_(p4_cfg_valid(cfg)) {}

void P4HostMonitor::set_enabled(bool enabled) noexcept { enabled_ = enabled; }
bool P4HostMonitor::enabled() const noexcept { return enabled_; }
bool P4HostMonitor::config_valid() const noexcept {
    return valid_ && wd_.config_valid();
}

P4WatchVerdict P4HostMonitor::poll() noexcept {
    P4WatchVerdict v;
    if (!enabled_) {
        v.reason = "NODATA:monitor-disabled";
        v.insufficient = true;
        return v;
    }
    P4TelemetrySample s;
    if (!p4_read_proc_telemetry(s)) {
        v.reason = s.nodata;
        v.insufficient = true;
        return v;
    }
    double st[2];
    norm_.push(s, st);
    return wd_.push(st, 2);
}

} // namespace cyber::frontier::p2m4
