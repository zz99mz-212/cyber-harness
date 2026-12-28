#pragma once

// -----------------------------------------------------------------------------
// homeostatic_router_seam.hpp - opt-in, default-OFF, fail-closed homeostatic
// route policy seam for the cyber-harness ModelRouter.
//
// This is a new owned P2-H4 module. It is header-only so the production build
// needs no Make/CMake registration change. ModelRouter::choose() consults
// cyber::router::homeostatic::route_from_env() and is byte-identical to the
// pre-existing path while CYBER_HOMEOSTATIC_ROUTER is unset/off (the cut-wire).
//
// Enabled behavior:
//   * reads a declarative profile TSV from CYBER_HOMEOSTATIC_ROUTER_CONFIG
//     (lines: provider|model|tier|ctx|weights_bytes|load_ms|tps|quality|f0,f1,f2,f3);
//     missing/invalid config fails closed with a typed NODATA/RED reason;
//   * reads host telemetry from /proc and /sys/class/hwmon (callers/tests may
//     inject telemetry through apply_homeostatic_seam());
//   * hard thermal/load/memory denial refuses with typed reason and no model;
//   * load/memory pressure applies safety fallback to the smallest feasible
//     matching model (never fallback on hard denial);
//   * otherwise selects the ranked candidate with best family-prior utility
//     adjusted by latency/size cost, restricted to candidates already surviving
//     the ModelRouter capability/privacy/rights gates;
//   * returns a canonical SHA-256 decision receipt; pure injected policy is
//     deterministic (no wall-clock reads, RNG, threads or mutation).
//
// No quantum/physical speedup claim. No live-model accuracy claim.
// -----------------------------------------------------------------------------

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace cyber::router::homeostatic {

inline constexpr uint32_t kSeamVersion = 1u;
inline constexpr uint32_t kSeamMaxProfiles = 16u;

struct HomeostaticProfile {
    std::string provider;
    std::string model;
    int tier = 0;
    uint32_t context_length = 4096u;
    uint64_t weights_bytes = 1u;
    double load_ms = 0.0;
    double tokens_per_sec = 10.0;
    double quality = 0.5;
    double family_quality[4] = {0.5, 0.5, 0.5, 0.5};
    // Optional P2-H5 observable-feature quality model for this profile
    // (configured by an @model line; absent => family prior used unchanged).
    bool has_feature_model = false;
    double feature_bias = 0.0;
    double feature_weights[16] = {0};
};

struct HomeostaticRequest {
    std::string task_class;
    uint64_t context_tokens = 0;
    uint32_t output_tokens = 4u;
    int32_t family_hint = -1; // -1 => infer from task_class
    // P2-H5 optional trusted observable prompt-feature vector (e.g. length /
    // format / digit / operator / cue statistics computed by the caller from
    // the prompt; never from untrusted_payload). Only consulted when enabled
    // profiles carry an @model feature-quality model.
    uint32_t feature_count = 0;
    double features[16] = {0};
    // Optional caller-maintained dwell/switch state and remaining time budget.
    int32_t previous_model_index = -1;
    uint32_t requests_since_switch = 0;
    uint32_t switches_in_window = 0;
    double remaining_budget_ms = -1.0; // < 0 => no budget gate
};

struct HomeostaticTelemetry {
    bool load_valid = false;
    double loadavg_1m = 0.0;
    uint32_t ncpu = 1u;
    bool mem_valid = false;
    uint64_t mem_total_bytes = 0;
    uint64_t mem_available_bytes = 0;
    bool cpu_temp_valid = false;
    double cpu_temp_c = 0.0;
    bool gpu_temp_valid = false;
    double gpu_temp_c = 0.0;
};

struct HomeostaticSeamConfig {
    bool enabled = false;
    bool require_telemetry = true;
    bool fail_closed = true;
    double deny_cpu_temp_c = 90.0;
    double deny_gpu_temp_c = 92.0;
    double soft_cpu_temp_c = 82.0;
    double soft_gpu_temp_c = 82.0;
    double max_load_per_core = 2.45;
    double deny_load_per_core = 4.0;
    uint64_t min_mem_available_bytes = 512ULL * 1024ULL * 1024ULL;
    uint64_t mem_headroom_bytes = 256ULL * 1024ULL * 1024ULL;
    bool fallback_on_load_pressure = true;
    bool fallback_on_memory_pressure = true;
    double cost_time_weight = 0.04;
    double cost_size_weight = 0.75;
    double thermal_cost_weight = 0.50;
    // P2-H5 enhanced safe-minimum feature policy (only enabled by @policy or
    // @model config lines; legacy 9-col configs keep the original utility path).
    bool feature_policy_enabled = false;
    double quality_margin = 0.0;
    uint32_t min_dwell_requests = 0;
    uint32_t max_switches_per_window = 0;
    uint32_t switch_window_requests = 0;
    double budget_margin = 1.0;
    std::vector<HomeostaticProfile> profiles;
};

struct HomeostaticCandidate {
    std::string provider;
    std::string model;
    double score = 0.0;
    std::string reason;
};

struct HomeostaticSeamResult {
    bool applied = false; // false => env disabled / identity pass-through
    bool ok = false;
    bool refused = false;
    bool fallback = false;
    bool thermal_pressure = false;
    bool load_pressure = false;
    bool memory_pressure = false;
    int selected_index = -1;
    std::string selected_provider;
    std::string selected_model;
    std::string admission = "pass-through";
    std::string reason = "OK:seam-disabled";
    double utility = 0.0;
    double predicted_latency_ms = 0.0;
    double load_per_core = 0.0;
    double selected_predicted_quality = -1.0;
    bool dwell_gated = false;
    bool budget_gated = false;
    std::string receipt_sha256;
};

namespace detail {

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline std::string sha256_hex(const std::string& text) {
    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    std::vector<uint8_t> msg(text.begin(), text.end());
    const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0u);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffu));
    uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    for (std::size_t off = 0; off < msg.size(); off += 64u) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            const std::size_t p = off + static_cast<std::size_t>(i) * 4u;
            w[i] = (static_cast<uint32_t>(msg[p]) << 24) |
                   (static_cast<uint32_t>(msg[p + 1]) << 16) |
                   (static_cast<uint32_t>(msg[p + 2]) << 8) |
                   static_cast<uint32_t>(msg[p + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 8; ++i) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            out.push_back(hex[(h[i] >> shift) & 0xfu]);
        }
    }
    return out;
}

inline double sigmoid01(double x) {
    if (x >= 0.0) { const double e = std::exp(-x); return 1.0 / (1.0 + e); }
    const double e = std::exp(x); return e / (1.0 + e);
}

inline std::string lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c));
    return out;
}

inline std::string trim(std::string s) {
    std::size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    std::size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

inline bool starts_with(std::string_view s, std::string_view p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

inline int32_t infer_family(const HomeostaticRequest& req) {
    if (req.family_hint >= 0 && req.family_hint <= 3) return req.family_hint;
    const std::string t = lower_ascii(req.task_class);
    if (starts_with(t, "arith") || starts_with(t, "math") || starts_with(t, "calc") ||
        starts_with(t, "count") || starts_with(t, "equat")) return 1;
    if (starts_with(t, "instr") || starts_with(t, "follow") || starts_with(t, "format") ||
        starts_with(t, "classify") || starts_with(t, "extract") || starts_with(t, "summar")) return 2;
    if (starts_with(t, "story") || starts_with(t, "creative") || starts_with(t, "narr") ||
        starts_with(t, "write")) return 3;
    return 0;
}

inline bool parse_profile_line(const std::string& line, HomeostaticProfile& p) {
    std::vector<std::string> cols;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = line.find('|', start);
        if (pos == std::string::npos) { cols.push_back(trim(line.substr(start))); break; }
        cols.push_back(trim(line.substr(start, pos - start)));
        start = pos + 1;
    }
    if (cols.size() != 9) return false;
    if (cols[0].empty() || cols[1].empty()) return false;
    p.provider = cols[0];
    p.model = cols[1];
    try {
        p.tier = std::stoi(cols[2]);
        const unsigned long long ctx = std::stoull(cols[3]);
        const unsigned long long wb = std::stoull(cols[4]);
        p.load_ms = std::stod(cols[5]);
        p.tokens_per_sec = std::stod(cols[6]);
        p.quality = std::stod(cols[7]);
        if (ctx == 0 || ctx > 0xffffffffULL || wb == 0) return false;
        p.context_length = static_cast<uint32_t>(ctx);
        p.weights_bytes = static_cast<uint64_t>(wb);
    } catch (...) {
        return false;
    }
    if (!std::isfinite(p.load_ms) || p.load_ms < 0.0 || !std::isfinite(p.tokens_per_sec) ||
        p.tokens_per_sec <= 0.0 || !std::isfinite(p.quality) || p.quality < 0.0 ||
        p.quality > 1.0) return false;
    std::vector<std::string> fam;
    std::size_t fs = 0;
    while (true) {
        const std::size_t pos = cols[8].find(',', fs);
        if (pos == std::string::npos) { fam.push_back(trim(cols[8].substr(fs))); break; }
        fam.push_back(trim(cols[8].substr(fs, pos - fs)));
        fs = pos + 1;
    }
    if (fam.size() != 4) return false;
    try {
        for (int i = 0; i < 4; ++i) {
            p.family_quality[i] = std::stod(fam[static_cast<std::size_t>(i)]);
            if (!std::isfinite(p.family_quality[i]) || p.family_quality[i] < 0.0 ||
                p.family_quality[i] > 1.0) return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

inline bool parse_config_text(const std::string& text, HomeostaticSeamConfig& cfg,
                              std::string* err) {
    cfg.profiles.clear();
    cfg.feature_policy_enabled = false;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        if (t.rfind("@policy|", 0) == 0) {
            std::vector<std::string> cols;
            std::size_t start = 0;
            while (true) {
                const std::size_t pos = t.find('|', start);
                if (pos == std::string::npos) { cols.push_back(trim(t.substr(start))); break; }
                cols.push_back(trim(t.substr(start, pos - start)));
                start = pos + 1;
            }
            if (cols.size() != 6) {
                if (err) *err = "RED:homeostatic-policy-line-invalid";
                return false;
            }
            try {
                cfg.quality_margin = std::stod(cols[1]);
                cfg.min_dwell_requests = static_cast<uint32_t>(std::stoul(cols[2]));
                cfg.max_switches_per_window = static_cast<uint32_t>(std::stoul(cols[3]));
                cfg.switch_window_requests = static_cast<uint32_t>(std::stoul(cols[4]));
                cfg.budget_margin = std::stod(cols[5]);
            } catch (...) {
                if (err) *err = "RED:homeostatic-policy-line-invalid";
                return false;
            }
            if (!std::isfinite(cfg.quality_margin) || cfg.quality_margin < 0.0 ||
                cfg.quality_margin > 1.0 || !std::isfinite(cfg.budget_margin) ||
                cfg.budget_margin <= 0.0 ||
                (cfg.max_switches_per_window > 0 && cfg.switch_window_requests == 0)) {
                if (err) *err = "RED:homeostatic-policy-thresholds-invalid";
                return false;
            }
            cfg.feature_policy_enabled = true;
            continue;
        }
        if (t.rfind("@model|", 0) == 0) {
            std::vector<std::string> cols;
            std::size_t start = 0;
            while (true) {
                const std::size_t pos = t.find('|', start);
                if (pos == std::string::npos) { cols.push_back(trim(t.substr(start))); break; }
                cols.push_back(trim(t.substr(start, pos - start)));
                start = pos + 1;
            }
            if ((cols.size() != 5 && cols.size() != 6) || cols[1].empty() || cols[2].empty()) {
                if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                return false;
            }
            HomeostaticProfile* target = nullptr;
            for (auto& p : cfg.profiles)
                if (p.provider == cols[1] && p.model == cols[2]) { target = &p; break; }
            if (!target) {
                if (err) *err = "RED:homeostatic-feature-model-unknown-profile";
                return false;
            }
            try {
                target->feature_bias = std::stod(cols[3]);
            } catch (...) {
                if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                return false;
            }
            if (!std::isfinite(target->feature_bias)) {
                if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                return false;
            }
            std::vector<std::string> ws;
            std::size_t fs = 0;
            while (true) {
                const std::size_t pos = cols[4].find(',', fs);
                if (pos == std::string::npos) { ws.push_back(trim(cols[4].substr(fs))); break; }
                ws.push_back(trim(cols[4].substr(fs, pos - fs)));
                fs = pos + 1;
            }
            if (ws.size() != 16) {
                if (err) *err = "RED:homeostatic-feature-model-weight-count";
                return false;
            }
            try {
                for (int i = 0; i < 16; ++i) {
                    target->feature_weights[i] = std::stod(ws[static_cast<std::size_t>(i)]);
                    if (!std::isfinite(target->feature_weights[i])) {
                        if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                        return false;
                    }
                }
            } catch (...) {
                if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                return false;
            }
            if (cols.size() == 6 && !cols[5].empty()) {
                try {
                    const double m = std::stod(cols[5]);
                    if (!std::isfinite(m) || m < 0.0 || m > 1.0) {
                        if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                        return false;
                    }
                    cfg.quality_margin = m;
                } catch (...) {
                    if (err) *err = "RED:homeostatic-feature-model-line-invalid";
                    return false;
                }
            }
            target->has_feature_model = true;
            cfg.feature_policy_enabled = true;
            continue;
        }
        HomeostaticProfile p;
        if (!parse_profile_line(t, p)) {
            if (err) *err = "RED:homeostatic-config-invalid-profile-line";
            return false;
        }
        if (cfg.profiles.size() >= kSeamMaxProfiles) {
            if (err) *err = "RED:homeostatic-config-too-many-profiles";
            return false;
        }
        cfg.profiles.push_back(p);
    }
    if (cfg.profiles.empty()) {
        if (err) *err = "NODATA:homeostatic-config-empty";
        return false;
    }
    cfg.enabled = true;
    return true;
}

inline bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream f(path);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

inline bool read_double_file(const std::string& path, double& out) {
    std::string s;
    if (!read_text_file(path, s)) return false;
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == s.c_str() || !std::isfinite(v)) return false;
    out = v;
    return true;
}

inline std::string find_hwmon_dir(const std::string& root, const std::string& target) {
    for (int i = 0; i < 32; ++i) {
        const std::string dir = root + "/hwmon" + std::to_string(i);
        std::string name;
        if (!read_text_file(dir + "/name", name)) continue;
        if (trim(name) == target) return dir;
    }
    return std::string();
}

inline HomeostaticTelemetry read_live_telemetry() {
    HomeostaticTelemetry t;
    t.ncpu = 1u;
    std::string la;
    if (read_text_file("/proc/loadavg", la)) {
        std::istringstream ss(la);
        if (ss >> t.loadavg_1m) t.load_valid = true;
    }
    const long online = sysconf(_SC_NPROCESSORS_ONLN);
    if (online > 0) t.ncpu = static_cast<uint32_t>(online);
    std::ifstream mf("/proc/meminfo");
    std::string line;
    uint64_t tot = 0, avail = 0;
    while (std::getline(mf, line)) {
        if (line.rfind("MemTotal:", 0) == 0) tot = std::strtoull(line.c_str() + 9, nullptr, 10);
        else if (line.rfind("MemAvailable:", 0) == 0) avail = std::strtoull(line.c_str() + 13, nullptr, 10);
    }
    if (tot > 0 && avail > 0) {
        t.mem_valid = true;
        t.mem_total_bytes = tot * 1024ULL;
        t.mem_available_bytes = avail * 1024ULL;
    }
    double v = 0.0;
    const std::string cpu = find_hwmon_dir("/sys/class/hwmon", "k10temp");
    if (!cpu.empty() && read_double_file(cpu + "/temp1_input", v)) {
        t.cpu_temp_valid = true;
        t.cpu_temp_c = v / 1000.0;
    }
    const std::string gpu = find_hwmon_dir("/sys/class/hwmon", "amdgpu");
    if (!gpu.empty() && read_double_file(gpu + "/temp1_input", v)) {
        t.gpu_temp_valid = true;
        t.gpu_temp_c = v / 1000.0;
    }
    return t;
}

inline std::string canonical_decision_text(const HomeostaticRequest& req,
                                           const std::vector<HomeostaticCandidate>& cands,
                                           const HomeostaticTelemetry& tel,
                                           const HomeostaticSeamConfig& cfg,
                                           const HomeostaticSeamResult& res) {
    std::ostringstream ss;
    ss << "seam=" << kSeamVersion << ";task=" << req.task_class << ";ctx=" << req.context_tokens
       << ";out=" << req.output_tokens << ";family=" << infer_family(req)
       << ";load_valid=" << (tel.load_valid ? 1 : 0) << ";load=" << tel.loadavg_1m
       << ";ncpu=" << tel.ncpu << ";mem_valid=" << (tel.mem_valid ? 1 : 0)
       << ";mem_avail=" << tel.mem_available_bytes << ";cpu_tv=" << (tel.cpu_temp_valid ? 1 : 0)
       << ";cpu_t=" << tel.cpu_temp_c << ";gpu_tv=" << (tel.gpu_temp_valid ? 1 : 0)
       << ";gpu_t=" << tel.gpu_temp_c << ";profiles=" << cfg.profiles.size()
       << ";cands=" << cands.size();
    for (const auto& c : cands) ss << ";" << c.provider << "/" << c.model;
    ss << ";ok=" << (res.ok ? 1 : 0) << ";refused=" << (res.refused ? 1 : 0)
       << ";admission=" << res.admission << ";reason=" << res.reason
       << ";idx=" << res.selected_index << ";sel=" << res.selected_provider << "/"
       << res.selected_model << ";u=" << res.utility << ";lat=" << res.predicted_latency_ms
       << ";q=" << res.selected_predicted_quality
       << ";fc=" << req.feature_count;
    for (uint32_t i = 0; i < req.feature_count && i < 16u; ++i) ss << "," << req.features[i];
    ss << ";qm=" << cfg.quality_margin << ";dg=" << (res.dwell_gated ? 1 : 0)
       << ";bg=" << (res.budget_gated ? 1 : 0)
       << ";pm=" << req.previous_model_index << ";rss=" << req.requests_since_switch
       << ";sww=" << req.switches_in_window << ";bud=" << req.remaining_budget_ms;
    return ss.str();
}

} // namespace detail

inline bool config_valid(const HomeostaticSeamConfig& cfg, std::string* err = nullptr) {
    if (!cfg.enabled) {
        if (err) *err = "NODATA:homeostatic-seam-disabled";
        return false;
    }
    if (!cfg.fail_closed) {
        if (err) *err = "RED:homeostatic-fail-closed-required";
        return false;
    }
    if (cfg.profiles.empty() || cfg.profiles.size() > kSeamMaxProfiles) {
        if (err) *err = "RED:homeostatic-invalid-profile-count";
        return false;
    }
    if (!std::isfinite(cfg.deny_cpu_temp_c) || !std::isfinite(cfg.deny_gpu_temp_c) ||
        cfg.deny_cpu_temp_c <= cfg.soft_cpu_temp_c || cfg.deny_load_per_core <= 0.0 ||
        cfg.max_load_per_core <= 0.0 || cfg.max_load_per_core > cfg.deny_load_per_core) {
        if (err) *err = "RED:homeostatic-invalid-thresholds";
        return false;
    }
    if (!std::isfinite(cfg.quality_margin) || cfg.quality_margin < 0.0 ||
        cfg.quality_margin > 1.0 || !std::isfinite(cfg.budget_margin) ||
        cfg.budget_margin <= 0.0 ||
        (cfg.max_switches_per_window > 0 && cfg.switch_window_requests == 0)) {
        if (err) *err = "RED:homeostatic-invalid-policy-thresholds";
        return false;
    }
    for (const auto& p : cfg.profiles) {
        if (p.provider.empty() || p.model.empty() || p.weights_bytes == 0 ||
            p.context_length == 0 || !(p.tokens_per_sec > 0.0)) {
            if (err) *err = "RED:homeostatic-invalid-profile";
            return false;
        }
    }
    return true;
}

inline HomeostaticSeamResult refuse(const HomeostaticRequest& req,
                                    const std::vector<HomeostaticCandidate>& cands,
                                    const HomeostaticTelemetry& tel,
                                    const HomeostaticSeamConfig& cfg,
                                    const std::string& reason,
                                    const std::string& admission,
                                    bool thermal_pressure = false,
                                    bool load_pressure = false,
                                    bool memory_pressure = false) {
    HomeostaticSeamResult r;
    r.applied = true;
    r.ok = false;
    r.refused = true;
    r.admission = admission;
    r.reason = reason;
    r.thermal_pressure = thermal_pressure;
    r.load_pressure = load_pressure;
    r.memory_pressure = memory_pressure;
    if (tel.mem_valid && tel.ncpu > 0) r.load_per_core = tel.loadavg_1m / static_cast<double>(tel.ncpu);
    r.receipt_sha256 = detail::sha256_hex(detail::canonical_decision_text(req, cands, tel, cfg, r));
    return r;
}

inline HomeostaticSeamResult apply_homeostatic_seam(const HomeostaticRequest& req,
                                                    const std::vector<HomeostaticCandidate>& cands,
                                                    const HomeostaticTelemetry& tel,
                                                    const HomeostaticSeamConfig& cfg) {
    std::string err;
    if (!config_valid(cfg, &err)) {
        HomeostaticSeamResult r;
        r.applied = true;
        r.refused = true;
        r.admission = "refused-policy";
        r.reason = err.empty() ? "RED:homeostatic-invalid-config" : err;
        r.receipt_sha256 = detail::sha256_hex(detail::canonical_decision_text(req, cands, tel, cfg, r));
        return r;
    }
    if (cfg.require_telemetry) {
        if (!tel.mem_valid) return refuse(req, cands, tel, cfg, "NODATA:telemetry-missing-memory", "refused-telemetry");
        if (!tel.cpu_temp_valid && !tel.gpu_temp_valid)
            return refuse(req, cands, tel, cfg, "NODATA:telemetry-missing-temperature", "refused-telemetry");
        if (!tel.load_valid || tel.ncpu == 0)
            return refuse(req, cands, tel, cfg, "NODATA:telemetry-missing-load", "refused-telemetry");
    }
    const double load_per_core = tel.load_valid ? tel.loadavg_1m / static_cast<double>(std::max<uint32_t>(1u, tel.ncpu)) : 0.0;
    if (tel.cpu_temp_valid && tel.cpu_temp_c >= cfg.deny_cpu_temp_c)
        return refuse(req, cands, tel, cfg, "RED:thermal-trip", "thermal-denied", true, false, false);
    if (tel.gpu_temp_valid && tel.gpu_temp_c >= cfg.deny_gpu_temp_c)
        return refuse(req, cands, tel, cfg, "RED:thermal-trip", "thermal-denied", true, false, false);
    if (load_per_core >= cfg.deny_load_per_core)
        return refuse(req, cands, tel, cfg, "NODATA:load-denied", "refused-load", false, true, false);
    if (tel.mem_valid && tel.mem_available_bytes < cfg.min_mem_available_bytes)
        return refuse(req, cands, tel, cfg, "NODATA:memory-insufficient", "refused-memory", false, false, true);

    struct Eligible {
        int index; std::size_t profile; double utility; double latency_ms;
        uint64_t weights; double predicted_quality; bool feature_used;
    };
    std::vector<Eligible> elig;
    const int32_t family = detail::infer_family(req);
    uint64_t min_w = 0;
    for (std::size_t ci = 0; ci < cands.size(); ++ci) {
        for (std::size_t pi = 0; pi < cfg.profiles.size(); ++pi) {
            const auto& p = cfg.profiles[pi];
            if (p.provider != cands[ci].provider || p.model != cands[ci].model) continue;
            if (req.context_tokens > static_cast<uint64_t>(p.context_length)) continue;
            const double prior = p.family_quality[static_cast<std::size_t>(family)];
            const double prompt_ms = static_cast<double>(req.context_tokens) / (p.tokens_per_sec * 1.73) * 1000.0;
            const double decode_ms = static_cast<double>(req.output_tokens) / p.tokens_per_sec * 1000.0;
            const double latency_ms = p.load_ms + prompt_ms + decode_ms;
            if (min_w == 0 || p.weights_bytes < min_w) min_w = p.weights_bytes;
            double q = prior;
            bool used = false;
            if (p.has_feature_model && req.feature_count == 16u) {
                double z = p.feature_bias;
                for (int k = 0; k < 16; ++k) z += p.feature_weights[k] * req.features[k];
                q = detail::sigmoid01(z);
                used = true;
            }
            elig.push_back({static_cast<int>(ci), pi, prior, latency_ms, p.weights_bytes, q, used});
            break;
        }
    }
    if (elig.empty()) return refuse(req, cands, tel, cfg, "NODATA:homeostatic-no-matching-model", "refused-no-model");

    const bool load_pressure = (tel.load_valid && load_per_core > cfg.max_load_per_core);
    bool memory_pressure = false;
    for (const auto& e : elig) {
        const auto& p = cfg.profiles[e.profile];
        const uint64_t need = std::max<uint64_t>(p.weights_bytes, 0ULL) + cfg.mem_headroom_bytes;
        if (tel.mem_valid && tel.mem_available_bytes < need) { memory_pressure = true; break; }
    }
    const bool soft_thermal = (tel.cpu_temp_valid && tel.cpu_temp_c >= cfg.soft_cpu_temp_c) ||
                              (tel.gpu_temp_valid && tel.gpu_temp_c >= cfg.soft_gpu_temp_c);
    bool fallback = false;
    if (load_pressure || memory_pressure) {
        if ((load_pressure && !cfg.fallback_on_load_pressure) ||
            (memory_pressure && !cfg.fallback_on_memory_pressure) ||
            ((load_pressure || memory_pressure) && cfg.fail_closed && !cfg.fallback_on_load_pressure &&
             !cfg.fallback_on_memory_pressure)) {
            if (load_pressure && !cfg.fallback_on_load_pressure)
                return refuse(req, cands, tel, cfg, "NODATA:load-fallback-unavailable", "refused-load", false, true, memory_pressure);
            if (memory_pressure && !cfg.fallback_on_memory_pressure)
                return refuse(req, cands, tel, cfg, "NODATA:memory-fallback-unavailable", "refused-memory", false, load_pressure, true);
        }
        fallback = true;
    }

    double best_u = -1e30;
    int best = -1;
    double best_lat = 0.0;
    bool dwell_gated = false;
    bool budget_gated = false;
    if (cfg.feature_policy_enabled && !fallback) {
        // P2-H5 safe-minimum quality-margin selection over already-gated rows.
        double max_q = -1.0;
        for (const auto& e : elig) if (e.predicted_quality > max_q) max_q = e.predicted_quality;
        auto within_margin = [&](const Eligible& e) {
            return e.predicted_quality >= max_q - cfg.quality_margin - 1e-12;
        };
        // Dwell / rolling switch cap: if switching away is blocked and the
        // previous model is still eligible/within margin, stay on it.
        const bool want_switch_blocked = (req.previous_model_index >= 0 &&
            (cfg.min_dwell_requests > 0 || cfg.max_switches_per_window > 0));
        int prev_elig = -1;
        for (std::size_t k = 0; k < elig.size(); ++k)
            if (elig[k].index == req.previous_model_index) { prev_elig = static_cast<int>(k); break; }
        if (want_switch_blocked && prev_elig >= 0) {
            const bool dwell_block = (cfg.min_dwell_requests > 0 &&
                                      req.requests_since_switch < cfg.min_dwell_requests);
            const bool window_block = (cfg.max_switches_per_window > 0 &&
                                       req.switches_in_window >= cfg.max_switches_per_window);
            if ((dwell_block || window_block) && within_margin(elig[static_cast<std::size_t>(prev_elig)])) {
                // Only gate if safe-minimum would otherwise leave the resident.
                int cheapest = -1;
                for (std::size_t k = 0; k < elig.size(); ++k) {
                    if (!within_margin(elig[k])) continue;
                    if (cheapest < 0 ||
                        elig[k].weights < elig[static_cast<std::size_t>(cheapest)].weights ||
                        (elig[k].weights == elig[static_cast<std::size_t>(cheapest)].weights &&
                         elig[k].latency_ms < elig[static_cast<std::size_t>(cheapest)].latency_ms)) {
                        cheapest = static_cast<int>(k);
                    }
                }
                if (cheapest != prev_elig) {
                    dwell_gated = true;
                    best = prev_elig;
                    best_lat = elig[static_cast<std::size_t>(prev_elig)].latency_ms;
                }
            }
        }
        if (best < 0) {
            const double margin = cfg.budget_margin;
            auto fits_budget = [&](const Eligible& e) {
                if (req.remaining_budget_ms < 0.0) return true;
                return e.latency_ms * margin <= req.remaining_budget_ms;
            };
            int pick = -1;
            // Prefer cheapest within quality margin that fits budget.
            for (std::size_t k = 0; k < elig.size(); ++k) {
                if (!within_margin(elig[k]) || !fits_budget(elig[k])) continue;
                if (pick < 0 ||
                    elig[k].weights < elig[static_cast<std::size_t>(pick)].weights ||
                    (elig[k].weights == elig[static_cast<std::size_t>(pick)].weights &&
                     elig[k].latency_ms < elig[static_cast<std::size_t>(pick)].latency_ms)) {
                    pick = static_cast<int>(k);
                }
            }
            if (pick < 0 && req.remaining_budget_ms >= 0.0) {
                budget_gated = true;
                // Budget-aware fallback: cheapest eligible that fits budget.
                for (std::size_t k = 0; k < elig.size(); ++k) {
                    if (!fits_budget(elig[k])) continue;
                    if (pick < 0 ||
                        elig[k].weights < elig[static_cast<std::size_t>(pick)].weights ||
                        (elig[k].weights == elig[static_cast<std::size_t>(pick)].weights &&
                         elig[k].latency_ms < elig[static_cast<std::size_t>(pick)].latency_ms)) {
                        pick = static_cast<int>(k);
                    }
                }
            }
            if (pick < 0) {
                if (req.remaining_budget_ms >= 0.0) {
                    HomeostaticSeamResult r = refuse(req, cands, tel, cfg,
                        "NODATA:homeostatic-budget-exhausted", "refused-budget", false, false, false);
                    r.budget_gated = true;
                    r.receipt_sha256 = detail::sha256_hex(detail::canonical_decision_text(req, cands, tel, cfg, r));
                    return r;
                }
                // no budget constraint: pick cheapest within margin
                for (std::size_t k = 0; k < elig.size(); ++k) {
                    if (!within_margin(elig[k])) continue;
                    if (pick < 0 ||
                        elig[k].weights < elig[static_cast<std::size_t>(pick)].weights ||
                        (elig[k].weights == elig[static_cast<std::size_t>(pick)].weights &&
                         elig[k].latency_ms < elig[static_cast<std::size_t>(pick)].latency_ms)) {
                        pick = static_cast<int>(k);
                    }
                }
            }
            if (pick >= 0) {
                best = pick;
                best_lat = elig[static_cast<std::size_t>(pick)].latency_ms;
                const auto& e = elig[static_cast<std::size_t>(pick)];
                best_u = e.predicted_quality - cfg.cost_time_weight * (e.latency_ms / 1000.0);
            }
        }
    } else {
        for (const auto& e : elig) {
            if (fallback) {
                // Safety fallback: smallest feasible model, tie lower latency/name.
                if (best < 0 || e.weights < elig[static_cast<std::size_t>(best)].weights ||
                    (e.weights == elig[static_cast<std::size_t>(best)].weights && e.latency_ms < best_lat)) {
                    best = static_cast<int>(&e - elig.data());
                    best_lat = e.latency_ms;
                }
                continue;
            }
            const double size_cost = (min_w > 0) ? std::log2(static_cast<double>(e.weights) / static_cast<double>(min_w)) : 0.0;
            double u = e.utility - cfg.cost_time_weight * (e.latency_ms / 1000.0) - cfg.cost_size_weight * 0.01 * size_cost;
            if (soft_thermal) u -= cfg.thermal_cost_weight * 0.05 * (1.0 + size_cost);
            if (u > best_u + 1e-12) {
                best_u = u;
                best = static_cast<int>(&e - elig.data());
                best_lat = e.latency_ms;
            }
        }
    }
    if (best < 0) return refuse(req, cands, tel, cfg, "NODATA:homeostatic-no-feasible-model", "refused-no-model");
    const auto& pick = elig[static_cast<std::size_t>(best)];
    HomeostaticSeamResult r;
    r.applied = true;
    r.ok = true;
    r.fallback = fallback;
    r.thermal_pressure = soft_thermal;
    r.load_pressure = load_pressure;
    r.memory_pressure = memory_pressure;
    r.selected_index = pick.index;
    r.selected_provider = cands[static_cast<std::size_t>(pick.index)].provider;
    r.selected_model = cands[static_cast<std::size_t>(pick.index)].model;
    r.utility = fallback ? cfg.profiles[pick.profile].family_quality[static_cast<std::size_t>(family)] : best_u;
    r.predicted_latency_ms = pick.latency_ms;
    r.load_per_core = load_per_core;
    r.selected_predicted_quality = pick.predicted_quality;
    r.dwell_gated = dwell_gated;
    r.budget_gated = budget_gated;
    if (fallback) {
        r.admission = load_pressure ? "load-fallback" : "memory-fallback";
        r.reason = load_pressure ? "OK:load-safety-fallback" : "OK:memory-safety-fallback";
    } else if (soft_thermal) {
        r.admission = "thermal-throttled-admitted";
        r.reason = "OK:thermal-soft-cost-penalty";
    } else {
        r.admission = "admitted";
        r.reason = "OK:homeostatic-profile-selection";
    }
    r.receipt_sha256 = detail::sha256_hex(detail::canonical_decision_text(req, cands, tel, cfg, r));
    return r;
}

inline bool env_enabled() {
    const char* raw = std::getenv("CYBER_HOMEOSTATIC_ROUTER");
    if (raw == nullptr) return false;
    const std::string v = detail::lower_ascii(detail::trim(raw));
    return v == "1" || v == "on" || v == "true" || v == "enforce";
}

// Production entry point called from ModelRouter::choose(). When the opt-in env
// is unset/off this returns applied=false without I/O; ModelRouter then uses the
// unchanged pre-existing choice (byte-identical baseline).
inline HomeostaticSeamResult route_from_env(const HomeostaticRequest& req,
                                            const std::vector<HomeostaticCandidate>& cands) {
    HomeostaticSeamResult disabled;
    disabled.applied = false;
    disabled.ok = false;
    disabled.reason = "OK:seam-disabled-identity";
    disabled.admission = "pass-through";
    if (!env_enabled()) return disabled;
    HomeostaticSeamConfig cfg;
    cfg.enabled = true;
    const char* cfg_path = std::getenv("CYBER_HOMEOSTATIC_ROUTER_CONFIG");
    if (cfg_path == nullptr || cfg_path[0] == '\0') {
        HomeostaticSeamResult r;
        r.applied = true;
        r.refused = true;
        r.admission = "refused-policy";
        r.reason = "NODATA:homeostatic-router-config-missing";
        r.receipt_sha256 = detail::sha256_hex("homeostatic;enabled;config-missing");
        return r;
    }
    std::string text;
    if (!detail::read_text_file(cfg_path, text)) {
        HomeostaticSeamResult r;
        r.applied = true;
        r.refused = true;
        r.admission = "refused-policy";
        r.reason = "NODATA:homeostatic-router-config-unreadable";
        r.receipt_sha256 = detail::sha256_hex("homeostatic;enabled;config-unreadable");
        return r;
    }
    std::string err;
    if (!detail::parse_config_text(text, cfg, &err)) {
        HomeostaticSeamResult r;
        r.applied = true;
        r.refused = true;
        r.admission = "refused-policy";
        r.reason = err.empty() ? "RED:homeostatic-router-config-invalid" : err;
        r.receipt_sha256 = detail::sha256_hex("homeostatic;enabled;config-invalid:" + r.reason);
        return r;
    }
    const HomeostaticTelemetry tel = detail::read_live_telemetry();
    return apply_homeostatic_seam(req, cands, tel, cfg);
}

} // namespace cyber::router::homeostatic
