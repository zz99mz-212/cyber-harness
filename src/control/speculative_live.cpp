#include "cyber/speculative_live.hpp"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <sstream>

namespace cyber::spec_live {
namespace {

bool parse_u64(const char * s, uint64_t & out) {
    if (s == nullptr || *s == '\0') {
        return false;
    }
    errno = 0;
    char * end = nullptr;
    unsigned long long v = std::strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

bool parse_bool_strict(const char * s, bool & out) {
    if (s == nullptr) {
        return false;
    }
    if (std::strcmp(s, "1") == 0 || std::strcmp(s, "true") == 0) {
        out = true;
        return true;
    }
    if (std::strcmp(s, "0") == 0 || std::strcmp(s, "false") == 0) {
        out = false;
        return true;
    }
    return false;
}

std::string env_str(const char * key) {
    const char * v = std::getenv(key);
    return v == nullptr ? std::string() : std::string(v);
}

bool parse_optional_u64(const char * key, uint64_t & out, std::string & err) {
    const char * v = std::getenv(key);
    if (v == nullptr || *v == '\0') {
        return true;
    }
    uint64_t parsed = 0;
    if (!parse_u64(v, parsed)) {
        err = std::string("invalid-env:") + key;
        return false;
    }
    out = parsed;
    return true;
}

} // namespace

const char * draft_kind_name(DraftKind kind) {
    switch (kind) {
        case DraftKind::None:          return "none";
        case DraftKind::NgramSimple:   return "ngram_simple";
        case DraftKind::NgramMapK:     return "ngram_map_k";
        case DraftKind::NgramMapK4V:   return "ngram_map_k4v";
        case DraftKind::NgramMod:      return "ngram_mod";
        case DraftKind::NgramCache:    return "ngram_cache";
        case DraftKind::Random:        return "random";
        case DraftKind::Mismatched:    return "mismatched";
        case DraftKind::Unconditional: return "unconditional";
    }
    return "unknown";
}

bool draft_kind_from_name(const std::string & name, DraftKind & out) {
    if (name == "none")          { out = DraftKind::None;          return true; }
    if (name == "ngram_simple")  { out = DraftKind::NgramSimple;   return true; }
    if (name == "ngram_map_k")   { out = DraftKind::NgramMapK;     return true; }
    if (name == "ngram_map_k4v") { out = DraftKind::NgramMapK4V;   return true; }
    if (name == "ngram_mod")     { out = DraftKind::NgramMod;      return true; }
    if (name == "ngram_cache")   { out = DraftKind::NgramCache;    return true; }
    if (name == "random")        { out = DraftKind::Random;        return true; }
    if (name == "mismatched")    { out = DraftKind::Mismatched;    return true; }
    if (name == "unconditional") { out = DraftKind::Unconditional; return true; }
    return false;
}

bool validate_config(const LiveSpecConfig & cfg, std::string * reason) {
    auto fail = [&](const char * r) {
        if (reason != nullptr) {
            *reason = r;
        }
        return false;
    };
    if (!cfg.enabled) {
        if (cfg.kind != DraftKind::None) {
            // disabled config is only valid as the inert default
            return fail("invalid-disabled-nondefault-kind");
        }
        return true;
    }
    if (cfg.kind == DraftKind::None) {
        return fail("invalid-enabled-kind-none");
    }
    if (cfg.draft_max == 0 || cfg.draft_max > 64) {
        return fail("CW_SPECLIVE_INVALID_K:draft-max-out-of-range");
    }
    if (cfg.draft_min > cfg.draft_max) {
        return fail("CW_SPECLIVE_INVALID_K:draft-min-gt-draft-max");
    }
    if (cfg.ngram_n == 0 || cfg.ngram_n > 64) {
        return fail("CW_SPECLIVE_INVALID_NGRAM:ngram-n-out-of-range");
    }
    if (cfg.ngram_m == 0 || cfg.ngram_m > 128) {
        return fail("CW_SPECLIVE_INVALID_NGRAM:ngram-m-out-of-range");
    }
    if (cfg.ngram_m < cfg.ngram_n) {
        return fail("CW_SPECLIVE_INVALID_NGRAM:ngram-m-lt-ngram-n");
    }
    if (cfg.ngram_min_hits == 0 || cfg.ngram_min_hits > 16380) {
        return fail("CW_SPECLIVE_INVALID_NGRAM:min-hits-out-of-range");
    }
    if (cfg.adaptive) {
        if (cfg.adaptive_min == 0 || cfg.adaptive_max == 0 ||
            cfg.adaptive_min > cfg.adaptive_max ||
            cfg.adaptive_max > 64 ||
            cfg.adaptive_start < cfg.adaptive_min ||
            cfg.adaptive_start > cfg.adaptive_max ||
            cfg.adaptive_max > cfg.draft_max) {
            return fail("CW_SPECLIVE_ADAPTIVE_BOUNDS");
        }
    }
    if (cfg.seed == 0) {
        return fail("CW_SPECLIVE_ENV_SEED:zero-not-allowed");
    }
    return true;
}

ConfigResolution resolve_env_config() {
    ConfigResolution res;
    LiveSpecConfig cfg; // default OFF

    const char * en = std::getenv("CYBER_SPEC_LIVE_ENABLE");
    if (en == nullptr || *en == '\0' || std::strcmp(en, "0") == 0 || std::strcmp(en, "false") == 0) {
        std::string reason;
        if (!validate_config(cfg, &reason)) {
            res.ok = false;
            res.enabled = false;
            res.status = "FAIL_CLOSED";
            res.reason = reason;
            return res;
        }
        res.ok = true;
        res.enabled = false;
        res.status = "DISABLED";
        res.reason = "default-off:no-env";
        res.config = cfg;
        return res;
    }
    if (std::strcmp(en, "1") != 0 && std::strcmp(en, "true") != 0) {
        res.ok = false;
        res.enabled = false;
        res.status = "FAIL_CLOSED";
        res.reason = "CW_SPECLIVE_ENV_ENABLE:invalid-value";
        res.config = cfg;
        return res;
    }

    cfg.enabled = true;
    const std::string kind_s = env_str("CYBER_SPEC_LIVE_KIND");
    if (kind_s.empty()) {
        res.ok = false;
        res.status = "FAIL_CLOSED";
        res.reason = "CW_SPECLIVE_KIND_UNKNOWN:missing";
        return res;
    }
    if (!draft_kind_from_name(kind_s, cfg.kind) || cfg.kind == DraftKind::None) {
        res.ok = false;
        res.status = "FAIL_CLOSED";
        res.reason = "CW_SPECLIVE_KIND_UNKNOWN:" + kind_s;
        return res;
    }

    uint64_t v = 0;
    std::string err;
    if (!parse_optional_u64("CYBER_SPEC_LIVE_DRAFT_MAX", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_DRAFT_MAX")) cfg.draft_max = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_DRAFT_MIN", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_DRAFT_MIN")) cfg.draft_min = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_NGRAM_N", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_NGRAM_N")) cfg.ngram_n = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_NGRAM_M", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_NGRAM_M")) cfg.ngram_m = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_MIN_HITS", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_MIN_HITS")) cfg.ngram_min_hits = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_ADAPTIVE_MIN", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_ADAPTIVE_MIN")) cfg.adaptive_min = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_ADAPTIVE_MAX", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_ADAPTIVE_MAX")) cfg.adaptive_max = static_cast<uint32_t>(v);
    if (!parse_optional_u64("CYBER_SPEC_LIVE_ADAPTIVE_START", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; } else if (std::getenv("CYBER_SPEC_LIVE_ADAPTIVE_START")) cfg.adaptive_start = static_cast<uint32_t>(v);

    const char * ad = std::getenv("CYBER_SPEC_LIVE_ADAPTIVE");
    if (ad != nullptr && *ad != '\0') {
        bool b = false;
        if (!parse_bool_strict(ad, b)) {
            res.ok = false;
            res.status = "FAIL_CLOSED";
            res.reason = "invalid-env:CYBER_SPEC_LIVE_ADAPTIVE";
            return res;
        }
        cfg.adaptive = b;
    }

    if (!parse_optional_u64("CYBER_SPEC_LIVE_SEED", v, err)) { res.reason = err; res.status = "FAIL_CLOSED"; return res; }
    if (std::getenv("CYBER_SPEC_LIVE_SEED") != nullptr && *std::getenv("CYBER_SPEC_LIVE_SEED") != '\0') {
        cfg.seed = v;
    }

    std::string reason;
    if (!validate_config(cfg, &reason)) {
        res.ok = false;
        res.enabled = false;
        res.status = "FAIL_CLOSED";
        res.reason = reason;
        return res;
    }
    res.ok = true;
    res.enabled = true;
    res.status = "ENABLED";
    res.reason = "env-opt-in";
    res.config = cfg;
    return res;
}

GateDecision engine_gate(const LiveSpecConfig & cfg,
                         SeqRmMode seq_rm,
                         bool checkpoint_supported,
                         std::string * reason) {
    auto deny = [&](const char * r) {
        if (reason != nullptr) {
            *reason = r;
        }
        return GateDecision::Deny;
    };
    if (!cfg.enabled) {
        return deny("NODATA:spec-seam-disabled");
    }
    std::string vreason;
    if (!validate_config(cfg, &vreason)) {
        return deny(("CW_SPECLIVE_GATE_INVALID:" + vreason).c_str());
    }
    if (seq_rm == SeqRmMode::No) {
        return deny("CW_SPECLIVE_GATE_NO_ROLLBACK:seq-rm-unsupported");
    }
    if (seq_rm == SeqRmMode::Part) {
        if (reason != nullptr) {
            *reason = "rollback:partial-sequence-rm";
        }
        return GateDecision::Allow;
    }
    // SeqRmMode::Full (hybrid/recurrent) requires checkpoint restore.
    if (!checkpoint_supported) {
        return deny("CW_SPECLIVE_GATE_NO_ROLLBACK:full-requires-checkpoint");
    }
    if (reason != nullptr) {
        *reason = "rollback:checkpoint-restore";
    }
    return GateDecision::AllowWithCheckpoint;
}

uint32_t adaptive_next_k(uint32_t current,
                         uint32_t min_k,
                         uint32_t max_k,
                         uint32_t proposed,
                         uint32_t accepted) {
    if (min_k == 0) {
        min_k = 1;
    }
    if (max_k < min_k) {
        max_k = min_k;
    }
    uint32_t k = std::max(min_k, std::min(max_k, current));
    if (proposed == 0) {
        return k;
    }
    if (accepted >= proposed) {
        k = k + 1;
    } else if (accepted == 0) {
        k = k / 2;
    } else {
        k = (k > 0) ? (k - 1) : 0;
    }
    return std::max(min_k, std::min(max_k, k));
}

AdaptiveState::AdaptiveState(const LiveSpecConfig & cfg)
    : min_k(cfg.adaptive_min ? cfg.adaptive_min : 1),
      max_k(std::max(cfg.adaptive_max, cfg.adaptive_min ? cfg.adaptive_min : 1)),
      current_k(std::max(cfg.adaptive_min ? cfg.adaptive_min : 1,
                         std::min(cfg.adaptive_max ? cfg.adaptive_max : 8, cfg.adaptive_start))) {}

void AdaptiveState::observe(uint32_t proposed, uint32_t accepted) {
    ++rounds;
    if (proposed == 0) {
        return;
    }
    if (accepted >= proposed) {
        ++full_accept_rounds;
    } else if (accepted == 0) {
        ++zero_accept_rounds;
    } else {
        ++partial_rounds;
    }
    current_k = adaptive_next_k(current_k, min_k, max_k, proposed, accepted);
}

double acceptance_rate(const ArmStats & stats) {
    if (stats.draft_tokens == 0) {
        return 0.0;
    }
    return static_cast<double>(stats.accepted_drafts) / static_cast<double>(stats.draft_tokens);
}

double mean_accepted_length(const ArmStats & stats) {
    if (stats.target_calls == 0) {
        return 0.0;
    }
    return 1.0 + static_cast<double>(stats.accepted_drafts) / static_cast<double>(stats.target_calls);
}

double tokens_per_target_call(uint64_t tokens, const ArmStats & stats) {
    if (stats.target_calls == 0) {
        return 0.0;
    }
    return static_cast<double>(tokens) / static_cast<double>(stats.target_calls);
}

double speedup_ratio(double baseline_ms, double arm_ms) {
    if (arm_ms <= 0.0 || baseline_ms < 0.0) {
        return 0.0;
    }
    return baseline_ms / arm_ms;
}

bool validate_probs(const std::vector<double> & probs, std::string * reason) {
    if (probs.empty()) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_PROBS_INVALID:empty";
        return false;
    }
    double sum = 0.0;
    for (double v : probs) {
        if (!std::isfinite(v) || v < 0.0) {
            if (reason != nullptr) *reason = "CW_SPECLIVE_PROBS_INVALID:nonfinite-or-negative";
            return false;
        }
        sum += v;
    }
    if (!std::isfinite(sum) || std::fabs(sum - 1.0) > 1e-5) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_PROBS_INVALID:sum-not-one";
        return false;
    }
    return true;
}

bool build_cdf(const std::vector<double> & probs, CategoricalCdf & out, std::string * reason) {
    if (!validate_probs(probs, reason)) {
        return false;
    }
    out.cdf.assign(probs.size(), 0.0);
    double acc = 0.0;
    for (size_t i = 0; i < probs.size(); ++i) {
        acc += probs[i];
        out.cdf[i] = acc;
    }
    if (acc <= 0.0) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_CDF_MONOTONE:zero-mass";
        return false;
    }
    // enforce exact terminal 1.0 and monotonicity
    for (size_t i = 0; i < out.cdf.size(); ++i) {
        out.cdf[i] = std::min(1.0, std::max(out.cdf[i], i == 0 ? 0.0 : out.cdf[i - 1]));
    }
    out.cdf.back() = 1.0;
    out.sum = 1.0;
    return true;
}

bool build_rejection_cdfs(const std::vector<double> & p,
                          const std::vector<double> & q,
                          RejectionCdfs & out,
                          std::string * reason) {
    if (p.size() != q.size()) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_REJECTION_INVALID:size-mismatch";
        return false;
    }
    std::string pr;
    if (!build_cdf(p, out.q, &pr)) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_REJECTION_INVALID:" + pr;
        return false;
    }
    // Validate q, build its CDF separately.
    CategoricalCdf qcdf;
    std::string qr;
    if (!build_cdf(q, qcdf, &qr)) {
        if (reason != nullptr) *reason = "CW_SPECLIVE_REJECTION_INVALID:" + qr;
        return false;
    }
    out.q = qcdf;
    std::vector<double> res(p.size(), 0.0);
    double mass = 0.0;
    for (size_t i = 0; i < p.size(); ++i) {
        res[i] = std::max(0.0, p[i] - q[i]);
        mass += res[i];
    }
    out.residual_mass = mass;
    if (mass > 1e-12) {
        // Normalize in double before building CDF.
        std::vector<double> norm(p.size(), 0.0);
        for (size_t i = 0; i < p.size(); ++i) {
            norm[i] = res[i] / mass;
        }
        std::string rr;
        if (!build_cdf(norm, out.residual, &rr)) {
            if (reason != nullptr) *reason = "CW_SPECLIVE_REJECTION_INVALID:residual-cdf";
            return false;
        }
    } else {
        // q dominates p: residual unused; fill a safe CDF equal to q.
        out.residual = out.q;
    }
    return true;
}

double uniform_from_u64(uint64_t x) {
    return static_cast<double>(x >> 11) * (1.0 / 9007199254740992.0);
}

uint32_t sample_cdf(const CategoricalCdf & cdf, double u) {
    if (cdf.cdf.empty()) {
        return 0;
    }
    if (!(u >= 0.0)) {
        u = 0.0;
    }
    if (u >= 1.0) {
        u = 1.0 - 1e-16;
    }
    auto it = std::lower_bound(cdf.cdf.begin(), cdf.cdf.end(), u);
    if (it == cdf.cdf.end()) {
        return static_cast<uint32_t>(cdf.cdf.size() - 1);
    }
    return static_cast<uint32_t>(it - cdf.cdf.begin());
}

uint32_t rejection_sample(const std::vector<double> & p,
                          const std::vector<double> & q,
                          const RejectionCdfs & cdfs,
                          uint64_t u1,
                          uint64_t u2,
                          uint64_t u3,
                          RejectionCounters & counters) {
    counters.draws++;
    const double r1 = uniform_from_u64(u1);
    const double r2 = uniform_from_u64(u2);
    const double r3 = uniform_from_u64(u3);
    const uint32_t x = sample_cdf(cdfs.q, r1);
    const double px = p[x];
    const double qx = q[x];
    bool accept = false;
    if (qx > 0.0) {
        const double ratio = px / qx;
        if (ratio >= 1.0) {
            accept = true;
        } else if (r2 <= ratio) {
            accept = true;
        }
    }
    if (accept || cdfs.residual_mass <= 1e-12) {
        counters.accepted++;
        return x;
    }
    counters.rejected++;
    counters.residual_draws++;
    return sample_cdf(cdfs.residual, r3);
}

double tv_distance(const std::vector<double> & a, const std::vector<double> & b) {
    if (a.size() != b.size() || a.empty()) {
        return -1.0;
    }
    double sum = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        if (!std::isfinite(a[i]) || !std::isfinite(b[i])) {
            return -1.0;
        }
        sum += std::fabs(a[i] - b[i]);
    }
    return 0.5 * sum;
}

double max_bin_z(const std::vector<double> & probs,
                 const std::vector<uint64_t> & counts,
                 uint64_t n) {
    if (probs.size() != counts.size() || probs.empty() || n == 0) {
        return -1.0;
    }
    double maxz = 0.0;
    for (size_t i = 0; i < probs.size(); ++i) {
        const double p = probs[i];
        if (!std::isfinite(p) || p < 0.0 || p > 1.0) {
            return -1.0;
        }
        if (p <= 0.0 || p >= 1.0) {
            continue;
        }
        const double se = std::sqrt(p * (1.0 - p) / static_cast<double>(n));
        if (se > 0.0) {
            const double obs = static_cast<double>(counts[i]) / static_cast<double>(n);
            maxz = std::max(maxz, std::fabs(obs - p) / se);
        }
    }
    return maxz;
}

} // namespace cyber::spec_live
