#include "cyber/model_fingerprint.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <string>
#include <string_view>

namespace cyber::fleet {
namespace {

/* 64-bit FNV-1a: stable across runs and platforms, no allocation. */
uint64_t fnv1a(std::string_view s) noexcept {
    uint64_t h = 1469598103934665603ULL;
    for (const unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

uint64_t arm_key(std::string_view provider, std::string_view model_id,
                 std::string_view task_class) noexcept {
    /* Unit separator keeps the three components unambiguous. */
    std::string material;
    material.reserve(provider.size() + model_id.size() + task_class.size() + 2);
    material.append(provider);
    material.push_back('\x1f');
    material.append(model_id);
    material.push_back('\x1f');
    material.append(task_class);
    return fnv1a(material);
}

void store_key(std::array<char, ModelDriftSentinel::kKeyChars>& dst,
               std::string_view src) noexcept {
    const std::size_t n =
        std::min(src.size(), static_cast<std::size_t>(ModelDriftSentinel::kKeyChars - 1));
    if (n != 0) std::memcpy(dst.data(), src.data(), n);
    dst[n] = '\0';
}

std::string_view key_view(const std::array<char, ModelDriftSentinel::kKeyChars>& src) noexcept {
    return std::string_view(src.data(), std::char_traits<char>::length(src.data()));
}

/* Nearest-rank percentile over the retained latency ring. */
double percentile(const std::array<double, ModelDriftSentinel::kLatencyWindow>& ring,
                  uint32_t n, double p) noexcept {
    if (n == 0) return 0.0;
    std::array<double, ModelDriftSentinel::kLatencyWindow> sorted{};
    std::copy_n(ring.begin(), n, sorted.begin());
    std::sort(sorted.begin(), sorted.begin() + n);
    const double raw = std::ceil(p * static_cast<double>(n));
    std::size_t rank = raw <= 1.0 ? 1 : static_cast<std::size_t>(raw);
    if (rank > n) rank = n;
    return sorted[rank - 1];
}

double ece_of(const std::array<uint32_t, ModelDriftSentinel::kEceBins>& count,
              const std::array<double, ModelDriftSentinel::kEceBins>& pred_sum,
              const std::array<double, ModelDriftSentinel::kEceBins>& actual_sum,
              uint64_t n) noexcept {
    if (n == 0) return 1.0; /* typed worst case, never a fabricated 0 */
    const double total = static_cast<double>(n);
    double ece = 0.0;
    for (std::size_t b = 0; b < ModelDriftSentinel::kEceBins; ++b) {
        if (count[b] == 0) continue;
        const double c       = static_cast<double>(count[b]);
        const double avg_p   = pred_sum[b] / c;
        const double avg_y   = actual_sum[b] / c;
        ece += (c / total) * std::abs(avg_p - avg_y);
    }
    return ece;
}

void field(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(std::to_string(value.size()));
    out.push_back(':');
    out.append(value);
    out.push_back('\n');
}

void field(std::string& out, std::string_view name, double value) {
    field(out, name, std::to_string(value));
}

void field(std::string& out, std::string_view name, uint64_t value) {
    field(out, name, std::to_string(value));
}

void field(std::string& out, std::string_view name, bool value) {
    field(out, name, std::string_view(value ? "1" : "0"));
}

/* Canonical, length-prefixed document: identical state -> identical SHA. */
std::string canonical_fingerprint(const ModelFingerprint& fp) {
    std::string s = "MODEL_FINGERPRINT_V1\n";
    field(s, "provider", fp.provider);
    field(s, "model_id", fp.model_id);
    field(s, "task_class", fp.task_class);
    field(s, "observations", fp.observations);
    field(s, "has_data", fp.has_data);
    field(s, "schema_valid_rate", fp.schema_valid_rate);
    field(s, "p6_seal_rate", fp.p6_seal_rate);
    field(s, "ece", fp.ece);
    field(s, "p50_latency_ms", fp.p50_latency_ms);
    field(s, "p95_latency_ms", fp.p95_latency_ms);
    field(s, "page_hinkley_stat", fp.page_hinkley_stat);
    field(s, "drift_e_value", fp.drift_e_value);
    field(s, "drift_alarm", fp.drift_alarm);
    return s;
}

} // namespace

void ModelDriftSentinel::observe(std::string_view provider, std::string_view model_id,
                                 std::string_view task_class, bool schema_ok,
                                 bool sealed_ok, double predicted_prob,
                                 double latency_ms) {
    const uint64_t tick = ++tick_;
    Arm&           a    = arm_for(provider, model_id, task_class, tick);

    ++a.n;
    if (schema_ok) ++a.schema_ok_count;
    if (sealed_ok) ++a.seal_count;

    /* ECE bins. A non-finite prediction is typed absence, not a zero. */
    if (std::isfinite(predicted_prob)) {
        const double      p   = std::clamp(predicted_prob, 0.0, 1.0);
        std::size_t       bin = static_cast<std::size_t>(p * static_cast<double>(kEceBins));
        if (bin >= kEceBins) bin = kEceBins - 1;
        ++a.ece_count[bin];
        a.ece_pred_sum[bin] += p;
        a.ece_actual_sum[bin] += sealed_ok ? 1.0 : 0.0;
        ++a.ece_n;
    }

    /* Bounded latency ring. */
    if (std::isfinite(latency_ms) && latency_ms >= 0.0) {
        a.latency[a.latency_pos] = latency_ms;
        a.latency_pos           = (a.latency_pos + 1) % static_cast<uint32_t>(kLatencyWindow);
        if (a.latency_n < kLatencyWindow) ++a.latency_n;
    }

    const double y = sealed_ok ? 1.0 : 0.0;

    if (!a.baseline_frozen) {
        /* Burn-in: running mean, frozen exactly once. */
        a.baseline_seal += (y - a.baseline_seal) / static_cast<double>(a.n);
        if (a.n >= kBurnIn) {
            a.baseline_seal   = std::clamp(a.baseline_seal, 0.5, 0.95);
            a.baseline_frozen = true;
            a.ph_cum          = 0.0;
            a.ph_min          = 0.0;
            a.e_value         = 1.0;
        }
        return;
    }

    /* Page-Hinkley downward shift. */
    a.ph_cum += (a.baseline_seal - kPhDelta) - y;
    if (a.ph_cum < a.ph_min) a.ph_min = a.ph_cum;

    /* Anytime-valid e-process against H0: p >= baseline. */
    const double p0 = a.baseline_seal;
    double       p1 = p0 - kAltMargin;
    p1              = std::clamp(p1, 0.05, p0 - 0.05);
    const double lr = (y > 0.5) ? (p1 / p0) : ((1.0 - p1) / (1.0 - p0));
    a.e_value       = std::clamp(a.e_value * lr, 1e-12, 1e12);

    if ((a.ph_cum - a.ph_min) > kPhLambda || a.e_value >= kDriftEAlarm) {
        a.drift_alarm = true;
    }
}

ModelFingerprint ModelDriftSentinel::snapshot(std::string_view provider,
                                              std::string_view model_id,
                                              std::string_view task_class) const {
    ModelFingerprint fp;
    fp.provider   = std::string(provider);
    fp.model_id   = std::string(model_id);
    fp.task_class = std::string(task_class);

    if (const Arm* a = find_arm(provider, model_id, task_class); a != nullptr) {
        fp.observations = a->n;
        fp.has_data     = a->n != 0;
        if (a->n != 0) {
            fp.schema_valid_rate =
                static_cast<double>(a->schema_ok_count) / static_cast<double>(a->n);
            fp.p6_seal_rate =
                static_cast<double>(a->seal_count) / static_cast<double>(a->n);
        }
        fp.ece               = ece_of(a->ece_count, a->ece_pred_sum, a->ece_actual_sum, a->ece_n);
        fp.p50_latency_ms    = percentile(a->latency, a->latency_n, 0.50);
        fp.p95_latency_ms    = percentile(a->latency, a->latency_n, 0.95);
        fp.page_hinkley_stat = a->ph_cum - a->ph_min;
        fp.drift_e_value     = a->e_value;
        fp.drift_alarm       = a->drift_alarm;
    }

    fp.fingerprint_sha256 = cyber::core::sha256_hex(canonical_fingerprint(fp));
    return fp;
}

bool ModelDriftSentinel::is_drifted(std::string_view provider, std::string_view model_id,
                                    std::string_view task_class) const {
    const Arm* a = find_arm(provider, model_id, task_class);
    return a != nullptr && a->drift_alarm;
}

std::size_t ModelDriftSentinel::tracked_arms() const {
    std::size_t n = 0;
    for (const auto& a : arms_) {
        if (a.used) ++n;
    }
    return n;
}

uint64_t ModelDriftSentinel::evictions() const { return evictions_; }

std::size_t ModelDriftSentinel::state_bytes() { return sizeof(ModelDriftSentinel); }

void ModelDriftSentinel::reset() {
    arms_      = {};
    tick_      = 0;
    evictions_ = 0;
}

ModelDriftSentinel::Arm& ModelDriftSentinel::arm_for(std::string_view provider,
                                                     std::string_view model_id,
                                                     std::string_view task_class,
                                                     uint64_t         tick) {
    const uint64_t h = arm_key(provider, model_id, task_class);

    for (auto& a : arms_) {
        if (a.used && a.key_hash == h) {
            a.last_seen = tick;
            return a;
        }
    }

    Arm* target = nullptr;
    for (auto& a : arms_) {
        if (!a.used) {
            target = &a;
            break;
        }
    }
    if (target == nullptr) {
        /* Fixed table full: replace the least-recently-seen arm. */
        target = &arms_[0];
        for (auto& a : arms_) {
            if (a.last_seen < target->last_seen) target = &a;
        }
        ++evictions_;
    }

    *target            = Arm{};
    target->used       = true;
    target->key_hash   = h;
    target->last_seen  = tick;
    store_key(target->provider, provider);
    store_key(target->model_id, model_id);
    store_key(target->task_class, task_class);
    return *target;
}

const ModelDriftSentinel::Arm* ModelDriftSentinel::find_arm(std::string_view provider,
                                                            std::string_view model_id,
                                                            std::string_view task_class) const {
    const uint64_t h = arm_key(provider, model_id, task_class);
    for (const auto& a : arms_) {
        if (a.used && a.key_hash == h) {
            /* Truncated display key is only a sanity check; the 64-bit hash is
             * the identity. */
            if (key_view(a.provider) == provider.substr(0, kKeyChars - 1)) return &a;
        }
    }
    return nullptr;
}

} // namespace cyber::fleet
