#include "cyber/control.hpp"
#include "cyber/plan12_control_primitives.hpp"

#include "cyber/governor.hpp"
#include "cyber/hardware.hpp"
#include "cyber/pipeline.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace cyber::control {

std::string_view stop_authority_name(StopAuthorityState s) noexcept {
    switch (s) {
        case StopAuthorityState::STOPPED_OPERATOR_LATCHED:  return "STOPPED:operator-latched";
        case StopAuthorityState::CONVERGED_BEST_ACHIEVABLE: return "CONVERGED:best-achievable";
        case StopAuthorityState::REPLAN_REVERSE_ANNEAL:     return "REPLAN_REVERSE_ANNEAL";
        case StopAuthorityState::STOPPED_FIXED_POINT:       return "STOPPED:fixed-point";
        case StopAuthorityState::CONTINUE_NODATA_OPEN:      return "CONTINUE:nodata-open";
        case StopAuthorityState::CONTINUE_BARS_OPEN:        return "CONTINUE:bars-open";
    }
    return "UNKNOWN";
}

/* ============================================================================
 * Viability kernel & Lyapunov governor (Plan 12 §3)
 * ============================================================================ */

namespace {

/* One MiB. The hardware probe reports bytes; the control envelope is in MiB. */
constexpr double kBytesPerMib = 1024.0 * 1024.0;

} // namespace

ViabilityEnvelope derive_viability_envelope(const cyber::hardware::HardwareCaps& caps,
                                            double declared_ram_ceiling_gib) {
    ViabilityEnvelope env; /* historical 250/200 default until proven otherwise */

    const bool declared_ok =
        std::isfinite(declared_ram_ceiling_gib) && declared_ram_ceiling_gib > 0.0;
    const double declared_mib = declared_ok ? declared_ram_ceiling_gib * 1024.0 : 0.0;

    const bool total_measured =
        caps.field_measured(cyber::hardware::HwField::TotalRam) &&
        caps.total_ram_bytes > 0;
    const double total_mib =
        total_measured ? static_cast<double>(caps.total_ram_bytes) / kBytesPerMib : 0.0;

    /* Measured total RAM wins over the declared ceiling. The 10 % reserve is a
     * safety derating for the kernel and other processes, not a free-RAM
     * measurement. */
    const double usable_mib =
        total_measured ? total_mib * (1.0 - kViabilityKernelReserve) : declared_mib;

    if (!(usable_mib > 0.0)) {
        env.basis = "NODATA:hardware-unmeasurable:conservative-default";
        return env;
    }

    /* The declared ceiling is the upper bound when it exists. The absolute
     * floor wins even if the declared ceiling is below it: losing the stop on
     * a small machine is not an acceptable outcome. */
    const double upper_mib = (declared_mib > 0.0) ? declared_mib : usable_mib;
    const double raw_ceiling = kViabilityCeilingFraction * usable_mib;
    const double ceiling = std::max(kMinRssCeilingMib, std::min(raw_ceiling, upper_mib));

    env.rss_ceiling_mib = ceiling;
    env.rss_trim_mib = kViabilityTrimFraction * ceiling;

    const std::string total_basis =
        total_measured ? std::to_string(total_mib) : std::string("NODATA:total-ram");
    const std::string declared_basis =
        declared_ok ? std::to_string(declared_mib) : std::string("NODATA:declared-ceiling");
    env.basis = std::string("source=") +
                (total_measured ? "total_ram_measured" : "declared_ceiling") +
                ";total_mib=" + total_basis +
                ";declared_mib=" + declared_basis +
                ";usable_mib=" + std::to_string(usable_mib) +
                ";usable_fraction=" + std::to_string(1.0 - kViabilityKernelReserve) +
                ";ceiling_fraction=" + std::to_string(kViabilityCeilingFraction) +
                ";trim_fraction=" + std::to_string(kViabilityTrimFraction) +
                ";ceiling_mib=" + std::to_string(ceiling);
    return env;
}

bool ViabilityKernel::validate_thermal_reference(double ceiling_c,
                                                 double safe_c) noexcept {
    return std::isfinite(ceiling_c) && std::isfinite(safe_c) &&
           ceiling_c >= 0.0 && safe_c >= 0.0 &&
           ceiling_c <= kThermalCeilingMaxC && safe_c < ceiling_c;
}

ViabilityKernel::ViabilityKernel() : ViabilityKernel(ViabilityEnvelope{}) {}

ViabilityKernel::ViabilityKernel(const ViabilityEnvelope& envelope) : envelope_(envelope) {
    if (!validate_thermal_reference(envelope_.thermal_ceiling_c,
                                    envelope_.thermal_safe_c)) {
        /* Invalid envelope thermal pair: keep the conservative defaults and
         * report the typed reason instead of silently widening the stop. */
        envelope_.thermal_ceiling_c = kThermalCeilingC;
        envelope_.thermal_safe_c = kThermalSafeC;
        thermal_status_ = "NODATA:invalid-thermal-reference:conservative-default";
    } else {
        thermal_status_ = "OK";
    }
    limits_ = {
        {"rss_mib", envelope_.rss_ceiling_mib},
        {"vram_mib", kVramCeilingMib},
        {"wip", static_cast<double>(kWipMax)},
        {"queue_depth", 128.0},
        {"temp_c", envelope_.thermal_ceiling_c},
        {"error_rate", 1.0},
    };
}

void ViabilityKernel::set_limit(std::string name, double value) {
    limits_[std::move(name)] = value;
}

bool ViabilityKernel::set_thermal_reference(double ceiling_c, double safe_c) {
    if (!validate_thermal_reference(ceiling_c, safe_c)) {
        return false;
    }
    envelope_.thermal_ceiling_c = ceiling_c;
    envelope_.thermal_safe_c = safe_c;
    limits_["temp_c"] = ceiling_c;
    thermal_status_ = "OK";
    return true;
}

double ViabilityKernel::limit(std::string_view name) const {
    auto it = limits_.find(std::string(name));
    return (it == limits_.end()) ? 0.0 : it->second;
}

ViabilityDecision ViabilityKernel::check(const ViabilityState& s) const {
    const auto exceeds = [this](const char* name, double value) {
        const double lim = limit(name);
        return lim > 0.0 && value > lim;
    };
    if (exceeds("rss_mib", s.rss_mib)) {
        return {false, "RSS_CEILING"};
    }
    if (exceeds("vram_mib", s.vram_mib)) {
        return {false, "VRAM_CEILING"};
    }
    if (exceeds("wip", s.wip)) {
        return {false, "WIP_CAP"};
    }
    if (exceeds("queue_depth", s.queue_depth)) {
        return {false, "QUEUE_DEPTH"};
    }
    if (exceeds("temp_c", s.temp_c)) {
        return {false, "TEMP_CEILING"};
    }
    if (exceeds("error_rate", s.error_rate)) {
        return {false, "ERROR_RATE"};
    }
    return {true, {}};
}

double LyapunovGovernor::kappa(const ViabilityState& s) const {
    /* Safe box: any coordinate at or below its safe reference contributes 0.
     * Scale is the remaining margin to the hard limit, so a hard limit maps to
     * normalized 1.0. The RSS reference is the envelope's trim value (200 MiB
     * for the default envelope), never a separate constant. */
    const double kSafeRssMib = kernel_.envelope().rss_trim_mib;
    constexpr double kSafeVramMib = 0.85 * kVramCeilingMib;  /* 6528 */
    constexpr double kSafeWip = 8.0;
    constexpr double kSafeQueue = 32.0;
    constexpr double kSafeErrorRate = 0.05;
    const double kSafeTempC = kernel_.envelope().thermal_safe_c;

    const auto term = [this](const char* name, double value, double safe, double weight) {
        const double lim = kernel_.limit(name);
        const double scale = lim - safe;
        if (!(scale > 0.0)) {
            return 0.0;
        }
        const double n = std::max(0.0, value - safe) / scale;
        return weight * n * n;
    };
    double v = term("rss_mib", s.rss_mib, kSafeRssMib, 1.0) +
               term("vram_mib", s.vram_mib, kSafeVramMib, 1.0) +
               term("wip", s.wip, kSafeWip, 1.0) +
               term("queue_depth", s.queue_depth, kSafeQueue, 0.5) +
               term("error_rate", s.error_rate, kSafeErrorRate, 2.0) +
               term("temp_c", s.temp_c, kSafeTempC, 1.0);
    if (!kernel_.check(s).admissible) {
        v += 4.0; /* defect penalty: outside K is strictly worse than any in-K state */
    }
    return v;
}

bool LyapunovGovernor::in_safe_basin(const ViabilityState& s) const {
    /* Documented safe basin: inside every hard constraint and low risk
     * (kappa <= 1.0, i.e. at most one full normalized margin in total). */
    constexpr double kSafeBasinKappa = 1.0;
    return kernel_.check(s).admissible && kappa(s) <= kSafeBasinKappa;
}

bool LyapunovGovernor::admits(const ViabilityState& current,
                             const ViabilityState& proposed,
                             std::string* why) const {
    const double kc = kappa(current);
    const double kp = kappa(proposed);
    if (kp <= kc - epsilon_) {
        if (why != nullptr) why->clear();
        return true;
    }
    if (in_safe_basin(proposed)) {
        if (why != nullptr) why->clear();
        return true;
    }
    if (why != nullptr) {
        *why = "LYAPUNOV_INCREASE:kappa_proposed=" + std::to_string(kp) +
               ">kappa_current-epsilon=" + std::to_string(kc - epsilon_);
    }
    return false;
}

/* ============================================================================
 * CP4 Lyapunov witness, fallback latch and per-invariant e-process
 * (Plan 12 §3.2, §23, §27). Additive: kappa()/admits() above are unchanged.
 * ============================================================================ */

std::string_view invariant_name(InvariantId id) noexcept {
    switch (id) {
        case InvariantId::kI1Memory:       return "i1_memory";
        case InvariantId::kI2Wip:          return "i2_wip";
        case InvariantId::kI3Error:        return "i3_error";
        case InvariantId::kI4Thermal:      return "i4_thermal";
        case InvariantId::kI5ProjectQuota: return "i5_project_quota";
        case InvariantId::kI6DiskReserve:  return "i6_disk_reserve";
        case InvariantId::kI7Budget:       return "i7_budget";
        case InvariantId::kI8Judge:        return "i8_judge";
        case InvariantId::kCount:          break;
    }
    return "invalid_invariant";
}

namespace {

double risk_term(double limit, double value, double safe, double weight) {
    const double scale = limit - safe;
    if (!(scale > 0.0) || !std::isfinite(value)) {
        return 0.0;
    }
    const double normalized = std::max(0.0, value - safe) / scale;
    return weight * normalized * normalized;
}

bool is_hex64(std::string_view text) {
    if (text.size() != 64) {
        return false;
    }
    for (const char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

} // namespace

LyapDecision LyapunovGovernor::certify(const ViabilityState& current,
                                      const ViabilityState& proposed,
                                      double kappa_param, double nu) {
    LyapDecision decision;
    LyapWitness& witness = decision.witness;

    witness.v_before = kappa(current);
    witness.v_pred = kappa(proposed);
    witness.kappa = kappa_param;
    witness.nu = nu;
    witness.iss_decrease =
        witness.v_pred <= (1.0 - kappa_param) * witness.v_before + nu;
    witness.safe_basin = in_safe_basin(proposed);
    /* REQ-A12-04: no uncertified action with a V increase outside the safe
     * box. The implemented kernel rule (admits()) is additive decrease OR
     * x' in B, so the witness certifies the same disjunction and keeps the
     * strict ISS field separate (the ISS form is still a PROOF-OBL, KG-A12-7). */
    witness.certified = witness.iss_decrease || witness.safe_basin;

    constexpr double kSafeWip = 8.0;
    constexpr double kSafeQueue = 32.0;
    constexpr double kSafeErrorRate = 0.05;
    const double kSafeTempC = kernel_.envelope().thermal_safe_c;
    const double safe_rss_mib = kernel_.envelope().rss_trim_mib;

    const auto term = [this](const char* name, double value, double safe, double weight) {
        return risk_term(kernel_.limit(name), value, safe, weight);
    };
    const auto set = [&witness](InvariantId id, double contribution, bool measured) {
        LyapInvariantTerm& slot = witness.invariants[static_cast<size_t>(id)];
        slot.id = id;
        slot.measured = measured;
        slot.contribution =
            measured ? contribution : std::numeric_limits<double>::quiet_NaN();
    };

    set(InvariantId::kI1Memory,
         term("rss_mib", proposed.rss_mib, safe_rss_mib, 1.0),
         std::isfinite(proposed.rss_mib) && proposed.rss_mib >= 0.0);
    set(InvariantId::kI2Wip,
         term("wip", proposed.wip, kSafeWip, 1.0) +
             term("queue_depth", proposed.queue_depth, kSafeQueue, 0.5),
         std::isfinite(proposed.wip) && proposed.wip >= 0.0 &&
             std::isfinite(proposed.queue_depth) && proposed.queue_depth >= 0.0);
    set(InvariantId::kI3Error,
         term("error_rate", proposed.error_rate, kSafeErrorRate, 2.0),
         std::isfinite(proposed.error_rate));
    set(InvariantId::kI4Thermal,
         term("temp_c", proposed.temp_c, kSafeTempC, 1.0),
         std::isfinite(proposed.temp_c));
    /* I5-I8 have no sensor in ViabilityState: unmeasured, never a zero. */
    for (size_t i = static_cast<size_t>(InvariantId::kI5ProjectQuota);
         i < kInvariantCount; ++i) {
        set(static_cast<InvariantId>(i), 0.0, false);
    }

    witness.nodata_invariants.clear();
    for (size_t i = 0; i < kInvariantCount; ++i) {
        if (!witness.invariants[i].measured) {
            if (!witness.nodata_invariants.empty()) {
                witness.nodata_invariants.push_back(',');
            }
            witness.nodata_invariants += invariant_name(static_cast<InvariantId>(i));
        }
    }

    std::ostringstream material;
    material << "lyap.witness.v1|" << witness.v_before << '|' << witness.v_pred << '|'
             << witness.kappa << '|' << witness.nu << '|'
             << (witness.certified ? 1 : 0) << '|' << (witness.iss_decrease ? 1 : 0)
             << '|' << (witness.safe_basin ? 1 : 0) << '|';
    for (const LyapInvariantTerm& slot : witness.invariants) {
        material << static_cast<unsigned>(slot.id) << ':'
                 << (slot.measured ? slot.contribution : -1.0) << ';';
    }
    const std::string witness_sha = cyber::core::sha256_hex(material.str());
    witness.witness_sha256_lo = std::stoull(witness_sha.substr(0, 16), nullptr, 16);

    if (!witness.certified) {
        witness.reason =
            "LYAPUNOV_BREACH:iss-increase:v_pred=" + std::to_string(witness.v_pred) +
            ">(1-kappa)*v_before+nu=" +
            std::to_string((1.0 - kappa_param) * witness.v_before + nu);
        decision.fallback_engaged = !fallback_latched_;
        fallback_latched_ = true;
        fallback_reason_ = witness.reason;
    } else if (fallback_latched_) {
        witness.reason = "LYAPUNOV_OK:fallback-still-latched";
    } else if (witness.iss_decrease) {
        witness.reason = "LYAPUNOV_OK:iss-decrease";
    } else {
        witness.reason = "LYAPUNOV_OK:safe-basin:iss-not-met";
    }
    decision.fallback_latched = fallback_latched_;
    decision.fallback_reason = fallback_reason_;
    return decision;
}

bool LyapunovGovernor::invariant_breached(InvariantId id,
                                          const ViabilityState& state) const {
    const auto over = [this](const char* name, double value) {
        return std::isfinite(value) && value > kernel_.limit(name);
    };
    switch (id) {
        case InvariantId::kI1Memory:
            return over("rss_mib", state.rss_mib);
        case InvariantId::kI2Wip:
            return over("wip", state.wip) || over("queue_depth", state.queue_depth);
        case InvariantId::kI3Error:
            return over("error_rate", state.error_rate);
        case InvariantId::kI4Thermal:
            return over("temp_c", state.temp_c);
        case InvariantId::kI5ProjectQuota:
        case InvariantId::kI6DiskReserve:
        case InvariantId::kI7Budget:
        case InvariantId::kI8Judge:
            /* No sensor in ViabilityState: unmeasured, never asserted healthy. */
            return false;
        case InvariantId::kCount:
            break;
    }
    return false;
}

bool LyapunovGovernor::latch_fallback(std::string_view reason) {
    const bool newly = !fallback_latched_;
    fallback_latched_ = true;
    if (!reason.empty()) {
        fallback_reason_ = std::string(reason);
    }
    return newly;
}

bool LyapunovGovernor::release_fallback(std::string_view operator_receipt_sha256) {
    if (!is_hex64(operator_receipt_sha256)) {
        return false;
    }
    fallback_latched_ = false;
    fallback_reason_.clear();
    return true;
}

InvariantEProcessMonitor::InvariantEProcessMonitor(EProcessConfig config)
    : config_(config) {
    constexpr double kDefaultAlpha = 0.05;
    const double count = static_cast<double>(kInvariantCount);
    const bool alpha_ok = std::isfinite(config_.total_alpha) &&
                          config_.total_alpha > 0.0 && config_.total_alpha < 1.0;
    const double alpha = (alpha_ok ? config_.total_alpha : kDefaultAlpha) / count;
    for (size_t i = 0; i < kInvariantCount; ++i) {
        alpha_[i] = alpha;
        null_p_[i] = (std::isfinite(config_.null_breach_prob) &&
                      config_.null_breach_prob >= 0.0)
                         ? config_.null_breach_prob
                         : alpha;
    }

    config_status_ = "OK";
    if (!alpha_ok) {
        config_status_ = "NODATA:invalid-total-alpha:defaulted";
    }
    lambda_ = config_.lambda;
    if (!std::isfinite(lambda_) || lambda_ <= 0.0) {
        lambda_ = 1.0;
        config_status_ = "NODATA:invalid-lambda:defaulted";
    }
    double max_null = 0.0;
    for (const double p : null_p_) {
        max_null = std::max(max_null, p);
    }
    if (max_null > 0.0 && lambda_ * max_null >= 1.0) {
        lambda_ = 0.5 / max_null;
        config_status_ = "NODATA:lambda-times-null-prob-ge-1:clamped";
    }
}

void InvariantEProcessMonitor::observe(InvariantId id, bool breach) {
    const size_t index = static_cast<size_t>(id);
    if (index >= kInvariantCount) {
        return;
    }
    Process& process = processes_[index];
    ++process.observations;
    const double x = breach ? 1.0 : 0.0;
    process.breach_sum += x;

    if (config_.mode == EProcessMode::kHoeffding) {
        const double n = static_cast<double>(process.observations);
        const double exponent = lambda_ * process.breach_sum -
                                n * lambda_ * null_p_[index] -
                                n * lambda_ * lambda_ / 8.0;
        process.e_value = std::exp(std::min(exponent, 700.0));
    } else {
        const double factor = 1.0 + lambda_ * (x - null_p_[index]);
        process.e_value = std::min(process.e_value * factor, 1e300);
    }
    if (process.e_value >= 1.0 / alpha_[index]) {
        process.latched = true;
    }
}

void InvariantEProcessMonitor::observe_nodata(InvariantId id) {
    const size_t index = static_cast<size_t>(id);
    if (index >= kInvariantCount) {
        return;
    }
    ++processes_[index].nodata;
}

double InvariantEProcessMonitor::e_value(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount ? processes_[index].e_value : 0.0;
}

double InvariantEProcessMonitor::alpha(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount ? alpha_[index] : 0.0;
}

double InvariantEProcessMonitor::null_probability(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount ? null_p_[index] : 0.0;
}

bool InvariantEProcessMonitor::alarm(InvariantId id) const noexcept {
    return latched(id);
}

bool InvariantEProcessMonitor::latched(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount && processes_[index].latched;
}

std::string InvariantEProcessMonitor::reason(InvariantId id) const {
    if (!latched(id)) {
        return {};
    }
    std::ostringstream out;
    out << "LYAPUNOV_BREACH:" << invariant_name(id) << ":e_value=" << e_value(id)
        << ":alpha=" << alpha(id);
    return out.str();
}

uint32_t InvariantEProcessMonitor::observations(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount ? static_cast<uint32_t>(processes_[index].observations)
                                   : 0;
}

uint32_t InvariantEProcessMonitor::nodata_count(InvariantId id) const noexcept {
    const size_t index = static_cast<size_t>(id);
    return index < kInvariantCount ? processes_[index].nodata : 0;
}

void InvariantEProcessMonitor::reset() {
    processes_.fill(Process{});
}

/* ============================================================================
 * Wired production control loop (Plan 12 CP2/CP4/CP7)
 * ============================================================================ */

SetpointDeclaration AdaptiveControlLoop::declare_setpoint(const SetpointSpec& spec) {
    return setpoints_.declare(spec);
}

ControlSetpointResult AdaptiveControlLoop::write_setpoint(
    const ControlSetpointRequest& request) {
    ControlSetpointResult out;
    out.computation = setpoints_.compute(request.id, request.desired);
    if (!out.computation.ok) {
        out.status = out.computation.reason;
        out.nodata = out.computation.reason.rfind("NODATA:", 0) == 0
                         ? out.computation.reason
                         : "NODATA:" + out.computation.reason;
        return out;
    }
    const SetpointSpec* spec = setpoints_.get(request.id);
    if (spec == nullptr) {
        out.status = "NODATA:setpoint-spec-absent";
        out.nodata = out.status;
        return out;
    }

    CvrStateRow row;
    row.id = request.id;
    row.task_id = request.task_id;
    row.band = out.computation.band;
    row.state = request.ledger_state;
    row.owner = spec->owner;
    row.residual_f64 = out.computation.desired - out.computation.applied;
    row.setpoint_f64 = out.computation.applied;
    row.mde_f64 = spec->mde;
    row.deadband_f64 = spec->deadband;
    row.hysteresis_f64 = spec->hysteresis;
    row.estimate_f64 = request.estimate_f64;
    row.cov_f64 = request.cov_f64;
    row.regime = request.regime;
    row.spec_sha256 = spec->spec_sha256;
    row.updated_ns = request.updated_ns;
    out.row = row;
    out.row_built = true;

    if (writer_ == nullptr) {
        out.nodata = "NODATA:cvr-state-writer-absent";
        out.persist.nodata = out.nodata;
        out.status = out.nodata;
        return out;
    }

    out.persist = persist_cvr_state(*writer_, row);
    if (!out.persist.error.empty()) {
        out.status = out.persist.error;
        out.nodata = out.persist.error.rfind("NODATA:", 0) == 0 ? out.persist.error
                                                               : std::string();
        return out;
    }
    out.nodata = out.persist.nodata;
    out.status = out.persist.nodata.empty() ? "OK:cvr-state-written"
                                            : out.persist.nodata;
    return out;
}

ControlArbiterResult AdaptiveControlLoop::resolve_and_actuate(
    std::span<const ControllerProposal> proposals) {
    ControlArbiterResult out;
    out.action = arbiter_.resolve(proposals);
    if (!out.action.valid) {
        out.write.allowed = false;
        out.write.code = out.action.code;
        out.write.reason = out.action.reason;
        out.nodata = "NODATA:arbiter:" + out.action.code;
        return out;
    }
    ActuatorWrite write;
    write.actuator = out.action.actuator;
    write.value = out.action.value;
    write.control_receipt_sha256 = out.action.control_receipt_sha256;
    out.write = bus_.apply(out.action, write);
    if (!out.write.allowed) {
        out.nodata = "NODATA:actuator-write:" + out.write.code;
    }
    return out;
}

WriteVerdict AdaptiveControlLoop::actuate(const FinalAction& action,
                                          const ActuatorWrite& write) {
    return bus_.apply(action, write);
}

ControlCertifyResult AdaptiveControlLoop::certify_and_monitor(
    const ViabilityState& current, const ViabilityState& proposed,
    double kappa, double nu) {
    ControlCertifyResult out;
    out.lyap = lyapunov_.certify(current, proposed, kappa, nu);
    out.nodata_invariants = out.lyap.witness.nodata_invariants;

    for (size_t i = 0; i < kInvariantCount; ++i) {
        const InvariantId id = static_cast<InvariantId>(i);
        const LyapInvariantTerm& slot = out.lyap.witness.invariants[i];
        if (!slot.measured || !std::isfinite(slot.contribution)) {
            monitor_.observe_nodata(id);
            continue;
        }
        /* The e-process tests the null "no constraint breach": a hard-limit
         * violation, not a soft-margin excursion of the Lyapunov risk. */
        const bool breach = lyapunov_.invariant_breached(id, proposed);
        monitor_.observe(id, breach);
        if (monitor_.latched(id)) {
            out.monitor_alarm[i] = true;
            if (!lyapunov_.fallback_latched()) {
                (void)lyapunov_.latch_fallback(monitor_.reason(id));
            }
        }
    }

    out.fallback_latched = lyapunov_.fallback_latched();
    out.fallback_reason = lyapunov_.fallback_reason();
    if (out.fallback_latched) {
        if (!out.lyap.witness.certified) {
            out.status = out.lyap.witness.reason;
        } else if (out.lyap.witness.reason.rfind("LYAPUNOV_BREACH:", 0) == 0) {
            out.status = out.lyap.witness.reason;
        } else {
            out.status = "LYAPUNOV_BREACH:fallback-latched:" + out.fallback_reason;
        }
    } else {
        out.status = out.lyap.witness.reason;
        if (!out.nodata_invariants.empty()) {
            out.status += ":NODATA:" + out.nodata_invariants;
        }
    }
    return out;
}

ControlTickResult AdaptiveControlLoop::tick(const ControlTickRequest& request) {
    ControlTickResult out;
    auto add_nodata = [&out](const std::string& reason) {
        if (reason.empty()) {
            return;
        }
        if (!out.nodata.empty()) {
            out.nodata.push_back(';');
        }
        out.nodata += reason;
    };

    if (request.include_setpoint) {
        out.setpoint = write_setpoint(request.setpoint);
        add_nodata(out.setpoint.nodata);
        if (!out.setpoint.computation.ok) {
            out.ok = false;
            out.status = out.setpoint.status;
            return out;
        }
        if (out.setpoint.persist.error.rfind("RED:", 0) == 0) {
            out.ok = false;
            out.status = out.setpoint.persist.error;
            return out;
        }
    }

    if (request.include_certify) {
        out.certify = certify_and_monitor(request.current, request.proposed,
                                          request.kappa, request.nu);
        if (out.certify.fallback_latched) {
            out.ok = false;
            out.status = out.certify.status;
            return out;
        }
        if (!out.certify.lyap.witness.certified) {
            out.ok = false;
            out.status = out.certify.status;
            return out;
        }
    }

    if (!request.proposals.empty()) {
        out.arbitration = resolve_and_actuate(request.proposals);
        add_nodata(out.arbitration.nodata);
        if (!out.arbitration.write.allowed) {
            out.ok = false;
            out.status = out.arbitration.write.code.empty()
                             ? out.arbitration.action.code
                             : out.arbitration.write.code;
            return out;
        }
    }

    out.ok = true;
    out.status = out.nodata.empty() ? "CONTROL_OK" : "CONTROL_OK:" + out.nodata;
    return out;
}

/* ============================================================================
 * Band 1 queueing estimator (Plan 12 §17)
 * ============================================================================ */

void QueueingEstimator::observe(uint64_t seals, uint64_t queue_depth,
                                double sojourn_hours, uint64_t now_ns) {
    const double qd = static_cast<double>(queue_depth);
    if (!have_last_) {
        /* First observation is a timestamp/counter baseline only. */
        have_last_  = true;
        last_seals_ = seals;
        last_ns_    = now_ns;
        queue_      = qd;
        have_queue_ = true;
        if (std::isfinite(sojourn_hours) && sojourn_hours > 0.0) {
            sojourn_ = sojourn_hours;
        }
        return;
    }
    if (now_ns <= last_ns_) {
        return;
    }

    const uint64_t prev_seals = last_seals_;
    const uint64_t prev_ns    = last_ns_;
    last_seals_ = seals;
    last_ns_    = now_ns;

    const double dt_ns = static_cast<double>(now_ns - prev_ns);
    const double alpha = 1.0 - std::exp2(-dt_ns / static_cast<double>(kEwmaHalfLifeNs));

    if (!have_queue_) {
        queue_      = qd;
        have_queue_ = true;
    } else {
        queue_ += alpha * (qd - queue_);
    }

    const uint64_t delta_seals = (seals > prev_seals) ? (seals - prev_seals) : 0;
    const double   dt_hours    = dt_ns / 3.6e12;
    if (delta_seals == 0 || dt_hours <= 0.0) {
        return; /* 0 completions or 0 elapsed time is not a rate observation. */
    }

    const double instant_lambda  = static_cast<double>(delta_seals) / dt_hours;
    const double instant_sojourn = (std::isfinite(sojourn_hours) && sojourn_hours > 0.0)
                                       ? sojourn_hours
                                       : sojourn_;

    if (observations_ == 0) {
        lambda_     = instant_lambda;
        ref_lambda_ = instant_lambda;
        if (instant_sojourn > 0.0) {
            sojourn_ = instant_sojourn;
        }
        cusum_pos_ = 0.0;
        cusum_neg_ = 0.0;
    } else {
        lambda_ += alpha * (instant_lambda - lambda_);
        if (instant_sojourn > 0.0) {
            sojourn_ += alpha * (instant_sojourn - sojourn_);
        }
        if (ref_lambda_ > 0.0) {
            const double z = (instant_lambda - ref_lambda_) / ref_lambda_;
            cusum_pos_ = std::max(0.0, cusum_pos_ + z - kCusumSlack);
            cusum_neg_ = std::max(0.0, cusum_neg_ - z - kCusumSlack);
            if (cusum_pos_ >= kCusumAlarm || cusum_neg_ >= kCusumAlarm) {
                /* Regime shift: restart the filters at the current observation. */
                lambda_     = instant_lambda;
                ref_lambda_ = instant_lambda;
                if (instant_sojourn > 0.0) {
                    sojourn_ = instant_sojourn;
                }
                cusum_pos_ = 0.0;
                cusum_neg_ = 0.0;
                ++change_points_;
            }
        }
    }
    ++observations_;
}

QueueingSample QueueingEstimator::sample() const {
    QueueingSample s;
    s.lambda_seal_per_hour = lambda_;
    s.mean_sojourn_hours   = sojourn_;
    s.queue_depth          = queue_;
    if (observations_ < kMinObservations || !(lambda_ > 0.0) || !(sojourn_ > 0.0)) {
        s.measured      = false;
        s.nodata_reason = (observations_ == 0)
                              ? "NODATA:queueing-input-absent"
                              : "NODATA:queueing-insufficient-observations";
        return s;
    }
    s.wip = lambda_ * sojourn_;
    if (queue_ > 0.0 && s.wip + 1e-9 < queue_) {
        s.measured      = false;
        s.wip           = 0.0;
        s.nodata_reason = "NODATA:queueing-little-inconsistent";
        return s;
    }
    s.measured = true;
    return s;
}

void QueueingEstimator::reset() { *this = QueueingEstimator{}; }

/* ============================================================================
 * Band 1 — Fast Reflex Loop
 * ============================================================================ */

uint32_t CyberneticGovernor::compute_wip_cap(double lambda_seal, double l_target) noexcept {
    if (!std::isfinite(lambda_seal) || !std::isfinite(l_target) || lambda_seal <= 0.0 || l_target <= 0.0) {
        return kWipMin;
    }
    double raw = std::floor(lambda_seal * l_target);
    if (raw < static_cast<double>(kWipMin)) {
        return kWipMin;
    }
    if (raw > static_cast<double>(kWipMax)) {
        return kWipMax;
    }
    return static_cast<uint32_t>(raw);
}

FastReflexDecision CyberneticGovernor::evaluate_band1(const FastReflexSample& sample) {
    QueueingSample q;
    if (std::isfinite(sample.lambda_seal_per_hour) && sample.lambda_seal_per_hour > 0.0 &&
        std::isfinite(sample.l_target_hours) && sample.l_target_hours > 0.0) {
        q.lambda_seal_per_hour = sample.lambda_seal_per_hour;
        q.mean_sojourn_hours   = sample.l_target_hours;
        q.wip                  = sample.lambda_seal_per_hour * sample.l_target_hours;
        q.measured             = true;
    } else {
        q.nodata_reason = "NODATA:queueing-input-absent";
    }
    return evaluate_band1(sample, q);
}

FastReflexDecision CyberneticGovernor::evaluate_band1(const FastReflexSample& sample,
                                                      const QueueingSample& queueing) {
    FastReflexDecision d;
    d.trigger_arena_reset_trim = (sample.rss_mib >= kRssTrimMib);
    d.rss_ceiling_breached     = (sample.rss_mib >= kRssCeilingMib);
    d.engage_quiet_hours_offload = (sample.vram_mib > kVramCeilingMib) || (sample.temp_c >= kThermalCeilingC);

    d.queueing_measured = queueing.measured;
    d.lambda_seal_per_hour = queueing.lambda_seal_per_hour;
    d.mean_sojourn_hours   = queueing.mean_sojourn_hours;

    const bool have_lambda = std::isfinite(queueing.lambda_seal_per_hour) &&
                             queueing.lambda_seal_per_hour > 0.0;
    const bool have_w = std::isfinite(queueing.mean_sojourn_hours) &&
                        queueing.mean_sojourn_hours > 0.0;
    if (queueing.measured && have_lambda && have_w) {
        d.estimated_wip = queueing.lambda_seal_per_hour * queueing.mean_sojourn_hours;
        d.wip_cap = compute_wip_cap(queueing.lambda_seal_per_hour, queueing.mean_sojourn_hours);
    } else {
        /* No measured arrival rate or sojourn: fail safe to the floor and
         * report the missing input instead of inventing a rate and lead time.
         * Preserve the estimator's typed reason (absent input, too few
         * observations, Little cross-check failure); only fall back to the
         * generic reason when the sample carries none. */
        d.estimated_wip = 0.0;
        d.wip_cap = kWipMin;
        d.nodata_reason = queueing.nodata_reason.empty()
                              ? "NODATA:queueing-input-absent"
                              : queueing.nodata_reason;
    }

    /* U14 thermal / energy admission. A caller-measured temperature is
     * evaluated directly; when it is unmeasured the sampler reads the
     * injectable sysfs tree (CYBER_SYSFS_ROOT in tests). Proactive stepdown
     * shrinks local concurrency before the 76 C cliff; the hard lockout
     * withdraws local GPU work. An unreadable sensor stays NODATA and changes
     * nothing - it is never treated as 0 C. */
    cyber::hardware::ThermalEnergyInputs thermal_in;
    if (std::isfinite(sample.temp_c) && sample.temp_c > 0.0) {
        thermal_in.gpu_temp_c = sample.temp_c;
    }
    const cyber::hardware::ThermalEnergySample thermal =
        thermal_in.gpu_temp_c.has_value()
            ? cyber::hardware::evaluate_thermal_energy(thermal_in)
            : cyber::hardware::sample_thermal_energy();
    const cyber::hardware::ThermalAdmission admission =
        cyber::hardware::thermal_admission(thermal);
    if (admission.stepdown) {
        d.wip_cap = std::min(d.wip_cap, admission.local_concurrency_cap);
    }
    if (thermal.hard_thermal_lockout) {
        d.engage_quiet_hours_offload = true;
    }

    /* Production setpoint path: when the governor's wired registry owns the
     * WIP setpoint, the raw Band-1 cap passes through its clamp + deadband +
     * hysteresis before it is published. An empty registry keeps the legacy
     * raw cap (no silent setpoint is invented). */
    if (control_loop_.setpoints().get(CvrId::kWipCap) != nullptr) {
        const SetpointComputation sc = control_loop_.setpoints().compute(
            CvrId::kWipCap, static_cast<double>(d.wip_cap));
        if (sc.ok) {
            const long rounded = std::lround(sc.applied);
            if (rounded >= static_cast<long>(kWipMin) &&
                rounded <= static_cast<long>(kWipMax)) {
                d.wip_cap = static_cast<uint32_t>(rounded);
            }
        }
    }

    band1_wip_cap_ = d.wip_cap;

    /* Plan 12 CP1/CP8/CP12 production hook. The production Band-1 decision
     * feeds the measured queueing observation to StateEstimator (typed NODATA
     * when the caller has no measured sample), publishes the aligned belief
     * through DelayCompensator (disabled/NODATA until a receipt-delay producer
     * is attached) and observes the applied WIP setpoint for period-2/k
     * oscillation detection. None of these hooks fabricate a measurement or
     * alter the Band-1 decision when data is absent. */
    {
        auto& primitive_bus = plan12_production_bus();
        primitive_bus.observe_queueing(queueing.measured,
                                       queueing.lambda_seal_per_hour,
                                       queueing.mean_sojourn_hours,
                                       queueing.queue_depth);
        (void)primitive_bus.observe_control_signal(
            static_cast<SeriesId>(CvrId::kWipCap),
            static_cast<double>(d.wip_cap));
        (void)primitive_bus.align_belief(0, 0);
    }
    return d;
}

/* ============================================================================
 * Band 2 — Medium Tactical Loop
 * ============================================================================ */

double CyberneticGovernor::compute_plasma_q(uint32_t n_sealed,
                                            uint32_t n_rollbacks,
                                            uint32_t n_lease_conflicts) noexcept {
    const double num = 1.0 + static_cast<double>(n_sealed);
    const double den = 1.0 + static_cast<double>(n_rollbacks) + 0.5 * static_cast<double>(n_lease_conflicts);
    return num / den;
}

PlasmaStatus CyberneticGovernor::evaluate_plasma(uint32_t n_sealed,
                                                 uint32_t n_rollbacks,
                                                 uint32_t n_lease_conflicts,
                                                 uint64_t ts_ns) {
    PlasmaStatus st;
    st.q_stability = compute_plasma_q(n_sealed, n_rollbacks, n_lease_conflicts);

    /* Schmitt trigger: enter at q < 0.35, leave only at q > 0.55. */
    const bool was_quenched = plasma_quenched_;
    if (was_quenched) {
        if (st.q_stability > kPlasmaReleaseQ) {
            plasma_quenched_ = false;
        }
    } else if (st.q_stability < kPlasmaQuenchQ) {
        plasma_quenched_ = true;
    }
    st.quenched = plasma_quenched_;
    st.effective_wip_cap = effective_wip_cap();
    st.suspend_greenfield_fanout = st.quenched;
    st.dispatch_p0_stabilization = st.quenched;

    if (st.quenched && !was_quenched) {
        CyberTelemetryFrame frame{};
        cyber::core::LamportClock& clk = clock_ ? *clock_ : fallback_clock_;
        frame.lamport_seq    = clk.tick();
        frame.ts_ns          = (ts_ns != 0) ? ts_ns : cyber::core::now_ns();
        frame.event_kind     = CYBER_EVT_PLASMA_QUENCH;
        frame.source_cid     = 0;
        frame.target_cid     = 0;
        frame.flags          = CYBER_FLAG_PLASMA_QUENCH;
        frame.metric_q16     = static_cast<int64_t>(std::llround(st.q_stability * 65536.0));
        frame.payload_offset = 0;
        frame.payload_len    = 0;
        frame.crc32c         = cyber::core::crc32c_hw(&frame, offsetof(CyberTelemetryFrame, crc32c), 0);
        st.quench_frame      = frame;
    }

    return st;
}

std::unordered_map<std::string, uint32_t>
CyberneticGovernor::allocate_pillar_slots(uint32_t total_slots,
                                          const std::vector<PillarQuota>& pillars) {
    std::unordered_map<std::string, uint32_t> alloc;
    if (total_slots == 0 || pillars.empty()) {
        return alloc;
    }

    uint32_t assigned = 0;
    std::vector<uint32_t> min_slots(pillars.size(), 0);
    std::vector<uint32_t> max_slots(pillars.size(), total_slots);

    for (size_t i = 0; i < pillars.size(); ++i) {
        double mn = std::clamp(pillars[i].min_share, 0.0, 1.0);
        double mx = std::clamp(pillars[i].max_share, mn, 1.0);
        min_slots[i] = static_cast<uint32_t>(std::ceil(mn * static_cast<double>(total_slots)));
        max_slots[i] = static_cast<uint32_t>(std::floor(mx * static_cast<double>(total_slots)));
        if (max_slots[i] < min_slots[i] && mn > 0.0) {
            max_slots[i] = min_slots[i];
        }
    }

    /* Pass 1: honor minimums up to total_slots */
    for (size_t i = 0; i < pillars.size(); ++i) {
        uint32_t grant = std::min(min_slots[i], total_slots - assigned);
        alloc[pillars[i].name] = grant;
        assigned += grant;
    }

    /* Pass 2: distribute remaining slots without breaching max_slots */
    bool progress = true;
    while (assigned < total_slots && progress) {
        progress = false;
        for (size_t i = 0; i < pillars.size() && assigned < total_slots; ++i) {
            uint32_t& cur = alloc[pillars[i].name];
            if (cur < max_slots[i]) {
                ++cur;
                ++assigned;
                progress = true;
            }
        }
    }

    return alloc;
}

CircuitBreakerDecision CyberneticGovernor::record_failure_reason(std::string_view failure_reason,
                                                                 uint64_t ts_ns) {
    std::string key(failure_reason);
    auto& stamps = failure_timestamps_[key];
    stamps.push_back(ts_ns);

    /* Prune entries older than 10-minute sliding window */
    const uint64_t cutoff = (ts_ns > kByzantineWinNs) ? (ts_ns - kByzantineWinNs) : 0ULL;
    stamps.erase(
        std::remove_if(stamps.begin(), stamps.end(),
                       [cutoff](uint64_t t) { return t < cutoff; }),
        stamps.end());

    CircuitBreakerDecision d;
    d.failure_reason = key;
    d.count_in_window = static_cast<uint32_t>(stamps.size());
    d.tripped = (d.count_in_window >= kByzantineThresh);
    if (d.tripped) {
        d.immunization_task_id = "P0_IMMUNIZE::" + key + "::" +
                                 cyber::core::sha256_hex(key).substr(0, 12);
    }
    return d;
}

QuarantineDecision CyberneticGovernor::record_non_executed(std::string_view task_id,
                                                           NonExecutedReason reason) {
    uint32_t& attempts = quarantine_attempts_[std::string(task_id)];
    ++attempts;

    QuarantineDecision d;
    d.reason = reason;
    d.attempts = attempts;

    switch (attempts) {
        case 1:
            d.backoff_seconds = 5;
            d.escalate_engine_a = false;
            break;
        case 2:
            d.backoff_seconds = 30;
            d.escalate_engine_a = false;
            break;
        case 3:
            d.backoff_seconds = 120;
            d.escalate_engine_a = false;
            break;
        default:
            d.backoff_seconds = 120;
            d.escalate_engine_a = true;
            break;
    }

    return d;
}

void CyberneticGovernor::clear_quarantine(std::string_view task_id) {
    quarantine_attempts_.erase(std::string(task_id));
}

uint32_t CyberneticGovernor::effective_wip_cap() const noexcept {
    if (plasma_quenched_) {
        return 1u;
    }
    return std::clamp(band1_wip_cap_, kWipMin, kWipMax);
}

void CyberneticGovernor::enqueue_ready(std::string task_id) {
    ready_queue_.push_back(std::move(task_id));
}

std::vector<std::string> CyberneticGovernor::dispatch_available() {
    std::vector<std::string> dispatched;
    const uint32_t cap = effective_wip_cap();
    while (active_tasks_.size() < cap && !ready_queue_.empty()) {
        std::string next = std::move(ready_queue_.front());
        ready_queue_.erase(ready_queue_.begin());
        active_tasks_.push_back(next);
        dispatched.push_back(std::move(next));
    }
    return dispatched;
}

bool CyberneticGovernor::complete_active(std::string_view task_id) {
    auto it = std::find(active_tasks_.begin(), active_tasks_.end(), task_id);
    if (it == active_tasks_.end()) {
        return false;
    }
    active_tasks_.erase(it);
    return true;
}

/* ============================================================================
 * Band 3 — Slow Strategic Loop (Second-Order MetaGovernor Stop Authority)
 * ============================================================================ */

StopAuthorityDecision CyberneticGovernor::evaluate_stop_authority(const StopAuthorityInput& in) {
    StopAuthorityDecision d;
    std::string digest_material = in.git_head + "|" + in.kg_digest + "|" +
                                  in.reward_digest + "|" + in.open_gan_digest;
    d.invariant_digest = cyber::core::sha256_hex(digest_material);

    if (d.invariant_digest == last_invariant_digest_) {
        ++digest_repeat_count_;
    } else {
        last_invariant_digest_ = d.invariant_digest;
        digest_repeat_count_ = 1;
    }
    d.digest_repeat_count = digest_repeat_count_;

    if (in.operator_latched) {
        d.state = StopAuthorityState::STOPPED_OPERATOR_LATCHED;
        return d;
    }

    if (in.consecutive_t3_green >= 3 &&
        in.open_crit_high == 0 &&
        in.unscheduled_nodata == 0 &&
        in.all_gates_green) {
        d.state = StopAuthorityState::CONVERGED_BEST_ACHIEVABLE;
        return d;
    }

    if (digest_repeat_count_ >= 3) {
        d.state = StopAuthorityState::STOPPED_FIXED_POINT;
        return d;
    }

    if (digest_repeat_count_ == 2) {
        d.state = StopAuthorityState::REPLAN_REVERSE_ANNEAL;
        return d;
    }

    if (in.unscheduled_nodata > 0) {
        d.state = StopAuthorityState::CONTINUE_NODATA_OPEN;
        return d;
    }

    d.state = StopAuthorityState::CONTINUE_BARS_OPEN;
    return d;
}

/* ============================================================================
 * U17 - 5-rung graceful degradation ladder (Plan 30 §6.17)
 * ============================================================================ */

std::string_view degradation_rung_name(DegradationRung rung) noexcept {
    switch (rung) {
        case DegradationRung::Rung0_FullFrontier:     return "Rung0_FullFrontier";
        case DegradationRung::Rung1_CloudSleepMode:   return "Rung1_CloudSleepMode";
        case DegradationRung::Rung2_LocalAirGapped:   return "Rung2_LocalAirGapped";
        case DegradationRung::Rung3_DeterministicOps: return "Rung3_DeterministicOps";
        case DegradationRung::Rung4_SafeQuiesce:      return "Rung4_SafeQuiesce";
    }
    return "Rung4_SafeQuiesce";
}

namespace {

/* The documented truth table, in one place:
 *
 *   disk_ok && db_ok   cloud_ok   local_gpu_allowed   rung
 *   -------------------------------------------------------
 *   yes                yes        yes                 Rung0 FullFrontier
 *   yes                yes        no                  Rung1 CloudSleepMode
 *   yes                no         yes                 Rung2 LocalAirGapped
 *   yes                no         no                  Rung3 DeterministicOps
 *   no (either)        -          -                   Rung4 SafeQuiesce
 *
 * Losing the ledger or the disk outranks every other consideration: a
 * productive cycle that cannot persist its receipt is not productive. */
DegradationRung classify_degradation_rung(const DegradationInputs& in) noexcept {
    if (!in.db_ok || !in.disk_ok) return DegradationRung::Rung4_SafeQuiesce;
    if (in.cloud_ok) {
        return in.local_gpu_allowed ? DegradationRung::Rung0_FullFrontier
                                    : DegradationRung::Rung1_CloudSleepMode;
    }
    return in.local_gpu_allowed ? DegradationRung::Rung2_LocalAirGapped
                                : DegradationRung::Rung3_DeterministicOps;
}

DegradationPlan plan_for_rung(DegradationRung rung, const DegradationInputs& in) noexcept {
    DegradationPlan plan;
    plan.rung = rung;
    const std::string hour_note =
        in.local_hour_24 >= 0
            ? std::string("hour=") + std::to_string(in.local_hour_24)
            : std::string("NODATA:local-hour-unreadable");

    if (rung == DegradationRung::Rung4_SafeQuiesce) {
        plan.reason = std::string(in.disk_ok ? "db-write-fatal" : "disk-reserve-breach") +
                      ";" + hour_note;
        plan.deterministic_tasks = {"flush.receipts", "alert.operator_inbox"};
        return plan;
    }

    plan.reason = std::string(in.cloud_ok ? "cloud-ok" : "cloud-unavailable") + ";" +
                  (in.local_gpu_allowed ? "local-gpu-ok" : "local-gpu-blocked") + ";" +
                  hour_note;

    switch (plan.rung) {
        case DegradationRung::Rung0_FullFrontier:
            plan.llm_dispatch_allowed = true;
            plan.local_gpu_allowed    = true;
            plan.writes_allowed       = true;
            break;
        case DegradationRung::Rung1_CloudSleepMode:
            /* Cloud and CPU continue at full speed; the local GPU is drained. */
            plan.llm_dispatch_allowed = true;
            plan.local_gpu_allowed    = false;
            plan.writes_allowed       = true;
            plan.deterministic_tasks  = {"lmstudio.unload_local"};
            break;
        case DegradationRung::Rung2_LocalAirGapped:
            plan.llm_dispatch_allowed = true;
            plan.local_gpu_allowed    = true;
            plan.writes_allowed       = true;
            break;
        case DegradationRung::Rung3_DeterministicOps:
            /* Zero LLM calls: no network, no GPU, productive maintenance only. */
            plan.llm_dispatch_allowed      = false;
            plan.local_gpu_allowed         = false;
            plan.writes_allowed            = true; /* receipts of the maintenance pass */
            plan.deterministic_maintenance = true;
            plan.deterministic_tasks       = {"w13.lsp", "mem05.gc", "w4.fuzz",
                                             "w6.z3",  "w7.gaps",  "u12.backup"};
            break;
        case DegradationRung::Rung4_SafeQuiesce:
            /* Stop writes, flush what is already sealed, page the operator. */
            break;
    }
    return plan;
}

} // namespace

DegradationPlan evaluate_degradation_rung(const DegradationInputs& in) noexcept {
    return plan_for_rung(classify_degradation_rung(in), in);
}

DegradationInputs probe_degradation_inputs(bool cloud_ok, int local_hour_24,
                                           bool thermal_lockout, bool disk_ok,
                                           bool db_ok) noexcept {
    DegradationInputs in;
    in.cloud_ok      = cloud_ok;
    in.disk_ok       = disk_ok;
    in.db_ok         = db_ok;
    in.local_hour_24 = local_hour_24 >= 0 ? local_hour_24
                                         : cyber::fleet::current_local_hour_24();
    /* A clock we cannot read cannot prove the machine is awake, so it never
     * authorizes the GPU.  The sleep window itself is defined once, in
     * lmstudio.hpp (21:00-09:00 local). */
    in.local_gpu_allowed = in.local_hour_24 >= 0 &&
                           !cyber::fleet::quiet_hours_at(in.local_hour_24) &&
                           !thermal_lockout;
    return in;
}

DegradationLadder::DegradationLadder() {
    /* One built-in deterministic task, always available at Rung3: return the
     * allocator's free arenas to the kernel.  CPU-only, no socket, no GPU. */
    register_task("memory.trim_allocator", MaintenanceTaskClass::Deterministic,
                  [](std::string* nodata) {
                      (void)nodata;
#if defined(__GLIBC__)
                      (void)::malloc_trim(0);
                      return true;
#else
                      if (nodata != nullptr) *nodata = "NODATA:malloc-trim-unsupported";
                      return false;
#endif
                  });
}

void DegradationLadder::register_task(std::string name, MaintenanceTaskClass klass,
                                      DeterministicTask task) {
    if (name.empty() || !task) return;
    for (auto& registered : tasks_) {
        if (registered.name == name) {
            registered.klass = klass;
            registered.fn    = std::move(task);
            return;
        }
    }
    tasks_.push_back(RegisteredTask{std::move(name), klass, std::move(task)});
}

DegradationPlan DegradationLadder::evaluate(const DegradationInputs& in) noexcept {
    DegradationPlan plan = evaluate_degradation_rung(in);
    last_rung_           = plan.rung;
    return plan;
}

DegradationReceipt DegradationLadder::run(const DegradationPlan& plan, uint64_t now_ns) {
    DegradationReceipt receipt;
    receipt.rung = plan.rung;

    for (const std::string& name : plan.deterministic_tasks) {
        const RegisteredTask* task = nullptr;
        for (const auto& registered : tasks_) {
            if (registered.name == name) {
                task = &registered;
                break;
            }
        }
        if (task == nullptr) {
            receipt.skipped.push_back(name + ":NODATA:task-unwired");
            ++receipt.counters.maintenance_tasks_skipped;
            continue;
        }
        /* The cut-wire: a task may not smuggle a socket or the GPU into a rung
         * that forbids it, whatever name it was registered under. */
        if (task->klass == MaintenanceTaskClass::Network && !plan.llm_dispatch_allowed) {
            receipt.skipped.push_back(name + ":U17-forbids-network");
            ++receipt.counters.maintenance_tasks_skipped;
            continue;
        }
        if (task->klass == MaintenanceTaskClass::Gpu && !plan.local_gpu_allowed) {
            receipt.skipped.push_back(name + ":U17-forbids-gpu");
            ++receipt.counters.maintenance_tasks_skipped;
            continue;
        }

        std::string nodata;
        const bool  ok = task->fn(&nodata);
        if (task->klass == MaintenanceTaskClass::Network) ++receipt.counters.network_calls;
        if (task->klass == MaintenanceTaskClass::Gpu) ++receipt.counters.gpu_calls;
        if (ok) {
            receipt.completed.push_back(name);
            ++receipt.counters.maintenance_tasks_run;
        } else {
            receipt.skipped.push_back(name + ":" +
                                      (nodata.empty() ? "NODATA:task-failed" : nodata));
            ++receipt.counters.maintenance_tasks_skipped;
        }
    }

    if (!receipt.skipped.empty()) {
        receipt.nodata_reason = "NODATA:u17-tasks-skipped:" +
                                std::to_string(receipt.counters.maintenance_tasks_skipped);
    }

    std::ostringstream material;
    material << degradation_rung_name(receipt.rung) << '|' << now_ns;
    for (const auto& done : receipt.completed) material << "|+" << done;
    for (const auto& skip : receipt.skipped) material << "|-" << skip;
    material << "|net=" << receipt.counters.network_calls
             << "|gpu=" << receipt.counters.gpu_calls
             << "|run=" << receipt.counters.maintenance_tasks_run;
    receipt.receipt_sha256 = cyber::core::sha256_hex(material.str());

    last_rung_           = plan.rung;
    last_receipt_sha256_ = receipt.receipt_sha256;
    return receipt;
}

/* ============================================================================
 * U17 rung hysteresis (REQ-30-38): the stable rung is what work is admitted
 * against.  Worsening needs 2 consecutive ticks, improving needs 8, so a
 * one-tick flap never oscillates and a capability that just reappeared is not
 * trusted until it has held.
 * ============================================================================ */

HystereticDegradationLadder::HystereticDegradationLadder(RungHysteresisPolicy policy) noexcept
    : policy_(policy) {}

DegradationPlan HystereticDegradationLadder::evaluate(const DegradationInputs& in) noexcept {
    const DegradationRung observed = classify_degradation_rung(in);
    observed_ = observed;

    if (!initialized_) {
        /* Cold start: no history, so no hysteresis.  The rung is a measurement
         * of the first tick, not a held claim. */
        initialized_     = true;
        stable_          = observed;
        candidate_       = observed;
        candidate_ticks_ = 0;
        return plan_for_rung(stable_, in);
    }

    if (observed == stable_) {
        /* The observation agrees with the held rung: any pending candidate is
         * stale and the tick counters reset. */
        candidate_       = observed;
        candidate_ticks_ = 0;
        return plan_for_rung(stable_, in);
    }

    if (observed == candidate_) {
        ++candidate_ticks_;
    } else {
        candidate_       = observed;
        candidate_ticks_ = 1;
    }

    const uint32_t needed =
        (observed > stable_) ? policy_.demote_ticks : policy_.promote_ticks;
    if (candidate_ticks_ >= needed) {
        stable_          = observed;
        candidate_ticks_ = 0;
        ++transitions_;
    }
    return plan_for_rung(stable_, in);
}

DegradationReceipt HystereticDegradationLadder::run(const DegradationPlan& plan,
                                                    uint64_t now_ns) {
    return ladder_.run(plan, now_ns);
}

void HystereticDegradationLadder::register_task(std::string name, MaintenanceTaskClass klass,
                                                DeterministicTask task) {
    ladder_.register_task(std::move(name), klass, std::move(task));
}

} // namespace cyber::control
