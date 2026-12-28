// W21 - Hardware-PMU microarchitecture-guided kernel auto-synthesizer.
// See include/cyber/pmu_synth.hpp for the contract.

#include "cyber/pmu_synth.hpp"

#include "cyber/core.hpp"
#include "cyber/parity_graveyard.hpp"
#include "cyber/statistics.hpp"

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace cyber::hw {
namespace detail {

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

double mean_of(const std::vector<double>& values) noexcept {
    if (values.empty()) return kNaN;
    double sum = 0.0;
    for (const double v : values) sum += v;
    return sum / static_cast<double>(values.size());
}

// Canonical, locale-independent double rendering for the receipt hash.
// Non-finite values are bound as named literals so a typed absence (NaN) is
// hashed as a typed absence and never as a number or as an infinity.
std::string canonical_double(double value) {
    if (std::isnan(value)) return "nan";
    if (std::isinf(value)) return value > 0.0 ? "inf" : "-inf";
    char buffer[40];
    std::snprintf(buffer, sizeof buffer, "%.17g", value);
    return std::string(buffer);
}

void seal(KernelSynthReceipt& receipt) {
    std::string claim;
    claim.reserve(320);
    claim += "W21|";
    claim += receipt.kernel_symbol;
    claim += '|';
    claim += micro_arch_bottleneck_name(receipt.diagnosed);
    claim += "|ipc=";
    claim += canonical_double(receipt.baseline_ipc);
    claim += ',';
    claim += canonical_double(receipt.candidate_ipc);
    claim += "|llc=";
    claim += canonical_double(receipt.baseline_llc_miss_rate);
    claim += ',';
    claim += canonical_double(receipt.candidate_llc_miss_rate);
    claim += "|speedup=";
    claim += canonical_double(receipt.speedup_ratio);
    claim += "|joules=";
    claim += canonical_double(receipt.joules_ratio);
    claim += "|gates=";
    claim += receipt.scalar_bit_parity_ok ? '1' : '0';
    claim += receipt.zero_alloc_ok ? '1' : '0';
    claim += receipt.non_lto_ymm_audit_ok ? '1' : '0';
    claim += receipt.tost_holm_ok ? '1' : '0';
    claim += '|';
    claim += receipt.verdict;
    claim += '|';
    claim += receipt.rejection_reason;
    receipt.receipt_sha256 = cyber::core::sha256_hex(claim);
}

} // namespace detail

const char* micro_arch_bottleneck_name(MicroArchBottleneck bottleneck) noexcept {
    switch (bottleneck) {
        case MicroArchBottleneck::NoData:                return "NoData";
        case MicroArchBottleneck::L1dBound:               return "L1dBound";
        case MicroArchBottleneck::LlcMemoryBound:        return "LlcMemoryBound";
        case MicroArchBottleneck::BranchMispredictBound: return "BranchMispredictBound";
        case MicroArchBottleneck::FrontendBound:          return "FrontendBound";
        case MicroArchBottleneck::AluPortBound:           return "AluPortBound";
        case MicroArchBottleneck::AllocBound:             return "AllocBound";
    }
    return "NoData";
}

std::optional<double> ipc(const PmuCounters& counters) noexcept {
    if (!counters.cycles || !counters.instructions || *counters.cycles == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.instructions) /
           static_cast<double>(*counters.cycles);
}

std::optional<double> l1d_miss_rate(const PmuCounters& counters) noexcept {
    if (!counters.l1d_misses || !counters.instructions || *counters.instructions == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.l1d_misses) /
           static_cast<double>(*counters.instructions);
}

std::optional<double> llc_miss_rate(const PmuCounters& counters) noexcept {
    if (!counters.llc_misses || !counters.instructions || *counters.instructions == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.llc_misses) /
           static_cast<double>(*counters.instructions);
}

std::optional<double> branch_miss_rate(const PmuCounters& counters) noexcept {
    if (!counters.branch_misses || !counters.instructions ||
        *counters.instructions == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.branch_misses) /
           static_cast<double>(*counters.instructions);
}

std::optional<double> frontend_stall_fraction(const PmuCounters& counters) noexcept {
    if (!counters.frontend_stalls || !counters.cycles || *counters.cycles == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.frontend_stalls) /
           static_cast<double>(*counters.cycles);
}

std::optional<double> alloc_event_rate(const PmuCounters& counters) noexcept {
    if (!counters.alloc_events || !counters.instructions ||
        *counters.instructions == 0) {
        return std::nullopt;
    }
    return static_cast<double>(*counters.alloc_events) /
           static_cast<double>(*counters.instructions);
}

MicroArchBottleneck classify_bottleneck(const PmuCounters& counters) noexcept {
    // cycles + instructions are the minimum evidence: without both there is
    // no rate to classify and the answer is typed absence.
    if (!counters.cycles || !counters.instructions || *counters.cycles == 0 ||
        *counters.instructions == 0) {
        return MicroArchBottleneck::NoData;
    }
    const double cycles       = static_cast<double>(*counters.cycles);
    const double instructions = static_cast<double>(*counters.instructions);
    const double ipc_value    = instructions / cycles;

    // A counter is only consulted when it is present; a measured 0 simply
    // fails its threshold and never stands in for an absent counter.
    if (counters.alloc_events) {
        const double rate = static_cast<double>(*counters.alloc_events) / instructions;
        if (rate >= kAllocEventsPerInstruction) return MicroArchBottleneck::AllocBound;
    }
    if (counters.llc_misses) {
        const double rate = static_cast<double>(*counters.llc_misses) / instructions;
        if (rate >= kLlcMissPerInstruction) return MicroArchBottleneck::LlcMemoryBound;
    }
    if (counters.branch_misses) {
        const double rate = static_cast<double>(*counters.branch_misses) / instructions;
        if (rate >= kBranchMispredictPerInstr) {
            return MicroArchBottleneck::BranchMispredictBound;
        }
    }
    if (counters.l1d_misses) {
        const double rate = static_cast<double>(*counters.l1d_misses) / instructions;
        if (rate >= kL1dMissPerInstruction) return MicroArchBottleneck::L1dBound;
    }
    if (counters.frontend_stalls) {
        const double fraction = static_cast<double>(*counters.frontend_stalls) / cycles;
        if (fraction >= kFrontendStallFraction) return MicroArchBottleneck::FrontendBound;
    }

    // IPC-only model fallbacks, explicitly labelled as a model: no port or
    // dependency counter exists in this injected set.
    if (ipc_value >= kAluSaturatedIpc) return MicroArchBottleneck::AluPortBound;
    if (ipc_value < kLowIpc) return MicroArchBottleneck::FrontendBound;
    return MicroArchBottleneck::NoData;
}

PmuCounters counters_from_snapshot(const PmuCounterSnapshot& snapshot) noexcept {
    PmuCounters counters;
    counters.cycles        = snapshot.cycles;
    counters.instructions  = snapshot.instructions;
    counters.l1d_misses    = snapshot.l1d_misses;
    counters.llc_misses    = snapshot.llc_misses;
    counters.branch_misses = snapshot.branch_misses;
    // frontend_stalls / alloc_events / energy_microjoules have no perf source
    // in the snapshot: they stay typed absent instead of being filled with 0.
    return counters;
}

std::optional<double> ipc(const PmuCounterSnapshot& snapshot) noexcept {
    return ipc(counters_from_snapshot(snapshot));
}

MicroArchBottleneck classify_bottleneck(const PmuCounterSnapshot& snapshot) noexcept {
    return classify_bottleneck(counters_from_snapshot(snapshot));
}

std::string_view bottleneck_nodata_reason(const PmuCounterSnapshot& snapshot) noexcept {
    const PmuCounters counters = counters_from_snapshot(snapshot);
    if (!counters.measured_any()) return kPmuSynthNoDataUnavailable;
    if (classify_bottleneck(counters) == MicroArchBottleneck::NoData) {
        return kPmuSynthNoDataInconclusive;
    }
    return {};
}

bool default_graveyard_reject(std::string_view pattern_id) noexcept {
    return cyber::parity::is_retired(pattern_id);
}

KernelSynthReceipt gate_candidate(const KernelSynthRequest& request,
                                  const CandidateKernel& candidate,
                                  const KernelSynthHooks& hooks,
                                  const KernelSynthPolicy& policy) {
    KernelSynthReceipt receipt;
    receipt.kernel_symbol = request.kernel_symbol;
    receipt.diagnosed    = classify_bottleneck(request.baseline);

    // Required evidence first: absent cycles/instructions is
    // NODATA:pmu-unavailable, and every measurement field stays NaN.
    if (!request.baseline.has_rate_counters()) {
        receipt.verdict          = std::string(kPmuSynthNoDataUnavailable);
        receipt.rejection_reason = receipt.verdict;
        detail::seal(receipt);
        return receipt;
    }

    receipt.baseline_ipc           = ipc(request.baseline).value_or(kNoMeasurement);
    receipt.candidate_ipc          = ipc(candidate.counters).value_or(kNoMeasurement);
    receipt.baseline_llc_miss_rate  = llc_miss_rate(request.baseline).value_or(kNoMeasurement);
    receipt.candidate_llc_miss_rate = llc_miss_rate(candidate.counters).value_or(kNoMeasurement);

    if (request.baseline.energy_microjoules && candidate.counters.energy_microjoules &&
        *request.baseline.energy_microjoules > 0 &&
        *candidate.counters.energy_microjoules > 0) {
        receipt.joules_ratio =
            static_cast<double>(*candidate.counters.energy_microjoules) /
            static_cast<double>(*request.baseline.energy_microjoules);
    }

    if (receipt.diagnosed == MicroArchBottleneck::NoData) {
        // Counters exist but nothing crosses a documented line: honest
        // inconclusive classification, not "PMU unavailable".
        receipt.verdict          = std::string(kPmuSynthNoDataInconclusive);
        receipt.rejection_reason = receipt.verdict;
        detail::seal(receipt);
        return receipt;
    }

    // Paired timing: speedup and the TOST-style non-inferiority +
    // superiority gate.  Unequal lengths cannot be paired -> no claim.
    if (!request.baseline_ns.empty() &&
        request.baseline_ns.size() == candidate.candidate_ns.size() &&
        request.baseline_ns.size() >= 2) {
        const double mean_baseline  = detail::mean_of(request.baseline_ns);
        const double mean_candidate = detail::mean_of(candidate.candidate_ns);
        if (mean_baseline > 0.0 && mean_candidate > 0.0) {
            receipt.speedup_ratio = mean_baseline / mean_candidate;
        }
        const double margin = policy.tost_margin * mean_baseline;
        const cyber::stats::TostResult tost = cyber::stats::tost_paired(
            request.baseline_ns.data(), candidate.candidate_ns.data(),
            request.baseline_ns.size(), margin, policy.alpha);
        // Lower one-sided test: rejects "candidate is worse by the margin".
        // ci_lo > 0 is the paired lower confidence bound on the gain.  The
        // upper equivalence test is deliberately NOT required: a genuine
        // large win would (correctly) fail equivalence.  One pre-registered
        // primary axis, so Holm's correction is the identity here.
        receipt.tost_holm_ok = tost.valid && tost.p_lower < policy.alpha && tost.ci_lo > 0.0;
    }

    receipt.scalar_bit_parity_ok  = candidate.scalar_bit_parity_ok;
    receipt.zero_alloc_ok        = candidate.heap_allocs <= policy.max_heap_allocs;
    receipt.non_lto_ymm_audit_ok  = candidate.non_lto_ymm_audit_ok;

    std::string reason;
    if (policy.require_target_match && candidate.aims_at != receipt.diagnosed) {
        reason = "RED:target-mismatch";
    } else if (hooks.is_banned && hooks.is_banned(candidate.name)) {
        reason = "RED:graveyard-pattern-banned";
    } else if (!receipt.scalar_bit_parity_ok) {
        reason = "RED:scalar-bit-parity";
    } else if (!receipt.zero_alloc_ok) {
        reason = "RED:heap-alloc";
    } else if (!receipt.non_lto_ymm_audit_ok) {
        reason = "RED:non-lto-ymm";
    } else if (!receipt.tost_holm_ok) {
        reason = "RED:tost";
    } else if (!(receipt.speedup_ratio >= policy.min_speedup)) {
        reason = "RED:below-mde";
    } else if (policy.require_energy_measurement && !std::isfinite(receipt.joules_ratio)) {
        reason = "NODATA:energy-unmeasured";
    } else if (std::isfinite(receipt.joules_ratio) &&
               receipt.joules_ratio > policy.max_joules_ratio) {
        reason = "RED:energy-regression";
    }

    if (reason.empty()) {
        receipt.verdict = "PROMOTED";
    } else {
        receipt.verdict = reason.rfind("NODATA:", 0) == 0 ? reason : "GRAVEYARDED";
        receipt.rejection_reason = reason;
    }
    detail::seal(receipt);
    return receipt;
}

KernelSynthReceipt synthesize_kernel(const KernelSynthRequest& request,
                                     const KernelSynthHooks& hooks,
                                     const KernelSynthPolicy& policy) {
    if (hooks.synthesize == nullptr) {
        KernelSynthReceipt receipt;
        receipt.kernel_symbol    = request.kernel_symbol;
        receipt.verdict          = "NODATA:synthesis-hook-absent";
        receipt.rejection_reason = receipt.verdict;
        detail::seal(receipt);
        return receipt;
    }
    const std::optional<CandidateKernel> candidate = hooks.synthesize(request);
    if (!candidate) {
        KernelSynthReceipt receipt;
        receipt.kernel_symbol    = request.kernel_symbol;
        receipt.verdict          = "NODATA:no-candidate";
        receipt.rejection_reason = receipt.verdict;
        detail::seal(receipt);
        return receipt;
    }
    return gate_candidate(request, *candidate, hooks, policy);
}

PmuSynthDescriptor w21_descriptor() noexcept {
    return PmuSynthDescriptor{
        "W21",
        "P31-L12.6",
        "REQ-31-50",
        kPmuSynthNoDataUnavailable,
        "w21_pmu_synth_canary",
    };
}

bool w21_canary() noexcept {
    KernelSynthRequest request;
    request.kernel_symbol = "w21_canary_kernel";
    request.baseline.cycles       = 1000;
    request.baseline.instructions = 1000;
    request.baseline.branch_misses = 100; // 0.10 / instruction
    if (classify_bottleneck(request.baseline) !=
        MicroArchBottleneck::BranchMispredictBound) {
        return false;
    }

    // Absent counters: typed absence, never a measured zero.
    const PmuCounters absent{};
    if (classify_bottleneck(absent) != MicroArchBottleneck::NoData) return false;
    if (ipc(absent).has_value() || llc_miss_rate(absent).has_value()) return false;

    const KernelSynthReceipt nodata =
        gate_candidate(KernelSynthRequest{}, CandidateKernel{});
    if (nodata.verdict != "NODATA:pmu-unavailable") return false;
    if (!std::isnan(nodata.baseline_llc_miss_rate) || !std::isnan(nodata.speedup_ratio)) {
        return false;
    }

    // Honest candidate: faster paired samples, parity, zero allocs, audit ok.
    request.baseline_ns = {100, 101, 99, 100, 100, 101, 99, 100, 100, 101};
    CandidateKernel candidate;
    candidate.name                = "w21_canary_soa";
    candidate.aims_at             = MicroArchBottleneck::BranchMispredictBound;
    candidate.scalar_bit_parity_ok = true;
    candidate.non_lto_ymm_audit_ok = true;
    candidate.heap_allocs         = 0;
    candidate.counters            = request.baseline;
    candidate.counters.branch_misses = 10;
    candidate.candidate_ns = {90, 91, 89, 90, 90, 91, 89, 90, 90, 91};
    const KernelSynthReceipt promoted = gate_candidate(request, candidate);
    if (promoted.verdict != "PROMOTED") return false;
    if (!(promoted.speedup_ratio > 1.0)) return false;

    // Retired mechanism: the compiled graveyard rejects it.
    candidate.name = "smt-sibling-avx2";
    const KernelSynthReceipt banned = gate_candidate(request, candidate);
    if (banned.verdict != "GRAVEYARDED" ||
        banned.rejection_reason != "RED:graveyard-pattern-banned") {
        return false;
    }
    return true;
}

} // namespace cyber::hw
