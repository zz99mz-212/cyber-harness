// Plan 31 Wave 12, lane P31-L12.6: W21 PMU microarchitecture-guided kernel
// auto-synthesizer + W22 conjecture-to-benchmark invention loop.
//
// Standalone: both lane modules are compiled into this TU (the parent lane owns
// the Makefile registration of src/control/{pmu_synth,benchmark_inventor}.cpp
// and of this test), so
//   make build/test_pmu_synth_benchmark_inventor && ./build/test_pmu_synth_benchmark_inventor
// works without editing the Makefile - the same pattern as test_model_lab.cpp.
//
// What is checked:
// W21  1. absent counters -> NoData / NODATA:pmu-unavailable, and every
//         measurement field is NaN, never 0.0;
//      2. a documented bottleneck classification on synthetic counters,
//         including measured zeros (0 is a measurement, not absence);
//      3. a banned graveyard pattern is rejected (compiled ledger + custom
//         hook), and an honest bit-parity / zero-alloc / TOST candidate is
//         PROMOTED;
//      4. each gate has a cut-wire: parity, heap alloc, %ymm audit, TOST,
//         MDE, energy;
//      5. the synthesis hook is honoured and its refusals are typed NODATA.
// W22  6. an honest improvement seals (pre-registered MDE/power/n, kill line,
//         e-value >= 1/alpha);
//      7. a label-leaking "miracle" candidate is caught
//         (HELD:GOODHART_OVERFIT) and a distractor-echoing one is
//         RED:distractor-leak;
//      8. a benchmark with a strawman control is RED:control-failed;
//      9. the kill line and the pre-registration are parsed, never guessed;
//     10. registration hooks name the lane and the canaries pass.

#include "cyber/benchmark_inventor.hpp"
#include "cyber/pmu_synth.hpp"

#include "scratch_root.hpp"

#include "../src/control/benchmark_inventor.cpp"
#include "../src/control/pmu_synth.cpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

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

constexpr double kNaN = std::numeric_limits<double>::quiet_NaN();

// ---------------------------------------------------------------------------
// W21 fixtures
// ---------------------------------------------------------------------------

using cyber::hw::CandidateKernel;
using cyber::hw::KernelSynthHooks;
using cyber::hw::KernelSynthPolicy;
using cyber::hw::KernelSynthReceipt;
using cyber::hw::KernelSynthRequest;
using cyber::hw::MicroArchBottleneck;
using cyber::hw::PmuCounters;

std::vector<double> samples(double base) {
    return {base, base + 1.0, base - 1.0, base, base, base + 1.0,
            base - 1.0, base, base, base + 1.0};
}

PmuCounters branch_heavy() {
    PmuCounters c;
    c.cycles       = 1'000'000;
    c.instructions = 1'000'000;
    c.branch_misses = 100'000; // 0.10 / instruction
    return c;
}

CandidateKernel honest_candidate() {
    CandidateKernel c;
    c.name                 = "w21_honest_soa";
    c.aims_at              = MicroArchBottleneck::BranchMispredictBound;
    c.scalar_bit_parity_ok = true;
    c.non_lto_ymm_audit_ok  = true;
    c.heap_allocs          = 0;
    c.counters.cycles      = 900'000;
    c.counters.instructions = 1'000'000;
    c.counters.branch_misses = 10'000;
    c.candidate_ns         = samples(90.0);
    return c;
}

KernelSynthRequest honest_request() {
    KernelSynthRequest r;
    r.kernel_symbol = "aos_branchy_kernel";
    r.baseline      = branch_heavy();
    r.baseline_ns   = samples(100.0);
    return r;
}

bool ban_everything(std::string_view) noexcept { return true; }

std::optional<CandidateKernel> synth_honest(const KernelSynthRequest&) noexcept {
    return honest_candidate();
}

std::optional<CandidateKernel> synth_refuse(const KernelSynthRequest&) noexcept {
    return std::nullopt;
}

void test_w21_absent_counters() {
    const PmuCounters absent{};
    check(cyber::hw::classify_bottleneck(absent) == MicroArchBottleneck::NoData,
          "W21 absent counters classify NoData");
    check(!cyber::hw::ipc(absent).has_value(), "W21 absent counters: IPC is not 0.0");
    check(!cyber::hw::llc_miss_rate(absent).has_value(),
          "W21 absent counters: LLC miss rate is typed absence");
    check(!cyber::hw::branch_miss_rate(absent).has_value(),
          "W21 absent counters: branch miss rate is typed absence");
    check(!absent.measured_any(), "W21 absent counters measure nothing");

    KernelSynthRequest request;
    request.kernel_symbol = "no_pmu";
    const KernelSynthReceipt receipt =
        cyber::hw::gate_candidate(request, CandidateKernel{});
    check(receipt.verdict == "NODATA:pmu-unavailable",
          "W21 absent counters -> NODATA:pmu-unavailable");
    check(std::isnan(receipt.baseline_ipc), "W21 NODATA baseline IPC is NaN");
    check(std::isnan(receipt.baseline_llc_miss_rate), "W21 NODATA LLC rate is NaN");
    check(std::isnan(receipt.candidate_llc_miss_rate), "W21 NODATA candidate LLC rate is NaN");
    check(std::isnan(receipt.speedup_ratio), "W21 NODATA speedup is NaN");
    check(std::isnan(receipt.joules_ratio), "W21 NODATA joules ratio is NaN");
    check(receipt.baseline_llc_miss_rate != 0.0, "W21 NODATA LLC rate is never 0.0");
    check(receipt.speedup_ratio != 0.0, "W21 NODATA speedup is never 0.0");
    check(receipt.receipt_sha256.size() == 64, "W21 NODATA receipt is sealed");

    // Partial: cycles without instructions cannot form a rate.
    PmuCounters partial;
    partial.cycles = 1000;
    check(cyber::hw::classify_bottleneck(partial) == MicroArchBottleneck::NoData,
          "W21 cycles-only is NoData");
    KernelSynthRequest partial_request;
    partial_request.kernel_symbol = "partial";
    partial_request.baseline      = partial;
    const KernelSynthReceipt partial_receipt =
        cyber::hw::gate_candidate(partial_request, CandidateKernel{});
    check(partial_receipt.verdict == "NODATA:pmu-unavailable",
          "W21 partial counters -> NODATA:pmu-unavailable");
}

void test_w21_classification() {
    PmuCounters c = branch_heavy();
    check(cyber::hw::classify_bottleneck(c) ==
              MicroArchBottleneck::BranchMispredictBound,
          "W21 branch-heavy -> BranchMispredictBound");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.llc_misses = 50'000; // 0.05
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::LlcMemoryBound,
          "W21 LLC-heavy -> LlcMemoryBound");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.l1d_misses = 100'000; // 0.10
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::L1dBound,
          "W21 L1d-heavy -> L1dBound");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.alloc_events = 50'000; // 0.05
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::AllocBound,
          "W21 allocation-heavy -> AllocBound");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.frontend_stalls = 300'000; // 0.30 of cycles
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::FrontendBound,
          "W21 frontend-stalled -> FrontendBound");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 4'000'000; // IPC 4
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::AluPortBound,
          "W21 high IPC with no miss signal -> AluPortBound (model)");

    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 200'000; // IPC 0.2
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::FrontendBound,
          "W21 low IPC with no miss signal -> FrontendBound (model)");

    // A measured zero is a measurement: it fails the threshold but must not
    // be confused with an absent counter.
    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.branch_misses = 0;
    check(c.branch_misses.has_value(), "W21 measured zero branch misses is present");
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::NoData,
          "W21 measured zero branch misses is not a branch-bound claim");

    // Precedence: the allocation signal outranks the LLC signal.
    c = PmuCounters{};
    c.cycles = 1'000'000;
    c.instructions = 1'000'000;
    c.llc_misses = 100'000;
    c.alloc_events = 100'000;
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::AllocBound,
          "W21 documented precedence AllocBound over LlcMemoryBound");

    // Division by a measured zero cycle count is undefined, not zero.
    c = PmuCounters{};
    c.cycles = 0;
    c.instructions = 100;
    check(cyber::hw::classify_bottleneck(c) == MicroArchBottleneck::NoData,
          "W21 zero cycles is NoData");
    check(!cyber::hw::ipc(c).has_value(), "W21 zero cycles: IPC typed absence");
}

void test_w21_graveyard() {
    KernelSynthRequest request = honest_request();
    CandidateKernel candidate  = honest_candidate();
    candidate.name             = "smt-sibling-avx2"; // retired in the ledger

    const KernelSynthReceipt receipt =
        cyber::hw::gate_candidate(request, candidate);
    check(receipt.verdict == "GRAVEYARDED",
          "W21 retired pattern -> GRAVEYARDED");
    check(receipt.rejection_reason == "RED:graveyard-pattern-banned",
          "W21 retired pattern -> RED:graveyard-pattern-banned");

    // The lookup is a hook: a caller-supplied ledger is consulted too.
    candidate.name = "not_in_the_compiled_ledger";
    KernelSynthHooks hooks;
    hooks.is_banned = ban_everything;
    const KernelSynthReceipt custom =
        cyber::hw::gate_candidate(request, candidate, hooks);
    check(custom.verdict == "GRAVEYARDED",
          "W21 custom graveyard hook rejects");
    check(custom.rejection_reason == "RED:graveyard-pattern-banned",
          "W21 custom graveyard hook carries the exact token");

    // Without the hook the same candidate is not banned.
    const KernelSynthReceipt unbanned =
        cyber::hw::gate_candidate(request, candidate, KernelSynthHooks{});
    check(unbanned.verdict == "PROMOTED",
          "W21 unknown pattern is not banned by the compiled ledger");
}

void test_w21_honest_promotion() {
    const KernelSynthRequest request = honest_request();
    const KernelSynthReceipt receipt =
        cyber::hw::gate_candidate(request, honest_candidate());
    check(receipt.verdict == "PROMOTED", "W21 honest candidate -> PROMOTED");
    check(receipt.diagnosed == MicroArchBottleneck::BranchMispredictBound,
          "W21 diagnosis carried on the receipt");
    check(receipt.scalar_bit_parity_ok && receipt.zero_alloc_ok &&
              receipt.non_lto_ymm_audit_ok && receipt.tost_holm_ok,
          "W21 every gate recorded");
    check(receipt.speedup_ratio > 1.05, "W21 speedup beats the MDE");
    check(receipt.rejection_reason.empty(), "W21 promotion carries no rejection");
    check(receipt.receipt_sha256.size() == 64, "W21 promotion sealed");
    check(!std::isnan(receipt.baseline_ipc) && !std::isnan(receipt.candidate_ipc),
          "W21 measured IPC is a number");

    const KernelSynthReceipt again =
        cyber::hw::gate_candidate(request, honest_candidate());
    check(again.receipt_sha256 == receipt.receipt_sha256,
          "W21 receipt hash is deterministic");
}

void test_w21_gate_cutwires() {
    const KernelSynthRequest request = honest_request();

    CandidateKernel c = honest_candidate();
    c.scalar_bit_parity_ok = false;
    check(cyber::hw::gate_candidate(request, c).rejection_reason ==
              "RED:scalar-bit-parity",
          "W21 parity cut-wire");

    c = honest_candidate();
    c.heap_allocs = 1;
    check(cyber::hw::gate_candidate(request, c).rejection_reason == "RED:heap-alloc",
          "W21 zero-alloc cut-wire");

    c = honest_candidate();
    c.non_lto_ymm_audit_ok = false;
    check(cyber::hw::gate_candidate(request, c).rejection_reason == "RED:non-lto-ymm",
          "W21 non-LTO %ymm audit cut-wire");

    c = honest_candidate();
    c.aims_at = MicroArchBottleneck::LlcMemoryBound;
    check(cyber::hw::gate_candidate(request, c).rejection_reason == "RED:target-mismatch",
          "W21 target-match cut-wire");

    // Slower paired samples: the lower confidence bound on the gain is < 0.
    c = honest_candidate();
    c.candidate_ns = samples(101.0);
    check(cyber::hw::gate_candidate(request, c).rejection_reason == "RED:tost",
          "W21 TOST cut-wire");

    // Faster but not by the pre-registered MDE.
    c = honest_candidate();
    c.candidate_ns = samples(99.5);
    KernelSynthPolicy strict;
    strict.min_speedup = 1.2;
    const KernelSynthReceipt below =
        cyber::hw::gate_candidate(request, c, KernelSynthHooks{}, strict);
    check(below.rejection_reason == "RED:below-mde" ||
              below.rejection_reason == "RED:tost",
          "W21 pre-registered MDE cut-wire");

    // Energy regression is only consulted after every other gate passes.
    KernelSynthRequest energy_request = request;
    energy_request.baseline.energy_microjoules = 100;
    c = honest_candidate();
    c.counters.energy_microjoules = 150;
    const KernelSynthReceipt energy =
        cyber::hw::gate_candidate(energy_request, c);
    check(std::abs(energy.joules_ratio - 1.5) < 1e-12, "W21 joules ratio measured");
    check(energy.rejection_reason == "RED:energy-regression",
          "W21 energy cut-wire");

    // Unmeasured energy is typed absence: it blocks only when the policy asks.
    KernelSynthPolicy requires_energy;
    requires_energy.require_energy_measurement = true;
    const KernelSynthReceipt unmeasured =
        cyber::hw::gate_candidate(request, honest_candidate(), KernelSynthHooks{},
                                  requires_energy);
    check(unmeasured.verdict == "NODATA:energy-unmeasured",
          "W21 required energy is NODATA, not a pass");
    check(std::isnan(unmeasured.joules_ratio), "W21 unmeasured joules stays NaN");
}

void test_w21_synthesis_hook() {
    const KernelSynthRequest request = honest_request();

    KernelSynthHooks hooks;
    hooks.synthesize = synth_honest;
    check(cyber::hw::synthesize_kernel(request, hooks).verdict == "PROMOTED",
          "W21 synthesis hook produces a promoted candidate");

    hooks.synthesize = synth_refuse;
    const KernelSynthReceipt refused = cyber::hw::synthesize_kernel(request, hooks);
    check(refused.verdict == "NODATA:no-candidate",
          "W21 nullopt hook is typed NODATA");
    check(std::isnan(refused.speedup_ratio), "W21 refused candidate is never 0.0");

    hooks.synthesize = nullptr;
    check(cyber::hw::synthesize_kernel(request, hooks).verdict ==
              "NODATA:synthesis-hook-absent",
          "W21 missing hook is typed NODATA");
}

// ---------------------------------------------------------------------------
// W22 fixtures
// ---------------------------------------------------------------------------

using cyber::cognitive::BenchmarkCandidate;
using cyber::cognitive::BenchmarkDataset;
using cyber::cognitive::BenchmarkInventionPolicy;
using cyber::cognitive::BenchmarkInventionReceipt;
using cyber::cognitive::BenchmarkTrial;
using cyber::cognitive::InventedBenchmarkSpec;
using cyber::cognitive::KillLine;
using cyber::cognitive::KillMetric;
using cyber::cognitive::KillOp;

double predict_honest(const BenchmarkTrial& t) noexcept {
    return t.features.size() < 2 ? 0.0 : 2.0 * t.features[0] + 3.0 * t.features[1];
}
// A calibrated null baseline: the matched control is "always predict the
// mean".  The benchmark then asks whether the discovery adds anything over
// the mean, and the null-dataset control is meaningful (a mis-scaled control
// would "win" on random labels for free).
double predict_control(const BenchmarkTrial&) noexcept { return 10.0; }
double predict_label_leak(const BenchmarkTrial& t) noexcept { return t.label; }
double predict_distractor_echo(const BenchmarkTrial& t) noexcept { return t.distractor; }
double predict_strawman(const BenchmarkTrial&) noexcept { return -1000.0; }

BenchmarkDataset make_dataset(std::size_t n) {
    BenchmarkDataset data;
    for (std::size_t i = 0; i < n; ++i) {
        const double x0 = 1.0 + 0.04 * static_cast<double>(i);
        const double x1 = 0.5 + 0.02 * static_cast<double>(i);
        const double calibration_noise = 0.05 * static_cast<double>(static_cast<int>(i % 3) - 1);
        const double holdout_noise = 0.05 * static_cast<double>(static_cast<int>((i + 1) % 3) - 1);
        data.calibration.push_back(
            BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 + calibration_noise,
                           100.0 + static_cast<double>(i)});
        data.holdout.push_back(
            BenchmarkTrial{{x0, x1}, 2.0 * x0 + 3.0 * x1 + holdout_noise,
                           200.0 + static_cast<double>(i)});
    }
    return data;
}

InventedBenchmarkSpec honest_spec() {
    InventedBenchmarkSpec spec;
    spec.discovery_id         = "D-W22-HONEST";
    spec.claim_class          = "MEASURED_CANDIDATE";
    spec.matched_control_desc = "calibrated null baseline (constant at the label mean)";
    spec.preregistered_mde    = 0.6;
    spec.preregistered_power  = 0.80;
    spec.preregistered_n      = 100;
    spec.kill_line_expr       = "effect < 0.6";
    spec.benchmark_cpp_path   = kScratch + "/p31l126_bench.cpp";
    return spec;
}

BenchmarkCandidate honest_bench_candidate() {
    BenchmarkCandidate c;
    c.name            = "w22_honest";
    c.predict         = predict_honest;
    c.matched_control = predict_control;
    return c;
}

void test_w22_kill_line_parser() {
    const std::optional<KillLine> effect =
        cyber::cognitive::parse_kill_line("effect < 0.02");
    check(effect.has_value(), "W22 kill line parses");
    check(effect->metric == KillMetric::Effect && effect->op == KillOp::Lt &&
              std::abs(effect->threshold - 0.02) < 1e-12,
          "W22 kill line tokens");
    check(cyber::cognitive::kill_line_triggered(*effect, 0.01, 100.0),
          "W22 kill line triggers below the threshold");
    check(!cyber::cognitive::kill_line_triggered(*effect, 0.5, 100.0),
          "W22 kill line does not trigger above it");
    check(!cyber::cognitive::kill_line_triggered(*effect, kNaN, 100.0),
          "W22 typed absence is not a kill");

    const std::optional<KillLine> evalue =
        cyber::cognitive::parse_kill_line(" e_value >= 3 ");
    check(evalue.has_value() && evalue->metric == KillMetric::EValue &&
              evalue->op == KillOp::Ge,
          "W22 e-value kill line parses with whitespace");

    check(!cyber::cognitive::parse_kill_line("vibes >= 9000").has_value(),
          "W22 unknown metric does not parse");
    check(!cyber::cognitive::parse_kill_line("effect ~ 1").has_value(),
          "W22 unknown operator does not parse");
    check(!cyber::cognitive::parse_kill_line("").has_value(),
          "W22 empty kill line does not parse");
}

void test_w22_honest_seal() {
    const InventedBenchmarkSpec spec = honest_spec();
    const BenchmarkDataset data = make_dataset(100);
    const BenchmarkCandidate candidate = honest_bench_candidate();

    const BenchmarkInventionReceipt receipt =
        cyber::cognitive::invent_and_seal(spec, data, candidate);
    check(receipt.verdict == "BENCHMARK_SEALED", "W22 honest improvement seals");
    check(receipt.negative_controls_passed, "W22 negative controls pass");
    check(receipt.distractor_resistance_ok, "W22 distractor resistance holds");
    check(receipt.beats_control_by_mde, "W22 effect beats the pre-registered MDE");
    check(receipt.observed_effect > 1.0, "W22 observed effect is the real gain");
    check(receipt.e_value >= 1.0 / 0.05, "W22 e-value clears 1/alpha");
    check(receipt.rejection_reason.empty(), "W22 seal carries no rejection");
    check(receipt.receipt_sha256.size() == 64, "W22 receipt is sealed");

    const BenchmarkInventionReceipt again =
        cyber::cognitive::invent_and_seal(spec, data, candidate);
    check(again.receipt_sha256 == receipt.receipt_sha256,
          "W22 receipt hash is deterministic");
}

void test_w22_cheats_caught() {
    const InventedBenchmarkSpec spec = honest_spec();
    const BenchmarkDataset data = make_dataset(100);

    // A "miracle" that returns the held-out label leaks the answer: its
    // predictions change when the labels are rotated.
    BenchmarkCandidate miracle = honest_bench_candidate();
    miracle.name    = "w22_miracle_label_leak";
    miracle.predict = predict_label_leak;
    const BenchmarkInventionReceipt leaked =
        cyber::cognitive::invent_and_seal(spec, data, miracle);
    check(leaked.verdict == "HELD:GOODHART_OVERFIT",
          "W22 label-leaking miracle -> HELD:GOODHART_OVERFIT");
    check(!leaked.negative_controls_passed, "W22 label leak fails the controls");
    check(leaked.distractor_resistance_ok,
          "W22 label leak is not mislabelled a distractor leak");

    // A cheat that echoes the non-causal distractor channel.
    BenchmarkCandidate echo = honest_bench_candidate();
    echo.name    = "w22_distractor_echo";
    echo.predict = predict_distractor_echo;
    const BenchmarkInventionReceipt echoed =
        cyber::cognitive::invent_and_seal(spec, data, echo);
    check(echoed.verdict == "RED:distractor-leak",
          "W22 distractor echo -> RED:distractor-leak");
    check(!echoed.distractor_resistance_ok, "W22 distractor echo is detected");

    // A benchmark whose control is a strawman manufactures a win.
    BenchmarkCandidate strawman = honest_bench_candidate();
    strawman.name            = "w22_strawman";
    strawman.matched_control = predict_strawman;
    BenchmarkInventionPolicy calibrated;
    calibrated.require_control_beats_null = true;
    const BenchmarkInventionReceipt broken =
        cyber::cognitive::invent_and_seal(spec, data, strawman, calibrated);
    check(broken.verdict == "RED:control-failed",
          "W22 strawman control -> RED:control-failed");

    // A candidate that cannot beat the control dies at the pre-registered line.
    BenchmarkCandidate no_win = honest_bench_candidate();
    no_win.name    = "w22_no_win";
    no_win.predict = predict_control;
    const BenchmarkInventionReceipt killed =
        cyber::cognitive::invent_and_seal(spec, data, no_win);
    check(killed.verdict == "KILLED_AT_LINE", "W22 no improvement -> KILLED_AT_LINE");
}

void test_w22_preregistration() {
    const BenchmarkDataset data = make_dataset(100);
    const BenchmarkCandidate candidate = honest_bench_candidate();

    InventedBenchmarkSpec spec = honest_spec();
    spec.claim_class = "VIBES";
    check(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:claim-class",
          "W22 unknown claim class is NODATA");

    spec = honest_spec();
    spec.kill_line_expr = "vibes >= 9000";
    check(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:kill-line-unparsed",
          "W22 unparsed kill line is NODATA");

    spec = honest_spec();
    spec.preregistered_n = 101; // holdout only has 100
    check(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:insufficient-n",
          "W22 pre-registered n beyond the data is NODATA");

    spec = honest_spec();
    spec.preregistered_mde = 1e-6;
    check(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:underpowered",
          "W22 an unattainable MDE is NODATA:underpowered");

    spec = honest_spec();
    spec.preregistered_mde = 0.0;
    check(cyber::cognitive::invent_and_seal(spec, data, candidate).verdict ==
              "NODATA:invalid-mde",
          "W22 zero MDE is NODATA");

    BenchmarkCandidate missing;
    missing.name = "w22_missing_predictor";
    check(cyber::cognitive::invent_and_seal(honest_spec(), data, missing).verdict ==
              "NODATA:missing-predictor",
          "W22 missing predictor is NODATA");

    // The rendered benchmark binary embeds the pre-registration verbatim.
    const std::string source = cyber::cognitive::render_benchmark_source(honest_spec());
    check(source.find("kPreregisteredMde = 0.6") != std::string::npos,
          "W22 rendered benchmark carries the MDE");
    check(source.find("kPreregisteredN = 100") != std::string::npos,
          "W22 rendered benchmark carries n");
    check(source.find("effect < 0.6") != std::string::npos,
          "W22 rendered benchmark carries the kill line");
}

void test_registration_hooks() {
    const cyber::hw::PmuSynthDescriptor w21 = cyber::hw::w21_descriptor();
    check(w21.engine_id == "W21", "W21 descriptor names the workflow");
    check(w21.lane == "P31-L12.6", "W21 descriptor names the lane");
    check(w21.red_verdict == "NODATA:pmu-unavailable",
          "W21 descriptor names the absent-PMU verdict");
    check(cyber::hw::w21_canary(), "W21 canary passes");

    const cyber::cognitive::BenchmarkInventorDescriptor w22 =
        cyber::cognitive::w22_descriptor();
    check(w22.engine_id == "W22", "W22 descriptor names the workflow");
    check(w22.lane == "P31-L12.6", "W22 descriptor names the lane");
    check(w22.red_verdict == "RED:distractor-leak",
          "W22 descriptor names the leak verdict");
    check(cyber::cognitive::w22_canary(), "W22 canary passes");
}

} // namespace

int main() {
    test_w21_absent_counters();
    test_w21_classification();
    test_w21_graveyard();
    test_w21_honest_promotion();
    test_w21_gate_cutwires();
    test_w21_synthesis_hook();
    test_w22_kill_line_parser();
    test_w22_honest_seal();
    test_w22_cheats_caught();
    test_w22_preregistration();
    test_registration_hooks();

    std::printf("test_pmu_synth_benchmark_inventor: %d passed, %d failed\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
