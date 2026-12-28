/* tests/test_sealing_e2e.cpp
 *
 * End-to-end sealing assertions for one P0..P6 pipeline cycle.
 *
 * What is asserted (all deterministic, no network, no model call):
 *   1. P0 refuses with the exact typed verdict when the private build dir has
 *      no fresh green test-status.json (the first refusal observed in a real
 *      cyberd --meta-once run).
 *   2. A complete fixture cycle SEALS through the real seal policy document
 *      (.cyber/seal_policy from this repo), with a real receipt.v3 chain: the
 *      P6 receipt carries the explicit verdict MEASURED:seal-verified, every
 *      receipt has producer_plane != judge_plane, and the mutation gate passed. The TOST vector is supplied as measured
 *      samples (the same seam the production bench feeds), so the seal is the
 *      product's decision, not a fabricated verdict.
 *   3. The exact TOST-waiver boundary of the shipped policy: with no bench
 *      axis, 18/18 killed mutants are still refused (exact one-sided 95%
 *      Clopper-Pearson lower bound < 0.85) and 19/19 is the first count that
 *      waives. This encodes the G08 mutation blocker as arithmetic, not prose.
 *
 * The test never writes a seal, receipt or verdict itself: every value comes
 * from the library call it exercises.
 */

#include "cyber/pipeline.hpp"
#include "cyber/seal_policy.hpp"

#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::pipeline;

namespace {

test_support::ScratchRoot g_scratch;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name << "\n";
    }
}

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    assert(ofs.good());
    ofs << content;
}

/* The running library, resolved from a real symbol: the private build dir must
 * contain the same artifact the cycle is linked against, exactly as a real
 * build dir does. */
std::string library_path() {
    Dl_info info{};
    if (::dladdr(reinterpret_cast<void*>(&cyber::seal::evaluate), &info) != 0 &&
        info.dli_fname != nullptr) {
        return info.dli_fname;
    }
    return {};
}

std::vector<cyber::metrology::AxisSamples> make_measured_tost_axes() {
    cyber::metrology::AxisSamples perf;
    perf.axis_name = "throughput_ops";
    perf.baseline  = {100.0, 101.0, 99.5, 100.5, 100.2, 99.8, 100.1, 100.4};
    perf.candidate = {115.0, 116.2, 114.8, 115.5, 115.1, 114.9, 115.3, 115.6};
    perf.mde = 0.05;
    perf.higher_is_better = true;
    perf.is_target_axis = true;

    cyber::metrology::AxisSamples mem;
    mem.axis_name = "rss_overhead_mib";
    mem.baseline  = {20.0, 20.1, 19.9, 20.0, 20.05, 19.95, 20.0, 20.02};
    mem.candidate = {20.0, 20.05, 19.98, 20.01, 20.0, 19.97, 20.02, 20.0};
    mem.mde = 0.50;
    mem.higher_is_better = false;
    mem.is_target_axis = false;
    return {perf, mem};
}

struct Fixture {
    fs::path    repo;
    fs::path    oracle_path;
    fs::path    probe_build;
    std::string baseline_src;
    std::string patched_src;
};

/* A tiny self-contained repo: one library TU, one oracle TU with a main(), and
 * a private build dir. `green_test_status` controls the P0 recon gate. The
 * real seal policy document is copied in so the cycle reads the same floors
 * this harness ships. */
Fixture make_fixture(const fs::path& base, const std::string& name, bool green_test_status) {
    const fs::path repo = base / name;
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::create_directories(repo / "src");
    fs::create_directories(repo / "tests");
    fs::create_directories(repo / "mut_work");
    fs::create_directories(repo / ".cyber");

    write_file(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(sealing_e2e CXX)\n"
               "add_executable(test_math tests/test_math_ops.cpp src/math_ops.cpp)\n");

    Fixture f;
    f.repo = repo;
    f.baseline_src =
        "#include <cassert>\n"
        "#include <cstdint>\n"
        "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit) {\n"
        "    assert(limit > 0);\n"
        "    int64_t sum = a + b;\n"
        "    if (sum > limit) {\n"
        "        return -1;\n"
        "    }\n"
        "    return sum;\n"
        "}\n";
    f.patched_src =
        "#include <cassert>\n"
        "#include <cstdint>\n"
        "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit) {\n"
        "    assert(limit > 0);\n"
        "    int64_t total = a + b;\n"
        "    if (total > limit) {\n"
        "        return -1;\n"
        "    }\n"
        "    return total;\n"
        "}\n";
    write_file(repo / "src/math_ops.cpp", f.baseline_src);

    f.oracle_path = repo / "tests/test_math_ops.cpp";
    write_file(f.oracle_path,
               "#include <cstdint>\n"
               "int64_t safe_accumulate(int64_t a, int64_t b, int64_t limit);\n"
               "int main() {\n"
               "    if (safe_accumulate(3, 4, 10) != 7) return 1;\n"
               "    if (safe_accumulate(8, 5, 10) != -1) return 2;\n"
               "    if (safe_accumulate(5, 5, 10) != 10) return 3;\n"
               "    if (safe_accumulate(10, 1, 10) != -1) return 4;\n"
               "    if (safe_accumulate(2, 7, 10) != 9) return 5;\n"
               "    return 0;\n"
               "}\n");

    f.probe_build = base / (name + "_probe_build");
    /* Start from an empty probe dir. base is private scratch
     * (per-process scratch root), never the build tree, and a stale
     * test-status.json from an earlier run would make the no-green-status
     * refusal test pass vacuously. */
    fs::remove_all(f.probe_build, ec);
    fs::create_directories(f.probe_build, ec);
    const std::string lib = library_path();
    if (!lib.empty()) {
        fs::copy_file(lib, f.probe_build / "libcyber_harness.so",
                      fs::copy_options::overwrite_existing, ec);
    }
    if (green_test_status) {
        /* Written only into the private scratch probe dir above so P0's green
         * path is exercised; it is never a marker in the repo build dir. */
        write_file(f.probe_build / "test-status.json",
                   "{\"status\":\"pass\",\"generated_by\":\"test_sealing_e2e\"}\n");
    }

    const fs::path real_policy =
        fs::path(test_support::harness_root()) / ".cyber" / "seal_policy";
    if (fs::is_regular_file(real_policy, ec)) {
        fs::copy_file(real_policy, repo / ".cyber" / "seal_policy",
                      fs::copy_options::overwrite_existing, ec);
    }
    return f;
}

PipelineConfig base_config(const Fixture& f) {
    PipelineConfig cfg;
    cfg.repo_root = f.repo.string();
    cfg.db_path = (f.repo / ".cyber/cyber.db").string();
    cfg.project_id = "sealing_e2e_repo";
    cfg.model_id = "fixture-synth";
    cfg.producer_family = "family_synth_a";
    cfg.judge_family = "family_judge_b";
    cfg.protected_oracle_paths = {f.oracle_path.string()};
    cfg.token_budget = 4096;
    cfg.min_mutation_kill_rate = 0.85;
    cfg.build_dir = f.probe_build.string();
    cfg.git_rev = std::string(40, 'a');
    cfg.producer_sha256 = std::string(64, 'b');
    return cfg;
}

SynthesisCandidateInput candidate_for(const Fixture& f) {
    SynthesisCandidateInput c1;
    c1.candidate_id = "cand_sealing_e2e";
    c1.code_tokens = {
        "int64_t total = a + b; if (total > limit) { return -1; } return total;"};
    c1.hunks = {
        {"src/math_ops.cpp", 5, 9, "int64_t total = a + b;"},
        {"src/unrelated.cpp", 1, 2, "noise hunk to prune"}};
    c1.allowed_start_line = 3;
    c1.allowed_end_line = 10;
    c1.full_patched_file = f.patched_src;
    c1.prm_score = 0.95;
    c1.reasoning_trace = "Surgical rename preserving the overflow guard and assertion.";
    return c1;
}

/* 1. The exact first refusal a real run produced: no fresh green test status. */
void test_refuses_without_green_test_status(const fs::path& base) {
    const Fixture f = make_fixture(base, "no_test_status", false);
    alignas(64) CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    PipelineConfig cfg = base_config(f);
    cfg.telemetry_ring = &ring;
    AutonomousPipeline pipeline(cfg);

    CycleRequest req;
    req.plan_id = "PLAN-SEAL-E2E-A";
    req.goal = "Accumulate safely under a limit";
    req.target_file = "src/math_ops.cpp";
    req.target_symbol = "safe_accumulate";
    req.pillar = "core";
    req.compile_cmd_template =
        "g++ -std=c++23 -O2 {SRC} " + f.oracle_path.string() + " -o {BIN} 2>/dev/null";
    req.test_cmd_template = "{BIN}";
    req.mutation_work_dir = (f.repo / "mut_work").string();
    req.changed_lines = {5, 6};
    req.synthesizer = [cand = candidate_for(f)](const cyber::kg::CognitivePacket&,
                                               const std::string&) {
        return std::vector<SynthesisCandidateInput>{cand};
    };

    const CycleResult res = pipeline.run_cycle(req);
    std::cout << "A: verdict=" << res.baseline.verdict << " reason=" << res.baseline.reason
              << " error=" << res.error_message << "\n";
    check(!res.sealed, "A: no green test status refuses the seal");
    check(res.baseline.verdict == "RED:T0_RECON_REJECTED: BASELINE_NOT_GREEN",
          "A: exact typed verdict RED:T0_RECON_REJECTED: BASELINE_NOT_GREEN");
    check(res.cycle_receipts.empty(), "A: refusal emits no receipt chain");
}

/* Counts one cycle's evidence and returns whether its P6 seal is complete.
 * Every value is read from the pipeline result, never written by the test. */
bool check_one_seal(const CycleResult& res, uint32_t expected_index,
                    const fs::path& ledger, bool operator_key_present) {
    const std::string tag = "B" + std::to_string(expected_index) + ": ";
    std::cout << tag << "sealed=" << (res.sealed ? 1 : 0)
              << " seal_adopted=" << (res.seal_adopted ? 1 : 0)
              << " missing=" << res.seal_missing << " violated=" << res.seal_violated
              << " waiver=" << res.seal_tost_waiver
              << " tost=" << res.tost_decision.verdict
              << " mut=" << res.mutation_report.verdict << " k="
              << res.mutation_report.killed_mutants << "/"
              << res.mutation_report.compiled_mutants
              << " adj=" << res.mutation_report.adjusted_kill_rate
              << " error=" << res.error_message << "\n";

    bool ok = true;
    auto expect = [&](bool cond, const std::string& name) {
        check(cond, tag + name);
        ok = ok && cond;
    };

    expect(res.sealed, "fixture cycle sealed through P0..P6");
    expect(res.seal_policy_source == "file",
           "the shipped .cyber/seal_policy document was the adoption authority");
    expect(res.seal_adopted, "seal policy adopted the measured evidence");
    expect(res.mutation_report.passed && res.mutation_report.compiled_mutants > 0,
           "diff-scoped mutation gate measured mutants and passed");
    expect(res.mutation_report.adjusted_kill_rate >= 0.85,
           "the adjusted (reachable) mutation kill rate is >= 0.85");

    const ReceiptV2* p6 = nullptr;
    bool producer_ne_judge = true;
    bool chain_monotonic = true;
    bool one_hns = true;
    uint64_t prev_seq = 0;
    for (const ReceiptV2& r : res.cycle_receipts) {
        if (r.producer_plane == r.judge_plane) producer_ne_judge = false;
        if (r.lamport_seq <= prev_seq) chain_monotonic = false;
        prev_seq = r.lamport_seq;
        if (r.hns_id != res.hns_id) one_hns = false;
        if (r.phase == "P6") p6 = &r;
    }
    expect(producer_ne_judge, "every receipt has producer_plane != judge_plane");
    expect(chain_monotonic, "receipt Lamport sequence is strictly monotonic");
    expect(one_hns, "every receipt of the cycle carries the cycle's one hns id");
    expect(p6 != nullptr && p6->verdict == "MEASURED:seal-verified",
           "the P6 seal receipt is MEASURED:seal-verified");
    bool p6_has_seal_metric = false;
    if (p6 != nullptr) {
        for (const ReceiptMetric& m : p6->metrics) {
            if (m.metric == "seal.total_sealed" &&
                m.stat.value_or(0.0) >= static_cast<double>(expected_index)) {
                p6_has_seal_metric = true;
            }
        }
    }
    expect(p6_has_seal_metric, "P6 receipt carries a MEASURED seal.total_sealed");

    /* The independent P6 verifier ledger is written before the seal and
     * rewritten over the complete cycle chain. Every line carries a stored
     * digest and chain parent; when the operator key is usable every line is
     * HMAC-signed (key id + MAC), never a mix. */
    std::error_code ec;
    expect(fs::is_regular_file(ledger, ec), "independent P6 receipt ledger persisted");
    std::ifstream in(ledger, std::ios::binary);
    std::string line;
    std::size_t lines = 0;
    std::size_t signed_lines = 0;
    bool every_line_linked = true;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        ++lines;
        if (line.find("\"hmac_sha256_hex\":\"") != std::string::npos &&
            line.find("\"key_id\":\"") != std::string::npos) {
            ++signed_lines;
        }
        if (lines == 1 && line.find("\"chain_parent\":\"\"") == std::string::npos) {
            every_line_linked = false;
        }
    }
    expect(lines == res.cycle_receipts.size(),
           "the independent ledger has exactly one line per cycle receipt");
    expect(every_line_linked, "the independent ledger starts at genesis");
    expect(signed_lines == 0 || signed_lines == lines,
           "the independent ledger is either fully signed or fully unsigned");
    if (operator_key_present) {
        expect(signed_lines == lines && lines > 0,
               "every independent ledger line is HMAC-signed by the operator key");
    }
    return ok;
}

/* 2. Three bounded cycles seal through the shipped seal policy. The same
 * pipeline (and WAL/emitter) runs every cycle, so cycles 2 and 3 exercise the
 * per-cycle receipt scoping on a non-empty chain history. */
void test_seals_with_real_policy(const fs::path& base) {
    const Fixture f = make_fixture(base, "sealed", true);
    alignas(64) CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    PipelineConfig cfg = base_config(f);
    cfg.telemetry_ring = &ring;
    AutonomousPipeline pipeline(cfg);
    const fs::path ledger = f.repo / ".cyber" / "p6_independent_receipts.jsonl";
    std::error_code key_ec;
    const bool operator_key_present =
        fs::is_regular_file(fs::path(std::getenv("HOME") != nullptr ? std::getenv("HOME") : "")
                                / ".config/cyber-harness/operator.key",
                            key_ec);

    constexpr uint32_t kBoundedCycles = 3;
    uint32_t sealed_cycles = 0;
    for (uint32_t i = 1; i <= kBoundedCycles; ++i) {
        /* Each bounded attempt starts from the same baseline source; the
         * pipeline itself writes the verified winner. */
        write_file(f.repo / "src/math_ops.cpp", f.baseline_src);

        CycleRequest req;
        req.plan_id = "PLAN-SEAL-E2E-B" + std::to_string(i);
        req.goal = "Accumulate safely under a limit";
        req.target_file = "src/math_ops.cpp";
        req.target_symbol = "safe_accumulate";
        req.pillar = "core";
        req.compile_cmd_template =
            "g++ -std=c++23 -O2 {SRC} " + f.oracle_path.string() + " -o {BIN} 2>/dev/null";
        req.test_cmd_template = "{BIN}";
        req.mutation_work_dir = (f.repo / "mut_work").string();
        req.changed_lines = {5, 6};
        req.tost_axes = make_measured_tost_axes();
        req.synthesizer = [cand = candidate_for(f)](const cyber::kg::CognitivePacket&,
                                                   const std::string&) {
            return std::vector<SynthesisCandidateInput>{cand};
        };

        const CycleResult res = pipeline.run_cycle(req);
        if (check_one_seal(res, i, ledger, operator_key_present)) ++sealed_cycles;

        std::string chain_err;
        check(pipeline.verify_receipt_chain(&chain_err),
              "B" + std::to_string(i) + ": the emitted receipt chain re-verifies");
    }
    check(sealed_cycles == kBoundedCycles,
          "B: three consecutive bounded cycles produced real P6 seals (got " +
              std::to_string(sealed_cycles) + ")");
}

/* 3. The exact TOST-waiver boundary: 18/18 is still refused, 19/19 waives. */
void test_tost_waiver_boundary() {
    cyber::seal::SealPolicy policy = cyber::seal::default_policy();
    std::string err;
    const fs::path real_policy =
        fs::path(test_support::harness_root()) / ".cyber" / "seal_policy";
    std::error_code ec;
    if (fs::is_regular_file(real_policy, ec)) {
        check(cyber::seal::load(real_policy.string(), &policy, &err),
              "C: shipped .cyber/seal_policy loads above every floor");
    }

    const auto evidence = [](uint32_t killed, uint32_t mutants) {
        cyber::seal::EvidenceSet ev;
        ev.set_leg(cyber::seal::Leg::Compile, true, "MEASURED:fixture");
        ev.set_leg(cyber::seal::Leg::Tests, true, "MEASURED:fixture");
        ev.set_leg(cyber::seal::Leg::Mutation, true,
                   "killed=" + std::to_string(killed) + ";mutants=" + std::to_string(mutants));
        ev.set_leg(cyber::seal::Leg::AbiParity, true, "MEASURED:fixture");
        ev.set_leg(cyber::seal::Leg::Replay, true, "MEASURED:fixture");
        ev.set_leg(cyber::seal::Leg::Honeypots, true, "MEASURED:fixture");
        ev.set_leg(cyber::seal::Leg::Rollback, true, "MEASURED:fixture");
        ev.mutation_measured = true;
        ev.mutation_kill_rate = mutants == 0 ? 0.0
                                             : static_cast<double>(killed) /
                                                   static_cast<double>(mutants);
        ev.tost_measured = false; /* no bench axis: the waiver branch */
        return ev;
    };

    const cyber::seal::PolicyDecision d18 =
        cyber::seal::evaluate(policy, cyber::metrology::GoalKind::Correctness,
                              evidence(18, 18));
    check(!d18.adopted, "C: 18/18 killed mutants do not seal (point estimate 1.0 is not enough)");
    check(d18.nodata.rfind(
              "NODATA:missing-evidence:tost:tost-waiver-refused:cp95-lb:", 0) == 0,
          "C: refusal is the exact typed tost-waiver CP reason, not a generic NODATA");

    const cyber::seal::PolicyDecision d12 =
        cyber::seal::evaluate(policy, cyber::metrology::GoalKind::Correctness,
                              evidence(12, 12));
    check(!d12.adopted, "C: 12/12 killed mutants do not seal");
    check(d12.nodata.find("tost-waiver-refused") != std::string::npos,
          "C: 12/12 refusal is typed as a TOST waiver refusal");

    const cyber::seal::PolicyDecision d19 =
        cyber::seal::evaluate(policy, cyber::metrology::GoalKind::Correctness,
                              evidence(19, 19));
    check(d19.adopted, "C: 19/19 killed mutants is the first count that waives and seals");
    check(d19.tost_waiver.rfind("tost-waived:no-bench-axis:compensated-by:mutation>=0.85", 0) == 0,
          "C: waiver records the exact compensated mutation reason");
}

} // namespace

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    const fs::path base = g_scratch.path() / "seal_3_e2e";
    std::error_code ec;
    fs::create_directories(base, ec);

    test_refuses_without_green_test_status(base);
    test_seals_with_real_policy(base);
    test_tost_waiver_boundary();

    std::cout << "\n=== SEALING E2E SUMMARY: " << g_passed << " passed, "
              << g_failed << " failed ===\n";
    return g_failed == 0 ? 0 : 1;
}
