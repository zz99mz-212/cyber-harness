// scripts/verify/ir_mutation_driver.cpp
//
// Minimal operator driver for the LLVM-IR semantic mutation gate
// (Plan 07 §3.1). It is compiled and run by
// scripts/verify/ir_mutation_gate.sh against libcyber_harness; it carries no
// gate logic of its own and never invents a measurement.
//
// Usage: ir_mutation_driver <source.c> <oracle.c|-> <work_dir> [test_cmd]
// Exit: 0 GREEN, 1 RED, 2 usage, 3 typed NODATA.

#include "cyber/diff_mutator.hpp"

#include <cstdio>
#include <string>

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr,
                     "usage: %s <source.c> <oracle.c|-> <work_dir> [test_cmd]\n",
                     argv[0]);
        return 2;
    }

    cyber::metrology::IrMutationGateConfig cfg;
    cfg.source_file = argv[1];
    if (std::string(argv[2]) != "-") cfg.oracle_file = argv[2];
    cfg.work_dir = argv[3];
    cfg.test_cmd_template = argc > 4 ? argv[4] : "{BIN}";
    cfg.producer_plane = "ir_mutation_driver";
    cfg.judge_plane = "oracle_runner";

    const cyber::metrology::IrMutationGateReport report =
        cyber::metrology::run_ir_mutation_gate(cfg);

    std::printf("verdict=%s\n", report.verdict.c_str());
    std::printf("toolchain=%s\n", report.toolchain_status.c_str());
    std::printf("source_sha256=%s\n", report.source_sha256.c_str());
    std::printf("ir_sha256=%s\n", report.ir_sha256.c_str());
    std::printf(
        "generated=%d total=%d valid=%d compiled=%d killed=%d survived=%d kill_rate=%.6f\n",
        report.generated_mutants, report.total_mutants, report.valid_mutants,
        report.compiled_mutants, report.killed_mutants, report.survived_mutants,
        report.kill_rate);
    std::printf("receipt_sha256=%s\n", report.receipt_sha256.c_str());
    for (const auto& m : report.mutants) {
        std::printf("mutant id=%d line=%d kind=%s fn=%s class=%s evidence=%s\n",
                    m.mutant_id, m.line_number, m.kind.c_str(), m.function.c_str(),
                    m.classification.c_str(), m.evidence.c_str());
        std::printf("  before: %s\n", m.before.c_str());
        std::printf("  after : %s\n", m.after.c_str());
    }

    if (report.passed) return 0;
    if (report.verdict.rfind("NODATA:", 0) == 0) return 3;
    return 1;
}
