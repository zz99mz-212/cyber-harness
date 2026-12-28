/*
 * Plan 44 cut-wire registry pins (CW_44_01..CW_44_11; 11 total),
 * transcribed from plans/plans/44-FRONTIER-PHYSICS-GROUNDED-CONTROL-ENGINE.md §3
 * and its owning modules.  Matches src/metrology/contract_registry_p32_39.inc
 * POD struct/array convention (no constructors, no std::string, zero allocs).
 *
 * HONEST STATUS DISCIPLINE (never fake green):
 *   - "RUNNABLE" denotes a pin whose canonical probe names an existing
 *     Makefile/CMake-registered test binary in tests/ (not a claimed pass).
 *   - "DECLARED" denotes a pin whose owner/probe lives in the sibling
 *     cyber-llama tree or is not yet built in the harness build; it is always
 *     reconciled as typed NODATA, never PRESENT/GREEN.
 *
 * This file is NOT a standalone translation unit. It is intended to be
 * included once by src/metrology/contract_registry.cpp (or a structural
 * validator test).  Kept in its own table so the Plan 30+31
 * kTotalCutwireCount==90 and Plans 32-39 kPlan32_39CutwireCount==126
 * invariants remain untouched.
 */
#ifndef CYBER_METROLOGY_CONTRACT_REGISTRY_P44_INC
#define CYBER_METROLOGY_CONTRACT_REGISTRY_P44_INC

struct CutwireEntryP44 {
    const char* id;                  // "CW_44_01" .. "CW_44_11"
    const char* plane;               // owning plane L0..L10
    const char* owner_file;          // exact .cpp owner path (repo or sibling)
    const char* red_token;           // exact RED/NODATA/... token on breach
    const char* canonical_probe_cmd; // exact CLI/test command for enforcement
    const char* probe_status;        // "RUNNABLE" or "DECLARED" (never fake green)
    const char* cut_probe_cmd = nullptr;
    const char* cut_expected_token = nullptr;
};

static constexpr CutwireEntryP44 kPlan44Cutwires[11] = {
    {"CW_44_01", "L3", "src/cognitive/frontier_superposition.cpp",
     "RED:superposition:phase-cancellation-selection-unchanged",
     "./build/test_frontier_superposition", "RUNNABLE"},
    {"CW_44_02", "L3", "src/cognitive/frontier_pimc.cpp",
     "RED:pimc:tunnel-escape-collapse",
     "./build/test_frontier_pimc", "RUNNABLE"},
    {"CW_44_03", "L3", "src/cognitive/frontier_floquet.cpp",
     "RED:floquet:constant-schedule-no-subharmonic",
     "./build/test_frontier_floquet", "RUNNABLE"},
    {"CW_44_04", "L3", "src/cognitive/frontier_mi_coupling.cpp",
     "RED:mi-coupling:zeroed-no-verdict-change",
     "./build/test_frontier_mi_coupling", "RUNNABLE"},
    {"CW_44_05", "L1", "src/cognitive/frontier_plasma.cpp",
     "RED:plasma:uniform-salience-needle-loss",
     "./build/test_frontier_plasma_wilson", "RUNNABLE"},
    {"CW_44_06", "L4", "../cyber-llama/src/cyber/mps_kv.cpp",
     "RED:mps-kv:rank1-reconstruction-bound-violated",
     "cd ../cyber-llama && g++ -std=c++17 -O3 -Wall -Wextra -Werror -Iinclude tests/cyber/test_mps_kv.cpp src/cyber/mps_kv.cpp -o \"${TMPDIR:-/tmp}/test_mps_kv\" && \"${TMPDIR:-/tmp}/test_mps_kv\"",
     "DECLARED"},
    {"CW_44_07", "L1", "src/kg/cellular_sheaf.cpp",
     "RED:sheaf:obstruction-zero-gate-accepts",
     "./build/test_cellular_sheaf", "RUNNABLE"},
    {"CW_44_08", "L3", "src/cognitive/full_weight_mobilizer.cpp",
     "RED:mobilizer:contrast-beta0-shift-collapse",
     "./build/test_full_weight_mobilizer", "RUNNABLE"},
    {"CW_44_09", "L4", "src/control/llama_bridge.cpp",
     "RED:adaptive-depth:constant-depth-no-saving",
     "./build/test_llama_bridge", "RUNNABLE"},
    {"CW_44_10", "L2", "src/control/hybrid_model_router.cpp",
     "NODATA:local-model-forbidden-quiet-hours",
     "./build/test_hybrid_model_router", "RUNNABLE"},
    {"CW_44_11", "L5", "src/control/experiment_receipt.cpp",
     "RED:receipt:one-byte-flip-accepted",
     "./build/test_experiment_receipt", "RUNNABLE"},
};

#endif // CYBER_METROLOGY_CONTRACT_REGISTRY_P44_INC
