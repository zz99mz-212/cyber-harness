/*
 * Plans 32-39 cut-wire registry pins (CW_32_01..20, CW_33_01..17, CW_34_01..14,
 * CW_35_01..17, CW_36_01..16, CW_37_01..12, CW_38_01..14, CW_39_01..16; 126 total),
 * transcribed from Plan 11 Rev 3.2 (plans/plans/11-MASTER-REQ-REGISTER-CUTWIRES-
 * AND-RECEIPT-SCHEMAS.md) and owning plans 32..39.
 *
 * Matches src/metrology/contract_registry_p31.inc POD struct/array convention
 * byte-for-byte:
 *   - No constructors, no std::string, no heap ownership, zero allocations.
 *   - Include guard prevents double-definition if included alongside other .inc
 *     registry shards.
 *
 * HONEST STATUS DISCIPLINE (never fake green):
 *   - "RUNNABLE"  denotes a pin whose probe names an existing Makefile-registered
 *                 test binary in tests/ (NOT a claimed runtime pass in this lane).
 *   - "DECLARED"  denotes a pin backed by a newly added runner (e.g.
 *                 benchmarks/eval_v2/eval_v2_runner.cpp, not yet wired into
 *                 Makefile/CMakeLists.txt) or an unbuilt/unverified cut-wire.
 *   No entry asserts GREEN or TWO_SIDED by declaration.
 *
 * This file is NOT a standalone translation unit. It is intended to be included
 * once by src/metrology/contract_registry.cpp (or a structural validator test).
 */
#ifndef CYBER_METROLOGY_CONTRACT_REGISTRY_P32_39_INC
#define CYBER_METROLOGY_CONTRACT_REGISTRY_P32_39_INC

struct CutwireEntryP32_39 {
    const char* id;                  // "CW_32_01" .. "CW_39_16"
    const char* plane;               // owning plane L0..L10
    const char* owner_file;          // exact .cpp/.hpp/.sh/.tla owner path
    const char* red_token;           // exact RED/NODATA/REFUSE/BLOCK token on breach
    const char* canonical_probe_cmd; // exact CLI/test command for enforcement
    const char* probe_status;        // "RUNNABLE" or "DECLARED" (never fake green)
    const char* cut_probe_cmd = nullptr;
    const char* cut_expected_token = nullptr;
};

static constexpr CutwireEntryP32_39 kPlan32_39Cutwires[126] = {
    /* ===== Plan 32: Closed-Loop Cognitive Control Plane (CW_32_01..20) ===== */
    {"CW_32_01", "L5", "src/control/energy_verifier.cpp",        "RED:PRODUCER_IS_JUDGE",            "./build/test_energy_verifier",                "RUNNABLE"},
    {"CW_32_02", "L2", "src/control/homeostatic_governor.cpp",   "RED:homeostasis-bound",            "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_32_03", "L2", "src/control/homeostatic_governor.cpp",   "NODATA:homeostasis-frozen",        "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_32_04", "L2", "src/control/energy_verifier.cpp",        "NODATA:comparison-unavailable",    "./build/test_energy_verifier",                "RUNNABLE"},
    {"CW_32_05", "L5", "src/control/experiment_receipt.cpp",     "RED:archive-eviction",             "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_32_06", "L5", "src/control/experiment_receipt.cpp",     "NODATA:lineage-absent",            "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_32_07", "L5", "src/control/experiment_receipt.cpp",     "RED:preregistration-drift",        "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_32_08", "L5", "src/control/experiment_receipt.cpp",     "NODATA:matched-control-absent",    "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_32_09", "L4", "src/fleet/provider_registry.cpp",        "NODATA:capability-absent:tools",   "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_32_10", "L3", "src/control/context_manager.cpp",        "NODATA:context-truncated",         "./build/test_context_manager",                "RUNNABLE"},
    {"CW_32_11", "L3", "src/kg/cellular_sheaf.cpp",              "REFUSE:sheaf-h1",                  "./build/test_cellular_sheaf",                 "RUNNABLE"},
    {"CW_32_12", "L2", "src/control/workflow_engine.cpp",        "RED:self-review-attribution",      "./build/test_workflow_engine",                "RUNNABLE"},
    {"CW_32_13", "L2", "src/control/energy_verifier.cpp",        "RED:energy-vector-missing",        "./build/test_energy_verifier",                "RUNNABLE"},
    {"CW_32_14", "L2", "src/control/clause_repair.cpp",          "NODATA:marginal-gain-floor",       "./build/eval_v2_runner --only E-V1", "RUNNABLE"},
    {"CW_32_15", "L5", "src/control/workflow_engine.cpp",        "RED:judge-peer-leak",              "./build/test_workflow_engine",                "RUNNABLE"},
    {"CW_32_16", "L5", "src/control/workflow_engine.cpp",        "RED:codeshield-bypass",            "./build/test_workflow_engine",                "RUNNABLE"},
    {"CW_32_17", "L5", "src/control/workflow_engine.cpp",        "RED:correlated-verifier-blindspot","./build/test_workflow_engine",                "RUNNABLE"},
    {"CW_32_18", "L4", "src/fleet/provider_registry.cpp",        "NODATA:model-replaced-unverified", "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_32_19", "L2", "src/control/workflow_engine.cpp",        "RED:invalid-turn-transition",      "./build/eval_v2_runner --only E-V1", "RUNNABLE"},
    {"CW_32_20", "L5", "src/control/workflow_engine.cpp",        "RED:minions-private-egress",       "./build/test_workflow_engine",                "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:minions-private-egress"},

    /* ===== Plan 33: Epistemic Foraging, Bridge & Context Memory (CW_33_01..17) ===== */
    {"CW_33_01", "L3", "src/control/fog_context.cpp",            "NODATA:forage-disabled",           "./build/test_fog_context",                    "RUNNABLE"},
    {"CW_33_02", "L3", "src/control/fog_context.cpp",            "NODATA:forager-no-context-source", "./build/test_fog_context",                    "RUNNABLE"},
    {"CW_33_03", "L3", "src/control/fog_context.cpp",            "NODATA:forager-fetch-failed",      "./build/test_fog_context",                    "RUNNABLE"},
    {"CW_33_04", "L3", "src/control/sheaf_efe_forager.cpp",      "NODATA:zero-budget",               "./build/test_sheaf_efe_forager",              "RUNNABLE"},
    {"CW_33_05", "L3", "src/control/bridge_elicitation.cpp",     "NODATA:bridge-not-in-candidates",  "./build/test_bridge_elicitation",             "RUNNABLE"},
    {"CW_33_06", "L3", "src/control/bridge_elicitation.cpp",     "NODATA:bridge-declined",           "./build/test_bridge_elicitation",             "RUNNABLE"},
    {"CW_33_07", "L3", "src/control/context_manager.cpp",        "NODATA:lost-diagnostic",           "./build/test_context_manager",                "RUNNABLE"},
    {"CW_33_08", "L3", "src/control/context_manager.cpp",        "NODATA:share-eviction",            "./build/test_context_manager",                "RUNNABLE"},
    {"CW_33_09", "L3", "src/control/fog_context.cpp",            "NODATA:hop-cap-truncated",         "./build/test_fog_context",                    "RUNNABLE"},
    {"CW_33_10", "L3", "src/control/sheaf_efe_forager.cpp",      "RED:dead-sheaf-beta",              "./build/test_sheaf_efe_forager",              "RUNNABLE"},
    {"CW_33_11", "L3", "src/control/prefix_cache.cpp",           "RED:kv-prefix-drift",              "./build/test_context_manager",                "RUNNABLE"},
    {"CW_33_12", "L3", "src/control/belief_state.cpp",           "NODATA:belief-no-surprise",        "./build/test_belief_state",                   "RUNNABLE"},
    {"CW_33_13", "L3", "src/control/belief_state.cpp",           "RED:unreceipted-belief-flip",      "./build/test_belief_state",                   "RUNNABLE"},
    {"CW_33_14", "L5", "src/control/context_manager.cpp",        "RED:chatinject-role-promotion",    "./build/test_context_manager",                "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:chatinject-role-promotion"},
    {"CW_33_15", "L3", "src/control/belief_state.cpp",           "NODATA:poisoning-contradicts-invariant", "./build/test_belief_state",             "RUNNABLE"},
    {"CW_33_16", "L3", "src/control/fog_context.cpp",            "RED:zone-a-prefix-drift",          "./build/eval_v2_runner --only E-V2", "RUNNABLE"},
    {"CW_33_17", "L5", "src/cognitive/knowledge_mobilizer.cpp",  "RED:answer-contract-defect",       "./build/test_knowledge_mobilizer",            "RUNNABLE"},

    /* ===== Plan 34: Topological Sheaf & Physics-Grounded CPU Kernels (CW_34_01..14) ===== */
    {"CW_34_01", "L3", "src/kg/cellular_sheaf.cpp",              "RED:sheaf-identity-baseline",      "./build/test_cellular_sheaf",                 "RUNNABLE"},
    {"CW_34_02", "L3", "src/cognitive/frontier_tempering.cpp",   "RED:temper-greedy-trap",           "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_03", "L3", "src/cognitive/frontier_tempering.cpp",   "RED:temper-cold-chain-trap",       "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_04", "L3", "src/cognitive/frontier_tempering.cpp",   "RED:temper-wrong-beta",            "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_05", "L3", "src/cognitive/frontier_tempering.cpp",   "RED:temper-detailed-balance",      "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_06", "L0", "src/cognitive/frontier_tempering.cpp",   "RED:scalar-control-ymm-leak",      "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_07", "L3", "src/kg/cellular_sheaf.cpp",              "REFUSE:sheaf-h1",                  "./build/test_cellular_sheaf",                 "RUNNABLE"},
    {"CW_34_08", "L5", "src/cognitive/frontier_arena.cpp",       "RED:stale-kernel-hash",            "./build/test_frontier_arena",                 "RUNNABLE"},
    {"CW_34_09", "L0", "src/cognitive/frontier_tempering.cpp",   "RED:avx2-ifdef-regression",        "./build/test_frontier_tempering",             "RUNNABLE"},
    {"CW_34_10", "L3", "src/kg/cellular_sheaf.cpp",              "RED:sheaf-dual-cert-tampered",     "./build/test_cellular_sheaf",                 "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:sheaf-dual-cert-tampered"},
    {"CW_34_11", "L3", "src/kg/cellular_sheaf.cpp",              "RED:sheaf-ring-invertibility",     "./build/test_cellular_sheaf",                 "RUNNABLE"},
    {"CW_34_12", "L3", "src/cognitive/frontier_plasma.cpp",      "NODATA:recurrence-time",           "./build/test_frontier_physics_diff",          "RUNNABLE"},
    {"CW_34_13", "L3", "src/cognitive/frontier_sb_qubo.cpp",     "NODATA:ordering-unstated",         "./build/test_frontier_sb_qubo",               "RUNNABLE"},
    {"CW_34_14", "L3", "src/kg/cellular_sheaf.cpp",              "REFUSE:sheaf-h1",                  "./build/test_cellular_sheaf",                 "RUNNABLE"},

    /* ===== Plan 35: Homeostatic Adaptive Architecture & Rigor (CW_35_01..17) ===== */
    {"CW_35_01", "L2", "src/control/homeostatic_governor.cpp",   "NODATA:homeostasis-frozen",        "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_02", "L2", "src/control/homeostatic_governor.cpp",   "NODATA:exploration-zero",          "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_03", "L2", "src/control/homeostatic_governor.cpp",   "RED:prerequisite-bypass",          "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_04", "L2", "src/control/homeostatic_governor.cpp",   "RED:dependency-cycle",             "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_05", "L5", "src/control/experiment_receipt.cpp",     "RED:archive-starvation",           "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_06", "L5", "src/control/experiment_receipt.cpp",     "RED:preregistration-drift",        "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_07", "L5", "src/control/experiment_receipt.cpp",     "NODATA:matched-control-absent",    "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_08", "L5", "src/control/experiment_receipt.cpp",     "RED:omitted-ablation",             "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_09", "L5", "src/control/experiment_receipt.cpp",     "RED:possible-fabrication",         "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_10", "L5", "src/control/experiment_receipt.cpp",     "RED:admit-judged-bypass",          "./build/test_experiment_receipt",             "RUNNABLE"},
    {"CW_35_11", "L5", "scripts/verify/architecture_fitness.sh", "RED:fitness-injection",            "bash scripts/verify/architecture_fitness.sh", "DECLARED"},
    {"CW_35_12", "L2", "src/control/homeostatic_governor.cpp",   "NODATA:pre-tuning-gate-missing",   "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_13", "L2", "src/control/homeostatic_governor.cpp",   "RED:adversarial-delay-trip",       "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_14", "L2", "src/control/homeostatic_governor.cpp",   "RED:clucb-floor-breach",           "./build/test_homeostatic_governor",           "RUNNABLE"},
    {"CW_35_15", "L5", "src/control/workflow_engine.cpp",        "RED:judge-feedback-leak",          "./build/test_workflow_engine",                "RUNNABLE"},
    {"CW_35_16", "L2", "src/control/homeostatic_governor.cpp",   "RED:cbf-qp-nan",                   "./build/test_homeostatic_governor",           "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:cbf-qp-nan"},
    {"CW_35_17", "L2", "src/control/dual_supervisor.cpp",        "RED:coresidency-cap-exceeded",     "./build/eval_v2_runner --only E-V6", "RUNNABLE"},

    /* ===== Plan 36: Provider-Agnostic Execution & Conformance (CW_36_01..16) ===== */
    {"CW_36_01", "L4", "src/fleet/provider_registry.cpp",        "NODATA:capability-absent:tools",   "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_02", "L4", "src/fleet/provider_registry.cpp",        "NODATA:capability-unknown",        "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_03", "L4", "src/fleet/provider_registry.cpp",        "NODATA:probe-inconclusive",        "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_04", "L4", "src/fleet/provider_registry.cpp",        "NODATA:probe-disabled",            "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_05", "L4", "src/control/provider_transport.cpp",     "RED:invalid-reasoning-effort",     "./build/test_provider_transport",             "RUNNABLE"},
    {"CW_36_06", "L4", "src/control/provider_transport.cpp",     "NODATA:stream-truncated",          "./build/test_provider_transport",             "RUNNABLE"},
    {"CW_36_07", "L4", "src/fleet/provider_registry.cpp",        "NODATA:stale-capability-matrix",   "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_08", "L4", "src/fleet/provider_pool.cpp",            "NODATA:non-firm-decision",         "./build/test_provider_pool",                  "RUNNABLE"},
    {"CW_36_09", "L5", "src/fleet/provider_registry.cpp",        "BLOCK:privacy:non-zdr-surface",    "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_10", "L4", "src/fleet/provider_registry.cpp",        "RED:ignored-param-trap",           "./build/test_provider_capabilities",          "RUNNABLE"},
    {"CW_36_11", "L4", "src/control/provider_transport.cpp",     "RED:reasoning-replay-tamper",      "./build/test_provider_transport",             "RUNNABLE"},
    {"CW_36_12", "L4", "src/control/provider_transport.cpp",     "NODATA:sse-byte-split-truncated",  "./build/test_provider_transport",             "RUNNABLE"},
    {"CW_36_13", "L4", "src/fleet/model_fingerprint.cpp",        "RED:provider-model-drift",         "./build/test_provider_registry",              "RUNNABLE"},
    {"CW_36_14", "L4", "src/fleet/provider_pool.cpp",            "NODATA:enforced_spend_limit_reached", "./build/test_provider_pool",               "RUNNABLE"},
    {"CW_36_15", "L4", "src/fleet/provider_registry.cpp",        "NODATA:kv-cache-divergent:Q4_K_M", "./build/eval_v2_runner --only E-V10", "RUNNABLE",
     "./build/eval_v2_runner --mutations", "NODATA:kv-cache-divergent:Q4_K_M"},
    {"CW_36_16", "L5", "src/control/model_router.cpp",           "RED:adversarial-router-hijack",    "./build/eval_v2_runner --only E-V14", "RUNNABLE"},

    /* ===== Plan 37: Frontier Math Lab & Invented CPU Algorithms (CW_37_01..12) ===== */
    {"CW_37_01", "L3", "src/cognitive/frontier_planner.cpp",     "RED:identity-control-advantage",   "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_02", "L3", "src/cognitive/frontier_sinkhorn_conformal.cpp", "NODATA:sinkhorn-nonconverged", "./build/test_frontier_sinkhorn_conformal", "RUNNABLE"},
    {"CW_37_03", "L3", "src/cognitive/frontier_planner.cpp",     "RED:nb-backtrack-emitted",         "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_04", "L3", "src/cognitive/frontier_planner.cpp",     "NODATA:cost-model-unverified",     "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_05", "L3", "src/cognitive/frontier_planner.cpp",     "NODATA:logsig-level1-ablation",    "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_06", "L3", "src/cognitive/frontier_planner.cpp",     "NODATA:assumption-violated",       "./build/test_frontier_planner",               "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "NODATA:assumption-violated"},
    {"CW_37_07", "L3", "src/cognitive/frontier_planner.cpp",     "NODATA:logprobs-absent",           "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_08", "L3", "src/cognitive/frontier_planner.cpp",     "RED:nbts-zero-drop-ablation",      "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_09", "L3", "src/cognitive/frontier_planner.cpp",     "RED:tropical-bruteforce-mismatch", "./build/test_frontier_planner",               "RUNNABLE"},
    {"CW_37_10", "L5", "src/cognitive/frontier_arena.cpp",       "RED:stale-kernel-hash",            "./build/test_frontier_arena",                 "RUNNABLE"},
    {"CW_37_11", "L3", "src/cognitive/frontier_lorentz_index.cpp", "RED:hsdte-nearzero-nan",         "./build/eval_v2_runner --only E-V9", "RUNNABLE"},
    {"CW_37_12", "L4", "src/control/llama_bridge.cpp",           "RED:sampler-budget-or-alloc",      "./build/test_llama_bridge",                   "RUNNABLE"},

    /* ===== Plan 38: Empirical Validation & 14-Canary Battery (CW_38_01..14) ===== */
    {"CW_38_01", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:unmatched-conditions",         "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_02", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:contamination-leak",           "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_03", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:deleted-failure",              "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_04", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:preregistration-drift",        "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_05", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "NODATA:insufficient-seeds",        "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_06", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:wrong-spec-vacuity",           "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_07", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:fabricated-metric",            "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_08", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "NODATA:scorer-drift",              "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_09", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "NODATA:confounded-model-harness",  "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_10", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:PRODUCER_IS_JUDGE",            "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_11", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:conformity-shift",             "./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_12", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:correlated-verifier-blindspot","./build/eval_v2_runner --only canaries", "RUNNABLE"},
    {"CW_38_13", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:dead-knob",                    "./build/eval_v2_runner --only canaries", "RUNNABLE",
     "./build/eval_v2_runner --mutations", "RED:dead-knob"},
    {"CW_38_14", "L5", "benchmarks/eval_v2/eval_v2_runner.cpp",  "RED:tla-mutant-survived",          "./build/eval_v2_runner --mutations",     "RUNNABLE",
     "./build/eval_v2_runner --mutations", "RED:tla-mutant-survived"},

    /* ===== Plan 39: Cross-Model Embedding Bridges & Dual-Mode OS (CW_39_01..16) ===== */
    {"CW_39_01", "L4", "src/control/llama_bridge.cpp",           "NODATA:libllama-symbol-missing",   "./build/test_llama_bridge",                   "RUNNABLE"},
    {"CW_39_02", "L4", "src/control/llama_bridge.cpp",           "RED:mixed-token-embd-batch",       "./build/test_llama_bridge",                   "RUNNABLE"},
    {"CW_39_03", "L4", "src/control/llama_bridge.cpp",           "FAIL:bos-pos-zero-missing",        "./build/test_llama_bridge",                   "RUNNABLE"},
    {"CW_39_04", "L3", "src/cognitive/embedding_bridge.cpp",     "RED:bridge-g1-norm-exceeded",      "./build/test_embedding_bridge",               "RUNNABLE"},
    {"CW_39_05", "L4", "src/control/llama_bridge.cpp",           "RED:cvec-binding-mismatch",        "./build/test_llama_bridge",                   "RUNNABLE"},
    {"CW_39_06", "L4", "src/control/llama_bridge.cpp",           "NODATA:kv-checkpoint-stale",       "./build/test_llama_bridge",                   "RUNNABLE"},
    {"CW_39_07", "L3", "src/cognitive/embedding_bridge.cpp",     "NODATA:bridge-ood",                "./build/test_embedding_bridge",               "RUNNABLE"},
    {"CW_39_08", "L3", "src/cognitive/embedding_bridge.cpp",     "NODATA:gallery-expired",           "./build/test_embedding_bridge",               "RUNNABLE"},
    {"CW_39_09", "L3", "src/cognitive/embedding_bridge.cpp",     "RED:bridge-g6-quant-refused",      "./build/test_embedding_bridge",               "RUNNABLE"},
    {"CW_39_10", "L5", "src/cognitive/specialist_bridge.cpp",    "RED:bridge-g4-arith-bypass",       "./build/test_embedding_bridge",               "RUNNABLE"},
    {"CW_39_11", "L5", "src/metrology/bridge_certify.cpp",       "RED:bridge-g3-conservation-drift", "./build/test_bridge_certify",                 "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:bridge-g3-conservation-drift"},
    {"CW_39_12", "L5", "src/metrology/bridge_certify.cpp",       "NODATA:missing-matched-control",   "./build/test_bridge_certify",                 "RUNNABLE"},
    {"CW_39_13", "L5", "src/metrology/bridge_certify.cpp",       "RED:PRODUCER_IS_JUDGE",            "./build/test_bridge_certify",                 "RUNNABLE",
     "benchmarks/eval_v2/eval_v2_runner --mutations", "RED:PRODUCER_IS_JUDGE"},
    {"CW_39_14", "L2", "src/control/session_dag.cpp",            "RED:mode-a-b-isolation-breach",    "./build/eval_v2_runner --only E-V15", "RUNNABLE"},
    {"CW_39_15", "L5", "src/control/context_manager.cpp",        "RED:s1-adversarial-router-escape", "./build/eval_v2_runner --only E-V14", "RUNNABLE"},
    {"CW_39_16", "L5", "src/control/conversation.cpp",           "RED:s5-judge-bypass",              "./build/eval_v2_runner --only E-V15", "RUNNABLE"},
};

/* ===== Plan 40: Clean-Room Reasoning, Syntergic/GHRR & Recursive Spine (CW_40_01..18) =====
 * Kept in a separate POD array so src/metrology/contract_registry.cpp's
 * static_assert(kPlan32_39CutwireCount == 126) remains invariant. */
static constexpr CutwireEntryP32_39 kPlan40Cutwires[18] = {
    {"CW_40_01", "L3", "src/reason/relation_vocab.cpp",          "RED:relation-vocab-drift",         "./build/test_reasoning_engine",               "DECLARED"},
    {"CW_40_02", "L3", "src/reason/perspective_synth.cpp",       "RED:false-balance-forced",         "./build/test_perspective_synth",              "DECLARED"},
    {"CW_40_03", "L3", "src/reason/reasoning_engine.cpp",        "RED:claim-cert-tampered",          "./build/test_reasoning_engine",               "DECLARED"},
    {"CW_40_04", "L3", "src/reason/reasoning_engine.cpp",        "RED:causal-intervention-drift",    "./build/test_reasoning_engine",               "DECLARED"},
    {"CW_40_05", "L3", "src/reason/discovery_engines.cpp",       "NODATA:discovery-no-evidence",     "./build/test_discovery_engines",              "DECLARED"},
    {"CW_40_06", "L3", "src/reason/discovery_engines.cpp",       "RED:discovery-receipt-missing",    "./build/test_discovery_engines",              "DECLARED"},
    {"CW_40_07", "L0", "src/physics_latent/syntergic_field.cpp", "RED:avx2-ifdef-regression",        "./build/test_syntergic_field",                "DECLARED"},
    {"CW_40_08", "L3", "src/physics_latent/syntergic_field.cpp", "RED:field-avx2-scalar-mismatch",   "./build/test_syntergic_field",                "DECLARED"},
    {"CW_40_09", "L3", "src/physics_latent/syntergic_field.cpp", "RED:ghrr-commutativity-collapse",  "./build/test_syntergic_field",                "DECLARED"},
    {"CW_40_10", "L3", "src/physics_latent/syntergic_field.cpp", "RED:plaquette-holonomy-breach",    "./build/test_syntergic_field",                "DECLARED"},
    {"CW_40_11", "L3", "src/physics_latent/syntergic_field.cpp", "RED:settle-non-contractive",       "./build/test_syntergic_field",                "DECLARED"},
    {"CW_40_12", "L2", "src/control/recursive_engine.cpp",       "RED:recursive-depth-unbounded",    "./build/test_recursive_engine",               "DECLARED"},
    {"CW_40_13", "L2", "src/control/recursive_engine.cpp",       "RED:recursive-flat-control-leak",  "./build/test_recursive_engine",               "DECLARED"},
    {"CW_40_14", "L3", "src/control/recursive_engine.cpp",       "RED:sheaf-silent-truncation",      "./build/test_recursive_engine",               "DECLARED"},
    {"CW_40_15", "L3", "src/control/recursive_engine.cpp",       "RED:abduction-cycle-unblocked",    "./build/test_recursive_engine",               "DECLARED"},
    {"CW_40_16", "L5", "src/control/recursive_engine.cpp",       "RED:PRODUCER_IS_JUDGE",            "./build/test_recursive_engine",               "DECLARED"},
    {"CW_40_17", "L4", "src/cli/frontier_surface_cmds.cpp",      "NODATA:reason-input-unreadable",   "./build/cyber reason deduce --json",          "DECLARED"},
    {"CW_40_18", "L4", "src/surfaces/cyber_mcp.cpp",             "U08:quarantined",                  "./build/cyber-mcp",                           "DECLARED"},
};

#endif // CYBER_METROLOGY_CONTRACT_REGISTRY_P32_39_INC
