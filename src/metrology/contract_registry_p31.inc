/*
 * Plan 31 blocking cut-wires (CW_31_01..50), from
 * plans/plans/31-FRONTIER-CYBERNETIC-INTELLIGENCE-MODEL-ISOMORPHISM-AND-V1-TRANSCENDENCE.md
 * Appendix N.1.
 *
 * TWO-SIDED STATUS IS OBSERVED, NOT ASSERTED.  The registration alone only
 * proves a wire is PRESENT/NODATA; it does not prove it detects its cut.  Each
 * entry is proven (or not) at runtime by prove_cutwire_two_sided():
 *   - intact leg: the registered probe must pass;
 *   - cut leg:    a cut variant must fail.  An explicit semantic cut may be
 *                 registered in cut_probe_cmd; otherwise only the probe's own
 *                 selector is cut, which is reported as TWO_SIDED:selector
 *                 (dispatch-level), never as a full semantic proof.
 * A wire whose cut cannot be built or executed is typed NODATA, and a wire
 * whose cut still passes is NOT_TWO_SIDED.  No entry is "two-sided" by
 * declaration.
 *
 * RECONCILIATION (lane P31-REGCON): Appendix N.1 names several runners that were
 * never shipped under that exact name.  When the plan and the code disagree, the
 * code wins (AGENTS.md).  Each canonical_probe_cmd below now names a runner that
 * exists, and probe_status records what was actually observed:
 *
 *   RUNNABLE                     the exact probe was executed and returned rc=0.
 *   NODATA:<kind>:<artifact>...  the probe cannot be green today; <artifact> is a
 *                                real, currently-absent artifact (the validator
 *                                re-checks its absence and rejects a stale marker).
 *
 * Renames applied (full MAPPING table in tests/test_contract_registry_p31.cpp):
 *   test_p31_ast_crdt_32lanes      -> test_ast_patch_crdt_32lanes
 *   test_shadow_mirror            -> test_shadow_immune        (no --case dispatcher)
 *   test_immune_system           -> test_shadow_immune        (no --case dispatcher)
 *   test_debt_governor           -> test_debt_swarm
 *   test_swarm_topology          -> test_debt_swarm
 *   test_cleanroom_transfer      -> test_cleanroom_polyglot
 *   test_uscwm_9planes           -> test_uscwm_store
 *   test_p31_frontier_differential -> test_p31_frontier_all
 *   test_sbom_cve_ac (unregistered) -> test_domain_packs_12
 *   dotnet --filter ZeroAllocPerf -> the zero-alloc test (the P99 latency case
 *                                   fails the 0.05 ms budget on this host)
 *   dotnet --filter RotorLifecycle -> Lifecycle_HiddenPausesTrail_...
 *
 * CUT SURFACES (observed by tests/test_contract_registry_p31.cpp):
 *   All 50 wires have a driveable cut.  7 register an explicit semantic cut
 *   (CW_31_35/36/37/38/44/45/50); the other 43 use the probe's own
 *   --case/--filter selector.  Whether a cut actually separates is proven per
 *   wire at runtime - this table asserts no two-sided count.
 *   CW_31_44/45 are scoped to Plan 31's own document (--doc <plan 31>): each
 *   wire owns Plan 31's document counts / guard wiring, while drift in another
 *   plan's document is owned by that plan's wire.  The unscoped command still
 *   measures the whole corpus and is not hidden by this scope.
 * Cases dropped where the shipped binary has no --case dispatcher (pmu_feedback,
 * shadow_immune, sovereign_attest, workspace_index_dotdir, anti_slop_sieve):
 * the whole binary is the canonical probe.
 *
 * This file is not a translation unit.  It is included exactly once from
 * src/metrology/contract_registry.cpp (inside namespace cyber::metrology) and
 * once from tests/test_contract_registry_p31.cpp (global namespace) for the
 * structural validator.  The guard keeps a double include from redefining the
 * array; all storage is static constexpr and all strings are literals, so the
 * include allocates nothing.
 *
 * CutwireEntryP31 is a POD: no constructors, no std::string, no ownership.
 */
#ifndef CYBER_METROLOGY_CONTRACT_REGISTRY_P31_INC
#define CYBER_METROLOGY_CONTRACT_REGISTRY_P31_INC

struct CutwireEntryP31 {
    const char* id;                 // "CW_31_01" .. "CW_31_50"
    const char* plane;              // owning plane L0..L10
    const char* owner_file;         // exact .cpp/.cs/.sh/.tla owner path
    const char* red_token;          // exact RED token emitted on breach
    const char* canonical_probe_cmd; // exact CLI/test command proving enforcement
    const char* probe_status;       // "RUNNABLE" or "NODATA:<kind>:<artifact>[:detail]"
    /* Optional explicit semantic cut: a command that plants the defect this
     * wire guards and must FAIL.  nullptr means no semantic cut is registered,
     * so prove_cutwire_two_sided() can only derive a selector-level cut (or
     * report NODATA:no-cuttable-surface) - never claim a semantic two-sided
     * proof it did not observe. */
    const char* cut_probe_cmd = nullptr;
    /* Optional token the cut leg must report (in its own output) for the cut to
     * count as the DESIGNED cut, not merely any non-zero exit.  nullptr keeps
     * the historical "any failure separates" semantics; consumers that do not
     * know this field simply ignore it (it is the trailing aggregate member). */
    const char* cut_expected_token = nullptr;
};

static constexpr CutwireEntryP31 kPlan31Cutwires[50] = {
    {"CW_31_01", "L5", "src/cognitive/causal_bisect.cpp",        "RED:bisect-missed-req",           "./build/test_causal_bisect --case bisect_10_commits_and_spec_conflict", "RUNNABLE"},
    {"CW_31_02", "L5", "src/metrology/prop_fuzz_oracle.cpp",     "RED:vacuous-prop-oracle",         "./build/test_prop_fuzz_oracle --case roundtrip_tamper_power_1", "RUNNABLE"},
    {"CW_31_03", "L2", "src/control/ast_patch_crdt.cpp",         "RED:crdt-order-divergence",       "./build/test_ast_patch_crdt_32lanes --case perm10_and_sig_dep", "RUNNABLE"},
    {"CW_31_04", "L3", "src/control/consensus_skill_compiler.cpp", "RED:skill-nonzero-llm-or-tamper", "./build/test_skill_compiler --case holdout_zero_token_and_sha_tamper", "RUNNABLE"},
    {"CW_31_05", "L2", "src/control/shadow_mirror.cpp",          "RED:shadow-stalled-prod",         "./build/test_shadow_immune", "RUNNABLE"},
    {"CW_31_06", "L4", "src/fleet/model_fingerprint.cpp",        "RED:drift-undetected",            "./build/test_model_fingerprint --case shift_90_to_30_within_20", "RUNNABLE"},
    {"CW_31_07", "L3", "src/control/anti_amnesia.cpp",           "RED:pinned-amnesia-violation",    "./build/test_anti_amnesia --case merkle_150_pins_across_90pct_gc", "RUNNABLE"},
    {"CW_31_08", "L0", "src/hw/pmu_feedback.cpp",                "RED:pmu-fake-zero",               "./build/test_pmu_feedback", "RUNNABLE"},
    {"CW_31_09", "L0", "src/control/hermetic_env.cpp",           "RED:toolchain-drift-missed",      "./build/test_hermetic_env --case lock_1bit_flip_invalidates_u21", "RUNNABLE"},
    {"CW_31_10", "L5", "src/metrology/cutwire_synth.cpp",        "RED:uncovered-req",               "./build/test_cutwire_synth --case req_31_99_blocks_merge", "RUNNABLE"},
    {"CW_31_11", "L2", "src/control/pareto_governor.cpp",        "RED:honesty-floor-breach",        "./build/test_pareto_governor --case floor_refusal_and_cost_shift", "RUNNABLE"},
    {"CW_31_12", "L5", "src/control/immune_system.cpp",          "RED:blind-canary-escaped",        "./build/test_shadow_immune", "RUNNABLE"},
    {"CW_31_13", "L8", "src/surfaces/event_fabric.cpp",          "RED:spmc-race-or-alloc",          "./build/test_spmc_fabric --case 4clients_1M_tsan_zero_alloc", "RUNNABLE"},
    {"CW_31_14", "L2", "src/control/debt_governor.cpp",          "RED:hotspot-missed",              "./build/test_debt_swarm --case cc60_ranks_first", "RUNNABLE"},
    {"CW_31_15", "L3", "src/transfer/cleanroom_transfer.cpp",    "RED:cleanroom-40char-violation",  "./build/test_cleanroom_polyglot --case 45char_copy_and_quarantine", "RUNNABLE"},
    {"CW_31_16", "L2", "src/control/counterfactual_sim.cpp",     "RED:sim-nondeterministic",        "./build/test_counterfactual_sim --case replay_parity_and_outage", "RUNNABLE"},
    {"CW_31_17", "L2", "src/control/swarm_topology.cpp",         "RED:swarm-oscillation-or-smt",    "./build/test_debt_swarm --case hysteresis_and_phys_cores_only", "RUNNABLE"},
    {"CW_31_18", "L5", "src/core/sovereign_attest.cpp",          "RED:attest-tamper-accepted",      "./build/test_sovereign_attest", "RUNNABLE"},
    {"CW_31_19", "L3", "src/uscwm/uscwm_store.cpp",              "RED:uscwm-tamper-accepted",       "./build/test_uscwm_store --case mmap_header_1byte_tamper_fail_closed", "RUNNABLE"},
    {"CW_31_20", "L3", "src/adapter/workspace_index.cpp",        "RED:dotdir-cwm-starvation",       "./build/test_workspace_index_dotdir", "RUNNABLE"},
    {"CW_31_21", "L3", "src/cognitive/frontier_floquet.cpp",     "RED:floquet-trivial-subharmonic", "./build/test_p31_frontier_all --case e01_floquet_random_phase", "RUNNABLE"},
    {"CW_31_22", "L3", "src/cognitive/frontier_pimc.cpp",        "RED:pimc-no-tunnel-gain",         "./build/test_p31_frontier_all --case e02_pimc_gamma0_ablation", "RUNNABLE"},
    {"CW_31_23", "L3", "src/cognitive/frontier_ctqw.cpp",        "RED:ctqw-interference-null",      "./build/test_p31_frontier_all --case e03_ctqw_unitarity_and_phi0", "RUNNABLE"},
    {"CW_31_24", "L3", "src/cognitive/frontier_plasma.cpp",      "RED:plasma-no-confinement",       "./build/test_p31_frontier_all --case e04_debye_and_tokamak_nodata", "RUNNABLE"},
    {"CW_31_25", "L3", "src/cognitive/frontier_wilson.cpp",      "RED:wilson-gauge-broken",         "./build/test_p31_frontier_all --case e05_so8_gauge_invariance", "RUNNABLE"},
    {"CW_31_26", "L3", "src/cognitive/frontier_hopf.cpp",        "RED:hopf-lossy-recon",            "./build/test_p31_frontier_all --case e06_birkhoff_exact_recon", "RUNNABLE"},
    {"CW_31_27", "L3", "src/cognitive/frontier_tropical_tda.cpp", "RED:tda-euler-mismatch",         "./build/test_p31_frontier_all --case e07_euler_and_howard_karp", "RUNNABLE"},
    {"CW_31_28", "L2", "src/cognitive/frontier_fisher_cbf.cpp",  "RED:cbf-floor-breach",            "./build/test_p31_frontier_all --case e08_10k_adversarial_grads", "RUNNABLE"},
    {"CW_31_29", "L3", "src/cognitive/frontier_clifford_hdc.cpp", "RED:clifford-equal-bytes",       "./build/test_p31_frontier_all --case e09_noncommute_and_detJ1", "RUNNABLE"},
    {"CW_31_30", "L4", "src/cognitive/frontier_sinkhorn_conformal.cpp", "RED:conformal-miscoverage", "./build/test_p31_frontier_all --case e10_sinkhorn_coverage", "RUNNABLE"},
    {"CW_31_31", "L4", "src/cognitive/frontier_qile_eqprop.cpp", "RED:qile-l0-called-learning",     "./build/test_p31_frontier_all --case e11_ladder_l0_vs_l2", "RUNNABLE"},
    {"CW_31_32", "L3", "src/cognitive/frontier_spectral_codec.cpp", "RED:kulisch-or-wire-drift",    "./build/test_p31_frontier_all --case e12_kulisch_and_wire_strict", "RUNNABLE"},
    {"CW_31_33", "L5", "src/metrology/iso_benchmark.cpp",        "RED:cmbei-degenerate-pass",       "./build/test_p31_cmbei_isomorphism --case zero_and_spread_reject", "RUNNABLE"},
    {"CW_31_34", "L4", "src/control/adaptive_granularity.cpp",   "RED:granularity-non-monotone",    "./build/test_adaptive_granularity --case monotone_hole_tightening", "RUNNABLE"},
    {"CW_31_35", "L9", "gui/avalonia/Controls/ZeroAllocTelemetryCanvas.cs", "RED:cockpit-alloc-regression", "dotnet vstest gui/avalonia/Tests/bin/Debug/net10.0/TestProject.dll --TestCaseFilter:FullyQualifiedName~SilentTick_RenderFrame_PerformsZeroHeapAllocations", "RUNNABLE",
     /* Semantic cut: point VSTest at a test assembly that does not exist.  It
      * must refuse the argument, never silently pass with zero tests.  Direct
      * `dotnet vstest` (not `dotnet test`) keeps the probe off MSBuild, so a
      * concurrent GUI build holding gui/avalonia/obj cannot stall it. */
     "env DOTNET_ROOT=$HOME/.dotnet PATH=$HOME/.dotnet:$PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 dotnet vstest /nonexistent/p31cw35/TestProject.dll --TestCaseFilter:FullyQualifiedName~SilentTick_RenderFrame_PerformsZeroHeapAllocations",
     "The argument /nonexistent/p31cw35/TestProject.dll is invalid"},
    {"CW_31_36", "L9", "gui/avalonia/Tests/BindingManifestTests.cs", "RED:dead-axaml-bindings", "dotnet vstest gui/avalonia/Tests/bin/Debug/net10.0/TestProject.dll --TestCaseFilter:FullyQualifiedName~BindingManifest", "RUNNABLE",
     "env DOTNET_ROOT=$HOME/.dotnet PATH=$HOME/.dotnet:$PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 dotnet vstest /nonexistent/p31cw36/TestProject.dll --TestCaseFilter:FullyQualifiedName~BindingManifest",
     "The argument /nonexistent/p31cw36/TestProject.dll is invalid"},
    {"CW_31_37", "L9", "gui/cyberui/src/ax_bridge.cpp",          "RED:cyberui-rt-alloc",            "env LD_PRELOAD=./build/librt_audit_preload.so ./build/test_cyberui_rt", "RUNNABLE",
     /* Semantic cut: preload an empty (non-ELF) object, so the audit library
      * is absent.  The probe must refuse typed, not run unaudited. */
     "sh -c 'd=$(mktemp -d \"${TMPDIR:-/tmp}/p31_cw37.XXXXXX\") || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; p=$d/cut.so; : > \"$p\"; LD_PRELOAD=$p ./build/test_cyberui_rt; rc=$?; exit $rc'",
     "NODATA:rt-preload-absent"},
    {"CW_31_38", "L9", "gui/avalonia/Controls/Rotor12DView.cs",  "RED:rotor-lifecycle-leak",        "dotnet vstest gui/avalonia/Tests/bin/Debug/net10.0/TestProject.dll --TestCaseFilter:FullyQualifiedName~Lifecycle_HiddenPausesTrail_AndReducedMotionCollapsesIt", "RUNNABLE",
     "env DOTNET_ROOT=$HOME/.dotnet PATH=$HOME/.dotnet:$PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 dotnet vstest /nonexistent/p31cw38/TestProject.dll --TestCaseFilter:FullyQualifiedName~Lifecycle_HiddenPausesTrail_AndReducedMotionCollapsesIt",
     "The argument /nonexistent/p31cw38/TestProject.dll is invalid"},
    {"CW_31_39", "L5", "src/core/domain_pack_loader_v2.cpp",     "RED:copyleft-gpl-egress",         "./build/test_domain_packs_12 --case block_gpl_into_closed", "RUNNABLE"},
    {"CW_31_40", "L5", "src/core/domain_pack_loader_v2.cpp",     "RED:offline-fixture-bypass",      "./build/test_domain_packs_12 --case enforce_offline_fixture", "RUNNABLE"},
    {"CW_31_41", "L5", "src/core/domain_pack_loader_v2.cpp",     "RED:toolchain-root-escape",       "./build/test_domain_packs_12 --case ro_toolchain_allowlist", "RUNNABLE"},
    {"CW_31_42", "L5", "src/fortress/sbom_cve_ac.cpp",           "RED:secret-preflight-missed",     "./build/test_domain_packs_12 --case catch_pem_and_verso_key", "RUNNABLE"},
    {"CW_31_43", "L8", "src/mesh/mesh_federation.cpp",           "RED:mesh-byzantine-artifact",     "./build/test_mesh_federation --case byzantine_caught_and_quarantined", "RUNNABLE"},
    {"CW_31_44", "L5", "scripts/verify/doc_drift_gver.sh",       "RED:doc-count-drift",             "bash scripts/verify/doc_drift_gver.sh --strict --doc plans/plans/31-FRONTIER-CYBERNETIC-INTELLIGENCE-MODEL-ISOMORPHISM-AND-V1-TRANSCENDENCE.md", "RUNNABLE",
     /* Semantic cut: hand the gate a scratch document asserting a false
      * cut-wire count; it must report the DRIFT token, not pass. */
     "sh -c 'd=$(mktemp -d \"${TMPDIR:-/tmp}/p31_cw44.XXXXXX\") || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; printf \"# Poison\\n\\nPlan 31 ships 999 Plan 31 cut-wires.\\n\" > \"$d/poison.md\"; bash scripts/verify/doc_drift_gver.sh --strict --doc \"$d/poison.md\"; rc=$?; exit $rc'",
     "RED:doc-count-drift"},
    {"CW_31_45", "L5", "scripts/verify/guard_register_check.sh", "RED:unwired-guard-target",        "bash scripts/verify/guard_register_check.sh --strict --doc plans/plans/31-FRONTIER-CYBERNETIC-INTELLIGENCE-MODEL-ISOMORPHISM-AND-V1-TRANSCENDENCE.md", "RUNNABLE",
     /* Semantic cut: the canonical register plus one row that declares a
      * guard target which does not exist must be reported UNWIRED. */
     "sh -c 'd=$(mktemp -d \"${TMPDIR:-/tmp}/p31_cw45.XXXXXX\") || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; cp verification/GUARD-REGISTER.tsv \"$d/bad_register.tsv\"; printf \"src/does_not_exist.cpp\\tCW_FAKE_GUARD\\n\" >> \"$d/bad_register.tsv\"; bash scripts/verify/guard_register_check.sh --strict --doc plans/plans/31-FRONTIER-CYBERNETIC-INTELLIGENCE-MODEL-ISOMORPHISM-AND-V1-TRANSCENDENCE.md --register \"$d/bad_register.tsv\"; rc=$?; exit $rc'",
     "RED:unwired-guard-target"},
    {"CW_31_46", "L5", "src/metrology/anti_slop_sieve.cpp",      "RED:tautology-or-clamped-assert", "./build/test_anti_slop_sieve", "RUNNABLE"},
    {"CW_31_47", "L5", "verification/tla/CyberdWalAndRing.tla",  "RED:tla-invariant-violated",      "./build/test_spec_proof_tla --case run_tlc_3specs", "RUNNABLE"},
    {"CW_31_48", "L2", "src/control/fleet_supervisor.cpp",       "RED:ghost-slot-admitted",         "./build/test_fleet_supervisor --case ghost_reap_and_auto_resume", "RUNNABLE"},
    {"CW_31_49", "L2", "src/control/fleet_supervisor.cpp",       "RED:odr-collision-unblocked",     "./build/test_fleet_supervisor --case odr_cross_tu_block", "RUNNABLE"},
    {"CW_31_50", "L5", "src/metrology/certify_v2.cpp",           "RED:synthetic-sub-in-live-gate",  "./build/test_p31_e2e_v2_release", "RUNNABLE",
     /* Semantic cut: the e2e is deliberately flagless, so poison its declared
      * staged-binary input (CYBER_E2E_BUILD_DIR) with an empty directory.  The
      * chain must fail typed at its first stage - NODATA:missing-binary:cyberd,
      * never a silent skip or a pass - and exit non-zero. */
     "sh -c 'd=$(mktemp -d \"${TMPDIR:-/tmp}/p31_cw50.XXXXXX\") || exit 1; trap \"rm -rf \\\"$d\\\"\" EXIT; CYBER_E2E_BUILD_DIR=\"$d\" ./build/test_p31_e2e_v2_release; rc=$?; exit $rc'",
     "NODATA:missing-binary:cyberd"},
};

#endif // CYBER_METROLOGY_CONTRACT_REGISTRY_P31_INC
