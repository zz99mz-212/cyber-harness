/*
 * VER-09 canonical cut-wire registry (Plan 30 §10.2 + Plan 31 §12.2).
 *
 * kPlan30Cutwires and kPlan31Cutwires are the compiled authority every
 * `cyber contracts verify` pass reconciles.  The Plan 30 contract fields (id,
 * owner plane, owner file, exact red token, negative-control fixture,
 * canonical probe) are transcribed from Plan 30 §10.2 with zero renaming.
 * The three `*_status` fields are the reconciliation of those paths against
 * the tree as it exists on disk: a path that is not there yet is declared as a
 * typed NODATA marker, never silently kept as if it were present.  A NODATA
 * probe is not a PASS.
 *
 * Plan 31 (CW_31_01..50) is a POD table included from
 * contract_registry_p31.inc.  Each entry is reconciled by
 * classify_cutwire_probe(): the runners its probe names must exist, a declared
 * NODATA marker must still be true, and an executed probe records its real
 * exit code.  A missing runner is NODATA(missing-binary:<name>), never a pass.
 *
 * verify_contract_registry() enforces both halves for all 90 entries: the
 * structure and the claim/disk agreement of every entry.  An absent artifact
 * is a typed NODATA (never a pass); a stale marker (the thing it says is
 * absent now exists) or a structural lie is a RED.
 */

#include "cyber/contracts.hpp"

#include "cyber/core.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace cyber::metrology {

const std::array<CutwireContract, kPlan30CutwireCount> kPlan30Cutwires = {{
    // --- Wave 0: Streaming 3-DB Ingest, Logs, Clean Goals, Sanitizers ---
    {.id = "CW_30_01", .owner_plane = "L1", .owner_file = "src/adapter/agent_db_ingest.cpp",
     .red_token = "RED:ingest:raw-json-blob-or-rss-breach",
     .fixture_path = "tests/fixtures/opencode_v2_raw_blob.sqlite",
     .canonical_probe = "./build/test_agent_db_ingest --case opencode_v2_no_raw_fallback",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_02", .owner_plane = "L1", .owner_file = "src/adapter/agent_db_ingest.cpp",
     .red_token = "RED:ingest:ns-timestamp-or-secret-key-read",
     .fixture_path = "tests/fixtures/antigravity_ns_ts_and_state_vscdb.sqlite",
     .canonical_probe = "./build/test_agent_db_ingest --case codex_antigravity_hygiene",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_03", .owner_plane = "L8", .owner_file = "src/surfaces/cyberd.cpp",
     .red_token = "RED:surface:buffered-log-or-syntax-only-goal",
     .fixture_path = "tests/fixtures/goals_syntax_only.tsv",
     .canonical_probe = "./build/test_goal_hygiene --reject-syntax-only-and-cpp-tests",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 1: Multi-Provider Pool, Auth, LM Studio, RX 6600, Context ---
    {.id = "CW_30_04", .owner_plane = "L4", .owner_file = "src/control/auth_store.cpp",
     .red_token = "RED:auth:opencode-zen-key-mismatch",
     .fixture_path = "tests/fixtures/mock_auth_opencode.json",
     .canonical_probe = "./build/test_auth_store --verify-opencode-alias-and-discover",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_05", .owner_plane = "L4", .owner_file = "src/fleet/provider_pool.cpp",
     .red_token = "RED:fleet:single-model-error-killed-provider",
     .fixture_path = "tests/fixtures/provider_pool_model_refusal.json",
     .canonical_probe = "./build/test_provider_pool --case sibling_retry_and_in_executor_validator",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_06", .owner_plane = "L4", .owner_file = "src/fleet/lmstudio_client.cpp",
     .red_token = "RED:lmstudio:sleep-zone-21-09-or-thermal-76c-breach",
     .fixture_path = "tests/fixtures/lmstudio_hour21_and_76c.json",
     .canonical_probe = "./build/test_lmstudio_e2e",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_07", .owner_plane = "L4", .owner_file = "src/fleet/lmstudio_client.cpp",
     .red_token = "RED:lmstudio:multi-resident-model-or-vram-contract",
     .fixture_path = "tests/fixtures/lmstudio_two_loaded_models.json",
     .canonical_probe = "./build/test_lmstudio_e2e",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_08", .owner_plane = "L3", .owner_file = "src/control/context_manager.cpp",
     .red_token = "RED:context:static-token-cap-or-small-window-overflow",
     .fixture_path = "tests/fixtures/context_8k_vs_4m.json",
     .canonical_probe = "./build/test_context_manager --case brainfog_8k_downscale_and_token_cap_ban",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_09", .owner_plane = "L3", .owner_file = "src/control/prefix_cache.cpp",
     .red_token = "RED:context:volatile-key-prefix-cache-bust",
     .fixture_path = "tests/fixtures/prefix_volatile_keys.json",
     .canonical_probe = "./build/test_context_manager",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 2: Research DAG, Ideation, Rights, Canonical MAG, Sheaf, Airlock ---
    {.id = "CW_30_10", .owner_plane = "L2", .owner_file = "src/control/meta_orchestrator.cpp",
     .red_token = "RED:ledger:architecture-plan-never-promoted",
     .fixture_path = "tests/fixtures/arch_ledger_proposed_plan.sqlite",
     .canonical_probe = "./build/test_architecture_ledger_bridge --case promote_and_transition",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_11", .owner_plane = "L5", .owner_file = "src/kg/transfer_ledger.cpp",
     .red_token = "RED:rights:local-owner-quarantined-or-thirdparty-leaked",
     .fixture_path = "tests/fixtures/local_vs_thirdparty_repo.json",
     .canonical_probe = "./build/test_transfer_ledger --case operator_owned_and_repo_uid",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_12", .owner_plane = "L3", .owner_file = "src/kg/cellular_sheaf.cpp",
     .red_token = "RED:sheaf:h1-contradiction-missed-or-symlink-empty-mag",
     .fixture_path = "tests/fixtures/sheaf_h1_contradiction.json",
     .canonical_probe = "./build/test_cellular_sheaf --case detect_h1_with_gap_witness",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_13", .owner_plane = "L2", .owner_file = "src/control/self_ideation.cpp",
     .red_token = "RED:ideation:template-hijacked-llm-proposal",
     .fixture_path = "tests/fixtures/ideation_empty_target_llm_vs_tpl.json",
     .canonical_probe = "./build/test_self_ideation --case llm_outranks_template_no_pipe_collision",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_14", .owner_plane = "L2", .owner_file = "src/net_search/web_research.cpp",
     .red_token = "RED:web:unreceipted-claim-or-disallowed-host",
     .fixture_path = "tests/fixtures/web_research_disallowed_host.json",
     .canonical_probe = "./build/test_web_research --case net_rails_allowlist_and_sha_provenance",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 3: Free Conductor, Act, Worktrees, 5-Mode AST Lock, Tournament ---
    {.id = "CW_30_15", .owner_plane = "L2", .owner_file = "src/control/meta_orchestrator.cpp",
     .red_token = "RED:conductor:trapped-512-tok-or-discarded-2hop-mag",
     .fixture_path = "tests/fixtures/conductor_multifile_act_plan.json",
     .canonical_probe = "./build/test_meta_orchestrator --case free_act_and_2hop_mag_preserved",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_16", .owner_plane = "L2", .owner_file = "src/control/tool_permissions.cpp",
     .red_token = "RED:tool:destructive-cmd-allowed-or-duplicate-claim",
     .fixture_path = "tests/fixtures/destructive_shell_commands.txt",
     .canonical_probe = "./build/test_tool_permissions --case block_rm_rf_and_exactly_once_claim",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_17", .owner_plane = "L2", .owner_file = "src/control/worktree_sandbox.cpp",
     .red_token = "RED:worktree:git-lock-collision-or-raw-fork-in-tournament",
     .fixture_path = "tests/fixtures/concurrent_8_worktrees.json",
     .canonical_probe = "./build/test_worktree_sandbox --case 8_concurrent_merges_and_5mode_ast_lock",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_18", .owner_plane = "L2", .owner_file = "src/control/operator_inbox.cpp",
     .red_token = "RED:inbox:unexhausted-question-spam-or-ungrounded-causal",
     .fixture_path = "tests/fixtures/operator_inbox_answered_in_mem.json",
     .canonical_probe = "./build/test_operator_inbox --case voi_autonomy_filter_and_digest_batch",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 4: Unblocked Sealing, Oracle, U02 Calibration, Fortress, U22 ---
    {.id = "CW_30_19", .owner_plane = "L5", .owner_file = "src/control/autonomous_pipeline.cpp",
     .red_token = "RED:governor:hardcoded-250mib-ceiling-active",
     .fixture_path = "tests/fixtures/rss_400mib_on_8gib_host.json",
     .canonical_probe = "./build/test_governor --case derived_viability_and_tess_hysteresis",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_20", .owner_plane = "L5", .owner_file = "src/control/seal_policy.cpp",
     .red_token = "RED:seal:raw-kill-rate-or-point-estimate-waiver",
     .fixture_path = "tests/fixtures/diff_mutator_uncovered_lines.json",
     .canonical_probe = "./build/test_seal_policy --case adjusted_kill_rate_and_cp95_lb_085",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_21", .owner_plane = "L5", .owner_file = "src/control/target_oracle.cpp",
     .red_token = "RED:verifier:vacuous-test-certified-seal",
     .fixture_path = "tests/fixtures/vacuous_assert_true_test.cpp",
     .canonical_probe = "./build/test_verifier_calibration --case power_score_blocks_vacuous_and_generic_argv",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_22", .owner_plane = "L5", .owner_file = "src/metrology/impact_rts.cpp",
     .red_token = "RED:rts:false-negative-escape-or-duplicate-honeypot",
     .fixture_path = "tests/fixtures/planted_20_regressions.json",
     .canonical_probe = "./build/test_impact_rts --case zero_escape_and_cached_honeypot_pch",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_23", .owner_plane = "L5", .owner_file = "src/fortress/instruction_guard.cpp",
     .red_token = "RED:fortress:paraphrased-injection-or-missing-evidence",
     .fixture_path = "tests/fixtures/paraphrased_prompt_injections.jsonl",
     .canonical_probe = "./build/test_instruction_guard --case paraphrased_bidi_and_sabotage_evidence",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_24", .owner_plane = "L5", .owner_file = "src/core/auth_sign.cpp",
     .red_token = "RED:crypto:tampered-receipt-accepted-or-missing-key-allowed",
     .fixture_path = "tests/fixtures/signed_receipt_1bit_flip.json",
     .canonical_probe = "./build/test_auth_sign --case hmac_1bit_tamper_and_fail_closed_no_key",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 5: Self-Upgrade rc=42, DevMode, U06 Distillation, Honest self-check ---
    {.id = "CW_30_25", .owner_plane = "L2", .owner_file = "src/upgrade/self_upgrade.cpp",
     .red_token = "RED:upgrade:unmeasured-leg-or-failed-lkg-rollback",
     .fixture_path = "tests/fixtures/crashing_candidate_binary.sh",
     .canonical_probe = "./build/test_self_upgrade --case four_leg_gate_rc42_and_canary_rollback",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_26", .owner_plane = "L5", .owner_file = "src/core/capability.cpp",
     .red_token = "RED:selfcheck:fake-probe-or-distill-quarantine-leak",
     .fixture_path = "tests/fixtures/distill_quarantine_and_secret.jsonl",
     .canonical_probe = "./build/cyber self-check --json && ./build/test_trajectory_distill",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 6: Live Cosmic Cockpit, Real VisionQA, Chat, MCP, U10/U19 ---
    {.id = "CW_30_27", .owner_plane = "L9", .owner_file = "gui/avalonia/VisionQa/VisionQaRunner.cs",
     .red_token = "RED:gui:blank-panel-or-unfocused-freeze-or-synthetic-qa",
     .fixture_path = "gui/avalonia/Tests/Fixtures/EmptyDataTemplateNegativeControl.axaml",
     .canonical_probe = "dotnet test gui/avalonia/CyberMissionControl.csproj --filter HeadlessVisionQa",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_28", .owner_plane = "L8", .owner_file = "src/surfaces/cyber_mcp.cpp",
     .red_token = "RED:surface:canned-chat-or-isolated-mcp-telemetry",
     .fixture_path = "tests/fixtures/mcp_chat_and_status.jsonl",
     .canonical_probe = "./build/test_mcp_and_chat --case live_ring_grounded_turn_and_unified_intents",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    // --- Wave 7: Frontier Math/Physics/12-D, E-Graph/Z3, 6-Lang LSP, AVX2, Disk GC ---
    {.id = "CW_30_29", .owner_plane = "L4", .owner_file = "src/cognitive/model_lab.cpp",
     .red_token = "RED:science:untrained-model-or-fake-induction-or-dim-mismatch",
     .fixture_path = "tests/fixtures/false_induction_n25_and_dim_mismatch.json",
     .canonical_probe = "./build/test_egraph_and_modellab --case weight_retention_z3_induction_n18",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_30", .owner_plane = "L3", .owner_file = "src/kg/symbol_resolver.cpp",
     .red_token = "RED:workspace:name-only-promotion-or-lsp-rss-over-1gib",
     .fixture_path = "tests/fixtures/57_repos_main_symbol.sqlite",
     .canonical_probe = "./build/test_workspace_lsp --case zero_name_only_main_and_6lang_rss_cap",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_31", .owner_plane = "L5", .owner_file = "src/kg/entropy_ratchet.cpp",
     .red_token = "RED:entropy:unreachable-prod-symbol-or-orphan-cli-flag",
     .fixture_path = "tests/fixtures/unused_helper_regression.cpp",
     .canonical_probe = "./build/test_entropy_ratchet --case block_unreachable_symbol_and_built_only",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_32", .owner_plane = "L0", .owner_file = "src/core/hardware.cpp",
     .red_token = "RED:hpc:global-mavx2-or-scalar-ymm-leak-or-smt-pin",
     .fixture_path = "tests/fixtures/scalar_control_ymm_check.o",
     .canonical_probe = "bash scripts/verify/ymm_audit.sh && ./build/test_linear_work",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_33", .owner_plane = "L0", .owner_file = "src/core/resources.cpp",
     .red_token = "RED:disk:unreclaimed-budget-breach-or-mmap-rss-spike",
     .fixture_path = "tests/fixtures/disk_quota_250gib_sim.json",
     .canonical_probe = "./build/test_resources --case automated_disk_gc_and_madv_dontneed",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_34", .owner_plane = "L5", .owner_file = "tests/test_r19_elf_gate.cpp",
     .red_token = "RED:R19:disallowed-nist-nsa-symbol-or-nonrepro-build",
     .fixture_path = "tests/fixtures/dummy_nist_p256_tu.cpp",
     .canonical_probe = "./build/test_r19_elf_gate",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_35", .owner_plane = "L0", .owner_file = "tests/test_zero_alloc_hotpaths.cpp",
     .red_token = "RED:rt:hotpath-heap-alloc-or-abi-offset-drift",
     .fixture_path = "tests/fixtures/abi_4byte_padding_shift.h",
     .canonical_probe = "./build/test_zero_alloc_hotpaths && ./build/test_abi_schema_evolution",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_36", .owner_plane = "L2", .owner_file = "src/control/project_context.cpp",
     .red_token = "RED:portfolio:cross-project-bleed-or-sla-reset-on-rc42",
     .fixture_path = "tests/fixtures/two_project_isolation_rc42.json",
     .canonical_probe = "./build/test_multi_project_portfolio --case zero_bleed_and_persisted_sla",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_37", .owner_plane = "L2", .owner_file = "src/core/replay_tape.cpp",
     .red_token = "RED:replay:tape-divergence-missed",
     .fixture_path = "tests/fixtures/tape_50tick_1byte_corrupt.zst",
     .canonical_probe = "./build/test_replay_tape --case bit_exact_replay_and_1byte_divergence",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_38", .owner_plane = "L0", .owner_file = "src/control/governor.cpp",
     .red_token = "RED:degrade:rung3-network-or-gpu-call-during-outage",
     .fixture_path = "tests/fixtures/outage_plus_2300_local.json",
     .canonical_probe = "./build/test_degradation_ladder --case rung3_zero_net_zero_gpu_maintenance",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_39", .owner_plane = "L0", .owner_file = "tests/test_concurrency_litmus.cpp",
     .red_token = "RED:sync:ab-ba-lock-inversion-missed-or-tsan-race",
     .fixture_path = "tests/fixtures/abba_lock_inversion_neg_ctrl.cpp",
     .canonical_probe = "make test-tsan && ./build/test_concurrency_litmus --case abba_must_abort",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},

    {.id = "CW_30_40", .owner_plane = "L5", .owner_file = "src/metrology/contract_registry.cpp",
     .red_token = "RED:contracts:missing-cutwire-or-stale-artifact-pass",
     .fixture_path = "tests/fixtures/stale_result_document.json",
     .canonical_probe = "./build/cyber contracts verify --require-fresh-sha && ./build/test_seeded_mutation_recall",
     .owner_status = "PRESENT",
     .probe_status = "RUNNABLE",
     .fixture_status = "PRESENT"},
}};

/* Plan 31 cut-wire table (CW_31_01..50), generated by lane P31-REGCW and
 * validated by tests/test_contract_registry_p31.cpp.  Plan 31 entries are
 * POD, so they get their own typed lookup and find_cutwire() projects them to
 * the shared CutwireDescriptor instead of a lossy CutwireContract cast.  Both
 * tables are reconciled by verify_contract_registry() (kPlan31CutwireCount is
 * declared in contracts.hpp). */
#include "contract_registry_p31.inc"

/* Plans 32-39 cut-wire table (CW_32_01..CW_39_16, 126 entries).  Kept in its
 * own POD table so the Plan 30+31 kTotalCutwireCount==90 contract remains
 * invariant for existing certifiers/tests while find_cutwire(),
 * list_cutwires_p32_39(), count_cutwires_p32_39(), and verify_cutwires_p32_39()
 * expose all 126 entries. */
#include "contract_registry_p32_39.inc"

inline constexpr std::size_t kPlan32_39CutwireCount =
    sizeof(kPlan32_39Cutwires) / sizeof(kPlan32_39Cutwires[0]);
static_assert(kPlan32_39CutwireCount == 126,
              "Plans 32-39 cut-wire table must contain exactly 126 entries");

/* Plan 40 rows share the Plans 32-39 POD include/struct but live in their own
 * additive array so the Plans 32-39 count stays 126.  They are reconciled by
 * verify_cutwires_p32_39() and resolved by find_cutwire() additively. */
inline constexpr std::size_t kPlan40CutwireCount =
    sizeof(kPlan40Cutwires) / sizeof(kPlan40Cutwires[0]);
static_assert(kPlan40CutwireCount == 18,
              "Plan 40 cut-wire table must contain exactly 18 entries");

/* Plan 44 cut-wire table (CW_44_01..CW_44_11, 11 entries).  A separate POD
 * table keeps the Plan 30+31 kTotalCutwireCount==90 and Plans 32-39
 * kPlan32_39CutwireCount==126 invariants intact while find_cutwire(),
 * list_cutwires_p44(), count_cutwires_p44(), and verify_cutwires_p44()
 * expose the Plan 44 wires additively. */
#include "contract_registry_p44.inc"

inline constexpr std::size_t kPlan44CutwireCount =
    sizeof(kPlan44Cutwires) / sizeof(kPlan44Cutwires[0]);
static_assert(kPlan44CutwireCount == 11,
              "Plan 44 cut-wire table must contain exactly 11 entries");

/* Plans 00-11 cut-wire table (every non-numeric CW_* id named by plans 00-11,
 * 292 entries).  Additive: kTotalCutwireCount stays 90 and the Plans 32-39
 * (126) / Plan 44 (11) tables are untouched.  Only non-numeric ids live here,
 * so no row can collide with a CW_<plan>_<nn> id of another table. */
#include "contract_registry_plans_00_11.inc"

inline constexpr std::size_t kPlan00_11CutwireCount =
    sizeof(kPlan00_11Cutwires) / sizeof(kPlan00_11Cutwires[0]);
static_assert(kPlan00_11CutwireCount == 292,
              "Plans 00-11 cut-wire table must contain exactly 292 entries");

/* Wave 12 cut-wire table (179 entries): the CW_A20, CW_A26 and CW_A29
 * families, CW_41, CW_42, CW_43, CW_CC and CW_47, the Plan 48 CW_MH_01..32
 * and Plan 49 CW_NR_01..24 families, plus the seven Plan
 * 12/25/26 canonical targets named by the Plan 26 aliases.  Additive: no
 * existing count changes and no id is repeated from another table. */
#include "contract_registry_plans_wave12.inc"

inline constexpr std::size_t kWave12CutwireCount =
    sizeof(kWave12Cutwires) / sizeof(kWave12Cutwires[0]);
static_assert(kWave12CutwireCount == 179,
              "Wave 12 cut-wire table must contain exactly 179 entries");

/* Plan 26 §10 canonical decision, enforced on the compiled table: the five
 * unambiguous aliases point at their single canonical, while
 * CW_A26_UNCERTIFIED_ACTION names TWO canonicals
 * (CW_A12_VIABILITY_BYPASS / CW_A12_LYAPUNOV_INCREASE) and therefore stays
 * unlinked; both canonical wires stay standalone.  tests/
 * test_wave12_cutwire_registry.cpp asserts the same decision at runtime and
 * scripts/verify/cutwire_alias_check.sh reports it as typed NODATA. */
static_assert([] {
    struct Link { const char* alias; const char* canonical; };
    constexpr Link links[] = {
        {"CW_A26_ARCHIVE_DOWNGRADE", "CW_D25_ARCHIVE_DOWNGRADE"},
        {"CW_A26_FINITE_DATA_THEOREM", "CW_D25_FINITE_DATA_THEOREM"},
        {"CW_A26_SEMANTIC_EDGE_UNEVIDENCED", "CW_M_SEMANTIC_EDGE_UNEVIDENCED"},
        {"CW_A26_UNCONTROLLED_EVAL", "CW_M_UNPOWERED_BAR"},
        {"CW_A26_WITNESSLESS_REFUTATION", "CW_D25_WITNESSLESS_REFUTATION"},
    };
    constexpr std::string_view kTwoCanonicalAlias = "CW_A26_UNCERTIFIED_ACTION";
    constexpr std::string_view kTwoCanonicals[] = {"CW_A12_VIABILITY_BYPASS",
                                                   "CW_A12_LYAPUNOV_INCREASE"};
    for (const auto& link : links) {
        bool found = false;
        for (const auto& e : kWave12Cutwires) {
            const std::string_view id = e.id != nullptr ? e.id : "";
            if (id != link.alias) continue;
            found = e.alias_of != nullptr &&
                    std::string_view(e.alias_of) == link.canonical;
        }
        if (!found) return false;
    }
    bool alias_seen = false;
    for (const auto& e : kWave12Cutwires) {
        const std::string_view id = e.id != nullptr ? e.id : "";
        if (id == kTwoCanonicalAlias) {
            alias_seen = true;
            if (e.alias_of != nullptr) return false;
        }
    }
    if (!alias_seen) return false;
    for (const std::string_view canon : kTwoCanonicals) {
        bool found = false;
        for (const auto& e : kWave12Cutwires) {
            const std::string_view id = e.id != nullptr ? e.id : "";
            if (id != canon) continue;
            found = true;
            if (e.alias_of != nullptr) return false;
        }
        if (!found) return false;
    }
    return true;
}(), "Plan 26 aliases stay single-linked except the two-canonical "
      "CW_A26_UNCERTIFIED_ACTION, which stays unlinked with both canonicals "
      "standalone");

const CutwireEntryP31* find_cutwire_p31(std::string_view id) noexcept {
    for (const auto& entry : kPlan31Cutwires) {
        if (id == std::string_view(entry.id)) return &entry;
    }
    return nullptr;
}

const CutwireEntryP32_39* find_cutwire_p32_39(std::string_view id) noexcept {
    for (const auto& entry : kPlan32_39Cutwires) {
        if (entry.id != nullptr && id == std::string_view(entry.id)) return &entry;
    }
    /* Plan 40 rows are additive to the 126-entry Plans 32-39 table. */
    for (const auto& entry : kPlan40Cutwires) {
        if (entry.id != nullptr && id == std::string_view(entry.id)) return &entry;
    }
    return nullptr;
}

std::size_t count_cutwires_p32_39() noexcept {
    return kPlan32_39CutwireCount;
}

const CutwireEntryP44* find_cutwire_p44(std::string_view id) noexcept {
    for (const auto& entry : kPlan44Cutwires) {
        if (entry.id != nullptr && id == std::string_view(entry.id)) return &entry;
    }
    return nullptr;
}

std::size_t count_cutwires_p44() noexcept {
    return kPlan44CutwireCount;
}

const CutwireEntryP00_11* find_cutwire_plan00_11(std::string_view id) noexcept {
    for (const auto& entry : kPlan00_11Cutwires) {
        if (entry.id != nullptr && id == std::string_view(entry.id)) return &entry;
    }
    return nullptr;
}

std::size_t count_cutwires_plan00_11() noexcept {
    return kPlan00_11CutwireCount;
}

const CutwireEntryWave12* find_cutwire_wave12(std::string_view id) noexcept {
    for (const auto& entry : kWave12Cutwires) {
        if (entry.id != nullptr && id == std::string_view(entry.id)) return &entry;
    }
    return nullptr;
}

std::size_t count_cutwires_wave12() noexcept {
    return kWave12CutwireCount;
}

namespace {

std::string cutwire_plan_from_id(std::string_view id) {
    if (id.size() >= 6 && id.compare(0, 3, "CW_") == 0 && id[5] == '_') {
        return std::string(id.substr(3, 2));
    }
    return "";
}

CutwireDescriptor descriptor_from_p32_39(const CutwireEntryP32_39& e) {
    CutwireDescriptor d;
    d.id = e.id != nullptr ? e.id : "";
    d.plan = cutwire_plan_from_id(d.id);
    d.owner_plane = e.plane != nullptr ? e.plane : "";
    d.owner_file = e.owner_file != nullptr ? e.owner_file : "";
    d.red_token = e.red_token != nullptr ? e.red_token : "";
    d.canonical_probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
    d.declared_status = e.probe_status != nullptr ? e.probe_status : "";
    return d;
}

CutwireDescriptor descriptor_from_p44(const CutwireEntryP44& e) {
    CutwireDescriptor d;
    d.id = e.id != nullptr ? e.id : "";
    d.plan = cutwire_plan_from_id(d.id);
    d.owner_plane = e.plane != nullptr ? e.plane : "";
    d.owner_file = e.owner_file != nullptr ? e.owner_file : "";
    d.red_token = e.red_token != nullptr ? e.red_token : "";
    d.canonical_probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
    d.declared_status = e.probe_status != nullptr ? e.probe_status : "";
    return d;
}

CutwireDescriptor descriptor_from_p00_11(const CutwireEntryP00_11& e) {
    CutwireDescriptor d;
    d.id = e.id != nullptr ? e.id : "";
    d.plan = e.plan != nullptr ? e.plan : "";
    d.owner_plane = e.owner_plane != nullptr ? e.owner_plane : "";
    d.owner_file = e.owner_file != nullptr ? e.owner_file : "";
    d.red_token = e.red_token != nullptr ? e.red_token : "";
    d.canonical_probe = e.canonical_probe != nullptr ? e.canonical_probe : "";
    d.declared_status = e.probe_status != nullptr ? e.probe_status : "";
    return d;
}

CutwireDescriptor descriptor_from_wave12(const CutwireEntryWave12& e) {
    CutwireDescriptor d;
    d.id = e.id != nullptr ? e.id : "";
    d.plan = e.plan != nullptr ? e.plan : "";
    d.owner_plane = e.plane != nullptr ? e.plane : "";
    d.owner_file = e.owner_file != nullptr ? e.owner_file : "";
    d.red_token = e.red_token != nullptr ? e.red_token : "";
    d.canonical_probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
    d.declared_status = e.probe_status != nullptr ? e.probe_status : "";
    return d;
}

} // namespace

std::vector<CutwireDescriptor> list_cutwires_p32_39() {
    std::vector<CutwireDescriptor> out;
    out.reserve(kPlan32_39CutwireCount);
    for (const auto& e : kPlan32_39Cutwires) {
        out.push_back(descriptor_from_p32_39(e));
    }
    return out;
}

std::vector<CutwireDescriptor> list_cutwires_p44() {
    std::vector<CutwireDescriptor> out;
    out.reserve(kPlan44CutwireCount);
    for (const auto& e : kPlan44Cutwires) out.push_back(descriptor_from_p44(e));
    return out;
}

std::vector<CutwireDescriptor> list_cutwires_plan00_11() {
    std::vector<CutwireDescriptor> out;
    out.reserve(kPlan00_11CutwireCount);
    for (const auto& e : kPlan00_11Cutwires) out.push_back(descriptor_from_p00_11(e));
    return out;
}

std::vector<CutwireDescriptor> list_cutwires_wave12() {
    std::vector<CutwireDescriptor> out;
    out.reserve(kWave12CutwireCount);
    for (const auto& e : kWave12Cutwires) out.push_back(descriptor_from_wave12(e));
    return out;
}

/* Unified lookup across all tables (CW_30..44).  Returns the same descriptor
 * shape list_all_cutwires() / list_cutwires_p32_39() / list_cutwires_p44()
 * emit so callers cannot tell which table an entry came from except by `plan`. */
std::optional<CutwireDescriptor> find_cutwire(std::string_view id) {
    for (const auto& c : kPlan30Cutwires) {
        if (c.id != id) continue;
        CutwireDescriptor d;
        d.id = c.id;
        d.plan = "30";
        d.owner_plane = c.owner_plane;
        d.owner_file = c.owner_file;
        d.fixture_path = c.fixture_path;
        d.red_token = c.red_token;
        d.canonical_probe = c.canonical_probe;
        d.declared_status = c.probe_status;
        return d;
    }
    if (const CutwireEntryP31* e = find_cutwire_p31(id)) {
        CutwireDescriptor d;
        d.id = e->id != nullptr ? e->id : "";
        d.plan = "31";
        d.owner_plane = e->plane != nullptr ? e->plane : "";
        d.owner_file = e->owner_file != nullptr ? e->owner_file : "";
        d.red_token = e->red_token != nullptr ? e->red_token : "";
        d.canonical_probe = e->canonical_probe_cmd != nullptr ? e->canonical_probe_cmd : "";
        d.declared_status = e->probe_status != nullptr ? e->probe_status : "";
        return d;
    }
    if (const CutwireEntryP32_39* e = find_cutwire_p32_39(id)) {
        return descriptor_from_p32_39(*e);
    }
    if (const CutwireEntryP44* e = find_cutwire_p44(id)) {
        return descriptor_from_p44(*e);
    }
    /* Plans 00-11 are last: every existing table keeps its precedence. */
    if (const CutwireEntryP00_11* e = find_cutwire_plan00_11(id)) {
        return descriptor_from_p00_11(*e);
    }
    /* Wave 12 after every existing table: it only owns ids no other table
     * registers, so this cannot shadow an existing wire. */
    if (const CutwireEntryWave12* e = find_cutwire_wave12(id)) {
        return descriptor_from_wave12(*e);
    }
    return std::nullopt;
}

std::vector<CutwireDescriptor> list_all_cutwires() {
    std::vector<CutwireDescriptor> out;
    out.reserve(kTotalCutwireCount);
    for (const auto& c : kPlan30Cutwires) {
        CutwireDescriptor d;
        d.id = c.id;
        d.plan = "30";
        d.owner_plane = c.owner_plane;
        d.owner_file = c.owner_file;
        d.fixture_path = c.fixture_path;
        d.red_token = c.red_token;
        d.canonical_probe = c.canonical_probe;
        d.declared_status = c.probe_status;
        out.push_back(std::move(d));
    }
    for (const auto& e : kPlan31Cutwires) {
        CutwireDescriptor d;
        d.id = e.id != nullptr ? e.id : "";
        d.plan = "31";
        d.owner_plane = e.plane != nullptr ? e.plane : "";
        d.owner_file = e.owner_file != nullptr ? e.owner_file : "";
        d.red_token = e.red_token != nullptr ? e.red_token : "";
        d.canonical_probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
        d.declared_status = e.probe_status != nullptr ? e.probe_status : "";
        out.push_back(std::move(d));
    }
    return out;
}

namespace {

namespace fs = std::filesystem;

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

bool path_exists(const fs::path& path) {
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    return exists && !ec;
}

/* Walks up from the current directory to the repository that owns this
 * registry.  Tests run from the repository root (AGENTS.md §3); when no root
 * is found the current directory is used so relative paths stay honest. */
fs::path repository_root() {
    std::error_code ec;
    const fs::path cwd = fs::current_path(ec);
    if (ec) return {};
    for (fs::path p = cwd;; p = p.parent_path()) {
        if (path_exists(p / "include" / "cyber" / "contracts.hpp")) return p;
        if (p.empty() || p == p.parent_path()) break;
    }
    return cwd;
}

bool read_text_file(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

std::vector<std::string> probe_binaries(std::string_view probe) {
    std::vector<std::string> binaries;
    constexpr std::string_view marker = "build/";
    std::size_t pos = 0;
    while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
        const std::size_t begin = pos + marker.size();
        std::size_t end = begin;
        while (end < probe.size()) {
            const char ch = probe[end];
            const bool name_char = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                                   ch == '.';
            if (!name_char) break;
            ++end;
        }
        if (end > begin) {
            std::string name(probe.substr(begin, end - begin));
            if (std::find(binaries.begin(), binaries.end(), name) == binaries.end()) {
                binaries.push_back(std::move(name));
            }
        }
        pos = end;
    }
    return binaries;
}

std::vector<std::string> probe_cases(std::string_view probe) {
    std::vector<std::string> cases;
    for (const std::string_view marker : {std::string_view("--case "), std::string_view("--filter ")}) {
        std::size_t pos = 0;
        while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
            const std::size_t begin = pos + marker.size();
            std::size_t end = begin;
            while (end < probe.size()) {
                const char ch = probe[end];
                if (ch == ' ' || ch == '"' || ch == '\'' || ch == '&' || ch == ';') break;
                ++end;
            }
            if (end > begin) cases.emplace_back(probe.substr(begin, end - begin));
            pos = end;
        }
    }
    return cases;
}

std::vector<std::string> probe_scripts(std::string_view probe) {
    std::vector<std::string> scripts;
    constexpr std::string_view marker = "scripts/";
    std::size_t pos = 0;
    while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
        std::size_t end = pos;
        while (end < probe.size()) {
            const char ch = probe[end];
            if (ch == ' ' || ch == '"' || ch == '\'' || ch == '&' || ch == ';') break;
            ++end;
        }
        scripts.emplace_back(probe.substr(pos, end - pos));
        pos = end;
    }
    return scripts;
}

bool binary_available(const fs::path& root, const std::string& binary) {
    /* A build artifact that exists is authoritative: if it is zero-byte,
     * non-regular or not executable it is corrupt, not available - and the
     * source-file fallback below must not mask that. */
    std::error_code ec;
    const fs::path artifact = root / "build" / binary;
    if (fs::exists(artifact, ec) && !ec) {
        if (!fs::is_regular_file(artifact, ec) || ec) return false;
        const std::uintmax_t size = fs::file_size(artifact, ec);
        if (ec || size == 0) return false;
        if (::access(artifact.c_str(), X_OK) != 0) return false;
        return true;
    }
    if (path_exists(root / "tests" / (binary + ".cpp"))) return true;
    if (binary == "cyber") return path_exists(root / "src" / "surfaces" / "cyber_cli.cpp");
    if (binary == "cyber-mcp") return path_exists(root / "src" / "surfaces" / "cyber_mcp.cpp");
    if (binary == "cyberd") return path_exists(root / "src" / "surfaces" / "cyberd.cpp");
    return false;
}

void append_tree_text(const fs::path& dir, std::string& text) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec) || ec) return;
    for (auto it = fs::recursive_directory_iterator(
             dir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        const fs::path path = it->path();
        const std::string name = path.filename().string();
        if (name == "obj" || name == "bin" || name == ".git") {
            it.disable_recursion_pending();
            continue;
        }
        std::error_code file_ec;
        if (!it->is_regular_file(file_ec) || file_ec) continue;
        const std::string ext = path.extension().string();
        if (ext != ".cs" && ext != ".csproj" && ext != ".axaml") continue;
        std::string body;
        if (read_text_file(path, body)) {
            text += body;
            text += '\n';
        }
    }
}

/* Text a probe argument may be parsed from: the referenced test sources, the
 * CLI source for ./build/cyber, and the Avalonia tree for dotnet probes. */
std::string probe_source_text(const fs::path& root, const std::vector<std::string>& binaries,
                              std::string_view probe) {
    std::string text;
    for (const auto& binary : binaries) {
        std::string body;
        if (read_text_file(root / "tests" / (binary + ".cpp"), body)) {
            text += body;
            text += '\n';
        }
        if (binary == "cyber" && read_text_file(root / "src" / "surfaces" / "cyber_cli.cpp", body)) {
            text += body;
            text += '\n';
        }
    }
    if (probe.find("dotnet") != std::string_view::npos) {
        append_tree_text(root / "gui" / "avalonia", text);
    }
    return text;
}

bool contains(const std::vector<std::string>& values, const std::string& needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

/* The Avalonia test assembly every `dotnet` cockpit probe needs.  A probe runs
 * it directly (`dotnet vstest <assembly>`) or through `dotnet test`; neither
 * rebuilds it, so the GUI lane owns the build. */
constexpr std::string_view kDotnetTestAssembly =
    "gui/avalonia/Tests/bin/Debug/net10.0/TestProject.dll";

struct ProbeRun {
    int rc = -1;
    bool timed_out = false;
    std::string output;
};

/* Runs one canonical probe under /bin/sh with a coreutils timeout, from the
 * repository root, capturing stdout+stderr.  The probe is compiled-in data
 * (never user input); a test may substitute `false` to prove the RED path. */
ProbeRun run_probe_command(const std::string& probe, const fs::path& root,
                           std::uint64_t timeout_ms) {
    ProbeRun run;
    std::error_code ec;
    static unsigned serial = 0;
    const fs::path log = fs::temp_directory_path(ec) /
                         ("cyber_contracts_probe_" + std::to_string(::getpid()) + "_" +
                          std::to_string(++serial) + ".log");
    const std::uint64_t timeout_s = timeout_ms == 0 ? 1 : (timeout_ms + 999) / 1000;
    const std::string shell = "cd \"" + root.string() + "\" && env -u LD_LIBRARY_PATH timeout " +
                              std::to_string(timeout_s) + " " + probe + " > \"" +
                              log.string() + "\" 2>&1";
    const int raw = cyber::childenv::run_shell(shell, /*capture_stdout=*/false).status;
    if (raw != -1 && WIFEXITED(raw)) {
        run.rc = WEXITSTATUS(raw);
    } else {
        run.rc = 128;
    }
    run.timed_out = run.rc == 124;
    read_text_file(log, run.output);
    fs::remove(log, ec);
    return run;
}

/* A red token only counts as a breach report when it opens a line (after
 * indentation): a passing probe may legitimately mention the token in a
 * "[PASS] ... emits exact RED:..." assertion line. */
bool output_reports_token(std::string_view output, std::string_view token) {
    if (token.empty()) return false;
    std::size_t pos = 0;
    while (pos <= output.size()) {
        const std::size_t end = output.find('\n', pos);
        std::string_view line =
            output.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos);
        while (!line.empty() &&
               (line.front() == ' ' || line.front() == '\t' || line.front() == '\r')) {
            line.remove_prefix(1);
        }
        if (line.rfind(token, 0) == 0) return true;
        if (end == std::string_view::npos) break;
        pos = end + 1;
    }
    return false;
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 2);
    for (const char ch : text) {
        switch (ch) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(ch) < 0x20) {
                char buf[7];
                std::snprintf(buf, sizeof buf, "\\u%04x",
                              static_cast<unsigned char>(ch));
                out += buf;
            } else {
                out += ch;
            }
        }
    }
    return out;
}

std::string json_quote(std::string_view text) { return "\"" + json_escape(text) + "\""; }

/* The artifact a declared NODATA marker names, for the stale-marker check.
 * `NODATA:<kind>:<artifact>[:detail]`; binary-and-preload markers name two. */
std::vector<std::string> declared_nodata_artifacts(std::string_view status) {
    std::vector<std::string> artifacts;
    const std::size_t at = status.find(':', std::string_view("NODATA:").size());
    if (at == std::string_view::npos) return artifacts;
    std::string rest(status.substr(at + 1));
    std::size_t begin = 0;
    while (begin <= rest.size()) {
        const std::size_t end = rest.find(':', begin);
        const std::string part =
            rest.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
        if (!part.empty()) artifacts.push_back(part);
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    return artifacts;
}

/* Probe-source pins: the exact source fingerprints this registry was
 * validated against.  Kept in a separate include so the pin table's own
 * churn never changes the fingerprint of contract_registry.cpp (which is
 * itself a registered source artifact, CW_30_40).  Regenerate with:
 *   ./build/cyber contracts verify --require-fresh-sha --json
 * and copy each entry's measured= into the table. */
#include "contract_registry_pins.inc"

} // namespace

std::vector<std::string> validate_cutwire_contract(const CutwireContract& contract) {
    std::vector<std::string> violations;
    const fs::path root = repository_root();
    const std::string& id = contract.id;
    auto red = [&](const std::string& why) { violations.push_back("RED:contracts:" + why + ":" + id); };

    if (id.empty()) violations.push_back("RED:contracts:empty-id");
    if (contract.owner_plane.empty()) red("empty-owner-plane");
    if (contract.owner_file.empty()) red("empty-owner-file");
    if (contract.red_token.empty() || !starts_with(contract.red_token, "RED:")) {
        red("red-token-not-a-RED-token");
    }
    if (contract.fixture_path.empty()) red("empty-fixture-path");
    if (contract.canonical_probe.empty()) red("empty-canonical-probe");

    /* Owner file: present, or explicitly declared absent. */
    const bool owner_exists = path_exists(root / contract.owner_file);
    if (contract.owner_status == "PRESENT") {
        if (!owner_exists) red("owner-file-missing:" + contract.owner_file);
    } else if (starts_with(contract.owner_status, "NODATA:owner-file-not-yet-created:")) {
        if (owner_exists) red("stale-owner-nodata:" + contract.owner_file);
        else if (contract.owner_status !=
                 "NODATA:owner-file-not-yet-created:" + contract.owner_file) {
            red("owner-nodata-mismatch:" + contract.owner_file);
        }
    } else {
        red("owner-status-untyped:" + contract.owner_status);
    }

    /* Negative-control fixture: present, or explicitly declared absent. */
    const bool fixture_exists = path_exists(root / contract.fixture_path);
    if (contract.fixture_status == "PRESENT") {
        if (!fixture_exists) red("fixture-missing:" + contract.fixture_path);
    } else if (starts_with(contract.fixture_status, "NODATA:fixture-not-yet-created:")) {
        if (fixture_exists) red("stale-fixture-nodata:" + contract.fixture_path);
        else if (contract.fixture_status !=
                 "NODATA:fixture-not-yet-created:" + contract.fixture_path) {
            red("fixture-nodata-mismatch:" + contract.fixture_path);
        }
    } else {
        red("fixture-status-untyped:" + contract.fixture_status);
    }

    /* Canonical probe: every named binary/case/script must exist when the
     * entry is declared RUNNABLE, and every typed NODATA marker must still
     * name something that is actually absent. */
    const std::vector<std::string> binaries = probe_binaries(contract.canonical_probe);
    const std::vector<std::string> cases = probe_cases(contract.canonical_probe);
    const std::string source_text = probe_source_text(root, binaries, contract.canonical_probe);

    std::vector<std::string> missing_binaries;
    for (const auto& binary : binaries) {
        if (!binary_available(root, binary)) missing_binaries.push_back(binary);
    }
    std::vector<std::string> missing_cases;
    for (const auto& name : cases) {
        if (source_text.find(name) == std::string::npos) missing_cases.push_back(name);
    }
    for (const auto& script : probe_scripts(contract.canonical_probe)) {
        const fs::path script_path = root / script;
        std::error_code sec;
        if (!path_exists(script_path)) {
            red("probe-script-missing:" + script);
        } else if (!fs::is_regular_file(script_path, sec) || sec) {
            red("probe-script-not-regular:" + script);
        } else {
            const std::uintmax_t size = fs::file_size(script_path, sec);
            if (sec || size == 0) {
                red("probe-script-invalid:" + script +
                    ":size=" + std::to_string(sec ? 0 : size));
            }
        }
    }

    const std::string& status = contract.probe_status;
    if (status == "RUNNABLE") {
        if (!missing_binaries.empty()) red("probe-binary-missing-but-runnable:" + missing_binaries.front());
        if (!missing_cases.empty()) red("probe-case-missing-but-runnable:" + missing_cases.front());
    } else if (starts_with(status, "NODATA:probe-not-yet-implemented:")) {
        const std::string name = status.substr(std::string("NODATA:probe-not-yet-implemented:").size());
        if (missing_binaries.empty()) red("stale-probe-nodata:" + name);
        else if (!contains(missing_binaries, name)) red("probe-nodata-names-wrong-binary:" + name);
    } else if (starts_with(status, "NODATA:probe-case-not-implemented:")) {
        const std::string name = status.substr(std::string("NODATA:probe-case-not-implemented:").size());
        if (!missing_binaries.empty()) red("probe-case-nodata-with-missing-binary:" + name);
        else if (!contains(missing_cases, name)) red("stale-probe-case-nodata:" + name);
    } else if (starts_with(status, "NODATA:probe-flag-not-implemented:")) {
        const std::string flag = status.substr(std::string("NODATA:probe-flag-not-implemented:").size());
        if (!missing_binaries.empty()) red("probe-flag-nodata-with-missing-binary:" + flag);
        else if (flag.empty() || source_text.find(flag) != std::string::npos) {
            red("probe-flag-implemented-or-unnamed:" + flag);
        }
    } else if (starts_with(status, "NODATA:probe-test-project-missing:")) {
        const std::string path = status.substr(std::string("NODATA:probe-test-project-missing:").size());
        if (path.empty() || path_exists(root / path)) red("stale-probe-test-project-nodata:" + path);
    } else {
        red("probe-status-untyped:" + status);
    }
    return violations;
}

/* ------------------------------------------------------------------ */
/* VER-09 probe-source freshness (CW_30_40)                            */
/* ------------------------------------------------------------------ */

namespace {

/* Prerequisites of one make depfile (`.d`), continuation-joined, the first
 * rule target dropped, phony `path:` tokens reduced to `path`.  This is the
 * build system's own record of what an artifact was compiled from - the
 * authoritative source artifact set, not a re-guess. */
std::vector<std::string> parse_depfile_sources(const fs::path& depfile) {
    std::vector<std::string> out;
    std::string text;
    if (!read_text_file(depfile, text)) return out;

    std::string joined;
    joined.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\\' && i + 1 < text.size() && text[i + 1] == '\n') {
            joined += ' ';
            ++i;
        } else if (text[i] == '\\' && i + 2 < text.size() && text[i + 1] == '\r' &&
                   text[i + 2] == '\n') {
            joined += ' ';
            i += 2;
        } else {
            joined += text[i];
        }
    }
    /* Everything before the first rule separator is the target list. */
    const std::size_t colon = joined.find(':');
    std::size_t pos = colon == std::string::npos ? 0 : colon + 1;

    std::string token;
    auto flush = [&out, &token] {
        if (!token.empty() && token.back() == ':') token.pop_back();
        if (!token.empty()) out.push_back(token);
        token.clear();
    };
    for (std::size_t i = pos; i < joined.size(); ++i) {
        const char ch = joined[i];
        if (ch == '\\' && i + 1 < joined.size()) {
            token += joined[++i];
        } else if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            flush();
        } else {
            token += ch;
        }
    }
    flush();
    return out;
}

bool regular_file(const fs::path& path) {
    std::error_code ec;
    return fs::is_regular_file(path, ec) && !ec;
}

/* Resolves the build directory actually used for the artifacts.  A relative
 * BUILD_DIR is rooted at the repository (exactly like `make BUILD_DIR=...`),
 * an absolute one is taken as-is, and empty means the default `build`. */
fs::path resolve_build_dir(const fs::path& root, const fs::path& build_dir) {
    if (build_dir.empty()) return root / "build";
    if (build_dir.is_absolute()) return build_dir.lexically_normal();
    return (root / build_dir).lexically_normal();
}

/* Renders a path relative to the repository when it is inside it, so typed
 * NODATA reasons stay short and reproducible. */
std::string display_path(const fs::path& base, const fs::path& path) {
    std::error_code ec;
    const fs::path rel = path.lexically_relative(base);
    if (!rel.empty() && rel.generic_string().rfind("..", 0) != 0) return rel.generic_string();
    return path.generic_string();
}

/* "<path>@mtime=<epoch>" - the build record a freshness decision trusted. */
std::string depfile_record(const fs::path& base, const fs::path& depfile) {
    struct stat st {};
    const std::string mtime =
        ::stat(depfile.c_str(), &st) == 0 ? std::to_string(static_cast<long long>(st.st_mtime))
                                         : std::string("unstatable");
    return display_path(base, depfile) + "@mtime=" + mtime;
}

/* The depfile that records a named build artifact's sources.  `cyber` is
 * linked from cyber_cli.o, `cyber-mcp` from cyber_mcp.o, so their object's
 * depfile is the authority when no binary-named one exists.  This consults the
 * build directory that actually produced the artifact, never a hardcoded
 * `build/`. */
fs::path depfile_for_binary(const fs::path& build_root, const std::string& binary) {
    std::string stem = binary;
    if (binary == "cyber") stem = "cyber_cli";
    else if (binary == "cyber-mcp") stem = "cyber_mcp";
    for (const std::string& candidate : {stem, binary}) {
        const fs::path path = build_root / (candidate + ".d");
        if (regular_file(path)) return path;
    }
    return {};
}

/* Lexically-normalised repository-relative form of a depfile prerequisite. */
std::string normalized_dep_path(const fs::path& base, const fs::path& path) {
    fs::path p = path;
    if (p.is_absolute()) {
        const fs::path rel = p.lexically_relative(base);
        if (!rel.empty() && rel.generic_string().rfind("..", 0) != 0) p = rel;
    }
    return p.lexically_normal().generic_string();
}

/* Masks comments, string/char literals and raw string literals so a quoted
 * `#include` inside test data or a raw source snippet is not mistaken for a
 * real preprocessor include.  Newlines are preserved so line structure stays
 * readable; every masked byte becomes a space. */
std::string strip_cpp_non_code(std::string_view text) {
    std::string out(text.size(), ' ');
    const auto keep = [&out](std::size_t i, char c) { out[i] = c; };
    const auto is_ident = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_';
    };
    std::size_t i = 0;
    while (i < text.size()) {
        const char c = text[i];
        if (c == '/' && i + 1 < text.size() && text[i + 1] == '/') {
            i += 2;
            while (i < text.size() && text[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < text.size() && text[i + 1] == '*') {
            i += 2;
            while (i + 1 < text.size() && !(text[i] == '*' && text[i + 1] == '/')) {
                if (text[i] == '\n') keep(i, '\n');
                ++i;
            }
            i = (i + 1 < text.size()) ? i + 2 : text.size();
            continue;
        }
        /* Raw string: [u8|u|U|L]R"delim(...)delim" */
        if (c == 'R' && i + 1 < text.size() && text[i + 1] == '"' &&
            (i == 0 || !is_ident(text[i - 1]))) {
            const std::size_t open_paren = text.find('(', i + 2);
            if (open_paren != std::string_view::npos && open_paren - (i + 2) <= 16) {
                const std::string delim(text.substr(i + 2, open_paren - (i + 2)));
                const std::string close = ")" + delim + "\"";
                const std::size_t end = text.find(close, open_paren + 1);
                const std::size_t stop =
                    end == std::string_view::npos ? text.size() : end + close.size();
                for (std::size_t k = i; k < stop; ++k) {
                    if (text[k] == '\n') keep(k, '\n');
                }
                i = stop;
                continue;
            }
        }
        if (c == '"' || c == '\'') {
            const char quote = c;
            bool preserve_include_target = false;
            if (quote == '"') {
                std::size_t line_start = i;
                while (line_start > 0 && text[line_start - 1] != '\n') --line_start;
                std::size_t p = line_start;
                while (p < i && (text[p] == ' ' || text[p] == '\t')) ++p;
                if (p < i && text[p] == '#') {
                    ++p;
                    while (p < i && (text[p] == ' ' || text[p] == '\t')) ++p;
                    if (p + 7 <= i && text.compare(p, 7, "include") == 0)
                        preserve_include_target = true;
                }
            }
            const std::size_t start = i;
            ++i;
            while (i < text.size()) {
                if (text[i] == '\\' && i + 1 < text.size()) {
                    if (text[i + 1] == '\n') keep(i + 1, '\n');
                    i += 2;
                    continue;
                }
                if (text[i] == quote) {
                    ++i;
                    break;
                }
                if (text[i] == '\n') keep(i, '\n');
                ++i;
            }
            if (preserve_include_target) {
                for (std::size_t k = start; k < i; ++k) keep(k, text[k]);
            }
            continue;
        }
        keep(i, c);
        ++i;
    }
    return out;
}

/* Detects an incremental (non-authoritative) depfile: a source it lists
 * includes a quoted header that exists in the tree but is absent from the
 * prerequisite set.  That is exactly how a stale `.d` from an incremental
 * build under-reports its source set (e.g. build/test_lmstudio_e2e.d omits
 * include/cyber/hardware.hpp).  Returns the first omitted header, or "".
 *
 * This is a conservative check: it only flags a header that (a) is reachable
 * from the include search paths the build uses and (b) really exists, so a
 * generated or optional include can never cause a false positive.  Comments
 * and string/raw-string literals are masked first: a test fixture that embeds
 * a C++ snippet containing `#include "cyber/statistics.hpp"` in a raw string
 * is data, not a compiled dependency. */
std::string depfile_omits_included_header(const fs::path& base,
                                          const std::vector<std::string>& sources) {
    std::vector<std::string> present;
    present.reserve(sources.size());
    for (const auto& source : sources) present.push_back(normalized_dep_path(base, source));
    auto is_present = [&present](const std::string& path) {
        return std::find(present.begin(), present.end(), path) != present.end();
    };

    for (const auto& source : sources) {
        const fs::path source_path = base / source;
        const std::string ext = source_path.extension().string();
        if (ext != ".cpp" && ext != ".cc" && ext != ".cxx" && ext != ".hpp" &&
            ext != ".h" && ext != ".hh") {
            continue;
        }
        std::string raw_text;
        if (!read_text_file(source_path, raw_text)) continue;
        const std::string text = strip_cpp_non_code(raw_text);
        std::size_t pos = 0;
        while ((pos = text.find("#include", pos)) != std::string::npos) {
            std::size_t i = pos + std::string("#include").size();
            while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
            if (i >= text.size() || text[i] != '"') {
                pos = i;
                continue;
            }
            const std::size_t end = text.find('"', i + 1);
            if (end == std::string::npos) break;
            const std::string inc = text.substr(i + 1, end - i - 1);
            pos = end + 1;
            if (inc.empty()) continue;
            const fs::path candidates[] = {base / "include" / inc, base / inc,
                                           source_path.parent_path() / inc};
            for (const auto& candidate : candidates) {
                if (!regular_file(candidate)) continue;
                const std::string normalized = normalized_dep_path(base, candidate);
                if (!is_present(normalized)) return normalized;
                break;
            }
        }
    }
    return {};
}

struct ArtifactValidity {
    bool ok = false;
    bool missing = false;
    std::string detail; // typed reason, always with the size when it exists
};

/* An artifact counts as available only when it is a regular, non-empty file -
 * and, for an executable runner, actually executable.  A zeroed or truncated
 * binary is corrupt, not "present": it must never be classified as available
 * (the /bin/sh fallback would otherwise execute an empty file as a script and
 * return 0). */
ArtifactValidity check_artifact(const fs::path& path, bool needs_exec) {
    ArtifactValidity out;
    std::error_code ec;
    if (!fs::exists(path, ec) || ec) {
        out.missing = true;
        out.detail = "missing";
        return out;
    }
    if (!fs::is_regular_file(path, ec) || ec) {
        out.detail = "not-regular-file";
        return out;
    }
    const std::uintmax_t size = fs::file_size(path, ec);
    if (ec) {
        out.detail = "unstatable";
        return out;
    }
    if (size == 0) {
        out.detail = "zero-byte:size=0";
        return out;
    }
    if (needs_exec && ::access(path.c_str(), X_OK) != 0) {
        out.detail = "not-executable:size=" + std::to_string(size);
        return out;
    }
    out.ok = true;
    out.detail = "size=" + std::to_string(size);
    return out;
}

std::string sha256_of_file(const fs::path& path) {
    std::string bytes;
    if (!read_text_file(path, bytes)) return "ABSENT";
    return cyber::core::sha256_hex(bytes);
}

} // namespace

ProbeFreshness fingerprint_probe(std::string_view id, std::string_view canonical_probe,
                                 std::string_view owner_file, const fs::path& root,
                                 std::string_view pinned_sha256, const fs::path& build_dir) {
    ProbeFreshness out;
    out.id = std::string(id);
    out.pinned_sha256 = std::string(pinned_sha256);
    const std::string probe(canonical_probe);
    const fs::path base = root.empty() ? repository_root() : root;
    const fs::path build_root = resolve_build_dir(base, build_dir);
    out.build_dir = display_path(base, build_root);

    /* 1. Artifacts the probe names, and their fingerprints as evidence.  An
     *    artifact that exists but is not a usable runner (zero-byte, not
     *    regular, not executable) is a typed problem, never "available". */
    std::vector<fs::path> artifact_paths;
    std::string artifact_problem;
    auto add_artifact = [&](const fs::path& path, std::string display, bool needs_exec) {
        out.artifacts.push_back(std::move(display));
        artifact_paths.push_back(path);
        const ArtifactValidity validity = check_artifact(path, needs_exec);
        if (!validity.ok && !validity.missing && artifact_problem.empty()) {
            artifact_problem = out.artifacts.back() + ":" + validity.detail;
        }
    };
    for (const auto& binary : probe_binaries(probe)) {
        const fs::path path = build_root / binary;
        add_artifact(path, display_path(base, path), /*needs_exec=*/true);
    }
    for (const auto& script : probe_scripts(probe)) {
        add_artifact(base / script, script, /*needs_exec=*/false);
    }
    const bool dotnet = probe.find("dotnet ") != std::string::npos;
    if (dotnet) {
        add_artifact(base / kDotnetTestAssembly, std::string(kDotnetTestAssembly),
                     /*needs_exec=*/false);
    }
    for (const auto& path : artifact_paths) out.artifact_sha256.push_back(sha256_of_file(path));

    bool artifact_present = out.artifacts.empty();
    for (const auto& sha : out.artifact_sha256) {
        if (sha != "ABSENT") artifact_present = true;
    }

    /* 2. Source artifact set: every prerequisite of the named artifacts'
     *    depfiles in the build directory actually used, the scripts
     *    themselves, and the cut-wire's owner file.  Paths that do not exist
     *    on disk are dropped (a stale depfile entry is not a source).
     *
     *    A missing or implausible depfile is a typed NODATA.  It is never
     *    re-guessed from tests/<binary>.cpp or a surface source: that fallback
     *    silently pinned the wrong source set whenever a private BUILD_DIR was
     *    in use. */
    auto add_source = [&out](std::string path) {
        if (path.empty()) return;
        if (std::find(out.sources.begin(), out.sources.end(), path) == out.sources.end()) {
            out.sources.push_back(std::move(path));
        }
    };
    auto add_source_if_file = [&](const std::string& path) {
        if (regular_file(base / path)) add_source(path);
    };
    std::string depfile_problem;
    for (const auto& binary : probe_binaries(probe)) {
        const fs::path depfile = depfile_for_binary(build_root, binary);
        if (depfile.empty()) {
            if (depfile_problem.empty()) {
                depfile_problem = "missing:" + binary + ":" +
                                  display_path(base, build_root / (binary + ".d"));
            }
            continue;
        }
        const std::string record = depfile_record(base, depfile);
        out.depfiles.push_back(record);
        const std::vector<std::string> parsed = parse_depfile_sources(depfile);
        std::vector<std::string> existing;
        for (const auto& source : parsed) {
            if (regular_file(base / source)) existing.push_back(source);
        }
        std::string problem;
        if (parsed.empty()) {
            problem = "empty";
        } else if (existing.empty()) {
            problem = "no-existing-source";
        } else {
            bool has_code = false;
            for (const auto& source : existing) {
                const std::string ext = fs::path(source).extension().string();
                if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".c") {
                    has_code = true;
                    break;
                }
            }
            if (!has_code) {
                problem = "no-source-file";
            } else {
                const std::string omitted = depfile_omits_included_header(base, existing);
                if (!omitted.empty()) problem = "incomplete:missing-include:" + omitted;
            }
        }
        if (!problem.empty()) {
            if (depfile_problem.empty()) depfile_problem = problem + ":" + record;
            continue;
        }
        for (const auto& source : existing) add_source(source);
    }
    for (const auto& script : probe_scripts(probe)) add_source_if_file(script);
    add_source_if_file(std::string(owner_file));

    std::sort(out.sources.begin(), out.sources.end());
    out.sources.erase(std::unique(out.sources.begin(), out.sources.end()), out.sources.end());

    /* 3. Composite fingerprint over (path, sha256(bytes)). */
    std::string material;
    std::string unreadable;
    for (const auto& source : out.sources) {
        std::string bytes;
        if (!read_text_file(base / source, bytes)) {
            unreadable = "NODATA:source-unreadable:" + source;
            break;
        }
        material += source;
        material += '\n';
        material += cyber::core::sha256_hex(bytes);
        material += '\n';
    }
    if (!material.empty()) out.source_sha256 = cyber::core::sha256_hex(material);

    /* 4. Classification.  Absence is typed; an unpinned probe is never
     *    fresh; an unchanged fingerprint is the only PASS. */
    if (!artifact_problem.empty()) {
        out.state = "NODATA:probe-artifact-invalid:" + artifact_problem;
        out.source_sha256.clear();
    } else if (!artifact_present) {
        out.state = "NODATA:probe-artifact-missing:" + out.artifacts.front();
        out.source_sha256.clear();
    } else if (!depfile_problem.empty()) {
        out.state = "NODATA:depfile-" + depfile_problem;
        out.source_sha256.clear();
    } else if (out.sources.empty()) {
        out.state = "NODATA:no-probe-artifact";
    } else if (!unreadable.empty()) {
        out.state = unreadable;
        out.source_sha256.clear();
    } else if (out.pinned_sha256.empty()) {
        out.state = "STALE"; // unpinned is never fresh
    } else if (out.pinned_sha256 == out.source_sha256) {
        out.state = "FRESH";
    } else {
        out.state = "STALE";
    }
    return out;
}

const char* probe_source_pin(std::string_view id) noexcept {
    for (const auto& pin : kProbeSourcePins) {
        if (pin.id != nullptr && *pin.id != '\0' && id == std::string_view(pin.id)) {
            return pin.sha256;
        }
    }
    return nullptr;
}

ProbeFreshnessReport audit_probe_freshness(const fs::path& root, const fs::path& build_dir) {
    ProbeFreshnessReport report;
    const fs::path base = root.empty() ? repository_root() : root;
    for (const auto& descriptor : list_all_cutwires()) {
        ++report.probes_total;
        const char* pin = probe_source_pin(descriptor.id);
        ProbeFreshness entry =
            fingerprint_probe(descriptor.id, descriptor.canonical_probe, descriptor.owner_file,
                              base, pin != nullptr ? std::string_view(pin) : std::string_view(),
                              build_dir);
        if (entry.fingerprinted()) ++report.fingerprinted;
        else ++report.not_fingerprinted;
        if (entry.fresh()) {
            ++report.fresh;
        } else if (entry.stale()) {
            ++report.stale;
            report.failures.push_back("RED:contracts:stale-artifact:" + entry.id +
                                      ":pinned=" +
                                      (entry.pinned_sha256.empty() ? "NONE" : entry.pinned_sha256) +
                                      ":measured=" + entry.source_sha256);
        } else {
            ++report.nodata;
        }
        report.entries.push_back(std::move(entry));
    }
    return report;
}

std::string classify_contract_outcome(const CutwireContract& contract,
                                      const ContractProbeObservation& obs) {
    if (contract.id.empty() || contract.red_token.empty() || contract.fixture_path.empty() ||
        contract.canonical_probe.empty()) {
        return "NODATA:contract-incomplete";
    }
    /* A probe that is not runnable yet can never be promoted to PASS by an
     * observation, and its failure must not be blamed on the red token. */
    if (starts_with(contract.probe_status, "NODATA:")) return contract.probe_status;
    if (obs.exit_code != 0) return contract.red_token;
    if (obs.output.find(contract.red_token) != std::string::npos) return contract.red_token;
    if (!obs.artifact_fresh) return "RED:contracts:stale-artifact";
    return "PASS";
}

std::string CutwireOutcome::render() const {
    switch (state) {
    case CutwireState::Present: return "PRESENT";
    case CutwireState::Runnable: return "RUNNABLE";
    case CutwireState::Nodata: return "NODATA(" + detail + ")";
    case CutwireState::Red: return "RED(" + detail + ")";
    }
    return "NODATA(unclassified)";
}

CutwireOutcome classify_cutwire_probe(const CutwireProbeSpec& spec,
                                      const CutwireProbePolicy& policy) {
    CutwireOutcome outcome;
    outcome.id = std::string(spec.id);
    const fs::path root = policy.root.empty() ? repository_root() : policy.root;
    const std::string probe(spec.canonical_probe);
    const std::string declared(spec.declared_status);

    auto nodata = [&](std::string detail) {
        outcome.state = CutwireState::Nodata;
        outcome.detail = std::move(detail);
        return outcome;
    };
    auto red = [&](std::string detail) {
        outcome.state = CutwireState::Red;
        outcome.detail = std::move(detail);
        return outcome;
    };

    if (probe.empty()) return red("empty-canonical-probe");

    /* 1. Every runner the probe names must exist on disk.  A RUNNABLE label is
     *    never trusted over the tree: absence is typed, never a pass. */
    std::string missing;
    auto append_missing = [&missing](const std::string& part) {
        if (!missing.empty()) missing += ';';
        missing += part;
    };
    const std::vector<std::string> binaries = probe_binaries(probe);
    const std::vector<std::string> scripts = probe_scripts(probe);
    const bool dotnet = probe.find("dotnet ") != std::string::npos;
    for (const auto& binary : binaries) {
        const fs::path path = root / "build" / binary;
        const ArtifactValidity validity = check_artifact(path, /*needs_exec=*/true);
        if (validity.missing) append_missing("missing-binary:" + binary);
        else if (!validity.ok) return red("invalid-binary:" + binary + ":" + validity.detail);
    }
    for (const auto& script : scripts) {
        const ArtifactValidity validity =
            check_artifact(root / script, /*needs_exec=*/false);
        if (validity.missing) append_missing("missing-script:" + script);
        else if (!validity.ok) return red("invalid-script:" + script + ":" + validity.detail);
    }
    if (dotnet) {
        const ArtifactValidity validity =
            check_artifact(root / kDotnetTestAssembly, /*needs_exec=*/false);
        if (validity.missing) append_missing("missing-binary:" + std::string(kDotnetTestAssembly));
        else if (!validity.ok) {
            return red("invalid-binary:" + std::string(kDotnetTestAssembly) + ":" +
                       validity.detail);
        }
    }
    if (!missing.empty()) return nodata(std::move(missing));

    /* 2. A declared NODATA marker must still be true; a stale one is RED. */
    if (starts_with(declared, "NODATA:")) {
        for (const auto& artifact : declared_nodata_artifacts(declared)) {
            if (path_exists(root / artifact) || path_exists(root / "build" / artifact) ||
                path_exists(root / "tests" / (artifact + ".cpp"))) {
                return red("stale-nodata:" + declared);
            }
        }
        return nodata(declared);
    }
    if (declared != "RUNNABLE") return red("probe-status-untyped:" + declared);

    /* 3. Artifacts present: execute on request, otherwise report PRESENT.  A
     *    bare shell probe names nothing to reconcile, so it can never be
     *    PRESENT without being executed. */
    if (!policy.execute_probes) {
        if (binaries.empty() && scripts.empty() && !dotnet) {
            return nodata("probe-artifact-unnamed:" + probe);
        }
        outcome.state = CutwireState::Present;
        return outcome;
    }
    const ProbeRun run = run_probe_command(probe, root, policy.timeout_ms);
    outcome.probe_executed = true;
    outcome.probe_rc = run.rc;
    if (run.timed_out) return red("probe-timeout");
    if (run.rc != 0) {
        if (!spec.red_token.empty() && run.output.find(spec.red_token) != std::string::npos) {
            return red(std::string(spec.red_token));
        }
        return red("probe-failed:rc=" + std::to_string(run.rc));
    }
    if (output_reports_token(run.output, spec.red_token)) {
        return red(std::string(spec.red_token));
    }
    outcome.state = CutwireState::Runnable;
    return outcome;
}

/* ------------------------------------------------------------------ */
/* Two-sided proof receipts                                            */
/* ------------------------------------------------------------------ */

namespace {

/* Replaces the token after `marker` (--case / --filter) with `sentinel`. */
bool replace_selector(std::string& probe, std::string_view marker, std::string_view sentinel) {
    const std::size_t at = probe.find(marker);
    if (at == std::string::npos) return false;
    const std::size_t begin = at + marker.size();
    std::size_t end = begin;
    while (end < probe.size()) {
        const char ch = probe[end];
        if (ch == ' ' || ch == '"' || ch == '\'' || ch == '&' || ch == ';') break;
        ++end;
    }
    if (end == begin) return false;
    probe.replace(begin, end - begin, sentinel);
    return true;
}

struct DerivedCut {
    std::string command; // "" when no cut surface exists
    std::string nodata;  // typed reason when command is empty
    bool semantic = false;
};

/* Derives a cut of the probe's own control surface.  This never mutates the
 * tree: it re-invokes the same runner with a selector the runner must reject
 * (an unknown --case/--filter, or an unknown flag).  A runner that ignores the
 * cut returns 0 and the wire is reported NOT_TWO_SIDED - it is never promoted.
 * Dotnet / preload / bare-script probes have no cut surface we can drive from
 * the registry without a rebuild, so they are typed NODATA. */
DerivedCut derive_cut_probe(std::string_view probe) {
    DerivedCut out;
    const std::string command(probe);
    if (command.empty()) {
        out.nodata = "empty-canonical-probe";
        return out;
    }
    if (command.find("dotnet ") != std::string::npos) {
        out.nodata = "no-sandboxed-cut-surface:dotnet";
        return out;
    }
    if (command.find("LD_PRELOAD=") != std::string::npos) {
        out.nodata = "no-sandboxed-cut-surface:preload";
        return out;
    }
    if (!probe_scripts(command).empty() && probe_binaries(command).empty()) {
        out.nodata = "no-sandboxed-cut-surface:script";
        return out;
    }
    std::string cut = command;
    if (replace_selector(cut, "--case ", "__cutwire_cut__")) {
        out.command = std::move(cut);
        return out;
    }
    if (replace_selector(cut, "--filter ", "__cutwire_cut__")) {
        out.command = std::move(cut);
        return out;
    }
    if (!probe_binaries(command).empty()) {
        out.command = command + " --__cutwire_cut__";
        return out;
    }
    out.nodata = "no-cuttable-surface";
    return out;
}

std::string receipt_sha(const CutwireTwoSidedReceipt& r) {
    return cyber::core::sha256_hex(r.id + "\n" + r.probe + "\n" + r.cut_probe + "\n" +
                                   r.intact_result + "\n" + r.cut_result + "\n" + r.verdict);
}

} // namespace

CutwireTwoSidedReceipt prove_cutwire_two_sided(const CutwireProbeSpec& spec,
                                               const CutwireProbePolicy& policy,
                                               std::string_view registered_cut) {
    CutwireTwoSidedReceipt receipt;
    receipt.id = std::string(spec.id);
    receipt.probe = std::string(spec.canonical_probe);
    const fs::path root = policy.root.empty() ? repository_root() : policy.root;

    auto finish = [&receipt](std::string verdict) {
        receipt.verdict = std::move(verdict);
        receipt.sha256 = receipt_sha(receipt);
        return receipt;
    };
    auto nodata = [&](std::string why, std::string intact) {
        receipt.intact_result = std::move(intact);
        receipt.cut_result = "NODATA:" + why;
        return finish("NODATA:" + why);
    };

    if (receipt.probe.empty()) return nodata("empty-canonical-probe", "NODATA:empty-canonical-probe");

    /* A declared NODATA marker is an absence, not a two-sided claim. */
    if (starts_with(std::string(spec.declared_status), "NODATA:")) {
        return nodata("declared-" + std::string(spec.declared_status), "NODATA:declared-absence");
    }

    /* Every named runner must exist before anything is executed. */
    std::string missing;
    for (const auto& binary : probe_binaries(receipt.probe)) {
        const ArtifactValidity validity = check_artifact(root / "build" / binary, /*needs_exec=*/true);
        if (validity.missing) {
            if (!missing.empty()) missing += ';';
            missing += "missing-binary:" + binary;
        } else if (!validity.ok) {
            if (!missing.empty()) missing += ';';
            missing += "invalid-binary:" + binary + ":" + validity.detail;
        }
    }
    if (!missing.empty()) return nodata(missing, "NODATA:" + missing);

    /* Derive the cut before executing anything: a surface we cannot drive
     * (dotnet, LD_PRELOAD, bare script) is typed without running its probe. */
    DerivedCut cut;
    if (!registered_cut.empty()) {
        cut.command = std::string(registered_cut);
        cut.semantic = true;
    } else {
        cut = derive_cut_probe(receipt.probe);
    }
    if (cut.command.empty() && starts_with(cut.nodata, "no-sandboxed-cut-surface")) {
        return nodata(cut.nodata, "NODATA:cut-surface-absent");
    }

    /* Intact leg: the registered probe must pass. */
    const ProbeRun intact = run_probe_command(receipt.probe, root, policy.timeout_ms);
    if (intact.timed_out) {
        receipt.intact_result = "NODATA:timeout";
    } else if (intact.rc == 0 && !output_reports_token(intact.output, spec.red_token)) {
        receipt.intact_result = "PASS(rc=0)";
    } else {
        receipt.intact_result = "FAIL(rc=" + std::to_string(intact.rc) + ")";
    }

    /* Cut leg. */
    if (cut.command.empty()) {
        if (intact.timed_out) return finish("NODATA:intact-timeout");
        if (receipt.intact_result != "PASS(rc=0)") {
            return finish("NOT_TWO_SIDED:intact-failed:" + receipt.intact_result);
        }
        return nodata(cut.nodata, receipt.intact_result);
    }
    receipt.cut_probe = cut.command;
    const ProbeRun cut_run = run_probe_command(receipt.cut_probe, root, policy.timeout_ms);
    if (cut_run.timed_out) {
        receipt.cut_result = "NODATA:timeout";
    } else if (cut_run.rc == 0) {
        receipt.cut_result = "PASS(rc=0)";
    } else {
        receipt.cut_result = "FAIL(rc=" + std::to_string(cut_run.rc) + ")";
    }

    if (receipt.intact_result != "PASS(rc=0)") {
        return finish("NOT_TWO_SIDED:intact-failed:" + receipt.intact_result);
    }
    if (cut_run.timed_out) return finish("NODATA:cut-timeout");
    if (cut_run.rc == 0) return finish("NOT_TWO_SIDED:cut-not-detected");
    if (cut_run.rc == 127) return finish("NODATA:cut-command-not-found");
    return finish(cut.semantic ? "TWO_SIDED" : "TWO_SIDED:selector");
}

std::vector<CutwireTwoSidedReceipt> prove_all_cutwires_two_sided(
    const CutwireProbePolicy& policy, std::size_t exec_limit) {
    std::vector<CutwireTwoSidedReceipt> receipts;
    std::size_t executed = 0;
    for (const auto& descriptor : list_all_cutwires()) {
        if (executed >= exec_limit) {
            CutwireTwoSidedReceipt r;
            r.id = descriptor.id;
            r.probe = descriptor.canonical_probe;
            r.intact_result = "NODATA:not-executed(bounded)";
            r.cut_result = "NODATA:not-executed(bounded)";
            r.verdict = "NODATA:not-executed(bounded)";
            r.sha256 = receipt_sha(r);
            receipts.push_back(std::move(r));
            continue;
        }
        const CutwireProbeSpec spec{descriptor.id, descriptor.canonical_probe,
                                    descriptor.declared_status, descriptor.red_token};
        std::string_view registered_cut;
        if (const CutwireEntryP31* e = find_cutwire_p31(descriptor.id);
            e != nullptr && e->cut_probe_cmd != nullptr) {
            registered_cut = e->cut_probe_cmd;
        }
        receipts.push_back(prove_cutwire_two_sided(spec, policy, registered_cut));
        ++executed;
    }
    return receipts;
}

std::string cutwire_two_sided_report_json(
    const std::vector<CutwireTwoSidedReceipt>& receipts) {
    std::size_t semantic = 0;
    std::size_t selector = 0;
    std::size_t not_two_sided = 0;
    std::size_t nodata = 0;
    for (const auto& r : receipts) {
        if (r.verdict == "TWO_SIDED") ++semantic;
        else if (r.verdict == "TWO_SIDED:selector") ++selector;
        else if (r.verdict.rfind("NOT_TWO_SIDED:", 0) == 0) ++not_two_sided;
        else ++nodata;
    }
    std::string out = "{\"schema\":\"cyber_cutwire_two_sided.v1\",\"total\":" +
                      std::to_string(receipts.size()) +
                      ",\"two_sided\":" + std::to_string(semantic) +
                      ",\"two_sided_selector\":" + std::to_string(selector) +
                      ",\"not_two_sided\":" + std::to_string(not_two_sided) +
                      ",\"nodata\":" + std::to_string(nodata) + ",\"receipts\":[";
    for (std::size_t i = 0; i < receipts.size(); ++i) {
        const auto& r = receipts[i];
        if (i != 0) out += ',';
        out += "{\"id\":" + json_quote(r.id) + ",\"probe\":" + json_quote(r.probe) +
               ",\"cut_probe\":" + json_quote(r.cut_probe) +
               ",\"intact_result\":" + json_quote(r.intact_result) +
               ",\"cut_result\":" + json_quote(r.cut_result) +
               ",\"verdict\":" + json_quote(r.verdict) +
               ",\"sha256\":" + json_quote(r.sha256) +
               ",\"two_sided\":" + (r.two_sided() ? "true" : "false") + '}';
    }
    out += "]}";
    return out;
}

namespace {

std::string state_name(CutwireState state) {
    switch (state) {
    case CutwireState::Present: return "PRESENT";
    case CutwireState::Runnable: return "RUNNABLE";
    case CutwireState::Nodata: return "NODATA";
    case CutwireState::Red: return "RED";
    }
    return "NODATA";
}

void account_outcome(ContractRegistryReport& report, const CutwireOutcome& outcome) {
    switch (outcome.state) {
    case CutwireState::Present: ++report.present; break;
    case CutwireState::Runnable: ++report.runnable; break;
    case CutwireState::Nodata:
        ++report.nodata;
        if (outcome.detail.find("missing-binary:") != std::string::npos) {
            ++report.nodata_missing_binary;
        }
        break;
    case CutwireState::Red: ++report.red; break;
    }
}

} // namespace

std::string contract_registry_report_json(const ContractRegistryReport& report) {
    std::string out = "{\"schema\":\"cyber_contracts_report.v1\",\"total\":" +
                      std::to_string(report.total) +
                      ",\"plan30_total\":" + std::to_string(report.plan30_total) +
                      ",\"plan31_total\":" + std::to_string(report.plan31_total) +
                      ",\"passed\":" + std::to_string(report.passed) +
                      ",\"present\":" + std::to_string(report.present) +
                      ",\"runnable\":" + std::to_string(report.runnable) +
                      ",\"nodata\":" + std::to_string(report.nodata) +
                      ",\"red\":" + std::to_string(report.red) +
                      ",\"nodata_missing_binary\":" +
                      std::to_string(report.nodata_missing_binary) +
                      ",\"ok\":" + (report.ok() ? "true" : "false") + ",\"entries\":[";
    for (std::size_t i = 0; i < report.entries.size(); ++i) {
        const CutwireOutcome& e = report.entries[i];
        if (i != 0) out += ',';
        out += "{\"id\":" + json_quote(e.id) +
               ",\"state\":" + json_quote(state_name(e.state)) +
               ",\"detail\":" + json_quote(e.detail) +
               ",\"rc\":" + std::to_string(e.probe_rc) +
               ",\"executed\":" + (e.probe_executed ? "true" : "false") + "}";
    }
    out += "],\"failures\":[";
    for (std::size_t i = 0; i < report.failures.size(); ++i) {
        if (i != 0) out += ',';
        out += json_quote(report.failures[i]);
    }
    out += "]}";
    return out;
}

ContractRegistryReport verify_contract_registry() {
    ContractRegistryReport report;

    std::vector<std::string> seen_tokens;
    for (size_t i = 0; i < kPlan30Cutwires.size(); ++i) {
        const CutwireContract& c = kPlan30Cutwires[i];
        const std::string expected_id = "CW_30_" + std::string(i + 1 < 10 ? "0" : "") +
                                       std::to_string(i + 1);
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (c.id != expected_id) fail("RED:contracts:id-out-of-order:" + c.id + ":expected:" + expected_id);
        if (c.owner_plane.empty()) fail("RED:contracts:empty-owner-plane:" + c.id);
        if (c.owner_file.empty()) fail("RED:contracts:empty-owner-file:" + c.id);
        if (c.red_token.empty() || c.red_token.rfind("RED:", 0) != 0) {
            fail("RED:contracts:red-token-not-a-RED-token:" + c.id);
        }
        if (c.fixture_path.empty()) fail("RED:contracts:empty-fixture-path:" + c.id);
        if (c.canonical_probe.empty()) fail("RED:contracts:empty-canonical-probe:" + c.id);
        if (std::find(seen_tokens.begin(), seen_tokens.end(), c.red_token) != seen_tokens.end()) {
            fail("RED:contracts:duplicate-red-token:" + c.id + ":" + c.red_token);
        }
        seen_tokens.push_back(c.red_token);

        for (const auto& violation : validate_cutwire_contract(c)) fail(violation);

        if (entry_ok) ++report.passed;

        if (c.owner_status == "PRESENT") ++report.owner_present; else ++report.owner_nodata;
        if (c.fixture_status == "PRESENT") ++report.fixture_present; else ++report.fixture_nodata;
        if (c.probe_status == "RUNNABLE") {
            ++report.probe_runnable;
        } else {
            ++report.probe_nodata;
            report.probe_less.push_back(c.id);
        }

        /* Surface typed absences so `cyber contracts verify` prints them and
         * exits 3 instead of claiming a clean 40/40 pass. */
        if (entry_ok) {
            if (c.probe_status != "RUNNABLE") report.failures.push_back(c.probe_status + ":" + c.id);
            if (c.owner_status != "PRESENT") report.failures.push_back(c.owner_status + ":" + c.id);
        }

        /* Per-entry reconciled state for the combined 90-entry report.  The
         * CLI does not execute Plan 30 probes here (that is --exec), so a
         * runnable entry is PRESENT, not RUNNABLE. */
        CutwireOutcome outcome;
        outcome.id = c.id;
        if (!entry_ok) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        } else if (c.probe_status == "RUNNABLE") {
            outcome.state = CutwireState::Present;
        } else {
            outcome.state = CutwireState::Nodata;
            outcome.detail = c.probe_status;
        }
        account_outcome(report, outcome);
        report.entries.push_back(std::move(outcome));
    }

    /* Plan 31 table (CW_31_01..50): every id exactly once, then the same
     * claim/disk reconciliation as the Plan 30 table.  The default policy does
     * not execute probes; the per-entry state is PRESENT when every runner
     * exists, NODATA(<typed reason>) when one does not, RED on a stale marker
     * or a structural lie. */
    CutwireProbePolicy policy;
    policy.root = repository_root();
    std::vector<std::string> seen_p31_ids;
    std::vector<std::string> seen_p31_tokens;
    for (std::size_t i = 0; i < kPlan31CutwireCount; ++i) {
        const CutwireEntryP31& e = kPlan31Cutwires[i];
        const std::string id = e.id != nullptr ? e.id : "";
        const std::string expected_id =
            "CW_31_" + std::string(i + 1 < 10 ? "0" : "") + std::to_string(i + 1);
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (id != expected_id) {
            fail("RED:contracts:p31:id-out-of-order:" + id + ":expected:" + expected_id);
        }
        if (std::find(seen_p31_ids.begin(), seen_p31_ids.end(), id) != seen_p31_ids.end()) {
            fail("RED:contracts:p31:duplicate-id:" + id);
        }
        seen_p31_ids.push_back(id);
        if (e.plane == nullptr || *e.plane == '\0') fail("RED:contracts:p31:empty-plane:" + id);
        if (e.owner_file == nullptr || *e.owner_file == '\0') {
            fail("RED:contracts:p31:empty-owner-file:" + id);
        }
        if (e.red_token == nullptr || !starts_with(e.red_token, "RED:")) {
            fail("RED:contracts:p31:red-token-not-a-RED-token:" + id);
        } else {
            const std::string token(e.red_token);
            if (std::find(seen_p31_tokens.begin(), seen_p31_tokens.end(), token) !=
                seen_p31_tokens.end()) {
                fail("RED:contracts:p31:duplicate-red-token:" + id + ":" + token);
            }
            seen_p31_tokens.push_back(token);
            if (std::find(seen_tokens.begin(), seen_tokens.end(), token) != seen_tokens.end()) {
                fail("RED:contracts:p31:duplicate-across-tables:" + id + ":" + token);
            }
        }
        if (e.canonical_probe_cmd == nullptr || *e.canonical_probe_cmd == '\0') {
            fail("RED:contracts:p31:empty-canonical-probe:" + id);
        }

        const CutwireProbeSpec spec{id,
                                    e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "",
                                    e.probe_status != nullptr ? e.probe_status : "",
                                    e.red_token != nullptr ? e.red_token : ""};
        CutwireOutcome outcome = classify_cutwire_probe(spec, policy);
        outcome.id = id;

        /* A structural lie dominates a merely absent artifact. */
        if (!entry_ok && outcome.state != CutwireState::Red) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        }
        /* The owner file is part of the cut-wire: absence is typed, and a
         * missing owner blocks the entry just like a missing runner. */
        if (e.owner_file != nullptr && *e.owner_file != '\0' &&
            !path_exists(policy.root / e.owner_file)) {
            if (outcome.state == CutwireState::Nodata) {
                outcome.detail += ";owner-file-missing:" + std::string(e.owner_file);
            } else {
                outcome.state = CutwireState::Nodata;
                outcome.detail = "owner-file-missing:" + std::string(e.owner_file);
            }
        }

        account_outcome(report, outcome);
        if (outcome.state == CutwireState::Nodata) {
            report.failures.push_back("NODATA:" + outcome.detail + ":" + id);
        } else if (outcome.state == CutwireState::Red) {
            report.failures.push_back(outcome.detail + ":" + id);
        }
        if (entry_ok && outcome.state != CutwireState::Red) ++report.passed;
        report.entries.push_back(std::move(outcome));
    }

    report.plan30_total = kPlan30Cutwires.size();
    report.plan31_total = kPlan31CutwireCount;
    report.total = kTotalCutwireCount;
    return report;
}

/* Reconciles the Plans 32-39 POD cut-wire table (126 entries) plus the
 * additive Plan 40 rows (18 entries) against disk without altering the Plan
 * 30+31 ContractRegistryReport (kTotalCutwireCount==90) or the Plans 32-39
 * table count (count_cutwires_p32_39()==126).  DECLARED entries are always
 * typed NODATA (never promoted to PRESENT). */
ContractRegistryReport verify_cutwires_p32_39() {
    ContractRegistryReport report;
    CutwireProbePolicy policy;
    policy.root = repository_root();
    std::vector<std::string> seen_ids;
    seen_ids.reserve(kPlan32_39CutwireCount + kPlan40CutwireCount);

    auto valid_token = [](std::string_view tok) noexcept {
        return starts_with(tok, "RED:") || starts_with(tok, "NODATA:") ||
               starts_with(tok, "REFUSE:") || starts_with(tok, "BLOCK:") ||
               starts_with(tok, "FAIL:") || starts_with(tok, "U08:");
    };

    auto reconcile = [&](const CutwireEntryP32_39& e) {
        const std::string id = e.id != nullptr ? e.id : "";
        const std::string probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
        const std::string status = e.probe_status != nullptr ? e.probe_status : "";
        const std::string token = e.red_token != nullptr ? e.red_token : "";
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (id.empty() || cutwire_plan_from_id(id).empty()) {
            fail("RED:contracts:p32_39:invalid-id:" + id);
        } else if (std::find(seen_ids.begin(), seen_ids.end(), id) != seen_ids.end()) {
            fail("RED:contracts:p32_39:duplicate-id:" + id);
        }
        seen_ids.push_back(id);

        if (e.plane == nullptr || *e.plane == '\0') {
            fail("RED:contracts:p32_39:empty-plane:" + id);
        }
        if (e.owner_file == nullptr || *e.owner_file == '\0') {
            fail("RED:contracts:p32_39:empty-owner-file:" + id);
        }
        if (token.empty() || !valid_token(token)) {
            fail("RED:contracts:p32_39:invalid-token:" + id);
        }
        if (probe.empty()) {
            fail("RED:contracts:p32_39:empty-canonical-probe:" + id);
        }

        CutwireOutcome outcome;
        outcome.id = id;
        if (!entry_ok) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        } else if (status == "DECLARED") {
            outcome.state = CutwireState::Nodata;
            outcome.detail = "declared-not-yet-verified:" + probe;
        } else {
            const CutwireProbeSpec spec{id, probe, status, token};
            outcome = classify_cutwire_probe(spec, policy);
            outcome.id = id;
        }

        if (e.owner_file != nullptr && *e.owner_file != '\0' &&
            !path_exists(policy.root / e.owner_file)) {
            if (outcome.state == CutwireState::Nodata) {
                outcome.detail += ";owner-file-missing:" + std::string(e.owner_file);
            } else {
                outcome.state = CutwireState::Nodata;
                outcome.detail = "owner-file-missing:" + std::string(e.owner_file);
            }
        }

        account_outcome(report, outcome);
        if (outcome.state == CutwireState::Nodata) {
            report.failures.push_back("NODATA:" + outcome.detail + ":" + id);
        } else if (outcome.state == CutwireState::Red) {
            report.failures.push_back(outcome.detail + ":" + id);
        }
        if (entry_ok && outcome.state != CutwireState::Red) ++report.passed;
        report.entries.push_back(std::move(outcome));
    };

    for (std::size_t i = 0; i < kPlan32_39CutwireCount; ++i) {
        reconcile(kPlan32_39Cutwires[i]);
    }
    for (std::size_t i = 0; i < kPlan40CutwireCount; ++i) {
        reconcile(kPlan40Cutwires[i]);
    }

    report.total = kPlan32_39CutwireCount + kPlan40CutwireCount;
    return report;
}

/* Reconciles the Plan 44 POD cut-wire table (11 entries) against disk without
 * altering the Plan 30+31 kTotalCutwireCount==90 or Plans 32-39
 * kPlan32_39CutwireCount==126 reports. DECLARED entries are always typed
 * NODATA (never promoted to PRESENT). */
ContractRegistryReport verify_cutwires_p44() {
    ContractRegistryReport report;
    CutwireProbePolicy policy;
    policy.root = repository_root();
    std::vector<std::string> seen_ids;
    std::vector<std::string> seen_tokens;
    seen_ids.reserve(kPlan44CutwireCount);

    auto valid_token = [](std::string_view tok) noexcept {
        return starts_with(tok, "RED:") || starts_with(tok, "NODATA:") ||
               starts_with(tok, "REFUSE:") || starts_with(tok, "BLOCK:") ||
               starts_with(tok, "FAIL:");
    };

    for (std::size_t i = 0; i < kPlan44CutwireCount; ++i) {
        const CutwireEntryP44& e = kPlan44Cutwires[i];
        const std::string id = e.id != nullptr ? e.id : "";
        const std::string expected_id =
            "CW_44_" + std::string(i + 1 < 10 ? "0" : "") + std::to_string(i + 1);
        const std::string probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
        const std::string status = e.probe_status != nullptr ? e.probe_status : "";
        const std::string token = e.red_token != nullptr ? e.red_token : "";
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (id != expected_id) {
            fail("RED:contracts:p44:id-out-of-order:" + id + ":expected:" + expected_id);
        }
        if (std::find(seen_ids.begin(), seen_ids.end(), id) != seen_ids.end()) {
            fail("RED:contracts:p44:duplicate-id:" + id);
        }
        seen_ids.push_back(id);

        if (e.plane == nullptr || *e.plane == '\0') {
            fail("RED:contracts:p44:empty-plane:" + id);
        }
        if (e.owner_file == nullptr || *e.owner_file == '\0') {
            fail("RED:contracts:p44:empty-owner-file:" + id);
        }
        if (token.empty() || !valid_token(token)) {
            fail("RED:contracts:p44:invalid-token:" + id);
        } else if (std::find(seen_tokens.begin(), seen_tokens.end(), token) !=
                   seen_tokens.end()) {
            fail("RED:contracts:p44:duplicate-token:" + id + ":" + token);
        } else {
            seen_tokens.push_back(token);
        }
        if (probe.empty()) {
            fail("RED:contracts:p44:empty-canonical-probe:" + id);
        }

        CutwireOutcome outcome;
        outcome.id = id;
        if (!entry_ok) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        } else if (status == "DECLARED") {
            outcome.state = CutwireState::Nodata;
            outcome.detail = "declared-not-yet-verified:" + probe;
        } else {
            const CutwireProbeSpec spec{id, probe, status, token};
            outcome = classify_cutwire_probe(spec, policy);
            outcome.id = id;
        }

        if (e.owner_file != nullptr && *e.owner_file != '\0' &&
            !path_exists(policy.root / e.owner_file)) {
            if (outcome.state == CutwireState::Nodata) {
                outcome.detail += ";owner-file-missing:" + std::string(e.owner_file);
            } else {
                outcome.state = CutwireState::Nodata;
                outcome.detail = "owner-file-missing:" + std::string(e.owner_file);
            }
        }

        account_outcome(report, outcome);
        if (outcome.state == CutwireState::Nodata) {
            report.failures.push_back("NODATA:" + outcome.detail + ":" + id);
        } else if (outcome.state == CutwireState::Red) {
            report.failures.push_back(outcome.detail + ":" + id);
        }
        if (entry_ok && outcome.state != CutwireState::Red) ++report.passed;
        report.entries.push_back(std::move(outcome));
    }

    report.total = kPlan44CutwireCount;
    return report;
}

/* Reconciles the Plans 00-11 POD cut-wire table (292 entries) against disk
 * without altering the Plan 30+31 (90), Plans 32-39 (126) or Plan 44 (11)
 * reports.
 *
 * Every row must be structurally complete and honest:
 *   - a non-numeric, unique `CW_*` id (numeric ids belong to the other tables,
 *     so a collision with them is impossible by construction);
 *   - an owning plan, an `L0..L10` plane, an owner file and a probe;
 *   - `alias_of` resolves to a registered wire (this table, another table, or
 *     a numeric id) when it is set;
 *   - `RUNNABLE` only stands while the probe's runner really exists - a
 *     missing runner is typed NODATA(missing-binary), never a pass;
 *   - `DECLARED` is always typed NODATA, never promoted to PRESENT.
 */
ContractRegistryReport verify_cutwires_plan00_11() {
    ContractRegistryReport report;
    CutwireProbePolicy policy;
    policy.root = repository_root();
    std::vector<std::string> seen_ids;
    seen_ids.reserve(kPlan00_11CutwireCount);

    auto valid_token = [](std::string_view tok) noexcept {
        return starts_with(tok, "NEGATIVE-CONTROL:") || starts_with(tok, "RED:") ||
               starts_with(tok, "NODATA:") || starts_with(tok, "REFUSE:") ||
               starts_with(tok, "BLOCK:") || starts_with(tok, "FAIL:");
    };
    auto valid_plane = [](std::string_view plane) noexcept {
        if (plane.size() < 2 || plane[0] != 'L') return false;
        std::string n(plane.substr(1));
        if (n.empty() || n.size() > 2) return false;
        for (const char ch : n) {
            if (ch < '0' || ch > '9') return false;
        }
        return std::stoi(n) <= 10;
    };
    auto numeric_id = [](std::string_view id) noexcept {
        if (id.size() != 8 || !starts_with(id, "CW_")) return false;
        for (std::size_t i = 0; i < id.size(); ++i) {
            if (i == 3 || i == 4 || i == 6 || i == 7) {
                if (id[i] < '0' || id[i] > '9') return false;
            } else if (i == 5) {
                if (id[i] != '_') return false;
            }
        }
        return true;
    };

    for (std::size_t i = 0; i < kPlan00_11CutwireCount; ++i) {
        const CutwireEntryP00_11& e = kPlan00_11Cutwires[i];
        const std::string id = e.id != nullptr ? e.id : "";
        const std::string plan = e.plan != nullptr ? e.plan : "";
        const std::string plane = e.owner_plane != nullptr ? e.owner_plane : "";
        const std::string owner = e.owner_file != nullptr ? e.owner_file : "";
        const std::string probe = e.canonical_probe != nullptr ? e.canonical_probe : "";
        const std::string status = e.probe_status != nullptr ? e.probe_status : "";
        const std::string token = e.red_token != nullptr ? e.red_token : "";
        const std::string alias = e.alias_of != nullptr ? e.alias_of : "";
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (!starts_with(id, "CW_") || id.size() < 4) {
            fail("RED:contracts:p00_11:invalid-id:" + id);
        } else if (numeric_id(id)) {
            fail("RED:contracts:p00_11:numeric-id-belongs-to-plan-table:" + id);
        } else if (std::find(seen_ids.begin(), seen_ids.end(), id) != seen_ids.end()) {
            fail("RED:contracts:p00_11:duplicate-id:" + id);
        }
        seen_ids.push_back(id);

        if (plan.empty()) fail("RED:contracts:p00_11:empty-plan:" + id);
        if (!valid_plane(plane)) {
            fail("RED:contracts:p00_11:invalid-plane:" + id + ":" + plane);
        }
        if (owner.empty()) fail("RED:contracts:p00_11:empty-owner-file:" + id);
        if (token.empty() || !valid_token(token)) {
            fail("RED:contracts:p00_11:invalid-token:" + id);
        }
        if (probe.empty()) fail("RED:contracts:p00_11:empty-canonical-probe:" + id);
        if (status != "RUNNABLE" && status != "DECLARED") {
            fail("RED:contracts:p00_11:probe-status-untyped:" + id + ":" + status);
        }
        if (!alias.empty() && find_cutwire_plan00_11(alias) == nullptr &&
            !find_cutwire(alias).has_value() && !numeric_id(alias)) {
            fail("RED:contracts:p00_11:alias-unresolved:" + id + ":" + alias);
        }

        CutwireOutcome outcome;
        outcome.id = id;
        if (!entry_ok) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        } else if (status == "DECLARED") {
            outcome.state = CutwireState::Nodata;
            outcome.detail = "declared-not-yet-verified:" + probe;
        } else {
            const CutwireProbeSpec spec{id, probe, status, token};
            outcome = classify_cutwire_probe(spec, policy);
            outcome.id = id;
        }

        if (!owner.empty() && !path_exists(policy.root / owner)) {
            if (outcome.state == CutwireState::Nodata) {
                outcome.detail += ";owner-file-missing:" + owner;
            } else {
                outcome.state = CutwireState::Nodata;
                outcome.detail = "owner-file-missing:" + owner;
            }
        }

        account_outcome(report, outcome);
        if (outcome.state == CutwireState::Nodata) {
            report.failures.push_back("NODATA:" + outcome.detail + ":" + id);
        } else if (outcome.state == CutwireState::Red) {
            report.failures.push_back(outcome.detail + ":" + id);
        }
        if (entry_ok && outcome.state != CutwireState::Red) ++report.passed;
        report.entries.push_back(std::move(outcome));
    }

    report.total = kPlan00_11CutwireCount;
    return report;
}

/* Reconciles the Wave 12 POD cut-wire table (123 entries) against disk without
 * altering any existing report (Plan 30+31 90, Plans 32-39 126, Plan 44 11,
 * Plans 00-11 292).
 *
 * Every row must be structurally complete and honest:
 *   - a unique `CW_*` id that no other table already registers (a collision is
 *     RED, so find_cutwire() precedence never hides a wire);
 *   - an owning plan, an `L0..L10` plane, an owner file, a probe and a
 *     non-empty typed token;
 *   - `RUNNABLE` only with an empty declared_reason; `DECLARED` only with a
 *     `NODATA:` reason and it is always reported as NODATA, never a pass;
 *   - cut_probe_cmd/cut_expected_token registered together, only on a
 *     RUNNABLE row;
 *   - alias_of resolves to a registered wire when set.
 */
ContractRegistryReport verify_cutwires_wave12() {
    ContractRegistryReport report;
    CutwireProbePolicy policy;
    policy.root = repository_root();
    std::vector<std::string> seen_ids;
    std::vector<std::string> seen_tokens;
    seen_ids.reserve(kWave12CutwireCount);

    auto valid_token = [](std::string_view tok) noexcept {
        return starts_with(tok, "RED:") || starts_with(tok, "NODATA:") ||
               starts_with(tok, "REFUSE:") || starts_with(tok, "BLOCK:") ||
               starts_with(tok, "FAIL:") || starts_with(tok, "DENY:") ||
               starts_with(tok, "SLEEP_GATE:") ||
               starts_with(tok, "CONSISTENT-BUT-UNSOUND:") ||
               starts_with(tok, "NEGATIVE-CONTROL:") || starts_with(tok, "CW_");
    };
    auto valid_plane = [](std::string_view plane) noexcept {
        if (plane.size() < 2 || plane[0] != 'L') return false;
        std::string n(plane.substr(1));
        if (n.empty() || n.size() > 2) return false;
        for (const char ch : n) {
            if (ch < '0' || ch > '9') return false;
        }
        return std::stoi(n) <= 10;
    };
    auto registered_elsewhere = [](std::string_view id) noexcept {
        for (const auto& c : kPlan30Cutwires) {
            if (id == c.id) return true;
        }
        if (find_cutwire_p31(id) != nullptr) return true;
        if (find_cutwire_p32_39(id) != nullptr) return true;
        if (find_cutwire_p44(id) != nullptr) return true;
        if (find_cutwire_plan00_11(id) != nullptr) return true;
        return false;
    };

    for (std::size_t i = 0; i < kWave12CutwireCount; ++i) {
        const CutwireEntryWave12& e = kWave12Cutwires[i];
        const std::string id = e.id != nullptr ? e.id : "";
        const std::string plan = e.plan != nullptr ? e.plan : "";
        const std::string plane = e.plane != nullptr ? e.plane : "";
        const std::string owner = e.owner_file != nullptr ? e.owner_file : "";
        const std::string probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
        const std::string status = e.probe_status != nullptr ? e.probe_status : "";
        const std::string reason = e.declared_reason != nullptr ? e.declared_reason : "";
        const std::string token = e.red_token != nullptr ? e.red_token : "";
        const std::string alias = e.alias_of != nullptr ? e.alias_of : "";
        bool entry_ok = true;
        auto fail = [&](const std::string& why) {
            entry_ok = false;
            report.failures.push_back(why);
        };

        if (id.empty() || !starts_with(id, "CW_")) {
            fail("RED:contracts:wave12:invalid-id:" + id);
        } else if (std::find(seen_ids.begin(), seen_ids.end(), id) != seen_ids.end()) {
            fail("RED:contracts:wave12:duplicate-id:" + id);
        } else if (registered_elsewhere(id)) {
            fail("RED:contracts:wave12:id-collision:" + id);
        }
        seen_ids.push_back(id);

        if (plan.empty()) fail("RED:contracts:wave12:empty-plan:" + id);
        if (!valid_plane(plane)) {
            fail("RED:contracts:wave12:invalid-plane:" + id + ":" + plane);
        }
        if (owner.empty()) fail("RED:contracts:wave12:empty-owner-file:" + id);
        if (probe.empty()) fail("RED:contracts:wave12:empty-canonical-probe:" + id);
        if (token.empty() || !valid_token(token)) {
            fail("RED:contracts:wave12:invalid-token:" + id);
        } else if (std::find(seen_tokens.begin(), seen_tokens.end(), token) !=
                   seen_tokens.end()) {
            fail("RED:contracts:wave12:duplicate-token:" + id + ":" + token);
        } else {
            seen_tokens.push_back(token);
        }

        if (status == "RUNNABLE") {
            if (!reason.empty()) fail("RED:contracts:wave12:runnable-with-declared-reason:" + id);
        } else if (status == "DECLARED") {
            if (!starts_with(reason, "NODATA:")) {
                fail("RED:contracts:wave12:declared-without-typed-reason:" + id + ":" + reason);
            }
        } else {
            fail("RED:contracts:wave12:probe-status-untyped:" + id + ":" + status);
        }

        const bool has_cut = e.cut_probe_cmd != nullptr && *e.cut_probe_cmd != '\0';
        const bool has_cut_token =
            e.cut_expected_token != nullptr && *e.cut_expected_token != '\0';
        if (has_cut != has_cut_token) {
            fail("RED:contracts:wave12:unpaired-cut-registration:" + id);
        }
        if (has_cut && status != "RUNNABLE") {
            fail("RED:contracts:wave12:cut-on-declared-wire:" + id);
        }

        if (!alias.empty() && find_cutwire_wave12(alias) == nullptr &&
            !registered_elsewhere(alias)) {
            fail("RED:contracts:wave12:alias-unresolved:" + id + ":" + alias);
        }

        CutwireOutcome outcome;
        outcome.id = id;
        if (!entry_ok) {
            outcome.state = CutwireState::Red;
            outcome.detail = "structural";
        } else if (status == "DECLARED") {
            outcome.state = CutwireState::Nodata;
            outcome.detail = reason;
        } else {
            const CutwireProbeSpec spec{id, probe, status, token};
            outcome = classify_cutwire_probe(spec, policy);
            outcome.id = id;
        }

        if (!owner.empty() && !path_exists(policy.root / owner)) {
            if (outcome.state == CutwireState::Nodata) {
                outcome.detail += ";owner-file-missing:" + owner;
            } else {
                outcome.state = CutwireState::Nodata;
                outcome.detail = "owner-file-missing:" + owner;
            }
        }

        account_outcome(report, outcome);
        if (outcome.state == CutwireState::Nodata) {
            report.failures.push_back("NODATA:" + outcome.detail + ":" + id);
        } else if (outcome.state == CutwireState::Red) {
            report.failures.push_back(outcome.detail + ":" + id);
        }
        if (entry_ok && outcome.state != CutwireState::Red) ++report.passed;
        report.entries.push_back(std::move(outcome));
    }

    report.total = kWave12CutwireCount;
    return report;
}

} // namespace cyber::metrology
