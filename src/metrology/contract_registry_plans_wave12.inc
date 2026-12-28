/*
 * Wave 12 cut-wire registry pins (179 entries):
 *   CW_A20_* (21), CW_A26_* (18), CW_A29_* (11), CW_41_01..12,
 *   CW_42_01..12, CW_43_01..12, CW_CC_01..20, CW_47_01..10,
 *   CW_MH_01..32 (Plan 48), CW_NR_01..24 (Plan 49), plus the
 *   seven Plan 12/25/26 canonical targets named by the Plan 26 aliases
 *   (R407): CW_M_UNPOWERED_BAR, CW_M_SEMANTIC_EDGE_UNEVIDENCED,
 *   CW_D25_FINITE_DATA_THEOREM, CW_D25_WITNESSLESS_REFUTATION,
 *   CW_D25_ARCHIVE_DOWNGRADE, CW_A12_VIABILITY_BYPASS,
 *   CW_A12_LYAPUNOV_INCREASE.
 *
 * These are the Wave 12 cut-wire families from the plan corpus (R17-R58) that
 * no earlier table registered.  CW_A20_EGRESS and CW_A29_SELF_JUDGED are NOT
 * repeated here: they already resolve through
 * src/metrology/contract_registry_plans_00_11.inc as aliases, and a second row
 * would be an id collision.  CW_34_13/14, CW_39_13 and CW_44_01..11 are also
 * already registered (contract_registry_p32_39.inc / _p44.inc).
 *
 * Reconciliation (R77, historical): 44 RUNNABLE / 72 DECLARED over the rows
 * registered then.  R409 promoted six canonical wires with registered
 * mutation cuts, so the table was 51 RUNNABLE / 72 DECLARED (123 total).
 * This local Plan 15 closure adds the seventh canonical mutation cut without
 * changing that row-count reconciliation;
 * the Plan 48 CW_MH_01..32 and Plan 49 CW_NR_01..24 rows add 56 DECLARED
 * entries (179 total, 51 RUNNABLE / 128 DECLARED).  RUNNABLE rows name a
 * test binary registered in Makefile TEST_BINS and CMakeLists; DECLARED rows
 * carry a specific typed NODATA reason (missing mechanism, unregistered
 * probe, or sibling-tree owner).  Binding the newly registered tests moved
 * CW_A20_PROPOSAL_NO_RECEIPT, CW_A20_TRANSFER_NO_ROW,
 * CW_A20_TRANSFER_RECEIPT_MISMATCH, CW_A26_SELF_INDEX_SPECIAL_CASE,
 * CW_A26_SEMANTIC_EDGE_UNEVIDENCED, CW_A26_UPGRADE_WITHOUT_ROLLBACK,
 * CW_41_03, CW_41_12, CW_47_09 and all CW_A29_* rows to RUNNABLE.
 *
 * HONEST STATUS DISCIPLINE (never fake green):
 *   - "RUNNABLE" only when the canonical probe names a test binary that is in
 *     Makefile TEST_BINS and that exercises the wire with an explicit
 *     positive/negative control inside the binary.  It is a runnable runner,
 *     NOT a claimed pass.
 *   - "DECLARED" otherwise; declared_reason is the typed reason it cannot be
 *     run here (sibling-tree owner, probe not registered, witness-only test,
 *     no two-sided cut).  A DECLARED row always reconciles to NODATA, never to
 *     PRESENT/RUNNABLE.
 *   - red_token is the exact token the plan/test specifies when one exists;
 *     otherwise the cut-wire id itself (the canary reports the wire name) or
 *     NEGATIVE-CONTROL:DECLARED:<id> (no token specified).  No GREEN token is
 *     ever invented.
 *   - cut_probe_cmd/cut_expected_token are registered ONLY for a semantic cut
 *     command that really exists on disk.  R409 registers six canonical
 *     Plan 12/25/26 wires whose mechanism tests key on the canonical id; this
 *     local closure adds the semantic-edge canonical as the seventh:
 *     the cut is scripts/verify/cutwire_mutation_cut.sh, which rebuilds the
 *     mechanism test with one production guard disabled and exits non-zero
 *     with RED:<id> only when that mutation is bitten.  A registered cut is
 *     not a pass by itself: prove_cutwire_two_sided() must observe the intact
 *     leg passing and the cut leg failing.
 *
 * The seven canonical target rows are the ids Plan 26 names as the canonical
 * side of its alias table (Plan 26 §10, lines 240-245) and that the master
 * cut-wire list names for CW_M_*.  They are registered here because no earlier
 * table registered them and this table already owns the Plan 26 alias rows.
 * Their `plan` is the owning plan of the canonical wire (11 master, 25
 * discovery, 12 control), not the plan that happens to spell the alias.
 * Status follows the same discipline: every one of the seven canonical wires
 * is RUNNABLE: CW_M_SEMANTIC_EDGE_UNEVIDENCED now has a keyed positive check
 * plus a registered mutation cut alongside the other six mechanism tests.
 * This is local source state pending a fresh receipt; it does not assert an
 * independent-host or independent-team run.  A
 * RUNNABLE row is a real two-sided probe, not a claimed gate pass.
 *
 * R408: the seven canonical ids are no longer prose-only.  tests/
 * test_wave12_cutwire_registry.cpp asserts each exact id, its owning plan, its
 * probe binary, its alias link and a mechanism-evidence token that really
 * occurs in the named mechanism test source.
 * R409: the six registered cuts are driven through; the local closure adds
 * the seventh and drives it through
 * prove_cutwire_two_sided() when CYBER_CUTWIRE_EXEC=1 (the default run types
 * the absence instead of claiming a two-sided proof).
 * CW_A26_UNCERTIFIED_ACTION names TWO canonicals in Plan 26 §10,
 * so it stays unlinked (one alias pointer cannot assert both); the decision is
 * compile-time enforced in contract_registry.cpp, asserted by the test and
 * reported by the alias checker as NODATA:plan-alias-two-canonical.
 *
 * This file is NOT a standalone translation unit; it is included once by
 * src/metrology/contract_registry.cpp.  Additive: kTotalCutwireCount (90),
 * kPlan32_39CutwireCount (126), kPlan44CutwireCount (11) and
 * kPlan00_11CutwireCount (292) are unchanged; kWave12CutwireCount is 123.
 */
#ifndef CYBER_METROLOGY_CONTRACT_REGISTRY_PLANS_WAVE12_INC
#define CYBER_METROLOGY_CONTRACT_REGISTRY_PLANS_WAVE12_INC

struct CutwireEntryWave12 {
    const char* id;
    const char* plan;              // owning plan "20".."47"
    const char* plane;             // plan-level owning plane L0..L10
    const char* owner_file;        // best-effort existing owner path
    const char* red_token;         // exact breach token, wire id, or declared marker
    const char* canonical_probe_cmd; // exact runner command (never a pass claim)
    const char* probe_status;      // "RUNNABLE" | "DECLARED"
    const char* declared_reason;   // "NODATA:..." when DECLARED, "" when RUNNABLE
    const char* cut_probe_cmd = nullptr;      // registered semantic cut, or nullptr
    const char* cut_expected_token = nullptr; // token the cut must report, or nullptr
    const char* alias_of = nullptr;           // canonical id, or nullptr
};

static constexpr CutwireEntryWave12 kWave12Cutwires[179] = {
    {"CW_A20_BULK_PROMOTION", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_BULK_PROMOTION", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:bulk-promotion-rate"},
    {"CW_A20_BUILD_EVIDENCE_MISSING", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_BUILD_EVIDENCE_MISSING", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:build-evidence-missing"},
    {"CW_A20_CROSS_LANGUAGE_CLAIM", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_CROSS_LANGUAGE_CLAIM", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:cross-language-ffi"},
    {"CW_A20_DISPATCH_UNATTESTED", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_DISPATCH_UNATTESTED", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:dispatch-xcr0-receipt"},
    {"CW_A20_FALSE_MERGE", "20", "L6", "src/kg/symbol_resolver.cpp", "CW_A20_FALSE_MERGE", "./build/test_symbol_resolver", "RUNNABLE", ""},
    {"CW_A20_MINER_PROMOTION", "20", "L6", "src/kg/concept_miner.cpp", "RED:miner-auto-promoted", "./build/test_concept_miner", "RUNNABLE", ""},
    {"CW_A20_NAME_ONLY_EDGE", "20", "L6", "src/kg/symbol_resolver.cpp", "CW_A20_NAME_ONLY_EDGE", "./build/test_symbol_resolver", "RUNNABLE", ""},
    {"CW_A20_ORACLE_SAME_CODE", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_ORACLE_SAME_CODE", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:oracle-same-code"},
    {"CW_A20_PATH_KEYED_SYMBOL", "20", "L6", "src/kg/symbol_resolver.cpp", "CW_A20_PATH_KEYED_SYMBOL", "./build/test_symbol_resolver", "RUNNABLE", ""},
    {"CW_A20_PROPOSAL_NO_RECEIPT", "20", "L6", "src/kg/workspace_eval.cpp", "RED:unreceipted-promotion", "./build/test_workspace_eval", "RUNNABLE", ""},
    {"CW_A20_QUARANTINE_TRANSFER", "20", "L6", "src/kg/transfer_ledger.cpp", "CW_A20_QUARANTINE_TRANSFER", "./build/test_transfer_ledger", "RUNNABLE", ""},
    {"CW_A20_SECRET_PLAINTEXT", "20", "L6", "src/adapter/workspace_index.cpp", "CW_A20_SECRET_PLAINTEXT", "./build/test_workspace_secrets", "RUNNABLE", ""},
    {"CW_A20_SEMANTIC_WITHOUT_COMPDB", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_SEMANTIC_WITHOUT_COMPDB", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:semantic-without-compdb"},
    {"CW_A20_TRANSFER_40CHAR", "20", "L6", "src/transfer/cleanroom_transfer.cpp", "RED:cleanroom-40char-violation", "./build/test_cleanroom_transfer", "RUNNABLE", ""},
    {"CW_A20_TRANSFER_NO_ROW", "20", "L6", "src/kg/transfer_ledger.cpp", "CW_TRANSFER_COPY_40CHAR_NO_ROW", "./build/test_transfer_ledger", "RUNNABLE", ""},
    {"CW_A20_TRANSFER_NO_SYMBOL_LINK", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_TRANSFER_NO_SYMBOL_LINK", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:transfer-symbol-link"},
    {"CW_A20_TRANSFER_NO_TOST", "20", "L6", "src/kg/symbol_resolver.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A20_TRANSFER_NO_TOST", "./build/test_symbol_resolver", "DECLARED", "NODATA:no-two-sided-cut-registered:plan20:transfer-tost-gate"},
    {"CW_A20_TRANSFER_RECEIPT_MISMATCH", "20", "L6", "src/kg/transfer_ledger.cpp", "CW_TRANSFER_RECEIPT_MISMATCH", "./build/test_transfer_ledger", "RUNNABLE", ""},
    {"CW_A20_TRANSFER_THIRD_PARTY", "20", "L6", "src/kg/transfer_ledger.cpp", "CW_A20_TRANSFER_THIRD_PARTY", "./build/test_transfer_ledger", "RUNNABLE", ""},
    {"CW_A20_TRANSFER_UNAUTHORIZED", "20", "L6", "src/transfer/cleanroom_transfer.cpp", "RED:rights-denied", "./build/test_cleanroom_transfer", "RUNNABLE", ""},
    {"CW_A20_TRANSFER_UNKNOWN_LICENSE", "20", "L6", "src/kg/transfer_ledger.cpp", "RED:RIGHTS_UNKNOWN", "./build/test_transfer_ledger", "RUNNABLE", ""},
    {"CW_A26_ARCHIVE_DOWNGRADE", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_ARCHIVE_DOWNGRADE", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:archive-downgrade", nullptr, nullptr, "CW_D25_ARCHIVE_DOWNGRADE"},
    {"CW_A26_EGRESS_OR_PUBLISH", "26", "L3", "src/kg/transfer_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_EGRESS_OR_PUBLISH", "./build/test_transfer_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:egress-or-publish-alias", nullptr, nullptr, "CW_M_RIGHTS_OR_EGRESS_LEAK"},
    {"CW_A26_FINITE_DATA_THEOREM", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_FINITE_DATA_THEOREM", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:finite-data-theorem", nullptr, nullptr, "CW_D25_FINITE_DATA_THEOREM"},
    {"CW_A26_FIXED_POINT_DRIFT", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_FIXED_POINT_DRIFT", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:fixed-point-drift"},
    {"CW_A26_GAP_LOST", "26", "L3", "src/kg/gap_ledger.cpp", "CW_A26_GAP_LOST", "./build/test_gap_ledger", "RUNNABLE", ""},
    {"CW_A26_JUDGE_MUTATION_UNAUDITED", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_JUDGE_MUTATION_UNAUDITED", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:judge-mutation-unaudited"},
    {"CW_A26_MODEL_CLAIM_UNRECEIPTED", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_MODEL_CLAIM_UNRECEIPTED", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:model-claim-unreceipted"},
    {"CW_A26_ORACLE_SAME_CODE", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_ORACLE_SAME_CODE", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:oracle-same-code-alias", nullptr, nullptr, "CW_A20_ORACLE_SAME_CODE"},
    {"CW_A26_ORPHAN_PROPOSAL", "26", "L3", "src/kg/gap_ledger.cpp", "CW_A26_ORPHAN_PROPOSAL", "./build/test_gap_ledger", "RUNNABLE", ""},
    {"CW_A26_RIGHTS_PERMISSIVE", "26", "L3", "src/kg/transfer_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_RIGHTS_PERMISSIVE", "./build/test_transfer_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:rights-permissive-alias", nullptr, nullptr, "CW_M_RIGHTS_OR_EGRESS_LEAK"},
    {"CW_A26_SELF_INDEX_SPECIAL_CASE", "26", "L3", "tests/test_plan26_lab_integrity.cpp", "RED:CW_A26_SELF_INDEX_SPECIAL_CASE", "./build/test_plan26_lab_integrity", "RUNNABLE", ""},
    {"CW_A26_SELF_JUDGE", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_SELF_JUDGE", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:self-judge"},
    {"CW_A26_SEMANTIC_EDGE_UNEVIDENCED", "26", "L3", "tests/test_semantic_edge_eval.cpp", "RED:semantic-edge-unearned", "./build/test_semantic_edge_eval", "RUNNABLE", "", nullptr, nullptr, "CW_M_SEMANTIC_EDGE_UNEVIDENCED"},
    {"CW_A26_TWELFTH_PLANE", "26", "L3", "src/kg/gap_ledger.cpp", "CW_A26_TWELFTH_PLANE", "./build/test_gap_ledger", "RUNNABLE", ""},
    {"CW_A26_UNCERTIFIED_ACTION", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_UNCERTIFIED_ACTION", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:uncertified-action"},
    {"CW_A26_UNCONTROLLED_EVAL", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_UNCONTROLLED_EVAL", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:uncontrolled-eval", nullptr, nullptr, "CW_M_UNPOWERED_BAR"},
    {"CW_A26_UPGRADE_WITHOUT_ROLLBACK", "26", "L3", "src/upgrade/self_upgrade.cpp", "CW_A26_UPGRADE_WITHOUT_ROLLBACK", "./build/test_self_upgrade", "RUNNABLE", ""},
    {"CW_A26_WITNESSLESS_REFUTATION", "26", "L3", "src/kg/gap_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_A26_WITNESSLESS_REFUTATION", "./build/test_gap_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan26:witnessless-refutation", nullptr, nullptr, "CW_D25_WITNESSLESS_REFUTATION"},
    {"CW_A29_MEMORY_TAMPER", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_MEMORY_TAMPER", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_ORPHAN_REVISION", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_ORPHAN_REVISION", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_PROJECT_MEMORY_BLEED", "29", "L2", "src/control/context_epoch.cpp", "CW_A29_PROJECT_MEMORY_BLEED", "./build/test_plan29_cutwires", "RUNNABLE", "", nullptr, nullptr, "CW_M_PROJECT_STATE_BLEED"},
    {"CW_A29_PROTOTYPE_LEAK", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_PROTOTYPE_LEAK", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_RECEIPT_WITHOUT_JUDGE", "29", "L2", "src/control/meta_orchestrator.cpp", "CW_A29_RECEIPT_WITHOUT_JUDGE", "./build/test_plan29_cutwires", "RUNNABLE", "", nullptr, nullptr, "CW_M_SELF_GRADE"},
    {"CW_A29_RETRIEVAL_NONDETERMINISTIC", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_RETRIEVAL_NONDETERMINISTIC", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_TASTE_PROMOTES", "29", "L2", "src/control/meta_orchestrator.cpp", "CW_A29_TASTE_PROMOTES", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_UNANCHORED_GOAL", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_UNANCHORED_GOAL", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_UNANCHORED_HYPOTHESIS", "29", "L2", "tests/test_plan29_cutwires.cpp", "NODATA:no-acceptance-test", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_UNEARNED_WINNER", "29", "L2", "tests/test_plan29_cutwires.cpp", "NODATA:no-improvement", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_A29_UNGROUNDED_DIAGNOSIS", "29", "L2", "tests/test_plan29_cutwires.cpp", "CW_A29_UNGROUNDED_DIAGNOSIS", "./build/test_plan29_cutwires", "RUNNABLE", ""},
    {"CW_41_01", "41", "L2", "src/control/long_horizon_ledger.cpp", "CW_41_01", "./build/test_long_horizon_ledger", "RUNNABLE", ""},
    {"CW_41_02", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_02", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan41:invariant-pin-compaction"},
    {"CW_41_03", "41", "L2", "src/control/long_horizon_ledger.cpp", "RED:drift-detected", "./build/test_long_horizon_ledger", "RUNNABLE", ""},
    {"CW_41_04", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_04", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan41:rd-experiment-producer-judge"},
    {"CW_41_05", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_05", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan41:spec-digest-post-hoc"},
    {"CW_41_06", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_06", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:no-two-sided-cut-registered:plan41:ledger-bypass-bench"},
    {"CW_41_07", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_07", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan41:shadow-rollback"},
    {"CW_41_08", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_08", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan41:ckv2-ring-slot"},
    {"CW_41_09", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_09", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan41:contrastive-dual-slot"},
    {"CW_41_10", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_10", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan41:prefix-affinity"},
    {"CW_41_11", "41", "L2", "src/control/long_horizon_ledger.cpp", "NEGATIVE-CONTROL:DECLARED:CW_41_11", "./build/test_long_horizon_ledger", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan41:orthogonal-cvec"},
    {"CW_41_12", "41", "L2", "src/control/workflow_engine.cpp", "CW_41_12", "./build/test_workflow_engine", "RUNNABLE", ""},
    {"CW_42_01", "42", "L4", "src/control/llama_bridge.cpp", "NODATA:local-model-forbidden-quiet-hours", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_02", "42", "L4", "src/control/hybrid_model_router.cpp", "NODATA:lmstudio-removed", "./build/test_config_integrity", "RUNNABLE", ""},
    {"CW_42_03", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_03", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_04", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_04", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_05", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_05", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_06", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_06", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_07", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_07", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_08", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_08", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_09", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_10", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_10", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_11", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_11", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_42_12", "42", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_42_12", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_43_01", "43", "L2", "src/control/llama_bridge.cpp", "NODATA:cyber-llama-unavailable", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_02", "43", "L2", "src/control/conversation.cpp", "SLEEP_GATE:quiet-hours-21-09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_03", "43", "L2", "src/control/conversation.cpp", "FAIL:zone-a-immutable", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_04", "43", "L2", "src/control/conversation.cpp", "NEGATIVE-CONTROL:DECLARED:CW_43_04", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_05", "43", "L2", "src/control/conversation.cpp", "NEGATIVE-CONTROL:DECLARED:CW_43_05", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_06", "43", "L2", "src/control/conversation.cpp", "NODATA:spill-corrupt", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_07", "43", "L2", "src/control/conversation.cpp", "CW_43_07", "./build/test_conversation", "RUNNABLE", ""},
    {"CW_43_08", "43", "L2", "src/control/conversation.cpp", "NEGATIVE-CONTROL:DECLARED:CW_43_08", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_09", "43", "L2", "src/control/conversation.cpp", "NEGATIVE-CONTROL:DECLARED:CW_43_09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_10", "43", "L2", "src/control/conversation.cpp", "FAIL:correlated-verifier-only", "./build/test_conversation", "RUNNABLE", ""},
    {"CW_43_11", "43", "L2", "src/control/conversation.cpp", "DENY:rights-quarantine", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_43_12", "43", "L2", "src/control/conversation.cpp", "NEGATIVE-CONTROL:DECLARED:CW_43_12", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:plan43"},
    {"CW_CC_01", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_01", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_02", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_02", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_03", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_03", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_04", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_04", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_05", "46", "L4", "src/control/llama_bridge.cpp", "NODATA:vram-budget-exceeded", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_06", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_06", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_07", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_07", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_08", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_08", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_09", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_10", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_10", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_11", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_11", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_12", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_12", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_13", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_13", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_14", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_14", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_15", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_15", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_16", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_16", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_17", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_17", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_18", "46", "L4", "src/control/llama_bridge.cpp", "FAIL:producer-is-judge", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_19", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_19", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_CC_20", "46", "L4", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_CC_20", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama"},
    {"CW_47_01", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_01", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_02", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_02", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_03", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_03", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_04", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_04", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_05", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_05", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_06", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_06", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_07", "47", "L3", "src/cognitive/dimensionality_geometry.cpp", "CW_47_07", "./build/test_plan47_geometry_live", "RUNNABLE", ""},
    {"CW_47_08", "47", "L3", "src/control/llama_bridge.cpp", "NEGATIVE-CONTROL:DECLARED:CW_47_08", "./build/test_llama_bridge", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:cvec-subspace-steering"},
    {"CW_47_09", "47", "L3", "tests/test_tensor_train.cpp", "CW_47_09", "./build/test_tensor_train", "RUNNABLE", ""},
    {"CW_47_10", "47", "L3", "tests/test_dimensionality_geometry.cpp", "NEGATIVE-CONTROL:DECLARED:CW_47_10", "./build/test_proof_dimensionality", "DECLARED", "NODATA:no-two-sided-cut-registered:plan47:geometry-receipt-verifier-absent"},

    /* --- Plan 12/25/26 canonical targets named by the Plan 26 aliases -----
     * R407: prose-only ids (0 exact-id hits in src/include/tests/scripts)
     * registered with their honest status.  A DECLARED row is typed NODATA,
     * never a pass; the reason names the mechanism test that really exercises
     * the wire without asserting the canonical id. */
    {"CW_M_UNPOWERED_BAR", "11", "L10", "plans/plans/11-MASTER-REQ-REGISTER-CUTWIRES-AND-RECEIPT-SCHEMAS.md", "RED:CW_M_UNPOWERED_BAR", "./build/test_tournament", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_M_UNPOWERED_BAR", "RED:CW_M_UNPOWERED_BAR"},
    {"CW_M_SEMANTIC_EDGE_UNEVIDENCED", "11", "L10", "tests/test_semantic_edge_eval.cpp", "RED:semantic-edge-precision-below-0.99", "./build/test_semantic_edge_eval", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_M_SEMANTIC_EDGE_UNEVIDENCED", "RED:CW_M_SEMANTIC_EDGE_UNEVIDENCED"},
    {"CW_D25_FINITE_DATA_THEOREM", "25", "L3", "include/cyber/discovery.hpp", "RED:CW_D25_FINITE_DATA_THEOREM", "./build/test_discovery", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_D25_FINITE_DATA_THEOREM", "RED:CW_D25_FINITE_DATA_THEOREM"},
    {"CW_D25_WITNESSLESS_REFUTATION", "25", "L3", "include/cyber/discovery.hpp", "RED:CW_D25_WITNESSLESS_REFUTATION", "./build/test_discovery", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_D25_WITNESSLESS_REFUTATION", "RED:CW_D25_WITNESSLESS_REFUTATION"},
    {"CW_D25_ARCHIVE_DOWNGRADE", "25", "L3", "include/cyber/discovery.hpp", "RED:CW_D25_ARCHIVE_DOWNGRADE", "./build/test_discovery", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_D25_ARCHIVE_DOWNGRADE", "RED:CW_D25_ARCHIVE_DOWNGRADE"},
    {"CW_A12_VIABILITY_BYPASS", "12", "L2", "src/control/governor.cpp", "RED:CW_A12_VIABILITY_BYPASS", "./build/test_control_sandbox", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_A12_VIABILITY_BYPASS", "RED:CW_A12_VIABILITY_BYPASS"},
    {"CW_A12_LYAPUNOV_INCREASE", "12", "L2", "src/control/governor.cpp", "RED:CW_A12_LYAPUNOV_INCREASE", "./build/test_lyapunov_eprocess", "RUNNABLE", "", "bash scripts/verify/cutwire_mutation_cut.sh CW_A12_LYAPUNOV_INCREASE", "RED:CW_A12_LYAPUNOV_INCREASE"},
    {"CW_MH_01", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_01", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_02", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_02", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_03", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_03", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_04", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_04", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_05", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_05", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_06", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_06", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_07", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_07", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_08", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_08", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_09", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_10", "48", "L4", "../cyber-llama/src/cyber/full_weight_multihop_stage.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_10", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_weight_multihop_stage"},
    {"CW_MH_11", "48", "L4", "../cyber-llama/src/cyber_llama_ext.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_11", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:cyber_llama_ext"},
    {"CW_MH_12", "48", "L4", "../cyber-llama/src/cyber_llama_ext.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_12", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:cyber_llama_ext"},
    {"CW_MH_13", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_13", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_14", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_14", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_15", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_15", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_16", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_16", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_17", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_17", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_18", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_18", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_19", "48", "L4", "../cyber-llama/src/cyber/weight_mobilizer.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_19", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:weight_mobilizer"},
    {"CW_MH_20", "48", "L5", "../cyber-llama/src/cyber/knowledge_router.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_20", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:knowledge_router"},
    {"CW_MH_21", "48", "L5", "../cyber-llama/src/cyber/knowledge_router.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_21", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:knowledge_router"},
    {"CW_MH_22", "48", "L3", "../cyber-llama/src/cyber/reason_core.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_22", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:reason_core"},
    {"CW_MH_23", "48", "L3", "../cyber-llama/src/cyber/reason_core.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_23", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:reason_core"},
    {"CW_MH_24", "48", "L3", "../cyber-llama/src/cyber/reason_core.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_24", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:reason_core"},
    {"CW_MH_25", "48", "L3", "../cyber-llama/src/cyber/reason_core.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_25", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:reason_core"},
    {"CW_MH_26", "48", "L4", "../cyber-llama/src/cyber/server_scheduler_adapter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_26", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:server_scheduler_adapter"},
    {"CW_MH_27", "48", "L4", "../cyber-llama/src/cyber/server_scheduler_adapter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_27", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:server_scheduler_adapter"},
    {"CW_MH_28", "48", "L4", "../cyber-llama/src/cyber/server_scheduler_adapter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_28", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:server_scheduler_adapter"},
    {"CW_MH_29", "48", "L4", "../cyber-llama/src/cyber/server_scheduler_adapter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_29", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:server_scheduler_adapter"},
    {"CW_MH_30", "48", "L5", "../cyber-llama/src/cyber/privacy_filter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_30", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:privacy_filter"},
    {"CW_MH_31", "48", "L5", "../cyber-llama/src/cyber/privacy_filter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_31", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:privacy_filter"},
    {"CW_MH_32", "48", "L5", "../cyber-llama/src/cyber/privacy_filter.cpp", "NEGATIVE-CONTROL:DECLARED:CW_MH_32", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:privacy_filter"},
    {"CW_NR_01", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_01", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_02", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_02", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_03", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_03", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_04", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_04", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_05", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_05", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_06", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_06", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_07", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_07", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_08", "49", "L3", "../cyber-llama/src/cyber/full_reasoning_pipeline.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_08", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:full_reasoning_pipeline"},
    {"CW_NR_09", "49", "L4", "../cyber-llama/src/cyber/dynamic_arch.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_09", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:dynamic_arch"},
    {"CW_NR_10", "49", "L4", "../cyber-llama/src/cyber/dynamic_arch.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_10", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:dynamic_arch"},
    {"CW_NR_11", "49", "L4", "../cyber-llama/src/cyber/dynamic_arch.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_11", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:dynamic_arch"},
    {"CW_NR_12", "49", "L4", "../cyber-llama/src/cyber/dynamic_arch.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_12", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:dynamic_arch"},
    {"CW_NR_13", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_13", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_14", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_14", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_15", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_15", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_16", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_16", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_17", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_17", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_18", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_18", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_19", "49", "L4", "../cyber-llama/src/cyber/resource_planner.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_19", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:resource_planner"},
    {"CW_NR_20", "49", "L5", "../cyber-llama/src/cyber/distill_loader.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_20", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:distill_loader"},
    {"CW_NR_21", "49", "L5", "../cyber-llama/src/cyber/distill_loader.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_21", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:distill_loader"},
    {"CW_NR_22", "49", "L4", "../cyber-llama/src/cyber/model_catalog.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_22", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:model_catalog"},
    {"CW_NR_23", "49", "L4", "../cyber-llama/src/cyber/session_snapshot.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_23", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:session_snapshot"},
    {"CW_NR_24", "49", "L3", "../cyber-llama/src/cyber/reasoning_protocol.cpp", "NEGATIVE-CONTROL:DECLARED:CW_NR_24", "DECLARED", "DECLARED", "NODATA:owner-in-sibling-tree:cyber-llama:reasoning_protocol"},
};

#endif // CYBER_METROLOGY_CONTRACT_REGISTRY_PLANS_WAVE12_INC
