cmake_minimum_required(VERSION 3.25)
project(cyber_harness VERSION 2.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# SQLite >= 3.51.3 durability pin (Plan 03 REQ-07): mirror the Makefile's
# Homebrew SQLite RPATH so production binaries resolve the pinned libsqlite3
# without a global LD_LIBRARY_PATH (which would poison child dotnet hosts).
# R381 F14: test binaries stay host-independent - they get the directory via
# the ctest environment instead of an absolute RUNPATH baked into the binary.
set(CYBER_SQLITE_RPATH_DIR "")
if(DEFINED ENV{HOMEBREW_PREFIX} AND EXISTS "$ENV{HOMEBREW_PREFIX}/opt/sqlite/lib/libsqlite3.so")
    set(CYBER_SQLITE_RPATH_DIR "$ENV{HOMEBREW_PREFIX}/opt/sqlite/lib")
    list(APPEND CMAKE_INSTALL_RPATH "${CYBER_SQLITE_RPATH_DIR}")
endif()

# U16 hermetic reproducible builds: absolute source paths collapse to '.', the
# object-code pseudo-random seed is fixed, __DATE__/__TIME__ become hard errors
# and the linker emits no build-id. SOURCE_DATE_EPOCH pins any remaining
# timestamp source, so two clean builds of one commit are bit-for-bit equal.
add_compile_options(
    -O3 -fno-fast-math -ffp-contract=off
    -Wall -Wextra -Werror -fPIC
    -ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=.
    -frandom-seed=cyber-harness
    -Werror=date-time
)
add_link_options(-Wl,--build-id=none)
set(ENV{SOURCE_DATE_EPOCH} 0)

# Exact parity with Makefile LIB_SRCS. Keep this list in Makefile order so a
# side-by-side diff stays trivial; the Makefile is the source of truth.
set(CYBER_LIB_SOURCES
    src/core/core.cpp
    src/core/capability.cpp
    src/core/wiring_conformance.cpp
    src/core/hardware.cpp
    src/core/resources.cpp
    src/core/platform.cpp
    src/core/domain_pack_loader.cpp
    src/core/temporal.cpp
    src/core/safe_fs.cpp
    src/storage/wal_engine.cpp
    src/storage/pcsr_graph.cpp
    src/storage/chunk_store.cpp
    src/adapter/project_adapter.cpp
    src/control/cpn_fsm.cpp
    src/control/admission.cpp
    src/control/governor.cpp
    src/control/lifecycle_replay.cpp
    src/control/leases_commit.cpp
    src/control/dual_supervisor.cpp
    src/control/autonomous_pipeline.cpp
    src/control/target_oracle.cpp
    src/control/conversation.cpp
    src/control/belief_state.cpp
    src/control/bridge_elicitation.cpp
    src/control/energy_verifier.cpp
    src/control/experiment_receipt.cpp
    src/control/homeostatic_governor.cpp
    src/control/sheaf_efe_forager.cpp
    src/control/meta_orchestrator.cpp
    src/control/model_escalation.cpp
    src/fleet/model_portfolio.cpp
    src/control/fog_context.cpp
    src/control/architecture_plan.cpp
    src/control/phase_scheduler.cpp
    src/control/pipeline_templates.cpp
    src/control/model_learning.cpp
    src/control/prompt_ideation.cpp
    src/control/workflow.cpp
    src/control/plan_gaps.cpp
    src/control/rd_campaign.cpp
    src/control/research_brief.cpp
    src/control/corpus_seeds.cpp
    src/control/self_ideation.cpp
    src/control/capability_adoption.cpp
    src/control/bottleneck.cpp
    src/control/context_epoch.cpp
    src/control/model_tuning.cpp
    src/control/project_context.cpp
    src/control/taste.cpp
    src/control/tournament.cpp
    src/control/upfront_corpus.cpp
    src/control/accounting.cpp
    src/control/bootstrap.cpp
    src/control/context_manager.cpp
    src/control/dev_mode.cpp
    src/control/freedom.cpp
    src/control/patch_engine.cpp
    src/control/clause_repair.cpp
    src/control/legacy_fold.cpp
    src/control/retry_policy.cpp
    src/control/research_workflow.cpp
    src/control/session_bus.cpp
    src/control/session_dag.cpp
    src/control/seal_policy.cpp
    src/control/seal_repair.cpp
    src/control/self_model.cpp
    src/control/engineering_pool.cpp
    src/control/auth_store.cpp
    src/control/ideation_proposer.cpp
    src/control/json_lite.cpp
    src/control/research_phase.cpp
    src/control/seal_metrics.cpp
    src/control/plan_seal.cpp
    src/control/approval.cpp
    src/control/task_sources.cpp
    src/control/decompose.cpp
    src/control/tunables.cpp
    src/net_search/web_research.cpp
    src/control/plan_router.cpp
    src/control/engineering_design.cpp
    src/control/native_gaps.cpp
    src/control/protobuf_lite.cpp
    src/control/universal_memory.cpp
    src/cognitive/physics.cpp
    src/cognitive/science.cpp
    src/cognitive/model_lab.cpp
    src/cognitive/causality.cpp
    src/cognitive/causal_bisect.cpp
    src/hw/pmu_feedback.cpp
    src/control/cognitive_core.cpp
    src/fleet/model_iso_profile.cpp
    src/control/adaptive_granularity.cpp
    src/fleet/model_fingerprint.cpp
    src/control/anti_amnesia.cpp
    src/metrology/iso_benchmark.cpp
    src/cognitive/frontier_arena.cpp
    src/cognitive/frontier_planner.cpp
    src/cognitive/frontier_floquet.cpp
    src/cognitive/frontier_hopf.cpp
    src/metrology/prop_fuzz_oracle.cpp
    src/metrology/fuzz_factory.cpp
    src/uscwm/uscwm_store.cpp
    src/uscwm/cas_v3.cpp
    src/uscwm/diff_closure.cpp
    src/uscwm/saturation_pool.cpp
    src/uscwm/flat_uast.cpp
    src/uscwm/cfg_dfg.cpp
    src/uscwm/build_topology.cpp
    src/uscwm/change_coupling.cpp
    src/uscwm/clone_engine.cpp
    src/uscwm/community_drift.cpp
    src/uscwm/cache_locality.cpp
    src/uscwm/fusion_hub.cpp
    src/uscwm/online_hnsw_q8.cpp
    src/metrology/cutwire_synth.cpp
    src/metrology/anti_slop_sieve.cpp
    src/cognitive/spec_proof.cpp
    src/control/consensus_skill_compiler.cpp
    src/cognitive/frontier_pimc.cpp
    src/cognitive/frontier_tempering.cpp
    src/cognitive/frontier_ctqw.cpp
    src/cognitive/frontier_plasma.cpp
    src/cognitive/frontier_wilson.cpp
    src/cognitive/frontier_clifford_hdc.cpp
    src/control/shadow_mirror.cpp
    src/control/immune_system.cpp
    src/cognitive/frontier_fisher_cbf.cpp
    src/fleet/universal_ir.cpp
    src/fleet/model_iso.cpp
    src/control/pmu_synth.cpp
    src/control/benchmark_inventor.cpp
    src/cognitive/frontier_sinkhorn_conformal.cpp
    src/cli/certify_v2_cmd.cpp
    src/hw/hw_daemon_client.cpp
    src/cognitive/frontier_tropical_tda.cpp
    src/mesh/mesh_federation.cpp
    src/control/debt_governor.cpp
    src/control/swarm_topology.cpp
    src/core/sovereign_attest.cpp
    src/metrology/certify_v2.cpp
    src/metrology/experiment_validation.cpp
    src/metrology/receipt_v3.cpp
    src/metrology/plan_audit.cpp
    src/control/counterfactual_sim.cpp
    src/core/domain_pack_loader_v2.cpp
    src/control/overnight_mission.cpp
    src/control/pareto_governor.cpp
    src/cognitive/frontier_qile_eqprop.cpp
    src/cognitive/frontier_spectral_codec.cpp
    src/transfer/cleanroom_transfer.cpp
    src/transfer/polyglot_synth.cpp
    src/cognitive/hdc_kernels.cpp
    src/adapter/workspace.cpp
    src/adapter/agent_history.cpp
    src/adapter/agent_db_ingest.cpp
    src/adapter/workspace_index.cpp
    src/kg/rdf_projection.cpp
    src/kg/shacl.cpp
    src/kg/symbol_resolver.cpp
    src/sandbox/landlock_sandbox.cpp
    src/kg/ast_ingestor.cpp
    src/kg/hyper_kg.cpp
    src/kg/refactor_actuator.cpp
    src/kg/tesseract_root.cpp
    src/kg/hpc_mem_io_ingestor.cpp
    src/kg/live_lattice.cpp
    src/kg/transfer_ledger.cpp
    src/kg/macro_graph.cpp
    src/kg/mag_builder.cpp
    src/kg/plan_ingestor.cpp
    src/kg/flow_graph.cpp
    src/kg/lsp_client.cpp
    src/cognitive/gnn_avx2.cpp
    src/cognitive/relation_algebra.cpp
    src/cognitive/multihop_synthesis.cpp
    src/cognitive/discovery.cpp
    src/cognitive/proof_engine.cpp
    src/cognitive/substrate12d.cpp
    src/cognitive/bivector_curvature.cpp
    src/cognitive/hnsw.cpp
    src/cognitive/theory_space.cpp
    src/fortress/fortress_engines.cpp
    src/fortress/airlock.cpp
    src/fortress/instruction_guard.cpp
    src/metrology/eye_engine.cpp
    src/metrology/tost_pmu.cpp
    src/metrology/diff_mutator.cpp
    src/metrology/gan_gsn_ratchets.cpp
    src/metrology/minimax_gan.cpp
    src/metrology/verifier.cpp
    src/fleet/amplifier_levi.cpp
    src/fleet/provider_registry.cpp
    src/fleet/lmstudio_client.cpp
    src/fleet/subq_client.cpp
    src/net_search/webl_avx2.cpp
    src/net_search/net_rails.cpp
    src/net_search/foundry_satellite.cpp
    src/upgrade/self_upgrade.cpp
    src/upgrade/side_chat.cpp
    src/upgrade/dr_drill.cpp
    src/license/license_spinout.cpp
    src/surfaces/harness_abi.cpp
    src/surfaces/mcp_client.cpp
    src/surfaces/cockpit_bridge.cpp
    src/surfaces/event_fabric.cpp
    src/fleet/provider_pool.cpp
    src/control/provider_transport.cpp
    src/fleet/load_profile.cpp
    src/control/speculative.cpp
    src/adapter/memory_query.cpp
    src/control/operator_inbox.cpp
    src/control/lane_ownership.cpp
    src/control/fleet_supervisor.cpp
    src/control/ast_patch_crdt.cpp
    src/control/hermetic_env.cpp
    src/control/env_healer.cpp
    src/control/prefix_cache.cpp
    src/control/model_router.cpp
    src/control/grammar_guard.cpp
    src/control/subagent_ledger.cpp
    src/control/job_scheduler.cpp
    src/control/tool_permissions.cpp
    src/metrology/independent_verify.cpp
    src/control/dispatch_ledger.cpp
    src/control/tokenizer.cpp
    src/cognitive/egraph.cpp
    src/control/worktree_sandbox.cpp
    src/core/auth_sign.cpp
    src/kg/cellular_sheaf.cpp
    src/kg/sparql.cpp
    src/metrology/contract_registry.cpp
    src/control/evi_scheduler.cpp
    src/core/replay_tape.cpp
    src/kg/entropy_ratchet.cpp
    src/control/trajectory_distill.cpp
    src/control/model_building_data_plane.cpp
    src/control/doc_synthesis.cpp
    src/metrology/certify_v1.cpp
    src/metrology/certify_receipts.cpp
    src/metrology/impact_rts.cpp
    src/control/obj_cache.cpp
    src/core/tiered_memory.cpp
    src/fortress/sbom_cve_ac.cpp
    src/cli/p31_surface_cmds.cpp
    src/fortress/secret_scan.cpp
    src/storage/frontier_wal.cpp
    src/cognitive/knowledge_mobilizer.cpp
    src/control/workflow_engine.cpp
    src/cognitive/embedding_bridge.cpp
    src/cognitive/specialist_bridge.cpp
    src/metrology/bridge_certify.cpp
    src/metrology/bridge_judge.cpp
    src/control/llama_bridge.cpp
    src/cognitive/frontier_dm_vne.cpp
    src/cognitive/frontier_sb_qubo.cpp
    src/cognitive/frontier_lorentz_index.cpp
    src/cli/frontier_surface_cmds.cpp
    src/reason/relation_vocab.cpp
    src/reason/perspective_synth.cpp
    src/reason/reasoning_engine.cpp
    src/reason/discovery_engines.cpp
    src/physics_latent/syntergic_field.cpp
    src/control/recursive_engine.cpp
    src/control/long_horizon_ledger.cpp
    src/control/rd_experiment_loop.cpp
    src/cognitive/full_weight_mobilizer.cpp
    src/cognitive/context_turn_os.cpp
    src/control/hybrid_model_router.cpp
    src/cognitive/frontier_superposition.cpp
    src/cognitive/frontier_mi_coupling.cpp
    src/cognitive/frontier_mps_kv_seam.cpp
    src/control/adaptive_intelligence_tuner.cpp
    src/cognitive/dimensionality_geometry.cpp
    src/control/setpoint_registry.cpp
    src/control/controller_arbiter.cpp
    src/cognitive/tensor_train.cpp
    src/cognitive/braid_invariant.cpp
    src/kg/gap_ledger.cpp
    src/kg/concept_miner.cpp
    src/metrology/kill_gate_registry.cpp
    src/metrology/replication_protocol.cpp
    src/cognitive/frontier_plan34_kernels.cpp
    src/control/git_harness_dag.cpp
    src/metrology/link_prediction_eval.cpp
    src/control/failure_disposition.cpp
    src/kg/workspace_eval.cpp
    src/kg/lab_gap_record.cpp
    src/adapter/self_index_parity.cpp
    src/metrology/crossed_variance.cpp
    src/control/conversation_slo.cpp
    src/kg/semantic_edge_eval.cpp
    src/cognitive/frontier_nbts_killline.cpp
    src/cognitive/frontier_sampler_seam.cpp
    src/cognitive/frontier_split_radix_fft.cpp
    src/cognitive/embedding_late_interaction_gate.cpp
    src/cognitive/embedding_retrieval_gate.cpp
    src/cognitive/frontier_p2_active_learning.cpp
    src/cognitive/frontier_p2_active_learning2.cpp
    src/cognitive/frontier_p2_conditional_experts.cpp
    src/cognitive/frontier_p2_conditional_experts2.cpp
    src/cognitive/frontier_p2_continual_learning.cpp
    src/cognitive/frontier_p2_continual_learning2.cpp
    src/cognitive/frontier_p2_continual_learning3.cpp
    src/cognitive/frontier_p2_formal_reasoning.cpp
    src/cognitive/frontier_p2_formal_reasoning_v2.cpp
    src/cognitive/frontier_p2_math_quant.cpp
    src/cognitive/frontier_p2_physics_control.cpp
    src/cognitive/frontier_p2_physics_control2.cpp
    src/cognitive/frontier_p2_physics_control3.cpp
    src/cognitive/frontier_p2_weight_transfer.cpp
    src/cognitive/frontier_p2m2_math_quant.cpp
    src/cognitive/frontier_p2m3_cache.cpp
    src/cognitive/frontier_p2m3_quant.cpp
    src/cognitive/frontier_p2m3_watch.cpp
    src/cognitive/frontier_p2m4_cache.cpp
    src/cognitive/frontier_p2m4_watch.cpp
    src/cognitive/frontier_p2m5_cache.cpp
    src/cognitive/frontier_p2m5_watch.cpp
    src/cognitive/frontier_plan34_extra_kernels.cpp
    src/cognitive/frontier_ternary.cpp
    src/cognitive/plan44_canary_canonicalization.cpp
    src/control/plan12_control_primitives.cpp
    src/control/plan18_ambiguity_metrics.cpp
    src/control/plan41_autonomous_rd.cpp
    src/control/speculative_live.cpp
    src/control/speculative_nextgen.cpp
    src/control/code_reply_verifier.cpp
)

add_library(cyber_harness SHARED ${CYBER_LIB_SOURCES})
target_include_directories(cyber_harness PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Exact parity with the Makefile LDFLAGS:
#   -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz
# The Makefile links these into every binary, so every executable and test
# target here gets the same list (order preserved: static archives first).
set(CYBER_LDLIBS dl pthread ssl crypto sqlite3 z3 z)
target_link_libraries(cyber_harness PRIVATE ${CYBER_LDLIBS})

add_executable(cyberd src/surfaces/cyberd.cpp)
target_link_libraries(cyberd PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(cyber src/surfaces/cyber_cli.cpp)
target_link_libraries(cyber PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(cyber-mcp src/surfaces/cyber_mcp.cpp)
target_link_libraries(cyber-mcp PRIVATE cyber_harness ${CYBER_LDLIBS})

# Plan 05 P05-INPROC-LIBLLAMA: optional link-time in-process libllama for the
# shipped `cyber` CLI, mirroring the Makefile. Auto-detect the sibling
# cyber-llama build unless CYBER_LLAMA_LINK is 0/off; when absent no flag is
# added and the runtime DlLlamaApi falls back to dlopen. --no-as-needed keeps
# DT_NEEDED libllama.so real because the bridge resolves it via dlsym.
set(CYBER_LLAMA_LINK "auto" CACHE STRING "Link cyber against libllama if found (auto/1/0)")
set(CYBER_LLAMA_LIB_DIR "$ENV{HOME}/Documents/Github/cyber-llama/build/bin"
    CACHE PATH "Directory containing libllama.so for in-process linkage")
set(CYBER_LLAMA_LIB_NAME "")
if(NOT CYBER_LLAMA_LINK MATCHES "^(0|off|OFF|no|NO|false|FALSE)$")
    if(EXISTS "${CYBER_LLAMA_LIB_DIR}/libllama.so")
        set(CYBER_LLAMA_LIB_NAME "libllama.so")
    elseif(EXISTS "${CYBER_LLAMA_LIB_DIR}/libllama.so.0")
        set(CYBER_LLAMA_LIB_NAME "libllama.so.0")
    endif()
endif()
if(CYBER_LLAMA_LIB_NAME)
    target_link_libraries(cyber PRIVATE
        "-Wl,--no-as-needed"
        "-L${CYBER_LLAMA_LIB_DIR}"
        "-l:${CYBER_LLAMA_LIB_NAME}"
        "-Wl,--as-needed"
    )
    target_link_options(cyber PRIVATE "-Wl,-rpath,${CYBER_LLAMA_LIB_DIR}")
endif()

# Keep the SQLite durability pin on the production targets (and the shared
# library, which dlopen()s libsqlite3.so.0) without leaking it into tests.
if(CYBER_SQLITE_RPATH_DIR)
    foreach(_sqlite_target cyber_harness cyberd cyber cyber-mcp)
        target_link_options(${_sqlite_target} PRIVATE
            "-Wl,-rpath,${CYBER_SQLITE_RPATH_DIR}")
    endforeach()
endif()

# U19 zero-alloc proofs need the cyberui widget library and its public
# headers. gui/cyberui is a separate C++/X11 project with its own Makefile; the
# harness Makefile builds it with `$(MAKE) -C gui/cyberui` and links the archive
# only into test_zero_alloc_hotpaths, so do exactly that here.
set(CYBERUI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/gui/cyberui)
set(CYBERUI_LIB ${CYBERUI_DIR}/build/libcyberui.a)
find_program(CYBERUI_MAKE NAMES make gmake REQUIRED)
file(GLOB_RECURSE CYBERUI_SOURCES CONFIGURE_DEPENDS ${CYBERUI_DIR}/src/*.cpp)
add_custom_command(
    OUTPUT ${CYBERUI_LIB}
    COMMAND ${CYBERUI_MAKE} -C ${CYBERUI_DIR}
    DEPENDS ${CYBERUI_SOURCES}
    COMMENT "Building libcyberui.a for the U19 zero-alloc proofs"
    VERBATIM
)
add_custom_target(cyberui_archive DEPENDS ${CYBERUI_LIB})

enable_testing()
# Exact parity with Makefile TEST_BINS (every tests/<name>.cpp exists).
# R381 F14: ctest receives the pinned SQLite directory through the process
# environment instead of an absolute RUNPATH baked into every test binary.
set(_cyber_test_env "")
if(CYBER_SQLITE_RPATH_DIR)
    set(_cyber_test_env "LD_LIBRARY_PATH=${CYBER_SQLITE_RPATH_DIR}")
    if(DEFINED ENV{LD_LIBRARY_PATH} AND NOT "$ENV{LD_LIBRARY_PATH}" STREQUAL "")
        string(APPEND _cyber_test_env ":$ENV{LD_LIBRARY_PATH}")
    endif()
endif()

foreach(t
    test_governor
    test_egraph_and_modellab
    test_trajectory_distill
    test_doc_synthesis
    test_impact_rts
    test_obj_cache
    test_cellular_sheaf
    test_mcp_and_chat
    test_spmc_fabric
    test_amplifier_prm
    test_ingest_streaming
    test_ingest_adapters
    test_bounded_containers
    test_temporal_e2e
    test_cli_memory_rdf
    test_research_sheaf_wiring
    test_session_bus_e2e
    test_goal_hygiene
    test_workspace_lsp
    test_fortress_hostile_corpus
    test_blast_radius
    test_sparql
    test_sparql_equivalence
    test_parity_graveyard
    test_storage_adapter
    test_control_sandbox
    test_kg_cognitive
    test_fortress_metrology_fleet
    test_fortress_rights
    test_net_upgrade_spinout
    test_lmstudio_e2e
    test_subq_client
    test_autonomous_pipeline
    test_target_oracle
    test_cyberd_offline_synth
    test_runtime_daemon
    test_live_kg_cognitive
    test_assurance_ratchets
    test_tesseract_axioms
    test_hpc_bivector_kg
    test_substrate12d
    test_transfer_ledger
    test_minimax_gan
    test_e2e_integration
    test_truthfulness
    test_hardware
    test_resources
    test_statistics
    test_conversation
    test_belief_state
    test_rdf
    test_shacl
    test_capability
    test_workspace
    test_workspace_index
    test_agent_history
    test_mcp_client
    test_symbol_resolver
    test_discovery
    test_meta_orchestrator
    test_model_escalation
    test_model_portfolio
    test_fog_context
    test_bridge_elicitation
    test_physics
    test_model_lab
    test_macro_graph
    test_mag_builder
    test_plan_ingestor
    test_flow_graph
    test_core
    test_architecture_plan
    test_proof_engine
    test_tesseract_projection
    test_phase_scheduler
    test_pipeline_templates
    test_model_learning
    test_causality
    test_causal_bisect
    test_pmu_feedback
    test_cognitive_core
    test_model_iso_profile
    test_adaptive_granularity
    test_model_fingerprint
    test_anti_amnesia
    test_p31_cmbei_isomorphism
    test_frontier_arena
    test_frontier_floquet
    test_frontier_hopf
    test_prop_fuzz_oracle
    test_uscwm_store
    test_anti_slop_sieve
    test_flat_uast
    test_clone_coupling
    test_community_cache_fusion
    test_spec_proof_tla
    test_skill_compiler
    test_frontier_pimc
    test_frontier_tempering
    test_frontier_planner
    test_sheaf_efe_forager
    test_homeostatic_governor
    test_plan35_ev_drills
    test_experiment_receipt
    test_experiment_validation
    test_receipt_v3
    test_energy_verifier
    test_frontier_ctqw
    test_frontier_plasma_wilson
    test_frontier_clifford_hdc
    test_shadow_immune
    test_frontier_fisher_cbf
    test_universal_ir
    test_frontier_tropical_tda
    test_mesh_federation
    test_debt_swarm
    test_sovereign_attest
    test_certify_v2_runner
    test_plan_audit
    test_counterfactual_sim
    test_domain_packs_12
    test_overnight_mission
    test_pareto_governor
    test_workspace_index_dotdir
    test_pmu_synth_benchmark_inventor
    test_frontier_sinkhorn_conformal
    test_hw_daemon_client
    test_p31_frontier_all
    test_p31_e2e_v2_release
    test_domain_packs_per_pack
    test_approval_exactly_once
    test_auth_store_alias
    test_model_iso
    test_ast_crdt_workflow
    test_workspace_6lang
    test_dynamic_context_wiring
    test_uscwm_9planes
    test_provider_capabilities
    test_oracle_signature_expansion
    test_frontier_qile_codec
    test_cleanroom_polyglot
    test_hdc_kernels
    test_merkle_ledger
    test_proof_dimensionality
    test_platform
    test_project_context
    test_prompt_ideation
    test_instruction_guard
    test_lsp_client
    test_chunk_store
    test_science
    test_safe_fs
    test_workflow
    test_plan_gaps
    test_bottleneck
    test_capability_adoption
    test_context_epoch
    test_corpus_seeds
    test_hnsw
    test_metrology_calibration
    test_model_tuning
    test_net_search
    test_project_onboard
    test_rd_campaign
    test_research_brief
    test_self_ideation
    test_self_upgrade
    test_taste
    test_tournament
    test_upfront_corpus
    test_accounting
    test_agent_db_ingest
    test_bootstrap
    test_cockpit_bridge
    test_context_manager
    test_dev_mode
    test_freedom
    test_patch_engine
    test_clause_repair
    test_verifier
    test_legacy_fold
    test_retry_policy
    test_research_workflow
    test_session_bus
    test_session_dag
    test_seal_policy
    test_seal_repair
    test_self_model
    test_engineering_pool
    test_auth_store
    test_ideation_proposer
    test_json_lite
    test_research_phase
    test_seal_metrics
    test_plan_seal
    test_approval
    test_task_sources
    test_decompose
    test_web_research
    test_tunables
    test_plan_router
    test_engineering_design
    test_native_gaps
    test_protobuf_lite
    test_temporal
    test_provider_registry
    test_theory_space
    test_universal_memory
    test_provider_pool
    test_provider_transport
    test_load_profile
    test_speculative
    test_memory_query
    test_operator_inbox
    test_lane_ownership
    test_fleet_supervisor
    test_ast_patch_crdt_32lanes
    test_hermetic_env
    test_prefix_cache
    test_model_router
    test_grammar_guard
    test_subagent_ledger
    test_job_scheduler
    test_tool_permissions
    test_independent_verify
    test_tokenizer
    test_dispatch_ledger
    bench_tost
    crc32c_bench
    test_r19_elf_gate
    test_concurrency_litmus
    test_abi_schema_evolution
    test_zero_alloc_hotpaths
    test_certify_v1
    test_certify_receipts
    test_changeset_verify
    test_multi_project_portfolio
    test_degradation_ladder
    test_verifier_calibration
    test_seeded_mutation_recall
    test_auth_sign
    test_entropy_ratchet
    test_replay_tape
    test_worktree_sandbox
    test_linear_work
    test_architecture_ledger_bridge
    test_contract_registry_p31
    test_hnsw_recall
    test_sbom_cve_ac
    test_sealing_e2e
    test_cutwire_synth
    test_cyberui_rt
    test_amplifier_levi
    test_ast_ingestor
    test_benchmark_inventor
    test_bivector_curvature
    test_cleanroom_transfer
    test_cli_chat_context
    test_cli_help_no_side_effects
    test_config_integrity
    test_cpn_fsm
    test_cyber_cli
    test_debt_governor
    test_diff_mutator
    test_domain_pack_loader
    test_dual_supervisor
    test_env_healer
    test_evi_scheduler
    test_eye_engine
    test_fortress_engines
    test_fuzz_factory
    test_gnn
    test_harness_abi
    test_hpc_mem_io
    test_hyper_kg
    test_immune_system
    test_landlock_sandbox
    test_leases_commit
    test_license_spinout
    test_lifecycle_replay
    test_lmstudio_client
    test_migrations
    test_multihop
    test_pcsr_graph
    test_prefix_cache_eviction
    test_project_adapter
    test_project_context_adapter
    test_provider_pool_batch
    test_refactor_actuator
    test_relation_algebra
    test_secret_scan
    test_shadow_canary
    test_swarm_topology
    test_tesseract_root
    test_tiered_memory
    test_tost_pmu
    test_wal_engine
    test_frontier_wal
    test_knowledge_mobilizer
    test_workflow_engine
    test_embedding_bridge
    test_bridge_certify
    test_llama_bridge
    test_plan05_closure
    test_frontier_dm_vne
    test_frontier_sb_qubo
    test_frontier_physics_diff
    test_frontier_math_ingests
    test_reason_vocab_persp
    test_reasoning_engine
    test_discovery_engines
    test_syntergic_field
    test_recursive_engine
    test_long_horizon_ledger
    test_rd_experiment_loop
    test_full_weight_mobilizer
    test_context_turn_os
    test_hybrid_model_router
    test_frontier_superposition
    test_frontier_mi_coupling
    test_frontier_mps_kv_seam
    test_adaptive_intelligence_tuner
    test_dimensionality_geometry
    test_setpoint_registry
    test_controller_arbiter
    test_lyapunov_eprocess
    test_cutwire_plan_coverage
    test_frontier_lorentz_index
    test_tensor_train
    test_braid_invariant
    test_chat_bars
    test_workspace_secrets
    test_geometry_cli_wiring
    test_hugepage_experiment
    test_gap_ledger
    test_concept_miner
    test_kill_gate_exec
    test_kill_gate_register
    test_replication_protocol
    test_wiring_conformance
    test_plan40_manifest
    test_plan08_net_search
    test_plan37_mathlab
    test_plan37_mathlab_closure
    test_abi_version_negotiation
    test_plan47_geometry_live
    test_plan34_kernels
    test_plan13_sdm_hopfield_controls
    test_plan13_base60
    test_plan13_hdc_capacity
    test_plan13_rmt_tripwire
    test_plan44_frontier_wiring
    test_plan31_cmbei_judge
    test_concept_miner_wiring
    test_plan39_wal_dag
    test_link_prediction_eval
    test_dr_drill
    test_plan34_arena
    test_plan39_bridge_wiring
    test_plan02_failure_disposition
    test_plan02_admission_frontier
    test_workspace_eval
    test_plan26_lab_integrity
    test_wave12_cutwire_registry
    test_crossed_variance
    test_plan12_control_loop
    test_conversation_slo
    test_plan29_cutwires
    test_plan38_receipt_ladder
    test_semantic_edge_eval
    test_plan22_cutwires
    test_plan08_pack_sandbox
    test_storage_migrations
    test_plan17_rdf_shacl_wiring
    test_receipt_v3_store
    test_plan25_assumption_ledger
    test_plan25_ledger_wiring
    test_semantic_edge_wiring
    test_model_building_data_plane
    test_plan38_validate_cli
    test_export_rights_guard
    test_frontier_p2_active_learning
    test_frontier_p2_active_learning2
    test_frontier_p2_conditional_experts
    test_frontier_p2_conditional_experts2
    test_frontier_p2_continual_learning
    test_frontier_p2_continual_learning2
    test_frontier_p2_continual_learning3
    test_frontier_p2_formal_reasoning
    test_frontier_p2_formal_reasoning_v2
    test_frontier_p2_math_quant
    test_frontier_p2_physics_control
    test_frontier_p2_physics_control2
    test_frontier_p2_physics_control3
    test_frontier_p2_weight_transfer
    test_frontier_p2m2_math_quant
    test_frontier_p2m3_math_quant
    test_frontier_p2m4_math_quant
    test_frontier_p2m5_math_quant
    test_frontier_ternary
    test_homeostatic_router_seam
    test_plan12_control_primitives
    test_plan13_llc_pmu
    test_plan13_rmt_ood
    test_plan13_scalar_twin
    test_plan17_owl_rl_ontology
    test_plan18_ambiguity_metrics
    test_plan23_federation_tls
    test_plan34_extra_kernels
    test_plan35_high_kp_mechanism
    test_plan41_autonomous_rd
    test_plan44_canary_canonicalization
    test_speculative_live
    test_speculative_nextgen
    test_code_reply_verifier
)
    add_executable(${t} tests/${t}.cpp)
    target_link_libraries(${t} PRIVATE cyber_harness ${CYBER_LDLIBS})
    if("${t}" STREQUAL "test_zero_alloc_hotpaths" OR "${t}" STREQUAL "test_cyberui_rt")
        target_include_directories(${t} PRIVATE ${CYBERUI_DIR}/include)
        target_link_libraries(${t} PRIVATE ${CYBERUI_LIB})
        add_dependencies(${t} cyberui_archive)
    endif()
    # These two spawn the shipped `cyber` CLI, which tests/harness_bin.hpp
    # resolves as a sibling of the test executable (the build-tree root).
    if("${t}" STREQUAL "test_cyber_cli" OR "${t}" STREQUAL "test_cli_help_no_side_effects")
        add_dependencies(${t} cyber)
    endif()
    # bench_tost is a timing workload that refuses to run without an explicit
    # symbol (exit 2), so the test registration passes the crc32c workload.
    if("${t}" STREQUAL "bench_tost")
        add_test(NAME ${t} COMMAND ${t} --bench crc32c_scalar --iters 8)
    else()
        add_test(NAME ${t} COMMAND ${t})
    endif()
    # Parity with `make test`, which runs every binary from the repository
    # root: tests resolve repo-relative fixtures through
    # test_support::harness_root(), which walks up from the cwd looking for
    # CMakeLists.txt + include/cyber.  ctest's default cwd is the build tree,
    # so pin it to the source root instead.
    # rc=3 is the harness's typed-absence (NODATA) convention.  `make test-all`
    # classifies it as nodata, not failure, so ctest should report it as
    # skipped rather than failed.
    set_tests_properties(${t} PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        SKIP_RETURN_CODE 3)
    if(_cyber_test_env)
        set_tests_properties(${t} PROPERTIES ENVIRONMENT "${_cyber_test_env}")
    endif()
endforeach()

# Parity with `make test-all`: run every registered test without stopping at
# the first failure, then summarise.  ctest keeps going after failures by
# default and honours SKIP_RETURN_CODE above for NODATA.
add_custom_target(test_all
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    USES_TERMINAL
    COMMENT "Running every registered test (parity with make test-all)")

# Opt-in ThreadSanitizer stress for the LM Studio residency registry and dwell
# state.  Off by default so normal builds never pay the sanitizer cost:
#   cmake -S . -B build/tsan -DCYBER_TSAN_HARNESS=ON && cmake --build build/tsan
option(CYBER_TSAN_HARNESS "Build the LM Studio residency TSan stress harness" OFF)
if(CYBER_TSAN_HARNESS)
    add_executable(test_lmstudio_tsan tests/test_lmstudio_tsan.cpp)
    target_link_libraries(test_lmstudio_tsan PRIVATE cyber_harness ${CYBER_LDLIBS})
    target_compile_options(test_lmstudio_tsan PRIVATE
        -fsanitize=thread -O1 -g -fno-omit-frame-pointer)
    target_link_options(test_lmstudio_tsan PRIVATE -fsanitize=thread)
    add_test(NAME test_lmstudio_tsan COMMAND test_lmstudio_tsan)
endif()

add_executable(fuzz_harness fuzz/fuzz_harness.cpp)
target_link_libraries(fuzz_harness PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(bench_roofline benchmarks/bench_roofline.cpp)
target_link_libraries(bench_roofline PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(eval_v2_runner benchmarks/eval_v2/eval_v2_runner.cpp)
target_link_libraries(eval_v2_runner PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(live_local_bench benchmarks/eval_v2/live_local_bench.cpp)
target_link_libraries(live_local_bench PRIVATE cyber_harness ${CYBER_LDLIBS})

add_executable(long_horizon_bench benchmarks/eval_v2/long_horizon_bench.cpp)
target_link_libraries(long_horizon_bench PRIVATE cyber_harness ${CYBER_LDLIBS})

add_library(rt_audit_preload SHARED tests/rt_audit_preload.c)
set_target_properties(rt_audit_preload PROPERTIES OUTPUT_NAME rt_audit_preload PREFIX "lib")
target_link_libraries(rt_audit_preload PRIVATE dl pthread)

# `make test` runs test_cyberui_rt as
#   LD_PRELOAD=$(BUILD_DIR)/librt_audit_preload.so $(BUILD_DIR)/test_cyberui_rt
# so replicate the preload from this build tree (not a stale ./build one).
add_dependencies(test_cyberui_rt rt_audit_preload)
set_tests_properties(test_cyberui_rt PROPERTIES
    ENVIRONMENT "LD_PRELOAD=$<TARGET_FILE:rt_audit_preload>")
