CXX      := g++

# U16 hermetic reproducible builds: absolute source paths collapse to '.', the
# object-code pseudo-random seed is fixed, __DATE__/__TIME__ become hard errors
# and the linker emits no build-id. SOURCE_DATE_EPOCH pins any remaining
# timestamp source, so two clean builds of one commit are bit-for-bit equal.
U16_CXXFLAGS := -ffile-prefix-map=$(CURDIR)=. -frandom-seed=cyber-harness -Werror=date-time
U16_LDFLAGS  := -Wl,--build-id=none
export SOURCE_DATE_EPOCH := 0

# SQLite >= 3.51.3 is the durability pin (Plan 03 REQ-07). On a Homebrew host
# the pinned library lives under HOMEBREW_PREFIX/opt/sqlite while the system
# libsqlite3.so.0 is older. Embed that directory in RPATH/RUNPATH so binaries
# resolve the pinned library without requiring a global LD_LIBRARY_PATH, which
# would leak into child processes (notably dotnet vstest testhosts).
SQLITE_LIB_DIR := $(shell \
  if [ -n "$$HOMEBREW_PREFIX" ] && [ -f "$$HOMEBREW_PREFIX/opt/sqlite/lib/libsqlite3.so" ]; then \
    echo "$$HOMEBREW_PREFIX/opt/sqlite/lib"; \
  elif command -v brew >/dev/null 2>&1; then \
    p=$$(brew --prefix sqlite 2>/dev/null); \
    if [ -n "$$p" ] && [ -f "$$p/lib/libsqlite3.so" ]; then echo "$$p/lib"; fi; \
  fi)
SQLITE_RPATH := $(shell if [ -n "$(SQLITE_LIB_DIR)" ]; then echo "-Wl,-rpath,$(SQLITE_LIB_DIR)"; fi)

# Dependency generation is scoped to rules that compile into $(BUILD_DIR).
# Keeping -MMD in the shared CXXFLAGS leaked .d sidecars into the working
# directory for ad-hoc `g++ $(CXXFLAGS) -fsyntax-only <file>` checks: with no
# -o/-MF, GCC names the depfile after the source (a-<stem>.d for
# -fsyntax-only).  Rules that do compile add $(DEPFLAGS) plus an explicit -MF.
DEPFLAGS := -MMD -MP
CXXFLAGS := -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -fPIC -Iinclude $(U16_CXXFLAGS)
LDFLAGS  := -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz $(SQLITE_RPATH) $(U16_LDFLAGS)

# R381 F14 / R54 M-5: test binaries are linked WITHOUT the absolute Homebrew
# SQLite RUNPATH so the build tree stays host-independent.  The pinned library
# directory is injected into the test process environment at run time instead,
# which keeps the Plan 03 REQ-07 durability pin when the suite runs here while
# never baking a machine-specific path into a test binary.
TEST_LDFLAGS    := $(filter-out $(SQLITE_RPATH),$(LDFLAGS))
TEST_SQLITE_ENV := $(if $(SQLITE_LIB_DIR),LD_LIBRARY_PATH="$(SQLITE_LIB_DIR)$${LD_LIBRARY_PATH:+:$$LD_LIBRARY_PATH}",)

# Plan 05 P05-INPROC-LIBLLAMA: optional link-time in-process libllama for the
# shipped `cyber` CLI. Auto-detects the sibling cyber-llama build when present
# and links with --no-as-needed (so DT_NEEDED libllama.so is real, not dropped)
# plus an RPATH to its directory. When the sibling library is absent (or
# CYBER_LLAMA_LINK=0), no flag is added and the build stays dlopen-only; the
# runtime DlLlamaApi falls back to dlopen automatically when not linked.
# Overrides: CYBER_LLAMA_LINK=auto|0|1, CYBER_LLAMA_LIB_DIR=<dir>.
CYBER_LLAMA_LINK ?= auto
CYBER_LLAMA_LIB_DIR ?= $(HOME)/Documents/Github/cyber-llama/build/bin
CYBER_LLAMA_LIB_NAME := $(shell \
  if [ -f "$(CYBER_LLAMA_LIB_DIR)/libllama.so" ]; then echo libllama.so; \
  elif [ -f "$(CYBER_LLAMA_LIB_DIR)/libllama.so.0" ]; then echo libllama.so.0; fi)
CYBER_LLAMA_LINK_DISABLED := $(filter 0 off no false OFF NO FALSE,$(CYBER_LLAMA_LINK))
ifeq ($(CYBER_LLAMA_LINK_DISABLED),)
ifneq ($(CYBER_LLAMA_LIB_NAME),)
CYBER_LLAMA_LINK_ENABLED := 1
CYBER_LLAMA_LINK_LDFLAGS := -Wl,--no-as-needed -L$(CYBER_LLAMA_LIB_DIR) -l:$(CYBER_LLAMA_LIB_NAME) -Wl,--as-needed -Wl,-rpath,$(CYBER_LLAMA_LIB_DIR)
else
CYBER_LLAMA_LINK_ENABLED := 0
CYBER_LLAMA_LINK_LDFLAGS :=
endif
else
CYBER_LLAMA_LINK_ENABLED := 0
CYBER_LLAMA_LINK_LDFLAGS :=
endif

BUILD_DIR := build
ASAN_BUILD_DIR := build/asan
TSAN_BUILD_DIR := build/tsan
# The sanitizer lanes keep -Werror, except for maybe-uninitialized: GCC 13 at
# -O1 with ASan/UBSan reports a false positive in libstdc++'s <regex> internals
# (std_function.h via regex_automaton.h). The warning still prints; it just does
# not fail the build.
ASAN_CXXFLAGS  := -std=c++23 -O1 -g -fno-fast-math -ffp-contract=off \
                  -fsanitize=address,undefined -fno-omit-frame-pointer \
                  -Wall -Wextra -Werror -Wno-error=maybe-uninitialized \
                  -fPIC -Iinclude $(U16_CXXFLAGS)
ASAN_LDFLAGS   := -fsanitize=address,undefined -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz $(SQLITE_RPATH) $(U16_LDFLAGS)
# U15: ThreadSanitizer lane for the lock-order / data-race gate.
TSAN_CXXFLAGS  := -std=c++23 -O1 -g -fno-fast-math -ffp-contract=off \
                  -fsanitize=thread -fno-omit-frame-pointer \
                  -Wall -Wextra -Werror -Wno-error=maybe-uninitialized \
                  -fPIC -Iinclude $(U16_CXXFLAGS)
TSAN_LDFLAGS   := -fsanitize=thread -ldl -lpthread -lssl -lcrypto -lsqlite3 -lz3 -lz $(SQLITE_RPATH) $(U16_LDFLAGS)

LIB_SRCS := \
	src/core/core.cpp \
	src/core/capability.cpp \
	src/core/wiring_conformance.cpp \
	src/core/hardware.cpp \
	src/core/resources.cpp \
	src/core/platform.cpp \
	src/core/domain_pack_loader.cpp \
	src/core/temporal.cpp \
	src/core/safe_fs.cpp \
	src/storage/wal_engine.cpp \
	src/storage/pcsr_graph.cpp \
	src/storage/chunk_store.cpp \
	src/adapter/project_adapter.cpp \
	src/control/cpn_fsm.cpp \
	src/control/admission.cpp \
	src/control/governor.cpp \
	src/control/plan12_control_primitives.cpp \
	src/control/lifecycle_replay.cpp \
	src/control/leases_commit.cpp \
	src/control/dual_supervisor.cpp \
	src/control/autonomous_pipeline.cpp \
	src/control/target_oracle.cpp \
	src/control/conversation.cpp \
	src/control/belief_state.cpp \
	src/control/bridge_elicitation.cpp \
	src/control/energy_verifier.cpp \
	src/control/experiment_receipt.cpp \
	src/control/homeostatic_governor.cpp \
	src/control/sheaf_efe_forager.cpp \
	src/control/meta_orchestrator.cpp \
	src/control/model_escalation.cpp \
	src/fleet/model_portfolio.cpp \
	src/control/fog_context.cpp \
	src/control/architecture_plan.cpp \
	src/control/phase_scheduler.cpp \
	src/control/pipeline_templates.cpp \
	src/control/model_learning.cpp \
	src/control/prompt_ideation.cpp \
	src/control/workflow.cpp \
	src/control/plan_gaps.cpp \
	src/control/rd_campaign.cpp \
	src/control/research_brief.cpp \
	src/control/corpus_seeds.cpp \
	src/control/self_ideation.cpp \
	src/control/capability_adoption.cpp \
	src/control/bottleneck.cpp \
	src/control/context_epoch.cpp \
	src/control/model_tuning.cpp \
	src/control/project_context.cpp \
	src/control/taste.cpp \
	src/control/tournament.cpp \
	src/control/upfront_corpus.cpp \
	src/control/accounting.cpp \
	src/control/bootstrap.cpp \
	src/control/context_manager.cpp \
	src/control/dev_mode.cpp \
	src/control/freedom.cpp \
	src/control/patch_engine.cpp \
	src/control/clause_repair.cpp \
	src/control/legacy_fold.cpp \
	src/control/retry_policy.cpp \
	src/control/research_workflow.cpp \
	src/control/session_bus.cpp \
	src/control/session_dag.cpp \
	src/control/seal_policy.cpp \
	src/control/seal_repair.cpp \
	src/control/self_model.cpp \
	src/control/engineering_pool.cpp \
	src/control/auth_store.cpp \
	src/control/ideation_proposer.cpp \
	src/control/json_lite.cpp \
	src/control/research_phase.cpp \
	src/control/seal_metrics.cpp \
	src/control/plan_seal.cpp \
	src/control/approval.cpp \
	src/control/task_sources.cpp \
	src/control/decompose.cpp \
	src/control/tunables.cpp \
	src/net_search/web_research.cpp \
	src/control/plan_router.cpp \
	src/control/engineering_design.cpp \
	src/control/native_gaps.cpp \
	src/control/protobuf_lite.cpp \
	src/control/universal_memory.cpp \
	src/cognitive/physics.cpp \
	src/cognitive/science.cpp \
	src/cognitive/model_lab.cpp \
	src/cognitive/causality.cpp \
	src/cognitive/causal_bisect.cpp \
	src/hw/pmu_feedback.cpp \
	src/control/cognitive_core.cpp \
	src/fleet/model_iso_profile.cpp \
	src/control/adaptive_granularity.cpp \
	src/fleet/model_fingerprint.cpp \
	src/control/anti_amnesia.cpp \
	src/metrology/iso_benchmark.cpp \
	src/cognitive/frontier_arena.cpp \
	src/cognitive/frontier_planner.cpp \
	src/cognitive/frontier_floquet.cpp \
	src/cognitive/frontier_hopf.cpp \
	src/metrology/prop_fuzz_oracle.cpp \
	src/metrology/fuzz_factory.cpp \
	src/uscwm/uscwm_store.cpp \
	src/uscwm/cas_v3.cpp \
	src/uscwm/diff_closure.cpp \
	src/uscwm/saturation_pool.cpp \
	src/uscwm/flat_uast.cpp \
	src/uscwm/cfg_dfg.cpp \
	src/uscwm/build_topology.cpp \
	src/uscwm/change_coupling.cpp \
	src/uscwm/clone_engine.cpp \
	src/uscwm/community_drift.cpp \
	src/uscwm/cache_locality.cpp \
	src/uscwm/fusion_hub.cpp \
	src/uscwm/online_hnsw_q8.cpp \
	src/metrology/cutwire_synth.cpp \
	src/metrology/anti_slop_sieve.cpp \
	src/cognitive/spec_proof.cpp \
	src/control/consensus_skill_compiler.cpp \
	src/cognitive/frontier_pimc.cpp \
	src/cognitive/frontier_tempering.cpp \
	src/cognitive/frontier_ctqw.cpp \
	src/cognitive/frontier_plasma.cpp \
	src/cognitive/frontier_wilson.cpp \
	src/cognitive/frontier_clifford_hdc.cpp \
	src/control/shadow_mirror.cpp \
	src/control/immune_system.cpp \
	src/cognitive/frontier_fisher_cbf.cpp \
	src/fleet/universal_ir.cpp \
	src/fleet/model_iso.cpp \
	src/control/pmu_synth.cpp \
	src/control/benchmark_inventor.cpp \
	src/cognitive/frontier_sinkhorn_conformal.cpp \
	src/cli/certify_v2_cmd.cpp \
	src/hw/hw_daemon_client.cpp \
	src/cognitive/frontier_tropical_tda.cpp \
	src/mesh/mesh_federation.cpp \
	src/control/debt_governor.cpp \
	src/control/swarm_topology.cpp \
	src/core/sovereign_attest.cpp \
	src/metrology/certify_v2.cpp \
	src/metrology/experiment_validation.cpp \
	src/metrology/receipt_v3.cpp \
	src/metrology/plan_audit.cpp \
	src/control/counterfactual_sim.cpp \
	src/core/domain_pack_loader_v2.cpp \
	src/control/overnight_mission.cpp \
	src/control/pareto_governor.cpp \
	src/cognitive/frontier_qile_eqprop.cpp \
	src/cognitive/frontier_spectral_codec.cpp \
	src/transfer/cleanroom_transfer.cpp \
	src/transfer/polyglot_synth.cpp \
	src/cognitive/hdc_kernels.cpp \
	src/adapter/workspace.cpp \
	src/adapter/agent_history.cpp \
	src/adapter/agent_db_ingest.cpp \
	src/adapter/workspace_index.cpp \
	src/kg/rdf_projection.cpp \
	src/kg/shacl.cpp \
	src/kg/symbol_resolver.cpp \
	src/sandbox/landlock_sandbox.cpp \
	src/kg/ast_ingestor.cpp \
	src/kg/hyper_kg.cpp \
	src/kg/refactor_actuator.cpp \
	src/kg/tesseract_root.cpp \
	src/kg/hpc_mem_io_ingestor.cpp \
	src/kg/live_lattice.cpp \
	src/kg/transfer_ledger.cpp \
	src/kg/macro_graph.cpp \
	src/kg/mag_builder.cpp \
	src/kg/plan_ingestor.cpp \
	src/kg/flow_graph.cpp \
	src/kg/lsp_client.cpp \
	src/cognitive/gnn_avx2.cpp \
	src/cognitive/relation_algebra.cpp \
	src/cognitive/multihop_synthesis.cpp \
	src/cognitive/discovery.cpp \
	src/cognitive/proof_engine.cpp \
	src/cognitive/substrate12d.cpp \
	src/cognitive/bivector_curvature.cpp \
	src/cognitive/hnsw.cpp \
	src/cognitive/theory_space.cpp \
	src/fortress/fortress_engines.cpp \
	src/fortress/airlock.cpp \
	src/fortress/instruction_guard.cpp \
	src/metrology/eye_engine.cpp \
	src/metrology/tost_pmu.cpp \
	src/metrology/diff_mutator.cpp \
	src/metrology/gan_gsn_ratchets.cpp \
	src/metrology/minimax_gan.cpp \
	src/metrology/verifier.cpp \
	src/fleet/amplifier_levi.cpp \
	src/fleet/provider_registry.cpp \
	src/fleet/lmstudio_client.cpp \
	src/fleet/subq_client.cpp \
	src/net_search/webl_avx2.cpp \
	src/net_search/net_rails.cpp \
	src/net_search/foundry_satellite.cpp \
	src/upgrade/self_upgrade.cpp \
	src/upgrade/side_chat.cpp \
	src/upgrade/dr_drill.cpp \
	src/license/license_spinout.cpp \
	src/surfaces/harness_abi.cpp \
	src/surfaces/mcp_client.cpp \
	src/surfaces/cockpit_bridge.cpp \
	src/surfaces/event_fabric.cpp \
	src/fleet/provider_pool.cpp \
	src/control/provider_transport.cpp \
	src/fleet/load_profile.cpp \
	src/control/speculative.cpp \
	src/adapter/memory_query.cpp \
	src/control/operator_inbox.cpp \
	src/control/lane_ownership.cpp \
	src/control/fleet_supervisor.cpp \
	src/control/ast_patch_crdt.cpp \
	src/control/hermetic_env.cpp \
	src/control/env_healer.cpp \
	src/control/prefix_cache.cpp \
	src/control/model_router.cpp \
	src/control/grammar_guard.cpp \
	src/control/subagent_ledger.cpp \
	src/control/job_scheduler.cpp \
	src/control/tool_permissions.cpp \
	src/metrology/independent_verify.cpp \
	src/control/dispatch_ledger.cpp \
	src/control/tokenizer.cpp \
	src/cognitive/egraph.cpp \
	src/control/worktree_sandbox.cpp \
	src/core/auth_sign.cpp \
	src/kg/cellular_sheaf.cpp \
	src/kg/sparql.cpp \
	src/metrology/contract_registry.cpp \
	src/control/evi_scheduler.cpp \
	src/core/replay_tape.cpp \
	src/kg/entropy_ratchet.cpp \
	src/control/trajectory_distill.cpp \
	src/control/model_building_data_plane.cpp \
	src/control/doc_synthesis.cpp \
	src/metrology/certify_v1.cpp \
	src/metrology/certify_receipts.cpp \
	src/metrology/impact_rts.cpp \
	src/control/obj_cache.cpp \
	src/core/tiered_memory.cpp \
	src/fortress/sbom_cve_ac.cpp \
	src/cli/p31_surface_cmds.cpp \
	src/fortress/secret_scan.cpp \
	src/storage/frontier_wal.cpp \
	src/cognitive/knowledge_mobilizer.cpp \
	src/control/workflow_engine.cpp \
	src/cognitive/embedding_bridge.cpp \
	src/cognitive/specialist_bridge.cpp \
	src/metrology/bridge_certify.cpp \
	src/metrology/bridge_judge.cpp \
	src/control/llama_bridge.cpp \
	src/cognitive/frontier_dm_vne.cpp \
	src/cognitive/frontier_sb_qubo.cpp \
	src/cognitive/frontier_lorentz_index.cpp \
	src/cli/frontier_surface_cmds.cpp \
	src/reason/relation_vocab.cpp \
	src/reason/perspective_synth.cpp \
	src/reason/reasoning_engine.cpp \
	src/reason/discovery_engines.cpp \
	src/physics_latent/syntergic_field.cpp \
	src/control/recursive_engine.cpp \
	src/control/long_horizon_ledger.cpp \
	src/control/rd_experiment_loop.cpp \
	src/cognitive/full_weight_mobilizer.cpp \
	src/cognitive/context_turn_os.cpp \
	src/control/hybrid_model_router.cpp \
	src/cognitive/frontier_superposition.cpp \
	src/cognitive/frontier_mi_coupling.cpp \
	src/cognitive/frontier_mps_kv_seam.cpp \
	src/control/adaptive_intelligence_tuner.cpp \
	src/cognitive/dimensionality_geometry.cpp \
	src/control/setpoint_registry.cpp \
	src/control/controller_arbiter.cpp \
	src/cognitive/tensor_train.cpp \
	src/cognitive/braid_invariant.cpp \
	src/kg/gap_ledger.cpp \
	src/kg/concept_miner.cpp \
	src/metrology/kill_gate_registry.cpp \
	src/metrology/replication_protocol.cpp \
	src/cognitive/frontier_plan34_kernels.cpp \
	src/control/git_harness_dag.cpp \
	src/metrology/link_prediction_eval.cpp \
	src/control/failure_disposition.cpp \
	src/kg/workspace_eval.cpp \
	src/kg/lab_gap_record.cpp \
	src/adapter/self_index_parity.cpp \
	src/metrology/crossed_variance.cpp \
	src/control/conversation_slo.cpp \
	src/kg/semantic_edge_eval.cpp \
	src/cognitive/frontier_nbts_killline.cpp \
	src/cognitive/frontier_sampler_seam.cpp \
	src/cognitive/frontier_split_radix_fft.cpp \
	src/cognitive/embedding_late_interaction_gate.cpp \
	src/cognitive/embedding_retrieval_gate.cpp \
	src/cognitive/frontier_p2_active_learning.cpp \
	src/cognitive/frontier_p2_active_learning2.cpp \
	src/cognitive/frontier_p2_conditional_experts.cpp \
	src/cognitive/frontier_p2_conditional_experts2.cpp \
	src/cognitive/frontier_p2_continual_learning.cpp \
	src/cognitive/frontier_p2_continual_learning2.cpp \
	src/cognitive/frontier_p2_continual_learning3.cpp \
	src/cognitive/frontier_p2_formal_reasoning.cpp \
	src/cognitive/frontier_p2_formal_reasoning_v2.cpp \
	src/cognitive/frontier_p2_math_quant.cpp \
	src/cognitive/frontier_p2_physics_control.cpp \
	src/cognitive/frontier_p2_physics_control2.cpp \
	src/cognitive/frontier_p2_physics_control3.cpp \
	src/cognitive/frontier_p2_weight_transfer.cpp \
	src/cognitive/frontier_p2m2_math_quant.cpp \
	src/cognitive/frontier_p2m3_cache.cpp \
	src/cognitive/frontier_p2m3_quant.cpp \
	src/cognitive/frontier_p2m3_watch.cpp \
	src/cognitive/frontier_p2m4_cache.cpp \
	src/cognitive/frontier_p2m4_watch.cpp \
	src/cognitive/frontier_p2m5_cache.cpp \
	src/cognitive/frontier_p2m5_watch.cpp \
	src/cognitive/frontier_plan34_extra_kernels.cpp \
	src/cognitive/frontier_ternary.cpp \
	src/cognitive/plan44_canary_canonicalization.cpp \
	src/control/plan18_ambiguity_metrics.cpp \
	src/control/plan41_autonomous_rd.cpp \
	src/control/speculative_live.cpp \
	src/control/speculative_nextgen.cpp \
	src/control/code_reply_verifier.cpp
LIB_OBJS := $(addprefix $(BUILD_DIR)/,$(notdir $(LIB_SRCS:.cpp=.o)))

TEST_BINS := \
	$(BUILD_DIR)/test_governor \
	$(BUILD_DIR)/test_egraph_and_modellab \
	$(BUILD_DIR)/test_trajectory_distill \
	$(BUILD_DIR)/test_doc_synthesis \
	$(BUILD_DIR)/test_impact_rts \
	$(BUILD_DIR)/test_obj_cache \
	$(BUILD_DIR)/test_cellular_sheaf \
	$(BUILD_DIR)/test_mcp_and_chat \
	$(BUILD_DIR)/test_spmc_fabric \
	$(BUILD_DIR)/test_amplifier_prm \
	$(BUILD_DIR)/test_ingest_streaming \
	$(BUILD_DIR)/test_ingest_adapters \
	$(BUILD_DIR)/test_bounded_containers \
	$(BUILD_DIR)/test_temporal_e2e \
	$(BUILD_DIR)/test_cli_memory_rdf \
	$(BUILD_DIR)/test_research_sheaf_wiring \
	$(BUILD_DIR)/test_session_bus_e2e \
	$(BUILD_DIR)/test_goal_hygiene \
	$(BUILD_DIR)/test_workspace_lsp \
	$(BUILD_DIR)/test_fortress_hostile_corpus \
	$(BUILD_DIR)/test_blast_radius \
	$(BUILD_DIR)/test_sparql \
	$(BUILD_DIR)/test_sparql_equivalence \
	$(BUILD_DIR)/test_parity_graveyard \
	$(BUILD_DIR)/test_storage_adapter \
	$(BUILD_DIR)/test_control_sandbox \
	$(BUILD_DIR)/test_kg_cognitive \
	$(BUILD_DIR)/test_fortress_metrology_fleet \
	$(BUILD_DIR)/test_fortress_rights \
	$(BUILD_DIR)/test_net_upgrade_spinout \
	$(BUILD_DIR)/test_lmstudio_e2e \
	$(BUILD_DIR)/test_subq_client \
	$(BUILD_DIR)/test_autonomous_pipeline \
	$(BUILD_DIR)/test_target_oracle \
	$(BUILD_DIR)/test_cyberd_offline_synth \
	$(BUILD_DIR)/test_runtime_daemon \
	$(BUILD_DIR)/test_live_kg_cognitive \
	$(BUILD_DIR)/test_assurance_ratchets \
	$(BUILD_DIR)/test_tesseract_axioms \
	$(BUILD_DIR)/test_hpc_bivector_kg \
	$(BUILD_DIR)/test_substrate12d \
	$(BUILD_DIR)/test_transfer_ledger \
	$(BUILD_DIR)/test_minimax_gan \
	$(BUILD_DIR)/test_e2e_integration \
	$(BUILD_DIR)/test_truthfulness \
	$(BUILD_DIR)/test_hardware \
	$(BUILD_DIR)/test_resources \
	$(BUILD_DIR)/test_statistics \
	$(BUILD_DIR)/test_conversation \
	$(BUILD_DIR)/test_belief_state \
	$(BUILD_DIR)/test_rdf \
	$(BUILD_DIR)/test_shacl \
	$(BUILD_DIR)/test_capability \
	$(BUILD_DIR)/test_workspace \
	$(BUILD_DIR)/test_workspace_index \
	$(BUILD_DIR)/test_agent_history \
	$(BUILD_DIR)/test_mcp_client \
	$(BUILD_DIR)/test_symbol_resolver \
	$(BUILD_DIR)/test_discovery \
	$(BUILD_DIR)/test_meta_orchestrator \
	$(BUILD_DIR)/test_model_escalation \
	$(BUILD_DIR)/test_model_portfolio \
	$(BUILD_DIR)/test_fog_context \
	$(BUILD_DIR)/test_bridge_elicitation \
	$(BUILD_DIR)/test_physics \
	$(BUILD_DIR)/test_model_lab \
	$(BUILD_DIR)/test_macro_graph \
	$(BUILD_DIR)/test_mag_builder \
	$(BUILD_DIR)/test_plan_ingestor \
	$(BUILD_DIR)/test_flow_graph \
	$(BUILD_DIR)/test_core \
	$(BUILD_DIR)/test_architecture_plan \
	$(BUILD_DIR)/test_proof_engine \
	$(BUILD_DIR)/test_tesseract_projection \
	$(BUILD_DIR)/test_phase_scheduler \
	$(BUILD_DIR)/test_pipeline_templates \
	$(BUILD_DIR)/test_model_learning \
	$(BUILD_DIR)/test_causality \
	$(BUILD_DIR)/test_causal_bisect \
	$(BUILD_DIR)/test_pmu_feedback \
	$(BUILD_DIR)/test_cognitive_core \
	$(BUILD_DIR)/test_model_iso_profile \
	$(BUILD_DIR)/test_adaptive_granularity \
	$(BUILD_DIR)/test_model_fingerprint \
	$(BUILD_DIR)/test_anti_amnesia \
	$(BUILD_DIR)/test_p31_cmbei_isomorphism \
	$(BUILD_DIR)/test_frontier_arena \
	$(BUILD_DIR)/test_frontier_floquet \
	$(BUILD_DIR)/test_frontier_hopf \
	$(BUILD_DIR)/test_prop_fuzz_oracle \
	$(BUILD_DIR)/test_uscwm_store \
	$(BUILD_DIR)/test_anti_slop_sieve \
	$(BUILD_DIR)/test_flat_uast \
	$(BUILD_DIR)/test_clone_coupling \
	$(BUILD_DIR)/test_community_cache_fusion \
	$(BUILD_DIR)/test_spec_proof_tla \
	$(BUILD_DIR)/test_skill_compiler \
	$(BUILD_DIR)/test_frontier_pimc \
	$(BUILD_DIR)/test_frontier_tempering \
	$(BUILD_DIR)/test_frontier_planner \
	$(BUILD_DIR)/test_sheaf_efe_forager \
	$(BUILD_DIR)/test_homeostatic_governor \
	$(BUILD_DIR)/test_plan35_ev_drills \
	$(BUILD_DIR)/test_experiment_receipt \
	$(BUILD_DIR)/test_experiment_validation \
	$(BUILD_DIR)/test_receipt_v3 \
	$(BUILD_DIR)/test_energy_verifier \
	$(BUILD_DIR)/test_frontier_ctqw \
	$(BUILD_DIR)/test_frontier_plasma_wilson \
	$(BUILD_DIR)/test_frontier_clifford_hdc \
	$(BUILD_DIR)/test_shadow_immune \
	$(BUILD_DIR)/test_frontier_fisher_cbf \
	$(BUILD_DIR)/test_universal_ir \
	$(BUILD_DIR)/test_frontier_tropical_tda \
	$(BUILD_DIR)/test_mesh_federation \
	$(BUILD_DIR)/test_debt_swarm \
	$(BUILD_DIR)/test_sovereign_attest \
	$(BUILD_DIR)/test_certify_v2_runner \
	$(BUILD_DIR)/test_plan_audit \
	$(BUILD_DIR)/test_counterfactual_sim \
	$(BUILD_DIR)/test_domain_packs_12 \
	$(BUILD_DIR)/test_overnight_mission \
	$(BUILD_DIR)/test_pareto_governor \
	$(BUILD_DIR)/test_workspace_index_dotdir \
	$(BUILD_DIR)/test_pmu_synth_benchmark_inventor \
	$(BUILD_DIR)/test_frontier_sinkhorn_conformal \
	$(BUILD_DIR)/test_hw_daemon_client \
	$(BUILD_DIR)/test_p31_frontier_all \
	$(BUILD_DIR)/test_p31_e2e_v2_release \
	$(BUILD_DIR)/test_domain_packs_per_pack \
	$(BUILD_DIR)/test_approval_exactly_once \
	$(BUILD_DIR)/test_auth_store_alias \
	$(BUILD_DIR)/test_model_iso \
	$(BUILD_DIR)/test_ast_crdt_workflow \
	$(BUILD_DIR)/test_workspace_6lang \
	$(BUILD_DIR)/test_dynamic_context_wiring \
	$(BUILD_DIR)/test_uscwm_9planes \
	$(BUILD_DIR)/test_provider_capabilities \
	$(BUILD_DIR)/test_oracle_signature_expansion \
	$(BUILD_DIR)/test_frontier_qile_codec \
	$(BUILD_DIR)/test_cleanroom_polyglot \
	$(BUILD_DIR)/test_hdc_kernels \
	$(BUILD_DIR)/test_merkle_ledger \
	$(BUILD_DIR)/test_proof_dimensionality \
	$(BUILD_DIR)/test_platform \
	$(BUILD_DIR)/test_project_context \
	$(BUILD_DIR)/test_prompt_ideation \
	$(BUILD_DIR)/test_instruction_guard \
	$(BUILD_DIR)/test_lsp_client \
	$(BUILD_DIR)/test_chunk_store \
	$(BUILD_DIR)/test_science \
	$(BUILD_DIR)/test_safe_fs \
	$(BUILD_DIR)/test_workflow \
	$(BUILD_DIR)/test_plan_gaps \
	$(BUILD_DIR)/test_bottleneck \
	$(BUILD_DIR)/test_capability_adoption \
	$(BUILD_DIR)/test_context_epoch \
	$(BUILD_DIR)/test_corpus_seeds \
	$(BUILD_DIR)/test_hnsw \
	$(BUILD_DIR)/test_metrology_calibration \
	$(BUILD_DIR)/test_model_tuning \
	$(BUILD_DIR)/test_net_search \
	$(BUILD_DIR)/test_project_onboard \
	$(BUILD_DIR)/test_rd_campaign \
	$(BUILD_DIR)/test_research_brief \
	$(BUILD_DIR)/test_self_ideation \
	$(BUILD_DIR)/test_self_upgrade \
	$(BUILD_DIR)/test_taste \
	$(BUILD_DIR)/test_tournament \
	$(BUILD_DIR)/test_upfront_corpus \
	$(BUILD_DIR)/test_accounting \
	$(BUILD_DIR)/test_agent_db_ingest \
	$(BUILD_DIR)/test_bootstrap \
	$(BUILD_DIR)/test_cockpit_bridge \
	$(BUILD_DIR)/test_context_manager \
	$(BUILD_DIR)/test_dev_mode \
	$(BUILD_DIR)/test_freedom \
	$(BUILD_DIR)/test_patch_engine \
	$(BUILD_DIR)/test_clause_repair \
	$(BUILD_DIR)/test_verifier \
	$(BUILD_DIR)/test_legacy_fold \
	$(BUILD_DIR)/test_retry_policy \
	$(BUILD_DIR)/test_research_workflow \
	$(BUILD_DIR)/test_session_bus \
	$(BUILD_DIR)/test_session_dag \
	$(BUILD_DIR)/test_seal_policy \
	$(BUILD_DIR)/test_seal_repair \
	$(BUILD_DIR)/test_self_model \
	$(BUILD_DIR)/test_engineering_pool \
	$(BUILD_DIR)/test_auth_store \
	$(BUILD_DIR)/test_ideation_proposer \
	$(BUILD_DIR)/test_json_lite \
	$(BUILD_DIR)/test_research_phase \
	$(BUILD_DIR)/test_seal_metrics \
	$(BUILD_DIR)/test_plan_seal \
	$(BUILD_DIR)/test_approval \
	$(BUILD_DIR)/test_task_sources \
	$(BUILD_DIR)/test_decompose \
	$(BUILD_DIR)/test_web_research \
	$(BUILD_DIR)/test_tunables \
	$(BUILD_DIR)/test_plan_router \
	$(BUILD_DIR)/test_engineering_design \
	$(BUILD_DIR)/test_native_gaps \
	$(BUILD_DIR)/test_protobuf_lite \
	$(BUILD_DIR)/test_temporal \
	$(BUILD_DIR)/test_provider_registry \
	$(BUILD_DIR)/test_theory_space \
	$(BUILD_DIR)/test_universal_memory \
	$(BUILD_DIR)/test_provider_pool \
	$(BUILD_DIR)/test_provider_transport \
	$(BUILD_DIR)/test_load_profile \
	$(BUILD_DIR)/test_speculative \
	$(BUILD_DIR)/test_memory_query \
	$(BUILD_DIR)/test_operator_inbox \
	$(BUILD_DIR)/test_lane_ownership \
	$(BUILD_DIR)/test_fleet_supervisor \
	$(BUILD_DIR)/test_ast_patch_crdt_32lanes \
	$(BUILD_DIR)/test_hermetic_env \
	$(BUILD_DIR)/test_prefix_cache \
	$(BUILD_DIR)/test_model_router \
	$(BUILD_DIR)/test_grammar_guard \
	$(BUILD_DIR)/test_subagent_ledger \
	$(BUILD_DIR)/test_job_scheduler \
	$(BUILD_DIR)/test_tool_permissions \
	$(BUILD_DIR)/test_independent_verify \
	$(BUILD_DIR)/test_tokenizer \
	$(BUILD_DIR)/test_dispatch_ledger \
	$(BUILD_DIR)/bench_tost \
	$(BUILD_DIR)/crc32c_bench \
	$(BUILD_DIR)/test_r19_elf_gate \
	$(BUILD_DIR)/test_concurrency_litmus \
	$(BUILD_DIR)/test_abi_schema_evolution \
	$(BUILD_DIR)/test_zero_alloc_hotpaths \
	$(BUILD_DIR)/test_certify_v1 \
	$(BUILD_DIR)/test_certify_receipts \
	$(BUILD_DIR)/test_changeset_verify \
	$(BUILD_DIR)/test_multi_project_portfolio \
	$(BUILD_DIR)/test_degradation_ladder \
	$(BUILD_DIR)/test_verifier_calibration \
	$(BUILD_DIR)/test_seeded_mutation_recall \
	$(BUILD_DIR)/test_auth_sign \
	$(BUILD_DIR)/test_entropy_ratchet \
	$(BUILD_DIR)/test_replay_tape \
	$(BUILD_DIR)/test_worktree_sandbox \
	$(BUILD_DIR)/test_linear_work \
	$(BUILD_DIR)/test_architecture_ledger_bridge \
	$(BUILD_DIR)/test_contract_registry_p31 \
	$(BUILD_DIR)/test_hnsw_recall \
	$(BUILD_DIR)/test_sbom_cve_ac \
	$(BUILD_DIR)/test_sealing_e2e \
	$(BUILD_DIR)/test_cutwire_synth \
	$(BUILD_DIR)/test_cyberui_rt \
	$(BUILD_DIR)/test_amplifier_levi \
	$(BUILD_DIR)/test_ast_ingestor \
	$(BUILD_DIR)/test_benchmark_inventor \
	$(BUILD_DIR)/test_bivector_curvature \
	$(BUILD_DIR)/test_cleanroom_transfer \
	$(BUILD_DIR)/test_cli_chat_context \
	$(BUILD_DIR)/test_cli_help_no_side_effects \
	$(BUILD_DIR)/test_config_integrity \
	$(BUILD_DIR)/test_cpn_fsm \
	$(BUILD_DIR)/test_cyber_cli \
	$(BUILD_DIR)/test_debt_governor \
	$(BUILD_DIR)/test_diff_mutator \
	$(BUILD_DIR)/test_domain_pack_loader \
	$(BUILD_DIR)/test_dual_supervisor \
	$(BUILD_DIR)/test_env_healer \
	$(BUILD_DIR)/test_evi_scheduler \
	$(BUILD_DIR)/test_eye_engine \
	$(BUILD_DIR)/test_fortress_engines \
	$(BUILD_DIR)/test_fuzz_factory \
	$(BUILD_DIR)/test_gnn \
	$(BUILD_DIR)/test_harness_abi \
	$(BUILD_DIR)/test_hpc_mem_io \
	$(BUILD_DIR)/test_hyper_kg \
	$(BUILD_DIR)/test_immune_system \
	$(BUILD_DIR)/test_landlock_sandbox \
	$(BUILD_DIR)/test_leases_commit \
	$(BUILD_DIR)/test_license_spinout \
	$(BUILD_DIR)/test_lifecycle_replay \
	$(BUILD_DIR)/test_lmstudio_client \
	$(BUILD_DIR)/test_migrations \
	$(BUILD_DIR)/test_multihop \
	$(BUILD_DIR)/test_pcsr_graph \
	$(BUILD_DIR)/test_prefix_cache_eviction \
	$(BUILD_DIR)/test_project_adapter \
	$(BUILD_DIR)/test_project_context_adapter \
	$(BUILD_DIR)/test_provider_pool_batch \
	$(BUILD_DIR)/test_refactor_actuator \
	$(BUILD_DIR)/test_relation_algebra \
	$(BUILD_DIR)/test_secret_scan \
	$(BUILD_DIR)/test_shadow_canary \
	$(BUILD_DIR)/test_swarm_topology \
	$(BUILD_DIR)/test_tesseract_root \
	$(BUILD_DIR)/test_tiered_memory \
	$(BUILD_DIR)/test_tost_pmu \
	$(BUILD_DIR)/test_wal_engine \
	$(BUILD_DIR)/test_frontier_wal \
	$(BUILD_DIR)/test_knowledge_mobilizer \
	$(BUILD_DIR)/test_workflow_engine \
	$(BUILD_DIR)/test_embedding_bridge \
	$(BUILD_DIR)/test_bridge_certify \
	$(BUILD_DIR)/test_llama_bridge \
	$(BUILD_DIR)/test_plan05_closure \
	$(BUILD_DIR)/test_frontier_dm_vne \
	$(BUILD_DIR)/test_frontier_sb_qubo \
	$(BUILD_DIR)/test_frontier_physics_diff \
	$(BUILD_DIR)/test_frontier_math_ingests \
	$(BUILD_DIR)/test_reason_vocab_persp \
	$(BUILD_DIR)/test_reasoning_engine \
	$(BUILD_DIR)/test_discovery_engines \
	$(BUILD_DIR)/test_syntergic_field \
	$(BUILD_DIR)/test_recursive_engine \
	$(BUILD_DIR)/test_long_horizon_ledger \
	$(BUILD_DIR)/test_rd_experiment_loop \
	$(BUILD_DIR)/test_full_weight_mobilizer \
	$(BUILD_DIR)/test_context_turn_os \
	$(BUILD_DIR)/test_hybrid_model_router \
	$(BUILD_DIR)/test_frontier_superposition \
	$(BUILD_DIR)/test_frontier_mi_coupling \
	$(BUILD_DIR)/test_frontier_mps_kv_seam \
	$(BUILD_DIR)/test_adaptive_intelligence_tuner \
	$(BUILD_DIR)/test_dimensionality_geometry \
	$(BUILD_DIR)/test_setpoint_registry \
	$(BUILD_DIR)/test_controller_arbiter \
	$(BUILD_DIR)/test_lyapunov_eprocess \
	$(BUILD_DIR)/test_cutwire_plan_coverage \
	$(BUILD_DIR)/test_frontier_lorentz_index \
	$(BUILD_DIR)/test_tensor_train \
	$(BUILD_DIR)/test_braid_invariant \
	$(BUILD_DIR)/test_chat_bars \
	$(BUILD_DIR)/test_workspace_secrets \
	$(BUILD_DIR)/test_geometry_cli_wiring \
	$(BUILD_DIR)/test_hugepage_experiment \
	$(BUILD_DIR)/test_gap_ledger \
	$(BUILD_DIR)/test_concept_miner \
	$(BUILD_DIR)/test_kill_gate_exec \
	$(BUILD_DIR)/test_kill_gate_register \
	$(BUILD_DIR)/test_replication_protocol \
	$(BUILD_DIR)/test_wiring_conformance \
	$(BUILD_DIR)/test_plan40_manifest \
	$(BUILD_DIR)/test_plan08_net_search \
	$(BUILD_DIR)/test_plan37_mathlab \
	$(BUILD_DIR)/test_plan37_mathlab_closure \
	$(BUILD_DIR)/test_abi_version_negotiation \
	$(BUILD_DIR)/test_plan47_geometry_live \
	$(BUILD_DIR)/test_plan34_kernels \
	$(BUILD_DIR)/test_plan13_sdm_hopfield_controls \
	$(BUILD_DIR)/test_plan13_base60 \
	$(BUILD_DIR)/test_plan13_hdc_capacity \
	$(BUILD_DIR)/test_plan13_rmt_tripwire \
	$(BUILD_DIR)/test_plan44_frontier_wiring \
	$(BUILD_DIR)/test_plan31_cmbei_judge \
	$(BUILD_DIR)/test_concept_miner_wiring \
	$(BUILD_DIR)/test_plan39_wal_dag \
	$(BUILD_DIR)/test_link_prediction_eval \
	$(BUILD_DIR)/test_dr_drill \
	$(BUILD_DIR)/test_plan34_arena \
	$(BUILD_DIR)/test_plan39_bridge_wiring \
	$(BUILD_DIR)/test_plan02_failure_disposition \
	$(BUILD_DIR)/test_plan02_admission_frontier \
	$(BUILD_DIR)/test_workspace_eval \
	$(BUILD_DIR)/test_plan26_lab_integrity \
	$(BUILD_DIR)/test_wave12_cutwire_registry \
	$(BUILD_DIR)/test_crossed_variance \
	$(BUILD_DIR)/test_plan12_control_loop \
	$(BUILD_DIR)/test_conversation_slo \
	$(BUILD_DIR)/test_plan29_cutwires \
	$(BUILD_DIR)/test_plan38_receipt_ladder \
	$(BUILD_DIR)/test_semantic_edge_eval \
	$(BUILD_DIR)/test_plan22_cutwires \
	$(BUILD_DIR)/test_plan08_pack_sandbox \
	$(BUILD_DIR)/test_storage_migrations \
	$(BUILD_DIR)/test_plan17_rdf_shacl_wiring \
	$(BUILD_DIR)/test_receipt_v3_store \
	$(BUILD_DIR)/test_plan25_assumption_ledger \
	$(BUILD_DIR)/test_plan25_ledger_wiring \
	$(BUILD_DIR)/test_semantic_edge_wiring \
	$(BUILD_DIR)/test_model_building_data_plane \
	$(BUILD_DIR)/test_plan38_validate_cli \
	$(BUILD_DIR)/test_export_rights_guard \
	$(BUILD_DIR)/test_frontier_p2_active_learning \
	$(BUILD_DIR)/test_frontier_p2_active_learning2 \
	$(BUILD_DIR)/test_frontier_p2_conditional_experts \
	$(BUILD_DIR)/test_frontier_p2_conditional_experts2 \
	$(BUILD_DIR)/test_frontier_p2_continual_learning \
	$(BUILD_DIR)/test_frontier_p2_continual_learning2 \
	$(BUILD_DIR)/test_frontier_p2_continual_learning3 \
	$(BUILD_DIR)/test_frontier_p2_formal_reasoning \
	$(BUILD_DIR)/test_frontier_p2_formal_reasoning_v2 \
	$(BUILD_DIR)/test_frontier_p2_math_quant \
	$(BUILD_DIR)/test_frontier_p2_physics_control \
	$(BUILD_DIR)/test_frontier_p2_physics_control2 \
	$(BUILD_DIR)/test_frontier_p2_physics_control3 \
	$(BUILD_DIR)/test_frontier_p2_weight_transfer \
	$(BUILD_DIR)/test_frontier_p2m2_math_quant \
	$(BUILD_DIR)/test_frontier_p2m3_math_quant \
	$(BUILD_DIR)/test_frontier_p2m4_math_quant \
	$(BUILD_DIR)/test_frontier_p2m5_math_quant \
	$(BUILD_DIR)/test_frontier_ternary \
	$(BUILD_DIR)/test_homeostatic_router_seam \
	$(BUILD_DIR)/test_plan12_control_primitives \
	$(BUILD_DIR)/test_plan13_llc_pmu \
	$(BUILD_DIR)/test_plan13_rmt_ood \
	$(BUILD_DIR)/test_plan13_scalar_twin \
	$(BUILD_DIR)/test_plan17_owl_rl_ontology \
	$(BUILD_DIR)/test_plan18_ambiguity_metrics \
	$(BUILD_DIR)/test_plan23_federation_tls \
	$(BUILD_DIR)/test_plan34_extra_kernels \
	$(BUILD_DIR)/test_plan35_high_kp_mechanism \
	$(BUILD_DIR)/test_plan41_autonomous_rd \
	$(BUILD_DIR)/test_plan44_canary_canonicalization \
	$(BUILD_DIR)/test_speculative_live \
	$(BUILD_DIR)/test_speculative_nextgen \
	$(BUILD_DIR)/test_code_reply_verifier

.PHONY: all test test-all test-bins test-asan test-tsan fuzz bench clean fitness fitness-update fitness-selftest check

all: $(BUILD_DIR)/libcyber_harness.so $(BUILD_DIR)/cyberd $(BUILD_DIR)/cyber $(BUILD_DIR)/cyber-mcp $(BUILD_DIR)/librt_audit_preload.so

test-bins: all $(TEST_BINS) $(BUILD_DIR)/fuzz_harness $(BUILD_DIR)/bench_roofline $(BUILD_DIR)/eval_v2_runner $(BUILD_DIR)/live_local_bench $(BUILD_DIR)/long_horizon_bench

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

vpath %.cpp src/core src/storage src/adapter src/control src/sandbox src/kg src/cognitive src/fortress src/metrology src/fleet src/net_search src/upgrade src/license src/surfaces src/hw src/uscwm src/mesh src/transfer src/cli src/reason src/physics_latent tests fuzz benchmarks

$(BUILD_DIR)/%.o: %.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $(@:.o=.d) -c $< -o $@

$(BUILD_DIR)/libcyber_harness.so: $(LIB_OBJS)
	$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(BUILD_DIR)/cyberd: $(BUILD_DIR)/cyberd.o $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/cyber: $(BUILD_DIR)/cyber_cli.o $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) $(CYBER_LLAMA_LINK_LDFLAGS) -o $@

$(BUILD_DIR)/cyber-mcp: $(BUILD_DIR)/cyber_mcp.o $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/test_%: $(BUILD_DIR)/test_%.o $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(TEST_LDFLAGS) -o $@

$(BUILD_DIR)/fuzz_harness: fuzz/fuzz_harness.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/bench_roofline: benchmarks/bench_roofline.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/eval_v2_runner: benchmarks/eval_v2/eval_v2_runner.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/live_local_bench: benchmarks/eval_v2/live_local_bench.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/long_horizon_bench: benchmarks/eval_v2/long_horizon_bench.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

$(BUILD_DIR)/bench_tost: tests/bench_tost.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(TEST_LDFLAGS) -o $@

$(BUILD_DIR)/crc32c_bench: tests/crc32c_bench.cpp $(BUILD_DIR)/libcyber_harness.so
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Wl,-rpath,'$$ORIGIN' $< -L$(BUILD_DIR) -lcyber_harness $(LDFLAGS) -o $@

# U19 zero-alloc proofs need the cyberui widget library and its public headers.
gui/cyberui/build/libcyberui.a:
	$(MAKE) -C gui/cyberui

$(BUILD_DIR)/test_zero_alloc_hotpaths: tests/test_zero_alloc_hotpaths.cpp $(BUILD_DIR)/libcyber_harness.so gui/cyberui/build/libcyberui.a
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Igui/cyberui/include -Wl,-rpath,'$$ORIGIN' $< gui/cyberui/build/libcyberui.a -L$(BUILD_DIR) -lcyber_harness $(TEST_LDFLAGS) -o $@

$(BUILD_DIR)/librt_audit_preload.so: tests/rt_audit_preload.c | $(BUILD_DIR)
	gcc -shared -fPIC -O2 -Wall -Wextra -Werror $< -o $@ -ldl -lpthread

$(BUILD_DIR)/test_cyberui_rt: tests/test_cyberui_rt.cpp gui/cyberui/build/libcyberui.a | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -MF $@.d -Igui/cyberui/include $< gui/cyberui/build/libcyberui.a -ldl -lpthread -o $@

fuzz: $(BUILD_DIR)/fuzz_harness
	$(BUILD_DIR)/fuzz_harness

bench: $(BUILD_DIR)/bench_roofline
	$(BUILD_DIR)/bench_roofline

# Architecture fitness (strict, machine report to a file).  The baseline lives
# in docs/adr/fitness-manifest.tsv and must be refreshed with
# `make fitness-update` as reviewed lanes land; see docs/adr/README.md.
FITNESS_REPORT ?= $(BUILD_DIR)/architecture-fitness.json

fitness: | $(BUILD_DIR)
	FITNESS_HISTORY=$(BUILD_DIR)/architecture-fitness-history.tsv \
		scripts/verify/architecture_fitness.sh --strict --json > $(FITNESS_REPORT)
	@echo "fitness: PASS (report $(FITNESS_REPORT))"

fitness-update:
	FITNESS_HISTORY=$(BUILD_DIR)/architecture-fitness-history.tsv \
		scripts/verify/architecture_fitness.sh --update-manifest
	@echo "fitness: manifest refreshed - review the diff before committing"

fitness-selftest:
	scripts/verify/architecture_fitness.sh --selftest

# Aggregate gate: the same strict fitness run, without the test suite.
check: fitness

test: all $(TEST_BINS) $(BUILD_DIR)/fuzz_harness $(BUILD_DIR)/bench_roofline
	@rc=0; ran=0; failed=0; \
	for t in $(TEST_BINS); do echo ">>> Running $$t"; \
		ran=$$((ran+1)); \
		case $$t in \
			*/bench_tost) $(TEST_SQLITE_ENV) $$t --bench crc32c_scalar --iters 8 || rc=$$? ;; \
			*/test_cyberui_rt) LD_PRELOAD=$(BUILD_DIR)/librt_audit_preload.so $(TEST_SQLITE_ENV) $$t || rc=$$? ;; \
			*) $(TEST_SQLITE_ENV) $$t || rc=$$? ;; \
		esac; \
		if [ $$rc -ne 0 ]; then failed=1; break; fi; \
	done; \
	if [ $$rc -eq 0 ]; then $(BUILD_DIR)/fuzz_harness || { rc=$$?; failed=1; }; fi; \
	if [ $$rc -eq 0 ]; then $(BUILD_DIR)/bench_roofline || { rc=$$?; failed=1; }; fi; \
	pcount=$$((ran-failed)); [ $$pcount -ge 0 ] || pcount=0; \
	TEST_RC=$$rc TEST_PASSED=$$pcount TEST_FAILED=$$failed \
		BUILD_DIR=$(BUILD_DIR) scripts/verify/write_test_status.sh \
		$(BUILD_DIR)/test-status.json || { wrc=$$?; \
			echo "test-status marker write failed (rc=$$wrc)" >&2; \
			[ $$rc -ne 0 ] || rc=$$wrc; }; \
	exit $$rc

# Bounded parallelism for test-all.  JOBS=1 is the historical sequential
# behavior and the default.  Recommended: JOBS=4 on a 16-core host - most test
# binaries peak well under 1 GiB RSS, so 4 concurrent runs stay bounded, while
# the heavy agent-DB ingest and the shared-resource tests below are serialized
# and never contribute to the concurrent peak.  Peak RSS scales roughly as
# JOBS x per-test peak for the non-serialized tests.
JOBS ?= 1

# Tests that must never run concurrently with anything else.  Each deliberately
# uses a resource shared across processes:
#   test_r19_elf_gate      fixed frozen repro root /tmp/opencode/repro_src and
#                          repro_a/repro_b staged in the build dir (heavy build)
#   test_tournament        default worktree base /tmp/opencode/worktrees
#   test_cyberui_rt        LD_PRELOAD of the shared librt_audit_preload.so
#   test_workspace_6lang   shared file:///tmp/opencode LSP document labels
#   test_agent_db_ingest   multi-hundred-MB ingest: serialize to bound peak RSS
#   test_net_upgrade_spinout  fixed /tmp/opencode/sub_sc2_sidechat{,_signed}
#   test_resources         fixed /tmp/opencode/p30cwf_disk_gc disk-GC root
#   test_kg_cognitive      fixed /tmp/opencode/cyber_refactor_<name> fixtures
#   test_memory_query      fixed /tmp/opencode/fixture{A,B,C} databases
#   test_model_iso_profile fixed /tmp/opencode/model_iso_profile_roundtrip.json
#   test_oracle_signature_expansion  fixed /tmp/opencode/cyber_oracle_... root
#   test_immune_system     fixed /tmp/opencode/w2_immune_test tree
#   test_lsp_client        fixed /tmp/opencode/ccdb compilation database
#   test_session_bus_e2e   wall/CPU-time O(N) ratio bounds are host-load
#                          sensitive and must run without concurrent tests
TEST_ALL_SERIALIZED := \
	$(BUILD_DIR)/test_r19_elf_gate \
	$(BUILD_DIR)/test_tournament \
	$(BUILD_DIR)/test_cyberui_rt \
	$(BUILD_DIR)/test_workspace_6lang \
	$(BUILD_DIR)/test_agent_db_ingest \
	$(BUILD_DIR)/test_net_upgrade_spinout \
	$(BUILD_DIR)/test_resources \
	$(BUILD_DIR)/test_kg_cognitive \
	$(BUILD_DIR)/test_memory_query \
	$(BUILD_DIR)/test_model_iso_profile \
	$(BUILD_DIR)/test_oracle_signature_expansion \
	$(BUILD_DIR)/test_immune_system \
	$(BUILD_DIR)/test_lsp_client \
	$(BUILD_DIR)/test_session_bus_e2e

# Run every TEST_BINS binary without stopping at the first failure, then print a
# summary and exit non-zero if anything failed.  Unlike `test`, this does not run
# fuzz_harness or bench_roofline (they remain reachable via `test`, `fuzz` and
# `bench`).  Exit codes are classified as: 0 = passed, 3 = NODATA (the harness's
# typed-absence convention, e.g. tests/test_cyber_cli.cpp when the `cyber`
# binary cannot be resolved), anything else = failed.
#
# JOBS=N (default 1) runs up to N binaries concurrently.  Every binary writes
# its own log and rc file under $(BUILD_DIR)/test-all-logs/, and results are
# aggregated in TEST_BINS order, so the summary and the marker are identical
# for any N.  A missing rc file (killed binary, crashed shell) is counted as a
# failure - never skipped or merged into another binary's result.
#
# Unlike `test`, which aborts at the first failing binary and therefore cannot
# attest a full census, this target always writes the P0 baseline marker
# $(BUILD_DIR)/test-status.json - including when binaries failed, with
# failed>0 and status:"fail".  It is written atomically (temp file in the same
# directory, then rename) so a reader sees either the previous complete marker
# or the new complete marker.  The marker is a checkout-wide attestation at
# HEAD (head_sha), so it carries no build-dir-specific library digest; the P0
# probe accepts it only when failed==0 and the head matches.
test-all: SHELL := /bin/bash
test-all: fitness all $(TEST_BINS)
	@jobs=$(JOBS); case "$$jobs" in ''|*[!0-9]*) jobs=1 ;; esac; \
	[ "$$jobs" -ge 1 ] || jobs=1; \
	logdir="$(BUILD_DIR)/test-all-logs"; rm -rf "$$logdir"; mkdir -p "$$logdir"; \
	serialized=" $(notdir $(TEST_ALL_SERIALIZED)) "; \
	run_cmd() { \
		case $$1 in \
			*/bench_tost) $(TEST_SQLITE_ENV) "$$1" --bench crc32c_scalar --iters 8 ;; \
			*/test_cyberui_rt) LD_PRELOAD="$(BUILD_DIR)/librt_audit_preload.so" $(TEST_SQLITE_ENV) "$$1" ;; \
			*) $(TEST_SQLITE_ENV) "$$1" ;; \
		esac; \
	}; \
	run_one() { \
		t=$$1; log="$$logdir/$$(basename "$$t").log"; \
		echo ">>> Running $$t"; \
		if [ "$$jobs" -eq 1 ]; then \
			run_cmd "$$t" 2>&1 | tee "$$log"; rc=$${PIPESTATUS[0]}; \
		else \
			run_cmd "$$t" >"$$log" 2>&1; rc=$$?; \
		fi; \
		echo $$rc > "$$logdir/$$(basename "$$t").rc"; \
		[ $$rc -eq 0 ] || echo "!!! $$t rc=$$rc (log: $$log)"; \
	}; \
	if [ "$$jobs" -eq 1 ]; then \
		for t in $(TEST_BINS); do run_one "$$t"; done; \
	else \
		for t in $(TEST_BINS); do \
			case "$$serialized" in *" $$(basename "$$t") "*) run_one "$$t" ;; esac; \
		done; \
		running=0; \
		for t in $(TEST_BINS); do \
			case "$$serialized" in *" $$(basename "$$t") "*) continue ;; esac; \
			run_one "$$t" & \
			running=$$((running+1)); \
			if [ $$running -ge $$jobs ]; then wait -n; running=$$((running-1)); fi; \
		done; \
		wait; \
	fi; \
	passed=0; failed=0; nodata=0; failed_names=""; nodata_names=""; \
	failed_json=""; nodata_json=""; expected=$(words $(TEST_BINS)); \
	for t in $(TEST_BINS); do \
		rcfile="$$logdir/$$(basename "$$t").rc"; \
		if [ -f "$$rcfile" ]; then rc=$$(cat "$$rcfile"); \
		else rc=125; echo "!!! $$t produced no rc file; counted as failure"; fi; \
		case $$rc in \
			0) passed=$$((passed+1)) ;; \
			3) nodata=$$((nodata+1)); nodata_names="$$nodata_names $$t"; \
			   nodata_json="$${nodata_json:+$$nodata_json,}\"$$t\"" ;; \
			*) failed=$$((failed+1)); failed_names="$$failed_names $$t"; \
			   failed_json="$${failed_json:+$$failed_json,}\"$$t\"" ;; \
		esac; \
	done; \
	total=$$((passed+failed+nodata)); \
	if [ $$failed -eq 0 ] && [ $$total -eq $$expected ]; then \
		status=pass; passed_bool=true; rc_json=0; \
	else \
		if [ $$failed -ne 0 ]; then status=fail; else status=incomplete; fi; \
		passed_bool=false; rc_json=1; \
	fi; \
	at=$$(date -u +%Y-%m-%dT%H:%M:%SZ); \
	head_sha=$$(git -C . rev-parse HEAD 2>/dev/null || true); \
	tmp=$$(mktemp "$(BUILD_DIR)/.test-status.XXXXXX") || tmp=; \
	if [ -n "$$tmp" ]; then \
		trap 'rm -f "$$tmp"' EXIT; \
		{ printf '{"schema":"cyber.test-status.v2","status":"%s","passed":%s,"rc":%s,"generated_at":"%s"' \
			"$$status" "$$passed_bool" "$$rc_json" "$$at"; \
		  if [ -n "$$head_sha" ]; then \
			printf ',"head_sha":"%s"' "$$head_sha"; \
		  else \
			printf ',"head_sha":null,"head_sha_reason":"NODATA:not-a-git-repo"'; \
		  fi; \
		  printf ',"total":%s,"expected":%s,"passed_count":%s,"failed_count":%s,"nodata_count":%s' \
			"$$total" "$$expected" "$$passed" "$$failed" "$$nodata"; \
		  printf ',"summary":"passed=%s failed=%s nodata=%s"' \
			"$$passed" "$$failed" "$$nodata"; \
		  printf ',"failed_binaries":[%s],"nodata_binaries":[%s]}\n' \
			"$$failed_json" "$$nodata_json"; \
		} > "$$tmp" && mv -f "$$tmp" "$(BUILD_DIR)/test-status.json" || { \
			echo "test-status marker write failed" >&2; \
			[ $$failed -ne 0 ] || failed=1; \
		}; \
		trap - EXIT; \
	else \
		echo "test-status marker write failed: no temp file in $(BUILD_DIR)" >&2; \
		[ $$failed -ne 0 ] || failed=1; \
	fi; \
	echo "=== test-all summary ==="; \
	echo "passed=$$passed failed=$$failed nodata=$$nodata"; \
	[ -z "$$failed_names" ] || echo "failed:$$failed_names"; \
	[ -z "$$nodata_names" ] || echo "nodata:$$nodata_names"; \
	echo "test-status: $$status -> $(BUILD_DIR)/test-status.json"; \
	[ $$failed -eq 0 ] && [ $$total -eq $$expected ]

# Sanitizer lanes: the same suite as `test`, rebuilt into a private build dir
# with the sanitizer flags. Recursive make keeps the dependency graph identical
# to `test` (only the build dir and flags change).
#   ASan+UBSan: ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1
#   TSan:       TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1
test-asan:
	$(MAKE) BUILD_DIR=$(ASAN_BUILD_DIR) CXXFLAGS="$(ASAN_CXXFLAGS)" LDFLAGS="$(ASAN_LDFLAGS)" test

test-tsan:
	$(MAKE) BUILD_DIR=$(TSAN_BUILD_DIR) CXXFLAGS="$(TSAN_CXXFLAGS)" LDFLAGS="$(TSAN_LDFLAGS)" test

# Opt-in TSan stress for the LM Studio residency registry / dwell state.  The
# library and the harness are rebuilt together with TSan so races inside
# lmstudio_client.cpp are instrumented, not just the test.  Deliberately not
# part of TEST_BINS: normal builds never pay the sanitizer cost.
#   make BUILD_DIR=build/pB42 test-lmstudio-tsan
LMSTUDIO_TSAN_BUILD_DIR := $(BUILD_DIR)/lmstudio-tsan
test-lmstudio-tsan:
	$(MAKE) BUILD_DIR=$(LMSTUDIO_TSAN_BUILD_DIR) CXXFLAGS="$(TSAN_CXXFLAGS)" LDFLAGS="$(TSAN_LDFLAGS)" $(LMSTUDIO_TSAN_BUILD_DIR)/test_lmstudio_tsan
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 $(LMSTUDIO_TSAN_BUILD_DIR)/test_lmstudio_tsan

.PHONY: test-lmstudio-tsan

clean:
	rm -rf $(BUILD_DIR)

# Header dependency tracking (-MMD -MP): a change to any included header
# rebuilds every object that includes it, preventing stale-object ABI
# mismatches between translation units.
-include $(wildcard $(BUILD_DIR)/*.d)
