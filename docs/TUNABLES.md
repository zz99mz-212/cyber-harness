# Tunables

<!-- GENERATED FILE - do not edit by hand. This page is rendered from the
     tunables registry declared in src/control/tunables.cpp
     (cyber::tune::declare_harness_tunables). Any hand edit will be rejected
     by the docs/TUNABLES.md sync check in tests/test_tunables.cpp. -->

Regenerate with:

```sh
test_tunables --list --md > docs/TUNABLES.md
```

**230 knobs** across 27 subsystems: 208 environment knobs (81 `unset`, 69 `code-default`, 58 with an explicit default) and 22 policy tunables.

`unset` means the consumer has no compiled fallback and treats an absent
variable as "not configured"; `code-default` means the consumer's compiled
constant applies when the variable is absent. `Test-only` knobs are cut-wires
and probes, not production tuning dials.

## ann

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `hnsw.ef_search` | candidates | 82 | [1, 4096] | no | Default HNSW query beam; the smallest measured ef reaching recall 0.95. |

## approval

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_APPROVAL_KEY` | path | unset | path | no | approval key (env override). |

## cli

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_ABI_MANIFEST` | string | unset | any string | no | abi manifest (env override). |
| `env.CYBER_CONTROL_DB` | path | unset | path | no | control db (env override). |
| `env.CYBER_GOALS_DB` | path | unset | path | no | goals db (env override). |
| `env.CYBER_IMMUNE_AUDIT` | string | unset | any string | no | immune audit (env override). |
| `env.CYBER_MEMORY_DB` | path | unset | path | no | memory db (env override). |
| `env.CYBER_REPRO_A` | string | unset | any string | yes | repro a (env override). |
| `env.CYBER_REPRO_B` | string | unset | any string | yes | repro b (env override). |
| `env.CYBER_SIDECHAT_DB` | path | unset | path | no | grounded side-chat control db (env override). |
| `env.CYBER_WORKSPACE_DB` | path | unset | path | no | workspace db (env override). |

## cockpit

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_MCP_RING_PATH` | path | unset | path | no | mcp ring path (env override). |
| `env.CYBER_TELEMETRY_RING` | string | unset | any string | no | telemetry ring (env override). |

## cognitive

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_FAULT_AT` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | yes | fault at (env override). |
| `env.CYBER_ISA_RUNG` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | isa rung (env override). |
| `env.CYBER_KEY_EPOCH_DURABILITY_LOG` | path | unset | path | no | key epoch durability log (env override). |
| `env.CYBER_MCTS_BSVGD` | bool | code-default | 0\|1 | no | enable branching svgd in mcts exploration (env override). |
| `env.CYBER_MCTS_INTERFERENCE` | bool | code-default | 0\|1 | no | mcts interference (env override). |
| `env.CYBER_MCTS_PUCT_ONLY` | bool | code-default | 0\|1 | no | mcts puct only (env override). |
| `env.CYBER_VACUITY_AUDIT` | string | unset | any string | no | vacuity audit (env override). |

## conductor

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `conductor.max_nodes` | nodes | 64 | [4, 256] | no | Conductor DAG node ceiling per plan; the seal dial raises it on truncation. |
| `conductor.max_parallel` | nodes | 2 | [1, 256] | no | Conductor DAG nodes allowed to execute at once. |

## context

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `context.default_reserve_tokens` | tokens | 8192 | [0, 1048576] | no | Tokens reserved out of the window for the response and tool output. |
| `context.default_window_tokens` | tokens | 131072 | [1024, 16777216] | no | Policy-default model window when neither configuration nor discovery supplied one. |
| `context.high_water_fraction` | fraction | 0.75 | [0, 1] | no | Informational high-water mark as a fraction of the usable budget. |

## control

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_ADAPTIVE_TUNER` | bool | 0 | 0\|1\|true\|on\|yes | no | enable bounded adaptive runtime load tuning with telemetry/history (static profile when off; env override). |
| `env.CYBER_ADMISSION_AGENTS` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | admission agents (env override). |
| `env.CYBER_ADMISSION_AGENT_PLANE` | string | unset | any string | no | admission agent plane (env override). |
| `env.CYBER_ADMISSION_CPU_WORKERS` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | admission cpu workers (env override). |
| `env.CYBER_ADMISSION_PHYSICAL_CORES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | admission physical cores (env override). |
| `env.CYBER_ADMISSION_P_EMG_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | admission p emg bytes (env override). |
| `env.CYBER_ADMISSION_RSS_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | admission rss bytes (env override). |
| `env.CYBER_ADMISSION_WORKERS` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | admission workers (env override). |
| `env.CYBER_CHAT_SESSIONS_DB` | path | unset | path | no | chat sessions db (env override). |
| `env.CYBER_CLOUD_ESCALATION_ONLY` | bool | 0 | 0\|1 (also on/true/yes) | no | campaign local-first guard: when a local model fits a normal dispatch, do not fail over to cloud on local rejection; explicit strict cloud escalation and no-local-fit contexts remain eligible (env override). |
| `env.CYBER_CONDUCTOR_INTENT_KEY` | path | unset | path | no | conductor intent key (env override). |
| `env.CYBER_CONTEXT_WINDOW_TOKENS` | tokens | code-default | 0..18446744073709551615 (consumer clamps) | no | context window tokens (env override). |
| `env.CYBER_CONVERSATION_DAG_WAL` | path | unset | path | no | conversation DAG mirror WAL path; unset leaves the mirror disabled (env override). |
| `env.CYBER_CORPUS_ROOT` | path | unset | path | no | corpus root (env override). |
| `env.CYBER_DEV_CMD_TIMEOUT_MS` | ms | code-default | 0..18446744073709551615 (consumer clamps) | no | dev cmd timeout ms (env override). |
| `env.CYBER_DIAG_DISABLE_PMU` | string | unset | any string | no | diag disable pmu (env override). |
| `env.CYBER_DISPATCH_LEDGER_DB` | path | unset | path | no | dispatch ledger db (env override). |
| `env.CYBER_DISTILL_POST_SEAL` | string | unset | any string | no | distill post seal (env override). |
| `env.CYBER_ENGINEERING_POOL_DB` | path | unset | path | no | engineering pool db (env override). |
| `env.CYBER_ENGINEERING_POOL_MERGE` | bool | code-default | 0\|1 | no | engineering pool merge (env override). |
| `env.CYBER_ENGINEERING_POOL_MERGE_VERDICT` | string | unset | any string | no | engineering pool merge verdict (env override). |
| `env.CYBER_ENGINEERING_POOL_REPO_ROOT` | string | unset | any string | no | engineering pool repo root (env override). |
| `env.CYBER_ENGINEERING_POOL_WORKTREE_BASE` | string | unset | any string | no | engineering pool worktree base (env override). |
| `env.CYBER_FORAGE_RECEIPT` | string | unset | any string | no | forage receipt (env override). |
| `env.CYBER_HOMEOSTASIS_FROZEN` | bool | code-default | 0\|1 | no | homeostasis frozen (env override). |
| `env.CYBER_HOMEOSTATIC_ROUTER` | bool | 0 | 0\|1\|on\|true\|enforce | no | opt-in homeostatic runtime router seam in ModelRouter::choose (default off identity; env override). |
| `env.CYBER_HOMEOSTATIC_ROUTER_CONFIG` | path | unset | path | no | profile TSV path required when CYBER_HOMEOSTATIC_ROUTER is enabled (fail-closed if missing/unreadable; env override). |
| `env.CYBER_HYBRID_ROUTER` | bool | 0 | 0\|1 (also on/true/enforce) | no | hybrid L2 router enforcement in production model selection (advisory when off; env override). |
| `env.CYBER_INTENT_QUEUE` | path | unset | path | no | intent queue (env override). |
| `env.CYBER_LLAMA_ALLOW_SLEEP_WINDOW` | bool | 0 | 0\|1 (also on/true/yes) | no | legacy quiet-hours one-shot override admitting local model work during [21:00,09:00) (fail-closed when off; env override). |
| `env.CYBER_LLAMA_CANARY_GGUF` | path | unset | path | no | gguf path for tier-a libllama canary (env override). |
| `env.CYBER_LLAMA_DEV_MODE` | bool | code-default | 0\|1\|on\|true\|yes | no | quiet-hours dev mode override (env override). |
| `env.CYBER_LLAMA_DEV_MODE_FILE` | path | code-default | path | no | dev mode state file (default $HOME/.config/cyber-llama/dev_mode; env override). |
| `env.CYBER_LLAMA_ENDPOINT` | string | code-default | url | no | cyber-llama endpoint override (env override). |
| `env.CYBER_LLAMA_LIB` | path | unset | path | no | explicit libllama.so path override (env override). |
| `env.CYBER_LSP_BINS` | string | unset | any string | no | lsp bins (env override). |
| `env.CYBER_P6_LEDGER` | path | unset | path | no | per-campaign independent P6 ledger path override (default .cyber/p6_independent_receipts.jsonl; env override). |
| `env.CYBER_PREFIX_CACHE_DB` | path | unset | path | no | prefix cache db (env override). |
| `env.CYBER_PROFILE_PATH` | path | $HOME/.cyber/profile.toml | path | no | local profile settings toml path (fail-closed when invalid; env override). |
| `env.CYBER_PROVIDER_DISCOVERY` | string | unset | any string | no | provider discovery (env override). |
| `env.CYBER_SHRINK_INITIAL_HOLE_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | shrink initial hole cap (env override). |
| `env.CYBER_SHRINK_MAX_CHANGED_LINES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | shrink max changed lines (env override). |
| `env.CYBER_SHRINK_MAX_RETRIES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | shrink max retries (env override). |
| `env.CYBER_SHRINK_MIN_CHANGED_LINES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | shrink min changed lines (env override). |
| `env.CYBER_SHRINK_MIN_HOLE_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | shrink min hole cap (env override). |
| `env.CYBER_SPEC_LIVE_ADAPTIVE` | bool | 0 | 0\|1 | no | adaptive AIMD speculative draft length (env override). |
| `env.CYBER_SPEC_LIVE_ADAPTIVE_MAX` | u64 | 8 | 0..18446744073709551615 | no | adaptive draft maximum (env override). |
| `env.CYBER_SPEC_LIVE_ADAPTIVE_MIN` | u64 | 1 | 0..18446744073709551615 | no | adaptive draft minimum (env override). |
| `env.CYBER_SPEC_LIVE_ADAPTIVE_START` | u64 | 4 | 0..18446744073709551615 | no | adaptive draft starting length (env override). |
| `env.CYBER_SPEC_LIVE_DRAFT_MAX` | u64 | 4 | 0..18446744073709551615 | no | maximum draft tokens per speculative round (env override). |
| `env.CYBER_SPEC_LIVE_DRAFT_MIN` | u64 | 0 | 0..18446744073709551615 | no | minimum draft tokens per speculative round (env override). |
| `env.CYBER_SPEC_LIVE_ENABLE` | bool | 0 | 0\|1\|true | no | opt-in live speculative decoding seam default OFF (requires CYBER_SPEC_LIVE_KIND; env override). |
| `env.CYBER_SPEC_LIVE_KIND` | string | unset | draft kind name | no | speculative draft kind when live seam enabled (fail-closed if missing/unknown; env override). |
| `env.CYBER_SPEC_LIVE_MIN_HITS` | u64 | 1 | 0..18446744073709551615 | no | minimum n-gram draft hits (env override). |
| `env.CYBER_SPEC_LIVE_NGRAM_M` | u64 | 4 | 0..18446744073709551615 | no | n-gram draft value length (env override). |
| `env.CYBER_SPEC_LIVE_NGRAM_N` | u64 | 3 | 0..18446744073709551615 | no | n-gram draft key length (env override). |
| `env.CYBER_SPEC_LIVE_SEED` | u64 | code-default | 1..18446744073709551615 | no | nonzero deterministic seed for live speculative rejection sampling (env override). |
| `env.CYBER_TOKENIZER_VOCAB` | path | unset | path | no | tokenizer vocab (env override). |
| `env.CYBER_UMEM_COLD_BUDGET` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | umem cold budget (env override). |
| `env.CYBER_UMEM_COLD_EVICT` | bool | 1 | 0\|1 | no | umem cold evict (env override). |
| `env.CYBER_UMEM_COLD_MMAP` | bool | code-default | 0\|1 | no | umem cold mmap (env override). |
| `env.CYBER_UMEM_COLD_THRESHOLD` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | umem cold threshold (env override). |
| `env.CYBER_UMEM_COLD_TIER` | bool | 1 | 0\|1 | no | umem cold tier (env override). |
| `env.CYBER_UMEM_RECALL_MODE` | string | unset | any string | no | umem recall mode (env override). |
| `env.CYBER_WORKSPACE_INDEX_DB` | path | unset | path | no | workspace index db (env override). |

## core

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_ALLOW_SMT` | bool | code-default | 0\|1 | no | allow smt worker threads (env override). |
| `env.CYBER_PROBE_AGENT_HISTORY_MODE` | string | unset | any string | yes | probe agent history mode (env override). |
| `env.CYBER_PROBE_FORCE_PASS` | string | unset | any string | yes | probe force pass (env override). |
| `env.CYBER_PROBE_MCP_MODE` | string | unset | any string | yes | probe mcp mode (env override). |
| `env.CYBER_PROBE_MCP_SCRATCH` | path | unset | path | yes | probe mcp scratch (env override). |
| `env.CYBER_PROBE_RDF_MODE` | string | unset | any string | yes | probe rdf mode (env override). |
| `env.CYBER_SYSFS_ROOT` | path | unset | path | no | sysfs root (env override). |
| `env.CYBER_THREADS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | requested worker thread count (env override). |

## daemon

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBERD_FABRIC_WIRE` | bool | 1 | 0\|1 | no | fabric-ring broadcast mirror cut-wire (0 disables). |
| `env.CYBERD_FLEET_WIRE` | bool | 1 | 0\|1 | no | fleet-supervisor wiring cut-wire (0 disables). |
| `env.CYBERD_SHUTDOWN_GRACE_MS` | ms | 10000 | 100..600000 | no | supervisor shutdown grace before a controlled exit. |
| `env.CYBER_APPROVE_DESTRUCTIVE` | string | unset | any string | no | approve destructive (env override). |
| `env.CYBER_FAILURE_SEED_MAX` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | failure seed max (env override). |
| `env.CYBER_META_DEBUG` | string | unset | any string | no | meta debug (env override). |
| `env.CYBER_U17_SIGNING_KEY` | path | unset | path | no | u17 signing key (env override). |

## fleet

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_LEVI_ROUTER` | bool | 0 | 0\|1 (also on/true/enforce) | no | Levi fleet router enforcement in production model selection (advisory when off; env override). |
| `env.CYBER_SUBQ_READ_TIMEOUT_MS` | ms | code-default | 0..18446744073709551615 (consumer clamps) | no | subq read timeout ms (env override). |

## fortress

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_AIRLOCK_KEY` | string | unset | any string | no | operator airlock key (env override). |

## ingest

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_AGENT_DB_MAX_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | agent db max bytes (env override). |
| `env.CYBER_AGENT_DB_MAX_DISCOVER_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | agent db max discover bytes (env override). |
| `env.CYBER_AGENT_DB_MAX_ROWS` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | agent db max rows (env override). |
| `env.CYBER_INGEST_MAX_DB_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | ingest max db bytes (env override). |

## kg

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_WORKSPACE_REGISTRY` | path | unset | path | no | workspace registry (env override). |

## lattice

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_JOURNAL_INCREMENTAL_SHA` | string | unset | any string | no | journal incremental sha (env override). |
| `env.CYBER_LATTICE_INGEST_BATCH_FILES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice ingest batch files (env override). |
| `env.CYBER_LATTICE_JOURNAL_ARCHIVE` | path | unset | path | no | lattice journal archive (env override). |
| `env.CYBER_LATTICE_JOURNAL_COMPACT_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice journal compact bytes (env override). |
| `env.CYBER_LATTICE_MAX_FILE_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice max file mib (env override). |
| `env.CYBER_LATTICE_MAX_SCAN_FILES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice max scan files (env override). |
| `env.CYBER_LATTICE_MAX_SCAN_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice max scan mib (env override). |
| `env.CYBER_LATTICE_MEMORY_BUDGET` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice memory budget (env override). |
| `env.CYBER_LATTICE_REPLAY_MAX_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice replay max mib (env override; default bounds growth above pre-replay baseline, explicit value is an absolute RSS ceiling). |
| `env.CYBER_LATTICE_SYNC_MAX_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lattice sync max mib (env override). |
| `env.CYBER_LATTICE_TRACE` | bool | code-default | 0\|1 | no | lattice trace (env override). |
| `env.CYBER_LATTICE_WATCH_BATCH_DIRS` | string | unset | any string | no | lattice watch batch dirs (env override). |
| `env.CYBER_LSP_CHILD_RSS_CAP_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp child rss cap mib (env override). |
| `env.CYBER_LSP_POOL_CAPACITY` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp pool capacity (env override). |
| `env.CYBER_LSP_RLIMIT_AS_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp rlimit as mib (env override). |
| `env.CYBER_LSP_SANDBOX` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | lsp sandbox (env override). |
| `env.CYBER_LSP_SECCOMP_NET` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | lsp seccomp net (env override). |
| `env.CYBER_TESSERACT_LIVE_ENTITY_BUDGET` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | tesseract live entity budget (env override). |
| `env.CYBER_TESSERACT_PROJECTION_MAX_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps) | no | tesseract projection max bytes (env override). |
| `env.CYBER_TESSERACT_PROJECTION_MAX_ENTITIES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | tesseract projection max entities (env override). |

## lmstudio

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_LMSTUDIO_HOUR` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lmstudio hour (env override). |

## mcp

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_HARNESS_ROOT` | path | unset | path | no | harness root (env override). |
| `env.CYBER_ISO_FRONTIER_DB` | path | unset | path | no | iso frontier db (env override). |
| `env.CYBER_ISO_MATRIX_PATH` | path | unset | path | no | iso matrix path (env override). |
| `env.CYBER_LATTICE_LAZY_START` | string | unset | any string | no | lattice lazy start (env override). |
| `env.CYBER_MCP_CHAT_PROVIDER` | string | unset | any string | no | mcp chat provider (env override). |
| `env.CYBER_MCP_CLIENT_ROOT` | path | unset | path | no | mcp client root (env override). |
| `env.CYBER_MCP_DAEMON_DB` | path | unset | path | no | mcp daemon db (env override). |
| `env.CYBER_MCP_FLEET_DB` | path | unset | path | no | mcp fleet db (env override). |
| `env.CYBER_MCP_INBOX_PENDING_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | mcp inbox pending cap (env override). |
| `env.CYBER_MCP_MAX_MESSAGE_BYTES` | bytes | 4194304 | 0..18446744073709551615 (consumer clamps) | no | mcp max message bytes (env override). |
| `env.CYBER_MCP_MEMORY_QUERY_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | mcp memory query cap (env override). |
| `env.CYBER_MCP_REQUEST_TIMEOUT_MS` | ms | 120000 | 0..18446744073709551615 (consumer clamps) | no | mcp request timeout ms (env override). |
| `env.CYBER_MCP_TLS` | bool | code-default | 0\|1 | no | mcp TLS requested toggle (0 disables; env override). |
| `env.CYBER_MCP_TOOL_TASK` | string | unset | any string | no | default BoR task scope for MCP tools/list when params.task/scope are absent (unset/empty keeps the full tool advertisement; env override). |

## metrology

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_FUZZ_WORKER_FD` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | yes | fuzz worker fd (env override). |
| `env.CYBER_MUT_DEBUG` | string | unset | any string | yes | mut debug (env override). |
| `env.CYBER_OPERATOR_KEY_FILE` | path | unset | path | no | operator key file (env override). |
| `env.CYBER_RATCHET_DEBUG` | string | unset | any string | yes | ratchet debug (env override). |
| `env.CYBER_RATCHET_TEST_NOISE_NS_PER_N2` | string | unset | any string | yes | ratchet test noise ns per n2 (env override). |
| `env.CYBER_RECEIPT_V3_WAL` | path | unset | path | no | optional frontier WAL database path for control-ABI receipt.v3 persistence and the `cyber attest receipt-v3` default --db (unset disables persistence; env override). |
| `env.CYBER_REPRO_SKIP_BUILD` | string | unset | any string | yes | repro skip build (env override). |
| `env.CYBER_WORKSPACE_ROOT` | path | unset | path | no | workspace root (env override). |
| `mutation.min_kill_rate` | fraction | 0.85 | [0.85, 1] (honesty floor 0.85) | no | Minimum mutation kill rate a seal rule demands (hard floor 0.85). |
| `tost.mde_factor` | factor | 1 | [1, 10] (honesty floor 1) | no | Multiplier on the target axis MDE for an improve rule (floor 1.0). |

## model_tuner

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `model_tuner.batch_size.floor` | requests | 1 | [0, 1024] | no | Absolute batch-size floor; never proposed below. |
| `model_tuner.batch_size.max` | requests | 64 | [0, 1024] | no | Highest batch size the AIMD dial may reach. |
| `model_tuner.batch_size.min` | requests | 1 | [0, 1024] | no | Lowest batch size the AIMD dial may hold. |
| `model_tuner.concurrency.floor` | sessions | 1 | [0, 1024] | no | Absolute concurrency floor; never proposed below. |
| `model_tuner.concurrency.max` | sessions | 32 | [0, 1024] | no | Highest concurrency the AIMD dial may reach. |
| `model_tuner.concurrency.min` | sessions | 1 | [0, 1024] | no | Lowest concurrency the AIMD dial may hold. |
| `model_tuner.max_tokens.floor` | tokens | 256 | [0, 1048576] | no | Absolute completion-token floor; never proposed below. |
| `model_tuner.max_tokens.max` | tokens | 65536 | [0, 1048576] | no | Highest completion-token ceiling the dial may reach. |
| `model_tuner.max_tokens.min` | tokens | 256 | [0, 1048576] | no | Lowest completion-token ceiling the dial may hold. |

## oracle

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `oracle.search_width` | candidates | 64 | [8, 256] | no | Target-oracle signature search beam; the seal dial widens it on recall misses. |

## permissions

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_PERMISSION_KEY` | path | unset | path | no | permission key (env override). |

## retry

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `retry.max_attempts` | attempts | 3 | [1, 64] | no | Base attempt ceiling for the conductor's retry strategy ladder. |

## seal

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `seal.allow_unsealed` | bool | 0 | [0, 1] | no | When 1, a non-sealed cycle continues (recorded UNSEALED) instead of stopping. |
| `seal.repair_rounds` | rounds | 12 | [0, 32] | no | Repair rounds after a rejected candidate before the cycle gives up. |

## tournament

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `tournament.max_parallel` | workers | 2 | [1, 256] | no | Prototypes a divergent-search tournament may run concurrently. |

## upgrade

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_UPGRADE_DIR` | path | unset | path | no | upgrade dir (env override). |

## workflow

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_TEMPLATE_DB` | path | unset | path | no | pipeline template db (env override). |
| `env.CYBER_WF_OPERATOR_KEY` | path | unset | path | no | wf operator key (env override). |

## workspace

| Name | Type | Default | Accepted | Test-only | Description |
|---|---|---|---|---|---|
| `env.CYBER_AST_MAX_SOURCE_BYTES` | bytes | code-default | 0..18446744073709551615 (consumer clamps: 0 is ignored) | no | AST/onboarding source size cap in bytes, defaults to 8 MiB (env override). |
| `env.CYBER_CLANGD` | string | unset | any string | no | clangd (env override). |
| `env.CYBER_CLANG_BIN` | path | unset | path | no | explicit clang/clang++ binary override for project AST/CFG probes (unset uses PATH; env override). |
| `env.CYBER_COMPDB_DIR` | path | unset | path | no | compdb dir (env override). |
| `env.CYBER_LSP_ARGS` | path | unset | path | no | lsp args (env override). |
| `env.CYBER_LSP_CARGO_METADATA` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | lsp cargo metadata (env override). |
| `env.CYBER_LSP_CMAKE` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | lsp cmake (env override). |
| `env.CYBER_LSP_CMAKE_SECONDS` | seconds | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp cmake seconds (env override). |
| `env.CYBER_LSP_DISABLE` | bool | code-default | 0\|1 | no | lsp disable (env override). |
| `env.CYBER_LSP_ENABLE` | bool | code-default | 0\|1 | no | lsp enable (env override). |
| `env.CYBER_LSP_FILE_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp file cap (env override). |
| `env.CYBER_LSP_MAX_QUERIES` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp max queries (env override). |
| `env.CYBER_LSP_MAX_REPOS` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp max repos (env override). |
| `env.CYBER_LSP_MAX_SECONDS` | seconds | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp max seconds (env override). |
| `env.CYBER_LSP_PROBE_CMD` | string | unset | any string | no | LSP probe command line overriding the language pack default (env override). |
| `env.CYBER_LSP_PROGRAM` | path | unset | path | no | lsp program (env override). |
| `env.CYBER_LSP_REPO_MAX_SECONDS` | seconds | code-default | 0..18446744073709551615 (consumer clamps) | no | lsp repo max seconds (env override). |
| `env.CYBER_TS_DISABLE` | bool | code-default | 0\|1 | no | disable the Tree-sitter AST leg, keeping the native parser (env override). |
| `env.CYBER_TS_GRAMMAR_DIR` | string | unset | any string (colon-separated dirs) | no | pin the grammar search path instead of the system defaults (env override). |
| `env.CYBER_TS_RUNTIME_SO` | path | unset | path | no | pin the Tree-sitter runtime shared object instead of the libtree-sitter defaults (env override). |
| `env.CYBER_WS_BATCH_ROWS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws batch rows (env override). |
| `env.CYBER_WS_CACHE_MIB` | mib | 64 | 0..18446744073709551615 (consumer clamps) | no | ws cache mib (env override). |
| `env.CYBER_WS_CHUNK_CACHE_MIB` | mib | 64 | 0..18446744073709551615 (consumer clamps) | no | ws chunk cache mib (env override). |
| `env.CYBER_WS_CHUNK_GRACE_SECONDS` | seconds | 0 | 0..18446744073709551615 (consumer clamps) | no | ws chunk grace seconds (env override). |
| `env.CYBER_WS_CHUNK_STORE_CAP_MIB` | mib | 64 | 0..18446744073709551615 (consumer clamps) | no | ws chunk store cap mib (env override). |
| `env.CYBER_WS_COARSE_DEADLINE` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws coarse deadline (env override). |
| `env.CYBER_WS_DECISION_CAP_TOTAL` | u64 | 65536 | 0..18446744073709551615 (consumer clamps) | no | ws decision cap total (env override). |
| `env.CYBER_WS_DEFER_SYMBOL_INDEXES` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | ws defer symbol indexes (env override). |
| `env.CYBER_WS_INCREMENTAL` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | ws incremental (env override). |
| `env.CYBER_WS_LOOKUP_CAP_TOTAL` | u64 | 20000 | 0..18446744073709551615 (consumer clamps) | no | ws lookup cap total (env override). |
| `env.CYBER_WS_MAX_FILES_PER_REPO` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | ws max files per repo (env override). |
| `env.CYBER_WS_NAME_WORKERS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws name workers (env override). |
| `env.CYBER_WS_NO_PRUNE` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws no prune (env override). |
| `env.CYBER_WS_PARSE_BYTES_MIB` | mib | 4 | 0..18446744073709551615 (consumer clamps) | no | ws parse bytes mib (env override). |
| `env.CYBER_WS_PARSE_WORKERS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws parse workers (env override). |
| `env.CYBER_WS_PAYLOAD_STORE` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws payload store (env override). |
| `env.CYBER_WS_PRECOMPUTE_HASHES` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | ws precompute hashes (env override). |
| `env.CYBER_WS_PROFILE` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws profile (env override). |
| `env.CYBER_WS_PROMOTION_BATCH_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | ws promotion batch cap (env override). |
| `env.CYBER_WS_PROMOTION_SCAN_CAP` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | ws promotion scan cap (env override). |
| `env.CYBER_WS_PROMOTION_WINDOW` | u64 | code-default | 0..18446744073709551615 (consumer clamps) | no | ws promotion window (env override). |
| `env.CYBER_WS_REF_BATCH` | u64 | 512 | 0..18446744073709551615 (consumer clamps) | no | ws ref batch (env override). |
| `env.CYBER_WS_REF_WORKERS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws ref workers (env override). |
| `env.CYBER_WS_REPO_BYTES_MIB` | mib | 64 | 0..18446744073709551615 (consumer clamps) | no | ws repo bytes mib (env override). |
| `env.CYBER_WS_REPO_CHUNK` | u64 | 32 | 0..18446744073709551615 (consumer clamps) | no | ws repo chunk (env override). |
| `env.CYBER_WS_REPO_EQUAL_SLICE` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws repo equal slice (env override). |
| `env.CYBER_WS_REPO_QUEUE_FILES` | u64 | 2048 | 0..18446744073709551615 (consumer clamps) | no | ws repo queue files (env override). |
| `env.CYBER_WS_REPO_WORKERS` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws repo workers (env override). |
| `env.CYBER_WS_SECRET_SCAN` | bool | 1 | 0\|1 | no | ws secret scan (env override). |
| `env.CYBER_WS_SHARDED` | u64 | 0 | 0..18446744073709551615 (consumer clamps) | no | ws sharded (env override). |
| `env.CYBER_WS_SHARDS` | u64 | 2 | 0..18446744073709551615 (consumer clamps) | no | ws shards (env override). |
| `env.CYBER_WS_SHARD_CACHE_MIB` | mib | code-default | 0..18446744073709551615 (consumer clamps) | no | ws shard cache mib (env override). |
| `env.CYBER_WS_STRUCTURED_SIGNATURES` | bool | 1 | 0\|1 | no | ws structured signatures (env override). |
| `env.CYBER_WS_SYMBOL_STAGE` | u64 | 1 | 0..18446744073709551615 (consumer clamps) | no | ws symbol stage (env override). |

