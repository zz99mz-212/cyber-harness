#pragma once

/*
 * Plan 24 (first slice): machine-readable capability registry + self-check.
 *
 * A capability is a claim that a mechanism runs in a shipped binary. The
 * registry records the claim and the entry point that is supposed to reach
 * it; the self-check re-runs a probe for every claim and refuses to count a
 * claim as admissible unless the probe proves it.
 *
 * Anti-smokescreen rules (enforced in run_self_check):
 *   - admissible  == (effective state is Exercised or Observed) && probe passed
 *   - NoData is never a pass by itself. A NoData entry may only become
 *     admissible when its probe actually proves the capability, in which case
 *     the report records the effective state as Exercised. Otherwise it stays
 *     NODATA with its machine reason.
 *   - a capability that claims Reachable/Exercised/Observed but whose probe
 *     fails is a hard failure (the process exits 2), never a silent pass.
 *   - Exercised/Observed evidence must carry a 64-hex receipt over the
 *     observed post-state. Process-local runtime evidence recorded by a
 *     shipped path is held to the same rule: its recorder must hand back the
 *     receipt of the artifact it persisted, otherwise it is reported as
 *     NODATA:runtime-evidence and never counted admissible. A probe that
 *     returns pass without a receipt is downgraded to
 *     NoData:no-evidence-receipt - a bool is not evidence. A 63-hex or
 *     non-hex receipt is refused with a typed NODATA:malformed-receipt:<why>.
 *   - NoData always carries a typed reason; a reasonless NoData is a failure.
 *   - Failed is a terminal state distinct from NoData: it is never admissible
 *     and is counted in failures, never in nodata.
 *   - Observed requires a Canary probe with persisted (receipted) evidence;
 *     a canary that ran without a receipt is at most Exercised.
 *
 * The canonical JSON form is sorted-key, whitespace-free, and hashed with
 * SHA-256 so a receipt can bind to an exact registry.
 */

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::capability {

/* Declared -> Reachable -> Exercised -> Observed is the evidence ladder.
 *
 * Two terminal states are never admissible:
 *   NoData - honest absence, always with a typed reason (never a zero/guess).
 *   Failed - a claim that was disproved, a probe that reported RED, or an
 *            entry that violates the state machine. Failed is DISTINCT from
 *            NoData: it is counted in `failures`, never in `nodata`, and it is
 *            never counted as admissible. */
enum class CapState { Declared, Reachable, Exercised, Observed, NoData, Failed };

const char* cap_state_name(CapState state) noexcept;

/* Probe taxonomy (Plan 24 / R34-03).
 *
 * Every capability declares the strongest probe it has. A probe returns the
 * highest evidence state it can actually prove; a claim above that evidence is
 * a hard failure.
 *
 *   EntryPoint - the CLI/MCP/daemon entry exists in the shipped binary and is
 *                reachable. Proves at most Reachable. It is liveness, NOT a
 *                call path.
 *   CallPath   - a process-local flag that only the real code path sets when it
 *                executes. Proves Exercised.
 *   Canary     - a receipt persisted AND telemetry pushed in this process.
 *                Proves Observed; a path that ran without the receipt proves
 *                Exercised.
 *   Behaviour  - an observable side effect of the path (a DB row, a ring frame,
 *                a file artifact, a driven MCP tool). Proves Exercised.
 *   Symbol     - a symbol-table/liveness query. It proves NOTHING (Declared) and
 *                is informational only: it may never promote a capability.
 *
 * Rules enforced by run_self_check:
 *   - a failure is ONLY a capability that CLAIMS Reachable/Exercised/Observed
 *     that its probe cannot prove;
 *   - NoData is never a failure and never a pass by itself;
 *   - only Exercised/Observed are admissible;
 *   - a Symbol probe can never move a capability off NoData.
 */
enum class ProbeKind { EntryPoint, CallPath, Canary, Behaviour, Symbol };

const char* probe_kind_name(ProbeKind kind) noexcept;

/* Anti-vacuity harness for mutating probes.
 *
 * A probe that returns a constant verdict without changing any observable
 * state proves nothing: it would pass identically on an empty implementation.
 * `run_mutation_probe` takes a digest of the observable state BEFORE the
 * mutation, runs the mutation, and takes the digest AFTER it. Identical
 * digests are `RED:vacuous-probe` (never a pass); a changed post-state yields
 * `OK:mutated` plus a 64-hex receipt binding both digests.
 *
 * A null callback is typed absence (`NODATA:no-probe-evidence`), never a
 * silent true/false. A digest that is not 64-hex is a typed error. */
struct MutationProbeResult {
    bool        proved = false;
    std::string verdict;      /* "OK:mutated" | "RED:vacuous-probe" | "NODATA:<reason>" */
    std::string pre_digest;   /* 64-hex state digest before the mutation */
    std::string post_digest;  /* 64-hex state digest after the mutation */
    std::string receipt;      /* 64-hex over (pre_digest, post_digest) when proved */
};

MutationProbeResult run_mutation_probe(const std::function<std::string()>& state_digest,
                                       const std::function<void()>&       mutate);

/* Runtime evidence for the autonomous pipeline canary.
 *
 * This is deliberately a process-local observation, not a symbol-table query:
 * a pipeline capability may only be reported as Exercised/Observed in a process
 * where the shipped pipeline mode actually ran AutonomousPipeline::run_cycle and
 * persisted its artifacts. A fresh `cyber self-check` process therefore keeps
 * the capability at NoData even though the call path exists in `cyberd`. */
enum class PipelineRuntimeState { Absent, CallPathPresent, Exercised, Observed };

const char* pipeline_runtime_state_name(PipelineRuntimeState state) noexcept;

/* Called by the shipped pipeline entry point when it starts a cycle. */
void record_pipeline_call_path() noexcept;

/* Called after run_cycle returns. Observed requires both a persisted receipt
 * and a pushed telemetry frame; otherwise the run is only Exercised.
 * `receipt_sha256` is the 64-hex digest of the persisted cycle receipt chain
 * (empty when the caller has no receipt: the evidence then stays
 * NODATA:runtime-evidence and is never admissible). */
void record_pipeline_canary(bool receipt_persisted, bool telemetry_pushed,
                            std::string_view receipt_sha256 = {}) noexcept;

PipelineRuntimeState pipeline_runtime_state() noexcept;

/* Runtime evidence for the 12-D substrate kernels.
 *
 * The HPC bivector production path (`cyber hpc-audit`) runs the substrate
 * curvature diagnostic over the live 12-axis states. The count is
 * process-local: a fresh `cyber self-check` sees zero dispatches and keeps the
 * capability at Reachable, never promoting it from a symbol. */
enum class SubstrateRuntimeState { Absent, Exercised };

const char* substrate_runtime_state_name(SubstrateRuntimeState state) noexcept;

/* Called by the shipped HPC surface after curvature_report() has actually run
 * on `planes_processed` 12-D planes. */
void record_substrate12d_dispatch(uint32_t planes_processed) noexcept;

uint64_t substrate12d_dispatch_count() noexcept;
SubstrateRuntimeState substrate_runtime_state() noexcept;

/* Runtime evidence for the clean-room transfer ledger.
 *
 * `cyber transfer-check` is the shipped entry point. The state is process-local
 * so `cyber self-check` can only report it after a real transfer check ran in
 * the same process. Observed additionally requires a transfer receipt. */
enum class TransferRuntimeState { Absent, Exercised, Observed };

const char* transfer_runtime_state_name(TransferRuntimeState state) noexcept;

/* `receipt_sha256` is the 64-hex receipt of the transfer check that ran
 * (empty = no receivable artifact: Exercised but never admissible). */
void record_transfer_check_canary(bool receipt_emitted,
                                  std::string_view receipt_sha256 = {}) noexcept;
TransferRuntimeState transfer_runtime_state() noexcept;

/* Runtime evidence for self-upgrade sovereignty.
 *
 * `cyber upgrade <leg>` is the shipped entry point. The state is process-local
 * so `cyber self-check` can only report it after a real upgrade leg ran in the
 * same process. Observed additionally requires a persisted upgrade receipt. */
enum class UpgradeRuntimeState { Absent, Exercised, Observed };

const char* upgrade_runtime_state_name(UpgradeRuntimeState state) noexcept;

/* `receipt_sha256` is the 64-hex receipt the upgrade leg persisted (empty =
 * the leg ran without a receivable receipt: Exercised, never admissible). */
void record_upgrade_canary(bool receipt_persisted,
                           std::string_view receipt_sha256 = {}) noexcept;
UpgradeRuntimeState upgrade_runtime_state() noexcept;

/* Runtime evidence for the trainable math/physics generative loop.
 *
 * `cyber discover --generative` is the shipped entry point. The state is
 * process-local so `cyber self-check` can only report it after a real
 * propose -> verify -> archive -> retrain loop ran in the same process.
 * Observed additionally requires a persisted receipt and a pushed telemetry
 * frame; a loop that only printed its summary is Exercised. */
enum class GenerativeRuntimeState { Absent, Exercised, Observed };

const char* generative_runtime_state_name(GenerativeRuntimeState state) noexcept;

/* Called after run_propose_verify_learn returned. Never derived from a symbol.
 * `receipt_sha256` is the 64-hex digest of the persisted loop receipt (empty =
 * no receivable artifact: Exercised, never admissible). */
void record_generative_discovery_canary(bool receipt_persisted,
                                        bool telemetry_pushed,
                                        std::string_view receipt_sha256 = {}) noexcept;
GenerativeRuntimeState generative_discovery_runtime_state() noexcept;

/* Runtime evidence for the Plan 32-39 and Wave 4 frontier/bridge canaries.
 *
 * Process-local only: in a fresh process all canary capabilities stay
 * CapState::NoData (`canary-not-run-in-this-process`, or
 * `NODATA:tier-a-probe-not-requested` for the opt-in
 * `bridge.tier_a_libllama` live probe) until their real in-process canary
 * check runs and records a receipt, or record_frontier_canary() is called
 * explicitly for that exact id. A canary that records a state without a
 * stored 64-hex receipt is reported as NODATA:runtime-evidence and is never
 * counted admissible. */
bool record_frontier_canary(std::string_view cap_id, bool receipt_persisted,
                            bool telemetry_observed) noexcept;
bool frontier_canary_promoted(std::string_view cap_id) noexcept;
int  run_frontier_canaries(bool include_tier_a_libllama = false);

/* Tier-A libllama self-check probe binding (Plan 05 P05-INPROC-LIBLLAMA):
 * default GGUF resolution (CYBER_LLAMA_CANARY_GGUF, then local LFM2/nomic
 * model candidates), auto-enable decision for the shipped self-check (model
 * available or libllama linked into this process), and the typed last-failure
 * reason used by the capability manifest when the probe ran without
 * producing real model-load + decode evidence. */
std::string tier_a_libllama_default_gguf_path();
bool tier_a_libllama_probe_auto_enabled() noexcept;
const char* tier_a_libllama_probe_nodata_reason() noexcept;

struct Capability {
    std::string              id;                 /* stable dotted id */
    std::string              entry_point;        /* shipped binary / surface */
    std::string              production_binary;  /* binary the path is proven in */
    std::string              telemetry;           /* metric name or NODATA:<reason> */
    std::vector<std::string> test_ids;            /* tests alone never promote */
    CapState                 state = CapState::Declared;
    ProbeKind                probe = ProbeKind::Symbol; /* strongest evidence it has */
    std::string              nodata_reason;      /* required iff state == NoData */
};

/* Classification of one advertised MCP tool name, derived from the dispatch
 * chain in src/surfaces/cyber_mcp.cpp. An unimplemented tool is NODATA with a
 * reason; it is never a silent success. */
struct McpToolStatus {
    std::string name;
    bool        implemented = false;
    std::string nodata_reason; /* empty iff implemented */
};

/* The advertised MCP tools in advertisement order: the canonical table plus
 * any tool registered at runtime from the v3 catalog (see below). */
const std::vector<McpToolStatus>& mcp_tool_status();

/* Argument type of one declared MCP tool argument. */
enum class McpArgType { String, Integer, Number, Boolean, Array };

/* One argument in a canonical tool's input schema. `enum_csv` is a
 * comma-separated closed set (nullptr = unconstrained); `items_type` is the
 * element type name for an Array (nullptr otherwise). */
struct McpArgSpec {
    const char* name;
    McpArgType  type;
    bool        required;
    const char* enum_csv;
    const char* items_type;
};

/* Full JSON inputSchema for an advertised tool:
 *   {"type":"object","properties":{...},"required":[...],
 *    "additionalProperties":false}
 * The reserved envelope argument `client_id` is declared on every tool (it is
 * consumed at the dispatch boundary and never reaches a handler). Returns an
 * empty string for an unknown tool. */
std::string mcp_tool_input_schema(std::string_view name);

/* Registers a tool declared outside the canonical table (the v3 catalog) so
 * dispatch and self-check classify it exactly like a canonical tool.
 *
 * `input_schema_json` must be a non-empty JSON object schema; the reserved
 * `client_id` envelope argument is added when absent. Registration is
 * idempotent per name: a duplicate name, an empty name or an unparsable schema
 * returns false and registers nothing (never a schema-less tool). The
 * canonical table itself is never modified, so a plain library process still
 * advertises exactly the compiled-in set. */
bool register_mcp_tool(std::string name, std::string description, bool implemented,
                       std::string nodata_reason, std::string input_schema_json);

class CapabilityRegistry {
public:
    void add(Capability capability);

    const std::vector<Capability>& all() const noexcept { return capabilities_; }

    /* Sorted-key, whitespace-free canonical JSON of every capability. */
    std::string to_canonical_json() const;

    /* SHA-256 over to_canonical_json(). */
    std::string sha256_hex() const;

private:
    std::vector<Capability> capabilities_;
};

/* Per-probe-kind tally for the self-check summary. */
struct ProbeKindSummary {
    ProbeKind kind = ProbeKind::Symbol;
    size_t    total = 0;
    size_t    proved = 0;     /* evidence >= Reachable */
    size_t    nodata = 0;     /* effective state is NoData */
    size_t    admissible = 0; /* effective state is Exercised/Observed and proved */
};

struct SelfCheckReport {
    bool                     ok = false;
    size_t                   total = 0;
    size_t                   admissible = 0;
    size_t                   nodata = 0;
    std::vector<std::string> failures;
    std::vector<ProbeKindSummary> by_probe_kind;
    std::string              rule;      /* the failure rule in one line */
    int                      exit_code = 0; /* 0 when ok, 2 when a claim failed */
    std::string              json;      /* canonical JSON of the report */
};

struct SelfCheckProbes {
    /* EntryPoint: proves that an entry point is a live shipped surface. */
    std::function<bool(const std::string& entry_point)> entry_point_live;
    /* Behaviour: proves that an advertised MCP tool really executes. */
    std::function<bool(const std::string& tool)> mcp_tool_executes;
    /* Informational symbol-graph query. Never consulted to promote: a symbol
     * is not a call path. */
    std::function<bool()> pipeline_wired_in_daemon;
    /* Real-path probes, keyed by capability id. A capability with no callback
     * here stays NoData rather than falling back to a symbol. */
    std::function<bool(const std::string& capability_id)> call_path;
    std::function<bool(const std::string& capability_id)> behaviour;
    std::function<bool(const std::string& capability_id)> canary;

    /* Receipt-returning variants: a 64-hex SHA-256 over the concrete post-state
     * the probe observed (the captured MCP JSON-RPC exchange, the WAL bytes
     * written and read back, the PCSR query digest, ...). When set they take
     * precedence over the bool callback above. A bool pass without a receipt is
     * downgraded to NoData:no-evidence-receipt, so a vacuous probe can never
     * promote a capability. */
    std::function<std::string(const std::string&)> mcp_tool_evidence;
    std::function<std::string(const std::string&)> call_path_evidence;
    std::function<std::string(const std::string&)> behaviour_evidence;
    std::function<std::string(const std::string&)> canary_evidence;
};

/* Runs every probe and applies the anti-smokescreen rules above. */
SelfCheckReport run_self_check(const CapabilityRegistry& registry,
                               const SelfCheckProbes&     probes);

/* The shipped registry, seeded from the real subsystems of this tree. Every
 * entry that is not proven stays NoData/Reachable; nothing is marked ready by
 * default. */
CapabilityRegistry build_default_registry();

} // namespace cyber::capability
