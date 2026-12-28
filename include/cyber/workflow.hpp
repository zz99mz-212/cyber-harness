#pragma once

#include "cyber/sandbox.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::wf {

/* ============================================================================
 * General DAG workflow engine
 *
 * Arbitrary acyclic graph of typed nodes (Shell, McpTool, Model, SubWorkflow,
 * HumanApproval, NoOp). Not the 7-phase pipeline: the phase scheduler is
 * hard-wired to PhaseId P0..P6 and per-work-item leasing, which does not
 * generalise to string-keyed DAG nodes with typed payloads. The worker-loop
 * and timestamp-free canonical-receipt ideas are shared; the code is
 * independent.
 *
 * Honest limits:
 *   - In-process scheduler with a per-run thread pool. A "lease" is the
 *     per-node exclusivity flag held while the node's attempts execute; it is
 *     not persisted across processes.
 *   - Shell children ARE killed (SIGKILL) on timeout, cancellation or budget
 *     exhaustion. In-process executors (mcp/model/subworkflow/override) are
 *     not preempted; their caps are checked after return (cooperative).
 *   - McpTool / Model / SubWorkflow nodes require an executor in RunOptions;
 *     with none they are typed NODATA, never a silent pass.
 *   - Landlock enforces declared filesystem/network rights at runtime for
 *     Shell nodes. A program's own EACCES surfaces as its nonzero exit code;
 *     pre-flight declared-path checks and sandbox-setup failures are the
 *     typed capability denials. This split is documented, not hidden.
 *
 * Workflow JSON schema (unknown fields are rejected with a typed error):
 *
 *   {
 *     "id": "build-and-test", "version": "1",
 *     "max_workers": 4, "max_nodes": 4096,
 *     "budget": { "wall_ms": 0, "model_tokens": 0, "cost_microunits": 0 },
 *     "nodes": [
 *       {
 *         "id": "compile", "kind": "shell",
 *         "depends_on": ["prepare"], "retries": 1, "timeout_ms": 30000,
 *         "sandbox": true,
 *         "capability": {
 *           "fs_read": ["/src"], "fs_write": ["/tmp/out"],
 *           "network": false, "allowed_mcp_tools": ["harness_status"],
 *           "max_memory_bytes": 268435456, "max_seconds": 60
 *         },
 *         "budget": { "wall_ms": 30000, "model_tokens": 0,
 *                     "cost_microunits": 0 },
 *         "argv": ["/bin/echo", "hi"],
 *         "tool": "harness_status", "args_json": "{}",
 *         "model": "subq-savant-1.4", "prompt_ref": "prompt://x",
 *         "workflow_id": "child-wf", "prompt": "Ship it?"
 *       }
 *     ]
 *   }
 *
 * The definition hash is SHA-256 over a canonical, order-independent
 * serialization (payload, capabilities, budgets, limits). A resume or partial
 * re-run against a checkpoint written for another definition is refused.
 * ========================================================================== */

enum class NodeKind : uint8_t {
    Shell = 0,
    McpTool,
    Model,
    SubWorkflow,
    HumanApproval,
    NoOp,
};

const char* node_kind_name(NodeKind kind) noexcept;
bool        parse_node_kind(std::string_view name, NodeKind& out) noexcept;

/* --------------------------------------------- workflow lifecycle FSM --- */

/* Deterministic lifecycle FSM for one workflow run:
 *
 *   Pending -> Running <-> Paused -> Succeeded | Failed | Cancelled
 *
 * Succeeded / Failed / Cancelled are terminal: no event changes the state.
 * Re-entering the current state (Start while Running, Pause while Paused,
 * Heartbeat in any state) is an idempotent no-op logged as
 * "noop:already-<state>"; it never mutates the state.
 * An event with no legal edge is refused with
 * "RED:illegal-transition:<state>:<event>" and the state is unchanged; from a
 * terminal state every non-re-entry event is refused with
 * "RED:terminal-state:<state>:<event>".
 */
enum class WorkflowState : uint8_t {
    Pending = 0,
    Running,
    Paused,
    Succeeded,
    Failed,
    Cancelled,
    Count,
};

enum class WorkflowEvent : uint8_t {
    Start = 0,
    Pause,
    Resume,
    Complete,
    Fail,
    Cancel,
    Heartbeat,
    Count,
};

const char* workflow_state_name(WorkflowState state) noexcept;
const char* workflow_event_name(WorkflowEvent event) noexcept;
bool        workflow_state_terminal(WorkflowState state) noexcept;

enum class TransitionStatus : uint8_t { Applied = 0, ReentryNoop, Refused };
const char* transition_status_name(TransitionStatus status) noexcept;

struct TransitionRecord {
    uint64_t         seq    = 0;
    WorkflowState    from   = WorkflowState::Pending;
    WorkflowEvent    event  = WorkflowEvent::Start;
    WorkflowState    to     = WorkflowState::Pending;
    TransitionStatus status = TransitionStatus::Refused;
    std::string      reason;
};

struct TransitionResult {
    bool             ok     = false; /* Applied or ReentryNoop */
    TransitionStatus status = TransitionStatus::Refused;
    WorkflowState    state  = WorkflowState::Pending;
    std::string      reason;

    bool transitioned() const noexcept { return status == TransitionStatus::Applied; }
};

class WorkflowFsm {
public:
    explicit WorkflowFsm(WorkflowState initial = WorkflowState::Pending) noexcept
        : state_(initial) {}

    TransitionResult apply(WorkflowEvent event);

    WorkflowState state() const noexcept { return state_; }
    bool          terminal() const noexcept { return workflow_state_terminal(state_); }

    const std::vector<TransitionRecord>& trace() const noexcept { return trace_; }

    /* Canonical, timestamp-free serialization of the trace: identical event
     * sequences produce byte-identical strings. */
    std::string trace_canonical() const;

private:
    WorkflowState                 state_;
    uint64_t                      seq_ = 0;
    std::vector<TransitionRecord>  trace_;
};

/* ---------------------------------------------------- capabilities ------ */

/* What a node may do. Enforced for Shell nodes with Landlock (filesystem,
 * network) plus pre-flight checks (declared paths, MCP tools, time), and
 * checked cooperatively for in-process executors. */
struct CapabilityManifest {
    std::vector<std::string> fs_read;
    std::vector<std::string> fs_write;
    bool                     network = false;
    std::vector<std::string> allowed_mcp_tools;
    uint64_t                 max_memory_bytes = 0; /* 0 = no cap */
    uint64_t                 max_seconds      = 0; /* 0 = no cap */

    bool        empty() const;
    std::string canonical() const;
};

/* Budgets: 0 means "unlimited" for that resource. */
struct Budget {
    uint64_t wall_ms         = 0;
    uint64_t model_tokens    = 0;
    uint64_t cost_microunits = 0;

    bool     empty() const { return wall_ms == 0 && model_tokens == 0 && cost_microunits == 0; }
    std::string canonical() const;
};

struct NodeSpec {
    std::string             id;
    NodeKind                kind = NodeKind::NoOp;
    std::vector<std::string> depends_on;

    /* Shell: argv only, NEVER a shell string. argv[0] is the executable. */
    std::vector<std::string> argv;

    std::string tool_name;      /* McpTool */
    std::string tool_args_json; /* McpTool */
    std::string model;          /* Model */
    std::string prompt_ref;     /* Model */
    std::string subworkflow_id; /* SubWorkflow */
    std::string approval_prompt;/* HumanApproval */

    uint32_t retries    = 0; /* extra attempts after the first */
    uint64_t timeout_ms = 0; /* per attempt; 0 = no timeout */
    bool     sandbox    = false;

    CapabilityManifest capability;
    Budget             budget;

    /* Runtime steering overlays. These are filled in by the conductor when a
     * step is leased and are deliberately excluded from definition_hash():
     * steering changes how a run proceeds, never what the workflow is. */
    std::vector<std::string> appended_instructions;
    std::string              assigned_executor;
};

struct WorkflowDef {
    std::string           id;
    std::string           version = "1";
    std::vector<NodeSpec> nodes;
    uint32_t              max_workers = 4;
    uint32_t              max_nodes   = 4096;
    Budget                budget;

    /* SHA-256 hex of the canonical definition. */
    std::string definition_hash() const;

    /* Union of every node manifest (set union; network OR; max memory and
     * max seconds are the maxima any single node may hold). */
    CapabilityManifest workflow_manifest() const;
    std::string        manifest_sha256() const;

    /* Typed validation: unique non-empty ids, existing dependencies, no
     * cycles, kind payload requirements, node count, capability sanity. */
    bool validate(std::string* err) const;
};

/* Dependency-free JSON loader (hand-written scanner, no regex, no library). */
bool load_workflow_json(std::string_view json, WorkflowDef& out, std::string* err);
bool load_workflow_file(const std::string& path, WorkflowDef& out, std::string* err);

class WorkflowBuilder {
public:
    explicit WorkflowBuilder(std::string id, std::string version = "1");

    WorkflowBuilder& limits(uint32_t max_workers, uint32_t max_nodes = 4096);
    WorkflowBuilder& budget(Budget b);
    WorkflowBuilder& add(NodeSpec node);
    WorkflowBuilder& shell(std::string id, std::vector<std::string> argv,
                           std::vector<std::string> deps = {}, bool sandbox = false);
    WorkflowBuilder& noop(std::string id, std::vector<std::string> deps = {});
    WorkflowBuilder& approval(std::string id, std::string prompt,
                              std::vector<std::string> deps = {});
    WorkflowBuilder& mcp_tool(std::string id, std::string tool, std::string args_json,
                              std::vector<std::string> deps = {});
    WorkflowBuilder& model(std::string id, std::string model, std::string prompt_ref,
                           std::vector<std::string> deps = {});
    WorkflowBuilder& sub_workflow(std::string id, std::string workflow_id,
                                  std::vector<std::string> deps = {});

    WorkflowDef build(std::string* err) const;

private:
    WorkflowDef def_;
};

/* ------------------------------------------------------- receipts ------- */

struct NodeReceipt {
    std::string node_id;
    NodeKind    kind = NodeKind::NoOp;
    uint64_t    started_ns  = 0;
    uint64_t    finished_ns = 0;
    int         rc          = 0;
    std::string verdict;       /* "OK" | "RED:<rc>" | "NODATA:<reason>" */
    std::string output_sha256; /* SHA-256 of the captured node output */
    uint32_t    attempts = 0;

    /* Budget accounting at seal time (workflow running totals). */
    uint64_t    wall_ms              = 0;
    uint64_t    tokens_used          = 0;
    uint64_t    cost_microunits      = 0;
    uint64_t    total_wall_ms        = 0;
    uint64_t    total_tokens         = 0;
    uint64_t    total_cost_microunits = 0;

    std::string provider; /* Model nodes: provider actually used */
    std::string model;    /* Model nodes: model actually used */

    bool        speculative = false;
    std::string receipt_sha256; /* sealed over the timestamp-free receipt */
};

class CancelToken {
public:
    void cancel() noexcept { flag_.store(true, std::memory_order_release); }
    bool cancelled() const noexcept { return flag_.load(std::memory_order_acquire); }

private:
    std::atomic<bool> flag_{false};
};

/* HumanApproval rendezvous. approve()/reject() may be called from any thread. */
class ApprovalGate {
public:
    void approve(std::string node_id, std::string token);
    void reject(std::string node_id, std::string reason);

    bool wait(std::string_view node_id, uint64_t timeout_ms, CancelToken* cancel,
              bool& approved, std::string& token);

private:
    struct Decision {
        bool        decided  = false;
        bool        approved = false;
        std::string token;
    };
    std::mutex                     mu_;
    std::condition_variable        cv_;
    std::map<std::string, Decision> decisions_;
};

/* ------------------------------------------------- signed approval ------ */

inline constexpr const char* kOperatorKeyEnv = "CYBER_WF_OPERATOR_KEY";
inline constexpr const char* kWorkflowManifestNodeId = "*workflow-manifest*";

std::string operator_key_from_env();

/* SHA-256 of the approval payload (the prompt) bound into the token. */
std::string approval_payload_sha(const NodeSpec& node);

/* Token envelope: "v1:<node_tag>:<payload_tag>:<hmac_hex>" where the tags are
 * the first 16 hex chars of SHA-256(node_id) / payload_sha, and hmac_hex is
 * HMAC-SHA256(operator_key, definition_sha + "|" + node_id + "|" + payload_sha).
 * A token for another node or payload is rejected with a distinct reason. */
std::string make_approval_token(std::string_view operator_key,
                                std::string_view definition_sha, const NodeSpec& node);

struct ApprovalCheck {
    bool        ok = false;
    std::string reason; /* "ok" | "key-missing" | "token-missing" |
                           "wrong-node" | "wrong-payload" | "bad-hmac" |
                           "malformed-token" */
};
ApprovalCheck verify_approval_token(std::string_view token,
                                    std::string_view operator_key,
                                    std::string_view definition_sha,
                                    const NodeSpec& node);

std::string make_manifest_token(std::string_view operator_key,
                               std::string_view definition_sha,
                               std::string_view manifest_sha);

/* --------------------------------------------------------- steering ----- */

/* Conductor control over a live run. Commands are validated, signed, queued
 * and only applied at a safe boundary (between steps), never mid-step. */
enum class SteeringKind : uint8_t {
    Pause = 0,
    Resume,
    Cancel,
    Reprioritize,
    Reassign,
    AppendInstruction,
    IncreaseBudget,
    Count,
};

const char* steering_kind_name(SteeringKind kind) noexcept;

struct SteeringCommand {
    SteeringKind kind = SteeringKind::Pause;
    std::string  target_id; /* a node id, or the workflow id for run-wide ops */
    int          priority    = 0;
    std::string  payload;   /* instruction text / executor name / budget resource */
    uint64_t     budget_delta = 0;
    std::string  signer;
    std::string  signature;
    uint64_t     seq = 0;
};

/* Canonical message bound by the signature, and the HMAC-SHA256 envelope over
 * it with the operator key (the same key used for approvals). */
std::string steering_signing_message(const SteeringCommand& cmd);
std::string make_steering_signature(std::string_view operator_key,
                                    const SteeringCommand& cmd);

/* ------------------------------------------------------ execution ------- */

struct NodeOutcome {
    int         rc = 0;
    std::string output;
    std::string verdict; /* optional typed override, e.g. "NODATA:timeout" */
    uint64_t    tokens_used     = 0;
    uint64_t    cost_microunits = 0;
    std::string provider;
    std::string model;
};

using NodeRunFn = std::function<NodeOutcome(const NodeSpec&)>;

struct SpeculationOptions {
    bool     enabled         = false;
    uint32_t max_speculative = 1; /* concurrently running speculative nodes */
};

struct RunOptions {
    std::string checkpoint_path;
    bool        resume = false;
    /* Partial re-run: re-execute this node and its descendants, reuse the
     * ancestor receipts. Requires resume + checkpoint_path. */
    std::string resume_from;

    CancelToken*  cancel    = nullptr;
    ApprovalGate* approvals = nullptr;
    std::map<std::string, std::string> approval_tokens; /* node id -> envelope */

    /* Whole-workflow manifest approval (required when the union manifest is
     * non-empty). Token = make_manifest_token(key, def_sha, manifest_sha). */
    std::string manifest_approval_token;
    /* Empty = read kOperatorKeyEnv from the environment. */
    std::string operator_key;

    /* Embedding hooks. override_executor replaces kind dispatch for every
     * node except HumanApproval (always gate/token driven). */
    NodeRunFn override_executor;
    NodeRunFn mcp_tool_executor;
    NodeRunFn model_executor;
    NodeRunFn sub_workflow_executor;

    cyber::sandbox::LandlockPolicy sandbox_policy;
    bool                           sandbox_policy_set = false;

    SpeculationOptions speculation;
    uint32_t           retry_backoff_ms = 10;
    uint32_t           max_workers      = 0; /* 0 = WorkflowDef::max_workers */
};

class WorkflowRunner {
public:
    explicit WorkflowRunner(WorkflowDef def);

    /* Returns false only for a structural failure (deadlock, cancellation,
     * checkpoint/approval refusal); node failures live in their receipts. */
    bool run(const RunOptions& opts, std::string* err);

    const std::vector<NodeReceipt>& receipts() const noexcept { return receipts_; }

    /* Deterministic replay view: receipts sorted by node id, wall timestamps
     * zeroed and running totals recomputed in that deterministic order. */
    std::vector<NodeReceipt> replay() const;

    const std::string& last_error() const noexcept { return last_error_; }

    /* Validate + enqueue a steering command. Applied at the next safe
     * boundary by the run loop. Returns false with a typed reason on refusal
     * (bad signature, unknown target, invalid kind). */
    bool steer(SteeringCommand cmd, std::string* err);

    /* Node ids currently executing (leased), sorted. Thread-safe: may be
     * queried from an executor while the run is in flight. */
    std::vector<std::string> active() const;

    /* Append-only ledger of every applied steering command, one line each,
     * in application order with a monotonic seq number. */
    std::string steering_ledger() const;

private:
    WorkflowDef              def_;
    std::vector<NodeReceipt> receipts_;
    std::string              last_error_;

    /* Run/steering state. One mutex guards both the scheduler and the
     * steering channel so a command can never be applied mid-step. */
    mutable std::mutex        mu_;
    std::condition_variable   cv_;
    std::deque<SteeringCommand> steer_queue_;
    std::vector<std::string>  ledger_;
    uint64_t                 next_ledger_seq_ = 1;
    std::string              operator_key_;

    bool                     paused_           = false;
    bool                     cancel_requested_ = false;
    std::set<std::string>    paused_targets_;
    std::set<std::string>    cancelled_targets_;
    std::map<std::string, int> priorities_;
    std::map<std::string, std::string> reassign_;
    std::map<std::string, std::vector<std::string>> instructions_;
    std::set<std::string>    active_ids_;
};

/* ------------------------------------------------- replay verification -- */

struct ReplayVerification {
    bool        ok = false;
    size_t      first_bad_index = 0; /* valid when !ok */
    std::string reason;
};

/* Verifies a completed workflow's receipts: every node present exactly once,
 * output_sha256 well-formed, sealed receipt hash intact, rc/verdict
 * consistent, and dependencies appearing before dependents (topological
 * order). The first inconsistency is reported by index. */
ReplayVerification verify_receipts(const WorkflowDef& def,
                                   const std::vector<NodeReceipt>& receipts);

} // namespace cyber::wf
