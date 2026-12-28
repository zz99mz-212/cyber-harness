#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

/*
 * Session-per-node DAG orchestrator.
 *
 * Every DAG node is its own durable session: it gets a content-addressed
 * session id (stable across resume), an isolated context epoch, and it sees
 * ONLY the artifacts produced by its declared dependencies. The DAG is
 * scheduled topologically with a bounded ready set, retried with
 * cyber::retry::RetryController semantics, and persisted to SQLite after every
 * state transition so a crashed run resumes exactly where it stopped.
 *
 * Failure is never silent: a node that exhausts its attempts is Failed and
 * every transitive dependent is Skipped with the typed reason
 * "NODATA:upstream-failed:<node>". Cancellation cascades as
 * "NODATA:upstream-cancelled:<node>".
 *
 * Steering (pause/resume/cancel/reprioritize) is queued and applied only at a
 * safe boundary between node admissions, never mid-execution.
 *
 * Honest limits:
 *   - Executors run in-process on a bounded thread pool. A running executor is
 *     not preempted; steering affects queued nodes only (cooperative).
 *   - A per-node timeout (DagNode::timeout_ns) bounds how long the DAG WAITS
 *     for an executor, not how long the executor runs. On expiry the attempt is
 *     Failed with "NODATA:node-timeout" and the still-running executor's result
 *     is discarded. The executor is NOT killed and NOT detached: the DAG joins
 *     it before execute() returns, so it can never outlive the state it
 *     captured (a hung executor delays the return, honestly, but cannot cause
 *     use-after-free).
 *   - Artifact text is capped per artifact at kMaxArtifactBytes. A larger
 *     NodeResult artifact is refused with "NODATA:artifact-too-large:<bytes>"
 *     and is never written to SQLite, so a runaway executor cannot persist an
 *     unbounded blob.
 *   - Parallelism is bounded by DagSpec::max_parallel; the observed maximum is
 *     reported separately and is deliberately excluded from the receipt so the
 *     receipt stays deterministic.
 *   - The context epoch is an identity string assigned per node; this layer
 *     does not itself render model context.
 *
 * Durable checkpoint and resume:
 *   - Every state transition is written to SQLite (WAL, synchronous=FULL): the
 *     per-node completed/running set, attempts, artifacts, instruction and
 *     context epoch, plus the barrier registry and the preemption cursor. A
 *     node's RUNNING row is committed BEFORE its executor starts, so a crash
 *     always leaves an honest record of what was in flight.
 *   - On resume(), terminal rows (Succeeded/Failed/Skipped/Cancelled) are never
 *     re-executed. Ready/Running rows are re-admitted as Pending. A node that
 *     was RUNNING at crash time is re-executed EXACTLY ONCE and is not treated
 *     as done; the interrupted attempt still counts in `attempts`.
 *   - DagSpec::resume_cancelled is the opt-in exception: a Cancelled row is a
 *     cooperative interruption, not a failure, so on resume it (and nodes that
 *     were skipped only because an upstream was cancelled) is re-admitted as
 *     Pending. Attempts and history are kept. The default is false, which
 *     preserves the terminal-Cancelled behaviour.
 *   - Partial output is DISCARDED, never resumed: artifacts are only persisted
 *     at a terminal transition, and any artifacts present on a RUNNING row are
 *     cleared when it is re-admitted. The node restarts from its prompt (or the
 *     last instruction_next written before the attempt).
 *   - A corrupted/truncated checkpoint row is a typed refusal
 *     ("NODATA:corrupt-...", "NODATA:checkpoint-..."), never a silent partial
 *     resume or a crash. The failed resume leaves no partial state behind; the
 *     caller may start fresh with run(), which is why the refusal reason is
 *     returned rather than swallowed.
 *   - A torn WAL (garbage appended after the last commit) is recovered by
 *     SQLite: reopening restores the last valid committed checkpoint.
 *
 * Workflow composition (Plan 30 REQ-30-52, section 5.14):
 *   - A WorkflowBarrier names SessionDag node ids that must be SEALED
 *     (Succeeded with a receipt) or PARKED (Skipped with a "PARKED:..." reason)
 *     before a barred deliverable may be admitted. A barred node whose
 *     prerequisites are not settled is refused with the typed reason
 *     "BLOCKED:barrier-open".
 *   - Only higher WorkflowPriority may preempt lower priority work, and only at
 *     a node checkpoint (an admission boundary). A running executor is never
 *     interrupted; its result is always admitted or discarded whole.
 *   - serial_priority_hpc runs one deliverable at a time (barrier-scoped or
 *     globally when DagSpec::serial_priority_hpc is set).
 *   - Barrier state and the preemption cursor are persisted in the SessionDag
 *     SQLite checkpoint and restored by resume().
 */

namespace cyber::dag {

enum class NodeState { Pending, Ready, Running, Succeeded, Failed, Skipped, Cancelled, Count };

/* Stable lowercase name, e.g. "Succeeded". */
const char* node_state_name(NodeState state) noexcept;

/* Workflow priority (Plan 30 section 5.14). P0 is the most urgent. */
enum class WorkflowPriority : std::uint8_t {
    P0_SAFETY_CANARY   = 0, /* W12 boot canary / LKG rollback / quiesce */
    P1_SELF_HEAL       = 1, /* HEAD regression bisect / active counterexample */
    P2_SLA_CRITICAL    = 2, /* project with slack < 30% */
    P3_ACTIVE_EVOLVE   = 3, /* refactor / UI QA / grounded emission */
    P4_DISCOVERY_SPEC  = 4, /* research / tournament / science */
    P5_BACKGROUND_SYNC = 5, /* gap sync / distillation / proposal drain */
    Count
};

/* Stable name, e.g. "P0_SAFETY_CANARY". */
const char* workflow_priority_name(WorkflowPriority priority) noexcept;

/* A downstream deliverable's prerequisite set. Empty wait_for = always open. */
struct WorkflowBarrier {
    std::string              barrier_id;
    std::vector<std::string> wait_for;          /* node ids that must settle */
    bool                     serial_priority_hpc = false; /* one at a time */
    bool                     block_self_restart  = true;  /* drain before rc=42 */
};

/* Hard ceiling on a single artifact's text, in bytes. A NodeResult artifact
 * larger than this is refused with the typed reason
 * "NODATA:artifact-too-large:<bytes>" and is never persisted, so the state DB
 * cannot be filled by an unbounded executor blob. The reason carries the exact
 * byte count (a deterministic property of the executor's output), never a
 * wall-clock duration. */
inline constexpr std::size_t kMaxArtifactBytes = 1u << 20; /* 1 MiB */

struct DagNode {
    std::string              id;
    std::string              kind;
    std::string              prompt;
    std::vector<std::string> depends_on;
    std::vector<std::string> outputs;
    uint32_t                 max_attempts = 3;
    /* Per-attempt execution timeout in nanoseconds; 0 = none. On expiry the
     * attempt is Failed with "NODATA:node-timeout" (never retried) and every
     * dependent is skipped as upstream-failed. The executor is not
     * preemptible: it may keep running in the background and its result is
     * discarded. The value is part of the DAG's content identity, so changing
     * it invalidates a checkpoint rather than silently resuming with it. */
    uint64_t                 timeout_ns = 0;
    std::string              session_id;
    std::string              context_epoch;
    NodeState                state = NodeState::Pending;
    std::string              sha256;
    /* Scheduling priority and the barrier that gates this node's admission
     * (empty = unbarriered). Both are part of the DAG's content identity. */
    WorkflowPriority         workflow_priority = WorkflowPriority::P3_ACTIVE_EVOLVE;
    std::string              barrier_id;
};

struct DagSpec {
    std::string                 name;
    std::vector<DagNode>        nodes;
    std::size_t                 max_parallel = 2;
    uint64_t                    deadline_ns  = 0; /* absolute steady-clock ns; 0 = none */
    std::string                 seed;
    /* Declared barrier registry. Barriers may also be added at runtime with
     * SessionDag::register_barrier; the persisted checkpoint is authoritative
     * on resume. serial_priority_hpc globally forces one node at a time. */
    std::vector<WorkflowBarrier> barriers;
    bool                        serial_priority_hpc = false;
    /* Resume semantics for cooperative cancellation. When true, resume()
     * re-admits Cancelled nodes (and nodes skipped as
     * "NODATA:upstream-cancelled:*") as Pending: a cancellation is an
     * interruption, not a terminal failure. Not part of the DAG's content
     * identity. Default false. */
    bool                        resume_cancelled = false;
};

struct NodeArtifact {
    std::string node_id;
    std::string name;
    std::string sha256;
    std::string text;
};

struct NodeResult {
    bool                       ok = false;
    /* The executor observed a cooperative cancellation and stopped. The node is
     * recorded Cancelled (not Failed) and its dependents are skipped as
     * upstream-cancelled; resume_cancelled decides whether a later resume
     * retries it. */
    bool                       cancelled = false;
    std::string                nodata;
    std::vector<NodeArtifact>   artifacts;
    std::string                instruction_next;
};

using Executor =
    std::function<NodeResult(const DagNode&, const std::vector<NodeArtifact>& inputs)>;

class SessionDag {
public:
    SessionDag(DagSpec spec, Executor executor, std::string state_db);
    ~SessionDag();

    SessionDag(const SessionDag&) = delete;
    SessionDag& operator=(const SessionDag&) = delete;
    SessionDag(SessionDag&&) noexcept;
    SessionDag& operator=(SessionDag&&) noexcept;

    /* Acyclic, unique non-empty ids, every dependency exists, executor
     * present, max_parallel > 0. Sets err with a typed reason on failure. */
    bool validate(std::string* err) const;

    /* Fresh run: resets the persisted state for this DAG and executes. */
    bool run(std::string* err);

    /* Continue a previously started run from SQLite. Succeeded nodes are not
     * re-executed; Pending/Ready/Running nodes are re-admitted. */
    bool resume(std::string* err);

    /* Queue a steering command for node_id: "pause", "resume", "cancel" or
     * "reprioritize:<int>" (higher runs first). Applied at the next safe
     * boundary. Returns false for an unknown node or command. */
    bool steer(const std::string& node_id, const std::string& command);

    /* Register or replace a barrier in the live registry. Rejects an empty
     * barrier_id or a wait_for id that is not a node of this DAG with a typed
     * err. Persisted when the state DB is open. */
    bool register_barrier(WorkflowBarrier barrier, std::string* err);

    /* Typed admission check for a barrier: "" when every wait_for node is
     * SEALED (Succeeded with a receipt) or PARKED (Skipped with a
     * "PARKED:..." reason), "BLOCKED:barrier-open" otherwise, and
     * "NODATA:unknown-barrier:<id>" for an unregistered barrier. */
    std::string barrier_check(const std::string& barrier_id) const;

    /* Persisted barrier state: "open", "blocked" or
     * "NODATA:unknown-barrier:<id>". */
    std::string barrier_state(const std::string& barrier_id) const;

    /* Persisted preemption cursor: the id of the last node admitted at a
     * checkpoint (empty before the first admission). Restored by resume(). */
    std::string preemption_cursor() const;

    /* True when serial-priority HPC mode is on globally or for any barrier. */
    bool serial_priority_hpc() const;

    std::vector<DagNode> nodes() const;

    /* Canonical, deterministic JSON receipt over the whole DAG: node states,
     * attempts, session ids, context epochs, per-node sha256, artifacts and
     * typed absences. Never drops a node. */
    std::string receipt() const;

    /* Observed maximum number of concurrently executing nodes (measurement,
     * not part of the deterministic receipt). */
    std::size_t max_parallel_observed() const;

    const DagSpec& spec() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace cyber::dag
