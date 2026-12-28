#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace cyber::dev {

/* ==========================================================================
 * U09 per-node drain/checkpoint bookkeeping.
 *
 * The legacy checkpoint carries one project-wide `sla_deadline_ns` and one
 * `cycles_used`. A drain must hand off EVERY in-flight node with its own
 * values, and a node whose deadline is unknown is typed `NODATA:<reason>` -
 * never a fabricated 0. The registry below is the producer side: the daemon
 * (or a test) parks its in-flight nodes before calling the drain, the drain
 * serializes them into handoff.json as a `"nodes"` array, and
 * resume_handoff_nodes() re-adopts them with their exact uint64 values.
 *
 * Values are written as plain decimal integers plus a canonical text witness,
 * so a consumer can prove it did not round through a double (2^53) or truncate
 * to 32 bits. A truncated entry is refused, never best-effort resumed.
 * ========================================================================== */

struct ParkedNode {
    std::string node_id;         /* stable id (work id / dag node id) */
    std::string project_id;      /* owning project */
    uint64_t    cycles_used = 0;
    bool        sla_known = false;
    uint64_t    sla_deadline_ns = 0;  /* only meaningful when sla_known */
    std::string sla_reason;      /* typed NODATA when !sla_known; default sla-unset */
};

/* Process-local registry consumed by the next successful drain. */
void park_node(ParkedNode node);
void clear_parked_nodes();
std::vector<ParkedNode> parked_nodes();

/* One resumed node and its persisted receipt row. */
struct ResumedNode {
    std::string node_id;
    std::string project_id;
    uint64_t    cycles_used = 0;
    bool        sla_known = false;
    uint64_t    sla_deadline_ns = 0;
    std::string sla_reason;
    uint64_t    resumed_at_ns = 0;
    std::string sha256;         /* digest of the receipt row body */
};

struct ResumeNodesResult {
    bool                     ok = false;
    /* OK:resumed | NODATA:<reason> | RED:<reason> */
    std::string              reason;
    std::string              handoff_sha256;
    std::vector<ResumedNode> resumed;
    /* Nodes whose completion receipt already existed (a prior run adopted
     * them). They are not adopted again; the caller may mirror their
     * completion into its progress file. */
    std::vector<std::string> already_adopted;
    /* Nodes with a durable write-ahead intent row but no completion receipt:
     * the side effect may or may not have happened. Never silently skipped. */
    std::vector<std::string> uncertain_node_ids;
    std::string              receipt_path;
    std::string              intent_path;
};

/* Durable boundaries of the crash-consistent resume protocol. A test hook may
 * SIGKILL the process at any of them; production installs no hook. */
enum class ResumeCrashStage {
    IntentPersisted = 0, /* write-ahead intent row durable, adopt() not yet run */
    NodeAdopted,         /* adopt() returned true, no completion receipt yet */
    ReceiptPersisted,    /* per-node receipt durable, caller progress not yet mirrored */
    ProgressPersisted,   /* caller progress mirror durable, consumed marker not yet written */
};

const char* resume_crash_stage_name(ResumeCrashStage stage) noexcept;

/* Test-only crash injection. The hook receives the stage, the 1-based node
 * ordinal and the node id. It is called after the named write is durable. */
using ResumeCrashHook =
    std::function<void(ResumeCrashStage, std::size_t, const std::string&)>;
void set_resume_crash_hook(ResumeCrashHook hook);
void clear_resume_crash_hook();

struct ResumePolicy {
    /* A node with an intent row but no receipt is UNCERTAIN. Re-adopt it only
     * when the side effect is known to be idempotent. Default false: refuse
     * with a typed reason so an operator decides, never guess. */
    bool adopt_is_idempotent = false;
    /* Called after a node's receipt row is durable. The caller mirrors the
     * completion into its own progress file. A false return is a typed EIO,
     * but the receipt already records the node as done. */
    std::function<bool(const ParkedNode&)> on_committed;
};

/* Reads the per-node `"nodes"` array from <upgrade_dir>/handoff.json after
 * verifying its hash binding, validates every entry losslessly (all-or-
 * nothing), then calls `adopt` once per node in handoff order. Unknown
 * deadlines are adopted as typed NODATA and never block nodes that have one.
 *
 * Crash consistency: before adopting a node a write-ahead intent row
 * {handoff_sha256, node_id, intent:adopt, adopted_at_ns} is made durable in
 * resume_node_intents.jsonl, and a completion receipt in
 * resume_node_receipts.jsonl is made durable immediately after adopt()
 * returns. On the next run each node classifies as done (receipt),
 * uncertain (intent, no receipt) or not-started (neither). An uncertain node
 * is re-adopted only under ResumePolicy::adopt_is_idempotent, otherwise the
 * resume refuses with NODATA:resume-node-uncertain:<id>. */
ResumeNodesResult resume_handoff_nodes(
    const std::string& upgrade_dir,
    const std::function<bool(const ParkedNode&)>& adopt,
    const ResumePolicy& policy = {});

} // namespace cyber::dev

namespace cyber::dev {

/* ============================================================================
 * Dev mode: upgrade the harness while it runs.
 *
 * One `DevMode::tick()` inspects the watched sources, and when they changed it
 * builds, verifies, snapshots the live artifact, swaps the new artifact in
 * atomically and relaunches. Any failure before the swap leaves the artifact
 * untouched; a failed relaunch restores the snapshot byte-identically.
 *
 * Invariants:
 *   - producer != judge: the build command and the verify command are distinct;
 *   - no artifact is ever deleted, only replaced atomically or restored;
 *   - a failed cycle keeps the last-good digest, so it retries only on a NEW
 *     source change (or an explicit `force`);
 *   - absent measurements are typed `NODATA:<reason>`, never a pass.
 * ========================================================================== */

struct CommandResult {
    int         exit_code  = -1;
    std::string output;
    uint64_t    elapsed_ms = 0;
};

/* Injectable process runner. Tests pass fakes; production uses shell_runner(). */
using Runner = std::function<CommandResult(const std::string& cmd, const std::string& cwd)>;

/* The real runner: `/bin/sh -c cmd` in `cwd`, stdout+stderr captured, wall time
 * measured. The command runs in its own process group; when it exceeds the
 * hard budget (`CYBER_DEV_CMD_TIMEOUT_MS`, default 600000 ms) the whole group
 * is SIGKILLed and the result is exit 124, so a hung build can never block
 * `DevMode::tick()` forever. The per-stage budget in ArtifactSpec is then
 * checked on the returned elapsed_ms. */
Runner shell_runner();

struct ArtifactSpec {
    std::string              source_root;  /* root that watch_globs are relative to */
    std::string              build_dir;    /* where the build leaves the candidate artifact */
    std::string              artifact_path;/* the live artifact that is swapped */
    std::string              backup_dir;   /* last-known-good snapshots, never deleted */
    std::vector<std::string> watch_globs;  /* e.g. "src/[**]/[*.cpp]"; empty = every file */
    std::string              build_cmd;
    std::string              verify_cmd;
    std::string              launch_cmd;   /* empty = swap without relaunch */

    /* Bounded budgets. A command whose measured elapsed_ms exceeds its budget
     * (or that exits 124) is typed `NODATA:timeout:<stage>`. */
    uint64_t build_timeout_ms  = 600000;
    uint64_t verify_timeout_ms = 600000;
    uint64_t launch_timeout_ms = 600000;
};

struct Change {
    std::string path;    /* path relative to source_root, generic '/' form */
    std::string sha256;  /* content hash */
    uint64_t    mtime_ns = 0;
};

/* Walk watch_globs under source_root, hash every regular file, and return them
 * sorted by path. build_dir, backup_dir and artifact_path are excluded so the
 * build output can never feed back into the source digest. */
std::vector<Change> scan(const ArtifactSpec& spec);

struct DevCycleResult {
    /* The ladder a tick climbs. A tick reports the furthest state it reached;
     * a failure reports Failed / RolledBack / NoData and the reason carries the
     * trace of the stages that did run. */
    enum class State {
        NoChange = 0,
        Built,
        Verified,
        Swapped,
        Relaunched,
        RolledBack,
        Failed,
        NoData
    };
    State       state = State::NoChange;
    std::string reason;
    std::string build_log_tail;
    std::string verify_log_tail;
    std::string old_sha;  /* live artifact sha before the cycle ("" when absent) */
    std::string new_sha;  /* artifact sha after the cycle; restored sha on rollback */
    uint64_t    elapsed_ms = 0; /* sum of the measured command times */
};

const char* state_name(DevCycleResult::State state) noexcept;

/* The dev-mode controller. At most one cycle is in flight (a concurrent tick
 * returns NoData "busy:cycle-in-flight"). The ledger is append-only JSON lines,
 * deterministic for a deterministic runner. */
class DevMode {
public:
    explicit DevMode(ArtifactSpec spec, Runner runner);

    /* One debounced cycle. A change is coalesced with any further change that
     * arrives before the next tick; the tick after a stable digest acts.
     * `force` bypasses the debounce and the retry suppression. */
    DevCycleResult tick(bool force = false);

    bool paused() const;
    void pause();
    void resume();

    /* All ledger lines, '\n'-joined (each line ends with '\n'). */
    std::string ledger() const;

private:
    std::string candidate_path() const;
    std::string source_digest() const;
    void        append_ledger(const DevCycleResult& r);

    ArtifactSpec        spec_;
    Runner              runner_;
    std::string         last_good_digest_;
    std::string         last_good_sha_;
    std::string         attempted_digest_;
    std::string         pending_digest_;
    bool                paused_ = false;
    uint64_t            cycle_count_ = 0;
    std::vector<std::string> ledger_lines_;
    mutable std::mutex  mu_;
};

} // namespace cyber::dev
