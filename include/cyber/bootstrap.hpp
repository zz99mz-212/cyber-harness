#pragma once

// Project bootstrap: start the harness from ground zero in a new project.
//
// `plan()` turns a mission seed into a deterministic scaffold (pure: no
// filesystem writes). `apply()` is the only writer: every file goes through an
// atomic temp+rename, an existing non-empty target is refused unless `force`
// is set, and `force` backs up every file it replaces under
// `<root>/.bootstrap-backup/<n>/<rel_path>` - nothing is ever deleted.
//
// Honesty rules:
//   - a language this build cannot scaffold is typed
//     `NODATA:language-unsupported:<lang>`, never a fake project;
//   - a GUI request that has no offline template is recorded as typed NoData
//     in `phases` / `checks` and in the generated AGENTS.md, not faked;
//   - dry-run predicts `created` / `skipped` and writes nothing at all.
//
// Determinism: the plan's sha256 is taken over a length-prefixed canonical
// serialization of every file, phase and check, so the same seed always yields
// byte-identical files and the same digest.

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace cyber::boot {

// The seed is the only input to plan(). `root` is not used by plan() (the plan
// is root-relative); apply() chooses the target directory.
struct ProjectSeed {
    std::string name;
    std::string root;
    std::string mission;
    std::string language = "cpp23";
    std::vector<std::string> constraints;
    std::vector<std::string> components;
    bool with_gui = false;
};

// One file in the scaffold. `rel_path` is always relative to the project root.
struct ScaffoldFile {
    std::string rel_path;
    std::string content;
    bool executable = false;
};

struct BootstrapPlan {
    std::vector<ScaffoldFile> files;
    std::vector<std::string> phases;
    std::vector<std::string> checks;
    std::string sha256;
};

// Build the deterministic scaffold. On success returns a non-empty plan and
// clears *err. On failure returns an empty plan and a typed error:
//   EINVAL:invalid-name | EINVAL:mission-empty | EINVAL:language-empty |
//   EINVAL:component-collides-with-project:<c> |
//   NODATA:language-unsupported:<lang>
// Supported languages: cpp23 only (documented limitation).
BootstrapPlan plan(const ProjectSeed& seed, std::string* err);

struct ApplyOptions {
    std::string root;   // target directory; empty means "."
    bool dry_run = false;
    bool force = false; // back up existing files, then overwrite
};

struct BootstrapResult {
    bool ok = false;
    std::vector<std::string> created; // files that did not exist before
    std::vector<std::string> skipped; // files that existed (backed up when force)
    std::string err;
};

// Apply with explicit options (root, dry-run, force).
// Typed errors:
//   EINVAL:plan-empty | EINVAL:unsafe-path:<p> | EINVAL:duplicate-path:<p> |
//   ENOTDIR:target-not-dir:<root> | EEXIST:target-not-empty:<root> |
//   EIO:backup-failed:<p>:<why> | EIO:write-failed:<p>:<why>
BootstrapResult apply(const BootstrapPlan& p, const ApplyOptions& opts, std::string* err);

// Convenience overload: applies under "." with `dry_run`.
BootstrapResult apply(const BootstrapPlan& p, bool dry_run, std::string* err);

// The single language this build can scaffold today.
inline constexpr const char* kSupportedLanguage = "cpp23";

/* ==========================================================================
 * Cold-start boot sequence (Plan 30 §4.6, subsystem 22 `bootstrap`, W2/W5)
 *
 * The fixed order is hardware attestation -> degradation rung -> MAG load ->
 * cockpit bridge -> SPSC ring -> SessionDag handoff resume. The sequence is a
 * pure function of `BootContext` plus the injectable handlers in `BootEnv`, so
 * the same environment yields the identical ordered trace.
 *
 * Status rules:
 *   - OK      the stage completed; the sequence continues.
 *   - NODATA  typed absence (not a failure); recorded and the sequence
 *             continues, and the result is marked `degraded`.
 *   - RED     a failure; the sequence stops with a typed refusal that names
 *             the stage.
 * A stage after a refusal is recorded as
 * `SKIPPED:upstream-refused:<stage>` - never silently omitted.
 * ========================================================================== */

enum class BootStage : uint32_t {
    HardwareAttestation = 0,
    DegradationRung,
    MagLoad,
    CockpitBridge,
    SpscRing,
    SessionDagHandoffResume,
    Count
};

const char* boot_stage_name(BootStage stage) noexcept;

enum class BootStageStatus : uint32_t { Ok = 0, NoData, Refused, Skipped };

const char* boot_stage_status_name(BootStageStatus status) noexcept;

struct BootStageRecord {
    BootStage       stage  = BootStage::HardwareAttestation;
    std::string     name;
    BootStageStatus status = BootStageStatus::Ok;
    /* OK | NODATA:<reason> | RED:<reason> | SKIPPED:upstream-refused:<stage> */
    std::string     code;
    std::string     detail;
};

/* Everything a stage may read. Unset fields are honest NODATA, never a guess:
 * an empty path means "not configured" and zero byte counts mean "not
 * measured". */
struct BootContext {
    std::string              platform;       // default: host OS name ("linux", ...)
    std::string              hardware_rung;  // empty => attest the host
    std::filesystem::path    mag_json;
    std::filesystem::path    cockpit_db;
    std::filesystem::path    ring_path;
    std::filesystem::path    upgrade_dir;
    std::vector<std::string> completed_node_ids;
    std::function<bool(const std::string&)> resume_executor;
    uint64_t                 rss_bytes              = 0;
    uint64_t                 emergency_ceiling_bytes = 0;
};

using BootStageFn = std::function<BootStageRecord(BootStage, const BootContext&)>;

struct BootEnv {
    BootContext ctx;
    /* Indexed by BootStage. An empty slot uses the built-in handler. */
    std::vector<BootStageFn> overrides;
};

BootContext default_boot_context();
BootEnv     default_boot_env();

struct BootSequenceResult {
    bool                       ok = false;
    bool                       degraded = false;
    std::vector<BootStageRecord> trace;
    std::string                refusal;      // empty, or a typed RED:<stage>:<reason>
    std::string                trace_sha256; // sha256 of boot_trace_text()
};

BootSequenceResult run_boot_sequence(const BootEnv& env);

/* Canonical trace: one `stage|status|code|detail` line per stage, in order. */
std::string boot_trace_text(const BootSequenceResult& result);

/* ==========================================================================
 * W12 handoff resume
 *
 * `handoff.json` is `{"handoff_sha256":"<64hex>",<body>}` where the hash binds
 * the whole body, so a torn or edited checkpoint is never partially applied.
 * A resume executes exactly the parked node ids, never a completed node, and
 * preserves `cycles_used` / `sla_deadline_ns`. Per-node progress is persisted
 * so a crashed resume neither loses nor duplicates a node.
 * ========================================================================== */

struct HandoffState {
    std::string              handoff_sha256;
    std::vector<std::string> parked_node_ids;
    uint64_t                 cycles_used     = 0;
    uint64_t                 sla_deadline_ns = 0;
};

struct HandoffRead {
    bool         ok = false; // false => nothing may be resumed
    HandoffState state;
    /* OK:handoff | NODATA:no-handoff | NODATA:handoff-corrupt:<why> */
    std::string  reason;
};

HandoffRead read_handoff_json(const std::filesystem::path& upgrade_dir);

/* Writes the hash-bound handoff atomically. `state.handoff_sha256` is ignored
 * on input; read it back with read_handoff_json(). */
bool write_handoff_json(const std::filesystem::path& upgrade_dir, const HandoffState& state,
                        std::string* err);

struct ResumeReport {
    bool                     ok = false;
    bool                     already_applied = false;
    /* OK:resumed | NODATA:<reason> | RED:<reason> */
    std::string              reason;
    /* Per-node outcome: OK:per-node-resumed when the handoff carried the
     * hash-bound `nodes` array, NODATA:per-node-state-absent for a legacy
     * handoff (the project-wide fields still resume), otherwise the typed
     * refusal from the per-node reader. Never silently empty on success. */
    std::string              per_node_reason;
    std::string              handoff_sha256;
    std::vector<std::string> executed_node_ids;
    std::vector<std::string> skipped_completed;       // parked ids already completed
    std::vector<std::string> skipped_already_executed; // parked ids from a prior partial resume
    /* A node whose adoption may or may not have happened before a crash.
     * Non-empty only with a NODATA:resume-node-uncertain refusal, which
     * requires operator action (or an explicit idempotent re-adopt). */
    std::vector<std::string> uncertain_node_ids;
    uint64_t                 cycles_used     = 0;
    uint64_t                 sla_deadline_ns = 0;
};

struct ResumeOptions {
    /* Re-adopt a node that has a durable intent row but no receipt. Only set
     * this when executing the node twice is safe. */
    bool adopt_idempotent = false;
};

/* Executes each parked id once, in handoff order. A parked id present in
 * `completed_node_ids` is skipped (never re-executed). An empty `execute`
 * validates the handoff and reports `NODATA:resume-executor-not-configured`
 * without side effects. A corrupt handoff is a typed NODATA: the caller gets a
 * fresh start, and `execute` is never called. */
ResumeReport resume_handoff(const std::filesystem::path& upgrade_dir,
                            const std::vector<std::string>& completed_node_ids,
                            const std::function<bool(const std::string&)>& execute,
                            const ResumeOptions& options = {});

/* ==========================================================================
 * Boot canary gate (Plan 30 §7.7 / §8.6 L5.2)
 *
 * With `pending_canary` set: a passing predicate clears the flag and writes a
 * COMMITTED receipt; a failing predicate restores the LKG byte-identically,
 * writes a ROLLED_BACK receipt and reports exit code 42
 * (HARNESS_RESTART_RC). The caller exits with `exit_code`; this function never
 * calls exit(), so the whole path is testable with a fake predicate.
 * ========================================================================== */

struct BootCanaryOutcome {
    bool        passed = false;
    bool        lkg_restored = false;
    int         exit_code = 0;
    bool        pending_cleared = false;
    std::string reason;
    std::string receipt_path;
};

BootCanaryOutcome run_boot_canary_gate(const std::filesystem::path& upgrade_dir,
                                       const std::function<bool()>& canary);

} // namespace cyber::boot
