#include "cyber/engineering_pool.hpp"

#include "cyber/core.hpp"
#include "cyber/hardware.hpp"
#include "cyber/job_scheduler.hpp"
#include "cyber/lane_ownership.hpp"
#include "cyber/resources.hpp"
#include "cyber/subagent_ledger.hpp"
#include "cyber/worktree_sandbox.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <utility>

namespace cyber::control {

namespace {

/* AGENT_PLANE hard cap (Plan 30 §9.3.5): never scaled with logical threads. */
constexpr std::size_t kAgentPlaneHardCap = 32;

/* 5-rule admission fractions in permille: integer-exact, so a nearly-full
 * comparison can never round into an admit. */
constexpr std::uint64_t kMemoryLedgerPermille = 850; /* rss <= 0.85 * P_emg */
constexpr std::uint64_t kHostDutyPermille     = 850; /* <= 0.85 * P_phys */

/* Bounded wait for an AST lock: a contended target resolves or becomes a typed
 * refusal, never a hang (the wait-for graph turns a would-be deadlock into a
 * refusal earlier still). */
constexpr uint64_t kLaneWaitTimeoutNs = 1'000'000'000ull;

/* An idle worker wakes at least this often so the job scheduler is ticked even
 * when no task ever arrives. */
constexpr std::chrono::milliseconds kIdleTickInterval{50};

/* Pool-owned maintenance job driven by the idle loop through the scheduler. */
constexpr const char* kIdleHeartbeatJob = "engineering-pool.idle-heartbeat";

std::atomic<uint64_t> g_pool_serial{0};

/* The pool's control plane: lane claims, the delegation ledger and the job
 * scheduler each open their own SQLite connection (WAL serializes writers).
 * CYBER_ENGINEERING_POOL_DB points a durable deployment at its control
 * directory; the default is session-local scratch, like the rest of the
 * harness runtime state. */
std::string default_control_db() {
    if (const char* env = std::getenv("CYBER_ENGINEERING_POOL_DB");
        env != nullptr && *env != '\0') {
        return env;
    }
    std::error_code ec;
    std::filesystem::path base = std::filesystem::temp_directory_path(ec);
    if (ec || base.empty()) base = "/tmp";
    return (base / ("cyber-engineering-pool-" + std::to_string(::getpid()) + "-" +
                    std::to_string(++g_pool_serial) + ".db"))
        .string();
}

/* The scheduler owns a private store: a pool idle tick must never consume an
 * operator job that belongs to the daemon's scheduler. */
std::string scheduler_db_for(const std::string& control_db) {
    const std::filesystem::path p(control_db);
    const std::string stem = p.stem().string();
    return (p.parent_path() / (stem + ".jobs.db")).string();
}

/* AST lock requested for one task: body writers take X-BODY, structural
 * pipeline work takes X, audits read shared, unknown work declares IX. */
cyber::lanes::AstLockMode lock_mode_for_kind(const std::string& kind) {
    using cyber::lanes::AstLockMode;
    if (kind == "audit") return AstLockMode::S_READ;
    if (kind == "act") return AstLockMode::X_BODY;
    if (kind == "pipeline") return AstLockMode::X;
    return AstLockMode::IX;
}

/* The locked resources: the target file and the target symbol (a symbol-only
 * task still serializes against the same symbol), or the task's own scope. */
std::vector<std::string> lock_paths_for(const EngineeringTask& task) {
    std::vector<std::string> paths;
    if (!task.target_file.empty()) paths.push_back(task.target_file);
    if (!task.target_symbol.empty()) paths.push_back("symbol:" + task.target_symbol);
    if (paths.empty()) paths.push_back("task:" + task.id);
    return paths;
}

std::string sanitize_token(std::string s) {
    for (char& c : s) {
        if (c == ':' || c == '|' || c == ';' || c == ',') c = '_';
    }
    return s;
}

std::string gate_verdict_text(cyber::control::GateVerdict verdict) {
    switch (verdict) {
        case cyber::control::GateVerdict::Enforced: return "Enforced";
        case cyber::control::GateVerdict::Unavailable: return "Unavailable";
        case cyber::control::GateVerdict::Refused: return "Refused";
    }
    return "Unavailable";
}

/* ------------------------------------------------------------------------
 * Merge stage (Plan 30 W2 E4 / U20).
 *
 * The pool is the production entrypoint for the single-writer MergeQueue:
 * a completed, verified task's worktree change is merged through
 * WorktreeSandboxManager::merge_and_commit(), which runs the entropy ratchet
 * and the accounting audit before the fast-forward. A gate refusal becomes a
 * typed outcome ("NODATA:merge:<reason>" / "RED:merge:<reason>") - never a
 * silent success and never a dropped diff (the sandbox archives it).
 *
 * Toggle (OFF by default; existing pool behaviour is unchanged when unset):
 *   CYBER_ENGINEERING_POOL_MERGE=1
 *       enables the stage; the scratch worktree base is derived from the
 *       control-db directory as "<db-dir>/<db-stem>.worktrees".
 *   CYBER_ENGINEERING_POOL_WORKTREE_BASE=<path>
 *       enables the stage with an explicit worktree base (implies MERGE=1).
 *   CYBER_ENGINEERING_POOL_REPO_ROOT=<path>
 *       the repository the MergeQueue fast-forwards (default: cwd).
 *   CYBER_ENGINEERING_POOL_MERGE_VERDICT=pass|p5|p6|verified|fail|red|refuse
 *       explicit test-hook verdict. Without it a task is a merge candidate
 *       when its kind is a P5/P6-style verdict: "p5*", "p6*", "merge*",
 *       "verify" or "seal". A task that is not a candidate runs in the main
 *       tree exactly as before.
 *
 * Production daemon wiring of CYBER_ENGINEERING_POOL_MERGE is a hook for
 * cyberd (this file honours the switch; cyberd does not set it yet).
 * ------------------------------------------------------------------------ */
bool env_truthy(const char* name) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') return false;
    std::string v(raw);
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return v == "1" || v == "true" || v == "yes" || v == "on" || v == "auto";
}

std::string env_text(const char* name) {
    const char* raw = std::getenv(name);
    return raw == nullptr ? std::string() : std::string(raw);
}

std::string lower_ascii(std::string v) {
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return v;
}

struct MergeStageConfig {
    std::filesystem::path repo_root;
    std::filesystem::path wt_base; /* scratch, under the control-db dir by default */
};

/* Nullopt == the stage is off. */
std::optional<MergeStageConfig> read_merge_stage_config(const std::string& control_db) {
    const std::string base_env = env_text("CYBER_ENGINEERING_POOL_WORKTREE_BASE");
    if (!env_truthy("CYBER_ENGINEERING_POOL_MERGE") && base_env.empty()) return std::nullopt;

    MergeStageConfig cfg;
    std::error_code ec;
    const std::string root_env = env_text("CYBER_ENGINEERING_POOL_REPO_ROOT");
    if (!root_env.empty()) {
        cfg.repo_root = root_env;
    } else {
        cfg.repo_root = std::filesystem::current_path(ec);
        if (ec) cfg.repo_root = ".";
    }
    if (!base_env.empty()) {
        cfg.wt_base = base_env;
    } else {
        const std::filesystem::path db(control_db);
        const std::string stem = db.stem().string().empty() ? std::string("pool") : db.stem().string();
        cfg.wt_base = db.parent_path() / (stem + ".worktrees");
    }
    return cfg;
}

/* A worktree task id must be a valid branch/directory component. */
std::string worktree_id(std::string id) {
    std::string out;
    out.reserve(id.size());
    for (char c : id) {
        const unsigned char u = static_cast<unsigned char>(c);
        out.push_back((std::isalnum(u) != 0 || c == '-' || c == '_') ? c : '_');
    }
    return out.empty() ? std::string("task") : out;
}

/* The verdict that authorizes a merge. rc == 0 is the task's own success
 * verdict; a P5/P6-shaped kind (or the explicit hook) marks the task as a
 * merge candidate, and a "fail" hook can only downgrade it. */
enum class MergeVerdict { NotCandidate, Candidate, Refused };

MergeVerdict merge_verdict_for(const EngineeringTask& task) {
    const std::string hook = lower_ascii(env_text("CYBER_ENGINEERING_POOL_MERGE_VERDICT"));
    if (hook == "fail" || hook == "red" || hook == "refuse") return MergeVerdict::Refused;
    if (hook == "pass" || hook == "ok" || hook == "p5" || hook == "p6" ||
        hook == "verified") {
        return MergeVerdict::Candidate;
    }
    const std::string kind = lower_ascii(task.kind);
    if (kind.rfind("p5", 0) == 0 || kind.rfind("p6", 0) == 0 ||
        kind.rfind("merge", 0) == 0 || kind == "verify" || kind == "seal") {
        return MergeVerdict::Candidate;
    }
    return MergeVerdict::NotCandidate;
}

/* MergeOutcome reasons are already typed; re-type them under the merge
 * namespace so the pool outcome names the stage that refused. */
std::string typed_merge_reason(const std::string& reason) {
    if (reason.rfind("RED:", 0) == 0) return "RED:merge:" + reason.substr(4);
    if (reason.rfind("NODATA:", 0) == 0) return "NODATA:merge:" + reason.substr(7);
    if (reason.empty()) return "NODATA:merge:unreported";
    return "NODATA:merge:" + reason;
}

/* ------------------------------------------------------------------------
 * Admission fact injection (test/cut-wire hook).
 *
 * The 5-rule gate is only as testable as its inputs: a live host under fleet
 * load can pin MEMORY_LEDGER with a transient PSI band, which makes a test
 * that does not configure anything flaky. These variables let a test pin the
 * facts explicitly. They are pure configuration: no daemon path sets them, so
 * production always samples the HystereticMemoryGovernor. A pin engages only
 * when BOTH CYBER_ADMISSION_RSS_BYTES and CYBER_ADMISSION_P_EMG_BYTES are
 * present; the remaining variables override the derived values when set.
 * ------------------------------------------------------------------------ */
std::optional<std::uint64_t> env_u64(const char* name) {
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0') return std::nullopt;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(raw, &end, 10);
    if (end == raw) return std::nullopt;
    return static_cast<std::uint64_t>(parsed);
}

struct PinnedAdmission {
    bool                          active = false;
    std::uint64_t                 rss_bytes = 0;
    std::uint64_t                 p_emg_bytes = 0;
    std::optional<std::size_t>     active_agents;
    std::optional<std::size_t>     active_cpu_workers;
    std::optional<std::size_t>     worker_capacity;
    std::optional<std::size_t>     physical_cores;
};

PinnedAdmission read_pinned_admission() {
    PinnedAdmission pinned;
    const auto rss = env_u64("CYBER_ADMISSION_RSS_BYTES");
    const auto p_emg = env_u64("CYBER_ADMISSION_P_EMG_BYTES");
    if (!rss || !p_emg) return pinned; /* never half-pinned */
    pinned.active = true;
    pinned.rss_bytes = *rss;
    pinned.p_emg_bytes = *p_emg;
    const auto as_size = [](std::optional<std::uint64_t> v) {
        return v ? std::optional<std::size_t>(static_cast<std::size_t>(*v)) : std::nullopt;
    };
    pinned.active_agents = as_size(env_u64("CYBER_ADMISSION_AGENTS"));
    pinned.active_cpu_workers = as_size(env_u64("CYBER_ADMISSION_CPU_WORKERS"));
    pinned.worker_capacity = as_size(env_u64("CYBER_ADMISSION_WORKERS"));
    pinned.physical_cores = as_size(env_u64("CYBER_ADMISSION_PHYSICAL_CORES"));
    return pinned;
}

/* Static inputs of the 5-rule cheapest-first admission. Physical cores come
 * from the hardware attestation: P_phys = 8 on the 2700X, and SMT siblings are
 * never schedulable. */
struct AdmissionPolicy {
    std::size_t   agent_plane_cap     = kAgentPlaneHardCap; /* never raisable */
    std::size_t   physical_cores      = 1;
    std::size_t   host_duty_slots     = 1; /* floor(0.85 * physical_cores) */
    std::uint64_t parent_budget_bytes = 0; /* derived viability stop */
};

/* Canary knob: a test may LOWER the agent-plane cap; it can never raise it
 * above the hard cap. */
std::size_t agent_plane_cap() {
    const char* raw = std::getenv("CYBER_ADMISSION_AGENT_PLANE");
    if (raw == nullptr || *raw == '\0') return kAgentPlaneHardCap;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(raw, &end, 10);
    if (end == raw) return kAgentPlaneHardCap;
    return static_cast<std::size_t>(std::min<unsigned long long>(parsed, kAgentPlaneHardCap));
}

AdmissionPolicy make_admission_policy(
    const cyber::resources::HystereticMemoryGovernor& governor) {
    AdmissionPolicy policy;
    policy.agent_plane_cap = agent_plane_cap();
    const cyber::hardware::HardwareCaps caps = cyber::hardware::detect_hardware();
    /* SMT siblings are a measured loss for AVX2 workers: use the physical
     * core count only (8 on the 2700X), never logical_cores (16). */
    std::size_t physical = caps.physical_cores > 0 ? caps.physical_cores : 1;
    if (const auto pinned_cores = env_u64("CYBER_ADMISSION_PHYSICAL_CORES")) {
        physical = static_cast<std::size_t>(*pinned_cores);
    }
    policy.physical_cores  = physical;
    policy.host_duty_slots = std::max<std::size_t>(1, physical * kHostDutyPermille / 1000);
    /* The delegation budget is the governor's derived viability stop (MiB ->
     * bytes), not a literal. An unmeasurable host leaves it 0, which the
     * delegation budget gate records as Unavailable rather than a pass. */
    const cyber::control::ViabilityEnvelope& envelope = governor.viability_envelope();
    if (envelope.rss_ceiling_mib > 0.0) {
        policy.parent_budget_bytes =
            static_cast<std::uint64_t>(envelope.rss_ceiling_mib * 1024.0 * 1024.0);
    }
    return policy;
}

struct AdmissionInput {
    std::size_t active_agents = 0;      /* including the spawn under test */
    std::size_t active_cpu_workers = 0; /* including the spawn under test */
    std::size_t worker_capacity = 1;
    std::size_t requested_bytes = 0;

    /* Governor-derived memory facts. A missing measurement is never a zero
     * that passes: memory_probe_valid == false refuses MEMORY_LEDGER. */
    bool          memory_probe_valid = false;
    std::uint64_t rss_bytes          = 0;
    std::uint64_t p_emg_bytes        = 0;
    std::string   memory_nodata;

    const AdmissionPolicy* policy = nullptr;
};

/* The task's textual payload footprint: a measured byte count, not an RSS
 * prediction. */
std::size_t task_footprint_bytes(const EngineeringTask& task) {
    std::size_t bytes = task.id.size() + task.kind.size() + task.target_file.size() +
                        task.target_symbol.size() + task.prompt.size();
    for (const std::string& dep : task.depends_on) bytes += dep.size();
    return bytes;
}

/* Evaluates the 5 rules in strictly ascending cost order and returns the first
 * failing rule (with its measured reason after ':'), or an empty string. */
std::string admission_refusal(const AdmissionInput& in) {
    if (in.policy == nullptr) return "MEMORY_LEDGER:NODATA:policy";

    /* 1. MEMORY_LEDGER: current RSS <= 0.85 * P_emg_slew. P_emg is the
     *    slew-limited emergency ceiling of HystereticMemoryGovernor, itself
     *    bounded by governor.cpp's derived viability envelope - never a
     *    literal 250 MiB. An unreadable envelope refuses, never passes.
     *
     *    The governor's EMERGENCY band is deliberately NOT a task-level
     *    refusal here: it also demotes on any nonzero memory PSI, which under
     *    fleet load says "the host is busy", not "this process holds too
     *    much". Only the measured RSS arithmetic (plus an unreadable probe)
     *    durably fails a task; PSI pressure is reflected in P_emg itself. */
    if (!in.memory_probe_valid || in.p_emg_bytes == 0) {
        return "MEMORY_LEDGER:" +
               (in.memory_nodata.empty() ? std::string("NODATA:envelope-unreadable")
                                         : in.memory_nodata);
    }
    const std::uint64_t ledger_line = (in.p_emg_bytes / 1000) * kMemoryLedgerPermille;
    if (in.rss_bytes > ledger_line) return "MEMORY_LEDGER:rss";

    /* 2. MEMORY_GRANT: requested <= floor(B / active_lanes); B is the measured
     *    P_emg, so the share tracks the host instead of a constant. */
    const std::size_t lanes = in.active_agents == 0 ? 1 : in.active_agents;
    if (static_cast<std::uint64_t>(in.requested_bytes) > in.p_emg_bytes / lanes) {
        return "MEMORY_GRANT";
    }

    /* 3. HOST_DUTY: at most 85% of physical cores (never SMT siblings). */
    if (in.active_cpu_workers > in.policy->host_duty_slots) return "HOST_DUTY";

    /* 4. LOOP_DUTY: active/capacity <= 1.00, compared exactly in integers. */
    const std::size_t capacity = in.worker_capacity == 0 ? 1 : in.worker_capacity;
    if (in.active_cpu_workers > capacity) return "LOOP_DUTY";

    /* 5. AGENT_PLANE: the hard cap. The cut-wire build removes it to prove the
     *    earlier rules do not depend on it. */
#if !defined(CYBER_ADMISSION_CUT_AGENT_PLANE)
    if (in.active_agents > in.policy->agent_plane_cap) return "AGENT_PLANE";
#endif
    return {};
}

} // namespace

struct EngineeringPool::Impl {
    explicit Impl(std::size_t n)
        : workers(n == 0 ? 1 : std::min(n, kAgentPlaneHardCap)),
          memory_governor(),
          admission(make_admission_policy(memory_governor)) {
        pool_id = "ep-" + std::to_string(::getpid()) + "-" + std::to_string(++g_pool_serial);
        control_db = default_control_db();
        std::error_code ec;
        const std::filesystem::path parent = std::filesystem::path(control_db).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent, ec);

        /* One probe connection creates the lane schema up front; every worker
         * then opens its own connection (LaneControl is per-thread, SQLite WAL
         * serializes the writers). */
        try {
            lanes::LaneControl probe(control_db);
            lanes_ready = probe.is_open();
        } catch (...) {
            lanes_ready = false;
        }

        std::string err;
        ledger_ready = ledger.open(control_db, err);
        if (!ledger_ready) ledger_nodata = "NODATA:subagent-ledger:" + err;
        scheduler_ready = scheduler.open(scheduler_db_for(control_db), err);
        if (scheduler_ready) {
            register_idle_heartbeat();
            /* Deterministic first exercise at the pool entrypoint; the idle
             * loop keeps ticking afterwards. */
            tick_scheduler();
        }

        /* OFF unless a worktree base (or the merge toggle) is configured. */
        merge_stage = read_merge_stage_config(control_db);
    }

    std::size_t workers;
    /* The memory-lane governor: its derived viability envelope and its
     * slew-limited P_emg are the resource facts of the admission rules. It is
     * ticked under `mu`, so the hysteresis counters have one writer at a time. */
    cyber::resources::HystereticMemoryGovernor memory_governor;
    AdmissionPolicy admission;
    mutable std::mutex mu;
    std::condition_variable cv;       /* workers: progress possible */
    std::condition_variable done_cv;  /* waiters: an outcome finished */

    std::deque<EngineeringTask> queue;
    std::map<std::string, EngineeringOutcome> outcomes; /* delivered by wait/drain */
    std::map<std::string, std::string> final_states;    /* never erased: DAG deps */
    std::vector<std::pair<std::string, std::string>> receipt_lines; /* id, sha */
    std::vector<std::thread> threads;
    CodeGraphProvider provider;

    /* Production control plane (Plan 30 REQ-30-15). */
    std::string pool_id;
    std::string control_db;
    bool        lanes_ready = false;
    bool        ledger_ready = false;
    bool        scheduler_ready = false;
    std::string ledger_nodata;
    std::mutex  ledger_mu;
    std::mutex  scheduler_mu;
    SubagentLedger ledger;
    JobScheduler   scheduler;
    std::optional<MergeStageConfig> merge_stage; /* OFF unless configured */
    std::atomic<uint64_t> lane_claims{0};
    std::atomic<uint64_t> lane_refusals{0};
    std::atomic<uint64_t> delegations{0};
    std::atomic<uint64_t> delegation_refusals{0};
    uint64_t heartbeat_runs = 0; /* guarded by scheduler_mu */

    bool        stopping = false;
    std::size_t active = 0;
    std::size_t max_seen = 0;
    std::size_t completed = 0;
    uint64_t    next_id = 0;

    /* Named transient admission refusals per task, delivered as artifacts when
     * the task is finally admitted (guarded by mu). */
    std::map<std::string, std::vector<std::string>> deferred_admission;

    /* The idle loop's scheduler step. Runs the pool-owned heartbeat only; it
     * never executes an operator command from a worker thread. */
    void tick_scheduler() {
        if (!scheduler_ready) return;
        std::lock_guard lock(scheduler_mu);
        std::vector<std::string> failures;
        job_scheduler_tick(
            scheduler, cyber::core::now_ns(),
            [this](const Job& job, std::string& err) {
                if (job.id == kIdleHeartbeatJob) {
                    ++heartbeat_runs;
                    return true;
                }
                err = "NODATA:no-pool-executor";
                return false;
            },
            &failures);
    }

    void register_idle_heartbeat() {
        Job existing;
        if (scheduler.get(kIdleHeartbeatJob, existing)) return;
        Job job;
        job.id = kIdleHeartbeatJob;
        job.name = "engineering-pool idle heartbeat";
        job.cron = "@every 100ms";
        job.command.clear(); /* the pool's tick handler is the body */
        job.enabled = true;
        job.next_run_ns = cyber::core::now_ns(); /* the first tick runs it */
        std::string err;
        (void)scheduler.add(std::move(job), cyber::core::now_ns(), err);
    }

    /* One worker spawn == one delegation. Every gate is always filled in; a
     * Refused gate stops the run, an Unavailable gate is recorded as NODATA
     * (never promoted to a pass). */
    SubagentDelegationRequest delegation_request(const EngineeringTask& task,
                                                 std::size_t running_children) const {
        SubagentDelegationRequest req;
        req.parent_session_id = pool_id;
        req.child_session_id = task.id;
        req.nesting_depth = 1; /* the pool is a root; the hard cap is 2 */
        req.active_children = static_cast<uint32_t>(running_children);
        req.max_children = static_cast<uint32_t>(workers);
        std::error_code ec;
        const std::filesystem::path cwd = std::filesystem::current_path(ec);
        if (!ec) req.parent_owned_paths.push_back(cwd.string());
        if (!task.target_file.empty()) {
            std::error_code abs_ec;
            const std::filesystem::path abs =
                std::filesystem::absolute(task.target_file, abs_ec);
            req.child_owned_paths.push_back(
                abs_ec ? task.target_file : abs.lexically_normal().string());
        }
        req.parent_budget = admission.parent_budget_bytes;
        req.child_budget = task_footprint_bytes(task);
        /* An unbounded pool task has no lease: the gate records
         * Unavailable:NODATA:lease:no-parent-lease instead of an invented
         * expiry. */
        req.parent_lease_expiry_ns = 0;
        req.child_lease_expiry_ns = 0;
        req.parent_cell_fence = "engineering_pool:" + pool_id + ":parent";
        req.child_cell_fence =
            "engineering_pool:" + pool_id + ":" + sanitize_token(task.id);
        return req;
    }

    void record_locked(EngineeringOutcome out) {
        ++completed;
        final_states[out.id] = out.state;
        receipt_lines.emplace_back(out.id, out.receipt_sha);
        outcomes[out.id] = std::move(out);
    }

    std::string make_sha(const EngineeringOutcome& o) const {
        return cyber::core::sha256_hex(o.id + "|" + o.kind + "|" + o.state + "|" +
                                       o.nodata + "|" + std::to_string(o.exit_code) + "|" +
                                       o.context_digest);
    }

    void record_skipped_locked(const std::string& id, const std::string& kind,
                               const std::string& reason,
                               std::vector<std::string> artifacts = {}) {
        EngineeringOutcome out;
        out.id = id;
        out.kind = kind;
        out.state = "Skipped";
        out.nodata = reason;
        out.context_digest = "NODATA:not-run";
        out.artifacts = std::move(artifacts);
        out.receipt_sha = make_sha(out);
        record_locked(std::move(out));
    }

    void record_cancelled_locked(const std::string& id, const std::string& kind,
                                 std::vector<std::string> artifacts = {}) {
        EngineeringOutcome out;
        out.id = id;
        out.kind = kind;
        out.state = "Cancelled";
        out.nodata = "NODATA:cancelled";
        out.context_digest = "NODATA:not-run";
        out.artifacts = std::move(artifacts);
        out.receipt_sha = make_sha(out);
        record_locked(std::move(out));
    }

    /* True when a queued task can be admitted, skipped, or the queue is
     * provably deadlocked (no active work and no dependency can ever finish). */
    bool can_make_progress_locked() const {
        if (queue.empty()) return false;
        if (active == 0) return true;
        for (const EngineeringTask& t : queue) {
            bool all_known = true;
            for (const std::string& dep : t.depends_on) {
                const auto it = final_states.find(dep);
                if (it == final_states.end()) {
                    all_known = false;
                    break;
                }
                if (it->second != "Succeeded") return true; /* skippable */
            }
            if (all_known) return true; /* ready */
        }
        return false;
    }

    /* 1. Prunes tasks whose dependency did not succeed (exact upstream
     *    reason), 2. returns the queue index of the first ready task,
     *    3. turns a provable deadlock into typed skips. Nullopt when there is
     *    nothing admissible right now. The task stays queued so admission can
     *    refuse it without losing work. */
    std::optional<std::size_t> ready_index_locked() {
        /* 1. A task whose dependency did not succeed is skipped with the exact
         *    upstream reason, exactly like the session DAG. */
        for (auto it = queue.begin(); it != queue.end();) {
            std::string bad;
            for (const std::string& dep : it->depends_on) {
                const auto f = final_states.find(dep);
                if (f != final_states.end() && f->second != "Succeeded") {
                    bad = dep;
                    break;
                }
            }
            if (!bad.empty()) {
                record_skipped_locked(it->id, it->kind, "NODATA:upstream-failed:" + bad);
                done_cv.notify_all();
                it = queue.erase(it);
            } else {
                ++it;
            }
        }
        /* 2. First task whose dependencies are all Succeeded. */
        for (std::size_t i = 0; i < queue.size(); ++i) {
            bool ready = true;
            for (const std::string& dep : queue[i].depends_on) {
                if (final_states.find(dep) == final_states.end()) {
                    ready = false;
                    break;
                }
            }
            if (ready) return i;
        }
        /* 3. Nothing can ever run: unknown/cyclic dependencies. Typed, not a hang. */
        if (active == 0 && !queue.empty()) {
            for (const EngineeringTask& t : queue) {
                record_skipped_locked(t.id, t.kind,
                                      "NODATA:deadlock:unresolved-dependency");
            }
            queue.clear();
            done_cv.notify_all();
        }
        return std::nullopt;
    }

    void worker_loop() {
        /* One lane connection per thread (LaneControl is not internally
         * synchronized; SQLite WAL serializes the writers). */
        std::optional<lanes::LaneControl> lane_store;
        if (lanes_ready) {
            try {
                lane_store.emplace(control_db);
            } catch (...) {
                lane_store.reset();
            }
        }
        for (;;) {
            EngineeringTask task;
            EngineeringContext ctx;
            CodeGraphProvider prov;
            std::size_t running_children = 0;
            std::vector<std::string> admission_wait;
            {
                std::unique_lock lk(mu);
                for (;;) {
                    if (stopping && queue.empty()) return;
                    const auto index = ready_index_locked();
                    if (!index) {
                        if (stopping) return;
                        if (!cv.wait_for(lk, kIdleTickInterval, [this] {
                                return stopping || can_make_progress_locked();
                            })) {
                            /* Nothing to do: run the idle maintenance tick
                             * outside the pool lock. */
                            lk.unlock();
                            tick_scheduler();
                            lk.lock();
                        }
                        continue;
                    }
                    AdmissionInput in;
                    in.active_agents = active + 1;
                    in.active_cpu_workers = active + 1;
                    in.worker_capacity = workers;
                    in.requested_bytes = task_footprint_bytes(queue[*index]);
                    in.policy = &admission;

                    const PinnedAdmission pinned = read_pinned_admission();
                    if (pinned.active) {
                        /* Test/cut-wire configuration: explicit facts, never
                         * the live host. Production path below. */
                        if (pinned.active_agents) in.active_agents = *pinned.active_agents;
                        if (pinned.active_cpu_workers) {
                            in.active_cpu_workers = *pinned.active_cpu_workers;
                        }
                        if (pinned.worker_capacity) in.worker_capacity = *pinned.worker_capacity;
                        in.rss_bytes = pinned.rss_bytes;
                        in.p_emg_bytes = pinned.p_emg_bytes;
                        in.memory_probe_valid = true;
                    } else {
                        /* The memory facts are the hysteretic governor's: RSS
                         * (m1) and the slew-limited emergency ceiling. The
                         * ceiling is bounded by governor.cpp's derived
                         * viability envelope, never a literal 250 MiB. Ticked
                         * under the pool lock, so the hysteresis has one
                         * writer. */
                        const cyber::resources::GovernorProbeSnapshot probe =
                            memory_governor.sample_and_step(cyber::core::now_ns());
                        in.rss_bytes      = probe.rss_anon_bytes;
                        in.p_emg_bytes    = probe.p_emg_slew_bytes;
                        in.memory_probe_valid =
                            probe.m1_measured && probe.m2_measured && probe.p_emg_slew_bytes > 0;
                        if (!in.memory_probe_valid) {
                            in.memory_nodata = probe.m1_measured
                                                   ? "NODATA:host-memory-unreadable"
                                                   : "NODATA:rss-unreadable";
                        }
                    }

                    const std::string refusal = admission_refusal(in);
                    if (refusal.empty()) {
                        const std::string admitted_id = queue[*index].id;
                        task = std::move(queue[*index]);
                        queue.erase(queue.begin() + static_cast<std::ptrdiff_t>(*index));
                        const auto deferred = deferred_admission.find(admitted_id);
                        if (deferred != deferred_admission.end()) {
                            admission_wait = std::move(deferred->second);
                            deferred_admission.erase(deferred);
                        }
                        running_children = active; /* already-running children */
                        ++active;
                        max_seen = std::max(max_seen, active);
                        prov = provider;
                        break;
                    }
                    if (refusal.rfind("MEMORY", 0) == 0) {
                        /* Durable resource refusal: a typed skip, never a hang.
                         * Keep every earlier transient refusal on the record. */
                        std::vector<std::string> named;
                        const auto deferred = deferred_admission.find(queue[*index].id);
                        if (deferred != deferred_admission.end()) {
                            named = std::move(deferred->second);
                            deferred_admission.erase(deferred);
                        }
                        named.push_back("NODATA:admission:" + refusal);
                        record_skipped_locked(queue[*index].id, queue[*index].kind,
                                              "NODATA:admission:" + refusal, std::move(named));
                        done_cv.notify_all();
                        queue.erase(queue.begin() + static_cast<std::ptrdiff_t>(*index));
                        continue;
                    }
                    /* Transient duty refusal (HOST_DUTY/LOOP_DUTY/AGENT_PLANE):
                     * name it on the task, then wait for a running task to free
                     * its slot (rolling backfill). */
                    {
                        std::vector<std::string>& named = deferred_admission[queue[*index].id];
                        const std::string typed = "NODATA:admission:" + refusal;
                        if (std::find(named.begin(), named.end(), typed) == named.end()) {
                            named.push_back(typed);
                        }
                    }
                    cv.wait_for(lk, std::chrono::milliseconds(20),
                                [this] { return stopping; });
                }
            }
            /* Graph queries can be non-trivial: never hold the pool lock. */
            if (prov) {
                ctx = prov(task);
            } else {
                ctx.target_file = task.target_file;
                ctx.target_symbol = task.target_symbol;
                ctx.digest = "NODATA:no-code-graph";
            }

            std::vector<std::string> artifacts = std::move(admission_wait);
            if (!ledger_ready && !ledger_nodata.empty()) artifacts.push_back(ledger_nodata);

            /* Delegation: every worker spawn is recorded with all six gates. */
            const SubagentDelegationReceipt delegation =
                evaluate_subagent_delegation(delegation_request(task, running_children));
            std::string refused_gate;
            for (const DelegationGate& gate : delegation.gates) {
                artifacts.push_back("gate:" + gate.gate_name + ":" +
                                    gate_verdict_text(gate.state) + ":" + gate.reason);
                if (gate.state == GateVerdict::Refused && refused_gate.empty()) {
                    refused_gate = gate.gate_name + ":" + gate.reason;
                }
            }
            artifacts.push_back("delegation:" + delegation.receipt_sha256);
            if (!refused_gate.empty()) ++delegation_refusals;

            /* AST lock: claim the target's lock for this worker's edit. */
            std::string held_lane;
            std::string lane_refusal;
            if (refused_gate.empty() && lane_store && lane_store->is_open()) {
                lanes::AstLockRequest request;
                request.lane_id = pool_id + "/" + task.id;
                request.owner = pool_id;
                request.purpose = task.kind + ":" +
                                  (task.target_file.empty() ? task.target_symbol
                                                            : task.target_file);
                request.paths = lock_paths_for(task);
                request.mode = lock_mode_for_kind(task.kind);
                const lanes::ClaimResult claim =
                    lane_store->acquire_wait(request, kLaneWaitTimeoutNs);
                if (claim.granted) {
                    held_lane = request.lane_id;
                    ++lane_claims;
                } else {
                    ++lane_refusals;
                    lane_refusal = claim.reason;
                    artifacts.push_back("lane:" + claim.reason);
                    if (!claim.wait_cycle.empty()) {
                        std::string cycle;
                        for (const std::string& node : claim.wait_cycle) {
                            if (!cycle.empty()) cycle.push_back('-');
                            cycle += node;
                        }
                        artifacts.push_back("wait-cycle:" + cycle);
                    }
                }
            } else if (refused_gate.empty()) {
                artifacts.push_back("lane:NODATA:store-unavailable");
            }

            /* Ledger spawn happens only for a delegation that will run. */
            std::string child_id;
            if (ledger_ready && refused_gate.empty() && lane_refusal.empty()) {
                SubagentRecord rec;
                rec.parent_session = pool_id;
                rec.description = task.kind + ":" + task.id;
                if (!task.prompt.empty()) rec.description += " " + task.prompt.substr(0, 120);
                std::lock_guard lk(ledger_mu);
                std::string err;
                child_id = ledger.spawn(std::move(rec), err);
                if (child_id.empty()) {
                    artifacts.push_back("delegation-ledger:NODATA:" + err);
                } else {
                    ++delegations;
                }
            }

            EngineeringOutcome out;
            out.id = task.id;
            out.kind = task.kind;
            out.context_digest = ctx.digest.empty() ? "NODATA:no-code-graph" : ctx.digest;
            out.artifacts = artifacts;
            if (!refused_gate.empty()) {
                out.state = "Skipped";
                out.nodata = "NODATA:delegation:" + refused_gate;
            } else if (!lane_refusal.empty()) {
                out.state = "Skipped";
                out.nodata = "NODATA:lane:" + lane_refusal;
            } else {
                int rc = 1;
                std::string merge_reason;
                bool merge_called = false;
                bool merge_ok = false;
                std::optional<cyber::sandbox::WorktreeLease> merge_lease;
                std::optional<cyber::sandbox::WorktreeSandboxManager> merge_manager;
                const MergeVerdict verdict =
                    merge_stage ? merge_verdict_for(task) : MergeVerdict::NotCandidate;
                const bool merge_candidate =
                    merge_stage.has_value() && verdict != MergeVerdict::NotCandidate;
                if (merge_candidate) {
                    /* A candidate runs in a private shadow worktree, so the
                     * only diff the MergeQueue can see is this task's own. */
                    try {
                        merge_manager.emplace(merge_stage->repo_root, merge_stage->wt_base);
                    } catch (const std::exception& e) {
                        merge_reason = std::string("NODATA:merge:manager:") + e.what();
                    } catch (...) {
                        merge_reason = "NODATA:merge:manager";
                    }
                    if (merge_reason.empty()) {
                        auto lease = merge_manager->checkout(worktree_id(task.id));
                        if (!lease) {
                            merge_reason = typed_merge_reason(lease.error());
                        } else {
                            merge_lease = std::move(*lease);
                            /* Bodies that act through the context target the
                             * worktree; the main tree stays untouched. */
                            if (!task.target_file.empty()) {
                                const std::filesystem::path target(task.target_file);
                                ctx.target_file =
                                    target.is_absolute()
                                        ? task.target_file
                                        : (merge_lease->wt_path / target)
                                              .lexically_normal()
                                              .string();
                            }
                            out.artifacts.push_back("merge:worktree:" +
                                                    merge_lease->wt_path.string());
                        }
                    }
                }
                if (merge_reason.empty()) {
                    try {
                        rc = task.run ? task.run(ctx) : 1;
                        if (!task.run) out.nodata = "NODATA:empty-task-body";
                    } catch (const std::exception& e) {
                        out.nodata = std::string("NODATA:task-exception:") + e.what();
                    } catch (...) {
                        out.nodata = "NODATA:task-exception:unknown";
                    }
                }
                out.exit_code = rc;

                /* A verified (rc == 0) candidate merges through the single
                 * writer; the sandbox runs the entropy + accounting gates
                 * before the fast-forward and archives a refused diff. */
                if (merge_lease && merge_reason.empty() && rc == 0 && out.nodata.empty()) {
                    if (verdict == MergeVerdict::Refused) {
                        merge_reason = "RED:merge:verdict-refused";
                    } else {
#if defined(CYBER_ENGINEERING_POOL_CUT_MERGE)
                        /* Cut-wire build: prove the gate runs only on the real
                         * merge path. */
                        out.artifacts.push_back(
                            "merge:CUT-WIRE:merge_and_commit-bypassed");
#else
                        cyber::sandbox::MergeGateConfig gates;
                        gates.entropy_ratchet = true;
                        gates.accounting_audit = true;
                        const std::string merge_receipt = cyber::core::sha256_hex(
                            task.id + "|" + out.context_digest + "|" +
                            std::to_string(rc));
                        merge_called = true;
                        const cyber::sandbox::MergeOutcome merged =
                            merge_manager->merge_and_commit(
                                *merge_lease, "engineering-pool: merge " + task.id,
                                merge_receipt, gates);
                        merge_ok = merged.merged;
                        if (!merged.gate_detail.empty()) {
                            out.artifacts.push_back("merge:gate:" + merged.gate_detail);
                        }
                        if (!merged.entropy_receipt_sha256.empty()) {
                            out.artifacts.push_back("merge:entropy-receipt:" +
                                                    merged.entropy_receipt_sha256);
                        }
                        if (merged.merged) {
                            out.artifacts.push_back("merge:merged:" + merged.new_head_sha);
                            out.artifacts.push_back("merge:receipt:" +
                                                    merged.receipt_sha256);
                        } else {
                            merge_reason = typed_merge_reason(merged.nodata_reason);
                            if (!merged.refusal_code.empty() &&
                                merged.refusal_code != merged.nodata_reason) {
                                out.artifacts.push_back("merge:refusal:" +
                                                        merged.refusal_code);
                            }
                            out.artifacts.push_back("merge:refused:" + merge_reason);
                        }
#endif
                    }
                }
                /* merge_and_commit disposes the lease on every failure path;
                 * a success (and the cut-wire) still owns it. */
                if (merge_lease) {
                    if (merge_called && !merge_ok) {
                        merge_lease.reset(); /* already disposed and archived */
                    } else {
                        merge_manager->dispose(*merge_lease,
                                               /*archive_diff_as_baseline=*/!merge_ok);
                        merge_lease.reset();
                    }
                }

                if (!merge_reason.empty()) {
                    out.state = "Failed";
                    out.nodata = merge_reason;
                } else if (!out.nodata.empty()) {
                    out.state = "Failed";
                } else if (rc == 0) {
                    out.state = "Succeeded";
                } else {
                    out.state = "Failed";
                    out.nodata = "NODATA:exit-code-" + std::to_string(rc);
                }
            }

            /* Release the AST lock before publishing the outcome. */
            if (!held_lane.empty() && lane_store && lane_store->is_open()) {
                (void)lane_store->release(held_lane);
            }

            /* Close the delegation lifecycle: consume a success, fail a loss. */
            if (!child_id.empty()) {
                std::lock_guard lk(ledger_mu);
                std::string err;
                const uint64_t ended = cyber::core::now_ns();
                if (out.state == "Succeeded") {
                    const std::string summary =
                        "state=Succeeded;exit=" + std::to_string(out.exit_code) +
                        ";delegation=" + delegation.receipt_sha256 +
                        ";gates=" + delegation_gate_summary(delegation);
                    (void)ledger.report(child_id, summary, ended, err);
                    (void)ledger.parent_decision(child_id, true, "", err);
                } else {
                    (void)ledger.fail(child_id,
                                      out.nodata.empty() ? out.state : out.nodata, ended,
                                      err);
                }
            }

            out.receipt_sha = make_sha(out);

            {
                std::lock_guard lk(mu);
                --active;
                record_locked(std::move(out));
            }
            done_cv.notify_all();
            cv.notify_all();
        }
    }
};

EngineeringPool::EngineeringPool(std::size_t workers)
    : impl_(std::make_unique<Impl>(workers)) {
    for (std::size_t i = 0; i < impl_->workers; ++i) {
        impl_->threads.emplace_back([this] { impl_->worker_loop(); });
    }
}

EngineeringPool::~EngineeringPool() { stop(); }

std::size_t EngineeringPool::capacity() const noexcept { return impl_->workers; }

void EngineeringPool::set_code_graph(CodeGraphProvider provider) {
    std::lock_guard lk(impl_->mu);
    impl_->provider = std::move(provider);
}

std::string EngineeringPool::submit(EngineeringTask task) {
    if (!task.run) return {};
    std::lock_guard lk(impl_->mu);
    if (impl_->stopping) return {};
    if (task.id.empty()) task.id = "eng-" + std::to_string(++impl_->next_id);
    while (impl_->final_states.count(task.id) != 0 ||
           std::any_of(impl_->queue.begin(), impl_->queue.end(),
                       [&task](const EngineeringTask& t) { return t.id == task.id; })) {
        task.id += "-" + std::to_string(++impl_->next_id);
    }
    const std::string id = task.id;
    impl_->queue.push_back(std::move(task));
    impl_->cv.notify_one();
    return id;
}

bool EngineeringPool::wait(const std::string& id, EngineeringOutcome* out,
                           uint64_t timeout_ns) {
    std::unique_lock lk(impl_->mu);
    const auto ready = [this, &id] { return impl_->outcomes.count(id) != 0; };
    if (timeout_ns == 0) {
        impl_->done_cv.wait(lk, ready);
    } else if (!impl_->done_cv.wait_for(lk, std::chrono::nanoseconds(timeout_ns), ready)) {
        if (out) {
            out->id = id;
            out->state = "Failed";
            out->nodata = "NODATA:wait-timeout";
        }
        return false;
    }
    const auto it = impl_->outcomes.find(id);
    if (it == impl_->outcomes.end()) {
        if (out) {
            out->id = id;
            out->state = "Failed";
            out->nodata = "NODATA:unknown-task";
        }
        return false;
    }
    if (out) *out = it->second;
    impl_->outcomes.erase(it);
    return true;
}

std::vector<EngineeringOutcome> EngineeringPool::drain() {
    std::lock_guard lk(impl_->mu);
    std::vector<EngineeringOutcome> out;
    out.reserve(impl_->outcomes.size());
    for (auto& [id, outcome] : impl_->outcomes) {
        (void)id;
        out.push_back(std::move(outcome));
    }
    impl_->outcomes.clear();
    return out;
}

bool EngineeringPool::cancel(const std::string& id) {
    std::lock_guard lk(impl_->mu);
    const auto it = std::find_if(impl_->queue.begin(), impl_->queue.end(),
                                 [&id](const EngineeringTask& t) { return t.id == id; });
    if (it == impl_->queue.end()) return false;
    const std::string kind = it->kind;
    impl_->queue.erase(it);
    std::vector<std::string> named;
    const auto deferred = impl_->deferred_admission.find(id);
    if (deferred != impl_->deferred_admission.end()) {
        named = std::move(deferred->second);
        impl_->deferred_admission.erase(deferred);
    }
    impl_->record_cancelled_locked(id, kind, std::move(named));
    impl_->done_cv.notify_all();
    return true;
}

std::size_t EngineeringPool::queued() const noexcept {
    std::lock_guard lk(impl_->mu);
    return impl_->queue.size();
}

std::size_t EngineeringPool::active() const noexcept {
    std::lock_guard lk(impl_->mu);
    return impl_->active;
}

std::size_t EngineeringPool::completed() const noexcept {
    std::lock_guard lk(impl_->mu);
    return impl_->completed;
}

std::size_t EngineeringPool::max_parallel_observed() const noexcept {
    std::lock_guard lk(impl_->mu);
    return impl_->max_seen;
}

std::string EngineeringPool::receipt() const {
    std::lock_guard lk(impl_->mu);
    std::vector<std::pair<std::string, std::string>> lines = impl_->receipt_lines;
    std::sort(lines.begin(), lines.end());
    std::string body = "{\"schema\":\"cyber.engineering_pool.v1\",\"completed\":" +
                       std::to_string(lines.size()) + ",\"outcomes\":[";
    for (std::size_t i = 0; i < lines.size(); ++i) {
        if (i) body.push_back(',');
        body += "{\"id\":\"" + lines[i].first + "\",\"sha\":\"" + lines[i].second + "\"}";
    }
    body += "],\"max_parallel_observed\":" + std::to_string(impl_->max_seen) + "}";
    return body + ",\"sha256\":\"" + cyber::core::sha256_hex(body) + "\"}";
}

void EngineeringPool::stop() {
    {
        std::lock_guard lk(impl_->mu);
        if (impl_->stopping) return;
        impl_->stopping = true;
        for (const EngineeringTask& t : impl_->queue) {
            std::vector<std::string> named;
            const auto deferred = impl_->deferred_admission.find(t.id);
            if (deferred != impl_->deferred_admission.end()) {
                named = std::move(deferred->second);
                impl_->deferred_admission.erase(deferred);
            }
            impl_->record_cancelled_locked(t.id, t.kind, std::move(named));
        }
        impl_->queue.clear();
    }
    impl_->done_cv.notify_all();
    impl_->cv.notify_all();
    for (std::thread& t : impl_->threads) {
        if (t.joinable()) t.join();
    }
    impl_->threads.clear();
}

} // namespace cyber::control
