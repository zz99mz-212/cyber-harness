#include "cyber/tournament.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/statistics.hpp"
#include "cyber/worktree_sandbox.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cxxabi.h>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

extern char** environ;

/* ============================================================================
 * Safe multi-branch prototype execution (W3 / REQ-30-33).
 *
 * A raw fork from a multithreaded daemon duplicates an address space that
 * may hold locks owned by threads missing in the child: the classic
 * fork-in-a-threaded-process deadlock. This file no longer calls fork.
 *
 * Two execution paths exist:
 *
 *  1. In-process closures (PrototypeSpec::build_and_measure set) run on
 *     worker threads pinned one per physical core. A thread cannot be
 *     SIGKILLed, so the per-prototype timeout cancels it (pthread_cancel),
 *     joins it with a bounded grace and, only if it refuses to die, abandons
 *     it (the shared job state outlives the tournament; the abandoned thread
 *     never writes a result). That is an honest, typed NODATA:timeout.
 *
 *  2. External prototypes (empty build_and_measure) are real processes
 *     launched with posix_spawnp - never fork - inside a Landlock domain,
 *     optionally inside a U01 shadow git worktree, pinned to a physical
 *     core, in their own process group, and killed with SIGKILL on timeout.
 *
 * Spawn convention. Preferred: Hypothesis::spawn (SpawnSpec) carries
 * repo/task_id/argv/timeout_ms explicitly and Hypothesis::origin is the typed
 * HypothesisSource. Legacy callers are still honoured:
 *   hyp.mechanism  = shell-free command line (argv)
 *   hyp.source     = "spawn:<cwd>"          run in <cwd>
 *                  | "worktree:<repo>:<id>" run in a shadow worktree
 * When `spawn` is set the legacy fields are default-populated from it (only
 * when empty) so old readers and the receipt keep working.
 * The child may write one encoded PrototypeResult to stdout; when it writes
 * nothing, exit status 0 is ok=1 and any other status is typed NODATA.
 * ========================================================================== */

namespace cyber::tour {

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

constexpr const char* kNodataDeadline = "NODATA:deadline";
constexpr const char* kNodataTimeout = "NODATA:timeout";
constexpr const char* kNodataSpawn = "NODATA:spawn-failed";
constexpr const char* kNodataPipe = "NODATA:pipe-failed";
constexpr const char* kNodataThrew = "NODATA:prototype-threw";
constexpr const char* kNodataNoImprovement = "NODATA:no-improvement";
constexpr const char* kNodataNoPrototypes = "NODATA:no-prototypes";
constexpr const char* kNodataNoBaseline = "NODATA:no-baseline";
constexpr const char* kNodataNoCallback = "NODATA:no-prototype-callback";

/* A typed absence: never a zero metric, always an explicit reason. */
PrototypeResult nodata_result(const std::string& reason) {
    PrototypeResult r;
    r.ok = false;
    r.nodata = reason;
    r.grade = EvidenceGrade::Nodata;
    return r;
}

/* ---- fixed-layout wire format between sandbox child and parent ---------- */

struct Reader {
    const char* p = nullptr;
    const char* end = nullptr;
    bool        bad = false;

    bool need(size_t n) {
        if (bad || static_cast<size_t>(end - p) < n) { bad = true; return false; }
        return true;
    }
    uint8_t u8() {
        if (!need(1)) return 0;
        return static_cast<uint8_t>(*p++);
    }
    uint64_t u64() {
        if (!need(8)) return 0;
        uint64_t v = 0;
        std::memcpy(&v, p, 8);
        p += 8;
        return v;
    }
    double f64() {
        uint64_t bits = u64();
        double v = 0;
        std::memcpy(&v, &bits, sizeof(v));
        return v;
    }
    std::string str() {
        uint64_t n = u64();
        if (n > static_cast<uint64_t>(end - p)) { bad = true; return {}; }
        std::string s(p, static_cast<size_t>(n));
        p += n;
        return s;
    }
};

PrototypeResult decode(const std::string& blob) {
    PrototypeResult r;
    Reader rd{blob.data(), blob.data() + blob.size()};
    r.ok = rd.u8() != 0;
    r.primary_metric = rd.f64();
    r.secondary_metric = rd.f64();
    r.secondary_metric2 = rd.f64();
    r.wall_ms = rd.u64();
    r.artifact_sha = rd.str();
    r.nodata = rd.str();
    if (rd.bad) {
        r = PrototypeResult{};
        r.nodata = "NODATA:corrupt-result";
    }
    return r;
}

/* Non-blocking drain used while a spawned child is still alive: a child that
 * fills the pipe must never deadlock against a parent waiting for it to exit. */
void drain_fd(int fd, std::string& out, bool* eof) {
    if (eof != nullptr && *eof) return;
    char buf[4096];
    for (;;) {
        ssize_t r = ::read(fd, buf, sizeof(buf));
        if (r > 0) {
            out.append(buf, static_cast<size_t>(r));
            continue;
        }
        if (r == 0) {
            if (eof != nullptr) *eof = true;
            return;
        }
        if (errno == EINTR) continue;
        return; /* EAGAIN or a hard error: nothing more right now */
    }
}

std::string fmt_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return std::string(buf);
}

/* Holm-Bonferroni step-down, same semantics as the metrology gate's shared
 * adjustment: invalid p-values become 1, the ranking is deterministic on ties,
 * and the adjusted value is the running maximum of p_(rank) * (K - rank). */
std::vector<double> holm_step_down(std::vector<double> pvalues) {
    const size_t k = pvalues.size();
    for (double& p : pvalues) {
        if (!std::isfinite(p) || p < 0.0 || p > 1.0) p = 1.0;
    }
    std::vector<size_t> order(k);
    for (size_t i = 0; i < k; ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (pvalues[a] != pvalues[b]) return pvalues[a] < pvalues[b];
        return a < b; /* deterministic tie-break */
    });
    std::vector<double> adjusted(k, 1.0);
    double running_max = 0.0;
    for (size_t rank = 0; rank < k; ++rank) {
        const size_t idx = order[rank];
        const double adj = std::min(1.0, pvalues[idx] * static_cast<double>(k - rank));
        running_max = std::max(running_max, adj);
        adjusted[idx] = running_max;
    }
    return adjusted;
}

bool dominates(const PrototypeResult& a, const PrototypeResult& b) {
    const bool no_worse = a.primary_metric >= b.primary_metric &&
                          a.secondary_metric <= b.secondary_metric &&
                          a.secondary_metric2 <= b.secondary_metric2;
    const bool strictly_better = a.primary_metric > b.primary_metric ||
                                 a.secondary_metric < b.secondary_metric ||
                                 a.secondary_metric2 < b.secondary_metric2;
    return no_worse && strictly_better;
}

uint64_t elapsed_ms(Clock::time_point t0) {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
}

/* ---- physical-core pinning ---------------------------------------------- */

std::vector<unsigned> parse_cpu_list(const std::string& text) {
    std::vector<unsigned> out;
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t comma = text.find(',', pos);
        std::string item = text.substr(pos, comma == std::string::npos ? std::string::npos
                                                                      : comma - pos);
        const size_t dash = item.find('-');
        if (dash == std::string::npos) {
            if (!item.empty()) out.push_back(static_cast<unsigned>(std::stoul(item)));
        } else {
            const unsigned lo = static_cast<unsigned>(std::stoul(item.substr(0, dash)));
            const unsigned hi = static_cast<unsigned>(std::stoul(item.substr(dash + 1)));
            for (unsigned c = lo; c <= hi; ++c) out.push_back(c);
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

/* One logical CPU per physical core. AVX2 throughput on an SMT sibling is
 * measurably worse, so two prototypes never share a physical core. */
std::vector<unsigned> enumerate_physical_core_cpus() {
    std::vector<unsigned> online;
#if defined(__linux__)
    std::ifstream on("/sys/devices/system/cpu/online");
    std::string line;
    if (on && std::getline(on, line)) online = parse_cpu_list(line);
#endif
    if (online.empty()) {
        const unsigned n = std::max(1u, std::thread::hardware_concurrency());
        for (unsigned i = 0; i < n; ++i) online.push_back(i);
    }
    std::vector<unsigned> cores;
    std::vector<std::string> seen_siblings;
    for (unsigned cpu : online) {
        std::string siblings = std::to_string(cpu);
#if defined(__linux__)
        std::ifstream tf("/sys/devices/system/cpu/cpu" + std::to_string(cpu) +
                         "/topology/thread_siblings_list");
        if (tf) {
            std::string s;
            if (std::getline(tf, s) && !s.empty()) siblings = s;
        }
#endif
        if (std::find(seen_siblings.begin(), seen_siblings.end(), siblings) !=
            seen_siblings.end()) {
            continue;
        }
        seen_siblings.push_back(siblings);
        cores.push_back(cpu);
    }
    return cores;
}

const std::vector<unsigned>& physical_core_cpus() {
    static const std::vector<unsigned> cpus = enumerate_physical_core_cpus();
    return cpus;
}

unsigned core_for_slot(size_t slot) {
    const std::vector<unsigned>& cpus = physical_core_cpus();
    if (cpus.empty()) return 0;
    return cpus[slot % cpus.size()];
}

void pin_current_thread(unsigned cpu) {
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)::pthread_setaffinity_np(::pthread_self(), sizeof(set), &set);
#else
    (void)cpu;
#endif
}

/* posix_spawn has no affinity attribute. A child inherits the affinity mask
 * of the thread that spawns it, so the short-lived spawner thread pins itself
 * first. */
void pin_spawner_thread(unsigned cpu) {
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)::sched_setaffinity(0, sizeof(set), &set);
#else
    (void)cpu;
#endif
}

/* ---- shell-free argv lexer ---------------------------------------------- */

std::vector<std::string> lex_argv(std::string_view s) {
    std::vector<std::string> out;
    std::string cur;
    bool have = false;
    char quote = '\0';
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote != '\0') {
            if (c == quote) { quote = '\0'; continue; }
            if (c == '\\' && quote == '"' && i + 1 < s.size()) { cur.push_back(s[++i]); continue; }
            cur.push_back(c);
            continue;
        }
        if (c == '\'' || c == '"') { quote = c; have = true; continue; }
        if (c == '\\' && i + 1 < s.size()) { cur.push_back(s[++i]); have = true; continue; }
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            if (have || !cur.empty()) { out.push_back(cur); cur.clear(); have = false; }
            continue;
        }
        cur.push_back(c);
    }
    if (have || !cur.empty()) out.push_back(cur);
    return out;
}

bool starts_with(std::string_view s, std::string_view p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

/* ---- spawn plan ---------------------------------------------------------- */

struct SpawnPlan {
    std::vector<std::string> argv;
    std::string              cwd;
    bool                     worktree = false;
    std::string              repo_root;
    std::string              task_id;
    uint64_t                 timeout_ns = 0; // per-prototype override; 0 = config
};

uint64_t ms_to_ns(uint64_t ms) {
    constexpr uint64_t kNsPerMs = 1'000'000ULL;
    if (ms > std::numeric_limits<uint64_t>::max() / kNsPerMs) {
        return std::numeric_limits<uint64_t>::max();
    }
    return ms * kNsPerMs;
}

std::string join_argv(const std::vector<std::string>& argv) {
    std::string out;
    for (const std::string& a : argv) {
        if (!out.empty()) out.push_back(' ');
        out += a;
    }
    return out;
}

/* Default-populate the legacy string fields from the structured ones and
 * infer the typed origin. Never overwrites a value the caller set. */
void normalize_hypothesis(Hypothesis& h, bool has_callback) {
    if (h.spawn.has_value()) {
        const SpawnSpec& s = *h.spawn;
        const bool worktree = !s.repo.empty() || !s.task_id.empty();
        if (h.origin == HypothesisSource::Unspecified) {
            h.origin = worktree ? HypothesisSource::Worktree : HypothesisSource::Process;
        }
        if (h.mechanism.empty()) h.mechanism = join_argv(s.argv);
        if (h.source.empty()) {
            h.source = worktree ? "worktree:" + s.repo + ":" + s.task_id
                                : "spawn:" + (s.cwd.empty() ? std::string(".") : s.cwd);
        }
        return;
    }
    if (h.origin != HypothesisSource::Unspecified) return;
    if (starts_with(h.source, "worktree:")) {
        h.origin = HypothesisSource::Worktree;
    } else if (starts_with(h.source, "spawn:")) {
        h.origin = HypothesisSource::Process;
    } else if (has_callback) {
        h.origin = HypothesisSource::Callback;
    }
}

std::optional<SpawnPlan> spawn_plan_for(const Hypothesis& h, std::string& why) {
    SpawnPlan plan;
    if (h.spawn.has_value()) {
        const SpawnSpec& s = *h.spawn;
        plan.argv = s.argv;
        plan.timeout_ns = ms_to_ns(s.timeout_ms);
        if (!s.repo.empty() || !s.task_id.empty()) {
            if (s.repo.empty() || s.task_id.empty()) {
                why = "NODATA:worktree-plan";
                return std::nullopt;
            }
            plan.worktree = true;
            plan.repo_root = s.repo;
            plan.task_id = s.task_id;
        } else {
            plan.cwd = s.cwd.empty() ? "." : s.cwd;
        }
    } else if (starts_with(h.source, "spawn:")) {
        plan.cwd = h.source.substr(std::strlen("spawn:"));
        if (plan.cwd.empty()) plan.cwd = ".";
    } else if (starts_with(h.source, "worktree:")) {
        const std::string rest = h.source.substr(std::strlen("worktree:"));
        const size_t sep = rest.find(':');
        if (sep == std::string::npos || sep == 0 || sep + 1 >= rest.size()) {
            why = "NODATA:worktree-plan";
            return std::nullopt;
        }
        plan.worktree = true;
        plan.repo_root = rest.substr(0, sep);
        plan.task_id = rest.substr(sep + 1);
    } else {
        why = kNodataNoCallback;
        return std::nullopt;
    }
    if (plan.argv.empty()) plan.argv = lex_argv(h.mechanism);
    if (plan.argv.empty()) {
        why = "NODATA:empty-argv";
        return std::nullopt;
    }
    return plan;
}

/* ---- in-process job state ----------------------------------------------- */

struct JobState {
    std::mutex        mu;
    PrototypeResult   result;
    bool              done = false;      /* a real result is available */
    /* Atomic: the cancellation path marks it while unwinding, and TSan must
     * see a defined happens-before edge across a pthread_cancel. */
    std::atomic<bool> finished{false};   /* the thread body is at its end */
    bool              abandoned = false; /* give up: never write a result */
    bool              cancel_sent = false;
    Clock::time_point cancel_at;
    std::thread       thread;
};

struct InProcRunning {
    std::shared_ptr<JobState> st;
    size_t            idx = 0;
    Clock::time_point start;
};

struct SpawnRunning {
    pid_t             pid = -1;
    int               fd = -1;
    size_t            idx = 0;
    Clock::time_point start;
    uint64_t          timeout_ns = 0; // 0 = TournamentConfig::prototype_timeout_ns
    std::string       blob;
    bool              eof = false;
    bool              landlock_enforced = false;
    std::string       landlock_reason;
    std::optional<cyber::sandbox::WorktreeLease> lease;
    std::string       repo_root;
};

struct SpawnHandoff {
    bool        ok = false;
    pid_t       pid = -1;
    std::string why;
    bool        landlock_enforced = false;
    std::string landlock_reason;
};

/* Jails the *calling thread* with Landlock, then posix_spawns the child.
 * Landlock domains are per-thread and inherited across exec, so the child is
 * confined while the rest of the daemon stays unrestricted: this is the only
 * way to jail a posix_spawn child without a fork. */
void spawn_jailed(const SpawnPlan& plan, const std::string& cwd, int write_fd,
                  unsigned cpu, SpawnHandoff& ho) {
    std::thread spawner([&] {
        pin_spawner_thread(cpu);

        cyber::sandbox::LandlockPolicy policy;
        policy.read_only_paths = {"/usr", "/bin", "/sbin", "/lib", "/lib64",
                                  "/etc", "/proc", "/sys"};
        policy.read_write_paths = {cwd, "/dev/null"};
        policy.block_network = true;
        policy.enforce_abi6_scope = true;
        policy.allow_ro_fallback_on_enosys = false;
        std::string lerr;
        const int lrc = cyber::sandbox::apply_landlock_self(policy, &lerr);
        ho.landlock_enforced = (lrc == 0);
        if (!ho.landlock_enforced) {
            ho.landlock_reason = "NODATA:landlock-unenforced:" + lerr;
        }

        std::vector<char*> argv;
        argv.reserve(plan.argv.size() + 1);
        for (const std::string& a : plan.argv) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        posix_spawn_file_actions_t fa;
        if (posix_spawn_file_actions_init(&fa) != 0) {
            ho.why = kNodataSpawn;
            return;
        }
        (void)posix_spawn_file_actions_adddup2(&fa, write_fd, STDOUT_FILENO);
        (void)posix_spawn_file_actions_addclose(&fa, write_fd);
        (void)posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
#if defined(__linux__)
        (void)posix_spawn_file_actions_addchdir_np(&fa, cwd.c_str());
#else
        (void)cwd;
#endif

        posix_spawnattr_t attr;
        if (posix_spawnattr_init(&attr) != 0) {
            posix_spawn_file_actions_destroy(&fa);
            ho.why = kNodataSpawn;
            return;
        }
        /* Own process group: a timeout kills the whole branch tree. */
        (void)posix_spawnattr_setpgroup(&attr, 0);
        (void)posix_spawnattr_setflags(&attr, static_cast<short>(POSIX_SPAWN_SETPGROUP));

        pid_t pid = -1;
        /* Zero-trust child environment: a tournament prototype never inherits
         * a SKIP_* escape hatch. */
        const cyber::childenv::ChildEnv child_env(environ);
        const int rc =
            posix_spawnp(&pid, argv[0], &fa, &attr, argv.data(), child_env.data());
        posix_spawnattr_destroy(&attr);
        posix_spawn_file_actions_destroy(&fa);
        if (rc != 0) {
            ho.why = std::string(kNodataSpawn) + ":" + std::strerror(rc);
            return;
        }
        ho.ok = true;
        ho.pid = pid;
    });
    spawner.join();
}

PrototypeResult external_result(const std::string& blob, int status, uint64_t wall_ms) {
    PrototypeResult r;
    if (blob.empty()) {
        r.wall_ms = wall_ms;
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            r.ok = true;
            r.primary_metric = 1.0;
        } else {
            const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            r.nodata = "NODATA:exit-" + std::to_string(code);
        }
        return r;
    }
    r = decode(blob);
    r.wall_ms = wall_ms;
    if (!WIFEXITED(status) && r.nodata.empty()) {
        r.ok = false;
        r.nodata = "NODATA:abnormal-exit";
    }
    return r;
}

/* pthread_cancel unwinds a thread with __forced_unwind. Catching it by
 * reference and rethrowing is the documented glibc idiom, but GCC 13's UBSan
 * reports a spurious "reference binding to null pointer" for it (the forced
 * unwind object is null by ABI design). Disable the check only in this helper:
 * the measured prototype itself is compiled normally and stays instrumented. */
#if defined(__GNUC__) && !defined(__clang__)
__attribute__((no_sanitize("undefined")))
#endif
PrototypeResult measure_prototype_guarded(const PrototypeSpec& fn, JobState& st) {
    try {
        return fn.build_and_measure();
    } catch (__cxxabiv1::__forced_unwind&) {
        /* pthread_cancel unwinds with this; swallowing it is undefined (glibc
         * aborts). Mark the thread dead so the owner can join it, then let the
         * cancellation win. */
        st.finished.store(true, std::memory_order_release);
        throw;
    } catch (...) {
        PrototypeResult r{};
        r.nodata = kNodataThrew;
        return r;
    }
}

} // namespace

/* ---- evidence grades and the MAP-Elites archive -------------------------- */

const char* evidence_grade_name(EvidenceGrade grade) noexcept {
    switch (grade) {
        case EvidenceGrade::Nodata:            return "NODATA";
        case EvidenceGrade::Model:             return "MODEL";
        case EvidenceGrade::MeasuredCandidate: return "MEASURED_CANDIDATE";
        case EvidenceGrade::ProvedRestricted:  return "PROVED_RESTRICTED";
    }
    return "NODATA";
}

bool evidence_grade_dominates(EvidenceGrade a, EvidenceGrade b) noexcept {
    /* Strict: equal grades never dominate, so an equal-grade candidate can
     * never displace a cell occupant. */
    return static_cast<std::uint8_t>(a) > static_cast<std::uint8_t>(b);
}

/* ---- minimum-improvement policy ----------------------------------------- */

const char* min_improvement_source_name(MinImprovementSource source) noexcept {
    switch (source) {
        case MinImprovementSource::Unspecified:      return "NODATA";
        case MinImprovementSource::ModelDefault:     return "MODEL";
        case MinImprovementSource::Calibrated:       return "CALIBRATED";
        case MinImprovementSource::OperatorExplicit: return "OPERATOR";
    }
    return "NODATA";
}

MinImprovementPolicy MinImprovementPolicy::model_default() {
    MinImprovementPolicy p;
    p.source = MinImprovementSource::ModelDefault;
    p.value = kModelDefaultMinImprovement;
    p.justification = "documented-heuristic:not-a-measured-sesoi";
    return p;
}

MinImprovementPolicy MinImprovementPolicy::unspecified() {
    MinImprovementPolicy p;
    p.source = MinImprovementSource::Unspecified;
    p.value = std::numeric_limits<double>::quiet_NaN();
    p.justification = "no-bar-specified";
    return p;
}

MinImprovementPolicy MinImprovementPolicy::operator_explicit(
    double value, std::string justification) {
    MinImprovementPolicy p;
    p.source = MinImprovementSource::OperatorExplicit;
    p.value = value;
    p.justification = std::move(justification);
    return p;
}

MinImprovementPolicy MinImprovementPolicy::calibrated(
    double value, std::string calibration_sha256, std::string justification) {
    MinImprovementPolicy p;
    p.source = MinImprovementSource::Calibrated;
    p.value = value;
    p.calibration_sha256 = std::move(calibration_sha256);
    p.justification = std::move(justification);
    return p;
}

std::string MinImprovementPolicy::describe() const {
    switch (source) {
        case MinImprovementSource::ModelDefault: {
            std::string out = "MODEL:min-improvement=" + fmt_double(value);
            if (!justification.empty()) out += ":" + justification;
            return out;
        }
        case MinImprovementSource::Calibrated: {
            std::string out = "CALIBRATED:min-improvement=" + fmt_double(value);
            out += ":receipt=";
            out += calibration_sha256.empty() ? "NODATA:receipt-absent"
                                             : calibration_sha256;
            if (!justification.empty()) out += ":" + justification;
            return out;
        }
        case MinImprovementSource::OperatorExplicit: {
            std::string out = "OPERATOR:min-improvement=" + fmt_double(value);
            if (!justification.empty()) out += ":" + justification;
            return out;
        }
        case MinImprovementSource::Unspecified:
            break;
    }
    return "NODATA:min-improvement-unspecified";
}

bool MapElitesArchive::offer(ArchiveCandidate candidate) {
    if (candidate.cell.empty() || candidate.id.empty()) return false;
    const auto it = cells_.find(candidate.cell);
    if (it == cells_.end()) {
        /* An empty cell is filled by any recorded candidate, including NODATA:
         * that records a known dead end without displacing evidence. */
        cells_.emplace(candidate.cell, std::move(candidate));
        return true;
    }
    if (!evidence_grade_dominates(candidate.grade, it->second.grade)) return false;
    it->second = std::move(candidate);
    return true;
}

std::optional<ArchiveCandidate> MapElitesArchive::occupant(std::string_view cell) const {
    const auto it = cells_.find(cell);
    if (it == cells_.end()) return std::nullopt;
    return it->second;
}

std::vector<ArchiveCandidate> MapElitesArchive::cells() const {
    std::vector<ArchiveCandidate> out;
    out.reserve(cells_.size());
    for (const auto& [key, candidate] : cells_) {
        (void)key;
        out.push_back(candidate);
    }
    return out;
}

/* ---- paired TOST selection ---------------------------------------------- */

PairedTost paired_tost(const double* baseline, const double* candidate,
                       std::size_t n, double mde, double alpha) {
    PairedTost r;
    r.pairs = n;
    if (baseline == nullptr || candidate == nullptr) {
        r.verdict = "NODATA:no-measurement";
        return r;
    }
    if (n < 2) {
        r.verdict = "NODATA:insufficient-pairs";
        return r;
    }
    if (!std::isfinite(mde) || mde < 0.0 || !(alpha > 0.0 && alpha < 0.5)) {
        r.verdict = "NODATA:invalid-config";
        return r;
    }

    std::vector<double> rel(n, 0.0);
    std::vector<double> zeros(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        if (!std::isfinite(baseline[i]) || !std::isfinite(candidate[i])) {
            r.verdict = "NODATA:invalid-samples";
            return r;
        }
        const double denom = std::max(std::fabs(baseline[i]), 1e-12);
        rel[i] = (candidate[i] - baseline[i]) / denom;
    }

    double mean = 0.0;
    double m2 = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double delta = rel[i] - mean;
        mean += delta / static_cast<double>(i + 1);
        m2 += delta * (rel[i] - mean);
    }
    const double df = static_cast<double>(n - 1);
    const double sd = std::sqrt(m2 / df);
    const double se = sd / std::sqrt(static_cast<double>(n));
    r.mean_delta = mean;
    r.sd = sd;
    r.se = se;

    /* The interval and equivalence p come from the shared paired-t code. */
    const cyber::stats::TostResult tr =
        cyber::stats::tost_paired(rel.data(), zeros.data(), n, mde, alpha);
    if (tr.valid) {
        r.ci_lo = tr.ci_lo;
        r.ci_hi = tr.ci_hi;
        r.p_tost = std::max(tr.p_lower, tr.p_upper);
    }

    /* One-sided superiority p for H0: mean <= 0. */
    if (se > 0.0) {
        r.p_value = 1.0 - cyber::stats::detail::student_t_cdf(mean / se, df);
    } else {
        r.p_value = mean > 0.0 ? 0.0 : (mean == 0.0 ? 0.5 : 1.0);
    }

    r.detected_mde = sd > 0.0 ? cyber::stats::mde_paired(n, sd, alpha, 0.80) : 0.0;
    r.powered = sd <= 0.0 || (std::isfinite(r.detected_mde) && r.detected_mde <= mde);

    if (!r.powered) {
        r.verdict = "NODATA:insufficient-power";
    } else if (mean <= -mde) {
        r.verdict = "FAIL:regressed";
    } else if (mean < mde) {
        r.verdict = "FAIL:tied";
    } else if (!(r.ci_lo > 0.0)) {
        r.verdict = "FAIL:ci-not-clear";
    } else {
        r.verdict = "PASS"; /* Holm decides across the family */
    }
    return r;
}

void holm_adjust_tost(std::vector<PairedTost>& family, double mde, double alpha) {
    std::vector<double> raw;
    raw.reserve(family.size());
    for (const PairedTost& f : family) raw.push_back(f.p_value);
    const std::vector<double> adjusted = holm_step_down(raw);
    for (std::size_t i = 0; i < family.size(); ++i) {
        PairedTost& f = family[i];
        f.p_holm = adjusted[i];
        if (f.verdict.rfind("NODATA:", 0) == 0) {
            f.accepted = false;
            continue;
        }
        if (!(f.powered && f.pairs >= 2 && std::isfinite(f.mean_delta) &&
              f.mean_delta >= mde && f.ci_lo > 0.0)) {
            f.accepted = false;
            continue;
        }
        if (!(f.p_holm < alpha)) {
            f.accepted = false;
            f.verdict = "FAIL:holm-rejected";
            continue;
        }
        f.accepted = true;
        f.verdict = "PASS";
    }
}

Tournament::Tournament(TournamentConfig cfg) : cfg_(cfg) {
    if (cfg_.max_parallel == 0) cfg_.max_parallel = 1;
    /* A paired test needs at least two pairs; below that the legacy point
     * estimate path applies instead of an impossible TOST. */
    if (cfg_.min_pairs < 2) cfg_.min_pairs = 2;
    /* Typed provenance of the bar.  A caller that only changed the legacy
     * numeric field gets an explicit OPERATOR policy; a caller that supplied a
     * policy is authoritative and its value wins.  The untouched default stays
     * MODEL-labelled: the 2% bar is a heuristic, never a measured SESOI. */
    if (cfg_.min_improvement_policy.source == MinImprovementSource::ModelDefault &&
        cfg_.min_improvement != kModelDefaultMinImprovement) {
        cfg_.min_improvement_policy = MinImprovementPolicy::operator_explicit(
            cfg_.min_improvement, "caller-set-numeric-bar");
    } else if (cfg_.min_improvement_policy.source != MinImprovementSource::ModelDefault &&
               cfg_.min_improvement_policy.source != MinImprovementSource::Unspecified) {
        cfg_.min_improvement = cfg_.min_improvement_policy.value;
    }
}

bool Tournament::add(Hypothesis h) {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    if (h.id.empty()) return false;
    if (hypotheses_.size() >= cfg_.max_hypotheses) return false;
    for (const auto& existing : hypotheses_) {
        if (existing.id == h.id) return false;
    }
    hypotheses_.push_back(std::move(h));
    return true;
}

bool Tournament::extend(std::string_view parent_id, Hypothesis child) {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    if (child.id.empty() || child.id == parent_id) return false;
    if (hypotheses_.size() >= cfg_.max_hypotheses) return false;
    const auto parent = std::find_if(
        hypotheses_.begin(), hypotheses_.end(),
        [&](const Hypothesis& h) { return h.id == parent_id; });
    if (parent == hypotheses_.end()) return false;
    for (const auto& existing : hypotheses_) {
        if (existing.id == child.id) return false;
    }
    /* Lineage is authoritative: an inherited parent is filled in, a
     * contradictory one is refused rather than silently rewritten. */
    if (child.parent_id.empty()) {
        child.parent_id = std::string(parent_id);
    } else if (child.parent_id != parent_id) {
        return false;
    }
    hypotheses_.push_back(std::move(child));
    return true;
}

std::vector<std::string> Tournament::lineage(std::string_view id) const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    std::map<std::string, std::string, std::less<>> parent_of;
    for (const Hypothesis& h : hypotheses_) parent_of[h.id] = h.parent_id;

    std::vector<std::string> chain;
    std::string cursor(id);
    /* Bounded by the registry size: a cycle can never loop forever. */
    for (std::size_t depth = 0; depth <= parent_of.size(); ++depth) {
        const auto it = parent_of.find(cursor);
        if (it == parent_of.end()) return {};
        chain.push_back(cursor);
        if (it->second.empty()) break;
        cursor = it->second;
    }
    /* A hand-built cycle in the registry is not a lineage: refuse it. */
    if (chain.size() > parent_of.size()) return {};
    std::reverse(chain.begin(), chain.end());
    return chain;
}

std::vector<std::string> Tournament::hypothesis_ids() const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    std::vector<std::string> ids;
    ids.reserve(hypotheses_.size());
    for (const Hypothesis& h : hypotheses_) ids.push_back(h.id);
    return ids;
}

std::optional<std::string> Tournament::next_candidate() const {
    return next_candidate(false);
}

std::optional<std::string> Tournament::next_candidate(bool include_retired) const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    /* Every arm ever run is a candidate to revisit (the archive keeps its
     * evidence, trial_counts_ keeps its schedule), plus every registered but
     * not-yet-run hypothesis at zero trials.  A retired arm is retained and
     * queryable, but it leaves the default active set (turnover). */
    std::map<std::string, std::size_t, std::less<>> counts = trial_counts_;
    for (const Hypothesis& h : hypotheses_) counts.try_emplace(h.id, 0);
    if (counts.empty()) return std::nullopt;

    std::optional<std::string> best;
    std::size_t best_trials = 0;
    for (const auto& [id, trials] : counts) {
        if (!include_retired) {
            const auto it = retire_states_.find(id);
            if (it != retire_states_.end() && it->second.retired) continue;
        }
        if (!best.has_value() || trials < best_trials ||
            (trials == best_trials && id < *best)) {
            best = id;
            best_trials = trials;
        }
    }
    return best;
}

bool Tournament::is_retired(std::string_view id) const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    const auto it = retire_states_.find(id);
    return it != retire_states_.end() && it->second.retired;
}

std::string Tournament::retire_reason(std::string_view id) const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    const auto it = retire_states_.find(id);
    if (it == retire_states_.end()) return {};
    return it->second.retired ? it->second.retire_reason : std::string{};
}

std::vector<std::string> Tournament::retired_ids() const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    std::vector<std::string> ids;
    for (const auto& [id, state] : retire_states_) {
        if (state.retired) ids.push_back(id);
    }
    return ids;
}

std::vector<std::string> Tournament::active_ids() const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    std::vector<std::string> ids;
    for (const Hypothesis& h : hypotheses_) {
        const auto it = retire_states_.find(h.id);
        if (it == retire_states_.end() || !it->second.retired) {
            ids.push_back(h.id);
        }
    }
    return ids;
}

std::size_t Tournament::trial_count(std::string_view id) const {
    std::lock_guard<std::mutex> lk(hypotheses_mu_);
    const auto it = trial_counts_.find(id);
    return it == trial_counts_.end() ? 0 : it->second;
}

std::vector<PrototypeResult> Tournament::run(const std::vector<PrototypeSpec>& specs) {
    results_.clear();
    specs_.clear();
    selection_nodata_.clear();
    killed_.clear();
    peak_parallel_ = 0;

    /* Fresh read of hypotheses_ inside run(): add() may have been called after
     * the caller built its spec vector, and a stale snapshot must never decide
     * a receipt. The registered hypothesis is authoritative; the spec's copy
     * only fills specs that were never registered. The registry may be mutated
     * concurrently by add(), so it is copied under the mutex once and the
     * snapshot is used for the whole run. */
    const std::vector<Hypothesis> hypotheses = [&] {
        std::lock_guard<std::mutex> lk(hypotheses_mu_);
        return hypotheses_;
    }();
    specs_ = specs;
    for (PrototypeSpec& spec : specs_) {
        for (const Hypothesis& h : hypotheses) {
            if (h.id != spec.hyp.id) continue;
            /* Registered metadata is authoritative, but a stale/empty
             * registry entry must not erase the spec's structured spawn. */
            const std::optional<SpawnSpec> spec_spawn = spec.hyp.spawn;
            const HypothesisSource spec_origin = spec.hyp.origin;
            spec.hyp = h;
            if (!spec.hyp.spawn.has_value() && spec_spawn.has_value()) {
                spec.hyp.spawn = spec_spawn;
            }
            if (spec.hyp.origin == HypothesisSource::Unspecified &&
                spec_origin != HypothesisSource::Unspecified) {
                spec.hyp.origin = spec_origin;
            }
            break;
        }
        normalize_hypothesis(spec.hyp, static_cast<bool>(spec.build_and_measure));
    }

    std::stable_sort(specs_.begin(), specs_.end(),
                     [](const PrototypeSpec& a, const PrototypeSpec& b) {
                         return a.hyp.id < b.hyp.id;
                     });
    if (specs_.size() > cfg_.max_hypotheses) specs_.resize(cfg_.max_hypotheses);

    const size_t n = specs_.size();
    results_.assign(n, PrototypeResult{});
    if (n == 0) return results_;

    const Clock::time_point start = Clock::now();
    const bool has_deadline = cfg_.deadline_ns > 0;
    const Clock::time_point deadline =
        has_deadline ? start + std::chrono::nanoseconds(cfg_.deadline_ns) : Clock::time_point::max();

    std::vector<InProcRunning> inproc;
    std::vector<SpawnRunning> spawned;
    size_t next = 0;
    bool cancelled = false;

    const auto over_deadline = [&] { return has_deadline && Clock::now() >= deadline; };
    /* limit_ns == 0 falls back to the tournament-wide prototype timeout. */
    const auto timed_out = [&](Clock::time_point t0, uint64_t limit_ns) {
        const uint64_t lim = limit_ns > 0 ? limit_ns : cfg_.prototype_timeout_ns;
        return lim > 0 && (Clock::now() - t0) > std::chrono::nanoseconds(lim);
    };

    for (;;) {
        /* ---- in-process jobs: done / timeout / deadline ------------------ */
        for (size_t i = 0; i < inproc.size();) {
            InProcRunning& r = inproc[i];
            bool done = false;
            {
                std::lock_guard<std::mutex> lk(r.st->mu);
                done = r.st->done;
            }
            if (done) {
                r.st->thread.join();
                {
                    std::lock_guard<std::mutex> lk(r.st->mu);
                    results_[r.idx] = std::move(r.st->result);
                }
                inproc.erase(inproc.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            const bool expired = timed_out(r.start, 0) || cancelled;
            if (!expired) {
                ++i;
                continue;
            }
            const char* reason = cancelled ? kNodataDeadline : kNodataTimeout;
            if (!r.st->cancel_sent) {
                (void)::pthread_cancel(r.st->thread.native_handle());
                r.st->cancel_sent = true;
                r.st->cancel_at = Clock::now();
                ++i;
                continue;
            }
            /* Reap the cancelled thread, or abandon it after a bounded grace.
             * An abandoned thread keeps its shared state alive and is
             * forbidden from writing a result (checked under st->mu). */
            const bool finished = r.st->finished.load(std::memory_order_acquire);
            if (finished) {
                r.st->thread.join();
                results_[r.idx] = nodata_result(reason);
                inproc.erase(inproc.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            if (Clock::now() - r.st->cancel_at > 250ms) {
                {
                    std::lock_guard<std::mutex> lk(r.st->mu);
                    r.st->abandoned = true;
                }
                r.st->thread.detach();
                results_[r.idx] = nodata_result(reason);
                inproc.erase(inproc.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            ++i;
        }

        /* ---- spawned jobs: drain / reap / timeout / deadline ------------- */
        for (size_t i = 0; i < spawned.size();) {
            SpawnRunning& r = spawned[i];
            drain_fd(r.fd, r.blob, &r.eof);

            int status = 0;
            const pid_t got = ::waitpid(r.pid, &status, WNOHANG);
            if (got == r.pid) {
                drain_fd(r.fd, r.blob, &r.eof);
                ::close(r.fd);
                r.fd = -1;
                if (r.lease.has_value()) {
                    cyber::sandbox::WorktreeSandboxManager mgr(r.repo_root);
                    mgr.dispose(*r.lease, /*archive_diff_as_baseline=*/false);
                }
                PrototypeResult res =
                    external_result(r.blob, status, elapsed_ms(r.start));
                if (!r.landlock_enforced && res.ok) {
                    /* ok measurement, weaker isolation: carry the caveat in the
                     * typed field so it lands in the receipt. */
                    res.nodata = r.landlock_reason;
                }
                results_[r.idx] = std::move(res);
                spawned.erase(spawned.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            if (got < 0 && errno != EINTR) {
                ::close(r.fd);
                r.fd = -1;
                if (r.lease.has_value()) {
                    cyber::sandbox::WorktreeSandboxManager mgr(r.repo_root);
                    mgr.dispose(*r.lease, /*archive_diff_as_baseline=*/true);
                }
                results_[r.idx] = nodata_result("NODATA:wait-failed");
                spawned.erase(spawned.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            const bool expired = timed_out(r.start, r.timeout_ns) || cancelled;
            if (!expired) {
                ++i;
                continue;
            }
            /* Process-group SIGKILL: the branch and everything it spawned. */
            (void)::kill(-r.pid, SIGKILL);
            (void)::kill(r.pid, SIGKILL);
            (void)::waitpid(r.pid, &status, 0);
            drain_fd(r.fd, r.blob, &r.eof);
            ::close(r.fd);
            r.fd = -1;
            if (r.lease.has_value()) {
                cyber::sandbox::WorktreeSandboxManager mgr(r.repo_root);
                mgr.dispose(*r.lease, /*archive_diff_as_baseline=*/true);
            }
            results_[r.idx] =
                nodata_result(cancelled ? kNodataDeadline : kNodataTimeout);
            spawned.erase(spawned.begin() + static_cast<std::ptrdiff_t>(i));
        }

        /* ---- deadline cancellation -------------------------------------- */
        if (!cancelled && over_deadline()) {
            cancelled = true;
            /* First pass requests cancellation; later ticks reap/abandon. */
            for (InProcRunning& r : inproc) {
                if (!r.st->cancel_sent) {
                    (void)::pthread_cancel(r.st->thread.native_handle());
                    r.st->cancel_sent = true;
                    r.st->cancel_at = Clock::now();
                }
            }
        }

        /* ---- launch while a slot is free -------------------------------- */
        while (!cancelled && (inproc.size() + spawned.size()) < cfg_.max_parallel &&
               next < n && !over_deadline()) {
            const PrototypeSpec& spec = specs_[next];
            const unsigned cpu = core_for_slot(inproc.size() + spawned.size());

            if (spec.build_and_measure) {
                auto st = std::make_shared<JobState>();
                PrototypeSpec fn = spec; /* copy: the spec vector is not shared */
                st->thread = std::thread([st, fn = std::move(fn), cpu] {
                    pin_current_thread(cpu);
                    PrototypeResult r = measure_prototype_guarded(fn, *st);
                    {
                        std::lock_guard<std::mutex> lk(st->mu);
                        if (!st->abandoned) {
                            st->result = std::move(r);
                            st->done = true;
                        }
                    }
                    st->finished.store(true, std::memory_order_release);
                });
                InProcRunning r;
                r.st = std::move(st);
                r.idx = next;
                r.start = Clock::now();
                inproc.push_back(std::move(r));
                ++next;
            } else {
                SpawnPlan plan;
                std::string why;
                const std::optional<SpawnPlan> parsed = spawn_plan_for(spec.hyp, why);
                if (!parsed.has_value()) {
                    results_[next] = nodata_result(why);
                    ++next;
                    continue;
                }
                plan = *parsed;

                std::string cwd = plan.cwd;
                std::optional<cyber::sandbox::WorktreeLease> lease;
                if (plan.worktree) {
                    cyber::sandbox::WorktreeSandboxManager mgr(plan.repo_root);
                    auto got = mgr.checkout(plan.task_id);
                    if (!got.has_value()) {
                        results_[next] = nodata_result(got.error());
                        ++next;
                        continue;
                    }
                    lease = *got;
                    cwd = lease->wt_path.string();
                }

                int pfd[2] = {-1, -1};
                if (::pipe(pfd) != 0) {
                    if (lease.has_value()) {
                        cyber::sandbox::WorktreeSandboxManager mgr(plan.repo_root);
                        mgr.dispose(*lease, false);
                    }
                    results_[next] = nodata_result(kNodataPipe);
                    ++next;
                    continue;
                }
                const int fl = ::fcntl(pfd[0], F_GETFL, 0);
                (void)::fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

                SpawnHandoff ho;
                spawn_jailed(plan, cwd, pfd[1], cpu, ho);
                ::close(pfd[1]);
                if (!ho.ok) {
                    ::close(pfd[0]);
                    if (lease.has_value()) {
                        cyber::sandbox::WorktreeSandboxManager mgr(plan.repo_root);
                        mgr.dispose(*lease, false);
                    }
                    results_[next] = nodata_result(ho.why);
                    ++next;
                    continue;
                }
                SpawnRunning r;
                r.pid = ho.pid;
                r.fd = pfd[0];
                r.idx = next;
                r.start = Clock::now();
                r.timeout_ns = plan.timeout_ns;
                r.landlock_enforced = ho.landlock_enforced;
                r.landlock_reason = ho.landlock_reason;
                r.lease = std::move(lease);
                r.repo_root = plan.repo_root;
                spawned.push_back(std::move(r));
                ++next;
            }
            peak_parallel_ = std::max(peak_parallel_, inproc.size() + spawned.size());
        }

        if (inproc.empty() && spawned.empty() && (cancelled || next >= n || over_deadline())) break;
        std::this_thread::sleep_for(1ms);
    }

    for (size_t i = next; i < n; ++i) {
        if (!results_[i].ok && results_[i].nodata.empty()) {
            results_[i] = nodata_result(kNodataDeadline);
        }
    }

    /* Post-run bookkeeping.  Every measured arm is offered to the MAP-Elites
     * archive (so a loser is retained, not discarded when the next run clears
     * results_), its trial count advances, and a pre-registered kill line is
     * evaluated against the baseline. */
    std::optional<size_t> baseline;
    for (size_t i = 0; i < results_.size(); ++i) {
        if (results_[i].ok) { baseline = i; break; }
    }
    {
        std::lock_guard<std::mutex> lk(hypotheses_mu_);
        for (size_t i = 0; i < specs_.size() && i < results_.size(); ++i) {
            const Hypothesis& h = specs_[i].hyp;
            PrototypeResult& r = results_[i];
            ++trial_counts_[h.id];

            if (baseline.has_value() && r.ok && std::isfinite(h.kill_line)) {
                const double base = results_[*baseline].primary_metric;
                const double scale = std::max(std::fabs(base), 1e-12);
                const double improvement = (r.primary_metric - base) / scale;
                if (improvement < h.kill_line) {
                    r.killed = true;
                    r.kill_reason = "KILLED_AT_LINE:relative-improvement<" +
                                    fmt_double(h.kill_line);
                    killed_.push_back(h.id);
                }
            }

            /* Turnover: observe this round's effect relative to the baseline.
             * A NODATA round is never an improvement.  Retirement keeps the
             * hypothesis registered and archived; it only leaves the default
             * re-selection set. */
            double effect = std::numeric_limits<double>::quiet_NaN();
            if (r.ok && baseline.has_value()) {
                const double base = results_[*baseline].primary_metric;
                effect = (r.primary_metric - base) /
                         std::max(std::fabs(base), 1e-12);
            }
            cyber::experiment::RetireState& retire_state =
                retire_states_[h.id];
            retire_state = cyber::experiment::observe_retire_round(
                               retire_state, cfg_.retire, effect)
                               .state;

            ArchiveCandidate candidate;
            candidate.id = h.id;
            candidate.cell = h.cell.empty() ? h.id : h.cell;
            candidate.grade = r.effective_grade();
            candidate.fitness = r.ok ? r.primary_metric : 0.0;
            candidate.artifact_sha = r.artifact_sha;
            if (r.ok && baseline.has_value()) {
                cyber::experiment::ExperimentReceipt arm_exp;
                arm_exp.experiment_id = "tournament-arm:" + h.id;
                arm_exp.hypothesis = h.thesis.empty() ? h.id : h.thesis;
                arm_exp.metric = "primary_metric";
                arm_exp.direction = "maximize";
                arm_exp.decision_rule = "archive ok arm with non-empty baseline";
                arm_exp.baseline_id = specs_[*baseline].hyp.id;
                arm_exp.seeds_nodata = "NODATA:no-seed-registry";
                arm_exp.kill_line = std::isfinite(h.kill_line)
                                        ? "relative-improvement>=" + fmt_double(h.kill_line)
                                        : "NODATA:no-kill-line-registered";
                arm_exp.retire_condition = cfg_.retire.describe();
                arm_exp.verdict = r.killed ? cyber::experiment::ExperimentVerdict::Killed
                                           : cyber::experiment::ExperimentVerdict::Held;
                arm_exp.verdict_reason = r.killed ? r.kill_reason : std::string("MEASURED");
                arm_exp.evidence_refs.push_back("tournament_arm:" + h.id);
                arm_exp.evidence_refs.push_back("primary_metric:" + fmt_double(r.primary_metric));
                if (!r.artifact_sha.empty()) {
                    arm_exp.evidence_refs.push_back("artifact_sha:" + r.artifact_sha);
                }
                cyber::experiment::seal_experiment_receipt(arm_exp);
                const cyber::experiment::ExperimentValidation exp_v =
                    cyber::experiment::validate_experiment_receipt(arm_exp);
                if (!exp_v.ok) {
                    r.ok = false;
                    r.nodata = "RED:experiment-receipt-invalid:" + exp_v.reason;
                    continue;
                }
            }
            archive_.offer(std::move(candidate));
        }
    }
    std::sort(killed_.begin(), killed_.end());
    return results_;
}

std::vector<size_t> Tournament::pareto_front() const {
    std::vector<size_t> front;
    for (size_t i = 0; i < results_.size(); ++i) {
        if (!results_[i].ok) continue;
        bool dominated = false;
        for (size_t j = 0; j < results_.size() && !dominated; ++j) {
            if (i == j || !results_[j].ok) continue;
            if (dominates(results_[j], results_[i])) dominated = true;
        }
        if (!dominated) front.push_back(i);
    }
    return front;
}

std::optional<size_t> Tournament::winner() const {
    selection_nodata_.clear();
    selection_evidence_.clear();
    /* A selection that must rest on a measured bar refuses to run on the
     * MODEL heuristic (or on an unspecified policy): no silent 0.02. */
    if (cfg_.require_calibrated_min_improvement &&
        !cfg_.min_improvement_policy.measured()) {
        selection_nodata_ = "NODATA:min-improvement-uncalibrated:" +
                            cfg_.min_improvement_policy.describe();
        return std::nullopt;
    }
    const std::vector<size_t> front = pareto_front();
    if (front.empty()) {
        selection_nodata_ = kNodataNoPrototypes;
        return std::nullopt;
    }

    std::optional<size_t> baseline;
    for (size_t i = 0; i < results_.size(); ++i) {
        if (results_[i].ok) { baseline = i; break; }
    }
    if (!baseline) {
        selection_nodata_ = kNodataNoBaseline;
        return std::nullopt;
    }

    auto validate_winner_acceptance = [&](size_t win_idx, size_t base_idx) -> bool {
        cyber::experiment::ExperimentReceipt exp;
        const std::string sha = receipt_sha256();
        exp.experiment_id = "tournament:" + sha.substr(0, 16);
        exp.hypothesis =
            "winner " + specs_[win_idx].hyp.id + " beats baseline " +
            specs_[base_idx].hyp.id;
        exp.metric = "primary_metric";
        exp.direction = "maximize";
        exp.decision_rule =
            "winner iff on Pareto front and meets improvement/TOST gate";
        exp.decision_rule += ";bar=" + cfg_.min_improvement_policy.describe();
        exp.baseline_id = specs_[base_idx].hyp.id;
        exp.seeds_nodata = "NODATA:no-seed-registry (paired replicates, not seeds)";
        exp.kill_line = std::isfinite(specs_[win_idx].hyp.kill_line)
                            ? specs_[win_idx].hyp.id + ":relative-improvement>=" +
                                  fmt_double(specs_[win_idx].hyp.kill_line)
                            : "NODATA:no-kill-line-registered";
        exp.retire_condition = cfg_.retire.describe();
        exp.verdict = cyber::experiment::ExperimentVerdict::Held;
        exp.verdict_reason = "winner:" + specs_[win_idx].hyp.id;
        exp.evidence_refs.push_back("tournament_receipt_sha256:" + sha);
        exp.evidence_refs.push_back("winner:" + specs_[win_idx].hyp.id);
        cyber::experiment::seal_experiment_receipt(exp);
        const cyber::experiment::ExperimentValidation v =
            cyber::experiment::validate_experiment_receipt(exp);
        if (!v.ok) {
            selection_nodata_ = "RED:experiment-receipt-invalid:" + v.reason;
            return false;
        }
        return true;
    };

    /* TOST path: the baseline carries enough paired replicates to test each
     * branch statistically. Pareto filters; Holm-corrected paired evidence
     * decides; a tied/regressed/underpowered branch is never a winner. */
    if (results_[*baseline].replicates.size() >= cfg_.min_pairs) {
        const std::vector<double>& base_samples = results_[*baseline].replicates;
        std::vector<size_t>        idx;
        std::vector<PairedTost>    family;
        for (size_t i = 0; i < results_.size(); ++i) {
            if (i == *baseline || !results_[i].ok) continue;
            idx.push_back(i);
            PairedTost ev;
            if (results_[i].replicates.size() != base_samples.size()) {
                ev.verdict = "NODATA:unpaired-samples";
            } else {
                ev = paired_tost(base_samples.data(), results_[i].replicates.data(),
                                 base_samples.size(), cfg_.min_improvement, cfg_.alpha);
            }
            family.push_back(std::move(ev));
        }
        holm_adjust_tost(family, cfg_.min_improvement, cfg_.alpha);

        selection_evidence_.assign(results_.size(), PairedTost{});
        for (size_t k = 0; k < family.size(); ++k) selection_evidence_[idx[k]] = family[k];

        std::optional<size_t> best;
        for (size_t k = 0; k < family.size(); ++k) {
            if (!family[k].accepted) continue;
            if (std::find(front.begin(), front.end(), idx[k]) == front.end()) continue;
            if (!best.has_value() ||
                results_[idx[k]].primary_metric > results_[*best].primary_metric) {
                best = idx[k];
            }
        }
        if (!best.has_value()) {
            /* Never fall back to the least-bad branch. */
            selection_nodata_ = kNodataNoImprovement;
            return std::nullopt;
        }
        if (!validate_winner_acceptance(*best, *baseline)) return std::nullopt;
        return best;
    }

    size_t best = front.front();
    for (size_t idx : front) {
        if (results_[idx].primary_metric > results_[best].primary_metric) best = idx;
    }

    const double base = results_[*baseline].primary_metric;
    const double top = results_[best].primary_metric;
    const double scale = std::max(std::fabs(base), 1e-12);
    const double improvement = (top - base) / scale;
    if (!(improvement >= cfg_.min_improvement) || best == *baseline) {
        selection_nodata_ = kNodataNoImprovement;
        return std::nullopt;
    }
    if (!validate_winner_acceptance(best, *baseline)) return std::nullopt;
    return best;
}

std::string Tournament::receipt_sha256() const {
    std::string canon = "tournament/v1\n";
    canon += "max_hypotheses=" + std::to_string(cfg_.max_hypotheses) + "\n";
    canon += "max_parallel=" + std::to_string(cfg_.max_parallel) + "\n";
    canon += "min_improvement=" + fmt_double(cfg_.min_improvement) + "\n";
    canon += "min_improvement_policy=" + cfg_.min_improvement_policy.describe() + "\n";
    for (size_t i = 0; i < specs_.size(); ++i) {
        const Hypothesis& h = specs_[i].hyp;
        canon += "H|" + h.id + "|" + h.thesis + "|" + h.mechanism + "|" + h.source + "|" +
                 fmt_double(h.prior) + "|parent=" + h.parent_id + "|cell=" + h.cell +
                 "|kill=" + fmt_double(h.kill_line) + "\n";
        if (i >= results_.size()) continue;
        const PrototypeResult& r = results_[i];
        canon += std::string("R|") + (r.ok ? "ok" : "nodata") + "|" +
                 fmt_double(r.primary_metric) + "|" + fmt_double(r.secondary_metric) + "|" +
                 fmt_double(r.secondary_metric2) + "|" + r.artifact_sha + "|" + r.nodata +
                 "|killed=" + (r.killed ? "1" : "0") + "|" + r.kill_reason + "\n";
        canon += std::string("G|") + evidence_grade_name(r.effective_grade()) + "|" +
                 std::to_string(r.replicates.size());
        for (double v : r.replicates) canon += "|" + fmt_double(v);
        canon += "\n";
    }
    return cyber::core::sha256_hex(canon);
}

cyber::experiment::ExperimentReceipt Tournament::experiment_receipt() const {
    using cyber::experiment::ExperimentAblation;
    using cyber::experiment::ExperimentReceipt;
    using cyber::experiment::ExperimentVerdict;

    ExperimentReceipt e;
    const std::string sha = receipt_sha256();
    e.experiment_id = "tournament:" + sha.substr(0, 16);
    e.hypothesis =
        "select the best of " + std::to_string(specs_.size()) +
        " registered hypotheses under Pareto filtering and Holm-corrected paired TOST";
    e.metric = "primary_metric (maximize), paired relative delta vs baseline";
    e.direction = "maximize";
    e.decision_rule =
        "winner iff on the Pareto front and Holm-adjusted accepted "
        "(mean_delta >= MDE, ci_lo > 0, p_holm < alpha); else NODATA:no-improvement";

    std::optional<size_t> baseline;
    for (size_t i = 0; i < results_.size(); ++i) {
        if (results_[i].ok) { baseline = i; break; }
    }
    e.baseline_id = baseline.has_value() ? specs_[*baseline].hyp.id
                                        : "NODATA:no-baseline";

    /* Populates selection_evidence_ (Holm-adjusted) as a side effect. */
    const std::optional<size_t> win = winner();

    e.kill_line.clear();
    for (const PrototypeSpec& spec : specs_) {
        if (!std::isfinite(spec.hyp.kill_line)) continue;
        if (!e.kill_line.empty()) e.kill_line += ';';
        e.kill_line += spec.hyp.id + ":relative-improvement>=" +
                       fmt_double(spec.hyp.kill_line);
    }
    if (e.kill_line.empty()) e.kill_line = "NODATA:no-kill-line-registered";
    e.retire_condition = cfg_.retire.describe();
    e.seeds_nodata = "NODATA:no-seed-registry (paired replicates, not seeds)";

    /* Turnover result: a per-entity snapshot taken under the registry lock. */
    std::map<std::string, cyber::experiment::RetireState, std::less<>>
        retire_snapshot;
    {
        std::lock_guard<std::mutex> lk(hypotheses_mu_);
        retire_snapshot = retire_states_;
    }
    std::string retired_tokens;
    for (const auto& [id, state] : retire_snapshot) {
        if (!state.retired) continue;
        if (!retired_tokens.empty()) retired_tokens += ';';
        retired_tokens += id + ":" + state.retire_reason;
    }
    if (!retired_tokens.empty()) {
        e.retired = true;
        e.retire_reason = retired_tokens;
    }

    for (size_t i = 0; i < results_.size(); ++i) {
        ExperimentAblation a;
        a.id = i < specs_.size() ? specs_[i].hyp.id : "arm-" + std::to_string(i);
        const auto retire_it = retire_snapshot.find(a.id);
        if (retire_it != retire_snapshot.end() && retire_it->second.retired) {
            a.retired = true;
            a.retire_reason = retire_it->second.retire_reason;
        }
        const PrototypeResult& r = results_[i];
        const PairedTost& evidence =
            i < selection_evidence_.size() ? selection_evidence_[i] : PairedTost{};
        if (evidence.pairs > 0) {
            a.effect = evidence.mean_delta;
            a.verdict = evidence.verdict;
        } else if (r.ok && baseline.has_value() && i != *baseline) {
            const double base = results_[*baseline].primary_metric;
            a.effect = (r.primary_metric - base) / std::max(std::fabs(base), 1e-12);
            a.verdict = r.killed ? r.kill_reason : std::string("MEASURED");
        } else if (!r.ok) {
            a.verdict = r.nodata.empty() ? "NODATA:no-measurement" : r.nodata;
        } else {
            a.verdict = "BASELINE";
        }
        e.ablations.push_back(std::move(a));
    }
    if (e.ablations.empty()) e.ablations_nodata = "NODATA:no-hypotheses";

    if (win.has_value()) {
        e.verdict = ExperimentVerdict::Held;
        e.verdict_reason = "winner:" + specs_[*win].hyp.id;
    } else if (!killed_.empty()) {
        e.verdict = ExperimentVerdict::Killed;
        e.verdict_reason = "KILLED_AT_LINE:" + killed_.front();
    } else {
        e.verdict = ExperimentVerdict::NoData;
        e.verdict_reason = selection_nodata_.empty() ? "NODATA:no-decision"
                                                     : selection_nodata_;
    }

    e.evidence_refs.push_back("tournament_receipt_sha256:" + sha);
    e.evidence_refs.push_back("pareto_front:" + std::to_string(pareto_front().size()));
    if (baseline.has_value()) {
        e.evidence_refs.push_back("baseline:" + specs_[*baseline].hyp.id);
    }
    e.evidence_refs.push_back("results:" + std::to_string(results_.size()));

    cyber::experiment::seal_experiment_receipt(e);
    return e;
}

const std::string& Tournament::selection_nodata() const {
    if (selection_nodata_.empty()) {
        /* keep the accessor honest before winner() has been called */
        selection_nodata_ = pareto_front().empty() ? kNodataNoPrototypes : std::string{};
    }
    return selection_nodata_;
}

/* ---- harness2 blind anonymization & strict grading ---------------------- */

namespace {

std::string excel_alpha_label(std::size_t index) {
    std::string label;
    std::size_t n = index;
    do {
        label.push_back(static_cast<char>('A' + (n % 26)));
        n = (n / 26);
        if (n == 0) break;
        --n;
    } while (true);
    std::reverse(label.begin(), label.end());
    return label;
}

} // namespace

std::vector<BlindAssignment> assign_blind_ids(
    const std::vector<std::string>& candidate_ids,
    std::string_view seed) {
    std::vector<std::string> unique_ids = candidate_ids;
    std::sort(unique_ids.begin(), unique_ids.end());
    unique_ids.erase(std::unique(unique_ids.begin(), unique_ids.end()), unique_ids.end());

    std::vector<BlindAssignment> out;
    out.reserve(unique_ids.size());
    for (const std::string& id : unique_ids) {
        BlindAssignment a;
        a.candidate_id = id;
        std::string material;
        material.reserve(seed.size() + 1 + id.size());
        material.append(seed);
        material.push_back('\x1f');
        material.append(id);
        a.sort_key = cyber::core::sha256_hex(material);
        out.push_back(std::move(a));
    }

    std::sort(out.begin(), out.end(), [](const BlindAssignment& a, const BlindAssignment& b) {
        if (a.sort_key != b.sort_key) return a.sort_key < b.sort_key;
        return a.candidate_id < b.candidate_id;
    });

    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i].blind_id = excel_alpha_label(i);
    }
    return out;
}

std::optional<double> has_grade(std::int64_t passed, std::int64_t total) noexcept {
    if (total <= 0 || passed < 0 || passed > total) {
        return std::nullopt;
    }
    return static_cast<double>(passed) / static_cast<double>(total);
}

/* ---- Propose-Probe-Compose (INV / DOM) candidate pairing ---------------- */

const char* pair_relation_name(PairRelation rel) noexcept {
    switch (rel) {
        case PairRelation::Invariant:    return "INV";
        case PairRelation::Dominates:    return "DOM";
        case PairRelation::Dominated:    return "DOMINATED";
        case PairRelation::Incomparable: return "INCOMPARABLE";
    }
    return "INCOMPARABLE";
}

CandidatePair classify_candidate_pair(const CandidateProbe& a,
                                      const CandidateProbe& b) {
    CandidatePair pair;
    pair.first_id  = a.id;
    pair.second_id = b.id;

    const bool a_dom_b =
        a.ok && (!b.ok ||
                 ((a.primary_metric >= b.primary_metric &&
                   a.secondary_metric <= b.secondary_metric) &&
                  (a.primary_metric > b.primary_metric ||
                   a.secondary_metric < b.secondary_metric)));
    const bool b_dom_a =
        b.ok && (!a.ok ||
                 ((b.primary_metric >= a.primary_metric &&
                   b.secondary_metric <= a.secondary_metric) &&
                  (b.primary_metric > a.primary_metric ||
                   b.secondary_metric < a.secondary_metric)));

    if (a_dom_b && !b_dom_a) {
        pair.relation            = PairRelation::Dominates;
        pair.commit_order_first  = a.id;
        pair.commit_order_second = b.id;
    } else if (b_dom_a && !a_dom_b) {
        pair.relation            = PairRelation::Dominated;
        pair.commit_order_first  = b.id;
        pair.commit_order_second = a.id;
    } else if (a.ok && b.ok &&
               !a.invariant_signature.empty() &&
               a.invariant_signature == b.invariant_signature &&
               a.primary_metric == b.primary_metric &&
               a.secondary_metric == b.secondary_metric) {
        pair.relation = PairRelation::Invariant;
        if (a.id <= b.id) {
            pair.commit_order_first  = a.id;
            pair.commit_order_second = b.id;
        } else {
            pair.commit_order_first  = b.id;
            pair.commit_order_second = a.id;
        }
    } else {
        pair.relation = PairRelation::Incomparable;
        if (a.id <= b.id) {
            pair.commit_order_first  = a.id;
            pair.commit_order_second = b.id;
        } else {
            pair.commit_order_first  = b.id;
            pair.commit_order_second = a.id;
        }
    }

    const std::string canon = std::string("pair/v1|") + pair.first_id + "|" + pair.second_id +
                              "|" + pair_relation_name(pair.relation) + "|" +
                              pair.commit_order_first + "|" + pair.commit_order_second;
    pair.pair_sha256 = cyber::core::sha256_hex(canon);
    return pair;
}

std::vector<CandidatePair> compose_propose_probe_pairs(
    const std::vector<CandidateProbe>& probes) {
    std::vector<CandidateProbe> sorted = probes;
    std::sort(sorted.begin(), sorted.end(),
              [](const CandidateProbe& a, const CandidateProbe& b) {
                  return a.id < b.id;
              });
    std::vector<CandidatePair> pairs;
    if (sorted.size() < 2) return pairs;
    pairs.reserve(sorted.size() * (sorted.size() - 1) / 2);
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        for (std::size_t j = i + 1; j < sorted.size(); ++j) {
            pairs.push_back(classify_candidate_pair(sorted[i], sorted[j]));
        }
    }
    return pairs;
}

/* ---- dual-denominator honest failure analytics -------------------------- */

const char* terminal_class_name(TerminalClass cls) noexcept {
    switch (cls) {
        case TerminalClass::Sealed:                  return "sealed";
        case TerminalClass::GenuineFailure:          return "genuine_failure";
        case TerminalClass::CandidateLostTournament: return "candidate_lost_tournament";
        case TerminalClass::RetryInProgress:         return "retry_in_progress";
        case TerminalClass::ReapedByRestart:         return "reaped_by_restart";
        case TerminalClass::NoPrimaryTestBlocked:    return "no_primary_test_blocked";
    }
    return "genuine_failure";
}

std::optional<TerminalClass> parse_terminal_class(std::string_view name) noexcept {
    if (name == "sealed") return TerminalClass::Sealed;
    if (name == "genuine_failure") return TerminalClass::GenuineFailure;
    if (name == "candidate_lost_tournament") return TerminalClass::CandidateLostTournament;
    if (name == "retry_in_progress") return TerminalClass::RetryInProgress;
    if (name == "reaped_by_restart") return TerminalClass::ReapedByRestart;
    if (name == "no_primary_test_blocked") return TerminalClass::NoPrimaryTestBlocked;
    return std::nullopt;
}

bool is_neutral_terminal_class(TerminalClass cls) noexcept {
    switch (cls) {
        case TerminalClass::CandidateLostTournament:
        case TerminalClass::RetryInProgress:
        case TerminalClass::ReapedByRestart:
        case TerminalClass::NoPrimaryTestBlocked:
            return true;
        case TerminalClass::Sealed:
        case TerminalClass::GenuineFailure:
            return false;
    }
    return false;
}

DualDenominatorStats compute_dual_denominator_stats(
    const std::vector<TerminalClass>& outcomes) {
    DualDenominatorStats st;
    st.all_terminal = outcomes.size();
    for (const TerminalClass cls : outcomes) {
        switch (cls) {
            case TerminalClass::Sealed:
                ++st.sealed;
                break;
            case TerminalClass::GenuineFailure:
                ++st.genuine_failure;
                break;
            case TerminalClass::CandidateLostTournament:
                ++st.neutral_lost_tournament;
                break;
            case TerminalClass::RetryInProgress:
                ++st.neutral_retry_in_progress;
                break;
            case TerminalClass::ReapedByRestart:
                ++st.neutral_reaped_by_restart;
                break;
            case TerminalClass::NoPrimaryTestBlocked:
                ++st.neutral_no_primary_test_blocked;
                break;
        }
    }
    const std::size_t quality_denom = st.sealed + st.genuine_failure;
    st.raw_rate = has_grade(static_cast<std::int64_t>(st.sealed),
                            static_cast<std::int64_t>(st.all_terminal));
    st.quality_adjusted_rate = has_grade(static_cast<std::int64_t>(st.sealed),
                                         static_cast<std::int64_t>(quality_denom));
    if (!st.raw_rate.has_value()) {
        st.nodata_reason = "NODATA:no-terminal-outcomes";
    } else if (!st.quality_adjusted_rate.has_value()) {
        st.nodata_reason = "NODATA:no-quality-graded-outcomes";
    }
    return st;
}

/* ---- telemetry-driven dynamic steering brief-change gate ---------------- */

SteeringBriefCheck verify_brief_mutated(std::string_view before_sha,
                                        std::string_view after_sha) {
    SteeringBriefCheck out;
    if (before_sha.empty() || after_sha.empty()) {
        out.ok     = false;
        out.code   = "NODATA:brief-sha-absent";
        out.detail = "retry brief digest missing before or after steering";
        return out;
    }
    if (before_sha == after_sha) {
        out.ok     = false;
        out.code   = "CW_STEERING_STALE";
        out.detail = "retry brief digest did not change after steering";
        return out;
    }
    out.ok     = true;
    out.code   = "OK";
    out.detail = "retry brief mutated";
    return out;
}

} // namespace cyber::tour
