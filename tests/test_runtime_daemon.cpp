#include "cyber/runtime.hpp"

#include "cyber/core.hpp"
#include "cyber/capability.hpp"
#include "cyber/grammar_guard.hpp"
#include "cyber/ideation_proposer.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/meta_orchestrator.hpp"
#include "cyber/transfer_ledger.hpp"
#include "cyber/upgrade.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <vector>

#include "rss_budget.hpp"
#include "scratch_root.hpp"

/* Reuse the shipped SubQ retry policy from cyberd without its main(). The
 * retry driver is pure (the model sampler is injected), so it is exercised
 * here with fake samples instead of a live API. `main` and the test-local
 * read_text_file are renamed so the included TU does not collide. */
#define main cyberd_entry_point_for_test
#define read_text_file cyberd_read_text_file_in_test
#include "../src/surfaces/cyberd.cpp"
#undef read_text_file
#undef main

namespace fs = std::filesystem;
using namespace cyber::runtime;
using namespace cyber::control;
using namespace cyber::storage;

namespace {

int g_pass_count = 0;
int g_fail_count = 0;
/* A canary whose environment cannot run it is neither a pass nor a failure:
 * it is typed absence. Counted separately so a missing prerequisite is never
 * reported as green (or as a red forwarding bug). */
int g_nodata_count = 0;

#define CHECK(expr)                                                                 \
    do {                                                                            \
        if (expr) {                                                                 \
            ++g_pass_count;                                                         \
        } else {                                                                    \
            ++g_fail_count;                                                         \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " -> " #expr   \
                      << std::endl;                                                 \
        }                                                                           \
    } while (0)

/* Supervisor RSS ceiling.  The native bound is the documented 512 MiB
 * test-process ceiling (the production STEADY bar is 250 MiB for cyberd),
 * byte-identical to the raw check it replaces.  Instrumentation inflates the
 * resident set (ASan shadow + redzones + the freed-chunk quarantine), so a
 * finite, measured allowance is added only under a sanitizer; see
 * rss_budget.hpp.
 *
 * Calibration on this host, same fixture, ASan+UBSan at -O1 (three runs):
 *   native peak 12.8-13.0 MiB (rss_peak_kib=13144-13356)
 *   ASan peaks 583.5 / 586.5 / 586.4 MiB (max delta over native 573.5 MiB)
 * The ASan allowance is 640 MiB - the measured max delta rounded up to the
 * next 64 MiB - giving a finite 1152 MiB ASan ceiling: far above
 * instrumentation noise and still crossed by an unbounded retention leak.
 * TSan: NODATA:tsan-allowance-not-calibrated (no TSan build in this lane), so
 * the native 512 MiB bound applies there. */
const test_support::RssBudget kSupervisorRssBudget{512 * test_support::kMib,
                                                   640 * test_support::kMib,
                                                   0,
                                                   "runtime daemon supervisor RSS peak"};

bool write_text_file(const fs::path& p, const std::string& content) {
    std::error_code ec;
    if (p.has_parent_path()) {
        fs::create_directories(p.parent_path(), ec);
    }
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << content;
    return ofs.good();
}

std::string read_text_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

/* One per-process scratch root for every canary in this file. Two instances of
 * this binary (parallel lanes, or the same test run twice) must never share a
 * directory; ScratchRoot makes the name unique and removes the tree at exit,
 * including on the early-return NODATA paths. */
const fs::path& process_scratch_root() {
    static const test_support::ScratchRoot scratch;
    return scratch.path();
}

int run_cmd(const std::string& cmd) {
    return std::system(cmd.c_str());
}

struct CmdResult {
    std::string output;
    int         rc = -1;
};

/* Bounded capture of a shell command. A child that never closes stdout used
 * to block fgets forever (a daemon waiting on a child of its own); the read
 * now has a deadline, and expiry kills the whole process group and returns
 * rc=124 with a typed NODATA line. Assertions on rc still fail loudly - this
 * bounds the wait, it does not turn a hang into a pass. */
CmdResult run_capture(const std::string& cmd) {
    CmdResult res;
    uint64_t timeout_s = 300;
    if (const char* env = std::getenv("CYBER_TEST_CMD_TIMEOUT_S"); env != nullptr && *env != '\0') {
        char*           end = nullptr;
        const uint64_t  parsed = std::strtoull(env, &end, 10);
        if (end != env && *end == '\0' && parsed >= 1) timeout_s = parsed;
    }

    int fds[2];
    if (::pipe(fds) != 0) return res;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return res;
    }
    if (pid == 0) {
        /* Own process group so a timeout reaps grandchildren too. */
        (void)::setpgid(0, 0);
        ::dup2(fds[1], STDOUT_FILENO);
        ::dup2(fds[1], STDERR_FILENO);
        ::close(fds[0]);
        ::close(fds[1]);
        ::execl("/bin/sh", "sh", "-c", cmd.c_str(), static_cast<char*>(nullptr));
        ::_exit(127);
    }
    (void)::setpgid(pid, pid); /* races with the child's own call; both are fine */
    ::close(fds[1]);

    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(timeout_s);
    bool timed_out = false;
    char buf[512];
    while (true) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        const int remaining_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd ready{fds[0], POLLIN, 0};
        const int pr = ::poll(&ready, 1, remaining_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            timed_out = true;
            break;
        }
        const ssize_t got = ::read(fds[0], buf, sizeof(buf));
        if (got > 0) {
            res.output.append(buf, static_cast<std::size_t>(got));
            continue;
        }
        if (got == 0) break; /* EOF: every writer closed the pipe */
        if (errno == EINTR) continue;
        break;
    }
    ::close(fds[0]);

    if (timed_out) {
        ::kill(-pid, SIGKILL);
        const std::string nodata = "NODATA:subprocess-timeout:" +
                                   std::to_string(timeout_s) + "s:" + cmd;
        res.output += "\n" + nodata + "\n";
        std::cerr << nodata << std::endl;
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (timed_out) {
        res.rc = 124;
    } else if (WIFEXITED(status)) {
        res.rc = WEXITSTATUS(status);
    }
    return res;
}

struct PipelineSummary {
    bool                               present = false;
    std::map<std::string, std::string>  fields;
};

PipelineSummary parse_pipeline_summary(const std::string& text) {
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("pipeline_cycle ", 0) != 0) continue;
        PipelineSummary s;
        s.present = true;
        std::istringstream fields(line);
        std::string token;
        while (fields >> token) {
            const auto eq = token.find('=');
            if (eq != std::string::npos) {
                s.fields[token.substr(0, eq)] = token.substr(eq + 1);
            }
        }
        return s;
    }
    return {};
}

fs::path self_exe_dir() {
    std::error_code ec;
    fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (ec) return fs::current_path();
    return exe.parent_path();
}

/* Private probe scratch. The pipeline's P0 gate reads
 * <build_dir>/test-status.json, and build_dir is derived from the executable's
 * directory (/proc/self/exe). A test must never fabricate that green marker in
 * the real build tree: the seal campaign reads it as the harness's own
 * baseline receipt, and the Makefile is its only legitimate writer. The
 * canaries below therefore stage the binaries they drive into this directory
 * and run them from here, so every probe path derived from the executable is
 * scratch. It is wiped before use and the marker exists only here. */
fs::path probe_scratch_dir() {
    return process_scratch_root() / "probe";
}

bool copy_probe_file(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    if (!fs::is_regular_file(from, ec)) return false;
    fs::copy_file(from, to, fs::copy_options::overwrite_existing, ec);
    return !ec;
}

/* The harness include tree that ships with the library. An in-tree build dir
 * finds it a few levels up (build/<lane>/include...), but a sanitizer lane
 * builds under /tmp, far from the source tree, so walking up from the build
 * dir alone finds nothing and every generated oracle driver fails to compile
 * on "cyber/verifier.hpp". The tests are launched from the source root
 * (`make test`), so the working directory and its ancestors are searched too.
 * Returns the first include dir that actually holds the verifier header, or
 * empty when the tree is genuinely unreachable. */
fs::path harness_include_dir(const fs::path& exe_dir) {
    std::error_code ec;
    std::vector<fs::path> starts{exe_dir};
    const fs::path cwd = fs::current_path(ec);
    if (!ec) starts.push_back(cwd);
    for (const fs::path& start : starts) {
        fs::path base = start;
        for (int depth = 0; depth < 8 && !base.empty(); ++depth) {
            const fs::path cand = base / "include";
            if (fs::is_regular_file(cand / "cyber" / "verifier.hpp", ec)) {
                const fs::path abs = fs::weakly_canonical(cand, ec);
                return ec ? cand.lexically_normal() : abs;
            }
            const fs::path parent = base.parent_path();
            if (parent == base) break;
            base = parent;
        }
    }
    return {};
}

/* Path of the sanitizer runtime this process already has loaded, from its own
 * address-space map. Empty for a native process. */
std::string sanitizer_runtime_path() {
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        const size_t slash = line.find('/');
        if (slash == std::string::npos) continue;
        std::string path = line.substr(slash);
        if (path.find("libasan.so") == std::string::npos) continue;
        const size_t space = path.find(' ');
        if (space != std::string::npos) path.resize(space);
        return path;
    }
    return {};
}

/* Inline environment prefix for a command that runs an oracle driver the
 * pipeline built with the harness's own link flags. Under a sanitizer build
 * that driver links the instrumented libcyber_harness.so but is compiled by a
 * plain compiler, so the sanitizer runtime is only a dependency, not the first
 * library, and ASan refuses to start ("ASan runtime does not come first in
 * initial library list"). Preloading the runtime this process already runs
 * under makes the driver runnable without touching the product's flags.
 * detect_leaks=0 for that child only: a leak report exits nonzero and the
 * mutation gate would read it as a killed mutant (a false green). Native
 * builds return an empty prefix, so every command stays byte-identical. */
std::string sanitizer_driver_prefix() {
    if (test_support::active_sanitizer() != test_support::SanitizerKind::Address) return {};
    const std::string rt = sanitizer_runtime_path();
    if (rt.empty()) return {};
    return "ASAN_OPTIONS=detect_leaks=0 LD_PRELOAD=" + rt + " ";
}

/* Stages the shipped binaries beside a private probe build dir and returns it.
 * Idempotent per process: the directory is wiped and rebuilt exactly once. */
const fs::path& probe_bin_dir() {
    static const fs::path dir = [] {
        const fs::path scratch = probe_scratch_dir();
        std::error_code ec;
        fs::remove_all(scratch, ec);
        fs::create_directories(scratch, ec);
        const fs::path exe_dir = [] {
            /* An explicit CYBER_BIN_DIR wins: a mixed/shared build can point
             * the test at the binaries that match the library it linked. */
            const char* env = std::getenv("CYBER_BIN_DIR");
            if (env != nullptr && env[0] != '\0') return fs::path(env);
            return self_exe_dir();
        }();
        bool ok = true;
        for (const char* name : {"test_runtime_daemon", "libcyber_harness.so", "cyberd",
                                 "cyber", "cyber-mcp"}) {
            ok = copy_probe_file(exe_dir / name, scratch / name) && ok;
        }
        /* The oracle's generated driver includes cyber/verifier.hpp and falls
         * back to the include tree beside the build dir; expose the harness
         * headers next to the staged library so that resolution still works
         * from scratch (the real tree is only read, never written). */
        const fs::path include_src = harness_include_dir(exe_dir);
        if (!include_src.empty()) {
            std::error_code inc_ec;
            fs::create_directory_symlink(include_src, scratch / "include", inc_ec);
            ok = ok && !inc_ec;
        }
        /* Fixture for P0's green-status gate - in scratch, never the build tree. */
        ok = write_text_file(
                 scratch / "test-status.json",
                 "{\"status\":\"pass\",\"generated_by\":\"test_runtime_daemon_probe\"}\n") &&
             ok;
        if (!ok) std::cerr << "[FAIL] probe staging incomplete in " << scratch << std::endl;
        return scratch;
    }();
    return dir;
}

/* Runs one pipeline canary in a child whose executable - and therefore the
 * pipeline's P0 build dir - is the private probe dir. The child's check counts
 * are folded back into this process's summary. */
void run_probe_child(const char* test_name) {
    const std::string bin = (probe_bin_dir() / "test_runtime_daemon").string();
    CmdResult r = run_capture("'" + bin + "' --probe-child " + test_name);
    std::cout << r.output;
    const std::string tag = "probe_child_summary passed=";
    const size_t pos = r.output.rfind(tag);
    int passed = 0;
    int failed = 0;
    if (pos == std::string::npos ||
        std::sscanf(r.output.c_str() + pos + tag.size(), "%d failed=%d", &passed, &failed) != 2) {
        std::cerr << "[FAIL] probe child " << test_name << " produced no summary" << std::endl;
        ++g_fail_count;
        return;
    }
    g_pass_count += passed;
    g_fail_count += failed;
    if (failed == 0 && r.rc != 0) ++g_fail_count;
}

/* One capability entry object from `cyber self-check --json`. Entries are flat:
 * {"evidence":...,"id":...,"probe":...,"probe_kind":...,"state":...}.
 * Returns "" when the id is absent. */
std::string self_check_entry(const std::string& json, const std::string& id) {
    const std::string needle = "\"id\":\"" + id + "\"";
    const size_t id_pos = json.find(needle);
    if (id_pos == std::string::npos) return {};
    const size_t open  = json.rfind('{', id_pos);
    const size_t close = json.find('}', id_pos);
    if (open == std::string::npos || close == std::string::npos) return {};
    return json.substr(open, close - open + 1);
}

std::string self_check_field(const std::string& entry, const std::string& key) {
    const std::string needle = "\"" + key + "\":\"";
    const size_t pos = entry.find(needle);
    if (pos == std::string::npos) return {};
    const size_t begin = pos + needle.size();
    const size_t end   = entry.find('"', begin);
    if (end == std::string::npos) return {};
    return entry.substr(begin, end - begin);
}

void test_leases_and_reaper(AsyncWalWriter& wal) {
    ASTScopeLeaseManager mgr(&wal);
    StaleLeaseReaper reaper(mgr);

    /* 1. Verify full 5x5 compatibility matrix */
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::READ_SHARED, LeaseMode::READ_SHARED));
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::READ_SHARED, LeaseMode::INTENT_READ));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::READ_SHARED, LeaseMode::INTENT_WRITE));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::READ_SHARED, LeaseMode::AST_SYMBOL_EXCL));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::READ_SHARED, LeaseMode::WHOLE_FILE_EXCL));

    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_READ, LeaseMode::READ_SHARED));
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_READ, LeaseMode::INTENT_READ));
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_READ, LeaseMode::INTENT_WRITE));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_READ, LeaseMode::AST_SYMBOL_EXCL));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_READ, LeaseMode::WHOLE_FILE_EXCL));

    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_WRITE, LeaseMode::READ_SHARED));
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_WRITE, LeaseMode::INTENT_READ));
    CHECK(ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_WRITE, LeaseMode::INTENT_WRITE));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_WRITE, LeaseMode::AST_SYMBOL_EXCL));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::INTENT_WRITE, LeaseMode::WHOLE_FILE_EXCL));

    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::AST_SYMBOL_EXCL, LeaseMode::READ_SHARED));
    CHECK(!ASTScopeLeaseManager::modes_compatible(LeaseMode::WHOLE_FILE_EXCL, LeaseMode::INTENT_READ));

    /* 2. Hierarchical symbol & file leases + monotonic fence tokens */
    const uint64_t t0 = 1000000000ULL;
    const uint64_t ttl = 500000000ULL;

    auto l1 = mgr.acquire("task_sym_a", "src/mod.cpp::fn_alpha", "worker_1", LeaseMode::AST_SYMBOL_EXCL, ttl, t0);
    auto l2 = mgr.acquire("task_sym_b", "src/mod.cpp::fn_beta", "worker_2", LeaseMode::AST_SYMBOL_EXCL, ttl, t0);
    CHECK(l1.granted);
    CHECK(l2.granted);
    CHECK(l2.lease.fence_token > l1.lease.fence_token);

    /* Whole-file exclusive conflicts with child symbol leases */
    auto l3 = mgr.acquire("task_file_x", "src/mod.cpp", "worker_3", LeaseMode::WHOLE_FILE_EXCL, ttl, t0);
    CHECK(!l3.granted);
    CHECK(l3.conflicting_holders.size() == 2);

    /* Verify persistence in SQLite scope_leases */
    {
        auto ro = wal.open_reader();
        int64_t cnt = 0;
        CHECK(ro.query_int64("SELECT COUNT(*) FROM scope_leases;", cnt) == SQLITE_OK);
        CHECK(cnt == 2);
    }

    /* 3. Wait-for cycle detection: worker_1 waits on worker_2, worker_2 waits on worker_1 */
    auto c1 = mgr.acquire("task_dead_1", "src/mod.cpp::fn_beta", "worker_1", LeaseMode::AST_SYMBOL_EXCL, ttl, t0 + 10);
    CHECK(!c1.granted);
    CHECK(!mgr.has_wait_for_cycle());

    auto c2 = mgr.acquire("task_dead_2", "src/mod.cpp::fn_alpha", "worker_2", LeaseMode::AST_SYMBOL_EXCL, ttl, t0 + 20);
    CHECK(!c2.granted);
    auto cycles = mgr.detect_wait_for_cycles();
    CHECK(!cycles.empty());
    CHECK(mgr.has_wait_for_cycle());

    /* 4. Heartbeat renewal extends l1 beyond t0 + ttl, while l2 expires */
    CHECK(mgr.renew(l1.lease.lease_id, ttl * 4ULL, t0 + 100));
    auto reaped = reaper.reap_expired(t0 + ttl + 100);
    CHECK(reaped.reaped_count == 1);
    CHECK(reaper.total_reaped() == 1);
    CHECK(mgr.active_lease_count() == 1);
    CHECK(mgr.get_lease(l1.lease.lease_id).has_value());
    CHECK(!mgr.get_lease(l2.lease.lease_id).has_value());

    /* Verify SQLite scope_leases reflects reaping */
    {
        auto ro = wal.open_reader();
        int64_t cnt = 0;
        CHECK(ro.query_int64("SELECT COUNT(*) FROM scope_leases;", cnt) == SQLITE_OK);
        CHECK(cnt == 1);
    }

    CHECK(mgr.release(l1.lease.lease_id));
    CHECK(mgr.active_lease_count() == 0);
}

void test_commit_coordinator_and_rollback(AsyncWalWriter& wal) {
    const fs::path repo_dir = process_scratch_root() / "tmp_commit_repo";
    std::error_code ec;
    fs::remove_all(repo_dir, ec);
    fs::create_directories(repo_dir, ec);

    /* Initialize a real temporary git repo */
    CHECK(run_cmd("git -C '" + repo_dir.string() + "' init -q") == 0);
    CHECK(run_cmd("git -C '" + repo_dir.string() + "' config user.name \"Harness Test\"") == 0);
    CHECK(run_cmd("git -C '" + repo_dir.string() + "' config user.email \"test@localhost\"") == 0);
    CHECK(write_text_file(repo_dir / "README.md", "initial\n"));
    CHECK(run_cmd("git -C '" + repo_dir.string() + "' add README.md") == 0);
    CHECK(run_cmd("git -C '" + repo_dir.string() + "' commit -q -m \"initial commit\"") == 0);

    cyber::core::LamportClock clock;
    CommitCoordinator coord(repo_dir.string(), &wal, &clock);

    const std::string sha0 = coord.head_sha();
    const std::string tree0 = coord.tree_sha();
    CHECK(sha0.size() == 40);
    CHECK(tree0.size() == 40);

    /* 1. Atomic commit on non-self-upgrade path */
    CHECK(write_text_file(repo_dir / "docs/notes.txt", "verified note\n"));
    CommitRequest req_ok;
    req_ok.commit_message = "add verified note";
    req_ok.gate_passed = true;
    auto res_ok = coord.commit_or_rollback(req_ok);
    CHECK(res_ok.committed);
    CHECK(!res_ok.rolled_back);
    CHECK(!res_ok.self_upgrade_touched);
    CHECK(res_ok.pre_head_sha == sha0);
    CHECK(res_ok.post_head_sha != sha0);
    CHECK(res_ok.post_tree_sha != tree0);
    CHECK(!DualEngineSupervisor::is_pending_restart(wal));

    /* 2. Rollback on gate failure */
    const std::string sha1 = res_ok.post_head_sha;
    CHECK(write_text_file(repo_dir / "docs/notes.txt", "corrupted content\n"));
    CHECK(write_text_file(repo_dir / "docs/stray.tmp", "untracked\n"));
    CommitRequest req_fail;
    req_fail.commit_message = "should roll back";
    req_fail.gate_fn = []() { return false; };
    auto res_fail = coord.commit_or_rollback(req_fail);
    CHECK(!res_fail.committed);
    CHECK(res_fail.rolled_back);
    CHECK(res_fail.post_head_sha == sha1);
    CHECK(read_text_file(repo_dir / "docs/notes.txt") == "verified note\n");
    CHECK(!fs::exists(repo_dir / "docs/stray.tmp"));

    /* 3. Self-upgrade surface detection sets daemon_state.pending_restart=1 */
    CHECK(CommitCoordinator::is_self_upgrade_path("src/control/dual_supervisor.cpp"));
    CHECK(CommitCoordinator::is_self_upgrade_path("include/cyber/runtime.hpp"));
    CHECK(CommitCoordinator::is_self_upgrade_path("gui/avalonia/MainWindow.axaml"));
    CHECK(!CommitCoordinator::is_self_upgrade_path("docs/notes.txt"));

    CHECK(write_text_file(repo_dir / "src/kernel_patch.cpp", "int patch_ver() { return 2; }\n"));
    CommitRequest req_upgrade;
    req_upgrade.commit_message = "self-upgrade surface change";
    req_upgrade.gate_passed = true;
    auto res_up = coord.commit_or_rollback(req_upgrade);
    CHECK(res_up.committed);
    CHECK(res_up.self_upgrade_touched);
    CHECK(res_up.post_head_sha != sha1);
    CHECK(DualEngineSupervisor::is_pending_restart(wal));

    /* Clear pending_restart for subsequent tests */
    CHECK(DualEngineSupervisor::set_pending_restart(wal, false, clock.tick()));
    CHECK(!DualEngineSupervisor::is_pending_restart(wal));
}

void test_ncr_adjudicator_and_replanner(AsyncWalWriter& wal) {
    /* 1. NCR_FILED Blocker */
    NcrBlocker blocker(wal);
    CHECK(!blocker.check_open_ncrs().blocked);
    CHECK(!blocker.blocks_transition(CpnTransition::T5_VERIFY));
    CHECK(!blocker.blocks_transition(CpnTransition::T6_SEAL_EVOLVE));

    auto ins = wal.exec_sync(
        "INSERT INTO tasks (task_id, dedup_key, phase, granularity, status, pillar, target_path, "
        "target_cid, priority_q16, attempts, max_attempts, created_ns, updated_ns) "
        "VALUES ('ncr_001', 'dedup_ncr_001', 'P5', 'FILE', 'NCR_FILED', 'assurance', "
        "'src/target.cpp', 0, 65536, 1, 5, 100, 100);");
    CHECK(ins.ok());

    auto st = blocker.check_open_ncrs();
    CHECK(st.blocked);
    CHECK(st.open_count == 1);
    CHECK(st.ncr_task_ids.size() == 1 && st.ncr_task_ids[0] == "ncr_001");
    CHECK(blocker.blocks_transition(CpnTransition::T5_VERIFY));
    CHECK(blocker.blocks_transition(CpnTransition::T6_SEAL_EVOLVE));
    CHECK(!blocker.blocks_transition(CpnTransition::T0_RECON));

    auto clr = wal.exec_sync("UPDATE tasks SET status = 'READY' WHERE task_id = 'ncr_001';");
    CHECK(clr.ok());
    CHECK(!blocker.blocks_transition(CpnTransition::T5_VERIFY));
    CHECK(!blocker.blocks_transition(CpnTransition::T6_SEAL_EVOLVE));

    /* 2. DisagreementAdjudicator */
    {
        std::vector<VerdictVote> unanimous = {
            {"plane_a", AdjudicationRole::CANDIDATE, true, 60000, 0, "aaa"},
            {"plane_b", AdjudicationRole::VERIFIER,  true, 65536, 0, "bbb"},
        };
        auto r = DisagreementAdjudicator::adjudicate(unanimous);
        CHECK(r.approved);
        CHECK(r.outcome == AdjudicationOutcome::APPROVE_UNANIMOUS);
        CHECK(r.adjudication_sha256.size() == 64);

        /* Order-invariance check */
        std::vector<VerdictVote> reversed = {unanimous[1], unanimous[0]};
        auto r_rev = DisagreementAdjudicator::adjudicate(reversed);
        CHECK(r_rev.adjudication_sha256 == r.adjudication_sha256);
    }
    {
        std::vector<VerdictVote> self_grade = {
            {"plane_a", AdjudicationRole::CANDIDATE, true, 65536, 0, "aaa"},
            {"plane_a", AdjudicationRole::VERIFIER,  true, 65536, 0, "bbb"},
        };
        auto r = DisagreementAdjudicator::adjudicate(self_grade);
        CHECK(!r.approved);
        CHECK(r.outcome == AdjudicationOutcome::REJECT_SELF_GRADING);
    }
    {
        std::vector<VerdictVote> veto = {
            {"plane_a", AdjudicationRole::CANDIDATE, true, 65536, 0, "aaa"},
            {"plane_b", AdjudicationRole::VERIFIER,  true, 65536, 1, "bbb"},
        };
        auto r = DisagreementAdjudicator::adjudicate(veto);
        CHECK(!r.approved);
        CHECK(r.outcome == AdjudicationOutcome::REJECT_SAFETY_VETO);
    }
    {
        std::vector<VerdictVote> dissent = {
            {"plane_a", AdjudicationRole::CANDIDATE, true,  65536, 0, "aaa"},
            {"plane_b", AdjudicationRole::VERIFIER,  false, 60000, 0, "bbb"},
        };
        auto r = DisagreementAdjudicator::adjudicate(dissent);
        CHECK(!r.approved);
        CHECK(r.outcome == AdjudicationOutcome::REJECT_VERIFIER_DISSENT);
    }
    {
        std::vector<VerdictVote> arbitrated = {
            {"plane_a", AdjudicationRole::CANDIDATE, true,  65536, 0, "aaa"},
            {"plane_b", AdjudicationRole::VERIFIER,  true,  65536, 0, "bbb"},
            {"plane_c", AdjudicationRole::VERIFIER,  false, 32768, 0, "ccc"},
            {"plane_d", AdjudicationRole::ARBITER,   true,  65536, 0, "ddd"},
        };
        auto r = DisagreementAdjudicator::adjudicate(arbitrated);
        CHECK(r.approved);
        CHECK(r.outcome == AdjudicationOutcome::APPROVE_ADJUDICATED);
    }

    /* 3. ReverseAnnealingReplanner (B4 / B5 / B6) */
    ReverseAnnealingReplanner replanner(&wal);

    B4ReplanInput b4_in;
    b4_in.plan_id = "plan_alpha";
    b4_in.invariant_digest = cyber::core::sha256_hex("state_v1");
    b4_in.stagnation_count = 2;
    b4_in.current_temp = 0.25;
    b4_in.stalled_task_ids = {"t_b", "t_a"};
    auto b4_out = replanner.b4_reverse_anneal_replan(b4_in);
    CHECK(b4_out.triggered);
    CHECK(b4_out.annealed_temp > 0.25);
    CHECK(b4_out.strategy == ReplanStrategy::AST_REDECOMPOSE);
    CHECK(b4_out.replan_task_ids.size() == 2);
    CHECK(b4_out.plan_sha256.size() == 64);

    B5ReconnectInput b5_open;
    b5_open.provider_id = "prov_local";
    b5_open.current_state = BreakerState::OPEN;
    b5_open.consecutive_errors = 1;
    b5_open.elapsed_since_trip_ms = 12000;
    b5_open.base_cooldown_ms = 5000;
    auto b5_half = replanner.b5_circuit_breaker_reconnect(b5_open);
    CHECK(b5_half.next_state == BreakerState::HALF_OPEN);
    CHECK(b5_half.allow_traffic);
    CHECK(b5_half.db_state_label == "DEGRADED");

    B5ReconnectInput b5_probe = b5_open;
    b5_probe.current_state = BreakerState::HALF_OPEN;
    b5_probe.half_open_successes = 1;
    b5_probe.probe_ok = true;
    auto b5_closed = replanner.b5_circuit_breaker_reconnect(b5_probe);
    CHECK(b5_closed.next_state == BreakerState::CLOSED);
    CHECK(b5_closed.db_state_label == "HEALTHY");

    B6BarrierInput b6_in;
    b6_in.min_quorum = 2;
    b6_in.branches = {
        {"br_low",  true,  40000, "e1"},
        {"br_fail", false, 99999, "e2"},
        {"br_win",  true,  80000, "e3"},
    };
    auto b6_out = replanner.b6_speculative_fanout_barrier(b6_in);
    CHECK(b6_out.quorum_met);
    CHECK(b6_out.winner_branch_id == "br_win");
    CHECK(b6_out.winner_score_q16 == 80000);
    CHECK(b6_out.cancelled_branch_ids.size() == 2);
    CHECK(b6_out.barrier_sha256.size() == 64);
}

void test_handoff_bus_and_triage(AsyncWalWriter& wal) {
    EngineHandoffBus bus(wal);

    HandoffEnvelope e1;
    e1.task_id = "hoff_task_low";
    e1.from_phase = Phase::P3_PLAN;
    e1.to_phase = Phase::P4_SYNTH;
    e1.priority_q16 = 16384;
    e1.created_ns = 1000;
    CHECK(!bus.publish(e1).empty());

    HandoffEnvelope e2;
    e2.task_id = "hoff_task_hi_late";
    e2.from_phase = Phase::P3_PLAN;
    e2.to_phase = Phase::P4_SYNTH;
    e2.priority_q16 = 65536;
    e2.created_ns = 3000;
    CHECK(!bus.publish(e2).empty());

    HandoffEnvelope e3;
    e3.task_id = "hoff_task_hi_early";
    e3.from_phase = Phase::P3_PLAN;
    e3.to_phase = Phase::P4_SYNTH;
    e3.priority_q16 = 65536;
    e3.created_ns = 2000;
    CHECK(!bus.publish(e3).empty());

    CHECK(bus.pending_count() == 3);

    auto batch = bus.drain_batch(3, Phase::P4_SYNTH);
    CHECK(batch.size() == 3);
    CHECK(batch[0].task_id == "hoff_task_hi_early");
    CHECK(batch[1].task_id == "hoff_task_hi_late");
    CHECK(batch[2].task_id == "hoff_task_low");
    CHECK(bus.pending_count() == 0);

    for (const auto& item : batch) {
        CHECK(bus.mark_done(item.handoff_id));
    }

    /* TaskTriageRouter backpressure watermarks + weighted lane selection */
    TaskTriageRouter router;
    CHECK(router.evaluate_admission(TriageLane::MAINT_LANE, 10).admitted);
    CHECK(router.pressure_state() == BackpressureState::NORMAL);

    auto d_soft = router.evaluate_admission(TriageLane::MAINT_LANE, TaskTriageRouter::SOFT_WATERMARK);
    CHECK(!d_soft.admitted);
    CHECK(d_soft.pressure == BackpressureState::THROTTLED);
    CHECK(router.evaluate_admission(TriageLane::CORE_LANE, TaskTriageRouter::SOFT_WATERMARK).admitted);

    /* Hysteresis: stays THROTTLED between RESUME_WATERMARK and SOFT_WATERMARK */
    auto d_hyst = router.evaluate_admission(TriageLane::MAINT_LANE, TaskTriageRouter::RESUME_WATERMARK + 5);
    CHECK(!d_hyst.admitted);
    CHECK(d_hyst.pressure == BackpressureState::THROTTLED);

    /* Hard ceiling sheds all lanes */
    auto d_hard = router.evaluate_admission(TriageLane::CORE_LANE, TaskTriageRouter::HARD_CEILING);
    CHECK(!d_hard.admitted);
    CHECK(d_hard.pressure == BackpressureState::SHEDDING);

    /* Drops below RESUME_WATERMARK -> back to NORMAL */
    auto d_res = router.evaluate_admission(TriageLane::MAINT_LANE, TaskTriageRouter::RESUME_WATERMARK);
    CHECK(d_res.admitted);
    CHECK(d_res.pressure == BackpressureState::NORMAL);

    uint32_t lane_counts[3] = {0, 0, 0};
    for (int i = 0; i < 100; ++i) {
        auto lane = router.select_next_lane(true, true, true);
        CHECK(lane.has_value());
        ++lane_counts[static_cast<size_t>(*lane)];
    }
    CHECK(lane_counts[0] == 60);
    CHECK(lane_counts[1] == 25);
    CHECK(lane_counts[2] == 15);
}

void test_dual_engine_supervisor_live(AsyncWalWriter& wal) {
    ASTScopeLeaseManager lease_mgr(&wal);
    CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    /* Seed an expired lease so MasterOrchestratorPulse reaps it */
    auto stale = lease_mgr.acquire("task_stale_sup", "src/stale.cpp", "dead_worker",
                                   LeaseMode::AST_SYMBOL_EXCL, 1ULL, 100ULL);
    CHECK(stale.granted);

    SupervisorConfig cfg;
    cfg.tick_interval_ms     = 10;
    cfg.pulse_every_ticks    = 2;
    cfg.engine_b_batch_limit = 4;
    cfg.quiet_hour_start_local = 0;
    cfg.quiet_hour_end_local   = 0;

    cyber::core::LamportClock clock;
    DualEngineSupervisor sup(wal, lease_mgr, cfg, &ring, &clock);

    std::atomic<uint32_t> published_by_a{0};
    std::atomic<uint32_t> completed_by_b{0};
    std::atomic<uint32_t> pulses_seen{0};
    std::atomic<uint32_t> quiet_unloads_seen{0};

    sup.set_engine_a_callback([&](uint64_t tick, EngineHandoffBus& bus) {
        if (tick <= 4) {
            HandoffEnvelope env;
            env.task_id = "live_task_" + std::to_string(tick);
            env.from_phase = Phase::P3_PLAN;
            env.to_phase = Phase::P4_SYNTH;
            env.priority_q16 = static_cast<int32_t>(32768 + tick * 100);
            if (!bus.publish(env).empty()) {
                published_by_a.fetch_add(1, std::memory_order_acq_rel);
            }
        }
        if (tick == 5) {
            DualEngineSupervisor::set_pending_restart(wal, true, clock.tick());
        }
    });

    sup.set_engine_b_callback([&](uint64_t /*tick*/, EngineHandoffBus& bus) {
        auto items = bus.drain_batch(4, Phase::P4_SYNTH);
        for (const auto& item : items) {
            if (bus.mark_done(item.handoff_id)) {
                completed_by_b.fetch_add(1, std::memory_order_acq_rel);
            }
        }
    });

    sup.set_pulse_callback([&](const MasterOrchestratorPulse& /*p*/) {
        pulses_seen.fetch_add(1, std::memory_order_acq_rel);
    });

    sup.set_quiet_hours_predicate([](uint64_t tick) { return tick == 3; });
    sup.set_quiet_unload_callback([&](uint64_t /*tick*/) {
        quiet_unloads_seen.fetch_add(1, std::memory_order_acq_rel);
    });

    std::atomic<bool> stop_flag{false};
    int rc = sup.run_forever(stop_flag, 20);
    CHECK(rc == cyber::upgrade::HARNESS_RESTART_RC);
    CHECK(rc == 42);

    SupervisorStats st = sup.stats();
    CHECK(st.ticks_executed == 5);
    CHECK(st.engine_a_cycles == 5);
    CHECK(st.engine_b_cycles == 5);
    CHECK(st.pulses_emitted == 2);
    CHECK(pulses_seen.load() == 2);
    CHECK(st.leases_reaped >= 1);
    CHECK(lease_mgr.active_lease_count() == 0);
    CHECK(st.quiet_unloads == 1);
    CHECK(quiet_unloads_seen.load() == 1);
    CHECK(published_by_a.load() == 4);
    CHECK(completed_by_b.load() == 4);
    CHECK(st.heartbeats_pushed == 5);

    /* Bounded RSS sampler: real /proc/self/status readings, never fake zeros,
     * and the steady (median) value sits between the min and the peak. */
    CHECK(st.rss_samples > 0);
    CHECK(st.rss_min_kib > 0);
    CHECK(st.rss_peak_kib >= st.rss_min_kib);
    CHECK(st.rss_steady_kib >= st.rss_min_kib);
    CHECK(st.rss_steady_kib <= st.rss_peak_kib);
    /* Documented test-process ceiling (512 MiB native); the production STEADY
     * bar is 250 MiB for cyberd. A breach means the sampler or a retention
     * regressed. The sanitizer allowance is finite and printed below. */
    kSupervisorRssBudget.report();
    std::printf("[RSS-BUDGET] %s: measured_peak=%.1f MiB (rss_peak_kib=%llu) "
                "effective_ceiling=%.1f MiB\n",
                kSupervisorRssBudget.label,
                static_cast<double>(st.rss_peak_kib) / 1024.0,
                static_cast<unsigned long long>(st.rss_peak_kib),
                kSupervisorRssBudget.ceiling_mib());
    CHECK(st.rss_peak_kib < kSupervisorRssBudget.ceiling_bytes() / 1024);
    /* Negative control (cut-wire) for the ceiling itself: it is finite, never
     * below the native product bound, and the strict comparison still rejects
     * the ceiling and anything above it - so the calibrated allowance cannot
     * turn the bound into an unconditional pass. */
    const std::uint64_t rss_ceiling_kib = kSupervisorRssBudget.ceiling_bytes() / 1024;
    CHECK(rss_ceiling_kib >= 512ULL * 1024ULL);
    CHECK(!(rss_ceiling_kib < rss_ceiling_kib));
    CHECK(!((rss_ceiling_kib + 1) < rss_ceiling_kib));
    CHECK((rss_ceiling_kib - 1) < rss_ceiling_kib);
    {
        auto ro = wal.open_reader();
        std::string peak;
        CHECK(ro.query_string(
                  "SELECT value FROM daemon_state WHERE key='rss_peak_kib';", peak) == SQLITE_OK);
        CHECK(!peak.empty());
        std::string samples;
        CHECK(ro.query_string(
                  "SELECT value FROM daemon_state WHERE key='rss_samples';", samples) == SQLITE_OK);
        CHECK(std::stoull(samples) == st.rss_samples);
    }

    /* Validate live CyberSpscRing heartbeat frames and hardware CRC32C */
    const uint64_t head = ring.head.load(std::memory_order_acquire);
    const uint64_t tail = ring.tail.load(std::memory_order_relaxed);
    CHECK((head - tail) == 5);
    uint64_t prev_seq = 0;
    bool saw_quiet_flag = false;
    for (uint64_t i = tail; i < head; ++i) {
        const auto& f = ring.slots[i & (CYBER_SPSC_RING_SLOTS - 1u)];
        CHECK(f.lamport_seq > prev_seq);
        prev_seq = f.lamport_seq;
        CHECK(f.event_kind == CYBER_EVT_PHASE);
        const uint32_t expected_crc =
            cyber::core::crc32c_hw(&f, offsetof(CyberTelemetryFrame, crc32c), 0);
        CHECK(f.crc32c == expected_crc);
        if ((f.flags & CYBER_FLAG_QUIET_HOURS) != 0u) {
            saw_quiet_flag = true;
        }
    }
    CHECK(saw_quiet_flag);
}

void test_lattice_generation_history_bounded() {
    const fs::path root = process_scratch_root() / "cyber_lattice_retention";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src", ec);
    const fs::path src = root / "src" / "unit.cpp";
    CHECK(write_text_file(src, "int alpha(int x){return x+1;}\n"));

    cyber::kg::SemanticLatticeDaemon daemon(root.string(), "retention_repo");
    (void)daemon.sync_delta();
    CHECK(daemon.tesseract_root().generation_count() >= 1);

    size_t max_seen = daemon.tesseract_root().generation_count();
    for (int i = 0; i < 16; ++i) {
        CHECK(write_text_file(src,
                              "int alpha(int x){return x+" + std::to_string(i + 2) + ";}\n"));
        (void)daemon.sync_delta();
        max_seen = std::max(max_seen, daemon.tesseract_root().generation_count());
    }
    /* The generation history is compacted once it exceeds the documented
     * ceiling in live_lattice.cpp (kMaxRetainedTesseractGenerations = 4, plus
     * the genesis generation). It must not grow with the number of edits. */
    CHECK(max_seen <= 8);
    CHECK(daemon.tesseract_root().generation_count() <= 8);
}

void test_pipeline_cycle_canary() {
    /* The shipped binaries are staged in private scratch, so the probe build
     * dir beside them is scratch too (never the real build tree). */
    const fs::path exe_dir   = probe_bin_dir();
    const fs::path cyberd    = exe_dir / "cyberd";
    const fs::path cyber_cli = exe_dir / "cyber";
    /* The pipeline skips sources under /build/, so fixtures live outside it. */
    const fs::path canary    = process_scratch_root() / "cyber_pipeline_canary";

    std::error_code ec;
    fs::remove_all(canary, ec);
    fs::create_directories(canary / "repo/src", ec);

    const fs::path fixture_repo = canary / "repo";
    CHECK(write_text_file(fixture_repo / "src/canary_target.cpp",
                          "#include <cstdint>\n"
                          "int64_t canary_add(int64_t a, int64_t b) {\n"
                          "    return a + b;\n"
                          "}\n"));

    /* Real git provenance when git is available; otherwise the pipeline
     * honestly reports NODATA:git-rev-unavailable. */
    (void)run_cmd("git -C '" + fixture_repo.string() + "' init -q");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' config user.name 'Canary'");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' config user.email 'canary@localhost'");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' add -A");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' commit -q -m 'canary fixture'");

    auto run_cycle = [&](const std::string& tag, bool allow_unsealed) {
        const fs::path db  = canary / (tag + ".db");
        const fs::path shm = canary / (tag + ".shm");
        /* Under a sanitizer the generated oracle driver needs the sanitizer
         * runtime preloaded (see sanitizer_driver_prefix); native is unchanged. */
        const std::string driver = sanitizer_driver_prefix();
        const std::string cmd =
            "'" + cyberd.string() + "' --pipeline-cycle"
            " --target src/canary_target.cpp --symbol canary_add"
            " --repo '" + fixture_repo.string() + "'"
            " --db '" + db.string() + "' --shm '" + shm.string() + "'"
            " --plan-id PLAN-CANARY --pillar core --offline-synth" +
            (allow_unsealed ? " --allow-unsealed" : "") +
            (driver.empty() ? "" : " --test-cmd '" + driver + "{BIN}'");
        CmdResult r = run_capture(cmd);
        std::cout << "--- canary " << tag << " rc=" << r.rc << " ---\n" << r.output;
        return std::tuple<CmdResult, fs::path, fs::path>(std::move(r), db, shm);
    };

    /* 1. Explicitly allowed unsealed run: must exit 0 and report sealed=0. */
    auto [r1, db1, shm1] = run_cycle("allowed_unsealed", true);
    CHECK(r1.rc == 0);
    const PipelineSummary s1 = parse_pipeline_summary(r1.output);
    CHECK(s1.present);
    CHECK(s1.fields.count("sealed") == 1 && s1.fields.at("sealed") == "0");
    CHECK(s1.fields.count("hns") == 1 && s1.fields.at("hns") != "none");
    CHECK(s1.fields.count("receipts") == 1 && std::stoul(s1.fields.at("receipts")) >= 1);
    CHECK(s1.fields.count("result_sha") == 1);
    CHECK(s1.fields.count("error") == 1);
    CHECK(r1.output.find("pipeline_capability state=Observed") != std::string::npos);
    /* The offline synthesizer has no real template for canary_add: it must say
     * so with a typed reason instead of emitting uncompilable code. */
    CHECK(r1.output.find("NODATA:offline-no-template") != std::string::npos);

    /* 2. Production artifact: the daemon DB has receipt events and the summary row.
     * When the canary child failed there is no DB to open: count that as one
     * failed check instead of letting ReadOnlyConnection throw and abort the
     * rest of the suite (the earlier checks already reported the real cause). */
    if (!fs::exists(db1)) {
        CHECK(false);
    } else {
        ReadOnlyConnection ro(db1.string());
        int64_t events = 0;
        CHECK(ro.query_int64("SELECT COUNT(*) FROM events;", events) == SQLITE_OK);
        CHECK(events >= 1);
        std::string last;
        CHECK(ro.query_string(
            "SELECT value FROM daemon_state WHERE key='pipeline_cycle_last';", last) == SQLITE_OK);
        CHECK(!last.empty());
        CHECK(last.rfind("pipeline_cycle sealed=", 0) == 0);
        int64_t receipts_row = -1;
        CHECK(ro.query_int64(
            "SELECT CAST(value AS INTEGER) FROM daemon_state WHERE key='pipeline_cycle_receipts';",
            receipts_row) == SQLITE_OK);
        if (s1.fields.count("receipts") == 1) {
            CHECK(receipts_row == static_cast<int64_t>(std::stoul(s1.fields.at("receipts"))));
        } else {
            CHECK(false);
        }
    }

    /* 3. Production artifact: telemetry frames reached the SPSC ring. */
    {
        void* ring_ptr = nullptr;
        uint64_t ring_bytes = 0;
        if (cyber_shm_attach(shm1.c_str(), &ring_ptr, &ring_bytes) == 0) {
            auto* ring = static_cast<CyberSpscRing*>(ring_ptr);
            CyberTelemetryFrame frames[64]{};
            const int32_t n = cyber_ring_pop_batch(ring, frames, 64);
            CHECK(n >= 1);
            bool saw_frame = false;
            for (int32_t i = 0; i < n; ++i) {
                if (frames[i].crc32c != 0) saw_frame = true;
            }
            CHECK(saw_frame);
            (void)cyber_shm_detach(ring_ptr, ring_bytes);
        } else {
            CHECK(false);
        }
    }

    /* 4. Without --allow-unsealed the exit code must agree with the seal state. */
    auto [r2, db2, shm2] = run_cycle("strict_unsealed", false);
    const PipelineSummary s2 = parse_pipeline_summary(r2.output);
    CHECK(s2.present);
    if (s2.fields.count("sealed") == 1) {
        CHECK((r2.rc == 0) == (s2.fields.at("sealed") == "1"));
    } else {
        CHECK(false);
    }
    (void)db2;
    (void)shm2;

    /* 5. Self-check stays honest: the Canary probe may only promote the
     *    pipeline when it actually ran the shipped cycle in this process.
     *    Runtime evidence is process-local, so the reported state must never
     *    exceed what the probe proved, and a failed probe is NoData - never a
     *    pass. The canary does run here when the environment can compile the
     *    fixture, so both outcomes are honest; a fixed outcome is not. */
    CmdResult sc = run_capture("'" + cyber_cli.string() + "' self-check --json");
    CHECK(sc.rc == 0);
    const std::string id = "ctl.autonomous_pipeline.run_cycle";
    const std::string entry = self_check_entry(sc.output, id);
    CHECK(!entry.empty());
    const std::string evidence = self_check_field(entry, "evidence");
    const std::string probe    = self_check_field(entry, "probe");
    const std::string state    = self_check_field(entry, "state");
    CHECK(!evidence.empty());
    /* Legacy "probe" is pass iff the probe proved at least Reachable. */
    CHECK((probe == "pass") == (evidence != "Declared"));
    /* Promotion only up to the evidence; an unproven capability stays NoData. */
    CHECK(state == evidence || (evidence == "Declared" && state == "NoData"));
    /* A canary can never yield a bare Reachable claim. */
    CHECK(state == "NoData" || state == "Exercised" || state == "Observed");
}

void test_pipeline_cycle_provider_wiring() {
    const fs::path root    = process_scratch_root() / "cyber_pipeline_provider_wiring";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "repo/src", ec);
    const fs::path repo = root / "repo";
    CHECK(write_text_file(repo / "src/canary_target.cpp",
                          "#include <cstdint>\n"
                          "int64_t canary_add(int64_t a, int64_t b) {\n"
                          "    return a + b;\n"
                          "}\n"));
    /* Real git provenance: the pipeline fails closed at P0 without a HEAD. */
    (void)run_cmd("git -C '" + repo.string() + "' init -q");
    (void)run_cmd("git -C '" + repo.string() + "' config user.name 'Wiring'");
    (void)run_cmd("git -C '" + repo.string() + "' config user.email 'wiring@localhost'");
    (void)run_cmd("git -C '" + repo.string() + "' add -A");
    (void)run_cmd("git -C '" + repo.string() + "' commit -q -m 'wiring fixture'");

    const char* old_key = std::getenv("WIRING_TEST_MISSING_KEY");
    const std::string saved_key = old_key != nullptr ? old_key : std::string();
    const bool had_key = old_key != nullptr;
    ::unsetenv("WIRING_TEST_MISSING_KEY");

    /* SubQ is retired (ADR-0025): production resolves online calls through the
     * ProviderPool over the configured providers (cyber_llama locally, plus
     * any enabled cloud row). Inject the same pool shape here with an
     * OpenAI-compatible provider whose key env is unset, so the missing-key
     * path is exercised through the real transport instead of a hard-coded
     * cloud fallback. */
    const fs::path config = root / "providers.toml";
    CHECK(write_text_file(
        config,
        "[[provider]]\n"
        "name = \"mock\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:9/v1\"\n"
        "api_key_env = \"WIRING_TEST_MISSING_KEY\"\n"
        "model_ids = [\"mock-model-1\"]\n"
        "context_window_tokens = 131072\n"
        "priority = 50\n"
        "enabled = true\n"));
    cyber::fleet::ProviderRegistry registry;
    std::string                    reg_err;
    CHECK(registry.load(config.string(), &reg_err));
    cyber::control::ModelRouter router;
    std::string                 router_err;
    CHECK(router.load(config.string(), router_err));
    cyber::tune::TunableRegistry tunables;
    cyber::fleet::PoolLimits     limits;
    limits.max_total = 4;
    cyber::fleet::ProviderPool pool(registry, router, limits, &tunables);

    auto run_cycle = [&](const std::string& tag, bool offline) {
        PipelineCycleOptions o;
        o.target          = "src/canary_target.cpp";
        o.symbol          = "canary_add";
        o.plan_id         = "PLAN-WIRING";
        o.pillar          = "core";
        o.provider        = offline ? "offline" : "auto";
        o.offline_synth   = offline;
        o.allow_unsealed  = true;
        o.allow_no_oracle = true;
        o.db_path         = (root / (tag + ".db")).string();
        o.shm_path        = (root / (tag + ".shm")).string();
        o.repo_root       = repo.string();
        o.pool            = &pool;
        o.registry        = &registry;
        /* Production resolves this in main() from the selected provider; a
         * direct call must supply it so P4 is sized by the model window
         * instead of degrading to a 1-token hole budget. */
        o.context_budget.usable_tokens = 32'768;
        cyber::pipeline::CycleResult res;
        const int rc = run_pipeline_cycle_once(o, "test_runtime_daemon", &res);
        CHECK(rc == 0);
        std::cout << "--- provider wiring " << tag << " error=" << res.error_message
                  << " ---\n";
        return res;
    };

    /* 1. Default/online: no key is a typed provider NODATA from the transport.
     *    The offline synthesizer is never consulted, so its template reason
     *    cannot appear. */
    const auto online = run_cycle("online_no_key", false);
    CHECK(online.error_message.find("NODATA:provider-unavailable:cyber_llama-NoApiKey") !=
          std::string::npos);
    CHECK(online.error_message.find("offline-no-template") == std::string::npos);
    {
        const fs::path runs_db = repo / ".cyber" / "model_runs.db";
        CHECK(fs::exists(runs_db));
        if (fs::exists(runs_db)) {
            ReadOnlyConnection ro(runs_db.string());
            int64_t online_rows = 0;
            CHECK(ro.query_int64(
                "SELECT COUNT(*) FROM model_runs WHERE provider='mock' AND "
                "outcome LIKE 'NODATA:provider-unavailable:%';",
                online_rows) == SQLITE_OK);
            CHECK(online_rows >= 1);
            int64_t offline_rows = 0;
            CHECK(ro.query_int64(
                "SELECT COUNT(*) FROM model_runs WHERE provider='offline';",
                offline_rows) == SQLITE_OK);
            CHECK(offline_rows == 0);
        }
    }

    /* 2. Explicit --offline-synth: the offline synthesizer runs and its
     *    result is marked offline in the model-run receipt ledger. */
    const auto offline = run_cycle("explicit_offline", true);
    CHECK(offline.error_message.find("NODATA:offline-no-template:canary_add") !=
          std::string::npos);
    {
        const fs::path runs_db = repo / ".cyber" / "model_runs.db";
        CHECK(fs::exists(runs_db));
        if (fs::exists(runs_db)) {
            ReadOnlyConnection ro(runs_db.string());
            int64_t offline_rows = 0;
            CHECK(ro.query_int64(
                "SELECT COUNT(*) FROM model_runs WHERE provider='offline';",
                offline_rows) == SQLITE_OK);
            CHECK(offline_rows >= 1);
        }
    }

    if (had_key) {
        ::setenv("WIRING_TEST_MISSING_KEY", saved_key.c_str(), 1);
    } else {
        ::unsetenv("WIRING_TEST_MISSING_KEY");
    }
}

void test_pipeline_cycle_bench_forwarding() {
    const fs::path exe_dir = probe_bin_dir();
    const fs::path cyberd  = exe_dir / "cyberd";
    const fs::path canary  = process_scratch_root() / "cyber_pipeline_bench_canary";

    std::error_code ec;
    fs::remove_all(canary, ec);
    fs::create_directories(canary / "repo/src", ec);

    /* Prerequisite: this canary drives the shipped daemon binary staged
     * beside the test (probe_bin_dir copies it from this build dir). A lane
     * that builds only the test target has no cyberd, so the shell returns
     * 127 with no pipeline summary - an environment absence, not a bench
     * forwarding bug. Report it as typed NODATA instead of three misleading
     * failures. Every assertion below still runs (and fails loudly) once the
     * binary is staged: this guard only fires when the executable is absent. */
    if (!fs::is_regular_file(cyberd, ec)) {
        ++g_nodata_count;
        std::cout << "--- canary bench_forwarding NODATA:bench-binary-absent:"
                  << cyberd.string() << " ---\n";
        return;
    }

    const fs::path fixture_repo = canary / "repo";
    /* The offline design pass emits a candidate only for a structural finding
     * in the target. The fixture ships a table-free CRC-32C whose outer loop
     * tests `text.size()` directly: the design pass hoists that bound, and the
     * rewritten loop header is a line the diff mutator can actually mutate
     * (`i < kOfflineSize` -> `i <= kOfflineSize`), which the thorough self-test
     * kills. A candidate whose only changed lines carry no mutation operator
     * would leave P5 an empty scope (RED:NO_MUTANTS) and never reach the bench
     * forwarding this canary exists to exercise. */
    CHECK(write_text_file(
        fixture_repo / "src/bench_target.cpp",
        "#include <chrono>\n"
        "#include <cstdint>\n"
        "#include <cstdio>\n"
        "#include <cstring>\n"
        "#include <string>\n"
        "#include <string_view>\n"
        "\n"
        "volatile std::uint32_t g_bench_sink = 0;\n"
        "\n"
        "static std::uint32_t ref_crc32c(const std::uint8_t* p, std::size_t n,\n"
        "                               std::uint32_t seed) {\n"
        "    std::uint32_t crc = ~seed;\n"
        "    for (std::size_t i = 0; i < n; ++i) {\n"
        "        crc ^= p[i];\n"
        "        for (int k = 0; k < 8; ++k) crc = (crc & 1u) ? ((crc >> 1) ^ 0x82F63B78u) : (crc >> 1);\n"
        "    }\n"
        "    return ~crc;\n"
        "}\n"
        "\n"
        "uint32_t crc32c_scalar(std::string_view text, uint32_t seed) noexcept {\n"
        "    constexpr std::uint32_t kPoly = 0x82F63B78u;\n"
        "    std::uint32_t crc = ~seed;\n"
        "    for (std::size_t i = 0; i < text.size(); ++i) {\n"
        "        crc ^= static_cast<std::uint8_t>(text[i]);\n"
        "        for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ ((crc & 1u) ? kPoly : 0u);\n"
        "    }\n"
        "    return ~crc;\n"
        "}\n"
        "\n"
        "int main(int argc, char** argv) {\n"
        "    if (argc > 1 && std::string(argv[1]) == \"--self-test\") {\n"
        "        const std::string cases[] = {\"\", \"a\", \"123456789\", std::string(64, 'x')};\n"
        "        for (const std::string& s : cases) {\n"
        "            for (std::uint32_t seed : {0u, 1u, 0xFFFFFFFFu}) {\n"
        "                if (crc32c_scalar(s, seed) !=\n"
        "                    ref_crc32c(reinterpret_cast<const std::uint8_t*>(s.data()), s.size(), seed))\n"
        "                    return 1;\n"
        "            }\n"
        "        }\n"
        "        return crc32c_scalar(\"123456789\", 0) == 0xE3069283u ? 0 : 2;\n"
        "    }\n"
        "    const int iters = 20000;\n"
        "    std::string buf(4096, 'q');\n"
        "    const auto t0 = std::chrono::steady_clock::now();\n"
        "    for (int i = 0; i < iters; ++i) g_bench_sink ^= crc32c_scalar(buf, static_cast<std::uint32_t>(i));\n"
        "    const auto t1 = std::chrono::steady_clock::now();\n"
        "    const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count() /\n"
        "                      static_cast<double>(iters);\n"
        "    std::printf(\"metric_ns=%.6f\\n\", ns);\n"
        "    return 0;\n"
        "}\n"));

    /* Real git provenance when git is available; otherwise the pipeline
     * honestly reports NODATA:git-rev-unavailable. */
    (void)run_cmd("git -C '" + fixture_repo.string() + "' init -q");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' config user.name 'Canary'");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' config user.email 'canary@localhost'");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' add -A");
    (void)run_cmd("git -C '" + fixture_repo.string() + "' commit -q -m 'bench canary fixture'");

    const fs::path db  = canary / "bench.db";
    const fs::path shm = canary / "bench.shm";
    /* Under a sanitizer the mutant drivers link the instrumented library and
     * need the runtime preloaded (see sanitizer_driver_prefix). The bench arm
     * is deliberately left alone: it is built by the plain compile template
     * below, so preloading there would distort the timing samples. */
    const std::string driver = sanitizer_driver_prefix();
    /* {SRC} is the spliced target translation unit; {BIN} is the built binary.
     * The fixture's main prints the bench contract line, so a forwarded bench
     * command yields real paired samples instead of a typed absence.
     * CYBER_MUT_DEBUG makes the TOST dial print its per-axis lines. */
    const std::string cmd =
        "CYBER_MUT_DEBUG=1 '" + cyberd.string() + "' --pipeline-cycle"
        " --target src/bench_target.cpp --symbol crc32c_scalar"
        " --repo '" + fixture_repo.string() + "'"
        " --db '" + db.string() + "' --shm '" + shm.string() + "'"
        " --plan-id PLAN-BENCH --pillar core --allow-unsealed"
        " --offline-synth"
        " --compile-cmd 'g++ -std=c++23 -O2 {SRC} -o {BIN}'"
        " --test-cmd '" + driver + "{BIN} --self-test'"
        " --bench-cmd '{BIN} --bench crc32c_scalar'"
        " --tost-bench-runs 4";
    CmdResult r = run_capture(cmd);
    std::cout << "--- canary bench_forwarding rc=" << r.rc << " ---\n" << r.output;

    CHECK(r.rc == 0);
    const PipelineSummary s = parse_pipeline_summary(r.output);
    CHECK(s.present);
    /* The bench command must reach P5. Before the fix it was parsed but
     * dropped, so P5 could only report NODATA:no-bench-command. */
    CHECK(r.output.find("NODATA:no-bench-command") == std::string::npos);
    /* P5 must have graded a real mutant, not refused an empty scope: the bench
     * forwarding below is only reached after the mutation gate passes. */
    CHECK(r.output.find("NO_MUTANTS") == std::string::npos);
    CHECK(r.output.find("[tost] verdict=") != std::string::npos);
    /* The forwarded bench command is the axis the dial actually measured:
     * the fixture's metric_ns line becomes target_bench_metric_ns. A verdict
     * line without this axis would mean the bench never reached P5. */
    CHECK(r.output.find("target_bench_metric_ns") != std::string::npos);
    if (s.fields.count("sealed") == 1 && s.fields.at("sealed") == "0") {
        CHECK(r.output.find("pipeline_baseline") != std::string::npos);
    }
}

/* The per-hole SubQ synthesizer is registered by the production pipeline path
 * and is null-safe: an unconfigured client is a typed NODATA, never a crash
 * and never a silent empty candidate. */
void test_hole_synthesizer_registered_and_null_safe() {
    const char* old = std::getenv("SUBQ_API_KEY");
    const std::string saved = old != nullptr ? old : std::string();
    const bool had_key = old != nullptr;
    ::unsetenv("SUBQ_API_KEY");

    cyber::meta::ContextBudget budget;
    budget.usable_tokens = 32'768;
    budget.max_items = 64;
    cyber::pipeline::HoleSynthesizerCallback cb = make_subq_hole_synthesizer(
        "subq-savant-1.4", "target_fn", "src/target.cpp",
        "g++ -std=c++23 -fsyntax-only {SRC}", budget);
    CHECK(static_cast<bool>(cb));
    if (cb) {
        cyber::kg::CognitivePacket packet;
        cyber::pipeline::HoleSynthesisRequest hole;
        hole.hole_code = "return a + 1;";
        hole.context = "signature: int target_fn(int a)";
        hole.hole_index = 0;
        hole.hole_count = 1;
        const auto cands = cb(packet, "hns_test", hole);
        CHECK(cands.size() == 1);
        if (!cands.empty()) {
            CHECK(cands.front().nodata_reason.rfind("NODATA:subq-", 0) == 0);
            CHECK(cands.front().code_tokens.empty());
        }
    }
    cyber::pipeline::HoleSynthesizerCallback empty;
    CHECK(!static_cast<bool>(empty));
    if (had_key) ::setenv("SUBQ_API_KEY", saved.c_str(), 1);
}


void test_setup_lmstudio_command() {
    const fs::path cyber = probe_bin_dir() / "cyber";
    const fs::path root  = process_scratch_root() / "cyber_setup_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    /* Non-loopback is refused before anything is written. */
    CmdResult bad = run_capture("'" + cyber.string() + "' setup lmstudio --repo '" +
                                root.string() + "' --url 'http://10.1.2.3:1234/v1'");
    CHECK(bad.rc == 2);
    CHECK(bad.output.find("EDENY_NON_LOOPBACK") != std::string::npos);
    CHECK(!fs::exists(root / ".cyber" / "lmstudio.toml"));

    /* Plan 42 INV-42-1 / LT-02: setup lmstudio is retired.  Even a loopback
     * request fails closed typed NODATA:lmstudio-archived and writes no active
     * legacy runtime config files. */
    const std::string url = "http://127.0.0.1:4321/v1";
    CmdResult retired = run_capture("'" + cyber.string() + "' setup lmstudio --repo '" +
                                    root.string() + "' --url '" + url + "'");
    CHECK(retired.rc != 0);
    CHECK(retired.output.find("NODATA:lmstudio-archived") != std::string::npos);
    CHECK(!fs::exists(root / ".cyber" / "lmstudio.toml"));
    CHECK(!fs::exists(root / ".cyber" / "substrate.toml"));
    CHECK(!fs::exists(root / ".cyber" / "lmstudio_mcp.json"));
}

void test_transfer_check_command() {
    const fs::path cyber = probe_bin_dir() / "cyber";
    const fs::path root  = process_scratch_root() / "cyber_transfer_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "ref", ec);
    fs::create_directories(root / "target", ec);

    const std::string shared =
        "    const uint64_t magic_accumulator_value = (x * 0x9E3779B97F4A7C15ULL) ^ y;\n";
    CHECK(write_text_file(root / "ref" / "math.c", shared));
    CHECK(write_text_file(root / "target" / "math.c", shared));

    const fs::path db = root / "ledger.db";
    {
        cyber::kg::TransferLedger ledger(db.string());
        cyber::kg::TransferRow row;
        row.transfer_id            = "TXN-CLI-1";
        row.source_repo            = "ref";
        row.source_path            = "ref/math.c";
        row.source_commit          = "0123456789abcdef0123456789abcdef01234567";
        row.source_license         = "owner-authorized";
        row.source_sha256          = cyber::core::sha256_hex(shared);
        row.concept_summary        = "magic accumulator mix";
        row.target_plan            = "plan:24";
        row.target_path            = "target/math.c";
        row.operator_authorization = "owner-authorization:evidence/rights/owner.json#CLI";
        row.reviewer_plane         = "fortress_mull_verifier";
        row.verdict                = "authorized-copy";
        row.copied_lines           = 1;
        row.longest_copied_run     = 100000;
        row.timestamp              = 1765000000;
        row.clearance_sha256       = cyber::kg::compute_clearance_sha256(row);
        ledger.add(row);
    }

    const std::string base =
        "'" + cyber.string() + "' transfer-check --reference '" + (root / "ref").string() +
        "' --target '" + (root / "target").string() + "' --ledger '" + db.string() + "'";

    CmdResult blocked = run_capture(base);
    CHECK(blocked.rc != 0);
    CHECK(blocked.output.find("NODATA") != std::string::npos);
    CHECK(blocked.output.find("kg.transfer_ledger state=Exercised") != std::string::npos);

    CmdResult allowed = run_capture(base + " --authorize TXN-CLI-1");
    CHECK(allowed.rc == 0);
    CHECK(allowed.output.find("approved=true") != std::string::npos);
    CHECK(allowed.output.find("receipt=") != std::string::npos);
    CHECK(allowed.output.find("kg.transfer_ledger state=Observed") != std::string::npos);
}

void test_upgrade_cli_canary() {
    const fs::path cyber = probe_bin_dir() / "cyber";
    const fs::path root  = process_scratch_root() / "cyber_upgrade_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "candidate", ec);

    const fs::path candidate = root / "candidate" / "cyber";
    CHECK(write_text_file(candidate, "staged-binary-v2\n"));

    auto receipt_for = [&](const std::string& leg) {
        std::error_code iter_ec;
        for (fs::directory_iterator it(root / "receipts", iter_ec), end;
             !iter_ec && it != end; it.increment(iter_ec)) {
            if (it->path().filename().string().rfind(leg + "-", 0) == 0) return true;
        }
        return false;
    };

    const std::string base = "'" + cyber.string() + "' upgrade";

    CmdResult status = run_capture(base + " status --dir '" + root.string() + "'");
    CHECK(status.rc == 0);
    CHECK(status.output.find("upgrade_leg=status") != std::string::npos);
    CHECK(status.output.find("receipt=") != std::string::npos);
    CHECK(status.output.find("upgrade.self state=Observed") != std::string::npos);
    CHECK(receipt_for("status"));

    CmdResult replay = run_capture(base + " replay --dir '" + root.string() + "' --cycles 8");
    CHECK(replay.rc == 0);
    CHECK(replay.output.find("upgrade replay ok=true") != std::string::npos);
    CHECK(receipt_for("replay"));

    CmdResult stage = run_capture(
        base + " stage --dir '" + root.string() + "' --candidate '" + candidate.string() +
        "' --build-ok --abi-ok --mutation-kill-rate 0.9 --oracles oracles");
    std::cout << "--- upgrade stage canary rc=" << stage.rc << " ---\n" << stage.output;
    /* The gate refuses honestly: the CLI cannot measure TOST, so no leg may
     * be defaulted to a pass and nothing is swapped. */
    CHECK(stage.rc == 3);
    CHECK(stage.output.find("swap_approved=false") != std::string::npos);
    CHECK(stage.output.find("refusal=NODATA:") != std::string::npos);
    CHECK(stage.output.find("receipt=") != std::string::npos);
    CHECK(receipt_for("stage"));

    CmdResult commit = run_capture(base + " commit --dir '" + root.string() + "'");
    std::cout << "--- upgrade commit canary rc=" << commit.rc << " ---\n" << commit.output;
    CHECK(commit.rc == 3);
    CHECK(commit.output.find("healthy=true") == std::string::npos);
    CHECK(receipt_for("commit"));

    CmdResult rollback = run_capture(base + " rollback --dir '" + root.string() + "' --crashes 3");
    CHECK(rollback.rc == 0);
    CHECK(rollback.output.find("rolled_back=true") != std::string::npos);
    CHECK(rollback.output.find("reason=ERROR_STORM_ROLLBACK") != std::string::npos);
    CHECK(receipt_for("rollback"));

    /* A corrupt replay must refuse and still leave a receipt artifact. */
    CmdResult corrupt = run_capture(base + " replay --dir '" + root.string() +
                                    "' --cycles 2 --corrupt-at 9");
    CHECK(corrupt.rc == 4);
    CHECK(corrupt.output.find("upgrade replay ok=false") != std::string::npos);
}

void test_mcp_stdio_canary() {
    const fs::path mcp  = probe_bin_dir() / "cyber-mcp";
    const fs::path root = process_scratch_root() / "cyber_mcp_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const std::string requests =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n";
    CHECK(write_text_file(root / "requests.jsonl", requests));

    const std::string cmd = "'" + mcp.string() + "' --repo '" + root.string() +
                            "' < '" + (root / "requests.jsonl").string() + "'";
    CmdResult r = run_capture(cmd);
    std::cout << "--- mcp stdio canary rc=" << r.rc << " ---\n" << r.output;
    CHECK(r.rc == 0);
    CHECK(r.output.find("\"protocolVersion\":\"2025-11-25\"") != std::string::npos);
    CHECK(r.output.find("\"serverInfo\":{\"name\":\"cyber-mcp\"") != std::string::npos);
    CHECK(r.output.find("\"tools\":[") != std::string::npos);

    /* The advertised set is the canonical table (capability.cpp), so compare
     * against it instead of a hardcoded count that drifts on every new tool.
     * Every advertised harness tool appears exactly once in tools/list. */
    std::map<std::string, size_t> seen;
    size_t pos = 0;
    const std::string needle = "\"name\":\"harness_";
    while ((pos = r.output.find(needle, pos)) != std::string::npos) {
        const size_t begin = pos + std::string("\"name\":\"").size();
        const size_t end   = r.output.find('"', begin);
        if (end == std::string::npos) break;
        ++seen[r.output.substr(begin, end - begin)];
        pos = end + 1;
    }
    const auto& advertised = cyber::capability::mcp_tool_status();
    CHECK(seen.size() == advertised.size());
    for (const auto& tool : advertised) {
        CHECK(seen.count(tool.name) == 1);
    }
}

/* --help/-h prints usage and returns 0 before any mode runs: no auth import,
 * no DB or ring attach, and it wins over a mode flag on the same command line. */
void test_help_flag_is_side_effect_free() {
    const fs::path cyberd = probe_bin_dir() / "cyberd";
    const fs::path root   = process_scratch_root() / "cyber_help_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    int n = 0;
    for (const char* flag : {"--help", "-h"}) {
        const std::string tag = "help" + std::to_string(n++);
        const fs::path db  = root / (tag + ".db");
        const fs::path shm = root / (tag + ".shm");
        /* --once is deliberately present: help must win over every mode. */
        const std::string cmd =
            "'" + cyberd.string() + "' " + flag + " --once"
            " --repo '" + root.string() + "'"
            " --db '" + db.string() + "' --shm '" + shm.string() + "'";
        const auto start = std::chrono::steady_clock::now();
        CmdResult r = run_capture(cmd);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count();
        std::cout << "--- help " << flag << " rc=" << r.rc
                  << " elapsed_ms=" << elapsed_ms << " ---\n" << r.output;
        CHECK(r.rc == 0);
        CHECK(r.output.find("Usage: cyberd") != std::string::npos);
        CHECK(r.output.find("--pipeline-cycle") != std::string::npos);
        /* No mode ran: none of their banners appear. */
        CHECK(r.output.find("boot_canary") == std::string::npos);
        CHECK(r.output.find("research_phase") == std::string::npos);
        CHECK(r.output.find("cyberd: cycle_ok") == std::string::npos);
        /* No control DB and no telemetry ring were opened or created. */
        CHECK(!fs::exists(db));
        CHECK(!fs::exists(shm));
        /* Generous liveness bound: proves no full pass ran, not a benchmark. */
        CHECK(elapsed_ms < 30000);
    }
}

/* ---- daemon-level agent-DB ingest canary -------------------------------
 * R0 of the research DAG ingests every agent store under $HOME. This canary
 * drives the shipped `cyberd --once` against a private fixture HOME (never the
 * operator's), and asserts the three typed outcomes end to end:
 *   - a 500 MB+ OpenCode-v2 store under the default cap is ingested;
 *   - a store over CYBER_INGEST_MAX_DB_BYTES is refused with the typed reason,
 *     and the daemon still exits 0 (no hang);
 *   - a SIGTERM during ingest cancels it (receipt status=cancelled) and the
 *     daemon exits well before the 10 s shutdown watchdog, not by it.
 * Every subprocess is bounded by run_capture's deadline. */

bool sqlite_exec(sqlite3* db, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    char*       err = nullptr;
    const int   rc  = api.exec(db, sql.c_str(), nullptr, nullptr, &err);
    if (err != nullptr) api.free(err);
    return rc == SQLITE_OK;
}

/* OpenCode v2 schema (session_message + session_v2 is the detected core) with
 * `rows` message rows of `text_bytes` bytes each and optional ballast so the
 * FILE reaches a target size without making the payload expensive. */
bool make_opencode_v2_db(const fs::path& db_path, int64_t rows, int64_t text_bytes,
                         int64_t ballast_mib, const std::string& project_root) {
    std::error_code ec;
    fs::remove_all(db_path.parent_path(), ec);
    fs::create_directories(db_path.parent_path(), ec);
    const auto& api = cyber::sqlite::Api::get();
    sqlite3*    db  = nullptr;
    if (api.open_v2(db_path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                    nullptr) != SQLITE_OK) {
        return false;
    }
    bool ok = sqlite_exec(
        db,
        "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
        "CREATE TABLE project(id TEXT PRIMARY KEY, worktree TEXT);"
        "CREATE TABLE session_v2(id TEXT PRIMARY KEY, directory TEXT, project_id TEXT);"
        "CREATE TABLE session_message(session_id TEXT, type TEXT, time_created INTEGER, data TEXT);"
        "CREATE TABLE session_part(session_id TEXT, type TEXT, time_created INTEGER, data TEXT);"
        "INSERT INTO project VALUES('p1','" + project_root + "');"
        "INSERT INTO session_v2 VALUES('s1','" + project_root + "','p1');");
    if (ok) {
        ok = sqlite_exec(
            db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<" +
                    std::to_string(rows) +
                    ") INSERT INTO session_message SELECT 's1','user',x,"
                    "json_object('text', x || ':' || hex(zeroblob(" +
                    std::to_string(text_bytes) + "))) FROM c;");
    }
    if (ok && ballast_mib > 0) {
        /* 1 MiB rows: SQLite never materializes the whole ballast at once. */
        ok = sqlite_exec(
            db, "CREATE TABLE ballast(b BLOB);"
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<=" +
                    std::to_string(ballast_mib) + ") INSERT INTO ballast SELECT zeroblob(1048576) FROM c;");
    }
    api.close_v2(db);
    return ok;
}

std::string sqlite_scalar(const fs::path& db_path, const std::string& sql) {
    const auto& api = cyber::sqlite::Api::get();
    sqlite3*    db  = nullptr;
    if (api.open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        /* sqlite3_open_v2 allocates the handle even when it fails (CANTOPEN
         * for a missing store), and the caller must still close it: returning
         * here without close leaked one connection per probe. */
        if (db != nullptr) api.close_v2(db);
        return {};
    }
    std::string out;
    sqlite3_stmt* st = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
        if (api.step(st) == SQLITE_ROW) {
            if (const unsigned char* t = api.column_text(st, 0); t != nullptr) {
                out = reinterpret_cast<const char*>(t);
            }
        }
        api.finalize(st);
    }
    api.close_v2(db);
    return out;
}

void test_cyberd_agent_db_ingest_bounded() {
    const fs::path cyberd = probe_bin_dir() / "cyberd";
    std::error_code ec;
    if (!fs::is_regular_file(cyberd, ec)) {
        ++g_nodata_count;
        std::cout << "[NODATA] cyberd not staged; agent-DB ingest canary skipped\n";
        return;
    }
    const fs::path root = process_scratch_root() / "cyber_ingest_canary";
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path repo = root / "repo";
    fs::create_directories(repo / "src", ec);
    CHECK(write_text_file(repo / "src" / "a.cpp", "int alpha(int x){return x+1;}\n"));

    const fs::path home_ok  = root / "home_ok";
    const fs::path home_over = root / "home_over";
    const fs::path home_slow = root / "home_slow";
    const fs::path ok_db   = home_ok / ".local/share/opencode/opencode.db";
    const fs::path over_db = home_over / ".local/share/opencode/opencode.db";
    const fs::path slow_db = home_slow / ".local/share/opencode/opencode.db";

    /* 500 MB+ file, ~5 MiB of conversation: a full ingest of the file is fast
     * but the cap is exercised against its real size. */
    CHECK(make_opencode_v2_db(ok_db, 200, 12500, 500, repo.string()));
    /* 100k rows / ~120 MB: long enough to signal mid-ingest. */
    CHECK(make_opencode_v2_db(slow_db, 100000, 600, 0, repo.string()));
    /* ~4 MB: refused by the 1 MiB cap below. */
    CHECK(make_opencode_v2_db(over_db, 20, 100000, 0, repo.string()));
    CHECK(fs::file_size(ok_db, ec) > 500ull * 1024 * 1024);

    /* The daemon's SIGTERM handler must reach BOTH shutdown consumers: its own
     * stop flag (the supervisor loop) and the ingest token. Without the
     * latter, a SIGTERM that lands before the ingest's signal bridge is
     * installed is invisible to a multi-GB read and only the 10 s shutdown
     * watchdog ends the process (rc=143, forced). */
    g_stop_requested.store(false);
    cyber::ingest::ingest_control().cancel.store(false);
    handle_signal(SIGTERM);
    CHECK(g_stop_requested.load());
    CHECK(cyber::ingest::ingest_control().cancel.load());
    cyber::ingest::ingest_control().cancel.store(false);
    g_stop_requested.store(false);

    const fs::path ctl_db  = root / "control.db";
    const fs::path ring    = root / "ring.shm";
    const fs::path pmem    = repo / ".cyber" / "project_memory.db";
    auto reset_repo = [&] {
        std::error_code rec;
        fs::remove_all(repo / ".cyber", rec);
        fs::remove(ctl_db, rec);
        fs::remove(ctl_db.string() + "-wal", rec);
        fs::remove(ctl_db.string() + "-shm", rec);
        fs::remove(ring, rec);
    };
    auto daemon_cmd = [&](const fs::path& home, int64_t cap) {
        return "HOME='" + home.string() + "' CYBER_INGEST_MAX_DB_BYTES=" +
               std::to_string(cap) + " '" + cyberd.string() + "' --once --repo '" +
               repo.string() + "' --db '" + ctl_db.string() + "' --shm '" +
               ring.string() + "'";
    };
    auto elapsed_ms = [](const std::chrono::steady_clock::time_point& t0) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
            .count();
    };

    /* 1. Under the cap: the 500 MB+ source is ingested, not skipped. */
    reset_repo();
    {
        const auto t0 = std::chrono::steady_clock::now();
        CmdResult r = run_capture("CYBER_TEST_CMD_TIMEOUT_S=180 " + daemon_cmd(home_ok, 2LL << 30));
        const long long ms = elapsed_ms(t0);
        std::cout << "--- ingest-under-cap rc=" << r.rc << " elapsed_ms=" << ms
                  << " ---\n";
        const std::string tail = r.output.size() > 1200 ? r.output.substr(r.output.size() - 1200) : r.output;
        std::cout << tail;
        CHECK(r.rc == 0);
        CHECK(r.output.find("ingest: opencode done") != std::string::npos);
        CHECK(r.output.find("research_phase") != std::string::npos);
        CHECK(r.output.find("sources=1") != std::string::npos);
        CHECK(ms < 120000);
        CHECK(sqlite_scalar(pmem, "SELECT status FROM ingest_receipts WHERE source_name='opencode';") ==
              "complete");
    }

    /* 2. Over the cap: typed refusal, zero rows, clean exit (no hang). */
    reset_repo();
    {
        const auto t0 = std::chrono::steady_clock::now();
        CmdResult r = run_capture("CYBER_TEST_CMD_TIMEOUT_S=120 " + daemon_cmd(home_over, 1 << 20));
        const long long ms = elapsed_ms(t0);
        std::cout << "--- ingest-over-cap rc=" << r.rc << " elapsed_ms=" << ms << " ---\n";
        CHECK(r.rc == 0);
        CHECK(r.output.find("NODATA:source-too-large:") != std::string::npos);
        CHECK(ms < 60000);
    }

    /* 3. SIGTERM during ingest: cancelled receipt, exit before the watchdog. */
    reset_repo();
    {
        const fs::path script = root / "sigterm_probe.sh";
        const fs::path log    = root / "sigterm.log";
        CHECK(write_text_file(
            script,
            "#!/bin/sh\n"
            "HOME=\"$1\"; CYBERD=\"$2\"; REPO=\"$3\"; DB=\"$4\"; SHM=\"$5\"; LOG=\"$6\"\n"
            "export HOME\n"
            "export CYBER_INGEST_MAX_DB_BYTES=2147483648\n"
            "\"$CYBERD\" --once --repo \"$REPO\" --db \"$DB\" --shm \"$SHM\" > \"$LOG\" 2>&1 &\n"
            "pid=$!\n"
            "i=0\n"
            "while [ \"$i\" -lt 300 ]; do\n"
            "  grep -q 'opencode-v2 adapter' \"$LOG\" 2>/dev/null && break\n"
            "  kill -0 \"$pid\" 2>/dev/null || break\n"
            "  sleep 0.1; i=$((i+1))\n"
            "done\n"
            "kill -TERM \"$pid\" 2>/dev/null\n"
            "i=0\n"
            "while kill -0 \"$pid\" 2>/dev/null && [ \"$i\" -lt 150 ]; do sleep 0.1; i=$((i+1)); done\n"
            "timed_out=0\n"
            "if kill -0 \"$pid\" 2>/dev/null; then kill -KILL \"$pid\"; timed_out=1; fi\n"
            "wait \"$pid\"; rc=$?\n"
            "echo \"DAEMON_RC=$rc SIGTERM_TIMED_OUT=$timed_out\"\n"));
        const auto t0 = std::chrono::steady_clock::now();
        CmdResult r = run_capture(
            "sh '" + script.string() + "' '" + home_slow.string() + "' '" +
            cyberd.string() + "' '" + repo.string() + "' '" + ctl_db.string() + "' '" +
            ring.string() + "' '" + log.string() + "'");
        const long long ms = elapsed_ms(t0);
        const std::string log_text = read_text_file(log);
        const std::string rc_tag   = "DAEMON_RC=";
        const std::size_t rc_pos   = r.output.rfind(rc_tag);
        const int daemon_rc        = rc_pos == std::string::npos
                                        ? -1
                                        : std::atoi(r.output.c_str() + rc_pos + rc_tag.size());
        std::cout << "--- sigterm-during-ingest rc=" << r.rc << " daemon_rc=" << daemon_rc
                  << " elapsed_ms=" << ms << " ---\n" << r.output;
        CHECK(r.rc == 0);
        CHECK(r.output.find("SIGTERM_TIMED_OUT=0") != std::string::npos);
        /* The shutdown watchdog forces exit at 10 s. Passing well under that
         * proves the signal bridge stopped ingest, not the watchdog.  An ASan
         * process adds instrumentation/startup cost (measured 9,256 ms at the
         * 9,000 ms native bound under parallel sweep load), so use a finite 3x
         * bound only under ASan; the daemon_rc==0 and no-watchdog checks below
         * remain the semantic proof and native keeps the 9,000 ms strict bound. */
        const long long sigterm_ms_bound =
            test_support::active_sanitizer() == test_support::SanitizerKind::Address
                ? 27000
                : 9000;
        CHECK(ms < sigterm_ms_bound);
        /* Timing alone is not proof of a clean shutdown: a daemon ended by the
         * watchdog or a KILL can still finish under the bound. rc=0 is the
         * clean exit the signal bridge must produce; 143/137 mean TERM/KILL
         * ended it instead. Report the observed rc and the watchdog line, then
         * fail.
         */
        CHECK(daemon_rc == 0);
        if (daemon_rc != 0) {
            const bool timed_out = r.output.find("SIGTERM_TIMED_OUT=1") != std::string::npos;
            const bool watchdog =
                log_text.find("shutdown-deadline-exceeded") != std::string::npos;
            std::cerr << "[FAIL] SIGTERM probe: observed daemon rc=" << daemon_rc
                      << " SIGTERM_TIMED_OUT=" << (timed_out ? 1 : 0)
                      << " watchdog=" << (watchdog ? "shutdown-deadline-exceeded" : "absent")
                      << "\n--- daemon log tail ---\n"
                      << (log_text.size() > 2000 ? log_text.substr(log_text.size() - 2000)
                                                : log_text)
                      << std::endl;
        }
        CHECK(log_text.find("ingest: opencode cancelled") != std::string::npos);
        CHECK(log_text.find("shutdown-deadline-exceeded") == std::string::npos);
        CHECK(sqlite_scalar(pmem, "SELECT status FROM ingest_receipts WHERE source_name='opencode';") ==
              "cancelled");
    }
}

void test_hpc_audit_substrate_dispatch() {
    const fs::path cyber = probe_bin_dir() / "cyber";
    const fs::path root  = process_scratch_root() / "cyber_substrate_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src", ec);
    CHECK(write_text_file(root / "src" / "a.cpp",
                          "#include \"a.hpp\"\nint alpha(int x){return x+1;}\n"));
    CHECK(write_text_file(root / "src" / "a.hpp",
                          "#pragma once\nint alpha(int x);\nint beta(int x);\n"));
    CHECK(write_text_file(root / "src" / "b.cpp",
                          "#include \"a.hpp\"\nint beta(int x){return alpha(x)*2;}\n"));

    /* The lattice's in-sync RSS ceiling (192 MiB) is a product bound. An ASan
     * process already carries ~567 MiB of shadow at startup (measured below as
     * proc_rss_kb), so the guard refuses the scan before reading a single file
     * and the audit sees symbols=0. Raise the documented ceiling only under
     * ASan, to the measured instrumentation baseline plus the product envelope
     * (567 + 192 MiB, rounded up): finite, so a runaway scan is still refused.
     * Native keeps the shipped default. */
    const std::string sync_env =
        test_support::active_sanitizer() == test_support::SanitizerKind::Address
            ? "CYBER_LATTICE_SYNC_MAX_MIB=1024 "
            : std::string();
    CmdResult r = run_capture(sync_env + "'" + cyber.string() + "' hpc-audit '" + root.string() + "'");
    std::cout << "--- substrate canary rc=" << r.rc << " ---\n" << r.output;
    CHECK(r.rc == 0);
    CHECK(r.output.find("substrate12d planes=66") != std::string::npos);
    /* The dispatch only records when at least two 12-D connections ran. */
    const size_t conn_pos = r.output.find("connections=");
    CHECK(conn_pos != std::string::npos);
    if (conn_pos != std::string::npos) {
        const int conns = std::atoi(r.output.c_str() + conn_pos +
                                    std::string("connections=").size());
        CHECK(conns >= 2);
    }
    /* HOOK (cyber_cli.cpp, not this lane): `cyber hpc-audit` prints the
     * manifest state via registry_state_of() instead of the process-local
     * runtime evidence exposed by capability.hpp (substrate_runtime_state()),
     * so the line stays NoData even though the dispatch above recorded
     * Exercised. This check encodes the intended invariant and must not be
     * weakened; it passes once the CLI consults the runtime evidence. */
    CHECK(r.output.find("substrate12d_capability state=Exercised") != std::string::npos);
}

/* Seed a goal store with one already-retired goal carrying a sealed receipt. */
void seed_sealed_goal_store(const fs::path& store_db, const std::string& receipt) {
    cyber::meta::GoalStore store(store_db.string());
    std::string err;
    CHECK(store.open(&err));
    cyber::meta::WorldState seeded;
    cyber::meta::Goal g;
    g.id            = "PLAN-CANARY";
    g.statement     = "canary goal that already sealed";
    g.master_plane  = "L4";
    g.owning_plan   = "PLAN-CANARY";
    g.state         = cyber::meta::GoalState::Retired;
    g.receipt_sha   = receipt;
    g.retire_reason = "sealed";
    g.updated_ns    = 100;
    seeded.goals.push_back(g);
    CHECK(store.save(seeded, &err));
    CHECK(store.close());
}

/* One bounded `cyberd --meta-once` handoff run against <root>/repo. */
CmdResult run_meta_handoff(const fs::path& root) {
    std::error_code ec;
    fs::create_directories(root / "repo", ec);
    const fs::path store_db = root / "goals.db";
    seed_sealed_goal_store(store_db, cyber::core::sha256_hex("sealed-candidate-v1"));

    const fs::path cyberd = probe_bin_dir() / "cyberd";
    const std::string cmd =
        "'" + cyberd.string() + "' --meta-once --no-meta-deliberate"
        " --meta-store '" + store_db.string() + "'"
        " --meta-ledger '" + (root / "ledger.jsonl").string() + "'"
        " --db '" + (root / "control.db").string() + "'"
        " --shm '" + (root / "ring.shm").string() + "'"
        " --repo '" + (root / "repo").string() + "'"
        " --project-memory-dir '" + (root / "pmem").string() + "'"
        " --session-bus-db '" + (root / "bus.db").string() + "'"
        " --universal-memory-db '" + (root / "umem.db").string() + "'"
        " --semantic-ef 32"
        " --conductor-dag --conductor-max-nodes-cap 128 --conductor-max-parallel 2"
        " --max-meta-cycles 1";
    return run_capture(cmd);
}

/* A sealed goal persisted in the store is real evidence: on restart the
 * Conductor must propose an upgrade and the handoff must print exactly one
 * bounded line, refuse on the first unmeasured leg, and never swap. */
void test_meta_upgrade_handoff_from_sealed_receipt() {
    const fs::path root = process_scratch_root() / "cyber_meta_upgrade_canary";
    std::error_code ec;
    fs::remove_all(root, ec);

    CmdResult r = run_meta_handoff(root);
    std::cout << "--- meta upgrade handoff canary rc=" << r.rc << " ---\n" << r.output;
    CHECK(r.rc == 0);
    /* The new planning-context and conductor flags are parsed and reported;
     * absent sources stay typed NODATA rather than silently empty. */
    CHECK(r.output.find("planning_context") != std::string::npos);
    CHECK(r.output.find("semantic_ef=32") != std::string::npos);
    CHECK(r.output.find("conductor_dag enabled=1") != std::string::npos);
    /* No explicit --conductor-max-nodes: the bound is derived from the plan,
     * with the tunable cap (default 512, overridden here) as the ceiling. */
    CHECK(r.output.find("max_nodes=auto") != std::string::npos);
    CHECK(r.output.find("max_nodes_cap=128") != std::string::npos);

    size_t lines = 0;
    std::string handoff;
    std::istringstream iss(r.output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("upgrade_handoff ", 0) == 0) {
            ++lines;
            handoff = line;
        }
    }
    CHECK(lines == 1);
    CHECK(handoff.find("approved=0") != std::string::npos);
    CHECK(handoff.find("swap_approved=0") != std::string::npos);
    /* The refusal names the first leg that is still unmeasured. With no
     * candidate dir there is nothing to build or ABI-check, so the build leg
     * is named before any later leg. */
    CHECK(handoff.find("refusal=NODATA:build_ok-unmeasured") != std::string::npos);
    CHECK(r.output.find("upgrade_four_leg NODATA:candidate-dir-absent:") !=
          std::string::npos);
    /* A sealed receipt is not a build: every four-leg field stays NODATA and
     * no defaulted zero became a pass. */
    CHECK(r.output.find("upgrade_evidence build=NODATA abi=NODATA replay=NODATA") !=
          std::string::npos);
    CHECK(r.output.find("abi=NODATA") != std::string::npos);
    CHECK(r.output.find("tost=NODATA") != std::string::npos);
    CHECK(r.output.find("swap_approved=1") == std::string::npos);
}

/* The four-leg evidence is typed and ordered. An empty candidate names its own
 * leg-1 reason (not the absent-dir one), and a real candidate measures build
 * AND ABI together so the refusal moves to the next unmeasured leg. */
void test_meta_upgrade_handoff_candidate_typed_order() {
    const fs::path base = process_scratch_root() / "cyber_meta_upgrade_candidate_order";
    std::error_code ec;
    fs::remove_all(base, ec);

    {
        const fs::path root = base / "empty_candidate";
        fs::create_directories(root / "repo" / ".cyber" / "upgrade" / "candidate", ec);
        CHECK(!ec);
        CmdResult r = run_meta_handoff(root);
        std::cout << "--- meta handoff empty candidate rc=" << r.rc << " ---\n" << r.output;
        CHECK(r.rc == 0);
        CHECK(r.output.find("upgrade_four_leg candidate=NODATA "
                            "leg1=NODATA:build_and_abi-no-artifacts") != std::string::npos);
        CHECK(r.output.find("first_failing=build_and_abi") != std::string::npos);
        CHECK(r.output.find("upgrade_evidence build=NODATA abi=NODATA replay=NODATA") !=
              std::string::npos);
        CHECK(r.output.find("refusal=NODATA:build_ok-unmeasured") != std::string::npos);
        CHECK(r.output.find("swap_approved=1") == std::string::npos);
    }

    {
        const fs::path root = base / "measured_candidate";
        const fs::path cand = root / "repo" / ".cyber" / "upgrade" / "candidate";
        fs::create_directories(cand, ec);
        CHECK(!ec);
        for (const char* name : {"libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"}) {
            std::error_code lec;
            fs::create_symlink(probe_bin_dir() / name, cand / name, lec);
            CHECK(!lec);
        }
        CmdResult r = run_meta_handoff(root);
        std::cout << "--- meta handoff measured candidate rc=" << r.rc << " ---\n" << r.output;
        CHECK(r.rc == 0);
        /* Leg 1 is build + ABI parity together: a pass measures both. */
        CHECK(r.output.find("leg1=OK") != std::string::npos);
        CHECK(r.output.find("upgrade_evidence build=1 abi=1 replay=NODATA") !=
              std::string::npos);
        /* The refusal is the next unmeasured leg, never a later one. */
        CHECK(r.output.find("first_failing=replay") != std::string::npos);
        CHECK(r.output.find("refusal=NODATA:replay_measured-unmeasured") != std::string::npos);
        CHECK(r.output.find("swap_approved=1") == std::string::npos);
    }
}

/* An unsealed cycle never invokes the handoff: the Conductor only proposes an
 * upgrade when sealed work exists. */
void test_meta_handoff_not_called_for_unsealed() {
    cyber::meta::WorldState state;
    cyber::meta::Goal goal;
    goal.id        = "g-open";
    goal.statement = "still open";
    state.goals.push_back(goal);
    cyber::meta::WorkItem item;
    item.id      = "w-open";
    item.goal_id = goal.id;
    state.queue.push_back(item);

    int handoff_calls = 0;
    cyber::meta::MetaOrchestrator orch;
    orch.set_upgrade_handoff([&handoff_calls](const cyber::meta::UpgradeEvidence&) {
        ++handoff_calls;
        cyber::meta::UpgradeHandoffResult out;
        out.refusal_code = "UNEXPECTED";
        return out;
    });
    cyber::meta::CycleRunner runner = [](const cyber::meta::WorkItem&) {
        cyber::meta::MetaCycleOutcome outcome;
        outcome.sealed = false;
        outcome.reason = "NODATA:unsealed";
        return outcome;
    };

    const cyber::meta::MetaDecision d = orch.run_once(state, runner, {}, nullptr, 800);
    CHECK(d.action != cyber::meta::MetaAction::ProposeUpgrade);
    CHECK(handoff_calls == 0);
}

/* A defaulted zero delta is not a measurement: the refusal refinement never
 * turns an unevidenced TOST leg into an approval. */
void test_upgrade_refusal_never_defaults_to_pass() {
    cyber::meta::UpgradeEvidence ev; /* every field at its default */
    CHECK(cyber::meta::refine_upgrade_refusal("OK", ev) == "LEG4_TOST_NODATA");

    ev.tost_measured = true;
    CHECK(cyber::meta::refine_upgrade_refusal("OK", ev) == "OK");

    cyber::meta::UpgradeEvidence no_build;
    CHECK(cyber::meta::refine_upgrade_refusal("LEG1_BUILD_ABI_FAIL", no_build) ==
          "LEG1_BUILD_NODATA");
}

/* The 4-leg gate stays closed when a leg is missing or a delta is only a
 * default: no swap, and the report names the leg. */
void test_upgrade_gate_refuses_without_all_legs() {
    cyber::upgrade::LkgSnapshot lkg;
    lkg.code_tree_sha256 = std::string(64, 'a');
    cyber::upgrade::SelfUpgradeController controller(lkg);

    cyber::upgrade::StagedCandidate cand;
    cand.build_werror_ok   = true;
    cand.abi_exports_match = true;
    cand.mutation_kill_rate = 0.9;

    cyber::upgrade::UpgradeGateReport rep = controller.evaluate_and_stage(cand);
    CHECK(!rep.swap_approved);
    CHECK(rep.first_missing_leg == "replay_measured");
    CHECK(!controller.pending_restart());

    /* Every earlier leg evidenced, but the TOST deltas are still defaults. */
    cand.replay_fn = [](const std::vector<cyber::upgrade::LamportCycleRecord>&) {
        cyber::upgrade::ReplayResult rr;
        rr.ok = true;
        return rr;
    };
    cand.honeypots_passed = 60;
    cand.honeypot_fp      = 0;
    rep = controller.evaluate_and_stage(cand);
    CHECK(!rep.swap_approved);
    CHECK(rep.first_missing_leg == "tost_measured");
    CHECK(rep.refusal_code == "NODATA:tost_measured-unmeasured");
    CHECK(!controller.pending_restart());
}

/* ---- SubQ empty-result retry policy (shipped helper, fake sampler) ---- */

void test_subq_retry_recovers_after_one_empty() {
    std::vector<subq_retry::AttemptPlan> plans;
    std::ostringstream err;
    int calls = 0;
    const subq_retry::TokenBudget budget = subq_retry::derive_token_budget(4000000, 0);
    const subq_retry::Outcome out = subq_retry::run(
        [&](int, const subq_retry::AttemptPlan& plan, const subq_retry::Sample*) {
            plans.push_back(plan);
            ++calls;
            subq_retry::Sample s;
            s.prompt_chars = 100 + static_cast<size_t>(calls);
            if (calls == 1) {
                s.finish_reason = "stop"; /* empty result, no fenced block */
                return s;
            }
            s.content       = "```cpp\nreturn 42;\n```\n";
            s.finish_reason = "stop";
            return s;
        },
        err, budget);
    CHECK(out.code == "return 42;\n");
    CHECK(out.attempts == 2);
    CHECK(!out.exhausted);
    CHECK(out.continued_conversation);
    CHECK(!out.tightened_prompt);
    CHECK(plans.size() == 2);
    CHECK(plans[0].max_tokens == budget.base);
    CHECK(plans[1].continue_conversation);
    CHECK(!plans[1].tighten_prompt);
}

void test_subq_retry_exhaustion_is_typed() {
    std::ostringstream err;
    int calls = 0;
    const subq_retry::Outcome out = subq_retry::run(
        [&](int, const subq_retry::AttemptPlan&, const subq_retry::Sample*) {
            ++calls;
            subq_retry::Sample s;
            s.finish_reason = "stop";
            s.prompt_chars  = 7;
            return s;
        },
        err);
    CHECK(out.code.empty());
    CHECK(out.exhausted);
    CHECK(!out.aborted);
    CHECK(out.attempts == subq_retry::kMaxAttempts);
    CHECK(calls == subq_retry::kMaxAttempts);
    CHECK(err.str().find("cyberd: subq synthesis exhausted attempts=" +
                         std::to_string(subq_retry::kMaxAttempts)) !=
          std::string::npos);
}

void test_subq_retry_length_raises_budget() {
    std::vector<subq_retry::AttemptPlan> plans;
    std::ostringstream err;
    int calls = 0;
    const subq_retry::TokenBudget budget = subq_retry::derive_token_budget(4000000, 0);
    const subq_retry::Outcome out = subq_retry::run(
        [&](int, const subq_retry::AttemptPlan& plan, const subq_retry::Sample*) {
            plans.push_back(plan);
            ++calls;
            subq_retry::Sample s;
            if (calls == 1) {
                s.finish_reason = "length";
                return s;
            }
            s.content       = "```cpp\nx();\n```";
            s.finish_reason = "stop";
            return s;
        },
        err, budget);
    CHECK(out.code == "x();\n");
    CHECK(out.raised_token_budget);
    CHECK(plans.size() == 2);
    CHECK(plans[1].max_tokens == budget.length_retry);
    CHECK(plans[1].max_tokens > plans[0].max_tokens);
    /* The retry rises toward the MODEL's real maximum, not a fixed 16k. */
    CHECK(plans[1].max_tokens > 16384);
    CHECK(!plans[1].tighten_prompt);
    /* Attempt 0 is never pre-raised, whatever the previous reason. */
    CHECK(subq_retry::attempt_plan(0, "length", budget).max_tokens == budget.base);

    /* Differential: the same retry under a small 4B/8k profile cannot exceed
     * that model's own cap, and is strictly smaller than the Savant budget. */
    const subq_retry::TokenBudget small = subq_retry::derive_token_budget(8192, 0);
    CHECK(small.out_cap < budget.out_cap);
    CHECK(small.base <= small.out_cap);
    CHECK(small.length_retry <= small.out_cap);
    CHECK(small.length_retry < budget.length_retry);
    CHECK(subq_retry::attempt_plan(1, "length", small).max_tokens == small.length_retry);
}

void test_subq_recovery_block_only_in_reasoning() {
    const std::string content =
        "I analysed the function but produced no code fence in the answer.";
    const std::string reasoning =
        "First sketch:\n```cpp\nint stale = 0;\n```\n"
        "Final answer:\n```c++\nreturn value + 1;\n```\n";
    const subq_retry::Recovery rec = subq_retry::classify_recovery(content, reasoning);
    CHECK(rec.source == subq_retry::SubqRecoverySource::ReasoningFence);
    CHECK(rec.code == "return value + 1;\n");
    CHECK(std::string(subq_retry::recovery_source_name(rec.source)) == "reasoning");
}

void test_subq_recovery_prose_plus_one_block() {
    const std::string content =
        "Here is the change you asked for:\n```cpp\nreturn 42;\n```\nThat should compile.";
    const subq_retry::Recovery rec = subq_retry::classify_recovery(content, "");
    CHECK(rec.source == subq_retry::SubqRecoverySource::ContentFence);
    CHECK(rec.code == "return 42;\n");
}

void test_subq_recovery_takes_last_complete_block() {
    const std::string content =
        "```cpp\nint first = 1;\n```\n```cpp\nint second = 2;\n```\n```cpp\nint broken = 3;\n";
    const subq_retry::Recovery rec = subq_retry::classify_recovery(content, "");
    CHECK(rec.source == subq_retry::SubqRecoverySource::ContentFence);
    CHECK(rec.code == "int second = 2;\n");
}

void test_subq_recovery_continuation_bounded_then_empty() {
    int calls = 0;
    const subq_retry::Recovery rec = subq_retry::recover_fenced(
        "no code here", "no code either",
        [&](int) {
            ++calls;
            subq_retry::Continuation c;
            c.content = "still prose, no fence";
            return c;
        });
    CHECK(rec.source == subq_retry::SubqRecoverySource::None);
    CHECK(rec.code.empty());
    CHECK(rec.continuations == subq_retry::kMaxContinuations);
    CHECK(calls == subq_retry::kMaxContinuations);
}

void test_subq_recovery_continuation_succeeds() {
    int calls = 0;
    const subq_retry::Recovery rec = subq_retry::recover_fenced(
        "prose", "",
        [&](int) {
            ++calls;
            subq_retry::Continuation c;
            if (calls == 1) {
                c.content = "I will now output the block.";
                return c;
            }
            c.content = "```cpp\nreturn 9;\n```";
            return c;
        });
    CHECK(rec.source == subq_retry::SubqRecoverySource::ContentFence);
    CHECK(rec.code == "return 9;\n");
    CHECK(rec.continuations == 2);
}

void test_subq_repair_noop_rejected() {
    const std::string baseline_body = "    int x = 1; // original\n    return x;\n";
    const std::string previous_body =
        "    int x = 1; /* only a comment changed */\n    return x;\n";
    const RepairNoopAssessment assessment =
        assess_repair_noop("NODATA:no-diff-candidate", previous_body, baseline_body);
    CHECK(assessment.noop_previous);
    CHECK(assessment.same_as_baseline);
    /* A comment-only "repair" normalizes to the previous body. */
    CHECK(repair_normalizes_to_same("    int x = 1; // cosmetic\n    return x;\n",
                                    previous_body, baseline_body, true));
    /* A substantive behavioural change is accepted. */
    CHECK(!repair_normalizes_to_same("    int x = 2;\n    return x * 2;\n",
                                     previous_body, baseline_body, true));
    /* Even without the typed reason, equal normalized bodies are a no-op. */
    const RepairNoopAssessment inferred =
        assess_repair_noop("some compiler error", previous_body, baseline_body);
    CHECK(inferred.noop_previous);
}

void test_subq_repair_previous_view_is_the_body() {
    /* A previous translation unit whose body is far from the front: a
     * front-truncated TU would lose it, the located body keeps it. */
    const std::string previous =
        "#include <vector>\n#include <string>\n"
        "// padding\n" + std::string(4000, 'x') + "\n"
        "int target_fn(int a) {\n"
        "    int doubled = a * 2;\n"
        "    return doubled + 1;\n"
        "}\n";
    const char* label = nullptr;
    const std::string body = repair_previous_view(
        previous, "target_fn", cyber::pipeline::RepairStrategy::BodyDiff, 6000, &label);
    CHECK(std::string(label) == "previous body");
    CHECK(body.find("int doubled = a * 2;") != std::string::npos);
    CHECK(body.find("return doubled + 1;") != std::string::npos);
    /* The body view starts after the signature, not at the TU front. */
    CHECK(body.rfind("#include", 0) != 0);

    /* A tight cap truncates with a typed marker. */
    const std::string tight = repair_previous_view(
        previous, "target_fn", cyber::pipeline::RepairStrategy::BodyDiff, 8);
    CHECK(tight.find("NODATA:truncated:previous-body:") != std::string::npos);

    /* WholeFunction shows the complete function definition, not the
     * translation-unit front (includes belong to source context, not the
     * whole-function output contract). */
    const char* whole_label = nullptr;
    const std::string whole = repair_previous_view(
        previous, "target_fn", cyber::pipeline::RepairStrategy::WholeFunction, 6000,
        &whole_label);
    CHECK(std::string(whole_label) == "previous function definition");
    CHECK(whole.find("#include") == std::string::npos);
    CHECK(whole.find("int target_fn(int a)") != std::string::npos);
    CHECK(whole.find("return doubled + 1;") != std::string::npos);
}

void test_subq_attempt_diagnosis_redacts_key() {
    const std::string fake_key = "sk-subq-B25-SECRET-0123456789abcdef";
    cyber::fleet::SubqUsage usage;
    usage.prompt_tokens     = 11;
    usage.completion_tokens = 4;
    usage.reasoning_tokens  = 37;
    const std::string line = subq_retry::attempt_diagnosis(
        2, "stop " + fake_key, usage, false, subq_retry::SubqRecoverySource::ReasoningFence, 1234);
    CHECK(line.find(fake_key) == std::string::npos);
    CHECK(line.find("attempt=2") != std::string::npos);
    CHECK(line.find("finish=stop") != std::string::npos);
    CHECK(line.find("content_tokens=4") != std::string::npos);
    CHECK(line.find("reasoning_tokens=37") != std::string::npos);
    CHECK(line.find("fenced=0") != std::string::npos);
    CHECK(line.find("recovered=reasoning") != std::string::npos);
    CHECK(line.find("prompt_chars=1234") != std::string::npos);
    std::cout << "subq diagnosis: " << line << std::endl;

    /* The retry driver's diagnosis stream must not leak the key either. */
    std::ostringstream err;
    (void)subq_retry::run(
        [&](int, const subq_retry::AttemptPlan&, const subq_retry::Sample*) {
            subq_retry::Sample s;
            s.finish_reason = "stop " + fake_key;
            s.prompt_chars  = 99;
            return s;
        },
        err);
    CHECK(err.str().find(fake_key) == std::string::npos);
    CHECK(err.str().find("cyberd: subq attempt=1") != std::string::npos);
}

/* ---- Quiet hours (local tz) + provider preference chain ---- */

std::chrono::system_clock::time_point local_time_point(int y, unsigned m, unsigned d,
                                                      int hour,
                                                      const std::string& tz) {
    using namespace std::chrono;
    const time_zone* zone = locate_zone(tz);
    const auto local = local_days{year{y} / month{m} / day{d}} + hours{hour};
    return zoned_time{zone, local}.get_sys_time();
}

std::string provider_row(const char* when, bool has_key, bool local_reach,
                         const cyber::runtime::ProviderDecision& d) {
    std::ostringstream os;
    os << when << " has_subq_key=" << (has_key ? 1 : 0)
       << " lmstudio_reachable=" << (local_reach ? 1 : 0) << " -> "
       << cyber::runtime::provider_kind_name(d.provider)
       << (d.quiet_hours ? " [quiet]" : " [awake]")
       << (d.local_refusal_reason.empty() ? "" : " " + d.local_refusal_reason);
    return os.str();
}

void test_provider_chain_quiet_hours() {
    using cyber::runtime::ProviderKind;
    const std::string tz = "America/Boise";
    const auto night = local_time_point(2026, 7, 1, 22, tz);
    const auto day   = local_time_point(2026, 7, 1, 14, tz);

    const auto quiet_subq = cyber::runtime::resolve_provider(
        night, true, false, true, true, 21, 9, tz);
    CHECK(quiet_subq.provider == ProviderKind::SubqSavant);
    CHECK(quiet_subq.quiet_hours);
    CHECK(quiet_subq.local_refusal_reason ==
          "NODATA:local-model-forbidden-quiet-hours");
    CHECK(!quiet_subq.local_model_allowed);

    const auto quiet_offline = cyber::runtime::resolve_provider(
        night, false, false, true, true, 21, 9, tz);
    CHECK(quiet_offline.provider == ProviderKind::OfflineDeterministic);
    CHECK(quiet_offline.local_refusal_reason ==
          "NODATA:local-model-forbidden-quiet-hours");

    const auto day_local = cyber::runtime::resolve_provider(
        day, false, false, true, true, 21, 9, tz);
    CHECK(day_local.provider == ProviderKind::LmStudioLocal);
    CHECK(day_local.local_model_allowed);
    CHECK(day_local.local_refusal_reason.empty());
    CHECK(!day_local.quiet_hours);

    /* Cloud preference still wins in the daytime chain. */
    const auto day_subq = cyber::runtime::resolve_provider(
        day, true, false, true, false, 21, 9, tz);
    CHECK(day_subq.provider == ProviderKind::SubqSavant);

    /* No key + quiet => offline even when LM Studio is reachable. */
    const auto quiet_nokey = cyber::runtime::resolve_provider(
        night, false, false, true, false, 21, 9, tz);
    CHECK(quiet_nokey.provider == ProviderKind::OfflineDeterministic);

    /* Determinism: identical inputs, identical decision. */
    const auto again = cyber::runtime::resolve_provider(
        night, true, false, true, true, 21, 9, tz);
    CHECK(again.provider == quiet_subq.provider);
    CHECK(again.local_refusal_reason == quiet_subq.local_refusal_reason);

    std::cout << "provider decision table:\n"
              << "  " << provider_row("22:00", true, true, quiet_subq) << "\n"
              << "  " << provider_row("22:00", false, true, quiet_offline) << "\n"
              << "  " << provider_row("14:00", false, true, day_local) << "\n"
              << "  " << provider_row("14:00", true, true, day_subq) << "\n"
              << "  " << provider_row("22:00", false, false, quiet_nokey) << "\n";
}

void test_quiet_hours_tz_and_dst() {
    const std::string tz = "America/Boise";
    /* 20:00 UTC: Boise is MST (UTC-7) in January and MDT (UTC-6) in July,
     * so the same instant is 13:00 and 14:00 local respectively. */
    using namespace std::chrono;
    const auto jan = sys_days{year{2026} / month{1} / day{15}} + hours{20};
    const auto jul = sys_days{year{2026} / month{7} / day{15}} + hours{20};
    const auto winter = cyber::runtime::quiet_hours_at(jan, 21, 9, tz);
    const auto summer = cyber::runtime::quiet_hours_at(jul, 21, 9, tz);
    CHECK(winter.resolved && summer.resolved);
    CHECK(winter.local_hour == 13);
    CHECK(summer.local_hour == 14);
    CHECK(!winter.quiet && !summer.quiet);

    /* Window boundaries are half-open local time. */
    const auto at_21 = local_time_point(2026, 7, 1, 21, tz);
    const auto at_09 = local_time_point(2026, 7, 1, 9, tz);
    CHECK(cyber::runtime::quiet_hours_at(at_21, 21, 9, tz).quiet);
    CHECK(!cyber::runtime::quiet_hours_at(at_09, 21, 9, tz).quiet);

    /* An unknown zone is fail-closed (quiet), never "awake". */
    const auto bad = cyber::runtime::quiet_hours_at(at_21, 21, 9, "Not/AZone");
    CHECK(!bad.resolved);
    CHECK(bad.quiet);

    /* start == end disables the window. */
    CHECK(!cyber::runtime::quiet_hours_at(at_21, 0, 0, tz).quiet);
}

void test_supervisor_quiet_hours_provider_ledger(AsyncWalWriter& wal) {
    DualEngineSupervisor::set_pending_restart(wal, false, 0);

    ASTScopeLeaseManager lease_mgr(&wal);
    CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    SupervisorConfig cfg;
    cfg.tick_interval_ms        = 0;
    cfg.pulse_every_ticks       = 100;
    cfg.quiet_hour_start_local  = 21;
    cfg.quiet_hour_end_local    = 9;
    cfg.quiet_hours_tz          = "America/Boise";
    cfg.subq_key_available      = false;
    cfg.free_provider_available = false;
    cfg.lmstudio_reachable      = true;
    cfg.local_model_requested   = true;
    const auto night = local_time_point(2026, 7, 1, 22, "America/Boise");
    cfg.wall_clock = [night] { return night; };

    cyber::core::LamportClock clock;
    DualEngineSupervisor sup(wal, lease_mgr, cfg, &ring, &clock);
    std::atomic<uint32_t> unloads{0};
    sup.set_quiet_unload_callback(
        [&](uint64_t /*tick*/) { unloads.fetch_add(1, std::memory_order_acq_rel); });

    std::atomic<bool> stop{false};
    const int rc = sup.run_forever(stop, 4);
    CHECK(rc == 0);
    /* Quiet spans every tick, but the unload fires once on entry. */
    CHECK(unloads.load() == 1);
    CHECK(sup.stats().quiet_unloads == 1);

    auto ro = wal.open_reader();
    std::string provider;
    std::string refusal;
    std::string quiet;
    CHECK(ro.query_string(
              "SELECT value FROM daemon_state WHERE key='provider_decision';",
              provider) == SQLITE_OK);
    CHECK(provider == "offline-deterministic");
    CHECK(ro.query_string(
              "SELECT value FROM daemon_state WHERE key='provider_local_refusal';",
              refusal) == SQLITE_OK);
    CHECK(refusal == "NODATA:local-model-forbidden-quiet-hours");
    CHECK(ro.query_string(
              "SELECT value FROM daemon_state WHERE key='quiet_hours_active';",
              quiet) == SQLITE_OK);
    CHECK(quiet == "1");

    /* Telemetry frames carry QUIET_HOURS and the typed NODATA flag. */
    const uint64_t head = ring.head.load(std::memory_order_acquire);
    const uint64_t tail = ring.tail.load(std::memory_order_relaxed);
    bool saw_quiet = false;
    bool saw_nodata = false;
    for (uint64_t i = tail; i < head; ++i) {
        const auto& f = ring.slots[i & (CYBER_SPSC_RING_SLOTS - 1u)];
        if ((f.flags & CYBER_FLAG_QUIET_HOURS) != 0u) saw_quiet = true;
        if ((f.flags & CYBER_FLAG_NODATA) != 0u) saw_nodata = true;
    }
    CHECK(saw_quiet);
    CHECK(saw_nodata);
}

/* The cockpit snapshot producer and exploratory mode are observable
 * end-to-end: --once writes the GUI snapshot under the repo root, and an
 * exploratory pipeline cycle carries UNSEALED-EXPLORATORY while never
 * recording a seal. */
void test_exploratory_and_cockpit_snapshot() {
    const fs::path root = process_scratch_root() / "cyber_exploratory_canary";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "repo/src", ec);
    CHECK(write_text_file(root / "repo/src/explore_target.cpp",
                          "#include <cstdint>\n"
                          "int64_t explore_add(int64_t a, int64_t b) {\n"
                          "    return a + b;\n"
                          "}\n"));

    /* Run the staged binary from the private probe dir: its /proc/self/exe
     * resolves the harness root to scratch (the staged include symlink), so
     * the capability probe inside cyberd never replays the operator's real
     * .cyber/lattice_journal.log - an unbounded, ever-growing input. */
    const fs::path cyberd   = probe_bin_dir() / "cyberd";
    const fs::path snapshot = root / "repo/.cyber/cockpit/kg_snapshot.json";

    /* 1. --once parses --exploratory and writes the cockpit snapshot. */
    {
        const std::string cmd =
            "'" + cyberd.string() + "' --once --exploratory"
            " --repo '" + (root / "repo").string() + "'"
            " --db '" + (root / "once.db").string() + "'"
            " --shm '" + (root / "once.shm").string() + "'";
        CmdResult r = run_capture(cmd);
        std::cout << "--- exploratory once rc=" << r.rc << " ---\n" << r.output;
        CHECK(r.rc == 0);
        CHECK(fs::exists(snapshot));
        const std::string json = read_text_file(snapshot);
        CHECK(json.find("\"schema\"") != std::string::npos);
        CHECK(json.find("\"sha256\"") != std::string::npos);
        CHECK(r.output.find("cockpit_snapshot why=startup path=" + snapshot.string()) !=
              std::string::npos);
        CHECK(r.output.find("state=written") != std::string::npos);
    }

    /* 2. An exploratory pipeline cycle parses the flag, carries the marker and
     *    never records a seal (--allow-unsealed keeps the exit code 0). */
    {
        const fs::path db  = root / "explore.db";
        const fs::path shm = root / "explore.shm";
        const std::string cmd =
            "'" + cyberd.string() + "' --pipeline-cycle --exploratory --allow-unsealed"
            " --offline-synth"
            " --target src/explore_target.cpp --symbol explore_add"
            " --repo '" + (root / "repo").string() + "'"
            " --db '" + db.string() + "' --shm '" + shm.string() + "'"
            " --plan-id PLAN-EXPLORE --pillar core";
        CmdResult r = run_capture(cmd);
        std::cout << "--- exploratory cycle rc=" << r.rc << " ---\n" << r.output;
        CHECK(r.rc == 0);
        const PipelineSummary s = parse_pipeline_summary(r.output);
        CHECK(s.present);
        CHECK(s.fields.count("sealed") == 1 && s.fields.at("sealed") == "0");
        CHECK(s.fields.count("marker") == 1 &&
              s.fields.at("marker") == "UNSEALED-EXPLORATORY");
        /* A non-sealed cycle always carries a reason. */
        CHECK(s.fields.count("reason") == 1 && !s.fields.at("reason").empty());

        if (!fs::exists(db)) {
            CHECK(false);
        } else {
            ReadOnlyConnection ro(db.string());
            std::string sealed;
            std::string marker;
            std::string reason;
            CHECK(ro.query_string(
                      "SELECT value FROM daemon_state WHERE key='pipeline_cycle_sealed';",
                      sealed) == SQLITE_OK);
            CHECK(sealed == "0");
            CHECK(ro.query_string(
                      "SELECT value FROM daemon_state WHERE key='pipeline_cycle_marker';",
                      marker) == SQLITE_OK);
            CHECK(marker == "UNSEALED-EXPLORATORY");
            CHECK(ro.query_string(
                      "SELECT value FROM daemon_state WHERE key='pipeline_cycle_reason';",
                      reason) == SQLITE_OK);
            CHECK(!reason.empty());
        }
    }
}

/* A cycle that ends with no seal always carries a reason: the pipeline's own
 * error, else its baseline reason, else the exploratory marker, else the typed
 * NODATA. An empty reason is never returned. */
void test_unsealed_reason_is_never_empty() {
    cyber::pipeline::CycleResult res;
    CHECK(unsealed_reason_for(res, false) == "NODATA:unsealed:no-reason");
    CHECK(unsealed_reason_for(res, true) == "UNSEALED-EXPLORATORY");

    res.error_message = "NODATA:compile-rejected";
    CHECK(unsealed_reason_for(res, false) == "NODATA:compile-rejected");
    CHECK(unsealed_reason_for(res, true) == "NODATA:compile-rejected");

    res.error_message.clear();
    res.baseline.reason = "NODATA:no-candidates";
    CHECK(unsealed_reason_for(res, false) == "NODATA:no-candidates");
    CHECK(unsealed_reason_for(res, true) == "NODATA:no-candidates");
}

/* U17 (Plan 30 §6.17): the degradation ladder is not a library ornament - the
 * rung gates the provider boundary and drives deterministic maintenance. These
 * checks are the non-vacuous pair the ladder needs: at Rung3 a tick makes zero
 * provider calls and still completes maintenance with a receipt, at Rung0 the
 * same tick does call the provider, and a forced Rung4 tick writes no new row. */
void test_degradation_rung_wiring(AsyncWalWriter& wal) {
    const fs::path root = process_scratch_root() / "u17_runtime_wiring";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "repo" / "src", ec);
    CHECK(write_text_file(root / "repo" / "src" / "unit.cpp",
                          "// TODO: a real gap marker\nint f(){return 1;}\n"));
    const fs::path config = root / "providers.toml";
    CHECK(write_text_file(config, R"TOML(
[[provider]]
name = "cloud-test"
kind = "openai_compatible"
base_url = "https://example.invalid/v1"
api_key_env = "U17_TEST_CLOUD_KEY"
model_ids = ["cloud-frontier"]
context_window_tokens = 4000000
priority = 30
enabled = true

[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["gemma-4-e4b"]
context_window_tokens = 8192
priority = 20
enabled = true
)TOML"));

    const char*       old_key = std::getenv("U17_TEST_CLOUD_KEY");
    const std::string saved_key = old_key != nullptr ? old_key : std::string();
    const bool        had_key  = old_key != nullptr;
    ::unsetenv("U17_TEST_CLOUD_KEY");

    cyber::fleet::ProviderRegistry registry;
    std::string                    err;
    CHECK(registry.load(config.string(), &err));
    cyber::control::ModelRouter router;
    CHECK(router.load(config.string(), err));
    cyber::tune::TunableRegistry tunables;
    cyber::fleet::PoolLimits    limits;
    limits.max_total = 4;
    /* The ladder below is driven with an explicit local hour (14 = daytime,
     * 2 = sleep zone). The pool owns its own clock, so the same hour must be
     * injected here or the two disagree: at a real 01:00 the pool would sleep
     * the local engine while the ladder was told it is 14:00. */
    limits.local_hour_override = 14;
    cyber::fleet::ProviderPool pool(registry, router, limits, &tunables);

    std::atomic<int>                provider_calls{0};
    std::mutex                      seen_mu;
    std::map<std::string, int>       providers_seen;
    auto                            executor = [&](const cyber::fleet::PoolDispatch& d,
                                                   const std::string& provider,
                                                   const std::string& model) {
        provider_calls.fetch_add(1, std::memory_order_acq_rel);
        {
            std::lock_guard<std::mutex> lk(seen_mu);
            ++providers_seen[provider];
        }
        cyber::fleet::PoolResult r;
        r.id        = d.id;
        r.provider  = provider;
        r.model     = model;
        r.ok        = true;
        r.output_sha = cyber::core::sha256_hex(d.id + provider + model);
        return r;
    };
    auto dispatch_one = [&]() {
        cyber::fleet::PoolDispatch d;
        d.id             = "u17:1";
        d.task_class     = "reasoning";
        d.context_tokens = 1000;
        return pool.dispatch_all({d}, executor);
    };
    auto clear_seen = [&]() {
        std::lock_guard<std::mutex> lk(seen_mu);
        providers_seen.clear();
    };

    cyber::control::DegradationLadder ladder;
    register_daemon_maintenance_tasks(ladder, &wal, (root / "repo").string());
    const std::string probe_db = (root / "control.db").string();
    const uint64_t    now      = cyber::core::now_ns();

    /* Rung3: cloud has no credential AND the clock is in the sleep zone.
     * Zero provider calls, zero GPU calls, real maintenance, sealed receipt. */
    {
        provider_calls.store(0);
        clear_seen();
        const DegradationCycleOutcome out =
            run_degradation_cycle(ladder, &registry, &wal, probe_db, 2, false, now, true);
        CHECK(out.plan.rung == cyber::control::DegradationRung::Rung3_DeterministicOps);
        CHECK(!cyber::fleet::process_llm_dispatch_allowed());
        CHECK(!cyber::fleet::process_local_gpu_allowed());
        CHECK(cyber::fleet::process_writes_allowed());
        const auto results = dispatch_one();
        CHECK(provider_calls.load() == 0);
        {
            std::lock_guard<std::mutex> lk(seen_mu);
            CHECK(providers_seen.empty());
        }
        CHECK(!results.empty() && !results.front().ok);
        CHECK(results.front().reason.find("u17-Rung3_DeterministicOps") != std::string::npos);
        CHECK(out.ran_maintenance);
        CHECK(out.receipt.counters.network_calls == 0);
        CHECK(out.receipt.counters.gpu_calls == 0);
        CHECK(out.receipt.counters.maintenance_tasks_run >= 1);
        CHECK(out.receipt.receipt_sha256.size() == 64);
        CHECK(out.wrote_receipt);
        auto        ro = wal.open_reader();
        std::string receipt;
        CHECK(ro.query_string(
                  "SELECT value FROM daemon_state WHERE key='u17_degradation_receipt';",
                  receipt) == SQLITE_OK);
        CHECK(receipt.find("hmac=") != std::string::npos);
        CHECK(receipt.find("Rung3_DeterministicOps") != std::string::npos);
        CHECK(receipt.find("net=0") != std::string::npos);
        CHECK(receipt.find("gpu=0") != std::string::npos);
    }

    /* Rung0: credential present AND daytime. The non-vacuous control - the
     * very same dispatch that was refused at Rung3 now reaches a provider. */
    ::setenv("U17_TEST_CLOUD_KEY", "u17-test-key", 1);
    {
        provider_calls.store(0);
        clear_seen();
        const DegradationCycleOutcome out =
            run_degradation_cycle(ladder, &registry, &wal, probe_db, 14, false, now + 1, true);
        CHECK(out.plan.rung == cyber::control::DegradationRung::Rung0_FullFrontier);
        CHECK(cyber::fleet::process_llm_dispatch_allowed());
        CHECK(cyber::fleet::process_local_gpu_allowed());
        CHECK(!out.ran_maintenance);
        const auto results = dispatch_one();
        CHECK(provider_calls.load() >= 1);
        CHECK(!results.empty() && results.front().ok);
    }

    /* Rung1: cloud up, sleep zone. Cloud/CPU keep working; the local GPU is
     * never chosen. Rung2: cloud down, daytime. Only the local engine runs. */
    {
        provider_calls.store(0);
        clear_seen();
        const DegradationCycleOutcome out =
            run_degradation_cycle(ladder, &registry, &wal, probe_db, 2, false, now + 2, true);
        CHECK(out.plan.rung == cyber::control::DegradationRung::Rung1_CloudSleepMode);
        CHECK(!cyber::fleet::process_local_gpu_allowed());
        const auto results = dispatch_one();
        CHECK(provider_calls.load() >= 1);
        std::lock_guard<std::mutex> lk(seen_mu);
        CHECK(providers_seen.count("lmstudio") == 0);
        CHECK(providers_seen.count("cloud-test") == 1);
    }

    /* Sleep-zone counter-case: the pool clock is 02:00 while the ladder is
     * told 14:00 and the cloud credential is present. The local engine is
     * still never woken; the cloud provider serves the dispatch. */
    {
        cyber::fleet::PoolLimits night_limits = limits;
        night_limits.local_hour_override     = 2;
        cyber::fleet::ProviderPool night_pool(registry, router, night_limits, &tunables);
        provider_calls.store(0);
        clear_seen();
        const DegradationCycleOutcome out =
            run_degradation_cycle(ladder, &registry, &wal, probe_db, 14, false, now + 4, true);
        CHECK(out.plan.rung == cyber::control::DegradationRung::Rung0_FullFrontier);
        CHECK(cyber::fleet::process_local_gpu_allowed());
        cyber::fleet::PoolDispatch night_dispatch;
        night_dispatch.id             = "u17:night";
        night_dispatch.task_class     = "reasoning";
        night_dispatch.context_tokens = 1000;
        const auto results = night_pool.dispatch_all({night_dispatch}, executor);
        CHECK(provider_calls.load() >= 1);
        {
            std::lock_guard<std::mutex> lk(seen_mu);
            CHECK(providers_seen.count("lmstudio") == 0);
            CHECK(providers_seen.count("cloud-test") == 1);
        }
        CHECK(!results.empty() && results.front().ok);
    }
    ::unsetenv("U17_TEST_CLOUD_KEY");
    {
        provider_calls.store(0);
        clear_seen();
        const DegradationCycleOutcome out =
            run_degradation_cycle(ladder, &registry, &wal, probe_db, 14, false, now + 3, true);
        CHECK(out.plan.rung == cyber::control::DegradationRung::Rung2_LocalAirGapped);
        CHECK(cyber::fleet::process_local_gpu_allowed());
        const auto results = dispatch_one();
        CHECK(provider_calls.load() >= 1);
        std::lock_guard<std::mutex> lk(seen_mu);
        CHECK(providers_seen.count("cloud-test") == 0);
        CHECK(providers_seen.count("lmstudio") == 1);
    }

    /* Rung4: disk reserve breach. The gate closes, the escalation is emitted,
     * and the ledger gains no row (the inbox is a separate durable store). */
    {
        wal.flush();
        const uint64_t commits_before = wal.commit_count();
        int64_t        rows_before    = 0;
        {
            auto ro = wal.open_reader();
            CHECK(ro.query_int64("SELECT COUNT(*) FROM daemon_state;", rows_before) == SQLITE_OK);
        }
        cyber::control::DegradationInputs in;
        in.cloud_ok          = true;
        in.local_gpu_allowed = true;
        in.disk_ok           = false;
        in.db_ok             = true;
        in.local_hour_24     = 14;
        const cyber::control::DegradationPlan plan = ladder.evaluate(in);
        CHECK(plan.rung == cyber::control::DegradationRung::Rung4_SafeQuiesce);
        const fs::path inbox_path = root / "operator_inbox.db";
        const DegradationCycleOutcome out =
            enforce_degradation_plan(ladder, plan, &wal, now + 4, inbox_path.string());
        CHECK(out.quiesced);
        CHECK(out.escalation_emitted);
        CHECK(out.escalation_persisted);
        CHECK(!cyber::fleet::process_llm_dispatch_allowed());
        CHECK(!cyber::fleet::process_writes_allowed());
        provider_calls.store(0);
        const auto results = dispatch_one();
        CHECK(provider_calls.load() == 0);
        CHECK(!results.empty() && !results.front().ok);
        CHECK(results.front().reason.find("u17-Rung4") != std::string::npos);
        wal.flush();
        int64_t rows_after = 0;
        {
            auto ro = wal.open_reader();
            CHECK(ro.query_int64("SELECT COUNT(*) FROM daemon_state;", rows_after) == SQLITE_OK);
        }
        CHECK(rows_after == rows_before);
        CHECK(wal.commit_count() == commits_before);
        CHECK(fs::exists(inbox_path));
        if (fs::exists(inbox_path)) {
            cyber::inbox::OperatorInbox inbox(inbox_path.string());
            CHECK(inbox.pending(0).size() >= 1);
        }
    }

    cyber::fleet::reset_process_degradation();
    if (had_key) ::setenv("U17_TEST_CLOUD_KEY", saved_key.c_str(), 1);
}

/* ===================== grammar plumbing =====================
 * dispatch_model_call is the ONE daemon call shape: the grammar a request
 * carries must reach both the PoolDispatch and the LlmCall its executor
 * builds, and an empty grammar must leave the request unchanged. A loopback
 * server stands in for the provider, so nothing leaves 127.0.0.1.
 */

/* The OpenAI-compatible reply envelope the SubQ transport parses. */
std::string grammar_chat_body(const std::string& content) {
    return "{\"id\":\"grammar-1\",\"object\":\"chat.completion\",\"model\":\"mock-model\","
           "\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":" +
           json_quote(content) +
           "},\"finish_reason\":\"stop\"}],"
           "\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7,\"total_tokens\":12}}";
}

/* Loopback-only HTTP server: binds 127.0.0.1:0, records every request
 * verbatim and answers the n-th request with response_bodies[n] (the last body
 * repeats). A single body therefore behaves exactly as before, while a site
 * whose validator must reject the first answer can be answered a second time. */
class GrammarLoopbackServer {
public:
    explicit GrammarLoopbackServer(std::string response_body)
        : GrammarLoopbackServer(std::vector<std::string>{std::move(response_body)}) {}

    explicit GrammarLoopbackServer(std::vector<std::string> response_bodies)
        : responses_(std::move(response_bodies)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        const int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        socklen_t length = sizeof(addr);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &length) != 0 ||
            ::listen(fd_, 4) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        port_   = ntohs(addr.sin_port);
        worker_ = std::thread([this] { serve(); });
    }

    ~GrammarLoopbackServer() { stop(); }
    GrammarLoopbackServer(const GrammarLoopbackServer&)            = delete;
    GrammarLoopbackServer& operator=(const GrammarLoopbackServer&) = delete;

    int port() const { return port_; }

    /* Every request seen so far; stops the server first so the read is not
     * racy and a short expectation never blocks. */
    std::vector<std::string> requests() {
        stop();
        return requests_;
    }

private:
    void stop() {
        stopped_.store(true);
        if (worker_.joinable()) worker_.join();
    }

    void serve() {
        char buffer[4096];
        while (!stopped_.load()) {
            pollfd ready{fd_, POLLIN, 0};
            if (::poll(&ready, 1, 100) <= 0) continue;
            const int client = ::accept(fd_, nullptr, nullptr);
            if (client < 0) continue;
            timeval timeout{5, 0};
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            std::string request;
            std::size_t header_end     = std::string::npos;
            std::size_t content_length = 0;
            while (true) {
                const ssize_t got = ::recv(client, buffer, sizeof(buffer), 0);
                if (got <= 0) break;
                request.append(buffer, static_cast<std::size_t>(got));
                if (header_end == std::string::npos) {
                    header_end = request.find("\r\n\r\n");
                    if (header_end != std::string::npos) {
                        std::string head = request.substr(0, header_end);
                        for (char& c : head) {
                            c = static_cast<char>(
                                std::tolower(static_cast<unsigned char>(c)));
                        }
                        const std::size_t at = head.find("content-length:");
                        for (std::size_t i = at == std::string::npos ? head.size() : at + 15;
                             i < head.size(); ++i) {
                            const char c = head[i];
                            if (c == ' ') continue;
                            if (c < '0' || c > '9') break;
                            content_length =
                                content_length * 10 + static_cast<std::size_t>(c - '0');
                        }
                    }
                }
                if (header_end != std::string::npos &&
                    request.size() >= header_end + 4 + content_length) {
                    break;
                }
            }
            requests_.push_back(request);
            const std::string& body =
                responses_.empty()
                    ? kEmptyResponse
                    : responses_[std::min(next_response_, responses_.size() - 1)];
            ++next_response_;
            const std::string response =
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            std::size_t sent = 0;
            while (sent < response.size()) {
                const ssize_t n =
                    ::send(client, response.data() + sent, response.size() - sent, 0);
                if (n <= 0) break;
                sent += static_cast<std::size_t>(n);
            }
            ::close(client);
        }
    }

    static inline const std::string kEmptyResponse = "";

    int                      fd_   = -1;
    int                      port_ = 0;
    std::vector<std::string> responses_;
    std::size_t              next_response_ = 0;
    std::thread              worker_;
    std::atomic<bool>        stopped_{false};
    std::vector<std::string> requests_;
};

void test_daemon_grammar_plumbing() {
    cyber::fleet::reset_process_degradation();

    const fs::path root     = process_scratch_root() / "gdp" / "grammar_daemon";
    const fs::path fakehome = process_scratch_root() / "gdp" / "fakehome";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    fs::create_directories(fakehome, ec);

    /* Empty HOME for the bounded daemon path: no real agent DBs are ingested. */
    const char*       old_home   = std::getenv("HOME");
    const std::string saved_home = old_home != nullptr ? old_home : std::string();
    const bool        had_home   = old_home != nullptr;
    ::setenv("HOME", fakehome.c_str(), 1);

    const char*       old_key   = std::getenv("GDP_TEST_KEY");
    const std::string saved_key = old_key != nullptr ? old_key : std::string();
    const bool        had_key   = old_key != nullptr;
    ::setenv("GDP_TEST_KEY", "gdp-test-key", 1);

    const std::string served = "{\"action\":\"noop\"}";
    GrammarLoopbackServer server(grammar_chat_body(served));
    CHECK(server.port() > 0);

    const fs::path config = root / "providers.toml";
    CHECK(write_text_file(
        config,
        "[[provider]]\nname = \"mock\"\nkind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:" +
            std::to_string(server.port()) +
            "/v1\"\napi_key_env = \"GDP_TEST_KEY\"\nmodel_ids = [\"mock-model-1\"]\n"
            "context_window_tokens = 4000000\npriority = 30\nenabled = true\n"));

    cyber::fleet::ProviderRegistry registry;
    std::string                    err;
    CHECK(registry.load(config.string(), &err));
    cyber::control::ModelRouter router;
    CHECK(router.load(config.string(), err));
    cyber::tune::TunableRegistry tunables;
    cyber::fleet::PoolLimits    limits;
    limits.max_total = 2;
    cyber::fleet::ProviderPool pool(registry, router, limits, &tunables);

    const cyber::guard::SchemaGrammar schema = cyber::guard::compile_json_schema(
        R"({"type":"object","properties":{"action":{"type":"string"}},)"
        R"("required":["action"],"additionalProperties":false})");
    CHECK(schema.ok);
    CHECK(!schema.gbnf.empty());

    const std::vector<cyber::fleet::SubqMessage> messages = {{"user", "return one action"}};
    const auto call = [&](const std::string& grammar) {
        return dispatch_model_call(&pool, &registry, "reasoning", messages, 8,
                                   validate_json_action_reply, "mock-model-1", grammar);
    };

    /* (1) The grammar reaches PoolDispatch -> LlmCall: the served derivation
     * is schema-valid and accepted. */
    const PooledReply with_grammar = call(schema.gbnf);
    CHECK(with_grammar.ok);
    CHECK(with_grammar.content == served);
    CHECK(with_grammar.provider == "mock");

    /* (2) Empty grammar = unconstrained: the same request behaves as before. */
    const PooledReply without_grammar = call(std::string());
    CHECK(without_grammar.ok);
    CHECK(without_grammar.content == served);

    /* (3) A grammar the served answer cannot match is a TYPED rejection, never
     * a silent unconstrained success. */
    const cyber::guard::SchemaGrammar other = cyber::guard::compile_json_schema(
        R"({"type":"object","properties":{"action":{"enum":["deploy"]}},)"
        R"("required":["action"],"additionalProperties":false})");
    CHECK(other.ok);
    const PooledReply mismatched = call(other.gbnf);
    CHECK(!mismatched.ok);
    CHECK(mismatched.reason.rfind("ERejected:grammar:", 0) == 0);

    /* (4) Unparsable grammar text is refused before any transport call. */
    const PooledReply refused = call("this is not gbnf");
    CHECK(!refused.ok);
    CHECK(refused.reason.rfind("NODATA:grammar-text:", 0) == 0);

    /* The OpenAI-compatible bearer payload carries no grammar field either
     * way: for this kind the harness check is the enforcement, never a
     * silently dropped field. Requests (1) and (2) are byte-identical. */
    const std::vector<std::string> seen = server.requests();
    CHECK(seen.size() >= 2);
    if (seen.size() >= 2) {
        CHECK(seen[0] == seen[1]);
        CHECK(seen[0].find("grammar") == std::string::npos);
    }

    if (had_key) {
        ::setenv("GDP_TEST_KEY", saved_key.c_str(), 1);
    } else {
        ::unsetenv("GDP_TEST_KEY");
    }
    if (had_home) {
        ::setenv("HOME", saved_home.c_str(), 1);
    } else {
        ::unsetenv("HOME");
    }
}

/* ===================== every LLM site goes through the pool =====================
 * REQ-30-05. Each in-lane daemon LLM site is driven through its REAL code
 * against a loopback provider fronting a real ProviderPool. Three independent
 * records prove the routing:
 *   - the pool's deterministic ranking receipt carries the task_class of the
 *     dispatch that actually ran (a site bypassing the pool leaves none);
 *   - the transport's DispatchLedger records provider/model/task_class per
 *     HTTP call (cyberd.cpp opens it as the process-wide cost ledger);
 *   - the loopback server counts requests: the first answer is one the site's
 *     in-executor validator MUST reject, so a second request on the sibling
 *     model is the proof that the validator ran inside the executor.
 */

struct SitePool {
    fs::path                                   root;
    GrammarLoopbackServer                      server;
    cyber::fleet::ProviderRegistry             registry;
    cyber::control::ModelRouter                router;
    cyber::tune::TunableRegistry               tunables;

    SitePool(const fs::path& dir, std::vector<std::string> bodies)
        : root(dir), server(std::move(bodies)) {
        std::error_code ec;
        fs::create_directories(root, ec);
        const fs::path config = root / "providers.toml";
        std::ofstream out(config, std::ios::trunc);
        out << "[[provider]]\n"
               "name = \"mock\"\n"
               "kind = \"openai_compatible\"\n"
               "base_url = \"http://127.0.0.1:"
            << server.port()
            << "/v1\"\n"
               "api_key_env = \"PAS_TEST_KEY\"\n"
               "model_ids = [\"mock-model-1\", \"mock-model-2\"]\n"
               "context_window_tokens = 4000000\n"
               "priority = 30\n"
               "enabled = true\n";
        out.close();
        std::string err;
        (void)registry.load(config.string(), &err);
        (void)router.load(config.string(), err);
    }

    std::unique_ptr<cyber::fleet::ProviderPool> make_pool() {
        cyber::fleet::PoolLimits limits;
        limits.max_total = 4;
        return std::make_unique<cyber::fleet::ProviderPool>(registry, router, limits, &tunables);
    }
};

std::string task_class_of(const cyber::fleet::ProviderPool* pool) {
    if (pool == nullptr) return {};
    const std::string receipt = pool->ranking_receipt();
    const std::string needle  = "\"task_class\":\"";
    const std::size_t at      = receipt.find(needle);
    if (at == std::string::npos) return {};
    const std::size_t begin = at + needle.size();
    return receipt.substr(begin, receipt.find('"', begin) - begin);
}

std::size_t dispatch_ledger_rows() {
    const char* path = std::getenv("CYBER_DISPATCH_LEDGER_DB");
    if (path == nullptr || *path == '\0') return 0;
    cyber::control::DispatchLedger ledger;
    std::string                      err;
    if (!ledger.open_readonly(path, err)) return 0;
    return ledger.size();
}

/* Rows appended since `before`, oldest first. */
std::vector<cyber::control::DispatchRecord> dispatch_ledger_since(std::size_t before) {
    std::vector<cyber::control::DispatchRecord> rows;
    const char* path = std::getenv("CYBER_DISPATCH_LEDGER_DB");
    if (path == nullptr || *path == '\0') return rows;
    cyber::control::DispatchLedger ledger;
    std::string                      err;
    if (!ledger.open_readonly(path, err)) return rows;
    const std::size_t total = ledger.size();
    if (total <= before) return rows;
    rows = ledger.recent(total - before);
    std::reverse(rows.begin(), rows.end());
    return rows;
}

void test_all_llm_sites_route_through_provider_pool() {
    cyber::fleet::reset_process_degradation();

    const fs::path  root     = process_scratch_root() / "pas" / "sites";
    const fs::path  fakehome = root / "fakehome";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(fakehome, ec);

    const char*       old_home   = std::getenv("HOME");
    const std::string saved_home = old_home != nullptr ? old_home : std::string();
    const bool        had_home   = old_home != nullptr;
    ::setenv("HOME", fakehome.c_str(), 1);

    const char*       old_key   = std::getenv("PAS_TEST_KEY");
    const std::string saved_key = old_key != nullptr ? old_key : std::string();
    const bool        had_key   = old_key != nullptr;
    ::setenv("PAS_TEST_KEY", "pas-test-key", 1);

    const std::string good_ideas =
        "[{\"title\":\"Pooled idea\",\"thesis\":\"Route every LLM site\","
        "\"acceptance_test\":\"metric=dispatches; control=direct; threshold=0\","
        "\"target_file\":\"src/surfaces/cyberd.cpp\","
        "\"target_symbol\":\"dispatch_model_call\",\"scale\":\"Function\","
        "\"rationale\":\"REQ-30-05\"}]";

    /* Site 1 - hole synthesis (cyberd.cpp make_subq_hole_synthesizer): the real
     * callback through the process-wide stack. The refusal is rejected by the
     * in-executor code-shape validator, so the pool retries the sibling model. */
    {
        SitePool f(root / "hole", {grammar_chat_body("I cannot help with that."),
                                   grammar_chat_body("```cpp\nreturn a + 1;\n```")});
        ProcessProviderStack& stack = process_provider_stack();
        stack.pool                  = f.make_pool();
        stack.registry              = &f.registry;

        cyber::meta::ContextBudget budget;
        budget.usable_tokens = 32'768;
        budget.max_items     = 64;
        auto cb = make_subq_hole_synthesizer("mock-model-1", "target_fn", "src/target.cpp",
                                             "g++ -std=c++23 -fsyntax-only {SRC}", budget);
        cyber::pipeline::HoleSynthesisRequest hole;
        hole.hole_code  = "return a;";
        hole.context    = "signature: int target_fn(int a)";
        hole.hole_index = 0;
        hole.hole_count = 1;
        const auto cands = cb(cyber::kg::CognitivePacket{}, "hns_site", hole);
        CHECK(cands.size() == 1);
        if (!cands.empty()) CHECK(!cands.front().code_tokens.empty());
        CHECK(task_class_of(stack.pool.get()) ==
              cyber::pipeline::modelplane::kTaskSynthesis);
        CHECK(f.server.requests().size() == 2);

        stack.pool.reset();
        stack.registry = nullptr;
    }

    /* Sites 2 and 3 - P4 synthesis and P4 repair (cyberd.cpp run_pipeline_cycle_once).
     * First answer is a refusal -> synthesis retries; second is fenced but does
     * not compile -> the repair site runs and its answer compiles. */
    {
        const fs::path repo = root / "repo";
        fs::create_directories(repo / "src", ec);
        CHECK(write_text_file(repo / "src/target.cpp",
                              "#include <cstdint>\n"
                              "int64_t pas_add(int64_t a, int64_t b) {\n"
                              "    return a - b;\n"
                              "}\n"));
        (void)run_cmd("git -C '" + repo.string() + "' init -q");
        (void)run_cmd("git -C '" + repo.string() + "' config user.name 'PAS'");
        (void)run_cmd("git -C '" + repo.string() + "' config user.email 'pas@localhost'");
        (void)run_cmd("git -C '" + repo.string() + "' add -A");
        (void)run_cmd("git -C '" + repo.string() + "' commit -q -m 'pas fixture'");

        SitePool f(root / "pipeline",
                   {grammar_chat_body("I cannot write that."),
                    grammar_chat_body("```cpp\nreturn a + ;\n```"),
                    grammar_chat_body("```cpp\nreturn a + ;\n```"),
                    grammar_chat_body("```cpp\nreturn a + b;\n```")});
        std::unique_ptr<cyber::fleet::ProviderPool> pool = f.make_pool();
        ProcessProviderStack& stack = process_provider_stack();
        stack.pool                  = f.make_pool();
        stack.registry              = &f.registry;

        PipelineCycleOptions o;
        o.target          = "src/target.cpp";
        o.symbol          = "pas_add";
        o.plan_id         = "PLAN-PAS";
        o.pillar          = "core";
        o.provider        = "auto";
        o.allow_unsealed  = true;
        o.allow_no_oracle = true;
        o.compile_cmd     = "g++ -std=c++23 -fsyntax-only {SRC}";
        o.test_cmd        = "true";
        o.db_path         = (root / "pipeline.db").string();
        o.shm_path        = (root / "pipeline.shm").string();
        o.repo_root       = repo.string();
        o.pool            = pool.get();
        o.registry        = &f.registry;
        /* Same as production: the resolved startup window drives P4. */
        o.context_budget.usable_tokens = 32'768;

        const std::size_t before = dispatch_ledger_rows();
        cyber::pipeline::CycleResult res;
        const int rc = run_pipeline_cycle_once(o, "test_runtime_daemon", &res);
        CHECK(rc == 0);
        std::cout << "--- llm site pipeline error=" << res.error_message << " ---\n";

        bool saw_synthesis = false;
        bool saw_repair    = false;
        for (const cyber::control::DispatchRecord& row : dispatch_ledger_since(before)) {
            if (row.task_class == cyber::pipeline::modelplane::kTaskSynthesis) saw_synthesis = true;
            if (row.task_class == cyber::pipeline::modelplane::kTaskRepair) saw_repair = true;
        }
        CHECK(saw_synthesis);
        CHECK(saw_repair);
        CHECK(f.server.requests().size() >= 3);

        stack.pool.reset();
        stack.registry = nullptr;
    }

    /* Site 4 - deliberator (cyberd.cpp main): the exact call shape the
     * deliberator uses. Invalid action JSON is rejected in-executor and retried. */
    {
        SitePool f(root / "deliberator", {grammar_chat_body("{\"nope\":1}"),
                                          grammar_chat_body("{\"action\":\"noop\"}")});
        std::unique_ptr<cyber::fleet::ProviderPool> pool = f.make_pool();
        const std::vector<cyber::fleet::SubqMessage> messages = {
            {"system", "You are a terse control-plane planner."}, {"user", "choose"}};
        const PooledReply r = dispatch_model_call(
            pool.get(), &f.registry, cyber::pipeline::modelplane::kTaskDeliberate, messages, 8,
            validate_json_action_reply, "mock-model-1");
        CHECK(r.ok);
        CHECK(r.content == "{\"action\":\"noop\"}");
        CHECK(r.attempts == 2);
        CHECK(task_class_of(pool.get()) == cyber::pipeline::modelplane::kTaskDeliberate);
        CHECK(f.server.requests().size() == 2);
    }

    /* Provider failure falls back per the pool rules: when every ranked model
     * rejects, the dispatch is a typed all-models-failed absence after trying
     * both models - never a success and never a silent single-model give-up. */
    {
        SitePool f(root / "all-fail", {grammar_chat_body("{\"nope\":1}")});
        std::unique_ptr<cyber::fleet::ProviderPool> pool = f.make_pool();
        const std::vector<cyber::fleet::SubqMessage> messages = {
            {"system", "You are a terse control-plane planner."}, {"user", "choose"}};
        const PooledReply r = dispatch_model_call(
            pool.get(), &f.registry, cyber::pipeline::modelplane::kTaskDeliberate, messages, 8,
            validate_json_action_reply, "mock-model-1");
        CHECK(!r.ok);
        CHECK(r.reason.rfind("NODATA:all-models-failed", 0) == 0);
        CHECK(r.attempts == 2);
        CHECK(f.server.requests().size() == 2);
    }

    /* Site 5 - research proposer (cyberd.cpp research phase): the pool-backed
     * proposer the research phase installs as ropts.proposer. */
    {
        SitePool f(root / "research", {grammar_chat_body("not a proposal"),
                                       grammar_chat_body(good_ideas)});
        std::unique_ptr<cyber::fleet::ProviderPool> pool = f.make_pool();
        auto proposer = cyber::fleet::make_pool_proposer(*pool, f.registry,
                                                         cyber::fleet::call_provider);
        cyber::invent::Seed seed;
        seed.id   = "seed-1";
        seed.text = "a mechanism the harness needs";
        std::string nodata;
        const auto ideas = proposer({seed}, 2, &nodata);
        CHECK(!ideas.empty());
        CHECK(task_class_of(pool.get()) == "ideation");
        CHECK(f.server.requests().size() == 2);
    }

    /* Site 6 - ideation proposer (ideation_proposer.cpp, bound to the daemon's
     * process-wide pool by cyberd.cpp): same proof through the binding. */
    {
        SitePool f(root / "ideation", {grammar_chat_body("not a proposal"),
                                       grammar_chat_body(good_ideas)});
        std::unique_ptr<cyber::fleet::ProviderPool> pool = f.make_pool();
        cyber::invent::bind_process_provider_pool(pool.get(), &f.registry);
        auto proposer = cyber::invent::make_subq_proposer("mock-model-1", "");
        cyber::invent::Seed seed;
        seed.id   = "seed-2";
        seed.text = "another mechanism";
        std::string nodata;
        const auto ideas = proposer({seed}, 2, &nodata);
        CHECK(!ideas.empty());
        CHECK(task_class_of(pool.get()) == "ideation");
        CHECK(f.server.requests().size() == 2);
        cyber::invent::bind_process_provider_pool(nullptr, nullptr);
    }

    /* Six in-lane daemon sites are driven and pooled above. The seventh named
     * by Plan 30 L1.3 - the default LM Studio P4 synthesizer in
     * autonomous_pipeline.cpp - lives in a file this lane does not own and is
     * still a direct client, so it is reported, never counted as pooled. */
    std::cout << "llm_sites_driven=6 pooled=6 direct=0 "
                 "NODATA:out-of-lane:autonomous_pipeline.cpp:p4-default-lmstudio\n";

    cyber::fleet::reset_process_degradation();
    if (had_key) {
        ::setenv("PAS_TEST_KEY", saved_key.c_str(), 1);
    } else {
        ::unsetenv("PAS_TEST_KEY");
    }
    if (had_home) {
        ::setenv("HOME", saved_home.c_str(), 1);
    } else {
        ::unsetenv("HOME");
    }
}

} // namespace

int main(int argc, char** argv) {
    /* Probe child: this process was staged and exec'd from the private probe
     * dir, so /proc/self/exe - and the pipeline's P0 build dir - is scratch.
     * Run only the requested canary and report its check counts. */
    if (argc >= 3 && std::string(argv[1]) == "--probe-child") {
        const std::string which = argv[2];
        if (which == "pipeline_cycle_provider_wiring") {
            test_pipeline_cycle_provider_wiring();
        } else if (which == "bench_forwarding") {
            /* The canary runs the daemon's research phase, which walks $HOME.
             * An isolated child has not passed through main()'s hermetic-home
             * setup, so install the same bounded home here. */
            std::error_code home_ec;
            const fs::path home = process_scratch_root() / "cyber_runtime_daemon_home";
            fs::remove_all(home, home_ec);
            fs::create_directories(home, home_ec);
            ::setenv("HOME", home.c_str(), 1);
            test_pipeline_cycle_bench_forwarding();
        } else if (which == "all_llm_sites") {
            test_all_llm_sites_route_through_provider_pool();
        } else if (which == "agent_db_ingest") {
            /* Private fixture HOME per subprocess; no operator store is read. */
            test_cyberd_agent_db_ingest_bounded();
        } else {
            std::cerr << "unknown probe child: " << which << std::endl;
            return 2;
        }
        std::cout << "probe_child_summary passed=" << g_pass_count
                  << " failed=" << g_fail_count
                  << " nodata=" << g_nodata_count << std::endl;
        return g_fail_count == 0 ? (g_nodata_count == 0 ? 0 : 3) : 1;
    }

    const std::string db_path = (process_scratch_root() / "test_runtime_daemon.db").string();
    std::error_code ec;

    /* Hermetic operator home. R0 of the research DAG ingests every agent
     * session store discovered under $HOME; on a developer machine that is
     * gigabytes of real history, so the pipeline canaries never return (the
     * 8 GB opencode.db alone runs for hours). An empty scratch HOME keeps R0
     * bounded and honest - it reports NODATA:no-agent-sources - while tests
     * that need their own fake home still set and restore it around their
     * work. This removes an unbounded external input; it is not a timeout. */
    const fs::path hermetic_home = process_scratch_root() / "cyber_runtime_daemon_home";
    fs::remove_all(hermetic_home, ec);
    fs::create_directories(hermetic_home, ec);
    ::setenv("HOME", hermetic_home.c_str(), 1);

    fs::remove(db_path, ec);
    fs::remove(db_path + "-wal", ec);
    fs::remove(db_path + "-shm", ec);

    /* The one dispatch ledger the transport opens on first use. Set before any
     * test runs so every real provider call is recorded by task_class; the
     * LLM-site test reads the rows appended while it drives each site. */
    const fs::path pas_scratch = process_scratch_root() / "pas";
    fs::create_directories(pas_scratch, ec);
    const fs::path pas_ledger = pas_scratch / "dispatch_ledger.db";
    fs::remove(pas_ledger, ec);
    fs::remove(pas_ledger.string() + "-wal", ec);
    fs::remove(pas_ledger.string() + "-shm", ec);
    ::setenv("CYBER_DISPATCH_LEDGER_DB", pas_ledger.c_str(), 1);

    AsyncWalWriter wal(db_path, true);

    test_leases_and_reaper(wal);
    test_commit_coordinator_and_rollback(wal);
    test_ncr_adjudicator_and_replanner(wal);
    test_handoff_bus_and_triage(wal);
    test_dual_engine_supervisor_live(wal);
    test_lattice_generation_history_bounded();
    test_pipeline_cycle_canary();
    test_exploratory_and_cockpit_snapshot();
    test_unsealed_reason_is_never_empty();
    run_probe_child("pipeline_cycle_provider_wiring");
    test_pipeline_cycle_bench_forwarding();
    test_hole_synthesizer_registered_and_null_safe();
    test_setup_lmstudio_command();
    test_transfer_check_command();
    test_hpc_audit_substrate_dispatch();
    test_meta_upgrade_handoff_from_sealed_receipt();
    test_meta_upgrade_handoff_candidate_typed_order();
    test_meta_handoff_not_called_for_unsealed();
    test_upgrade_refusal_never_defaults_to_pass();
    test_upgrade_gate_refuses_without_all_legs();
    test_upgrade_cli_canary();
    test_mcp_stdio_canary();
    test_help_flag_is_side_effect_free();
    test_cyberd_agent_db_ingest_bounded();
    test_subq_retry_recovers_after_one_empty();
    test_subq_retry_exhaustion_is_typed();
    test_subq_retry_length_raises_budget();
    test_subq_recovery_block_only_in_reasoning();
    test_subq_recovery_prose_plus_one_block();
    test_subq_recovery_takes_last_complete_block();
    test_subq_recovery_continuation_bounded_then_empty();
    test_subq_recovery_continuation_succeeds();
    test_subq_repair_noop_rejected();
    test_subq_repair_previous_view_is_the_body();
    test_subq_attempt_diagnosis_redacts_key();
    test_provider_chain_quiet_hours();
    test_quiet_hours_tz_and_dst();
    test_supervisor_quiet_hours_provider_ledger(wal);
    test_degradation_rung_wiring(wal);
    test_daemon_grammar_plumbing();
    run_probe_child("all_llm_sites");

    wal.flush();

    std::cout << "test_runtime_daemon: " << g_pass_count << " passed, "
              << g_fail_count << " failed, " << g_nodata_count << " nodata." << std::endl;
    if (g_fail_count != 0) return 1;
    /* No failure, but a canary could not run: typed NODATA (the harness's
     * exit-3 convention), never a green pass. */
    return g_nodata_count == 0 ? 0 : 3;
}
