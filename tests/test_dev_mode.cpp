#include "cyber/dev_mode.hpp"

#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/independent_verify.hpp"
#include "cyber/shell_spawn.hpp"
#include "cyber/upgrade.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <mutex>
#include <optional>
#include <signal.h>
#include <string>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <sqlite3.h>

using namespace cyber::dev;
namespace fs = std::filesystem;
namespace up = cyber::upgrade;
namespace met = cyber::metrology;

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_text(const std::string& path, const std::string& data) {
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

std::string sha_of(const std::string& data) { return cyber::core::sha256_hex(data); }

/* A throwaway tree plus a scriptable fake runner. The artifact starts as
 * "old-binary"; a successful build writes "new-binary" to the candidate. */
struct Fixture {
    std::string root, src, build, live, backup, artifact, candidate, source_file;
    ArtifactSpec spec;
    std::string next_build_content = "new-binary";
    int build_calls = 0;
    int verify_calls = 0;
    int launch_calls = 0;
    int build_rc = 0;
    int verify_rc = 0;
    int launch_rc = 0;
    uint64_t build_elapsed = 5;
    uint64_t verify_elapsed = 3;
    uint64_t launch_elapsed = 2;
    bool build_writes_candidate = true;

    Fixture() {
        char tmpl[] = "/tmp/opencode/devmode_test_XXXXXX";
        char* made = ::mkdtemp(tmpl);
        root = made ? made : "/tmp/opencode/devmode_test_fallback";
        src = root + "/src";
        build = root + "/build";
        live = root + "/live";
        backup = root + "/backup";
        fs::create_directories(src);
        fs::create_directories(build);
        fs::create_directories(live);
        artifact = live + "/cyberd";
        candidate = build + "/cyberd";
        source_file = src + "/a.cpp";
        write_text(source_file, "int a;\n");
        write_text(artifact, "old-binary");

        spec.source_root = src;
        spec.build_dir = build;
        spec.artifact_path = artifact;
        spec.backup_dir = backup;
        spec.watch_globs = {"**/*.cpp", "**/*.hpp"};
        spec.build_cmd = "build";
        spec.verify_cmd = "verify";
        spec.launch_cmd = "launch";
    }

    ~Fixture() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }

    Runner runner() {
        return [this](const std::string& cmd, const std::string&) -> CommandResult {
            if (cmd == "build") {
                ++build_calls;
                if (build_rc == 0 && build_writes_candidate) {
                    write_text(candidate, next_build_content);
                }
                return {build_rc, "build output", build_elapsed};
            }
            if (cmd == "verify") {
                ++verify_calls;
                return {verify_rc, "verify output", verify_elapsed};
            }
            if (cmd == "launch") {
                ++launch_calls;
                return {launch_rc, "launch output", launch_elapsed};
            }
            return {-1, "unknown command", 0};
        };
    }
};

/* Establish a successful baseline cycle (debounce tick + acting tick). */
DevCycleResult baseline(DevMode& dm) {
    dm.tick();
    return dm.tick();
}

bool test_no_change_after_good_cycle() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    const DevCycleResult first = baseline(dm);
    CHECK(first.state == DevCycleResult::State::Relaunched, "baseline relaunches");
    const DevCycleResult again = dm.tick();
    CHECK(again.state == DevCycleResult::State::NoChange, "unchanged sources are NoChange");
    CHECK(again.reason == "no-change", "typed no-change reason");
    CHECK(f.build_calls == 1, "no rebuild without a change");
    return true;
}

bool test_debounce_then_build() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    const DevCycleResult pending = dm.tick();
    CHECK(pending.state == DevCycleResult::State::NoChange, "first sighting debounces");
    CHECK(pending.reason == "debounce:pending", "typed debounce reason");
    CHECK(f.build_calls == 0, "no build during debounce");
    const DevCycleResult acted = dm.tick();
    CHECK(acted.state == DevCycleResult::State::Relaunched, "stable digest acts");
    CHECK(f.build_calls == 1, "exactly one build");
    return true;
}

bool test_success_swaps_and_relaunches() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    dm.tick();
    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::Relaunched, "terminal state is Relaunched");
    CHECK(r.old_sha == sha_of("old-binary"), "old sha is the live artifact");
    CHECK(r.new_sha == sha_of("new-binary"), "new sha is the swapped artifact");
    CHECK(read_text(f.artifact) == "new-binary", "artifact holds the new bytes");
    CHECK(f.verify_calls == 1, "verify ran once");
    CHECK(f.launch_calls == 1, "launch ran once");
    CHECK(r.reason.find("swap-ok") != std::string::npos, "reason records the swap stage");
    CHECK(r.elapsed_ms == f.build_elapsed + f.verify_elapsed + f.launch_elapsed,
          "elapsed is the measured command time");
    return true;
}

bool test_verify_failure_does_not_swap() {
    Fixture f;
    f.verify_rc = 1;
    DevMode dm(f.spec, f.runner());
    dm.tick();
    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::Failed, "verify failure is Failed");
    CHECK(r.reason.find("verify-failed") != std::string::npos, "reason names the verify stage");
    CHECK(read_text(f.artifact) == "old-binary", "artifact is untouched");
    CHECK(sha_of(read_text(f.artifact)) == sha_of("old-binary"), "artifact byte-identical");
    CHECK(f.launch_calls == 0, "no relaunch after a failed verify");
    return true;
}

bool test_launch_failure_rolls_back() {
    Fixture f;
    f.launch_rc = 1;
    DevMode dm(f.spec, f.runner());
    dm.tick();
    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::RolledBack, "launch failure rolls back");
    CHECK(r.old_sha == sha_of("old-binary"), "old sha was the live artifact");
    CHECK(r.new_sha == sha_of("old-binary"), "reported sha is the restored sha");
    CHECK(read_text(f.artifact) == "old-binary", "artifact is byte-identically restored");
    CHECK(sha_of(read_text(f.artifact)) == r.new_sha, "restored sha matches the report");
    return true;
}

bool test_two_changes_coalesce() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    baseline(dm);
    CHECK(f.build_calls == 1, "baseline build");

    write_text(f.source_file, "int a = 1;\n");
    CHECK(dm.tick().reason == "debounce:pending", "first edit waits");
    write_text(f.source_file, "int a = 2;\n");
    CHECK(dm.tick().reason == "debounce:pending", "second edit re-arms the debounce");
    CHECK(f.build_calls == 1, "still no build while coalescing");

    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::Relaunched, "coalesced change builds once");
    CHECK(f.build_calls == 2, "exactly one build for both edits");
    return true;
}

bool test_failed_cycle_does_not_retry_same_digest() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    baseline(dm);

    f.verify_rc = 1;
    write_text(f.source_file, "int a = 1;\n");
    dm.tick();
    const DevCycleResult failed = dm.tick();
    CHECK(failed.state == DevCycleResult::State::Failed, "cycle failed");
    const int builds = f.build_calls;

    const DevCycleResult suppressed = dm.tick();
    CHECK(suppressed.state == DevCycleResult::State::NoChange, "same digest is suppressed");
    CHECK(suppressed.reason.find("retry-suppressed") != std::string::npos, "typed suppression");
    CHECK(f.build_calls == builds, "no rebuild loop on the same digest");

    const DevCycleResult forced = dm.tick(true);
    CHECK(forced.state == DevCycleResult::State::Failed, "force retries the same digest");
    CHECK(f.build_calls == builds + 1, "force ran exactly one more build");
    return true;
}

bool test_timeout_is_typed() {
    Fixture f;
    f.spec.build_timeout_ms = 10;
    f.build_elapsed = 1000;
    DevMode dm(f.spec, f.runner());
    dm.tick();
    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::NoData, "timeout is NoData");
    CHECK(r.reason.find("NODATA:timeout:build") != std::string::npos, "typed timeout reason");
    CHECK(read_text(f.artifact) == "old-binary", "no swap on timeout");
    return true;
}

bool test_timeout_exit_124_is_typed() {
    Fixture f;
    f.build_rc = 124;
    DevMode dm(f.spec, f.runner());
    dm.tick();
    const DevCycleResult r = dm.tick();
    CHECK(r.state == DevCycleResult::State::NoData, "exit 124 is NoData");
    CHECK(r.reason.find("NODATA:timeout:build") != std::string::npos, "typed timeout reason");
    return true;
}

bool test_pause_resume() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    baseline(dm);

    dm.pause();
    CHECK(dm.paused(), "paused after pause()");
    write_text(f.source_file, "int a = 1;\n");
    const DevCycleResult paused = dm.tick();
    CHECK(paused.state == DevCycleResult::State::NoChange, "paused tick is NoChange");
    CHECK(paused.reason == "paused", "typed paused reason");
    CHECK(f.build_calls == 1, "no build while paused");
    CHECK(dm.ledger().find("\"cycle\":2") == std::string::npos, "paused tick is not a cycle");

    dm.resume();
    CHECK(!dm.paused(), "resumed after resume()");
    CHECK(dm.tick().reason == "debounce:pending", "change is still pending after resume");
    CHECK(dm.tick().state == DevCycleResult::State::Relaunched, "resumed cycle completes");
    return true;
}

bool test_scan_sorted_and_excludes_build() {
    Fixture f;
    write_text(f.src + "/z.cpp", "z");
    write_text(f.src + "/sub/m.hpp", "m");

    /* Put the build, backup and live artifact under the source root: they must
     * still be excluded from the digest. */
    ArtifactSpec nested = f.spec;
    nested.build_dir = f.src + "/build";
    nested.backup_dir = f.src + "/backup";
    nested.artifact_path = f.src + "/live/cyberd";
    write_text(nested.build_dir + "/ignored.cpp", "should not be scanned");
    write_text(nested.backup_dir + "/lkg.cpp", "should not be scanned either");
    write_text(nested.artifact_path, "binary");
    write_text(nested.artifact_path + ".cpp", "still under live/, not excluded by prefix");

    const std::vector<Change> changes = scan(nested);
    CHECK(changes.size() == 4, "only watched sources outside build/backup are scanned");
    for (std::size_t i = 1; i < changes.size(); ++i) {
        CHECK(changes[i - 1].path < changes[i].path, "changes are sorted by path");
    }
    CHECK(changes.front().path == "a.cpp", "first path is a.cpp");
    CHECK(changes.front().sha256 == sha_of("int a;\n"), "content hash is recorded");
    return true;
}

bool test_ledger_determinism() {
    const auto run = []() {
        Fixture f;
        DevMode dm(f.spec, f.runner());
        baseline(dm);
        write_text(f.source_file, "int a = 1;\n");
        dm.tick();
        dm.tick();
        f.verify_rc = 1;
        write_text(f.source_file, "int a = 2;\n");
        dm.tick();
        dm.tick();
        return dm.ledger();
    };
    const std::string a = run();
    const std::string b = run();
    CHECK(!a.empty(), "ledger has entries");
    CHECK(a == b, "the same sequence produces the same ledger");
    CHECK(a.find("\"cycle\":1") != std::string::npos, "cycle 1 recorded");
    CHECK(a.find("\"cycle\":2") != std::string::npos, "cycle 2 recorded");
    CHECK(a.find("\"cycle\":3") != std::string::npos, "cycle 3 recorded");
    CHECK(a.find("\"cycle\":4") == std::string::npos, "failed cycle counted once");
    return true;
}

} // namespace

/* ==========================================================================
 * Plan 30 W12 dev-mode end-to-end lanes.
 *
 * These exercise the real bounded process-group runner, the real four-leg
 * sovereignty measurement, the real drain/checkpoint handoff and the real LKG
 * swap. Every fake binary is a script or a copy of this test executable under
 * fs::temp_directory_path(): no harness rebuild is ever performed.
 * ========================================================================== */

namespace {

using Clock = std::chrono::steady_clock;

uint64_t elapsed_ms_since(Clock::time_point t0) {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
}

/* A throwaway directory under fs::temp_directory_path(), removed on scope exit. */
struct TempTree {
    std::string root;
    TempTree() {
        std::error_code ec;
        const fs::path base = fs::temp_directory_path(ec);
        const std::string tmpl =
            ((ec ? fs::path("/tmp") : base) / "cyber-dme-XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* made = ::mkdtemp(buf.data());
        root = made != nullptr
                   ? std::string(made)
                   : (fs::temp_directory_path() / "cyber-dme-fallback").string();
        fs::create_directories(root, ec);
    }
    ~TempTree() {
        std::error_code ec;
        fs::remove_all(root, ec);
    }
    TempTree(const TempTree&) = delete;
    TempTree& operator=(const TempTree&) = delete;
};

void make_executable(const std::string& path) {
    std::error_code ec;
    fs::permissions(path,
                    fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                    fs::perm_options::add, ec);
}

std::string self_exe_path() {
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf);
}

/* The fake candidate is a copy of this executable; it still needs the harness
 * shared library, which sits beside the original binary. */
void ensure_harness_on_library_path() {
    const std::string exe = self_exe_path();
    if (exe.empty()) return;
    const std::string dir = fs::path(exe).parent_path().string();
    const char* old = std::getenv("LD_LIBRARY_PATH");
    const std::string value = old == nullptr || *old == '\0' ? dir : dir + ":" + old;
    ::setenv("LD_LIBRARY_PATH", value.c_str(), 1);
}

/* Sets an environment variable for one test and restores it afterwards. */
struct EnvGuard {
    std::string name;
    std::string old;
    bool had = false;
    EnvGuard(std::string n, const std::string& value) : name(std::move(n)) {
        const char* v = std::getenv(name.c_str());
        had = v != nullptr;
        if (had) old = v;
        ::setenv(name.c_str(), value.c_str(), 1);
    }
    ~EnvGuard() {
        if (had) {
            ::setenv(name.c_str(), old.c_str(), 1);
        } else {
            ::unsetenv(name.c_str());
        }
    }
    EnvGuard(const EnvGuard&) = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;
};

/* A fake build that hangs forever while a marker exists, and otherwise writes
 * the candidate. It records both the shell pid and the sleeping grandchild so
 * the test can prove the WHOLE process group was SIGKILLed. */
struct HangScript {
    std::string script;
    std::string marker;
    std::string pidfile;
    std::string child_pidfile;
};

HangScript make_hang_script(const std::string& root, const std::string& candidate) {
    HangScript h;
    h.script = root + "/hang_build.sh";
    h.marker = root + "/hang.marker";
    h.pidfile = root + "/build.pid";
    h.child_pidfile = root + "/sleep.pid";
    write_text(h.script,
               "#!/bin/sh\n"
               "echo $$ > '" + h.pidfile + "'\n"
               "if [ -f '" + h.marker + "' ]; then\n"
               "  sleep 1000 &\n"
               "  echo $! > '" + h.child_pidfile + "'\n"
               "  wait\n"
               "fi\n"
               "printf 'new-binary' > '" + candidate + "'\n");
    make_executable(h.script);
    return h;
}

long read_pid(const std::string& path) {
    const std::string text = read_text(path);
    return text.empty() ? -1 : std::strtol(text.c_str(), nullptr, 10);
}

bool process_gone(pid_t pid) { return ::kill(pid, 0) != 0 && errno == ESRCH; }

bool wait_gone(pid_t pid, int budget_ms) {
    if (pid <= 0) return true;
    for (int waited = 0; waited <= budget_ms; waited += 10) {
        if (process_gone(pid)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return process_gone(pid);
}

/* A candidate/live/LKG/upgrade tree for the four-leg gate. The candidate
 * cyberd and cyber are copies of this executable: main() answers --version and
 * `self-check --json` like a candidate would. */
struct GateFixture {
    TempTree tree;
    std::string root, candidate, live, lkg, upgrade, dbdir;

    GateFixture() : root(tree.root) {
        candidate = root + "/candidate";
        live = root + "/live";
        lkg = root + "/lkg";
        upgrade = root + "/upgrade";
        dbdir = root + "/db";
        for (const std::string& d : {candidate, live, lkg, upgrade, dbdir}) {
            std::error_code ec;
            fs::create_directories(d, ec);
        }
        ensure_harness_on_library_path();
        const std::string self = self_exe_path();
        const std::array<const char*, 4> names = {"libcyber_harness.so", "cyberd", "cyber",
                                                 "cyber-mcp"};
        for (const char* name : names) {
            std::error_code ec;
            fs::copy_file("/bin/true", live + "/" + name,
                          fs::copy_options::overwrite_existing, ec);
            fs::copy_file("/bin/true", lkg + "/" + name,
                          fs::copy_options::overwrite_existing, ec);
        }
        std::error_code ec;
        fs::copy_file(self, candidate + "/cyberd", fs::copy_options::overwrite_existing, ec);
        fs::copy_file(self, candidate + "/cyber", fs::copy_options::overwrite_existing, ec);
        fs::copy_file("/bin/true", candidate + "/libcyber_harness.so",
                      fs::copy_options::overwrite_existing, ec);
        fs::copy_file("/bin/true", candidate + "/cyber-mcp",
                      fs::copy_options::overwrite_existing, ec);
        write_text(candidate + "/README.txt", "four-leg fixture text artifact\n");
    }
};

/* One well-formed, self-consistent receipt: the independent verifier
 * re-hashes the canonical fields, so the declared digest must be computed by
 * the same framing (never guessed). */
void write_valid_receipt(const std::string& dir) {
    met::ReceiptEnvelope env;
    env.id = "receipt-1";
    env.producer = "dev-mode-test-producer";
    env.payload = "dev-mode-test-payload";
    env.chain_parent = "";
    env.sha256 = met::receipt_sha256(env);
    write_text(dir + "/receipts.jsonl",
               "{\"id\":\"" + env.id + "\",\"producer\":\"" + env.producer +
                   "\",\"payload\":\"" + env.payload + "\",\"sha256\":\"" + env.sha256 +
                   "\",\"chain_parent\":\"\"}\n");
}

/* Every honesty floor is supplied with real evidence except the legs the
 * measurement produces itself. */
up::FourLegOptions passing_options(const GateFixture& gf) {
    up::FourLegOptions o;
    o.timeout_ms = 5000;
    o.lkg_build_dir = gf.lkg;
    o.upgrade_dir = gf.upgrade;
    o.mutation_kill_rate = 0.90;
    o.verifier_power_score = 0.80;
    o.tost_measured = true;
    o.tost_equivalent = true;
    o.provenance_key_verified_measured = true;
    o.provenance_key_verified = true;
    o.oracle_isolation_measured = true;
    o.oracle_isolation_verified = true;
    o.self_check_baseline_admissible = 12;
    return o;
}

struct GateDecision {
    bool ok = false;
    std::string code;
};

/* The production composition under test: the four-leg gate decides, and only
 * an all-pass evidence set may reach the LKG snapshot + atomic swap. */
GateDecision gate_then_swap(const up::FourLegEvidence& ev, const GateFixture& gf) {
    GateDecision d;
    if (!ev.all_passed()) {
        d.code = "blocked:" + ev.first_failing_leg;
        return d;
    }
    const up::AtomicSwapResult sw =
        up::snapshot_lkg_and_swap(gf.live, gf.candidate, gf.upgrade, "", up::AtomicSwapOptions{});
    d.ok = sw.ok;
    d.code = sw.ok ? "swapped" : sw.code;
    return d;
}

/* 1. A burst of 20 writes inside the debounce window launches exactly one
 *    build; a write after the window launches a second. */
bool test_debounce_burst_coalesces() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    baseline(dm);
    CHECK(f.build_calls == 1, "baseline build");
    for (int i = 0; i < 20; ++i) {
        write_text(f.source_file, "int a = " + std::to_string(i) + ";\n");
        const DevCycleResult r = dm.tick();
        CHECK(r.reason == "debounce:pending", "every write in the burst waits");
    }
    CHECK(f.build_calls == 1, "the 20-write burst launched no build");
    const DevCycleResult acted = dm.tick();
    CHECK(acted.state == DevCycleResult::State::Relaunched, "the stable digest acts");
    CHECK(f.build_calls == 2, "exactly one build for the whole burst");

    write_text(f.source_file, "int after = 1;\n");
    CHECK(dm.tick().reason == "debounce:pending", "a later write re-arms the window");
    CHECK(dm.tick().state == DevCycleResult::State::Relaunched, "the later write builds");
    CHECK(f.build_calls == 3, "the write after the window launched a second build");
    std::cout << "[INFO] debounce-burst: builds=" << f.build_calls
              << " launches=" << f.launch_calls << "\n";
    return true;
}

/* 3. The digest is content-stable: an mtime-only touch is not a change, one
 *    changed byte is. */
bool test_stable_digest_ignores_touch() {
    Fixture f;
    DevMode dm(f.spec, f.runner());
    baseline(dm);
    CHECK(f.build_calls == 1, "baseline build");

    std::error_code ec;
    const fs::file_time_type t0 = fs::last_write_time(f.source_file, ec);
    CHECK(!ec, "source mtime readable");
    fs::last_write_time(f.source_file, t0 + std::chrono::seconds(10), ec);
    CHECK(!ec, "source mtime touched");
    const DevCycleResult touched = dm.tick();
    CHECK(touched.state == DevCycleResult::State::NoChange, "a touch is NoChange");
    CHECK(touched.reason == "no-change", "a touch keeps the stable digest");
    CHECK(f.build_calls == 1, "a touch launched no build");

    write_text(f.source_file, "int a;\n ");  /* one byte longer */
    CHECK(dm.tick().reason == "debounce:pending", "one changed byte is a change");
    CHECK(dm.tick().state == DevCycleResult::State::Relaunched, "the changed byte builds");
    CHECK(f.build_calls == 2, "the changed byte launched one build");
    return true;
}

/* 2 + 6. A hanging build is SIGKILLed at the process-group timeout, the whole
 * group is gone, and dev-mode keeps working afterwards. */
bool test_hung_build_sigkilled_and_continues() {
    EnvGuard timeout_env("CYBER_DEV_CMD_TIMEOUT_MS", "300");
    Fixture f;
    const HangScript h = make_hang_script(f.root, f.candidate);
    write_text(h.marker, "hang");
    f.spec.build_cmd = h.script;
    f.spec.verify_cmd = "true";
    f.spec.launch_cmd = "true";
    DevMode dm(f.spec, shell_runner());  /* the real bounded runner */

    CHECK(dm.tick().reason == "debounce:pending", "the hang is debounced first");
    const Clock::time_point t0 = Clock::now();
    const DevCycleResult r = dm.tick();
    const uint64_t wall_ms = elapsed_ms_since(t0);
    std::cout << "[INFO] hung-build: elapsed_ms=" << r.elapsed_ms
              << " wall_ms=" << wall_ms << "\n";
    CHECK(r.state == DevCycleResult::State::NoData, "a hung build is NoData");
    CHECK(r.reason.find("NODATA:timeout:build") != std::string::npos,
          "the timeout is typed");
    CHECK(r.elapsed_ms <= 800, "SIGKILL within timeout + 500 ms (runner time)");
    CHECK(wall_ms <= 800, "SIGKILL within timeout + 500 ms (wall time)");

    const pid_t build_pid = static_cast<pid_t>(read_pid(h.pidfile));
    const pid_t sleep_pid = static_cast<pid_t>(read_pid(h.child_pidfile));
    CHECK(build_pid > 0, "the build child recorded its pid");
    CHECK(sleep_pid > 0, "the sleeping grandchild recorded its pid");
    CHECK(wait_gone(build_pid, 1000), "the hung build child was SIGKILLed");
    CHECK(wait_gone(sleep_pid, 1000), "the grandchild died with the process group");

    fs::remove(h.marker);
    write_text(f.source_file, "int a = 7;\n");
    CHECK(dm.tick().reason == "debounce:pending", "dev-mode continues after the kill");
    const DevCycleResult after = dm.tick();
    CHECK(after.state == DevCycleResult::State::Relaunched, "the next build completes");
    return true;
}

/* 6. Negative control: with the timeout effectively disabled, the identical
 * hang blocks past the bound the positive test asserts, so that pass is not
 * vacuous. */
bool test_timeout_disabled_blocks_past_bound() {
    Fixture f;
    const HangScript h = make_hang_script(f.root, f.candidate);
    write_text(h.marker, "hang");
    const std::vector<std::string> argv{"/bin/sh", "-c", h.script};
    const Clock::time_point t0 = Clock::now();
    const up::BoundedExecResult r =
        up::run_with_pgroup_timeout(argv, fs::path(f.root), 1200);
    const uint64_t ms = elapsed_ms_since(t0);
    std::cout << "[INFO] negative-control: elapsed_ms=" << ms << "\n";
    CHECK(r.timed_out_sigkilled, "the long timeout also had to SIGKILL");
    CHECK(r.exit_code == 124, "a timeout is exit 124");
    CHECK(ms >= 1100, "with the timeout disabled the hang lasts the full budget");
    CHECK(ms > 800, "the hang exceeds the positive test's bound");
    fs::remove(h.marker);
    return true;
}

/* 7. A source change while a build is in flight never starts a second
 *    concurrent build: the in-flight cycle owns the controller, and the
 *    changed digest is rebuilt only after it finishes. */
bool test_change_during_build_no_second_build() {
    Fixture f;
    std::mutex mu;
    std::condition_variable cv;
    bool build_started = false;
    bool release_build = false;
    int build_calls = 0;

    Runner blocking = [&](const std::string& cmd, const std::string& cwd) -> CommandResult {
        if (cmd != "build") return f.runner()(cmd, cwd);
        {
            std::lock_guard<std::mutex> lock(mu);
            ++build_calls;
            build_started = true;
        }
        cv.notify_all();
        {
            std::unique_lock<std::mutex> lock(mu);
            cv.wait(lock, [&] { return release_build; });
        }
        write_text(f.candidate, "new-binary");
        return {0, "build output", 5};
    };

    DevMode dm(f.spec, blocking);
    CHECK(dm.tick().reason == "debounce:pending", "the first sighting debounces");

    std::optional<DevCycleResult> in_flight;
    std::thread worker([&] { in_flight = dm.tick(); });
    {
        std::unique_lock<std::mutex> lock(mu);
        cv.wait(lock, [&] { return build_started; });
    }

    /* While the build runs, edit a source and try to start another cycle. */
    write_text(f.source_file, "int a = 1;\n");
    const DevCycleResult busy = dm.tick();
    CHECK(busy.state == DevCycleResult::State::NoData, "a tick during a build is NoData");
    CHECK(busy.reason == "busy:cycle-in-flight", "the concurrent build is refused, not queued");
    CHECK(build_calls == 1, "no second build started while the first was running");

    {
        std::lock_guard<std::mutex> lock(mu);
        release_build = true;
    }
    cv.notify_all();
    worker.join();
    CHECK(in_flight.has_value() && in_flight->state == DevCycleResult::State::Relaunched,
          "the in-flight cycle completes normally");
    CHECK(build_calls == 1, "exactly one build ran while the change arrived");

    /* The mid-build change was not lost: it debounces and then builds once. */
    CHECK(dm.tick().reason == "debounce:pending", "the mid-build change is still pending");
    const DevCycleResult after = dm.tick();
    CHECK(after.state == DevCycleResult::State::Relaunched, "the mid-build change builds after");
    CHECK(build_calls == 2, "exactly one additional build for the mid-build change");
    return true;
}

/* 7b. A descendant that outlives its leader is still killed: the shell exits
 *     immediately but the backgrounded sleep holds the inherited pipe. */
bool test_orphan_descendant_killed_on_detach() {
    TempTree tree;
    const std::string pidfile = tree.root + "/sleep.pid";
    const std::vector<std::string> argv = {"/bin/sh", "-c",
                                          "sleep 1000 & echo $! > '" + pidfile + "'"};
    const Clock::time_point t0 = Clock::now();
    const up::BoundedExecResult r = up::run_with_pgroup_timeout(argv, fs::path(tree.root), 5000);
    const uint64_t ms = elapsed_ms_since(t0);
    CHECK(!r.timed_out_sigkilled, "the leader itself exited before the timeout");
    CHECK(ms < 2000, "the detach grace is bounded, not the full sleep");
    const pid_t sleeper = static_cast<pid_t>(read_pid(pidfile));
    CHECK(sleeper > 0, "the grandchild recorded its pid");
    CHECK(wait_gone(sleeper, 1000), "the surviving grandchild was SIGKILLed with its group");
    return true;
}

/* 4 (negative half). One failing leg blocks the swap and names that leg. */
bool test_four_leg_gate_blocks_swap_on_failing_leg() {
    GateFixture gf;
    const up::FourLegEvidence ev =
        up::measure_all_four_legs(gf.root, gf.candidate, gf.dbdir, passing_options(gf));
    CHECK(ev.leg1_build_and_abi.measured && ev.leg1_build_and_abi.ok,
          "leg1 passes, so the refusal is isolated: " + ev.leg1_build_and_abi.code);
    CHECK(!ev.all_passed(), "a candidate with a failing leg is refused");
    CHECK(ev.first_failing_leg == "replay", "the gate names the exact failing leg");
    CHECK(ev.leg2_replay.code.rfind("NODATA:", 0) == 0, "the replay leg is typed NODATA");

    const std::string live_before = read_text(gf.live + "/cyberd");
    const GateDecision d = gate_then_swap(ev, gf);
    CHECK(!d.ok, "the swap is blocked");
    CHECK(d.code == "blocked:replay", "the refusal names the leg");
    CHECK(read_text(gf.live + "/cyberd") == live_before, "the live artifact is untouched");
    return true;
}

/* 4 (positive half) + 5. All four legs measured and passing: the drain writes
 * handoff.json atomically (parking in-flight work) and only then does the LKG
 * swap run. */
bool test_four_leg_all_pass_drain_handoff_and_swap() {
    GateFixture gf;
    write_valid_receipt(gf.dbdir);
    const up::FourLegEvidence ev =
        up::measure_all_four_legs(gf.root, gf.candidate, gf.dbdir, passing_options(gf));
    const std::string diag =
        "leg1=" + ev.leg1_build_and_abi.code + " leg2=" + ev.leg2_replay.code +
        " leg3=" + ev.leg3_constitution.code + " leg4=" + ev.leg4_self_check.code;
    CHECK(ev.all_passed(), diag);
    CHECK(ev.first_failing_leg.empty(), "no leg is missing on an all-pass set");
    CHECK(!ev.receipt_sha256.empty(), "the four-leg evidence is receipt-bound");

    /* A live control DB with WAL content that the drain must checkpoint. */
    const std::string db = gf.root + "/control.db";
    sqlite3* handle = nullptr;
    CHECK(sqlite3_open(db.c_str(), &handle) == SQLITE_OK, "control db opens");
    char* sql_err = nullptr;
    const int sql_rc = sqlite3_exec(
        handle,
        "PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES(1);",
        nullptr, nullptr, &sql_err);
    const std::string sql_msg = sql_err != nullptr ? sql_err : std::string();
    if (sql_err != nullptr) sqlite3_free(sql_err);
    CHECK(sql_rc == SQLITE_OK, sql_msg);

    int quiesce_calls = 0;
    bool task_in_flight = true;
    up::DrainInputs in;
    in.db_paths = {db};
    in.checkpoint.active_project_id = "proj-1";
    in.checkpoint.active_dag_id = "dag-1";
    in.checkpoint.candidate_sha256 = ev.candidate_sha256;
    in.checkpoint.lkg_backup_dir = gf.lkg;
    in.quiesce = [&](uint64_t) {
        ++quiesce_calls;
        if (task_in_flight) {
            task_in_flight = false;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            return false;
        }
        in.checkpoint.parked_node_ids = {"node-42"};
        return true;
    };
    const auto drained = up::drain_and_checkpoint(gf.upgrade, in, 2000);
    const std::string drain_err = drained.has_value() ? std::string() : drained.error();
    sqlite3_close(handle);
    CHECK(drained.has_value(), drain_err);
    CHECK(quiesce_calls >= 2, "the in-flight task was polled until it parked");
    CHECK(drained->parked_node_ids.size() == 1 && drained->parked_node_ids[0] == "node-42",
          "the in-flight task is parked, not lost");

    const std::string handoff = read_text(gf.upgrade + "/handoff.json");
    CHECK(handoff.find("cyber.upgrade.handoff.v1") != std::string::npos,
          "the handoff has its schema tag");
    CHECK(handoff.find("node-42") != std::string::npos, "the parked task is in the handoff");
    CHECK(handoff.find(ev.candidate_sha256) != std::string::npos,
          "the handoff binds the candidate");
    CHECK(handoff.find("\"wal_checkpoints\":[") != std::string::npos,
          "the WAL checkpoint is evidenced");
    CHECK(handoff.find("\"wal_bytes_after\":0") != std::string::npos,
          "the WAL is truncated to zero bytes");
    CHECK(!handoff.empty() && handoff.back() == '}', "the handoff is a complete JSON object");
    for (const auto& entry : fs::directory_iterator(gf.upgrade)) {
        CHECK(entry.path().filename().string().find(".tmp.") == std::string::npos,
              "the atomic write left no torn temp file");
    }

    /* A refused drain must leave the previous handoff byte-identical. */
    up::DrainInputs refused_in;
    refused_in.quiesce = [](uint64_t) { return false; };
    const auto refused = up::drain_and_checkpoint(gf.upgrade, refused_in, 30);
    CHECK(!refused.has_value(), "a drain that cannot park is refused");
    CHECK(refused.error().find("NODATA:drain-timeout") != std::string::npos,
          "the refusal is typed");
    CHECK(read_text(gf.upgrade + "/handoff.json") == handoff,
          "the previous handoff survived the refused drain");

    /* Only after the handoff exists does the swap run. */
    CHECK(fs::exists(gf.upgrade + "/handoff.json"), "the handoff precedes the swap");
    const std::string live_before = read_text(gf.live + "/cyberd");
    const GateDecision d = gate_then_swap(ev, gf);
    CHECK(d.ok, d.code);
    CHECK(read_text(gf.live + "/cyberd") == read_text(gf.candidate + "/cyberd"),
          "the candidate is live");
    CHECK(read_text(gf.live + "/cyberd") != live_before, "the live artifact changed");
    return true;
}

/* True when `text` contains `line` at the start of a line (an exact env entry,
 * not a substring of another variable's value). */
bool has_env_line(const std::string& text, const std::string& line) {
    std::size_t pos = 0;
    while ((pos = text.find(line, pos)) != std::string::npos) {
        if (pos == 0 || text[pos - 1] == '\n') return true;
        pos += line.size();
    }
    return false;
}

/* REQ-31-13: the predicate is the exact, case-sensitive prefix SKIP_. */
bool test_child_env_predicate() {
    using cyber::childenv::is_stripped;
    CHECK(is_stripped("SKIP_FOO=1"), "SKIP_FOO is stripped");
    CHECK(is_stripped("SKIP_"), "a bare SKIP_ is stripped");
    CHECK(is_stripped("SKIP_FOO"), "an entry without '=' is judged by its name");
    CHECK(!is_stripped("SKIP"), "SKIP without the underscore is kept");
    CHECK(!is_stripped("MY_SKIP_BAR=1"), "the prefix must be at the start of the name");
    CHECK(!is_stripped("skip_foo=1"), "the predicate is case-sensitive");
    CHECK(!is_stripped("PATH=/bin:/usr/bin"), "ordinary names are kept");
    return true;
}

/* REQ-31-13: everything that is not stripped survives byte-for-byte and in
 * order; the reverse direction is an explicit argument, never an env var. */
bool test_child_env_build_preserves_and_opts_in() {
    std::vector<std::string> parent = {"PATH=/bin", "SKIP_FOO=1",  "HOME=/root",
                                      "MY_SKIP_BAR=1", "LC_ALL=C.UTF-8", "SKIP_FOO=dup"};
    std::vector<char*> raw;
    for (std::string& s : parent) raw.push_back(s.data());
    raw.push_back(nullptr);

    const std::vector<std::string> kept = cyber::childenv::build(raw.data());
    CHECK(kept.size() == 4, "4 of 6 entries kept (both SKIP_FOO entries dropped)");
    CHECK(kept[0] == "PATH=/bin" && kept[1] == "HOME=/root" &&
              kept[2] == "MY_SKIP_BAR=1" && kept[3] == "LC_ALL=C.UTF-8",
          "order and bytes are preserved");

    cyber::childenv::Options opt;
    opt.allow_exact = {"SKIP_FOO"}; /* explicit in-code opt-in, not an env var */
    const std::vector<std::string> optin = cyber::childenv::build(raw.data(), opt);
    CHECK(optin.size() == 6, "the explicit opt-in restores both SKIP_FOO entries");
    return true;
}

/* REQ-31-13, real spawn: shell_runner() goes through the shared
 * run_process_group_bounded() helper (also used by Bootstrap). The child is
 * /bin/sh -c env, so its printed environment is exactly what it inherited. */
bool test_shell_runner_strips_skip() {
    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("MY_SKIP_BAR", "1", 1);
    ::setenv("W4_CONTROL", "present", 1);
    ::setenv("SKIP", "kept", 1);
    const CommandResult r = shell_runner()("env", "");
    ::unsetenv("SKIP_FOO");
    ::unsetenv("MY_SKIP_BAR");
    ::unsetenv("W4_CONTROL");
    ::unsetenv("SKIP");

    CHECK(r.exit_code == 0, "the child ran env successfully");
    CHECK(!has_env_line(r.output, "SKIP_FOO="), "SKIP_FOO is absent from the child env");
    CHECK(has_env_line(r.output, "MY_SKIP_BAR=1"), "MY_SKIP_BAR is preserved");
    CHECK(has_env_line(r.output, "W4_CONTROL=present"), "the control variable is preserved");
    CHECK(has_env_line(r.output, "SKIP=kept"), "SKIP (no underscore) is preserved");
    CHECK(has_env_line(r.output, "PATH="), "PATH is preserved");
    return true;
}

/* REQ-31-13, the shell-mediated primitive: run_shell() posix_spawns /bin/sh
 * with ChildEnv, so a child that prints its environment must not see SKIP_FOO
 * but must see the control. Both shapes are exercised: captured stdout (the
 * popen callers) and inherited stdio (the system() callers). */
bool test_run_shell_strips_skip() {
    using cyber::childenv::run_shell;
    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("MY_SKIP_BAR", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);
    ::setenv("SKIP", "kept", 1);

    const auto captured  = run_shell("env", /*capture_stdout=*/true);
    const auto inherited = run_shell("env >/dev/null; exit 7", /*capture_stdout=*/false);
    const auto merged = run_shell("echo w7-out; echo w7-err >&2",
                                  /*capture_stdout=*/true, /*merge_stderr=*/true);
    const auto stdout_only = run_shell("echo w7-out; echo w7-err >&2",
                                       /*capture_stdout=*/true);

    ::unsetenv("SKIP_FOO");
    ::unsetenv("MY_SKIP_BAR");
    ::unsetenv("W7_CONTROL");
    ::unsetenv("SKIP");

    CHECK(captured.status >= 0 && captured.exit_code == 0, "the captured child exited 0");
    CHECK(!has_env_line(captured.output, "SKIP_FOO="), "SKIP_FOO is absent from the child env");
    CHECK(has_env_line(captured.output, "MY_SKIP_BAR=1"), "MY_SKIP_BAR is preserved");
    CHECK(has_env_line(captured.output, "W7_CONTROL=present"),
          "the control variable is preserved");
    CHECK(has_env_line(captured.output, "SKIP=kept"), "SKIP (no underscore) is preserved");
    CHECK(has_env_line(captured.output, "PATH="), "PATH is preserved");

    CHECK(inherited.exit_code == 7, "the inherited-stdio shape returns the real exit code");
    CHECK(merged.output.find("w7-out") != std::string::npos &&
              merged.output.find("w7-err") != std::string::npos,
          "merge_stderr captures both streams");
    CHECK(stdout_only.output.find("w7-out") != std::string::npos &&
              stdout_only.output.find("w7-err") == std::string::npos,
          "stderr is inherited (not captured) unless merge_stderr is requested");
    return true;
}

/* U09 per-node drain handoff: every in-flight node carries its own exact
 * deadline (> 2^53 included) or a typed NODATA, and the resume re-adopts the
 * exact values with a receipt row per node. A handoff whose deadline was
 * truncated to 32 bits is refused, never best-effort resumed. */
bool test_drain_handoff_per_node_deadlines() {
    TempTree tree;
    const std::string root = tree.root;
    const std::string upgrade = root + "/upgrade";
    const std::string db = root + "/control.db";
    std::error_code ec;
    fs::create_directories(upgrade, ec);

    sqlite3* handle = nullptr;
    CHECK(sqlite3_open(db.c_str(), &handle) == SQLITE_OK, "the control db opens");
    char* sql_err = nullptr;
    CHECK(sqlite3_exec(handle,
                       "PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES(1);",
                       nullptr, nullptr, &sql_err) == SQLITE_OK,
          sql_err != nullptr ? sql_err : "");
    if (sql_err != nullptr) sqlite3_free(sql_err);

    const uint64_t kBig = 18446744073709551614ULL; /* > 2^53 */
    const uint64_t kMid = 9007199254740993ULL;     /* 2^53 + 1 */
    cyber::dev::clear_parked_nodes();
    cyber::dev::park_node({"node-big", "proj-1", 7, true, kBig, ""});
    cyber::dev::park_node({"node-mid", "proj-1", 3, true, kMid, ""});
    cyber::dev::park_node({"node-none", "proj-1", 11, false, 0, "NODATA:sla-unset"});

    up::DrainInputs in;
    in.db_paths = {db};
    in.checkpoint.active_project_id = "proj-1";
    in.checkpoint.cycles_used = 12;
    in.checkpoint.sla_deadline_ns = kBig;
    in.quiesce = [](uint64_t) { return true; };
    const auto drained = up::drain_and_checkpoint(upgrade, in, 2000);
    sqlite3_close(handle);
    CHECK(drained.has_value(), drained.has_value() ? std::string() : drained.error());

    const std::string handoff = read_text(upgrade + "/handoff.json");
    const auto entry_for = [&handoff](const std::string& id) {
        const std::size_t at = handoff.find("\"node_id\":\"" + id + "\"");
        if (at == std::string::npos) return std::string();
        const std::size_t end = handoff.find('}', at);
        return end == std::string::npos ? std::string() : handoff.substr(at, end - at);
    };
    const std::string big_entry = entry_for("node-big");
    CHECK(!big_entry.empty(), "the >2^53 node is listed");
    CHECK(big_entry.find("\"sla_deadline_ns\":" + std::to_string(kBig)) != std::string::npos,
          "the >2^53 deadline is exact in the handoff");
    CHECK(big_entry.find("\"sla_deadline_ns_text\":\"" + std::to_string(kBig) + "\"") !=
              std::string::npos,
          "the exact deadline has its canonical text witness");
    CHECK(entry_for("node-mid").find("\"sla_deadline_ns\":" + std::to_string(kMid)) !=
              std::string::npos,
          "the 2^53+1 deadline is exact");
    const std::string none_entry = entry_for("node-none");
    CHECK(!none_entry.empty(), "the deadline-less node is listed");
    CHECK(none_entry.find("\"sla\":\"NODATA:sla-unset\"") != std::string::npos,
          "the deadline-less node carries a typed NODATA, not 0");
    CHECK(none_entry.find("\"sla_deadline_ns\"") == std::string::npos,
          "the deadline-less node has no fabricated numeric deadline");
    CHECK(handoff.find("\"parked_node_ids\":[\"node-big\",\"node-mid\",\"node-none\"]") !=
              std::string::npos,
          "the legacy parked list is populated from the in-flight registry");

    /* Resume: exact re-adoption and one hash-bound receipt row per node. */
    std::vector<cyber::dev::ParkedNode> adopted;
    const auto rr = cyber::dev::resume_handoff_nodes(
        upgrade, [&adopted](const cyber::dev::ParkedNode& n) {
            adopted.push_back(n);
            return true;
        });
    CHECK(rr.ok, rr.reason);
    CHECK(rr.resumed.size() == 3, "one receipt per resumed node");
    CHECK(adopted.size() == 3, "a NODATA node blocks no node that has a deadline");
    bool big_ok = false, mid_ok = false, none_ok = false;
    for (const auto& n : adopted) {
        if (n.node_id == "node-big") big_ok = n.sla_known && n.sla_deadline_ns == kBig;
        if (n.node_id == "node-mid") mid_ok = n.sla_known && n.sla_deadline_ns == kMid;
        if (n.node_id == "node-none") {
            none_ok = !n.sla_known && n.sla_reason == "NODATA:sla-unset";
        }
    }
    CHECK(big_ok && mid_ok && none_ok,
          "the exact deadlines and the NODATA reason round-trip byte-identically");
    const std::string receipts = read_text(rr.receipt_path);
    CHECK(receipts.find("\"sla_deadline_ns\":" + std::to_string(kBig)) != std::string::npos,
          "the >2^53 receipt deadline is exact");
    CHECK(receipts.find("\"sla_deadline_ns\":\"NODATA:sla-unset\"") != std::string::npos,
          "the NODATA receipt row is typed");
    CHECK(receipts.find("\"resumed_at_ns\":") != std::string::npos &&
              receipts.find("\"sha256\":\"") != std::string::npos,
          "receipt rows carry resumed_at_ns and a digest");

    /* Negative control: the same handoff with the deadline truncated to 32
     * bits (hash recomputed, so it is otherwise well formed) is refused. */
    const std::string lossy = root + "/lossy";
    fs::create_directories(lossy, ec);
    std::string bad = handoff;
    const std::string exact_field = "\"sla_deadline_ns\":" + std::to_string(kBig);
    /* Target the node entry, not the project-wide top-level field. */
    const std::size_t node_at = bad.find("\"node_id\":\"node-big\"");
    CHECK(node_at != std::string::npos, "the big node is found for the negative control");
    const std::size_t at = bad.find(exact_field, node_at);
    CHECK(at != std::string::npos, "the big deadline is found for the negative control");
    bad.replace(at, exact_field.size(),
                "\"sla_deadline_ns\":" +
                    std::to_string(static_cast<uint32_t>(kBig)));
    const std::string hkey = "\"handoff_sha256\":\"";
    const std::size_t hp = bad.find(hkey);
    CHECK(hp != std::string::npos, "the hash key is found");
    const std::size_t after = hp + hkey.size() + 64;
    const std::size_t comma = bad.find(',', after);
    CHECK(comma != std::string::npos, "the hash-bound body follows");
    bad.replace(hp + hkey.size(), 64,
                cyber::core::sha256_hex("{" + bad.substr(comma + 1)));
    write_text(lossy + "/handoff.json", bad);

    bool adopted_after = false;
    const auto refused = cyber::dev::resume_handoff_nodes(
        lossy, [&adopted_after](const cyber::dev::ParkedNode&) {
            adopted_after = true;
            return true;
        });
    CHECK(!refused.ok, "a 32-bit-truncated handoff is refused");
    CHECK(refused.reason.find("sla-deadline-truncated") != std::string::npos,
          "the refusal names the truncation: " + refused.reason);
    CHECK(!adopted_after, "nothing is best-effort resumed from a lossy handoff");
    cyber::dev::clear_parked_nodes();
    return true;
}

} // namespace

int main(int argc, char** argv) {
    /* The fake candidate copies of this executable answer like a candidate
     * binary: leg1 asks `cyberd --version`, leg4 asks `cyber self-check --json`. */
    if (argc >= 2 && std::string(argv[1]) == "--version") {
        std::cout << "fake-cyberd abi=0x" << std::hex << CYBER_HARNESS_ABI_VERSION
                  << std::dec << "\n";
        return 0;
    }
    if (argc >= 2 && std::string(argv[1]) == "self-check") {
        std::cout << "{\"ok\":true,\"admissible\":12,\"failures\":[]}\n";
        return 0;
    }

    struct Test {
        const char* name;
        bool (*fn)();
    };
    const Test tests[] = {
        {"no_change_after_good_cycle", test_no_change_after_good_cycle},
        {"debounce_then_build", test_debounce_then_build},
        {"success_swaps_and_relaunches", test_success_swaps_and_relaunches},
        {"verify_failure_does_not_swap", test_verify_failure_does_not_swap},
        {"launch_failure_rolls_back", test_launch_failure_rolls_back},
        {"two_changes_coalesce", test_two_changes_coalesce},
        {"failed_cycle_does_not_retry_same_digest", test_failed_cycle_does_not_retry_same_digest},
        {"timeout_is_typed", test_timeout_is_typed},
        {"timeout_exit_124_is_typed", test_timeout_exit_124_is_typed},
        {"pause_resume", test_pause_resume},
        {"scan_sorted_and_excludes_build", test_scan_sorted_and_excludes_build},
        {"ledger_determinism", test_ledger_determinism},
        {"debounce_burst_coalesces", test_debounce_burst_coalesces},
        {"stable_digest_ignores_touch", test_stable_digest_ignores_touch},
        {"hung_build_sigkilled_and_continues", test_hung_build_sigkilled_and_continues},
        {"change_during_build_no_second_build", test_change_during_build_no_second_build},
        {"orphan_descendant_killed_on_detach", test_orphan_descendant_killed_on_detach},
        {"timeout_disabled_negative_control", test_timeout_disabled_blocks_past_bound},
        {"four_leg_gate_blocks_swap", test_four_leg_gate_blocks_swap_on_failing_leg},
        {"four_leg_all_pass_drain_and_swap", test_four_leg_all_pass_drain_handoff_and_swap},
        {"child_env_predicate", test_child_env_predicate},
        {"child_env_build_preserves_and_opts_in", test_child_env_build_preserves_and_opts_in},
        {"shell_runner_strips_skip", test_shell_runner_strips_skip},
        {"run_shell_strips_skip", test_run_shell_strips_skip},
        {"drain_handoff_per_node_deadlines", test_drain_handoff_per_node_deadlines},
    };
    for (const Test& t : tests) {
        if (t.fn()) {
            ++g_passed;
            std::cout << "[PASS] " << t.name << "\n";
        } else {
            std::cout << "[FAIL] " << t.name << "\n";
        }
    }
    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
