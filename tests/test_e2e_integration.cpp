#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/live_kg.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/project_adapter_abi.h"
#include "cyber/rd_bridge_abi.h"
#include "cyber/target_oracle.hpp"

#include "scratch_root.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <sqlite3.h>

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

/* Sanitizer scaling. TSan instruments every load/store and keeps a shadow for
 * every touched byte, so the 16.67 ms 60-FPS budget, the 120 s MCP child
 * timeout and the 50 MiB idle-RSS gate all measure the instrumentation. The
 * native constants stay byte-identical; only TSan scales them. Measured on
 * this host, same sections: 50k-node LOD projection native 0.26 ms vs 11 ms
 * under TSan (~42x -> 64x budget); idle RSS native 14 MiB vs 52 MiB under
 * TSan (~3.7x -> 4x budget). The MCP root run under TSan took 63 s on one run
 * and exceeded 120 s on another while a scratch-cwd run needs 0.3 s, so its
 * timeout uses 8x (960 s) as a finite bound. */
#if defined(__SANITIZE_THREAD__)
constexpr bool kThreadSanitized = true;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
constexpr bool kThreadSanitized = true;
#else
constexpr bool kThreadSanitized = false;
#endif
#else
constexpr bool kThreadSanitized = false;
#endif
#if defined(__SANITIZE_ADDRESS__)
constexpr bool kAddressSanitized = true;
#else
constexpr bool kAddressSanitized = false;
#endif

double scaled(double native, double factor) { return kThreadSanitized ? native * factor : native; }

int g_pass   = 0;
int g_fail   = 0;
int g_nodata = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::cout << "  [PASS] " << name << "\n";
    } else {
        ++g_fail;
        std::cerr << "  [FAIL] " << name << "\n";
    }
}

/* ============================================================================
 * Bounded child execution.
 *
 * Every external command the suite spawns runs in its OWN process group with a
 * hard wall-clock deadline. A command that overruns is SIGTERMed, then
 * SIGKILLed after a short grace period, and reported as rc=124 with a typed
 * NODATA marker - the suite never waits forever on a daemon or a child that
 * ignores SIGTERM. The whole group is killed so a shell's grandchildren die too.
 * ========================================================================== */

constexpr int kCmdTimeoutS  = 30; /* default per-command deadline */
constexpr int kCmdKillGraceS = 2;  /* SIGTERM -> SIGKILL grace */

std::string run_cmd(const std::string& cmd, int* exit_code_out = nullptr,
                    int timeout_s = kCmdTimeoutS) {
    using clock = std::chrono::steady_clock;
    const auto started = clock::now();

    int fds[2];
    if (::pipe(fds) != 0) {
        if (exit_code_out) *exit_code_out = 127;
        return "NODATA:pipe-failed";
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        if (exit_code_out) *exit_code_out = 127;
        return "NODATA:fork-failed";
    }
    if (pid == 0) {
        /* Own process group: the parent can kill the shell AND its children. */
        ::setpgid(0, 0);
        ::close(fds[0]);
        ::dup2(fds[1], STDOUT_FILENO);
        ::dup2(fds[1], STDERR_FILENO);
        if (fds[1] > STDERR_FILENO) ::close(fds[1]);
        ::execl("/bin/sh", "sh", "-c", cmd.c_str(), static_cast<char*>(nullptr));
        ::_exit(127);
    }
    ::close(fds[1]);
    (void)::setpgid(pid, pid); /* race-free: the child did this too */
    const int flags = ::fcntl(fds[0], F_GETFL, 0);
    (void)::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK);

    const auto deadline = started + std::chrono::seconds(timeout_s);
    auto ms_left = [](clock::time_point tp) {
        const auto now = clock::now();
        if (now >= tp) return 0;
        return static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(tp - now).count());
    };

    std::string out;
    std::vector<char> buf(65536);
    int status          = 0;
    bool reaped         = false;
    bool eof            = false;
    bool timed_out      = false;
    bool term_sent      = false;
    bool kill_sent      = false;
    clock::time_point kill_deadline{};

    auto try_reap = [&]() {
        if (reaped) return;
        const pid_t w = ::waitpid(pid, &status, WNOHANG);
        if (w == pid) reaped = true;
    };

    while (!eof || !reaped) {
        if (!term_sent) {
            if (ms_left(deadline) == 0) {
                timed_out  = true;
                term_sent  = true;
                ::kill(-pid, SIGTERM);
                kill_deadline = clock::now() + std::chrono::seconds(kCmdKillGraceS);
            }
        } else if (!kill_sent && ms_left(kill_deadline) == 0) {
            ::kill(-pid, SIGKILL);
            kill_sent = true;
        }

        pollfd p{};
        p.fd     = fds[0];
        p.events = POLLIN;
        int poll_ms = 100;
        if (!term_sent) poll_ms = std::max(1, std::min(100, ms_left(deadline)));
        const int pr = ::poll(&p, 1, poll_ms);
        if (pr > 0) {
            const ssize_t n = ::read(fds[0], buf.data(), buf.size());
            if (n > 0) {
                out.append(buf.data(), static_cast<std::size_t>(n));
            } else if (n == 0) {
                eof = true;
            }
        }
        try_reap();
        if (reaped && !eof) {
            /* The shell is gone: drain what it left and stop instead of
             * waiting on a grandchild that still holds the pipe. Any
             * survivor of the group is killed. */
            for (;;) {
                const ssize_t n = ::read(fds[0], buf.data(), buf.size());
                if (n <= 0) break;
                out.append(buf.data(), static_cast<std::size_t>(n));
            }
            ::kill(-pid, SIGKILL);
            eof = true;
        }
    }
    ::close(fds[0]);
    if (!reaped) {
        (void)::waitpid(pid, &status, 0);
        reaped = true;
    }

    int rc = -1;
    if (timed_out) {
        rc = 124;
        out += "\nNODATA:timeout:" + std::to_string(timeout_s) + "s:" + cmd + "\n";
    } else if (WIFEXITED(status)) {
        rc = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        rc = 128 + WTERMSIG(status);
    }
    if (exit_code_out) *exit_code_out = rc;

    const double wall = std::chrono::duration<double>(clock::now() - started).count();
    std::cout << "  [cmd] rc=" << rc << (timed_out ? " TIMEOUT" : "") << " wall="
              << std::fixed << std::setprecision(2) << wall << "s: "
              << (cmd.size() > 100 ? cmd.substr(0, 100) + "..." : cmd) << "\n"
              << std::defaultfloat;
    return out;
}

size_t count_occurrences(const std::string& haystack, const std::string& needle) {
    size_t count = 0;
    size_t pos   = 0;
    while ((pos = haystack.find(needle, pos)) != std::string::npos) {
        ++count;
        pos += needle.size();
    }
    return count;
}

/* The JSON-RPC response line for one id, or "" when the server never answered.
 * cyber-mcp writes one message per line; searching for the id prefix (with its
 * trailing comma) tolerates stray stderr text before the message. */
std::string mcp_response_line(const std::string& transcript, int id) {
    const std::string prefix = "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(id) + ",";
    const size_t pos = transcript.find(prefix);
    if (pos == std::string::npos) return {};
    const size_t nl = transcript.find('\n', pos);
    return transcript.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
}

/* Tool names advertised by a tools/list response, in wire order. */
std::vector<std::string> mcp_advertised_names(const std::string& list_line) {
    std::vector<std::string> names;
    const std::string tools_key = "\"tools\":[";
    size_t pos = list_line.find(tools_key);
    if (pos == std::string::npos) return names;
    pos += tools_key.size();
    const std::string name_key = "\"name\":\"";
    while ((pos = list_line.find(name_key, pos)) != std::string::npos) {
        pos += name_key.size();
        const size_t end = list_line.find('"', pos);
        if (end == std::string::npos) break;
        names.push_back(list_line.substr(pos, end - pos));
        pos = end + 1;
    }
    return names;
}

/* The catalog resolution state carried by tools/list (_meta.catalog) and
 * harness_status (structuredContent.catalog): OK:<authority> or
 * NODATA:<reason>. Empty when the field is absent. */
std::string mcp_catalog_state(const std::string& line) {
    const std::string key = "\"catalog\":{\"state\":\"";
    const size_t pos = line.find(key);
    if (pos == std::string::npos) return {};
    const size_t start = pos + key.size();
    const size_t end = line.find('"', start);
    return end == std::string::npos ? std::string() : line.substr(start, end - start);
}

/* Number of entries in the v3 catalog's top-level `tools` array, counted from
 * the file at runtime: the suite never hardcodes the catalog size. */
size_t count_catalog_tools(const std::filesystem::path& catalog_path) {
    std::ifstream ifs(catalog_path, std::ios::binary);
    if (!ifs) return 0;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string text = oss.str();
    const std::string key = "\"tools\"";
    const size_t kpos = text.find(key);
    if (kpos == std::string::npos) return 0;
    size_t i = text.find('[', kpos + key.size());
    if (i == std::string::npos) return 0;
    size_t count = 0;
    int depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (; i < text.size(); ++i) {
        const char c = text[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '[') {
            ++depth;
        } else if (c == ']') {
            if (--depth == 0) break;
        } else if (c == '{') {
            if (depth == 1) ++count;
            ++depth;
        } else if (c == '}') {
            --depth;
        }
    }
    return count;
}

/* Run initialize + tools/list from `cwd` and return the raw transcript. */
std::string mcp_list_from(const std::string& cwd, const std::string& mcp_abs,
                          const std::string& extra_args, int* rc, int timeout_s,
                          const std::string& env = {}) {
    return run_cmd("cd '" + cwd + "' && printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\\n"
                   "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\\n' | " +
                   (env.empty() ? std::string{} : env + " ") + "'" +
                   mcp_abs + "'" + extra_args,
                   rc, timeout_s);
}

std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

void write_text(const std::filesystem::path& p, const std::string& content) {
    std::filesystem::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

/* A private control ledger for the chat intent checks. `cyber chat` reads
 * --control-db read-only, so task lookup must not depend on the shared
 * build/cyberd_control.db existing: a clean build directory made the old check
 * fail with NODATA:control-db-absent instead of the intended task-absent. */
bool seed_control_db(const std::filesystem::path& path) {
    std::filesystem::create_directories(path.parent_path());
    sqlite3* db = nullptr;
    if (sqlite3_open(path.string().c_str(), &db) != SQLITE_OK) {
        if (db != nullptr) sqlite3_close(db);
        return false;
    }
    const char* sql =
        "PRAGMA journal_mode=DELETE;"
        "CREATE TABLE IF NOT EXISTS tasks(task_id TEXT PRIMARY KEY, phase TEXT, status TEXT,"
        " target_path TEXT, attempts INTEGER, result_sha256 TEXT, updated_ns INTEGER);"
        "CREATE TABLE IF NOT EXISTS events(event_kind TEXT, ts_ns INTEGER);"
        "INSERT OR REPLACE INTO tasks VALUES('TASK-E2E-1','PHASE_TEST','READY','src/x.cpp',1,"
        "'abc',10);";
    char* errmsg = nullptr;
    const bool ok = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg) == SQLITE_OK;
    if (errmsg != nullptr) sqlite3_free(errmsg);
    sqlite3_close(db);
    return ok;
}

/* ============================================================================
 * Hermetic path resolution.
 *
 * The live sub-tests (CLI, daemon, MCP) must exercise the binaries built from
 * THIS tree next to THIS test executable. A shared ./build/cyber from an older
 * build made the suite green while measuring a stale CLI, and a private
 * BUILD_DIR without that path made it red with rc=127. Both are one bug: a
 * hard-coded relative binary path. Resolution order:
 *   1. $CYBER_<TOOL>_BIN  explicit override (installed layout, debugging)
 *   2. $CYBER_BUILD_DIR  the build directory handed in by the caller
 *   3. the directory holding this executable (/proc/self/exe) - the build dir
 *      the test was linked in, so test and tool always come from one build
 *   4. no ./build fallback: an unresolved tool is typed NODATA, never a
 *      silently reused stale binary.
 * ========================================================================== */
std::filesystem::path self_exe_dir() {
    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec || self.empty()) return {};
    return self.parent_path();
}

std::string resolve_tool(const char* tool, const char* env_override) {
    if (const char* env = std::getenv(env_override); env != nullptr && env[0] != '\0') {
        return env;
    }
    if (const char* bd = std::getenv("CYBER_BUILD_DIR"); bd != nullptr && bd[0] != '\0') {
        return (std::filesystem::path(bd) / tool).string();
    }
    const std::filesystem::path dir = self_exe_dir();
    if (!dir.empty()) return (dir / tool).string();
    return {};
}

bool tool_available(const std::string& path) {
    return !path.empty() && ::access(path.c_str(), X_OK) == 0;
}

/* Typed absence for a sub-test that cannot run: counted and printed apart from
 * passes and failures - it is never a pass. */
void nodata(const char* reason, const std::string& detail) {
    ++g_nodata;
    std::cout << "  [NODATA] " << reason << (detail.empty() ? "" : ": ") << detail << "\n";
}

/* Repository root independent of the cwd: $CYBER_HARNESS_ROOT, else the cwd
 * walk-up of test_support::harness_root(), else walk up from this executable
 * (running the suite from /tmp must not change its answers). */
std::filesystem::path harness_root_hermetic() {
    const std::string from_cwd = test_support::harness_root();
    if (from_cwd != ".") return from_cwd;
    std::error_code ec;
    std::filesystem::path dir = self_exe_dir();
    while (!dir.empty()) {
        if (std::filesystem::exists(dir / "CMakeLists.txt", ec) &&
            std::filesystem::is_directory(dir / "include" / "cyber", ec)) {
            return dir;
        }
        const std::filesystem::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    return ".";
}

/* ============================================================================
 * E2E seal fixture: a minimal, standalone, winnable project.
 *
 * The harness's own "hello world that seals": a correct-but-slow dot product,
 * a covering test that asserts exact values on several shapes (so mutants die),
 * a bench TU that prints the pipeline's `metric_ns=` contract, and a Makefile
 * that builds the library, the test and the bench. It is generated at runtime
 * under /tmp/opencode; no file in this repository is touched.
 * ========================================================================== */

const char* kFixtureHeader = R"FIX(
#pragma once

#include <cstddef>
#include <cstdint>

/* Sum of elementwise products with exact int64 accumulation. */
int64_t dot(const int32_t* a, const int32_t* b, size_t n);
)FIX";

const char* kFixtureSourceSlow = R"FIX(
#include "seal_fixture.hpp"

int64_t dot(const int32_t* a, const int32_t* b, size_t n) {
    int64_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        sum += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i]);
    }
    return sum;
}
)FIX";

/* The candidate the synthesizer returns: four independent accumulators plus an
 * exact tail loop. Integer addition is associative, so the result is bit-exact
 * for every n; it is only faster. */
const char* kFixtureSourceFast = R"FIX(
#include "seal_fixture.hpp"

int64_t dot(const int32_t* a, const int32_t* b, size_t n) {
    if (n == 0) return 0;
    if (n == 1) return static_cast<int64_t>(a[0]) * static_cast<int64_t>(b[0]);
    int64_t s0 = 0;
    int64_t s1 = 0;
    int64_t s2 = 0;
    int64_t s3 = 0;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        s0 += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i]);
        s1 += static_cast<int64_t>(a[i + 1]) * static_cast<int64_t>(b[i + 1]);
        s2 += static_cast<int64_t>(a[i + 2]) * static_cast<int64_t>(b[i + 2]);
        s3 += static_cast<int64_t>(a[i + 3]) * static_cast<int64_t>(b[i + 3]);
    }
    for (; i < n; ++i) {
        s0 += static_cast<int64_t>(a[i]) * static_cast<int64_t>(b[i]);
    }
    return s0 + s1 + s2 + s3;
}
)FIX";

const char* kFixtureBenchUtil = R"FIX(
#pragma once

#include "seal_fixture.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace fixture {

inline std::vector<int32_t> make_input(size_t n, uint32_t seed, int32_t mod) {
    std::vector<int32_t> v(n);
    uint32_t s = seed;
    for (size_t i = 0; i < n; ++i) {
        s = s * 1664525u + 1013904223u;
        v[i] = static_cast<int32_t>(s % static_cast<uint32_t>(mod)) - mod / 2;
    }
    return v;
}

/* Best-of-five steady_clock timing of `reps` dot() calls. */
inline double measure_dot_ns(const int32_t* a, const int32_t* b, size_t n, int reps) {
    double best = 1e18;
    for (int trial = 0; trial < 5; ++trial) {
        int64_t acc = 0;
        const auto t0 = std::chrono::steady_clock::now();
        for (int r = 0; r < reps; ++r) acc += dot(a, b, n);
        const auto t1 = std::chrono::steady_clock::now();
        volatile int64_t sink = acc;
        (void)sink;
        const double ns = std::chrono::duration<double, std::nano>(t1 - t0).count();
        if (ns < best) best = ns;
    }
    return best;
}

inline int run_bench() {
    constexpr size_t kLen = 4096;
    constexpr int kReps = 256;
    const std::vector<int32_t> a = make_input(kLen, 0xC0FFEEu, 1000);
    const std::vector<int32_t> b = make_input(kLen, 0xBADC0DEu, 1000);
    const double ns = measure_dot_ns(a.data(), b.data(), kLen, kReps);
    std::printf("metric_ns=%.1f\n", ns);
    return 0;
}

} // namespace fixture
)FIX";

/* The covering test is compiled once per mutant, so it stays deliberately
 * light: no <chrono>/<vector> templates. The bench path prints the same
 * `metric_ns=` contract using clock_gettime. */
const char* kFixtureCoveringTest = R"FIX(
#include "seal_fixture.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace {

int failures = 0;

void expect_eq(int64_t actual, int64_t expected, const char* what) {
    if (actual != expected) {
        std::fprintf(stderr, "FAIL %s: got %lld want %lld\n", what,
                     static_cast<long long>(actual), static_cast<long long>(expected));
        ++failures;
    }
}

int run_bench() {
    static int32_t a[4096], b[4096];
    for (int i = 0; i < 4096; ++i) {
        a[i] = i * 7 - 1000;
        b[i] = i * 13 - 500;
    }
    timespec t0{}, t1{};
    ::clock_gettime(CLOCK_MONOTONIC, &t0);
    volatile int64_t sink = 0;
    constexpr int kReps = 256;
    for (int r = 0; r < kReps; ++r) sink += dot(a, b, 4096);
    ::clock_gettime(CLOCK_MONOTONIC, &t1);
    const double ns = static_cast<double>(t1.tv_sec - t0.tv_sec) * 1e9 +
                      static_cast<double>(t1.tv_nsec - t0.tv_nsec);
    std::printf("metric_ns=%.1f\n", ns);
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    {
        const int32_t a[] = {1, 2, 3};
        const int32_t b[] = {4, 5, 6};
        expect_eq(dot(a, b, 0), 0, "n=0");
        expect_eq(dot(a, b, 1), 4, "n=1");
        expect_eq(dot(a, b, 3), 32, "n=3");
    }
    {
        const int32_t a[] = {7, -3, 0, 11, 5};
        const int32_t b[] = {-2, 4, 9, 1, -6};
        expect_eq(dot(a, b, 5), -45, "n=5 mixed signs");
    }
    {
        const int32_t a[] = {1, 2, 3, 4, 5, 6, 7, 8};
        const int32_t b[] = {8, 7, 6, 5, 4, 3, 2, 1};
        expect_eq(dot(a, b, 8), 120, "n=8");
    }
    {
        const int32_t big = 46341; /* 46341^2 = 2147488281 > INT32_MAX */
        const int32_t a[] = {big, big, big, big, big, big, big};
        const int32_t b[] = {big, big, big, big, big, big, big};
        expect_eq(dot(a, b, 7), 7LL * 2147488281LL, "n=7 widening");
    }
    if (argc > 1 && std::strcmp(argv[1], "--bench") == 0) {
        return run_bench();
    }
    if (failures == 0) std::puts("dot: all covering checks passed");
    return failures == 0 ? 0 : 1;
}
)FIX";

const char* kFixtureBenchTu = R"FIX(
#include "bench_util.hpp"

int main() { return fixture::run_bench(); }
)FIX";

const char* kFixtureMakefile =
    "CXX ?= g++\n"
    "CXXFLAGS ?= -std=c++23 -O2 -Wall -Wextra -Werror\n"
    "BUILD := build\n"
    ".PHONY: all check clean\n"
    "all: $(BUILD)/libdot.a $(BUILD)/test_dot $(BUILD)/bench_dot\n"
    "$(BUILD):\n"
    "\tmkdir -p $(BUILD)\n"
    "$(BUILD)/dot.o: src/dot.cpp include/seal_fixture.hpp | $(BUILD)\n"
    "\t$(CXX) $(CXXFLAGS) -Iinclude -c $< -o $@\n"
    "$(BUILD)/libdot.a: $(BUILD)/dot.o\n"
    "\tar rcs $@ $<\n"
    "$(BUILD)/test_dot: tests/test_dot.cpp $(BUILD)/libdot.a include/seal_fixture.hpp include/bench_util.hpp\n"
    "\t$(CXX) $(CXXFLAGS) -Iinclude $< $(BUILD)/libdot.a -o $@\n"
    "$(BUILD)/bench_dot: bench/bench_dot.cpp $(BUILD)/libdot.a include/seal_fixture.hpp include/bench_util.hpp\n"
    "\t$(CXX) $(CXXFLAGS) -Iinclude $< $(BUILD)/libdot.a -o $@\n"
    "check: all\n"
    "\t$(BUILD)/test_dot\n"
    "\t$(BUILD)/bench_dot\n"
    "clean:\n"
    "\trm -rf $(BUILD)\n";

/* Drive the real 7-phase pipeline against the fixture. The outcome is either a
 * genuine seal (observed, never asserted into existence) or a fully typed
 * refusal; a crash or a fake pass is a failure. */
void test_e2e_seal_cycle() {
    namespace fs = std::filesystem;
    using namespace cyber::pipeline;

    std::cout << "\n--- E2E seal: fixture project through the real 7-phase pipeline ---\n";
    const fs::path root = fs::path(kScratch + "/e2e_seal");
    std::error_code ec;
    fs::remove_all(root, ec);
    write_text(root / "Makefile", kFixtureMakefile);
    write_text(root / "include/seal_fixture.hpp", kFixtureHeader);
    write_text(root / "src/dot.cpp", kFixtureSourceSlow);
    write_text(root / "tests/test_dot.cpp", kFixtureCoveringTest);
    write_text(root / "include/bench_util.hpp", kFixtureBenchUtil);
    write_text(root / "bench/bench_dot.cpp", kFixtureBenchTu);

    /* The fixture must stand on its own before the pipeline touches it. */
    int rc = -1;
    const std::string make_out = run_cmd("make -s -C '" + root.string() + "' all", &rc, 60);
    check(rc == 0, "E2E seal fixture: make builds library, covering test and bench");
    if (rc != 0) {
        std::cerr << make_out << "\n";
        return;
    }
    (void)run_cmd("'" + (root / "build/test_dot").string() + "'", &rc, 30);
    check(rc == 0, "E2E seal fixture: covering test passes on the baseline");
    const std::string bench_out =
        run_cmd("'" + (root / "build/bench_dot").string() + "'", &rc, 30);
    check(rc == 0 && bench_out.find("metric_ns=") != std::string::npos,
          "E2E seal fixture: bench TU prints the metric_ns contract");

    /* Probe build dir the pipeline expects: libcyber_harness.so + test-status.
     * The library is resolved next to this executable only - a ./build
     * fallback could stage a stale library from another build. */
    const fs::path exe_dir = self_exe_dir();
    const fs::path probe = root / "probe_build";
    fs::create_directories(probe, ec);
    bool have_lib = false;
    if (!exe_dir.empty()) {
        std::error_code e2;
        const fs::path cand = exe_dir / "libcyber_harness.so";
        if (fs::is_regular_file(cand, e2)) {
            fs::copy_file(cand, probe / "libcyber_harness.so",
                          fs::copy_options::overwrite_existing, e2);
            have_lib = !e2;
        }
    }
    check(have_lib, "E2E seal: libcyber_harness.so staged for the pipeline probe build dir");
    if (!have_lib) return;
    /* Private scratch probe dir under the per-process scratch root (root is
     * removed at the top of this test), never the repo build dir: the marker
     * exists only to exercise the pipeline's P0 green-status gate. */
    write_text(probe / "test-status.json",
               "{\"status\":\"pass\",\"generated_by\":\"test_e2e_integration\"}\n");

    /* Resolve the real oracle for the fixture symbol. */
    cyber::oracle::OracleOptions oopt;
    oopt.repo_root = root.string();
    oopt.tests_dir = "tests";
    oopt.build_dir = probe.string();
    oopt.scratch_dir = (root / ".cyber" / "oracle").string();
    oopt.compile_flags = "-std=c++23 -O2 -I" + (root / "include").string();
    std::string oracle_err;
    const cyber::oracle::Oracle oracle =
        cyber::oracle::resolve_oracle("src/dot.cpp", "dot", oopt, &oracle_err);
    std::cout << "  oracle: ok=" << (oracle.ok ? 1 : 0) << " sha256=" << oracle.sha256
              << " covering=" << oracle.covering_tests.size()
              << " bench=" << (oracle.bench_cmd.empty() ? std::string("<typed-nodata>")
                                                       : oracle.bench_cmd)
              << " bench_reason=" << oracle.bench_reason << "\n";
    if (!oracle.ok) std::cout << "  oracle: reason=" << oracle.reason << " err=" << oracle_err << "\n";
    check(oracle.ok, "E2E seal: oracle resolves for the fixture dot()");
    if (!oracle.ok) return;

    alignas(64) CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    PipelineConfig cfg;
    cfg.repo_root = root.string();
    cfg.db_path = (root / ".cyber" / "cyber.db").string();
    cfg.project_id = "e2e_seal_fixture";
    cfg.git_rev = std::string(40, 'a');
    cfg.producer_sha256 = std::string(64, 'b');
    cfg.build_dir = probe.string();
    cfg.telemetry_ring = &ring;
    cfg.min_mutation_kill_rate = 0.85;
    cfg.protected_oracle_paths = {fs::absolute(root / "tests/test_dot.cpp").string()};

    AutonomousPipeline pipeline(cfg);
    const std::string candidate = kFixtureSourceFast;
    CycleRequest req;
    req.plan_id = "PLAN-E2E-SEAL";
    req.goal = "correctness: preserve exact dot product results";
    req.target_file = "src/dot.cpp";
    req.target_symbol = "dot";
    req.compile_cmd_template = oracle.compile_cmd;
    req.test_cmd_template = oracle.test_cmd;
    req.bench_cmd_template = "{BIN} --bench";
    req.mutation_work_dir = (root / "mut_work").string();
    req.tost_bench_runs = 8;
    req.require_oracle = true;
    req.oracle_sha256 = oracle.sha256;
    req.oracle_covering_tests = oracle.covering_tests;
    req.synthesizer = [candidate](const cyber::kg::CognitivePacket&, const std::string&) {
        SynthesisCandidateInput c;
        c.candidate_id = "e2e_seal_unrolled_dot";
        c.code_tokens = {"four independent accumulators, exact tail"};
        c.full_patched_file = candidate;
        c.prm_score = 0.95;
        return std::vector<SynthesisCandidateInput>{c};
    };

    const CycleResult res = pipeline.run_cycle(req);
    std::cout << "  cycle: sealed=" << (res.sealed ? 1 : 0)
              << " mutation=" << res.mutation_report.verdict
              << " kill_rate=" << res.mutation_report.kill_rate
              << " adjusted=" << res.mutation_report.adjusted_kill_rate
              << " compiled=" << res.mutation_report.compiled_mutants
              << " tost=" << res.tost_decision.verdict
              << " goal_kind=" << cyber::metrology::to_string(res.tost_decision.goal_kind)
              << " rule=" << res.tost_decision.rule_applied << "\n";

    for (const auto& f : res.fortress_report.findings) {
        std::cout << "  fortress: " << f.vector_code << " " << f.evidence << "\n";
    }

    if (!res.tost_decision.axes.empty()) {
        const auto& ax = res.tost_decision.axes.front();
        std::cout << "  bench axis: " << ax.axis_name << " mean_delta_ns=" << ax.mean_delta
                  << " ci=[" << ax.ci_lo << "," << ax.ci_hi << "] p_tost=" << ax.p_tost
                  << " moved_beyond_mde=" << (ax.moved_beyond_mde ? 1 : 0) << "\n";
    }

    if (res.sealed) {
        check(res.sealed, "E2E seal: pipeline SEALED the fixture optimization");
        check(res.tost_decision.verdict == "ADOPTED", "E2E seal: bench axis verdict is ADOPTED");
        check(!res.tost_decision.axes.empty(), "E2E seal: TOST produced a measured bench axis");
        if (!res.tost_decision.axes.empty()) {
            const auto& ax = res.tost_decision.axes.front();
            check(!ax.regressed, "E2E seal: bench metric improved or stayed within the MDE");
        }

        /* The sealed source must still satisfy the covering test. */
        const fs::path verify_bin = root / "build" / "verify_after_seal";
        std::string verify_cmd = replace_all(oracle.compile_cmd, "{SRC}",
                                             (root / "src/dot.cpp").string());
        verify_cmd = replace_all(verify_cmd, "{BIN}", verify_bin.string());
        (void)run_cmd(verify_cmd, &rc, 60);
        check(rc == 0, "E2E seal: sealed source still compiles with the covering test");
        if (rc == 0) {
            (void)run_cmd("'" + verify_bin.string() + "'", &rc, 30);
            check(rc == 0, "E2E seal: sealed source still passes the covering test");
        }
    } else {
        std::vector<std::string> reasons = res.nodata_reasons;
        if (!res.baseline.reason.empty()) reasons.push_back("baseline:" + res.baseline.reason);
        if (!res.error_message.empty()) reasons.push_back("error:" + res.error_message);
        bool bench_unavailable = false;
        bool no_oracle = false;
        std::cout << "  refusal reasons:\n";
        for (const auto& r : reasons) {
            std::cout << "    - " << r << "\n";
            if (r.find("bench-unavailable") != std::string::npos) bench_unavailable = true;
            if (r.find("no-oracle") != std::string::npos) no_oracle = true;
        }
        check(!bench_unavailable, "E2E seal: refusal is not due to a missing bench workload");
        check(!no_oracle, "E2E seal: refusal is not due to an unresolved oracle");
        check(!reasons.empty(), "E2E seal: the refusal is fully typed (no silent failure)");
    }
}

} // namespace

int main() {
    std::cout << "=== Cybernetic Harness v2 End-to-End Integration Suite ===\n";
    std::filesystem::create_directories(kScratch + "/e2e");

    /* Cut-wire canary for the bounded runner: a child that IGNORES SIGTERM is
     * SIGKILLed after the grace period and reported as a typed timeout, never
     * waited on. This proves the bound instead of asserting it. */
    {
        const auto cw_t0 = std::chrono::steady_clock::now();
        int cw_rc = -1;
        const std::string cw_out = run_cmd("trap '' TERM; sleep 30", &cw_rc, 1);
        const double cw_s =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - cw_t0).count();
        check(cw_rc == 124 && cw_s < 6.0 && cw_out.find("NODATA:timeout:1s:") != std::string::npos,
              "cut-wire: a SIGTERM-ignoring child is killed and reported, not waited on");
    }

    /* 1. Shared Library Export & ABI Parity Check (dlopen + C# LibraryImport + Tesseract ABI)
     *
     * Inspect the EXACT image this executable is already linked against, never a
     * second build of the same soname.  Mapping another libcyber_harness.so
     * (e.g. the release one from an ASan run linked against build/asan2) gives
     * two copies of every global whose symbols are preempted by the first, so
     * the non-trivially-destructible statics (kPlan30Cutwires) are destructed
     * twice at exit and double-free.  Resolve the loaded path via dladdr on a
     * dlsym'd symbol, then dlopen that same file (glibc dedups by inode). */
    /* Same hermetic rule: the fallback is the library next to this test, never
     * the shared ./build image (dladdr normally supplies the loaded path). */
    const std::filesystem::path self_dir = self_exe_dir();
    std::string lib_path = self_dir.empty()
                               ? std::string("libcyber_harness.so")
                               : (self_dir / "libcyber_harness.so").string();
    if (void* abi_sym = ::dlsym(RTLD_DEFAULT, "cyber_abi_version")) {
        Dl_info info{};
        if (::dladdr(abi_sym, &info) != 0 && info.dli_fname != nullptr && info.dli_fname[0] != '\0') {
            lib_path = info.dli_fname;
        }
    }
    void* lib = ::dlopen(lib_path.c_str(), RTLD_NOW);
    const std::string dlopen_check = "dlopen(" + lib_path + ")";
    check(lib != nullptr, dlopen_check.c_str());
    if (lib) {
        const char* required_syms[] = {
            "cyber_abi_version",
            "cyber_shm_attach",
            "cyber_shm_detach",
            "cyber_ring_push",
            "cyber_ring_pop_batch",
            "cyber_kg_blast_radius_avx2",
            "cyber_kg_project_lod_avx2",
            "cyber_control_submit",
            "cyber_tesseract_project_summary",
            "cyber_project_discover",
            "cyber_project_register_pack",
            "cyber_project_compute_liveness",
            "rd_submit_objective",
            "rd_schedule_window",
            "rd_stream_events",
            "rd_approve_or_redirect"
        };
        bool all_syms = true;
        for (const char* s : required_syms) {
            if (!::dlsym(lib, s)) {
                std::cerr << "Missing exported symbol: " << s << "\n";
                all_syms = false;
            }
        }
        check(all_syms, "All 16 C ABI symbols (15 existing + cyber_tesseract_project_summary) exported in libcyber_harness.so");
        ::dlclose(lib);
    }

    /* 2. Direct ABI version, SPSC Ring zero-copy push/pop, AVX2 50k LOD projection */
    check(cyber_abi_version() == CYBER_HARNESS_ABI_VERSION, "cyber_abi_version() == 0x00020000");

    void* ring_ptr = nullptr;
    uint64_t ring_bytes = 0;
    const std::string shm_file = kScratch + "/e2e/e2e_test_ring.shm";
    std::filesystem::remove(shm_file);
    check(cyber_shm_attach(shm_file.c_str(), &ring_ptr, &ring_bytes) == 0 && ring_bytes == sizeof(CyberSpscRing),
          "cyber_shm_attach() maps 64B-aligned CyberSpscRing");

    auto* ring = static_cast<CyberSpscRing*>(ring_ptr);
    CyberTelemetryFrame tf{};
    tf.lamport_seq = 1;
    tf.ts_ns       = cyber::core::now_ns();
    tf.event_kind  = CYBER_EVT_SEAL;
    tf.source_cid  = 42;
    tf.target_cid  = 99;
    tf.flags       = CYBER_FLAG_AVX2_PARITY;
    tf.metric_q16  = 65536;
    check(cyber_ring_push(ring, &tf) == 0, "cyber_ring_push() succeeds");

    CyberTelemetryFrame popped[4]{};
    int popped_n = cyber_ring_pop_batch(ring, popped, 4);
    check(popped_n == 1 && popped[0].source_cid == 42 && popped[0].crc32c != 0,
          "cyber_ring_pop_batch() returns frame with valid hardware SSE4.2 CRC32C");
    check(cyber_shm_detach(ring_ptr, ring_bytes) == 0, "cyber_shm_detach() succeeds");

    /* Benchmark 50,000-node AVX2 Dyson LOD projection (must be <16.67ms for 60 FPS!) */
    const float cam_ident[16] = {
        1, 0, 0, 0,
        0, 1, 0, 0,
        0, 0, 1, 100.0f,
        0, 0, 0.01f, 1.0f
    };
    std::vector<CyberScreenVertex> verts(50000);
    int proj_n = 0;
    double lod_ms = 1e18;
    for (int trial = 0; trial < 5; ++trial) {
        const auto t0 = std::chrono::steady_clock::now();
        proj_n = cyber_kg_project_lod_avx2(cam_ident, 50000, verts.data());
        const auto t1 = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        if (ms < lod_ms) lod_ms = ms;
    }
    std::cout << "  [INFO] 50,000-node AVX2 Dyson LOD projection (best of 5): " << lod_ms << " ms\n";
    check(proj_n == 50000 && lod_ms < scaled(16.67, 64.0), "cyber_kg_project_lod_avx2() projects 50k nodes under 60 FPS budget (<16.67ms)");

    uint32_t blast[32]{};
    int blast_n = cyber_kg_blast_radius_avx2(42, 3, blast, 32);
    check(blast_n > 0 && blast_n <= 32, "cyber_kg_blast_radius_avx2() returns k-hop impacted CIDs");

    char receipt_buf[2048]{};
    const std::string unsigned_cmd = "{\"verb\":\"PAUSE\",\"signer\":\"operator\"}";
    check(cyber_control_submit(unsigned_cmd.c_str(), static_cast<uint32_t>(unsigned_cmd.size()), receipt_buf, sizeof(receipt_buf)) <= 0 &&
          std::strstr(receipt_buf, "NODATA") != nullptr &&
          std::strstr(receipt_buf, "ACCEPTED") == nullptr,
          "cyber_control_submit() rejects unsigned commands with a NODATA receipt");

    /* A signed control command is ACCEPTED only when its HMAC verifies, so
     * provision a throwaway operator key OUTSIDE the repo (mode 600), sign a
     * real envelope with the shipped signer, and remove key + env afterwards.
     * A shape-only signature must still be refused as key-unavailable. */
    const std::string shape_cmd =
        "{\"verb\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" + std::string(64, 'a') + "\"}";
    check(cyber_control_submit(shape_cmd.c_str(), static_cast<uint32_t>(shape_cmd.size()), receipt_buf, sizeof(receipt_buf)) <= 0 &&
          std::strstr(receipt_buf, "ACCEPTED") == nullptr,
          "cyber_control_submit() refuses a shape-only signature without a key");

    const std::string op_key = kScratch + "/e2e/operator.key";
    {
        std::ofstream kf(op_key, std::ios::binary | std::ios::trunc);
        kf << "e2e-operator-key-0123456789abcdef";
    }
    std::filesystem::permissions(op_key, std::filesystem::perms::owner_read |
                                             std::filesystem::perms::owner_write);
    ::setenv("CYBER_OPERATOR_KEY_FILE", op_key.c_str(), 1);
    const auto signed_env =
        cyber::auth::sign_envelope(cyber::auth::canonical_control_payload("PAUSE", "operator"), 0);
    check(signed_env.has_value(), "E2E: the shipped signer produces an HMAC envelope");
    const std::string signed_cmd =
        "{\"verb\":\"PAUSE\",\"signer\":\"operator\",\"signature\":\"" +
        (signed_env ? signed_env->hmac_sha256_hex : std::string()) + "\"}";
    check(cyber_control_submit(signed_cmd.c_str(), static_cast<uint32_t>(signed_cmd.size()), receipt_buf, sizeof(receipt_buf)) > 0 &&
          std::strstr(receipt_buf, "cyber.receipt.v3") != nullptr &&
          std::strstr(receipt_buf, "ACCEPTED") != nullptr,
          "cyber_control_submit() accepts a verified HMAC-signed command and returns cyber.receipt.v3");
    ::unsetenv("CYBER_OPERATOR_KEY_FILE");
    std::filesystem::remove(op_key);

    /* 3. Two-Harness Bridge ABI (rd_bridge_abi.h) */
    CyberRdObjective obj{};
    std::strncpy(obj.objective_id, "OBJ-E2E-1", sizeof(obj.objective_id) - 1);
    std::strncpy(obj.project_id, "e2e-proj", sizeof(obj.project_id) - 1);
    std::strncpy(obj.metric_id, "verify.mull_kill_rate", sizeof(obj.metric_id) - 1);
    obj.target_value = 0.90;
    obj.mde = 0.02;
    check(rd_submit_objective(&obj, receipt_buf, sizeof(receipt_buf)) == 0, "rd_submit_objective() succeeds");

    CyberRdScheduleWindow win{};
    win.start_ns = 1000;
    win.end_ns   = 2000;
    win.max_wip  = 8;
    check(rd_schedule_window(&win) == 0, "rd_schedule_window() succeeds");
    check(rd_approve_or_redirect("OBJ-E2E-1", 1, nullptr) == 0, "rd_approve_or_redirect() succeeds");

    int streamed = 0;
    auto cb = [](const char*, uint32_t, void* ctx) { (*static_cast<int*>(ctx))++; };
    check(rd_stream_events(1, cb, &streamed) >= 3 && streamed >= 3, "rd_stream_events() streams all 3 bridge events");

    /* 4. Live Dynamic inotify SemanticLatticeDaemon + Tesseract + DeepSymbolGraph + HPC Audit + Minimax GAN */
    {
        const std::filesystem::path tmp_repo = kScratch + "/e2e/live_tesseract_repo";
        std::filesystem::remove_all(tmp_repo);
        std::filesystem::create_directories(tmp_repo);

        {
            std::ofstream hdr(tmp_repo / "hot_types.hpp");
            hdr << "#pragma once\n"
                << "#include <cstdint>\n"
                << "#define HOT_STRIDE 64\n"
                << "namespace e2e_ns {\n"
                << "struct StraddlePacket {\n"
                << "    uint8_t pad[60];\n"
                << "    uint64_t hot_counter;\n"
                << "};\n"
                << "class WorkerEngine {\n"
                << "public:\n"
                << "    int run_batch(int n);\n"
                << "};\n"
                << "} // namespace e2e_ns\n";
        }
        {
            std::ofstream src(tmp_repo / "worker.cpp");
            src << "#include \"hot_types.hpp\"\n"
                << "#include <vector>\n"
                << "#include <unistd.h>\n"
                << "namespace e2e_ns {\n"
                << "int WorkerEngine::run_batch(int n) {\n"
                << "    int acc = 0;\n"
                << "    for (int i = 0; i < n; ++i) {\n"
                << "        int* p = new int(i);\n"
                << "        ::write(1, p, sizeof(int));\n"
                << "        acc += *p;\n"
                << "        delete p;\n"
                << "    }\n"
                << "    return acc;\n"
                << "}\n"
                << "} // namespace e2e_ns\n";
        }

        cyber::kg::SemanticLatticeDaemon daemon(tmp_repo.string(), "e2e_live");
        check(daemon.start(), "SemanticLatticeDaemon::start() initializes inotify + Tesseract + DeepSymbolGraph");
        cyber::kg::LiveKgRegistry::global().register_daemon("e2e_live", &daemon, true);

        const auto& dg = daemon.deep_symbol_graph();
        bool saw_hdr = false, saw_struct = false, saw_class = false, saw_field = false, saw_macro = false, saw_fn = false;
        for (const auto& n : dg.nodes) {
            if (n.kind == cyber::hpc::SymbolKind::Header) saw_hdr = true;
            if (n.kind == cyber::hpc::SymbolKind::Struct) saw_struct = true;
            if (n.kind == cyber::hpc::SymbolKind::Class)  saw_class = true;
            if (n.kind == cyber::hpc::SymbolKind::Field)  saw_field = true;
            if (n.kind == cyber::hpc::SymbolKind::Macro)  saw_macro = true;
            if (n.kind == cyber::hpc::SymbolKind::Function || n.kind == cyber::hpc::SymbolKind::Method) saw_fn = true;
        }
        check(saw_hdr && saw_struct && saw_class && saw_field && saw_macro && saw_fn,
              "Live SemanticLatticeDaemon ingests headers, structs, classes, fields, macros, and functions");

        const uint64_t gen_before = daemon.tesseract_root().current_generation_id();
        const std::string sha_before = daemon.tesseract_root().current_sha256();
        check(gen_before >= 1 && sha_before.size() == 64,
              "TesseractUniverseRoot committed initial generation with 64-hex Merkle SHA-256");

        char proj_json[1024]{};
        int proj_len = cyber_tesseract_project_summary(4, proj_json, sizeof(proj_json));
        check(proj_len > 0 &&
              std::strstr(proj_json, "\"generation_id\":") != nullptr &&
              std::strstr(proj_json, "\"receipt_sha256\":") != nullptr &&
              std::strstr(proj_json, "\"status\":\"OK\"") != nullptr,
              "cyber_tesseract_project_summary() returns live Tesseract generation & ProjectionLossReceipt JSON");

        // Trigger a live file edit and confirm inotify advances Tesseract generation (zero staleness!)
        const uint64_t epoch_before = daemon.graph_epoch();
        {
            std::ofstream src(tmp_repo / "worker.cpp", std::ios::app);
            src << "\nint live_added_helper(int x) { return x * 2; }\n";
        }
        const bool woke = daemon.wait_for_epoch(epoch_before + 1, 3000);
        const uint64_t gen_after_edit = daemon.tesseract_root().current_generation_id();
        const std::string sha_after_edit = daemon.tesseract_root().current_sha256();
        check(woke && gen_after_edit > gen_before && sha_after_edit != sha_before,
              "Live inotify file edit automatically advances Tesseract generation_id and Merkle SHA-256");

        // Run live HPC audit and verify HPC_FINDING nodes committed into TesseractUniverseRoot
        auto hpc_rep = daemon.run_live_hpc_audit();
        auto hpc_view = daemon.tesseract_root().project_to_view(
            cyber::tesseract::AuthorityPlane::FACT, 4, std::nullopt, 0,
            cyber::tesseract::EntityKind::HPC_FINDING);
        check(!hpc_rep.findings.empty() && !hpc_view.entities.empty(),
              "run_live_hpc_audit() detects HPC/memory/IO findings and commits HPC_FINDING nodes to Tesseract");

        // Run live Minimax GAN and verify GAN_FINDING and ANTIBODY nodes committed into TesseractUniverseRoot
        auto gan_rep = daemon.run_live_minimax_gan(4);
        auto gan_view = daemon.tesseract_root().project_to_view(
            cyber::tesseract::AuthorityPlane::FACT, 4, std::nullopt, 0,
            cyber::tesseract::EntityKind::GAN_FINDING);
        auto ab_view = daemon.tesseract_root().project_to_view(
            cyber::tesseract::AuthorityPlane::FACT, 4, std::nullopt, 0,
            cyber::tesseract::EntityKind::ANTIBODY);
        check(gan_rep.rounds.size() == 4 && !gan_view.entities.empty() && !ab_view.entities.empty(),
              "run_live_minimax_gan(4) commits GAN_FINDING and ANTIBODY nodes into TesseractUniverseRoot");

        cyber::kg::LiveKgRegistry::global().unregister_daemon("e2e_live");
        daemon.stop();
        std::filesystem::remove_all(tmp_repo);
    }

    /* 5. Live CLI & Daemon & MCP End-to-End Execution */
    int rc = -1;

    /* Every child below is resolved from THIS build dir (never ./build) and
     * runs with the harness root as cwd, so the answer does not depend on where
     * the suite was started. A missing tool is typed NODATA, never rc=127. */
    const std::filesystem::path harness_root = harness_root_hermetic();
    const std::string cyber_bin  = resolve_tool("cyber", "CYBER_CLI_BIN");
    const std::string cyberd_bin = resolve_tool("cyberd", "CYBER_DAEMON_BIN");
    std::cout << "  [INFO] e2e CLI: "
              << (cyber_bin.empty() ? std::string("<unresolved>") : cyber_bin)
              << " daemon: "
              << (cyberd_bin.empty() ? std::string("<unresolved>") : cyberd_bin)
              << " cwd: " << harness_root.string() << "\n";
    const bool have_cli    = tool_available(cyber_bin);
    const bool have_daemon = tool_available(cyberd_bin);
    const std::string cli_cd = "cd '" + harness_root.string() + "' && ";
    auto cli_nodata = [&](const char* what) {
        nodata("NODATA:e2e-cli-missing",
               std::string(what) + (cyber_bin.empty() ? "" : " (" + cyber_bin + ")"));
    };

    /* cyberd boots against a PRIVATE repo root and skips the research phase.
     * Both bounds are deliberate: the default research phase ingests every
     * agent DB under $HOME (an unbounded multi-GB scan) and a repo's .cyber
     * journal can be arbitrarily large. Neither is what this check measures. */
    const std::filesystem::path daemon_root = kScratch + "/e2e/cyberd_once";
    std::filesystem::remove_all(daemon_root);
    std::filesystem::create_directories(daemon_root);
    if (have_daemon) {
        std::string d_out = run_cmd(
            "cd '" + daemon_root.string() + "' && HOME='" + daemon_root.string() +
                "' XDG_CONFIG_HOME='" + (daemon_root / "config").string() +
                "' XDG_DATA_HOME='" + (daemon_root / "data").string() + "' '" + cyberd_bin +
                "' --once --db '" + (daemon_root / "cyberd.db").string() + "' --shm '" +
                (daemon_root / "cyberd.shm").string() + "' --no-research-phase",
            &rc, 60);
        check(rc == 0 && d_out.find("cycle_ok") != std::string::npos && d_out.find("tesseract_gen=") != std::string::npos,
              "cyberd --once executes full boot cycle with live Tesseract & /proc/self telemetry");
    } else {
        nodata("NODATA:e2e-daemon-missing", cyberd_bin);
    }

    if (have_cli) {
        std::string doc_out = run_cmd(cli_cd + "'" + cyber_bin +
                                          "' doctor --honeypots --oracles '" +
                                          (harness_root / "oracles").string() + "'",
                                      &rc, 30);
        check(rc == 0 && doc_out.find("honeypots=60/60 fp=0") != std::string::npos, "cyber doctor --honeypots achieves 60/60 fp=0");
    } else {
        cli_nodata("cyber doctor --honeypots");
    }

    if (have_cli) {
        const std::string control_db = kScratch + "/e2e/control.db";
        check(seed_control_db(control_db), "chat task_lookup: private control ledger seeded");
        std::string chat_missing = run_cmd(cli_cd + "'" + cyber_bin +
                                               "' chat task_lookup NONEXISTENT-999 --control-db '" +
                                               control_db + "'", &rc, 15);
        check(rc == 0 && chat_missing.find("NODATA:task-absent") != std::string::npos, "cyber chat task_lookup returns NODATA:task-absent");
        std::string chat_found = run_cmd(cli_cd + "'" + cyber_bin +
                                             "' chat task_lookup TASK-E2E-1 --control-db '" +
                                             control_db + "'", &rc, 15);
        check(rc == 0 && chat_found.find("TASK-E2E-1") != std::string::npos,
              "cyber chat task_lookup reads a present task from the control ledger");
    } else {
        cli_nodata("cyber chat task_lookup");
    }

    if (have_cli) {
        std::string replay_out = run_cmd(cli_cd + "'" + cyber_bin + "' replay --from 1 --to 25", &rc, 15);
        check(rc == 0 && replay_out.find("replay ok=true events=25") != std::string::npos, "cyber replay --from 1 --to 25 deterministic");
    } else {
        cli_nodata("cyber replay");
    }

    /* A tiny, self-contained project + ELF drives the tesseract, hpc-audit and
     * gan-minimax checks. Auditing the 16 MiB libcyber_harness.so takes
     * minutes, and `tesseract .` replays the repository's .cyber state, so the
     * suite exercises the same real code paths on a small fixture instead. */
    const std::filesystem::path hpc_root = kScratch + "/e2e/hpc_fixture";
    std::filesystem::remove_all(hpc_root);
    write_text(hpc_root / "include/t.hpp",
               "#pragma once\n#include <cstdint>\nstruct P { uint8_t pad[60]; uint64_t c; };\nint f(int n);\n");
    write_text(hpc_root / "src/t.cpp",
               "#include \"t.hpp\"\nint f(int n) { int s = 0; for (int i = 0; i < n; ++i) s += i; return s; }\n");
    write_text(hpc_root / "src/main.cpp",
               "#include \"t.hpp\"\n#include <cstdio>\nint main() { std::printf(\"%d\\n\", f(10)); return 0; }\n");
    const std::string hpc_bin = (hpc_root / "bin").string();
    (void)run_cmd("g++ -std=c++23 -O2 -I'" + (hpc_root / "include").string() + "' '" +
                      (hpc_root / "src/t.cpp").string() + "' '" + (hpc_root / "src/main.cpp").string() +
                      "' -o '" + hpc_bin + "'",
                  &rc, 60);
    check(rc == 0, "E2E hpc-audit fixture compiles");

    if (have_cli) {
        std::string tess_out = run_cmd(cli_cd + "'" + cyber_bin + "' tesseract '" + hpc_root.string() + "'", &rc, 60);
        check(rc == 0 && tess_out.find("falsifiers=12/12") != std::string::npos && tess_out.find("maturity=") != std::string::npos,
              "cyber tesseract <fixture> succeeds with 12/12 falsifiers and honest maturity");
    } else {
        cli_nodata("cyber tesseract");
    }

    if (have_cli) {
        std::string hpc_out = run_cmd(cli_cd + "'" + cyber_bin + "' hpc-audit '" + hpc_root.string() + "' '" + hpc_bin + "'", &rc, 30);
        check(rc == 0 && hpc_out.find("hpc_audit") != std::string::npos && hpc_out.find("proc_rss_kb=") != std::string::npos,
              "cyber hpc-audit <fixture> <fixture-elf> succeeds with live ELF/ISA & /proc/self telemetry");
    } else {
        cli_nodata("cyber hpc-audit");
    }

    if (have_cli) {
        std::string gan_out = run_cmd(cli_cd + "'" + cyber_bin + "' gan-minimax '" + hpc_root.string() + "' 4", &rc, 60);
        check(rc == 0 && gan_out.find("gan_minimax rounds=4") != std::string::npos && gan_out.find("antibodies=") != std::string::npos,
              "cyber gan-minimax <fixture> 4 succeeds with minimax co-evolution & antibodies");
    } else {
        cli_nodata("cyber gan-minimax");
    }

    /* The MCP server scans the tree it is started in. Run it in a scratch cwd
     * holding only an `oracles` symlink, so the check exercises the real tool
     * surface without replaying the repository's multi-hundred-MB .cyber state.
     * The v3 catalog is a harness asset, so its resolution must NOT depend on
     * that cwd: every run below must advertise the same set. */
    const std::filesystem::path mcp_root = kScratch + "/e2e/mcp_root";
    std::filesystem::remove_all(mcp_root);
    std::filesystem::create_directories(mcp_root);
    std::error_code mcp_ec;
    std::filesystem::create_directory_symlink(harness_root / "oracles",
                                             mcp_root / "oracles", mcp_ec);
    const std::filesystem::path nested_root = mcp_root / "nested" / "deeper";
    std::filesystem::create_directories(nested_root);
    /* Resolve the server hermetically: $CYBER_MCP_BIN, else the sibling
     * cyber-mcp in the test binary's own build dir. There is deliberately no
     * ./build fallback - a stale server from another build dir would make this
     * suite measure the wrong binary. A missing child is typed NODATA. */
    const std::string mcp_abs = [&]() -> std::string {
        const char* env_bin = std::getenv("CYBER_MCP_BIN");
        if (env_bin != nullptr && env_bin[0] != '\0') return std::string(env_bin);
        std::error_code ec;
        const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
        if (ec || self.empty()) return {};
        return (self.parent_path() / "cyber-mcp").string();
    }();
    const std::string mcp_cd  = "cd '" + mcp_root.string() + "' && ";
    if (!mcp_abs.empty() && ::access(mcp_abs.c_str(), X_OK) == 0) {
        std::cout << "  [INFO] MCP server: " << mcp_abs << "\n";

        /* 4a. initialize + tools/list from three cwds. The advertised set is the
         * server's own answer: this suite never hardcodes a tool count, because
         * the canonical table in src/core/capability.cpp is the single source of
         * truth and config/mcp_tools.v3.json is counted at runtime. The
         * repo-root run exercises the cwd walk-up. The scratch and nested cwds
         * are deliberately outside the harness, where no ancestor holds the
         * catalog (a private out-of-tree build has none beside the executable
         * either), so they pass the documented $CYBER_HARNESS_ROOT override and
         * must still advertise the identical set. */
        int rc_root = -1, rc_scratch = -1, rc_nested = -1, rc_absent = -1;
        const std::string root_env =
            "CYBER_HARNESS_ROOT='" + harness_root.string() + "'";
        const std::string out_root =
            mcp_list_from(harness_root.string(), mcp_abs, "", &rc_root, static_cast<int>(scaled(120, 8.0)));
        const std::string out_scratch =
            mcp_list_from(mcp_root.string(), mcp_abs, "", &rc_scratch, static_cast<int>(scaled(120, 8.0)), root_env);
        const std::string out_nested =
            mcp_list_from(nested_root.string(), mcp_abs, "", &rc_nested, static_cast<int>(scaled(120, 8.0)), root_env);
        const std::string line_root    = mcp_response_line(out_root, 2);
        const std::string line_scratch = mcp_response_line(out_scratch, 2);
        const std::string line_nested  = mcp_response_line(out_nested, 2);
        const std::vector<std::string> names_root    = mcp_advertised_names(line_root);
        const std::vector<std::string> names_scratch = mcp_advertised_names(line_scratch);
        const std::vector<std::string> names_nested  = mcp_advertised_names(line_nested);
        std::vector<std::string> sorted_root    = names_root;
        std::vector<std::string> sorted_scratch = names_scratch;
        std::vector<std::string> sorted_nested  = names_nested;
        std::sort(sorted_root.begin(), sorted_root.end());
        std::sort(sorted_scratch.begin(), sorted_scratch.end());
        std::sort(sorted_nested.begin(), sorted_nested.end());
        std::cout << "  [INFO] MCP advertised: repo-root=" << names_root.size()
                  << " scratch=" << names_scratch.size()
                  << " nested=" << names_nested.size() << "\n";
        const bool distinct_names =
            count_occurrences(line_root, "\"name\":\"") == names_root.size() &&
            count_occurrences(line_scratch, "\"name\":\"") == names_scratch.size() &&
            count_occurrences(line_nested, "\"name\":\"") == names_nested.size() &&
            std::adjacent_find(sorted_root.begin(), sorted_root.end()) == sorted_root.end();
        check(rc_root == 0 && rc_scratch == 0 && rc_nested == 0 && !names_root.empty() &&
                  distinct_names && sorted_root == sorted_scratch && sorted_root == sorted_nested,
              "cyber-mcp advertises an identical, duplicate-free tool set from the repo root, a scratch cwd and a nested dir");

        /* A deliberately absent catalog must be loud. --repo pins the harness root
         * to an empty directory, so resolution cannot fall back to the executable's
         * checkout: the canonical table is advertised and the state is typed. */
        const std::filesystem::path no_catalog_root = kScratch + "/e2e/no_catalog_root";
        std::filesystem::remove_all(no_catalog_root);
        std::filesystem::create_directories(no_catalog_root);
        const std::string repo_arg = " --repo '" + no_catalog_root.string() + "'";
        const std::string out_absent =
            mcp_list_from(no_catalog_root.string(), mcp_abs, repo_arg, &rc_absent, static_cast<int>(scaled(120, 8.0)));
        const std::string absent_line = mcp_response_line(out_absent, 2);
        const std::vector<std::string> names_absent = mcp_advertised_names(absent_line);
        const std::string absent_catalog_state = mcp_catalog_state(absent_line);
        check(rc_absent == 0 && absent_catalog_state.rfind("NODATA:", 0) == 0 &&
                  !names_absent.empty() && names_absent.size() < names_root.size(),
              "a missing v3 catalog is a typed NODATA, never a silent tool reduction");

        /* The canonical count is what remains without the catalog; the catalog
         * count is read from config/mcp_tools.v3.json at runtime. Their sum must
         * equal the set advertised at the repo root - all derived, none hardcoded. */
        const size_t canonical_count = names_absent.size();
        const size_t catalog_count = count_catalog_tools(harness_root / "config/mcp_tools.v3.json");
        std::cout << "  [INFO] MCP counts: canonical=" << canonical_count
                  << " catalog=" << catalog_count
                  << " expected-total=" << (canonical_count + catalog_count) << "\n";
        check(catalog_count > 0 && names_root.size() == canonical_count + catalog_count,
              "advertised set == canonical table + v3 catalog (counts derived from code/config)");

        /* harness_status carries the same typed catalog state. */
        const std::string status_out = run_cmd(
            "cd '" + no_catalog_root.string() + "' && printf '"
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\","
            "\"params\":{\"name\":\"harness_status\",\"arguments\":{}}}\\n"
            "' | '" + mcp_abs + "'" + repo_arg, &rc, static_cast<int>(scaled(120, 8.0)));
        const std::string status_catalog_state = mcp_catalog_state(mcp_response_line(status_out, 2));
        check(rc == 0 && status_catalog_state.rfind("NODATA:", 0) == 0,
              "harness_status reports the catalog as typed NODATA when it is absent");

        /* 4b drives the scratch-cwd set: the full surface, resolved from the
         * harness root rather than from the cwd. */
        const std::vector<std::string> advertised = names_scratch;

        const char* const required_tools[] = {
            "harness_sabotage_audit", "harness_tesseract_status",
            "harness_hpc_audit",      "harness_minimax_gan",
        };
        for (const char* required : required_tools) {
            const std::string label = std::string("cyber-mcp advertises ") + required;
            check(std::find(advertised.begin(), advertised.end(), required) != advertised.end(),
                  label.c_str());
        }

        /* 4b. tools/call for every advertised tool. Two tools run the research /
         * ingest pipeline over a live agent-session corpus and exceed this suite's
         * call budget: they are named here as corpus-bound NODATA, not silently
         * skipped. Everything else must be dispatched: a result, a typed NODATA, a
         * signed-command gate, or a missing-argument refusal. "Tool not found" or
         * "no handler" is a dispatch hole and fails. */
        const std::vector<std::string> corpus_bound = {
            "harness_memory_ingest", "harness_research_phase"};
        const int first_call_id = 100;
        std::string calls;
        std::vector<std::string> called;
        for (const std::string& name : advertised) {
            if (std::find(corpus_bound.begin(), corpus_bound.end(), name) != corpus_bound.end()) continue;
            calls += "{\"jsonrpc\":\"2.0\",\"id\":" +
                     std::to_string(first_call_id + static_cast<int>(called.size())) +
                     ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + name + "\"}}\\n";
            called.push_back(name);
        }
        const int bogus_id = first_call_id + static_cast<int>(called.size());
        calls += "{\"jsonrpc\":\"2.0\",\"id\":" + std::to_string(bogus_id) +
                 ",\"method\":\"tools/call\",\"params\":{\"name\":\"harness_no_such_tool\"}}\\n";
        const std::string call_out =
            run_cmd(mcp_cd + "printf '" + calls + "' | '" + mcp_abs + "'", &rc, static_cast<int>(scaled(120, 8.0)));

        size_t executed = 0, typed_nodata = 0, signed_gated = 0, param_required = 0, holes = 0;
        std::string hole_names;
        std::string sabotage_reply;
        std::string tesseract_reply;
        for (size_t i = 0; i < called.size(); ++i) {
            const std::string reply =
                mcp_response_line(call_out, first_call_id + static_cast<int>(i));
            if (reply.find("\"result\":") != std::string::npos) {
                ++executed;
            } else if (reply.find("NODATA:") != std::string::npos) {
                ++typed_nodata;
            } else if (reply.find("UNAUTHORIZED:") != std::string::npos) {
                ++signed_gated;
            } else if (reply.find("Invalid params") != std::string::npos) {
                ++param_required;
            } else {
                ++holes;
                hole_names += called[i] + " ";
            }
            if (called[i] == "harness_sabotage_audit") sabotage_reply = reply;
            if (called[i] == "harness_tesseract_status") tesseract_reply = reply;
        }
        std::cout << "  [INFO] MCP tools: advertised=" << advertised.size()
                  << " called=" << called.size() << " executed=" << executed
                  << " typed-NODATA=" << typed_nodata << " signed-gated=" << signed_gated
                  << " param-required=" << param_required
                  << " corpus-bound-NODATA=" << corpus_bound.size() << "\n";
        const std::string hole_label = "cyber-mcp dispatches every advertised tool (holes: " +
                                       (hole_names.empty() ? std::string("none") : hole_names) + ")";
        check(rc == 0 && holes == 0 &&
              executed + typed_nodata + signed_gated + param_required == called.size(),
              hole_label.c_str());
        check(sabotage_reply.find("caught=60/60 fp=0") != std::string::npos,
              "harness_sabotage_audit executes end-to-end (caught=60/60 fp=0)");
        check(tesseract_reply.find("falsifiers=12/12") != std::string::npos,
              "harness_tesseract_status executes end-to-end (falsifiers=12/12)");
        const std::string bogus_reply = mcp_response_line(call_out, bogus_id);
        check(!bogus_reply.empty() && bogus_reply.find("Tool not found") != std::string::npos,
              "cyber-mcp rejects an unadvertised tool name");
    } else {
        std::cout << "  [NODATA] cyber-mcp-not-found: no $CYBER_MCP_BIN and no sibling "
                     "next to the test binary\n";
    }

    /* 6. Live idle RSS check (<50 MiB Plan 00 Phase 0 gate).  ASan's shadow,
     * redzones and freed-chunk quarantine put an idle instrumented process at
     * measured 820 MiB, so under ASan use a finite 1024 MiB ceiling; native
     * keeps the strict 50 MiB gate and TSan its 4x allowance. */
    double rss_mib = cyber::core::get_process_rss_mib();
    std::cout << "  [INFO] Live E2E process RSS: " << rss_mib << " MiB\n";
    const double rss_gate_mib =
        kAddressSanitized ? 1024.0 : scaled(50.0, 4.0);
    check(rss_mib > 0.0 && rss_mib < rss_gate_mib, "Process RSS < 50 MiB idle gate");

    /* 7. Whole-chain seal: a minimal fixture project driven through P0..P6. */
    test_e2e_seal_cycle();

    std::cout << "=== E2E Integration Summary: " << g_pass << " passed, " << g_fail
              << " failed, " << g_nodata << " nodata ===\n";
    return g_fail == 0 ? 0 : 1;
}
