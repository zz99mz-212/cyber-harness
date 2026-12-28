// tests/test_obj_cache.cpp - Plan 30 U21 + W5 (L4.5): object cache, watchdog, bisect.
//
// Real workloads, not mocks:
//   1. key identity is content-addressed and separator-safe; bad keys refused;
//   2. LRU eviction under a byte budget evicts exactly the least-recently-used
//      entry and never exceeds the budget;
//   3. PCH and oracle-base kinds are isolated; a real g++ .gch round-trips
//      bit-identically through the cache;
//   4. cache ON vs OFF: bit-identical mutant verdicts (SHA-256 of the object)
//      with a measured wall-clock speedup (required >= 3x, host-dependent);
//   5. the watchdog fires exactly on the 3rd identical error, once per bucket;
//   6. distinct errors, window expiry and success reset behave as documented;
//   7. a real `git bisect` inside a U01 shadow worktree narrows the first bad
//      commit of a 33-commit fixture repository;
//   8. content addressing is exact: a bit-identical (compiler, flags, TU)
//      input hits with identical bytes, and a one-byte header change misses.
//
// Every fixture lives under fs::temp_directory_path()/test_obj_cache_<pid>.
// Every case also runs when the binary is invoked with no arguments.

#include "cyber/obj_cache.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace cyber::control;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

template <typename A, typename B>
void check_eq(const A& a, const B& b, const std::string& message) {
    if (a == b) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << " (" << a << " vs " << b << ")\n";
    }
}

/* One scratch tree per process, removed at exit. */
struct Fixture {
    fs::path base;
    Fixture()
        : base(fs::temp_directory_path() /
               ("test_obj_cache_" + std::to_string(static_cast<long>(::getpid())))) {
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base, ec);
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
};

const fs::path& fixture_root() {
    static Fixture fixture;
    return fixture.base;
}

/* A clean subdirectory of the per-process scratch tree. */
fs::path fresh_dir(const std::string& name) {
    const fs::path p = fixture_root() / name;
    std::error_code ec;
    fs::remove_all(p, ec);
    return p;
}

void write_file(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return s;
}

std::string trim_eol(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    return s;
}

struct Proc {
    int rc = -1;
    std::string out;
};

/* fork + execvp with stdout/stderr captured; never a shell. */
Proc run(const std::vector<std::string>& args, const fs::path& cwd = {}) {
    Proc result;
    if (args.empty()) return result;
    int pipefd[2];
    if (::pipe(pipefd) != 0) return result;
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::close(pipefd[0]);
        (void)::dup2(pipefd[1], STDOUT_FILENO);
        (void)::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[1]);
        if (!cwd.empty() && ::chdir(cwd.c_str()) != 0) ::_exit(127);
        std::vector<char*> argv;
        for (const std::string& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
        if (n > 0) {
            result.out.append(buf, static_cast<size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    ::close(pipefd[0]);
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    result.rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return result;
}

Proc git(const fs::path& repo, std::initializer_list<std::string> args) {
    std::vector<std::string> full{"git", "-C", repo.string()};
    full.insert(full.end(), args.begin(), args.end());
    return run(full);
}

/* ========================================================================== */
/* 1. Key is content-addressed                                               */
/* ========================================================================== */
void test_key_is_content_addressed() {
    CacheKey k{"g++ 13.2.0", "-std=c++23 -O2 -c", "int main(){return 0;}"};
    const std::string a = object_cache_key(k);
    check_eq(a, object_cache_key(k), "same inputs -> same key");
    check(ObjCache::valid_key(a), "generated key is valid");
    check_eq(a.size(), std::size_t{64}, "key is 64 hex characters");

    CacheKey flags = k;
    flags.flags = "-O0 -c";
    check(a != object_cache_key(flags), "flags change the key");
    CacheKey tu = k;
    tu.preprocessed_tu = "int main(){return 1;}";
    check(a != object_cache_key(tu), "preprocessed TU changes the key");
    CacheKey compiler = k;
    compiler.compiler_identity = "clang 18";
    check(a != object_cache_key(compiler), "compiler identity changes the key");

    /* A separator byte matters: no concatenation ambiguity. */
    CacheKey left{"ab", "c", "d"};
    CacheKey right{"a", "bc", "d"};
    check(object_cache_key(left) != object_cache_key(right),
          "field boundaries are unambiguous");

    ObjCache scratch_cache({fresh_dir("objcache_key"), 1 << 20});
    check(!scratch_cache.store(ObjectKind::PrecompiledHeader, "not-a-key", "x").has_value(),
          "invalid key is refused");
}

/* ========================================================================== */
/* 2. LRU eviction under a byte budget                                       */
/* ========================================================================== */
void test_lru_eviction_under_byte_budget() {
    const fs::path root = fresh_dir("objcache_lru");
    ObjCache cache({root, 3000});

    const std::string A(64, 'a'), B(64, 'b'), C(64, 'c'), D(64, 'd');
    auto store = [&](const std::string& key, char fill) {
        const std::string payload(1000, fill);
        const auto r = cache.store(ObjectKind::OracleBaseObject, key, payload);
        check(r.has_value(), "store accepted under budget");
    };
    store(A, 'A');
    store(B, 'B');
    store(C, 'C');
    check(cache.lookup(ObjectKind::OracleBaseObject, A).has_value(), "A hit refreshes LRU");
    store(D, 'D'); // evicts B

    check(cache.total_bytes() <= 3000, "total bytes stay within the budget");
    check(!cache.lookup(ObjectKind::OracleBaseObject, B).has_value(), "LRU entry B evicted");
    check(cache.lookup(ObjectKind::OracleBaseObject, A).has_value(), "touched A survives");
    check(cache.lookup(ObjectKind::OracleBaseObject, C).has_value(), "C survives");
    check(cache.lookup(ObjectKind::OracleBaseObject, D).has_value(), "new D survives");
    check_eq(cache.stats().evictions, std::uint64_t{1}, "exactly one eviction");
}

/* ========================================================================== */
/* 3. Kinds are isolated; real PCH payload round-trips                       */
/* ========================================================================== */
void test_pch_and_oracle_base_kinds_isolated() {
    const fs::path root = fresh_dir("objcache_kinds");
    ObjCache cache({root, 16 << 20});
    const std::string key(64, 'e');
    check(cache.store(ObjectKind::PrecompiledHeader, key, "pch-bytes").has_value(),
          "PCH store accepted");
    check(cache.store(ObjectKind::OracleBaseObject, key, "oracle-bytes").has_value(),
          "oracle-base store accepted");

    const auto pch = cache.lookup_bytes(ObjectKind::PrecompiledHeader, key);
    const auto obj = cache.lookup_bytes(ObjectKind::OracleBaseObject, key);
    check(pch.has_value() && *pch == "pch-bytes", "PCH payload isolated");
    check(obj.has_value() && *obj == "oracle-bytes", "oracle-base payload isolated");

    /* A real .gch produced by g++ is just bytes to the cache: store it from a
     * file, read it back bit-identically. */
    const fs::path work = fresh_dir("pch");
    fs::create_directories(work);
    write_file(work / "h.hpp", "template <int N> struct S { static constexpr int v = N; };\n");
    const Proc pch_rc = run({"g++", "-std=c++23", "-x", "c++-header", (work / "h.hpp").string(),
                             "-o", (work / "h.hpp.gch").string()});
    check_eq(pch_rc.rc, 0, "g++ built a real .gch");
    const std::string gch = read_file(work / "h.hpp.gch");
    check(!gch.empty(), "real .gch is non-empty");
    const std::string gch_key = object_cache_key({"g++ test", "-x c++-header", gch});
    check(cache.store_file(ObjectKind::PrecompiledHeader, gch_key, work / "h.hpp.gch").has_value(),
          "store_file accepted the .gch");
    const auto back = cache.lookup_bytes(ObjectKind::PrecompiledHeader, gch_key);
    check(back.has_value() && *back == gch, ".gch round-trips bit-identically");
}

/* ========================================================================== */
/* 4. Cache ON vs OFF: bit-identical mutant verdicts and >= 3x speedup       */
/* ========================================================================== */
std::string mutant_source(int mutant) {
    const int base = 30 + mutant;
    std::string body;
    body += "#include <algorithm>\n#include <map>\n#include <string>\n#include <vector>\n";
    body += "template <int N> struct F { static constexpr long v = F<N-1>::v + F<N-2>::v; };\n";
    body += "template <> struct F<0> { static constexpr long v = 0; };\n";
    body += "template <> struct F<1> { static constexpr long v = 1; };\n";
    body += "template <int N> long g(std::vector<std::string>& v) {\n";
    body += "  std::map<std::string, int> m;\n";
    body += "  for (auto& s : v) m[s] += N;\n";
    body += "  std::sort(v.begin(), v.end());\n";
    body += "  return F<N>::v + static_cast<long>(m.size());\n";
    body += "}\n";
    body += "int main() {\n  std::vector<std::string> v{\"a\",\"b\",\"c\"};\n  long r = 0;\n";
    for (int i = 0; i < 6; ++i) {
        body += "  r += g<" + std::to_string(base + i) + ">(v);\n";
    }
    body += "  return static_cast<int>(r & 0);\n}\n";
    return body;
}

void test_bit_identical_verdicts_and_speedup() {
    const fs::path work = fresh_dir("speed");
    fs::create_directories(work);

    const Proc version = run({"g++", "--version"});
    check_eq(version.rc, 0, "g++ is available");
    const std::string compiler_id = trim_eol(version.out.substr(0, version.out.find('\n')));
    const std::string flags =
        "-std=c++23 -O0 -mavx2 -mfma -fno-fast-math -ffp-contract=off -c";

    constexpr int kMutants = 2;
    constexpr int kRepeats = 5;

    std::vector<std::string> preprocessed;
    for (int m = 0; m < kMutants; ++m) {
        const fs::path src = work / ("mutant_" + std::to_string(m) + ".cpp");
        write_file(src, mutant_source(m));
        const Proc pp = run({"g++", "-std=c++23", "-E", "-P", src.string(), "-o",
                             (work / ("mutant_" + std::to_string(m) + ".ii")).string()});
        check_eq(pp.rc, 0, "preprocessing succeeded");
        preprocessed.push_back(read_file(work / ("mutant_" + std::to_string(m) + ".ii")));
        check(!preprocessed.back().empty(), "preprocessed TU is non-empty");
    }

    auto compile = [&](const std::string& ii, const fs::path& object) -> Proc {
        write_file(work / "tu.ii", ii);
        std::vector<std::string> args{"g++"};
        for (const char* f : {"-std=c++23", "-O0", "-mavx2", "-mfma", "-fno-fast-math",
                              "-ffp-contract=off", "-c"}) {
            args.push_back(f);
        }
        args.push_back((work / "tu.ii").string());
        args.push_back("-o");
        args.push_back(object.string());
        return run(args);
    };

    auto verdict = [&](const Proc& p, const fs::path& object) {
        if (p.rc != 0) return std::string("ERR:") + std::to_string(p.rc);
        return cyber::core::sha256_hex(read_file(object));
    };

    /* The timing ratio is load-sensitive, so measure best-of-kRounds: take the
     * minimum elapsed time of each configuration. Verdicts are checked in every
     * round and are never gated on timing. */
    constexpr int kRounds = 3;
    struct TimingRound {
        std::vector<std::vector<std::string>> verdicts;
        long long ns = 0;
    };

    /* OFF: compile every repeat. */
    auto run_off = [&]() {
        TimingRound round;
        round.verdicts.resize(kMutants);
        const auto begin = std::chrono::steady_clock::now();
        for (int m = 0; m < kMutants; ++m) {
            for (int r = 0; r < kRepeats; ++r) {
                const fs::path obj =
                    work / ("off_" + std::to_string(m) + "_" + std::to_string(r) + ".o");
                round.verdicts[m].push_back(verdict(compile(preprocessed[m], obj), obj));
            }
        }
        round.ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::steady_clock::now() - begin)
                       .count();
        return round;
    };

    /* ON: first compile populates the cache, the rest are content hits. A fresh
     * cache per round keeps every round identically shaped. */
    auto run_on = [&](int index) {
        TimingRound round;
        round.verdicts.resize(kMutants);
        const fs::path root = fresh_dir("objcache_speed_" + std::to_string(index));
        ObjCache cache({root, 256ull << 20});
        const auto begin = std::chrono::steady_clock::now();
        for (int m = 0; m < kMutants; ++m) {
            const std::string key = object_cache_key({compiler_id, flags, preprocessed[m]});
            for (int r = 0; r < kRepeats; ++r) {
                if (const auto hit = cache.lookup_bytes(ObjectKind::OracleBaseObject, key)) {
                    round.verdicts[m].push_back(cyber::core::sha256_hex(*hit));
                    continue;
                }
                const fs::path obj =
                    work / ("on_" + std::to_string(m) + "_" + std::to_string(r) + ".o");
                const Proc p = compile(preprocessed[m], obj);
                const std::string v = verdict(p, obj);
                if (p.rc == 0) {
                    check(cache.store_file(ObjectKind::OracleBaseObject, key, obj).has_value(),
                          "compiled object stored in the cache");
                }
                round.verdicts[m].push_back(v);
            }
        }
        round.ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::steady_clock::now() - begin)
                       .count();
        check_eq(cache.stats().hits, std::uint64_t{kMutants * (kRepeats - 1)},
                 "all repeats after the first are cache hits");
        return round;
    };

    std::vector<TimingRound> off_rounds;
    std::vector<TimingRound> on_rounds;
    for (int round = 0; round < kRounds; ++round) {
        off_rounds.push_back(run_off());
        on_rounds.push_back(run_on(round));
    }

    /* Soundness: unconditional, every round. Cache-hit bytes must hash to the
     * same verdict as a fresh compile, and distinct mutants must differ. */
    bool identical = true;
    for (int round = 0; round < kRounds; ++round) {
        for (int m = 0; m < kMutants; ++m) {
            if (off_rounds[round].verdicts[m] != on_rounds[round].verdicts[m]) identical = false;
            if (off_rounds[round].verdicts[m] != off_rounds[0].verdicts[m]) identical = false;
            for (int other = 0; other < m; ++other) {
                if (off_rounds[round].verdicts[m].front() ==
                    off_rounds[round].verdicts[other].front()) {
                    identical = false;
                }
            }
        }
    }
    check(identical, "cache ON and OFF produce bit-identical verdicts in every round");

    long long off_best = off_rounds.front().ns;
    long long on_best = on_rounds.front().ns;
    for (const TimingRound& r : off_rounds) off_best = std::min(off_best, r.ns);
    for (const TimingRound& r : on_rounds) on_best = std::min(on_best, r.ns);
    const double ratio =
        on_best == 0 ? 0.0 : static_cast<double>(off_best) / static_cast<double>(on_best);
    std::cout << "cache speedup (best of " << kRounds << "): off=" << off_best
              << "ns on=" << on_best << "ns ratio=" << ratio << "x\n";

    /* Timing only: assert the >=3x speedup when the host is not oversubscribed;
     * otherwise report the observed ratio instead of flaking. */
    double load1 = 0.0;
    if (std::ifstream load("/proc/loadavg"); load) load >> load1;
    const unsigned cpus = std::max(1u, std::thread::hardware_concurrency());
    const double load_per_cpu = load1 / static_cast<double>(cpus);
    if (load1 <= 0.0) {
        std::cout << "[note] timing assertion not evaluated: NODATA:loadavg-unreadable\n";
    } else if (load_per_cpu <= 1.0) {
        check(ratio >= 3.0, "cache is at least 3x faster on an unloaded host");
    } else {
        std::cout << "[note] timing assertion gated: host loaded (load1=" << load1 << " on "
                  << cpus << " cpus, " << load_per_cpu << "/cpu), ratio observed " << ratio
                  << "x\n";
    }
}

/* ========================================================================== */
/* 5. Watchdog fires exactly on the 3rd identical error                      */
/* ========================================================================== */
void test_watchdog_fires_on_third_identical_error() {
    AutonomousSelfHealWatchdog w(3, 1800ull * 1000000000ull);
    check(!w.observe_failure("error A", 0).has_value(), "no event on #1");
    check(!w.observe_failure("error A", 10).has_value(), "no event on #2");
    const auto event = w.observe_failure("error A", 20);
    check(event.has_value(), "event exactly on #3");
    if (event) {
        check_eq(event->count, std::uint32_t{3}, "event count is 3");
        check_eq(event->code, AutonomousSelfHealWatchdog::error_code("error A"),
                 "event code is the deterministic error code");
        check(event->code.rfind("SELF-HEAL-ERR-", 0) == 0, "code is prefixed");
        check_eq(event->code.size(), std::strlen("SELF-HEAL-ERR-") + 10, "code carries sha10");
        check_eq(event->first_ns, std::uint64_t{0}, "first occurrence timestamp");
        check_eq(event->last_ns, std::uint64_t{20}, "last occurrence timestamp");
    }
    /* Fires once per bucket, never again. */
    check(!w.observe_failure("error A", 30).has_value(), "no second event for the same bucket");
}

/* ========================================================================== */
/* 6. Watchdog: distinct errors, window expiry, success reset                */
/* ========================================================================== */
void test_watchdog_window_and_distinct_errors() {
    constexpr std::uint64_t kWindow = 1800ull * 1000000000ull;

    AutonomousSelfHealWatchdog distinct;
    check(!distinct.observe_failure("A", 0).has_value(), "A #1");
    check(!distinct.observe_failure("B", 1).has_value(), "B #1");
    check(!distinct.observe_failure("A", 2).has_value(), "A #2");
    check(!distinct.observe_failure("B", 3).has_value(), "B #2");
    check(distinct.observe_failure("A", 4).has_value(), "A #3 fires");
    check(distinct.observe_failure("B", 5).has_value(), "B #3 fires");
    check(!distinct.observe_failure("B", 6).has_value(), "B #4 does not fire");

    AutonomousSelfHealWatchdog window;
    check(!window.observe_failure("A", 0).has_value(), "window A #1");
    check(!window.observe_failure("A", kWindow + 1).has_value(), "window expired: count 1");
    check(!window.observe_failure("A", kWindow + 2).has_value(), "count 2");
    check(window.observe_failure("A", kWindow + 3).has_value(), "count 3 fires");

    AutonomousSelfHealWatchdog reset;
    check(!reset.observe_failure("A", 0).has_value(), "reset A #1");
    check(!reset.observe_failure("A", 1).has_value(), "reset A #2");
    reset.observe_success();
    check(!reset.observe_failure("A", 2).has_value(), "after success: count 1");
    check(!reset.observe_failure("A", 3).has_value(), "count 2");
    check(reset.observe_failure("A", 4).has_value(), "count 3 fires after reset");

    AutonomousSelfHealWatchdog active;
    (void)active.observe_failure("A", 100);
    check_eq(active.active(200).size(), std::size_t{1}, "bucket is active inside the window");
    check_eq(active.active(kWindow + 200).size(), std::size_t{0}, "bucket expires after window");
}

/* ========================================================================== */
/* 7. git bisect narrows the first bad commit in a fixture repo              */
/* ========================================================================== */
void test_bisect_narrows_first_bad_commit() {
    const fs::path repo = fresh_dir("bisect_fixture");
    fs::create_directories(repo);
    check_eq(git(repo, {"init", "-q"}).rc, 0, "git init");
    check_eq(git(repo, {"config", "user.email", "lane45@example.invalid"}).rc, 0, "git email");
    check_eq(git(repo, {"config", "user.name", "L4.5"}).rc, 0, "git name");

    constexpr int kCommits = 33;
    constexpr int kFirstBad = 17;
    std::vector<std::string> shas;
    for (int i = 0; i < kCommits; ++i) {
        write_file(repo / "state.txt", i >= kFirstBad ? "BAD\n" : "GOOD\n");
        write_file(repo / "counter.txt", std::to_string(i) + "\n");
        check_eq(git(repo, {"add", "-A"}).rc, 0, "git add");
        check_eq(git(repo, {"commit", "-q", "-m", "commit " + std::to_string(i)}).rc, 0,
                 "git commit");
        shas.push_back(trim_eol(git(repo, {"rev-parse", "HEAD"}).out));
    }
    check_eq(shas.size(), std::size_t{kCommits}, "captured every commit sha");

    GitBisectDriver driver(repo, fixture_root() / "worktrees");
    const BisectOutcome outcome =
        driver.bisect(shas.front(), shas.back(), [](const fs::path& wt, std::string_view) {
            return read_file(wt / "state.txt").find("BAD") != std::string::npos
                       ? BisectVerdict::Bad
                       : BisectVerdict::Good;
        });
    check(outcome.found, "bisect found the first bad commit");
    check_eq(outcome.first_bad_commit, shas[kFirstBad], "bisect narrowed to commit #17");
    check(outcome.steps <= 8, "bisect took at most 8 steps");
    check(outcome.examined.size() <= 8, "bisect examined at most 8 commits");
    if (!outcome.found) std::cerr << "bisect nodata: " << outcome.nodata_reason << '\n';
}

/* ========================================================================== */
/* 8. Content addressing: one byte in, one different key out                 */
/* ========================================================================== */
void test_one_byte_header_change_misses() {
    const fs::path root = fresh_dir("objcache_content_address");
    ObjCache cache({root, 4 << 20});
    const std::string compiler = "g++ 13.3.0";
    const std::string flags = "-std=c++23 -O2 -c";
    const std::string header = "#pragma once\nstruct H { int value = 7; };\n";
    const std::string body = "#include \"h.hpp\"\nint f() { return H{}.value; }\n";
    const std::string pp_a = header + body; // the preprocessed TU

    const std::string key_a = object_cache_key({compiler, flags, pp_a});
    const std::string object_a = std::string("OBJ\0BIN\0", 8) + key_a; // embedded NULs
    check(cache.store(ObjectKind::OracleBaseObject, key_a, object_a, "one-byte").has_value(),
          "the object stores under its content key");
    const auto hit = cache.lookup_bytes(ObjectKind::OracleBaseObject, key_a);
    check(hit.has_value() && *hit == object_a,
          "same (compiler, flags, preprocessed TU) -> bit-identical hit");

    /* A one-byte header change (7 -> 8) must be a different key and a miss. */
    std::string pp_b = pp_a;
    const std::size_t marker = pp_b.find("value = 7");
    check(marker != std::string::npos, "the planted header byte is found");
    if (marker != std::string::npos) pp_b[marker + 8] = '8';
    std::size_t diffs = 0;
    const std::size_t common = std::min(pp_a.size(), pp_b.size());
    for (std::size_t i = 0; i < common; ++i) {
        if (pp_a[i] != pp_b[i]) ++diffs;
    }
    if (pp_a.size() > common) diffs += pp_a.size() - common;
    if (pp_b.size() > common) diffs += pp_b.size() - common;
    check_eq(pp_b.size(), pp_a.size(), "the mutation keeps the TU length");
    check_eq(diffs, std::size_t{1}, "exactly one byte differs");

    const std::string key_b = object_cache_key({compiler, flags, pp_b});
    check(key_b != key_a, "one changed byte changes the cache key");
    check(!cache.lookup_bytes(ObjectKind::OracleBaseObject, key_b).has_value(),
          "one changed byte is a cache miss");
    check_eq(cache.stats().hits, std::uint64_t{1}, "exactly one hit was served");
    check_eq(cache.stats().misses, std::uint64_t{1}, "the changed byte counted one miss");
}

struct NamedTest {
    const char* name;
    void (*run)();
};

const NamedTest kTests[] = {
    {"key_is_content_addressed", test_key_is_content_addressed},
    {"lru_eviction_under_byte_budget", test_lru_eviction_under_byte_budget},
    {"pch_and_oracle_base_kinds_isolated", test_pch_and_oracle_base_kinds_isolated},
    {"bit_identical_verdicts_and_speedup", test_bit_identical_verdicts_and_speedup},
    {"watchdog_fires_on_third_identical_error", test_watchdog_fires_on_third_identical_error},
    {"watchdog_window_and_distinct_errors", test_watchdog_window_and_distinct_errors},
    {"bisect_narrows_first_bad_commit", test_bisect_narrows_first_bad_commit},
    {"one_byte_header_change_misses", test_one_byte_header_change_misses},
};

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> requested;
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::cerr << "test_obj_cache: --case requires a name\n";
                return 2;
            }
            requested.emplace_back(argv[++i]);
        } else if (arg == "--list") {
            list = true;
        } else {
            std::cerr << "test_obj_cache: unknown argument '" << arg << "'\n";
            return 2;
        }
    }
    if (list) {
        for (const NamedTest& t : kTests) std::cout << t.name << '\n';
        return 0;
    }
    if (requested.empty()) {
        for (const NamedTest& t : kTests) t.run();
    } else {
        for (const std::string& name : requested) {
            const NamedTest* found = nullptr;
            for (const NamedTest& t : kTests) {
                if (name == t.name) {
                    found = &t;
                    break;
                }
            }
            if (found == nullptr) {
                std::cerr << "test_obj_cache: unknown case '" << name << "'\n";
                return 2;
            }
            found->run();
        }
    }
    std::cout << "obj_cache: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
