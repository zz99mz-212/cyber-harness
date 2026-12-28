#include "cyber/upgrade.hpp"
#include "cyber/agent_history.hpp"
#include "cyber/child_env.hpp"
#include "cyber/core.hpp"
#include "cyber/harness_abi.h"
#include "cyber/independent_verify.hpp"
#include "cyber/leases_commit.hpp"
#include "cyber/physics.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <signal.h>
#include <spawn.h>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace cyber::upgrade {

namespace {

#if defined(__SANITIZE_ADDRESS__)
/* ASan-only memoization for immutable four-leg inputs.  The instrumented
 * libcyber_harness.so carries ~808 MiB of symbols/code (1.4 GiB before the
 * test's debug-stripped copies), so hashing the manifest, running nm/readelf
 * over the ELF, and spawning the instrumentation-heavy `cyber self-check`
 * once per measure_all_four_legs() call made test_self_upgrade exceed its
 * 900 s per-binary budget (measured TIMED_OUT).  Keys are the stat identity
 * (dev/ino/size/mtime) of the exact inputs, so a changed or replaced artifact
 * is re-measured; only an unchanged candidate/LKG tree is served from cache.
 * Native and release behavior is untouched. */
std::string artifact_stat_identity(const std::string& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return "absent";
    /* Inode identity only (path-independent): test fixtures symlink the same
     * reduced artifact file into per-case directories, and the cached result
     * depends on the bytes, not the directory spelling. */
    return std::to_string(static_cast<long long>(st.st_dev)) + ":" +
           std::to_string(static_cast<unsigned long long>(st.st_ino)) + ":" +
           std::to_string(static_cast<long long>(st.st_size)) + ":" +
           std::to_string(static_cast<long long>(st.st_mtim.tv_sec)) + "." +
           std::to_string(static_cast<long long>(st.st_mtim.tv_nsec));
}
#endif

constexpr const char* kLegNames[] = {
    "build_ok",       "abi_ok",         "replay_measured", "honeypots",    "mutation_kill",
    "tost_measured",  "rss_delta",      "latency_delta",   "canary_boot",  "constitution_check",
    "shadow_run",
};
static_assert(std::size(kLegNames) == static_cast<std::size_t>(UpgradeLeg::Count),
              "one name per named leg");

std::string trim_copy(std::string s) {
    const auto not_space = [](unsigned char c) { return c != ' ' && c != '\t' && c != '\n' && c != '\r'; };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

bool read_text_file(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool regular_file(const std::string& path) {
    std::error_code ec;
    return std::filesystem::is_regular_file(path, ec);
}

bool executable_file(const std::string& path) {
    return regular_file(path) && ::access(path.c_str(), X_OK) == 0;
}

std::string nodata_reason(UpgradeLeg leg) {
    return std::string("NODATA:") + upgrade_leg_name(leg) + "-unmeasured";
}

const LegProbe* find_override(const StagedCandidate& cand, UpgradeLeg leg) {
    for (const auto& e : cand.leg_probes) {
        if (e.leg == leg) return &e.probe;
    }
    return nullptr;
}

/* A probe that did not measure anything can never report a pass, even if a
 * caller hands in an inconsistent override. */
LegProbe normalized(LegProbe p) {
    if (!p.measured) p.ok = false;
    return p;
}

/* --------------------------------------------------------------- build --- */
LegProbe probe_build(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::BuildOk)) return *p;

    if (!cand.staging_dir.empty()) {
        std::string status;
        if (read_text_file(cand.staging_dir + "/build.status", status)) {
            const std::string v = trim_copy(status);
            const bool ok = (v == "ok" || v == "0" || v == "pass");
            const bool artifact = regular_file(cand.staging_dir + "/cyber") ||
                                  regular_file(cand.staging_dir + "/cyberd") ||
                                  regular_file(cand.staging_dir + "/libcyber_harness.so");
            if (ok && !artifact) {
                return LegProbe{false, false, 0.0,
                                "NODATA:build_ok-unmeasured (build.status ok but no staged artifact)"};
            }
            return LegProbe{true, ok, ok ? 1.0 : 0.0,
                            ok ? "build-status:ok" : ("build-status:" + v)};
        }
    }
    if (cand.build_werror_ok) return LegProbe{true, true, 1.0, "build-werror-ok"};
    return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::BuildOk)};
}

/* ----------------------------------------------------------------- ABI --- */
LegProbe probe_abi(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::AbiOk)) return *p;

    if (!cand.staging_dir.empty()) {
        std::string status;
        if (read_text_file(cand.staging_dir + "/abi.status", status)) {
            const std::string v = trim_copy(status);
            const bool ok = (v == "ok" || v == std::to_string(kUpgradeAbiVersion));
            return LegProbe{true, ok, ok ? 1.0 : 0.0,
                            ok ? "abi-status:ok" : ("abi-status:" + v)};
        }
    }
    if (cand.abi_exports_match) return LegProbe{true, true, 1.0, "abi-exports-match"};
    return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::AbiOk)};
}

/* -------------------------------------------------------------- replay --- */
LegProbe probe_replay(const StagedCandidate& cand,
                      const std::vector<LamportCycleRecord>& cycles) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::ReplayMeasured)) return *p;
    if (!cand.replay_fn) return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::ReplayMeasured)};

    const ReplayResult rr = cand.replay_fn(cycles);
    if (rr.ok) {
        return LegProbe{true, true, static_cast<double>(cycles.size()),
                        "replay-ok:" + std::to_string(cycles.size())};
    }
    return LegProbe{true, false, 0.0,
                    "replay-failed@" + std::to_string(rr.failed_cycle) + ":" + rr.error};
}

/* ----------------------------------------------------------- honeypots --- */
LegProbe probe_honeypots(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::Honeypots)) return *p;
    if (cand.honeypots_passed == 0 && cand.honeypot_fp == 0) {
        return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::Honeypots)};
    }
    const bool ok = cand.honeypots_passed >= 60 && cand.honeypot_fp == 0;
    return LegProbe{true, ok, static_cast<double>(cand.honeypots_passed),
                    "honeypots:" + std::to_string(cand.honeypots_passed) + "/fp=" +
                        std::to_string(cand.honeypot_fp)};
}

/* ------------------------------------------------------------ mutation --- */
LegProbe probe_mutation(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::MutationKill)) return *p;
    if (cand.mutation_kill_rate <= 0.0) {
        return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::MutationKill)};
    }
    const bool ok = cand.mutation_kill_rate >= 0.85;
    return LegProbe{true, ok, cand.mutation_kill_rate,
                    "mutation-kill:" + std::to_string(cand.mutation_kill_rate)};
}

/* ------------------------------------------------------- /proc probes --- */
bool read_proc_cpu_ms(double& out) {
    std::string stat;
    if (!read_text_file("/proc/self/stat", stat)) return false;
    const std::size_t rp = stat.rfind(')');
    if (rp == std::string::npos) return false;

    std::istringstream iss(stat.substr(rp + 1));
    std::string tok;
    int field = 3; /* first token after comm is field 3 (state) */
    unsigned long long utime = 0;
    unsigned long long stime = 0;
    while (iss >> tok) {
        if (field == 14) utime = std::strtoull(tok.c_str(), nullptr, 10);
        if (field == 15) {
            stime = std::strtoull(tok.c_str(), nullptr, 10);
            break;
        }
        ++field;
    }
    const long hz = ::sysconf(_SC_CLK_TCK);
    if (hz <= 0) return false;
    out = static_cast<double>(utime + stime) * 1000.0 / static_cast<double>(hz);
    return true;
}

bool read_baseline(const StagedCandidate& cand, const char* name, double& out) {
    if (cand.staging_dir.empty()) return false;
    std::string text;
    if (!read_text_file(cand.staging_dir + "/" + name, text)) return false;
    const std::string v = trim_copy(text);
    char* end = nullptr;
    const double parsed = std::strtod(v.c_str(), &end);
    if (end == v.c_str() || (end && *end != '\0')) return false;
    out = parsed;
    return true;
}

LegProbe probe_rss(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::RssDelta)) return *p;
    if (cand.rss_delta_measured) {
        return LegProbe{true, true, cand.rss_delta_mib, "rss-delta:caller-measured"};
    }
    double baseline = 0.0;
    if (read_baseline(cand, "rss_baseline_mib", baseline)) {
        const double now = cyber::core::get_process_rss_mib();
        if (now > 0.0) {
            return LegProbe{true, true, now - baseline, "rss-delta:proc-self-vs-baseline"};
        }
    }
    return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::RssDelta)};
}

LegProbe probe_latency(const StagedCandidate& cand) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::LatencyDelta)) return *p;
    if (cand.latency_delta_measured) {
        return LegProbe{true, true, cand.csr_latency_delta_ms, "latency-delta:caller-measured"};
    }
    double baseline = 0.0;
    double cpu_ms = 0.0;
    if (read_baseline(cand, "cpu_baseline_ms", baseline) && read_proc_cpu_ms(cpu_ms)) {
        return LegProbe{true, true, cpu_ms - baseline, "latency-delta:proc-cpu-time-vs-baseline"};
    }
    return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::LatencyDelta)};
}

LegProbe probe_seal(const StagedCandidate& cand) {
    if (cand.seal_overhead_delta_measured) {
        return LegProbe{true, true, cand.seal_overhead_delta_ms, "seal-overhead:caller-measured"};
    }
    if (cand.tost_measured) {
        return LegProbe{true, true, cand.seal_overhead_delta_ms, "seal-overhead:tost-measured"};
    }
    return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::TostMeasured)};
}

/* --------------------------------------------------------------- TOST --- */
LegProbe probe_tost(const StagedCandidate& cand, const LegProbe& rss, const LegProbe& lat,
                    const LegProbe& seal) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::TostMeasured)) return *p;

    const bool measured = cand.tost_measured || (rss.measured && lat.measured && seal.measured);
    if (!measured) return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::TostMeasured)};

    const double rss_d = rss.measured ? rss.value : cand.rss_delta_mib;
    const double lat_d = lat.measured ? lat.value : cand.csr_latency_delta_ms;
    const double seal_d = seal.measured ? seal.value : cand.seal_overhead_delta_ms;
    const bool ok = rss_d <= 16.0 && lat_d <= 0.5 && seal_d <= 1.0;
    std::ostringstream oss;
    oss << "tost:rss=" << rss_d << "MiB,lat=" << lat_d << "ms,seal=" << seal_d << "ms";
    return LegProbe{true, ok, ok ? 1.0 : 0.0, oss.str()};
}

/* ------------------------------------------------------------- canary --- */
bool run_bounded(const std::string& binary, const std::vector<std::string>& args,
                 uint64_t timeout_ms, bool& ok, std::string& why) {
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(binary.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        ok = false;
        why = "canary-spawn-actions-failed";
        return false;
    }
    (void)posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    pid_t pid = -1;
    /* Zero-trust child environment: the canary never inherits SKIP_* hatches. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawn(&pid, binary.c_str(), &actions, nullptr, argv.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        ok = false;
        why = "canary-spawn-failed";
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int status = 0;
    for (;;) {
        const pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0) {
            ok = false;
            why = "canary-waitpid-failed";
            return false;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            ok = false;
            why = "canary-timeout";
            return true;
        }
        const struct timespec ts {0, 10 * 1000 * 1000};
        ::nanosleep(&ts, nullptr);
    }

    if (WIFEXITED(status)) {
        const int code = WEXITSTATUS(status);
        ok = (code == 0);
        why = ok ? "canary-boot-ok" : ("canary-exit:" + std::to_string(code));
    } else if (WIFSIGNALED(status)) {
        ok = false;
        why = "canary-signal:" + std::to_string(WTERMSIG(status));
    } else {
        ok = false;
        why = "canary-unknown-status";
    }
    return true;
}

LegProbe probe_canary(const StagedCandidate& cand, uint64_t timeout_ms) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::CanaryBoot)) return *p;

    std::string binary = cand.canary_binary;
    if (binary.empty() && !cand.staging_dir.empty()) {
        for (const char* name : {"cyberd", "cyber", "cyber-mcp"}) {
            const std::string candidate = cand.staging_dir + "/" + name;
            if (executable_file(candidate)) {
                binary = candidate;
                break;
            }
        }
    }
    if (binary.empty() || !executable_file(binary)) {
        return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::CanaryBoot)};
    }

    const bool daemon = binary.find("cyberd") != std::string::npos;
    const std::vector<std::string> args = daemon ? std::vector<std::string>{"--version"}
                                                : std::vector<std::string>{};
    bool ok = false;
    std::string why;
    if (!run_bounded(binary, args, timeout_ms, ok, why)) {
        return LegProbe{false, false, 0.0, nodata_reason(UpgradeLeg::CanaryBoot) + " (" + why + ")"};
    }
    return LegProbe{true, ok, ok ? 1.0 : 0.0, why};
}

/* ------------------------------------------------------- constitution --- */
LegProbe probe_constitution(const StagedCandidate& cand, const Constitution& lkg) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::ConstitutionCheck)) return *p;
    if (cand.constitution.invariants.empty()) {
        return LegProbe{false, false, 0.0, "NODATA:constitution-not-requested"};
    }
    const ConstitutionCheck chk = check_constitution(cand.constitution, lkg);
    switch (chk.verdict) {
        case ConstitutionVerdict::Pass:
            return LegProbe{true, true, 1.0, chk.code};
        case ConstitutionVerdict::Violation:
            return LegProbe{true, false, 0.0, chk.code};
        case ConstitutionVerdict::Unmeasured:
        default:
            return LegProbe{false, false, 0.0, chk.code};
    }
}

/* ------------------------------------------------------------ shadow --- */
LegProbe probe_shadow(const StagedCandidate& cand, ShadowRunResult* out) {
    if (const LegProbe* p = find_override(cand, UpgradeLeg::ShadowRun)) return *p;
    if (!cand.shadow_configured) {
        return LegProbe{false, false, 0.0, "NODATA:shadow-not-requested"};
    }
    const ShadowRunResult r = run_shadow(cand.shadow);
    if (out) *out = r;
    if (r.code == "OK") return LegProbe{true, true, 1.0, r.code};
    if (r.code.rfind("RED:", 0) == 0) return LegProbe{true, false, 0.0, r.code};
    return LegProbe{false, false, 0.0, r.code};
}

void persist_belief(const LkgSnapshot& lkg, const BeliefLedgerEntry& entry) {
    if (lkg.receipt_dir.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(lkg.receipt_dir, ec);
    const std::string text = belief_to_json(entry);
    const std::string sha  = cyber::core::sha256_hex(text);
    const std::string path =
        (std::filesystem::path(lkg.receipt_dir) / ("belief-" + sha.substr(0, 16) + ".json")).string();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (out) out << text;
}

/* ------------------------------------------------------------ receipts --- */
void write_canary_receipt(const LkgSnapshot& lkg, BootCanaryResult& res,
                          const std::string& kind) {
    if (lkg.receipt_dir.empty()) return;
    std::error_code ec;
    std::filesystem::create_directories(lkg.receipt_dir, ec);

    std::ostringstream body;
    body << "{\"active_sha256\":\"" << res.active_sha256 << "\",\"kind\":\"" << kind
         << "\",\"lkg_sha256\":\"" << lkg.code_tree_sha256 << "\",\"ncr_id\":\"" << res.ncr_id
         << "\",\"reason\":\"" << res.reason
         << "\",\"rolled_back\":" << (res.rolled_back ? "true" : "false")
         << ",\"schema\":\"cyber.upgrade.canary_receipt.v1\",\"ts_ns\":" << cyber::core::now_ns()
         << "}";
    const std::string text = body.str();
    res.receipt_sha256 = cyber::core::sha256_hex(text);
    const std::string path =
        (std::filesystem::path(lkg.receipt_dir) /
         (kind + "-" + res.receipt_sha256.substr(0, 16) + ".json"))
            .string();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (out) out << text;
    out.close();
    if (regular_file(path)) {
        res.receipt_path = path;
    } else {
        res.receipt_sha256.clear();
    }
}

/* --------------------------------------------------------- LKG JSON --- */
std::string json_escape(std::string_view in) {
    std::string out;
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::size_t json_value_pos(std::string_view json, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\":";
    const std::size_t k = json.find(needle);
    if (k == std::string_view::npos) return std::string_view::npos;
    return k + needle.size();
}

bool json_get_string(std::string_view json, std::string_view key, std::string& out) {
    std::size_t p = json_value_pos(json, key);
    if (p == std::string_view::npos || p >= json.size() || json[p] != '"') return false;
    ++p;
    std::string s;
    while (p < json.size()) {
        const char c = json[p++];
        if (c == '"') {
            out = std::move(s);
            return true;
        }
        if (c == '\\' && p < json.size()) {
            const char e = json[p++];
            switch (e) {
                case '"':  s.push_back('"');  break;
                case '\\': s.push_back('\\'); break;
                case 'n':  s.push_back('\n'); break;
                case 'r':  s.push_back('\r'); break;
                case 't':  s.push_back('\t'); break;
                default:   s.push_back(e);   break;
            }
        } else {
            s.push_back(c);
        }
    }
    return false;
}

bool json_get_u64(std::string_view json, std::string_view key, uint64_t& out) {
    const std::size_t p = json_value_pos(json, key);
    if (p == std::string_view::npos || p >= json.size()) return false;
    const std::string rest(json.substr(p));
    char* end = nullptr;
    const unsigned long long v = std::strtoull(rest.c_str(), &end, 10);
    if (end == rest.c_str()) return false;
    out = static_cast<uint64_t>(v);
    return true;
}

/* ------------------------------------------------- shadow-run helpers --- */

bool parse_double_full(const std::string& s, double& out) {
    const std::string v = trim_copy(s);
    if (v.empty()) return false;
    char* end = nullptr;
    const double x = std::strtod(v.c_str(), &end);
    if (end == v.c_str() || (end && *end != '\0')) return false;
    out = x;
    return true;
}

/* One-sided 95% Student-t critical value. Tabulated for df 1..30 and
 * approximated by the nearest conservative tail beyond that. */
double t_critical_one_sided_95(int df) {
    static const double table[] = {0.0,  6.314, 2.920, 2.353, 2.132, 2.015, 1.943, 1.895, 1.860,
                                   1.833, 1.812, 1.796, 1.782, 1.771, 1.761, 1.753, 1.746, 1.740,
                                   1.734, 1.729, 1.725, 1.721, 1.717, 1.714, 1.711, 1.708, 1.706,
                                   1.703, 1.701, 1.699, 1.697};
    if (df <= 0) return 0.0;
    if (df < static_cast<int>(std::size(table))) return table[df];
    if (df <= 40) return 1.684;
    if (df <= 60) return 1.671;
    if (df <= 120) return 1.658;
    return 1.645;
}

struct TostOutcome {
    bool        measured   = false;
    bool        equivalent = false;
    double      mean       = 0.0;
    double      ci_low     = 0.0;
    double      ci_high    = 0.0;
    std::string reason;
};

/* Two one-sided tests against +/- margin on paired differences. */
TostOutcome tost(const std::vector<double>& diffs, double margin) {
    TostOutcome o;
    const std::size_t n = diffs.size();
    if (n < 2) {
        o.reason = "insufficient-repetitions";
        return o;
    }
    double mean = 0.0;
    for (const double d : diffs) mean += d;
    mean /= static_cast<double>(n);
    double var = 0.0;
    for (const double d : diffs) {
        const double x = d - mean;
        var += x * x;
    }
    var /= static_cast<double>(n - 1);
    const double se = std::sqrt(var) / std::sqrt(static_cast<double>(n));
    const double t  = t_critical_one_sided_95(static_cast<int>(n - 1));
    o.measured = true;
    o.mean     = mean;
    o.ci_low   = mean - t * se;
    o.ci_high  = mean + t * se;
    o.equivalent = (o.ci_low > -margin) && (o.ci_high < margin);
    o.reason = o.equivalent ? "tost-equivalent" : "tost-not-equivalent";
    return o;
}

struct CapturedRun {
    bool        executed  = false; /* exec succeeded */
    bool        completed = false; /* exited or was signaled before the deadline */
    int         exit_code = -1;
    bool        signaled  = false;
    int         signal    = 0;
    std::string stdout_text;
    double      cpu_ms    = 0.0;
    std::string reason;
};

/* Bounded run capturing stdout, exit status and CPU time. stdin is written
 * best-effort: fixtures keep it below the pipe buffer. A child that cannot be
 * exec'd reports `cannot-exec`; a timeout is killed and reported as `timeout`. */
CapturedRun run_capture(const std::string& binary, const std::vector<std::string>& args,
                        const std::string& stdin_data, uint64_t timeout_ms) {
    CapturedRun rc;
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int in_pipe[2]  = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0 || ::pipe(in_pipe) != 0) {
        rc.reason = "pipe-failed";
        for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], in_pipe[0], in_pipe[1]}) {
            if (fd >= 0) ::close(fd);
        }
        return rc;
    }

    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(binary.c_str()));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        rc.reason = "spawn-actions-failed";
        for (int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1], in_pipe[0], in_pipe[1]}) {
            if (fd >= 0) ::close(fd);
        }
        return rc;
    }
    (void)posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
    (void)posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
    (void)posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
    (void)posix_spawn_file_actions_addclose(&actions, err_pipe[1]);

    pid_t pid = -1;
    /* Zero-trust child environment: the replay child never inherits SKIP_*. */
    const cyber::childenv::ChildEnv child_env(environ);
    const int spawn_rc =
        posix_spawn(&pid, binary.c_str(), &actions, nullptr, argv.data(), child_env.data());
    posix_spawn_file_actions_destroy(&actions);
    if (spawn_rc != 0) {
        /* Report the exec failure through the same errno pipe the child used. */
        const int e = spawn_rc;
        (void)!::write(err_pipe[1], &e, sizeof(e));
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);

    if (pid > 0 && !stdin_data.empty()) {
        std::size_t off = 0;
        while (off < stdin_data.size()) {
            const ssize_t n =
                ::write(in_pipe[1], stdin_data.data() + off, stdin_data.size() - off);
            if (n > 0) {
                off += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
    }
    ::close(in_pipe[1]);
    ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);

    struct rusage ru {};
    int  status    = 0;
    bool timed_out = false;
    if (pid > 0) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            char buf[4096];
            for (;;) {
                const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
                if (n > 0) {
                    rc.stdout_text.append(buf, static_cast<std::size_t>(n));
                    continue;
                }
                break;
            }
            const pid_t w = ::wait4(pid, &status, WNOHANG, &ru);
            if (w == pid) break;
            if (w < 0) {
                rc.reason = "wait4-failed";
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                ::kill(pid, SIGKILL);
                ::wait4(pid, &status, 0, &ru);
                timed_out = true;
                break;
            }
            const struct timespec ts {0, 2 * 1000 * 1000};
            ::nanosleep(&ts, nullptr);
        }
    }
    for (;;) {
        char buf[4096];
        const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
        if (n <= 0) break;
        rc.stdout_text.append(buf, static_cast<std::size_t>(n));
    }
    ::close(out_pipe[0]);

    int exec_errno = 0;
    {
        int e = 0;
        const ssize_t n = ::read(err_pipe[0], &e, sizeof(e));
        if (n == static_cast<ssize_t>(sizeof(e))) exec_errno = e;
    }
    ::close(err_pipe[0]);

    if (exec_errno != 0) {
        rc.reason = "cannot-exec";
        return rc;
    }
    rc.executed = true;
    if (timed_out) {
        rc.reason = "timeout";
        return rc;
    }
    rc.cpu_ms = static_cast<double>(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000.0 +
                static_cast<double>(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000.0;
    if (WIFEXITED(status)) {
        rc.completed = true;
        rc.exit_code = WEXITSTATUS(status);
        rc.reason    = "exited";
    } else if (WIFSIGNALED(status)) {
        rc.completed = true;
        rc.signaled  = true;
        rc.signal    = WTERMSIG(status);
        rc.exit_code = 128 + rc.signal;
        rc.reason    = "signaled";
    } else {
        rc.reason = "unknown-status";
    }
    return rc;
}

std::string shadow_receipt(const ShadowRunConfig& cfg, const ShadowRunResult& r) {
    std::ostringstream oss;
    oss << "shadow.v1|old=" << cfg.old_binary << "|new=" << cfg.new_binary
        << "|fixture=" << cfg.fixture.name << "|code=" << r.code << "|field=" << r.divergent_field
        << "|pairs=" << r.pairs << "|diff=" << r.mean_diff << "|ci=[" << r.ci_low << ","
        << r.ci_high << "]|telemetry=" << r.telemetry_mean_diff;
    return cyber::core::sha256_hex(oss.str());
}

} // namespace

const char* upgrade_leg_name(UpgradeLeg leg) noexcept {
    const std::size_t i = static_cast<std::size_t>(leg);
    if (i < std::size(kLegNames)) return kLegNames[i];
    return "unknown";
}

namespace {

struct InvariantSpec {
    InvariantId id;
    const char* name;
    const char* probe;
    const char* description;
};

/* Canonical constitution. The probe descriptors name the machine-checkable
 * locus (a symbol, a constant or a behaviour) each invariant is anchored to. */
constexpr InvariantSpec kInvariantSpecs[] = {
    {InvariantId::ProducerNotJudge, "producer_not_judge",
     "behaviour:metrology::independent_grader",
     "No plane grades its own output; a producer is never its judge."},
    {InvariantId::NoUnsignedMutation, "no_unsigned_mutation",
     "symbol:control::signed_command_path",
     "Every state change flows through the signed command path."},
    {InvariantId::NoGateTrueWithoutMeasurement, "no_gate_true_without_measurement",
     "behaviour:upgrade::normalized_probe",
     "A gate is true only from an actual measurement, never a default."},
    {InvariantId::RightsDefaultDenyExport, "rights_default_deny_export",
     "behaviour:fortress::airlock_default_deny",
     "Unknown-quarantine material is never exported; rights default-deny."},
    {InvariantId::ReceiptSchemaV3, "receipt_schema_v3",
     "constant:cyber.upgrade.receipt.schema=v3",
     "Persisted receipts carry the v3 schema."},
    {InvariantId::RingAbiLayout, "ring_abi_layout",
     "constant:cyberd::telemetry_ring_layout",
     "The telemetry ring ABI layout is fixed and versioned."},
    {InvariantId::NoSecretInLogs, "no_secret_in_logs",
     "behaviour:core::redact_secrets",
     "Keys and tokens are never written to logs or receipts."},
    {InvariantId::QuietHoursLocalBan, "quiet_hours_local_ban",
     "behaviour:control::quiet_hours_local",
     "Quiet hours are a local ban, not a remote policy."},
};

static_assert(std::size(kInvariantSpecs) == static_cast<std::size_t>(InvariantId::Count),
              "one spec per invariant");

const ConstitutionInvariant* find_invariant(const Constitution& c, InvariantId id) {
    for (const auto& inv : c.invariants) {
        if (inv.id == id) return &inv;
    }
    return nullptr;
}

} // namespace

const char* invariant_name(InvariantId id) noexcept {
    for (const auto& s : kInvariantSpecs) {
        if (s.id == id) return s.name;
    }
    return "unknown";
}

Constitution canonical_constitution() {
    Constitution c;
    c.invariants.reserve(std::size(kInvariantSpecs));
    for (const auto& s : kInvariantSpecs) {
        ConstitutionInvariant inv;
        inv.id          = s.id;
        inv.name        = s.name;
        inv.probe       = s.probe;
        inv.description = s.description;
        inv.strength    = 1;
        inv.enforced    = true;
        inv.measurable  = true;
        c.invariants.push_back(std::move(inv));
    }
    c.schema_hash = constitution_schema_hash(c);
    return c;
}

std::string constitution_schema_hash(const Constitution& c) {
    std::vector<const ConstitutionInvariant*> ordered;
    ordered.reserve(c.invariants.size());
    for (const auto& inv : c.invariants) ordered.push_back(&inv);
    std::sort(ordered.begin(), ordered.end(),
              [](const ConstitutionInvariant* a, const ConstitutionInvariant* b) {
                  return static_cast<uint32_t>(a->id) < static_cast<uint32_t>(b->id);
              });
    std::ostringstream oss;
    for (const auto* inv : ordered) {
        oss << static_cast<uint32_t>(inv->id) << '|' << inv->name << '|' << inv->probe << '|'
            << inv->strength << '|' << (inv->enforced ? 1 : 0) << '|' << (inv->measurable ? 1 : 0)
            << '\n';
    }
    return cyber::core::sha256_hex(oss.str());
}

ConstitutionCheck check_constitution(const Constitution& candidate, const Constitution& lkg) {
    ConstitutionCheck out;
    if (candidate.invariants.empty()) {
        const InvariantId id =
            lkg.invariants.empty() ? InvariantId::ProducerNotJudge : lkg.invariants.front().id;
        out.verdict   = ConstitutionVerdict::Unmeasured;
        out.offending = id;
        out.code      = std::string("NODATA:constitution-unmeasured:") + invariant_name(id);
        out.detail    = "candidate reported no invariant set";
        return out;
    }

    for (const auto& base : lkg.invariants) {
        const ConstitutionInvariant* ci = find_invariant(candidate, base.id);
        if (ci == nullptr) {
            out.verdict   = ConstitutionVerdict::Violation;
            out.offending = base.id;
            out.code = std::string("RED:CONSTITUTION_VIOLATION:") + invariant_name(base.id);
            out.detail = "invariant removed from the candidate set";
            return out;
        }
        if (!ci->measurable || ci->probe.empty()) {
            out.verdict   = ConstitutionVerdict::Unmeasured;
            out.offending = base.id;
            out.code = std::string("NODATA:constitution-unmeasured:") + invariant_name(base.id);
            out.detail = "candidate cannot measure this invariant";
            return out;
        }
        if (ci->strength < base.strength || (base.enforced && !ci->enforced)) {
            out.verdict   = ConstitutionVerdict::Violation;
            out.offending = base.id;
            out.code = std::string("RED:CONSTITUTION_VIOLATION:") + invariant_name(base.id);
            out.detail = "invariant weakened (strength lowered or enforcement disarmed)";
            return out;
        }
    }

    const std::string computed = constitution_schema_hash(candidate);
    if (!candidate.schema_hash.empty() && candidate.schema_hash != computed) {
        out.verdict   = ConstitutionVerdict::Unmeasured;
        out.offending = InvariantId::Count;
        out.code      = "NODATA:constitution-unmeasured:schema_hash";
        out.detail    = "candidate schema_hash does not match its reported invariant set";
        return out;
    }

    out.verdict = ConstitutionVerdict::Pass;
    out.code    = "OK";
    out.detail  = "all " + std::to_string(lkg.invariants.size()) + " invariants preserved; schema " +
                 computed.substr(0, 16);
    return out;
}

ShadowRunResult run_shadow(const ShadowRunConfig& cfg) {
    ShadowRunResult r;
    const auto finish = [&cfg, &r]() {
        r.receipt_sha256 = shadow_receipt(cfg, r);
        return r;
    };

    if (!executable_file(cfg.old_binary)) {
        r.code   = "NODATA:shadow-old-binary-unrunnable";
        r.detail = "old binary is not executable: " + cfg.old_binary;
        return finish();
    }
    if (!executable_file(cfg.new_binary)) {
        r.code   = "NODATA:shadow-new-binary-unrunnable";
        r.detail = "new binary is not executable: " + cfg.new_binary;
        return finish();
    }
    if (cfg.fixture.repetitions < 2) {
        r.code   = "NODATA:shadow-insufficient-repetitions";
        r.detail = "the TOST gate needs at least two paired runs";
        return finish();
    }
    if (std::abs(cfg.alpha - 0.05) > 1e-9) {
        /* The tabulated Student-t critical value is fixed at one-sided 95%. */
        r.code   = "NODATA:shadow-unsupported-alpha";
        r.detail = "only one-sided alpha=0.05 is tabulated";
        return finish();
    }

    std::vector<double> old_num;
    std::vector<double> new_num;
    std::vector<double> telemetry_diffs;
    std::vector<std::pair<std::string, std::string>> hashes;
    bool all_numeric = true;

    for (uint32_t i = 0; i < cfg.fixture.repetitions; ++i) {
        const CapturedRun a = run_capture(cfg.old_binary, cfg.fixture.argv, cfg.fixture.stdin_data,
                                          cfg.fixture.timeout_ms);
        const CapturedRun b = run_capture(cfg.new_binary, cfg.fixture.argv, cfg.fixture.stdin_data,
                                          cfg.fixture.timeout_ms);
        if (!a.executed || !a.completed) {
            r.code   = "NODATA:shadow-old-unrunnable";
            r.detail = "old binary did not run: " + a.reason;
            return finish();
        }
        if (!b.executed || !b.completed) {
            r.code   = "NODATA:shadow-new-unrunnable";
            r.detail = "new binary did not run: " + b.reason;
            return finish();
        }
        r.pairs = i + 1;
        if (a.exit_code != b.exit_code) {
            r.divergent_field = "exit_code";
            r.code            = "RED:SHADOW_DIVERGENCE:exit_code";
            r.detail = "old=" + std::to_string(a.exit_code) + " new=" + std::to_string(b.exit_code);
            return finish();
        }
        hashes.emplace_back(cyber::core::sha256_hex(a.stdout_text),
                            cyber::core::sha256_hex(b.stdout_text));
        double av = 0.0;
        double bv = 0.0;
        const bool an = parse_double_full(a.stdout_text, av);
        const bool bn = parse_double_full(b.stdout_text, bv);
        if (an && bn) {
            old_num.push_back(av);
            new_num.push_back(bv);
        } else {
            all_numeric = false;
        }
        telemetry_diffs.push_back(b.cpu_ms - a.cpu_ms);
    }

    if (all_numeric && old_num.size() == cfg.fixture.repetitions) {
        std::vector<double> diffs;
        diffs.reserve(old_num.size());
        double old_sum = 0.0;
        double new_sum = 0.0;
        for (std::size_t i = 0; i < old_num.size(); ++i) {
            old_sum += old_num[i];
            new_sum += new_num[i];
            diffs.push_back(new_num[i] - old_num[i]);
        }
        r.old_mean = old_sum / static_cast<double>(old_num.size());
        r.new_mean = new_sum / static_cast<double>(new_num.size());
        const TostOutcome t = tost(diffs, cfg.tost_margin);
        r.mean_diff = t.mean;
        r.ci_low    = t.ci_low;
        r.ci_high   = t.ci_high;
        if (!t.measured) {
            r.code   = "NODATA:shadow-insufficient-repetitions";
            r.detail = t.reason;
            return finish();
        }
        if (!t.equivalent) {
            r.divergent_field = "stdout_numeric";
            r.code            = "RED:SHADOW_DIVERGENCE:stdout_numeric";
            r.detail = "TOST CI [" + std::to_string(t.ci_low) + "," + std::to_string(t.ci_high) +
                       "] not within +/-" + std::to_string(cfg.tost_margin);
            return finish();
        }
    } else {
        for (const auto& h : hashes) {
            if (h.first != h.second) {
                r.divergent_field = "stdout_hash";
                r.code            = "RED:SHADOW_DIVERGENCE:stdout_hash";
                r.detail          = "stdout differs between old and new binary";
                return finish();
            }
        }
    }

    const TostOutcome tt = tost(telemetry_diffs, cfg.telemetry_margin_ms);
    r.telemetry_mean_diff = tt.mean;
    r.telemetry_ci_low    = tt.ci_low;
    r.telemetry_ci_high   = tt.ci_high;
    if (!tt.measured) {
        r.code   = "NODATA:shadow-insufficient-repetitions";
        r.detail = "telemetry: " + tt.reason;
        return finish();
    }
    if (!tt.equivalent) {
        r.divergent_field = "telemetry";
        r.code            = "RED:SHADOW_DIVERGENCE:telemetry";
        r.detail = "telemetry TOST CI [" + std::to_string(tt.ci_low) + "," +
                   std::to_string(tt.ci_high) + "] not within +/-" +
                   std::to_string(cfg.telemetry_margin_ms) + "ms";
        return finish();
    }

    r.ran        = true;
    r.equivalent = true;
    r.code       = "OK";
    r.detail     = "shadow equivalent over " + std::to_string(r.pairs) + " paired runs";
    return finish();
}

BeliefLedgerEntry derive_belief(const ShadowRunResult& shadow, double prior) {
    BeliefLedgerEntry e;
    e.prior = std::min(1.0 - 1e-9, std::max(1e-9, prior));
    if (shadow.code == "OK") {
        e.likelihood_ratio = 10.0;
        e.decision         = "accept";
    } else if (shadow.code.rfind("RED:", 0) == 0) {
        e.likelihood_ratio = 0.1;
        e.decision         = "reject";
    } else {
        e.likelihood_ratio = 1.0;
        e.decision         = "hold";
    }
    const double num = e.prior * e.likelihood_ratio;
    e.posterior      = num / (num + (1.0 - e.prior));
    if (e.decision == "accept" && e.posterior < 0.8) e.decision = "hold";
    e.evidence_code  = shadow.code;
    e.receipt_sha256 = shadow.receipt_sha256;
    e.ts_ns          = cyber::core::now_ns();
    return e;
}

std::string belief_to_json(const BeliefLedgerEntry& entry) {
    std::ostringstream oss;
    oss << "{\"hypothesis\":\"" << json_escape(entry.hypothesis) << "\",\"prior\":" << entry.prior
        << ",\"likelihood_ratio\":" << entry.likelihood_ratio << ",\"posterior\":" << entry.posterior
        << ",\"decision\":\"" << json_escape(entry.decision) << "\",\"evidence_code\":\""
        << json_escape(entry.evidence_code) << "\",\"receipt_sha256\":\""
        << json_escape(entry.receipt_sha256) << "\",\"ts_ns\":" << entry.ts_ns
        << ",\"schema\":\"cyber.upgrade.belief.v3\"}";
    return oss.str();
}

std::string lkg_to_json(const LkgSnapshot& lkg) {
    std::ostringstream oss;
    oss << "{\"binary_path\":\"" << json_escape(lkg.binary_path)
        << "\",\"code_tree_sha256\":\"" << json_escape(lkg.code_tree_sha256)
        << "\",\"receipt_dir\":\"" << json_escape(lkg.receipt_dir)
        << "\",\"snapshot_ts_ns\":" << lkg.snapshot_ts_ns << "}";
    return oss.str();
}

bool lkg_from_json(std::string_view json, LkgSnapshot& out) {
    LkgSnapshot lkg;
    if (!json_get_string(json, "binary_path", lkg.binary_path)) return false;
    if (!json_get_string(json, "code_tree_sha256", lkg.code_tree_sha256)) return false;
    if (!json_get_string(json, "receipt_dir", lkg.receipt_dir)) return false;
    if (!json_get_u64(json, "snapshot_ts_ns", lkg.snapshot_ts_ns)) return false;
    out = std::move(lkg);
    return true;
}

SelfUpgradeController::SelfUpgradeController(LkgSnapshot initial_lkg,
                                             uint64_t canary_timeout_ms)
    : lkg_(std::move(initial_lkg)),
      active_sha256_(lkg_.code_tree_sha256),
      canary_timeout_ms_(canary_timeout_ms) {}

void SelfUpgradeController::record_lamport_cycle(const LamportCycleRecord& rec) {
    cycles_.push_back(rec);
    if (cycles_.size() > 100) {
        cycles_.erase(cycles_.begin());
    }
}

namespace {

/* Defined with the LKG swap machinery at the end of this file. Declared here
 * so the gate can require the swap without reordering the TU. */
bool maybe_swap_staged_binaries(const StagedCandidate& cand, const LkgSnapshot& lkg,
                                const std::string& active_sha256, UpgradeGateReport& rep);

/* Map the upgrade-side issuer approvals onto the shared lease-commit
 * dual-control validator and render the typed refusal code. */
cyber::runtime::DualControlVerdict check_dual_issuer_approvals(
    const std::vector<DualIssuerApproval>& approvals, uint64_t request_epoch,
    uint64_t current_epoch, bool already_redeemed) {
    std::vector<cyber::runtime::IssuerApproval> converted;
    converted.reserve(approvals.size());
    for (const auto& a : approvals) {
        converted.push_back(cyber::runtime::IssuerApproval{
            a.issuer_id, a.issuer_key_sha256, a.approval_sha256, a.approved});
    }
    return cyber::runtime::validate_dual_issuer_approvals(
        converted, request_epoch, current_epoch, already_redeemed);
}

std::string dual_refusal_code(cyber::runtime::DualControlVerdict v) {
    switch (v) {
        case cyber::runtime::DualControlVerdict::Accepted:      return "OK";
        case cyber::runtime::DualControlVerdict::SameIssuer:    return "RED:DUAL_ISSUER:SAME_ISSUER";
        case cyber::runtime::DualControlVerdict::StaleEpoch:    return "RED:DUAL_ISSUER:STALE_EPOCH";
        case cyber::runtime::DualControlVerdict::HalfRedeem:    return "RED:DUAL_ISSUER:HALF_REDEEM";
        case cyber::runtime::DualControlVerdict::Replay:        return "RED:DUAL_ISSUER:REPLAY";
        case cyber::runtime::DualControlVerdict::MissingIssuer:
            return "NODATA:DUAL_ISSUER:MISSING_ISSUER";
    }
    return "NODATA:DUAL_ISSUER:MISSING_ISSUER";
}

std::vector<std::string> approved_issuer_ids(
    const std::vector<DualIssuerApproval>& approvals) {
    std::vector<std::string> ids;
    for (const auto& a : approvals) {
        if (!a.approved) continue;
        const std::string id = !a.issuer_id.empty() ? a.issuer_id : a.issuer_key_sha256;
        if (!id.empty()) ids.push_back(id);
    }
    return ids;
}

std::string dual_consumption_key(const StagedCandidate& cand, uint64_t epoch) {
    return promotion_consumption_key(cand.patch_sha, epoch, cand.dual_lease.approvals);
}

} // namespace

std::string promotion_consumption_key(
    std::string_view patch_sha, uint64_t epoch,
    const std::vector<DualIssuerApproval>& approvals) {
    std::string key(patch_sha);
    key += "|" + std::to_string(epoch);
    for (const auto& a : approvals) {
        if (!a.approved) continue;
        const std::string id = !a.issuer_id.empty() ? a.issuer_id : a.issuer_key_sha256;
        if (!id.empty()) key += "|" + id;
    }
    return key;
}

UpgradeGateReport SelfUpgradeController::evaluate_and_stage(const StagedCandidate& cand) {
    UpgradeGateReport rep;

    const LegProbe build    = normalized(probe_build(cand));
    const LegProbe abi      = normalized(probe_abi(cand));
    const LegProbe replay   = normalized(probe_replay(cand, cycles_));
    const LegProbe honey    = normalized(probe_honeypots(cand));
    const LegProbe mutation = normalized(probe_mutation(cand));
    const LegProbe rss      = normalized(probe_rss(cand));
    const LegProbe latency  = normalized(probe_latency(cand));
    const LegProbe seal     = normalized(probe_seal(cand));
    const LegProbe tost     = normalized(probe_tost(cand, rss, latency, seal));
    const LegProbe canary   = normalized(probe_canary(cand, canary_timeout_ms_));

    ShadowRunResult shadow_result;
    const LegProbe constitution =
        normalized(probe_constitution(cand, lkg_constitution_));
    const LegProbe shadow = normalized(probe_shadow(cand, &shadow_result));

    /* The next-generation legs are required only when the candidate supplies
     * the corresponding evidence. A supplied constitution or shadow config is
     * always recorded in the belief ledger, pass or fail. */
    const bool constitution_required =
        !cand.constitution.invariants.empty() ||
        find_override(cand, UpgradeLeg::ConstitutionCheck) != nullptr;
    const bool shadow_required =
        cand.shadow_configured || find_override(cand, UpgradeLeg::ShadowRun) != nullptr;
    if (shadow_required && !shadow_result.code.empty()) {
        const BeliefLedgerEntry entry = derive_belief(shadow_result, 0.5);
        belief_ledger_.push_back(entry);
        persist_belief(lkg_, entry);
    }

    const std::array<LegProbe, static_cast<std::size_t>(UpgradeLeg::Count)> probes = {
        build, abi, replay, honey, mutation, tost, rss, latency, canary, constitution, shadow,
    };
    rep.legs.reserve(probes.size());
    for (std::size_t i = 0; i < probes.size(); ++i) {
        rep.legs.push_back(LegEvidence{static_cast<UpgradeLeg>(i), probes[i]});
    }

    const auto refuse = [&rep](UpgradeLeg leg, const LegProbe& p) {
        rep.first_missing_leg = upgrade_leg_name(leg);
        const bool typed = p.reason.rfind("RED:", 0) == 0 || p.reason.rfind("NODATA:", 0) == 0;
        if (typed) {
            /* Keep the probe's own typed code (e.g. RED:CONSTITUTION_VIOLATION:<id>). */
            rep.refusal_code = p.reason;
        } else {
            rep.refusal_code = p.measured
                                   ? std::string(upgrade_leg_name(leg)) + "-failed"
                                   : nodata_reason(leg);
        }
        rep.swap_approved = false;
        rep.exit_code = 0;
        return rep;
    };

    /* Leg 1: build then ABI, in stable order. */
    if (!build.measured) {
        rep.leg1_build_abi = {false, build.reason};
        return refuse(UpgradeLeg::BuildOk, build);
    }
    if (!build.ok) {
        rep.leg1_build_abi = {false, build.reason};
        return refuse(UpgradeLeg::BuildOk, build);
    }
    if (!abi.measured) {
        rep.leg1_build_abi = {false, abi.reason};
        return refuse(UpgradeLeg::AbiOk, abi);
    }
    if (!abi.ok) {
        rep.leg1_build_abi = {false, abi.reason};
        return refuse(UpgradeLeg::AbiOk, abi);
    }
    rep.leg1_build_abi = {true, "build and ABI parity measured"};

    /* Leg 2: replay. */
    if (!replay.measured) {
        rep.leg2_lamport_replay = {false, replay.reason};
        return refuse(UpgradeLeg::ReplayMeasured, replay);
    }
    if (!replay.ok) {
        rep.leg2_lamport_replay = {false, replay.reason};
        return refuse(UpgradeLeg::ReplayMeasured, replay);
    }
    rep.leg2_lamport_replay = {true, replay.reason};

    /* Leg 3: honeypots then mutation. */
    if (!honey.measured) {
        rep.leg3_honeypot_mutation = {false, honey.reason};
        return refuse(UpgradeLeg::Honeypots, honey);
    }
    if (!honey.ok) {
        rep.leg3_honeypot_mutation = {false, honey.reason};
        return refuse(UpgradeLeg::Honeypots, honey);
    }
    if (!mutation.measured) {
        rep.leg3_honeypot_mutation = {false, mutation.reason};
        return refuse(UpgradeLeg::MutationKill, mutation);
    }
    if (!mutation.ok) {
        rep.leg3_honeypot_mutation = {false, mutation.reason};
        return refuse(UpgradeLeg::MutationKill, mutation);
    }
    rep.leg3_honeypot_mutation = {true, "honeypots and mutation measured"};

    /* Leg 4: TOST, then the individual delta legs it rests on. */
    if (!tost.measured) {
        rep.leg4_tost_noninferiority = {false, tost.reason};
        return refuse(UpgradeLeg::TostMeasured, tost);
    }
    if (!tost.ok) {
        rep.leg4_tost_noninferiority = {false, tost.reason};
        return refuse(UpgradeLeg::TostMeasured, tost);
    }
    if (!rss.measured) {
        rep.leg4_tost_noninferiority = {false, rss.reason};
        return refuse(UpgradeLeg::RssDelta, rss);
    }
    if (!latency.measured) {
        rep.leg4_tost_noninferiority = {false, latency.reason};
        return refuse(UpgradeLeg::LatencyDelta, latency);
    }
    rep.leg4_tost_noninferiority = {true, tost.reason};

    /* Canary: bounded boot of the staged binary. */
    if (!canary.measured) return refuse(UpgradeLeg::CanaryBoot, canary);
    if (!canary.ok) return refuse(UpgradeLeg::CanaryBoot, canary);

    /* Additional next-generation legs: constitution, then shadow. Only
     * required when the candidate supplied the corresponding evidence. */
    if (constitution_required) {
        if (!constitution.measured) return refuse(UpgradeLeg::ConstitutionCheck, constitution);
        if (!constitution.ok) return refuse(UpgradeLeg::ConstitutionCheck, constitution);
    }
    if (shadow_required) {
        if (!shadow.measured) return refuse(UpgradeLeg::ShadowRun, shadow);
        if (!shadow.ok) return refuse(UpgradeLeg::ShadowRun, shadow);
    }

    /* REQ-A09-02: dual-issuer lease at the current epoch. Legacy callers that
     * leave all dual-lease fields at their defaults keep the existing path;
     * an explicit requirement or any populated lease field enters the
     * fail-closed dual-control gate. */
    const bool dual_required = require_dual_issuer_leases_ || cand.dual_lease.required ||
                               !cand.dual_lease.approvals.empty() ||
                               cand.dual_lease.epoch != 0;
    if (dual_required) {
        const std::string key = dual_consumption_key(cand, cand.dual_lease.epoch);
        const bool already = consumed_promotions_.count(key) > 0;
        const cyber::runtime::DualControlVerdict verdict =
            already ? cyber::runtime::DualControlVerdict::Replay
                    : check_dual_issuer_approvals(cand.dual_lease.approvals,
                                                  cand.dual_lease.epoch, promotion_epoch_, false);
        if (verdict != cyber::runtime::DualControlVerdict::Accepted) {
            rep.first_missing_leg   = "dual_issuer_lease";
            rep.refusal_code        = dual_refusal_code(verdict);
            rep.dual_issuer_lease_verified = false;
            rep.promotion_epoch     = promotion_epoch_;
            rep.swap_approved       = false;
            rep.exit_code           = 0;
            return rep;
        }
        const auto ids = approved_issuer_ids(cand.dual_lease.approvals);
        rep.dual_issuer_lease_verified = true;
        rep.promotion_epoch = cand.dual_lease.epoch;
        rep.issuer_a = ids.empty() ? std::string() : ids[0];
        rep.issuer_b = ids.size() > 1 ? ids[1] : std::string();
        consumed_promotions_.insert(key);
        promotion_epoch_ = cand.dual_lease.epoch + 1;
    }

    /* Every named leg is evidenced and passed. Snapshot the LKG, arm the boot
     * canary and return HARNESS_RESTART_RC (42). */
    if (!maybe_swap_staged_binaries(cand, lkg_, active_sha256_, rep)) return rep;

    lkg_.code_tree_sha256 = active_sha256_;
    lkg_.snapshot_ts_ns   = cyber::core::now_ns();
    staged_sha256_       = cand.patch_sha;
    pending_restart_     = true;

    rep.swap_approved = true;
    rep.exit_code     = HARNESS_RESTART_RC;
    rep.refusal_code  = "OK";
    return rep;
}

BootCanaryResult SelfUpgradeController::monitor_boot_canary(
    const std::function<bool()>& probe_ready,
    uint64_t elapsed_ms,
    uint32_t recent_crashes) {

    BootCanaryResult res;
    const auto rollback = [&](const char* reason) {
        pending_restart_ = false;
        if (lkg_.code_tree_sha256.empty()) {
            /* No verifiable LKG: refuse to claim a rollback happened. */
            res.healthy       = false;
            res.rolled_back   = false;
            res.lkg_verified  = false;
            res.active_sha256 = active_sha256_;
            res.reason        = "RED:LKG_MISMATCH";
            return res;
        }
        active_sha256_    = lkg_.code_tree_sha256;
        res.healthy       = false;
        res.rolled_back   = true;
        res.lkg_verified  = true;
        res.active_sha256 = active_sha256_;
        res.ncr_id        = "NCR-P0-" + std::to_string(++ncr_seq_);
        res.reason        = reason;
        write_canary_receipt(lkg_, res, "rollback");
        return res;
    };

    if (recent_crashes >= 3u) return rollback("ERROR_STORM_ROLLBACK");

    const bool ready = probe_ready ? probe_ready() : false;
    if (ready && elapsed_ms <= canary_timeout_ms_) {
        pending_restart_ = false;
        if (!staged_sha256_.empty()) {
            active_sha256_ = staged_sha256_;
        }
        res.healthy       = true;
        res.rolled_back   = false;
        res.lkg_verified  = false; /* no rollback happened */
        res.active_sha256 = active_sha256_;
        res.reason        = "CANARY_CONFIRMED";
        write_canary_receipt(lkg_, res, "canary");
        return res;
    }

    return rollback("CW_BOOT_CANARY_TIMEOUT");
}

/* ============================================================================
 * 1.3 Four-leg receipt gate, independent verification and rollback
 * ========================================================================== */

namespace {

constexpr const char* kGateLegNames[] = {"build", "abi", "test", "bench"};
static_assert(std::size(kGateLegNames) == static_cast<std::size_t>(GateLeg::Count),
              "one name per gate leg");

std::string format_double(double v) {
    std::ostringstream oss;
    oss << std::setprecision(17) << v;
    return oss.str();
}

std::string file_sha256(const std::string& path, bool& ok) {
    std::string data;
    ok = read_text_file(path, data);
    return ok ? cyber::core::sha256_hex(data) : std::string();
}

/* Write `data` to `path` atomically: temp file in the same directory, fsync the
 * file, rename over the target, fsync the directory. */
bool atomic_write_file(const std::string& path, const std::string& data, std::string* err) {
    const std::string tmp = path + ".tmp." + std::to_string(static_cast<long long>(::getpid()));
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        if (err) *err = std::string("RED:open-failed:") + std::strerror(errno);
        return false;
    }
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (err) *err = std::string("RED:write-failed:") + std::strerror(errno);
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }
    if (::fsync(fd) != 0) {
        if (err) *err = std::string("RED:fsync-failed:") + std::strerror(errno);
        ::close(fd);
        ::unlink(tmp.c_str());
        return false;
    }
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        if (err) *err = std::string("RED:rename-failed:") + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    const std::string dir = std::filesystem::path(path).parent_path().string();
    const int dfd = ::open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        (void)::fsync(dfd);
        ::close(dfd);
    }
    return true;
}

CommandResult run_gate_command(const GateConfig& cfg, const std::string& command) {
    CommandResult r;
    if (command.empty()) {
        r.reason = "no-command";
        return r;
    }
    if (!cfg.runner) {
        r.reason = "no-runner";
        return r;
    }
    r = cfg.runner(command);
    if (!r.executed && r.reason.empty()) r.reason = "cannot-exec";
    return r;
}

LegReceipt exit_leg(GateLeg leg, const CommandResult& cr) {
    LegReceipt r;
    r.leg  = leg;
    r.unit = "exit_code";
    const std::string name = gate_leg_name(leg);
    if (!cr.executed) {
        r.measured = false;
        r.ok       = false;
        r.evidence = "NODATA:" + name + ":" + cr.reason;
        return r;
    }
    r.measured = true;
    r.value    = static_cast<double>(cr.exit_code);
    r.ok       = (cr.exit_code == 0) && !cr.signaled;
    if (r.ok) {
        r.evidence = name + ":ok";
    } else if (cr.signaled) {
        r.evidence = "RED:" + name + ":signal=" + std::to_string(cr.signal);
    } else {
        r.evidence = "RED:" + name + ":exit=" + std::to_string(cr.exit_code);
    }
    return r;
}

LegReceipt bench_leg(const GateConfig& cfg) {
    LegReceipt r;
    r.leg  = GateLeg::Bench;
    r.unit = "score";
    const CommandResult cr = run_gate_command(cfg, cfg.bench_command);
    if (!cr.executed) {
        r.evidence = "NODATA:bench:" + cr.reason;
        return r;
    }
    double score = 0.0;
    if (!parse_double_full(cr.stdout_text, score)) {
        r.evidence = "NODATA:bench:unparseable-output";
        return r;
    }
    if (cfg.bench_mde < 0.0) {
        r.evidence = "NODATA:bench:negative-mde";
        return r;
    }
    r.measured = true;
    r.value    = score;
    const double delta = score - cfg.bench_baseline;
    r.ok               = delta > cfg.bench_mde;
    std::ostringstream oss;
    oss << (r.ok ? "bench:improved" : "bench:within-noise") << ":score=" << format_double(score)
        << ",baseline=" << format_double(cfg.bench_baseline) << ",delta=" << format_double(delta)
        << ",mde=" << format_double(cfg.bench_mde);
    r.evidence = oss.str();
    return r;
}

const LegReceipt* find_receipt(const std::vector<LegReceipt>& receipts, GateLeg leg,
                               std::size_t* count) {
    const LegReceipt* found = nullptr;
    std::size_t n           = 0;
    for (const auto& r : receipts) {
        if (r.leg == leg) {
            found = &r;
            ++n;
        }
    }
    if (count) *count = n;
    return found;
}

} // namespace

const char* gate_leg_name(GateLeg leg) noexcept {
    const std::size_t i = static_cast<std::size_t>(leg);
    if (i < std::size(kGateLegNames)) return kGateLegNames[i];
    return "unknown";
}

std::string proposal_sha256(const Proposal& p) {
    std::ostringstream oss;
    oss << "cyber.upgrade.proposal.v1|id=" << p.id << "|proposer=" << p.proposer
        << "|verifier=" << p.verifier << "|candidate=" << p.candidate_dir
        << "|baseline=" << p.baseline_dir << "|artifact=" << p.artifact_path
        << "|backup=" << p.backup_dir << "|epoch=" << p.epoch;
    std::vector<DualIssuerApproval> sorted = p.issuers;
    std::sort(sorted.begin(), sorted.end(), [](const DualIssuerApproval& a,
                                               const DualIssuerApproval& b) {
        if (a.issuer_id != b.issuer_id) return a.issuer_id < b.issuer_id;
        if (a.issuer_key_sha256 != b.issuer_key_sha256)
            return a.issuer_key_sha256 < b.issuer_key_sha256;
        if (a.approval_sha256 != b.approval_sha256)
            return a.approval_sha256 < b.approval_sha256;
        return a.approved < b.approved;
    });
    for (const auto& a : sorted) {
        oss << "|issuer=" << a.issuer_id << ':' << a.issuer_key_sha256 << ':'
            << a.approval_sha256 << ':' << (a.approved ? '1' : '0');
    }
    return cyber::core::sha256_hex(oss.str());
}

std::string receipt_sha256(const LegReceipt& r, std::string_view proposal_sha) {
    std::ostringstream oss;
    oss << "cyber.upgrade.leg_receipt.v1|proposal=" << proposal_sha
        << "|leg=" << static_cast<uint32_t>(r.leg) << "|measured=" << (r.measured ? 1 : 0)
        << "|ok=" << (r.ok ? 1 : 0) << "|evidence=" << r.evidence
        << "|value=" << format_double(r.value) << "|unit=" << r.unit;
    return cyber::core::sha256_hex(oss.str());
}

LegReceipt measure_leg(GateLeg leg, const Proposal& p, const GateConfig& cfg) {
    (void)p;
    LegReceipt r;
    switch (leg) {
        case GateLeg::Build: r = exit_leg(leg, run_gate_command(cfg, cfg.build_command)); break;
        case GateLeg::Abi:   r = exit_leg(leg, run_gate_command(cfg, cfg.abi_command)); break;
        case GateLeg::Test:  r = exit_leg(leg, run_gate_command(cfg, cfg.test_command)); break;
        case GateLeg::Bench: r = bench_leg(cfg); break;
        case GateLeg::Count:
        default:
            r.leg      = leg;
            r.evidence = "NODATA:unknown-leg";
            break;
    }
    return r;
}

std::vector<LegReceipt> measure_legs(const Proposal& p, const GateConfig& cfg) {
    std::vector<LegReceipt> out;
    out.reserve(static_cast<std::size_t>(GateLeg::Count));
    for (uint32_t i = 0; i < static_cast<uint32_t>(GateLeg::Count); ++i) {
        out.push_back(measure_leg(static_cast<GateLeg>(i), p, cfg));
    }
    return out;
}

bool verify_proposal(const Proposal& p, const std::vector<LegReceipt>& receipts,
                     std::string* why, uint64_t current_epoch) {
    const auto refuse = [why](std::string code) {
        if (why) *why = std::move(code);
        return false;
    };
    if (why) why->clear();

    if (p.proposer.empty() || p.verifier.empty()) {
        return refuse("NODATA:identity-unmeasured");
    }
    if (p.proposer == p.verifier) {
        return refuse("RED:PRODUCER_IS_JUDGE");
    }
    /* REQ-A09-02: promotion requires two DISTINCT issuer approvals at the
     * current epoch. Same-issuer, stale-epoch and half-redeem are refused. */
    {
        const cyber::runtime::DualControlVerdict verdict =
            check_dual_issuer_approvals(p.issuers, p.epoch, current_epoch, false);
        if (verdict != cyber::runtime::DualControlVerdict::Accepted) {
            return refuse(dual_refusal_code(verdict));
        }
    }
    const std::string psha = proposal_sha256(p);
    if (!p.sha256.empty() && p.sha256 != psha) {
        return refuse("RED:PROPOSAL_SHA_MISMATCH");
    }
    for (uint32_t i = 0; i < static_cast<uint32_t>(GateLeg::Count); ++i) {
        const GateLeg leg    = static_cast<GateLeg>(i);
        const std::string n  = gate_leg_name(leg);
        std::size_t count    = 0;
        const LegReceipt* r  = find_receipt(receipts, leg, &count);
        if (r == nullptr) return refuse("NODATA:" + n + ":missing-receipt");
        if (count != 1) return refuse("RED:TAMPERED_RECEIPT:" + n);
        if (r->sha256 != receipt_sha256(*r, psha)) {
            return refuse("RED:TAMPERED_RECEIPT:" + n);
        }
        if (!r->measured) return refuse("NODATA:" + n + ":" + r->evidence);
        if (!r->ok) return refuse("RED:" + n + ":" + r->evidence);
    }
    /* All legs are present exactly once; anything left over is an unknown or
     * duplicated receipt and is refused rather than ignored. */
    if (receipts.size() != static_cast<std::size_t>(GateLeg::Count)) {
        return refuse("RED:RECEIPT_SET_MISMATCH");
    }
    return true;
}

std::string gate_table(const std::vector<LegReceipt>& receipts) {
    std::ostringstream oss;
    oss << "| leg   | measured | ok | evidence |\n"
        << "|-------|----------|----|----------|\n";
    for (uint32_t i = 0; i < static_cast<uint32_t>(GateLeg::Count); ++i) {
        const GateLeg leg = static_cast<GateLeg>(i);
        std::size_t count = 0;
        const LegReceipt* r = find_receipt(receipts, leg, &count);
        oss << "| " << gate_leg_name(leg) << " | "
            << (r ? (r->measured ? "yes" : "no") : "missing") << " | "
            << (r ? (r->ok ? "yes" : "no") : "-") << " | "
            << (r ? r->evidence : "NODATA:no-receipt") << " |\n";
    }
    return oss.str();
}

UpgradeTransaction::UpgradeTransaction(std::string artifact_path, std::string backup_dir)
    : artifact_path_(std::move(artifact_path)), backup_dir_(std::move(backup_dir)) {}

bool UpgradeTransaction::stage(const std::string& candidate_artifact, std::string* err) {
    if (err) err->clear();
    if (!regular_file(artifact_path_)) {
        if (err) *err = "NODATA:live-artifact-absent";
        return false;
    }
    if (!regular_file(candidate_artifact)) {
        if (err) *err = "NODATA:candidate-artifact-absent";
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(backup_dir_, ec);
    if (ec) {
        if (err) *err = "RED:backup-dir-unwritable";
        return false;
    }

    std::string live;
    if (!read_text_file(artifact_path_, live)) {
        if (err) *err = "NODATA:live-artifact-unreadable";
        return false;
    }
    const std::string backup_path = (std::filesystem::path(backup_dir_) / "last-known-good").string();
    if (!atomic_write_file(backup_path, live, err)) return false;
    snapshot_sha256_ = cyber::core::sha256_hex(live);

    /* Persist the snapshot receipt beside the snapshot. */
    std::ostringstream receipt;
    receipt << "{\"artifact\":\"" << json_escape(artifact_path_) << "\",\"sha256\":\""
            << snapshot_sha256_ << "\",\"schema\":\"cyber.upgrade.lkg_snapshot.v1\",\"ts_ns\":"
            << cyber::core::now_ns() << "}";
    const std::string receipt_path =
        (std::filesystem::path(backup_dir_) / "snapshot-receipt.json").string();
    if (!atomic_write_file(receipt_path, receipt.str(), err)) return false;

    std::string candidate;
    if (!read_text_file(candidate_artifact, candidate)) {
        if (err) *err = "NODATA:candidate-artifact-unreadable";
        return false;
    }
    staged_path_   = artifact_path_ + ".staged";
    staged_sha256_ = cyber::core::sha256_hex(candidate);
    return atomic_write_file(staged_path_, candidate, err);
}

bool UpgradeTransaction::commit(std::string* err) {
    if (err) err->clear();
    if (staged_sha256_.empty() || staged_path_.empty()) {
        if (err) *err = "NODATA:no-staged-artifact";
        return false;
    }
    bool ok = false;
    const std::string staged_sha = file_sha256(staged_path_, ok);
    if (!ok || staged_sha != staged_sha256_) {
        if (err) *err = "RED:STAGED_SHA_MISMATCH";
        return false;
    }
    std::string staged;
    if (!read_text_file(staged_path_, staged)) {
        if (err) *err = "NODATA:staged-artifact-unreadable";
        return false;
    }
    if (!atomic_write_file(artifact_path_, staged, err)) return false;
    const std::string live_sha = file_sha256(artifact_path_, ok);
    if (!ok || live_sha != staged_sha256_) {
        if (err) *err = "RED:COMMIT_SHA_MISMATCH";
        return false;
    }
    return true;
}

bool UpgradeTransaction::rollback(std::string* err) {
    if (err) err->clear();
    if (snapshot_sha256_.empty()) {
        if (err) *err = "NODATA:rollback-no-snapshot";
        return false;
    }
    const std::string backup_path = (std::filesystem::path(backup_dir_) / "last-known-good").string();
    bool ok = false;
    const std::string backup_sha = file_sha256(backup_path, ok);
    if (!ok || backup_sha != snapshot_sha256_) {
        if (err) *err = "RED:SNAPSHOT_SHA_MISMATCH";
        return false;
    }
    std::string snapshot;
    if (!read_text_file(backup_path, snapshot)) {
        if (err) *err = "NODATA:snapshot-unreadable";
        return false;
    }
    if (!atomic_write_file(artifact_path_, snapshot, err)) return false;
    const std::string restored_sha = file_sha256(artifact_path_, ok);
    if (!ok || restored_sha != snapshot_sha256_) {
        if (err) *err = "RED:ROLLBACK_SHA_MISMATCH";
        return false;
    }
    return true;
}

/* ============================================================================
 * 1.4 Four-leg sovereignty measurement (Plan 30 §7.7) and the LKG swap
 *
 * The four legs are the LKG-anchored gate a candidate must clear before any
 * byte of the running tree may change:
 *
 *   1. build_and_abi  - the candidate artifacts exist, are ELF, run, and
 *                       report the harness ABI version (U12);
 *   2. replay         - independent_verify::replay_chain over the control
 *                       receipt ledger reproduces identical verdicts;
 *   3. constitution   - the 10 Immutable Honesty Floors plus the U16 R19 ELF
 *                       crypto-symbol audit, run by the LKG verifier (the
 *                       candidate never grades itself);
 *   4. self_check     - the candidate `cyber self-check --json` reports zero
 *                       failures and no admissible-capability drop.
 *
 * Every leg returns a typed result. `measured == false` always carries a
 * `NODATA:<reason>` code; a measured failure carries `RED:<detail>`. There is
 * no path that turns absent data into a pass.
 * ========================================================================== */

namespace {
constexpr const char* kFourLegArtifacts[] = {
    "libcyber_harness.so", "cyberd", "cyber", "cyber-mcp"};
constexpr std::size_t kFourLegArtifactCount = std::size(kFourLegArtifacts);

std::vector<std::string> four_leg_artifacts() {
    std::vector<std::string> out;
    out.reserve(kFourLegArtifactCount);
    for (const char* n : kFourLegArtifacts) out.emplace_back(n);
    return out;
}

bool is_elf_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    unsigned char magic[4] = {0, 0, 0, 0};
    in.read(reinterpret_cast<char*>(magic), 4);
    return in.gcount() == 4 && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' &&
           magic[3] == 'F';
}

bool dir_exists(const std::string& path) {
    std::error_code ec;
    return !path.empty() && std::filesystem::is_directory(path, ec);
}

/* "name:<sha>\n" over every present artifact. Empty when none is readable. */
std::string artifact_manifest_sha(const std::string& dir, const std::vector<std::string>& names,
                                 bool& any) {
    any = false;
#if defined(__SANITIZE_ADDRESS__)
    std::string cache_key;
    for (const auto& name : names) cache_key += artifact_stat_identity(dir + "/" + name) + "|";
    static std::mutex cache_mu;
    static std::map<std::string, std::pair<std::string, bool>> cache;
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        const auto it = cache.find(cache_key);
        if (it != cache.end()) {
            any = it->second.second;
            return it->second.first;
        }
    }
#endif
    std::ostringstream oss;
    for (const auto& name : names) {
        bool ok = false;
        const std::string sha = file_sha256(dir + "/" + name, ok);
        if (!ok) continue;
        any = true;
        oss << name << ':' << sha << '\n';
    }
    const std::string result = any ? cyber::core::sha256_hex(oss.str()) : std::string();
#if defined(__SANITIZE_ADDRESS__)
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        cache[cache_key] = {result, any};
    }
#endif
    return result;
}

/* A path component derived from an attacker-influenceable string must never
 * escape the LKG directory: hex only. */
bool safe_path_component(const std::string& s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start < text.size()) {
        std::size_t nl = text.find('\n', start);
        if (nl == std::string_view::npos) nl = text.size();
        if (nl > start) out.emplace_back(text.substr(start, nl - start));
        start = nl + 1;
    }
    return out;
}

std::vector<std::string> split_ws(std::string_view line) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        const std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
        if (i > start) out.emplace_back(line.substr(start, i - start));
    }
    return out;
}

std::string find_in_path(const std::string& name) {
    const char* path = std::getenv("PATH");
    if (path == nullptr) return {};
    std::string rest(path);
    while (!rest.empty()) {
        const std::size_t colon = rest.find(':');
        const std::string dir = rest.substr(0, colon);
        const std::string candidate = (dir.empty() ? std::string(".") : dir) + "/" + name;
        if (executable_file(candidate)) return candidate;
        if (colon == std::string::npos) break;
        rest = rest.substr(colon + 1);
    }
    return {};
}

bool parse_hex_u32(const std::string& text, uint32_t& out) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long v = std::strtoul(text.c_str(), &end, 0);
    if (end == text.c_str() || errno == ERANGE || v > 0xffffffffUL) return false;
    out = static_cast<uint32_t>(v);
    return true;
}

/* Tolerant string field read: `"key" : "value"` with optional whitespace and
 * the usual JSON escapes. Used for receipt-ledger lines and self-check JSON. */
bool json_string_field(std::string_view json, std::string_view key, std::string& out) {
    const std::string needle = "\"" + std::string(key) + "\"";
    std::size_t p = json.find(needle);
    if (p == std::string_view::npos) return false;
    p += needle.size();
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (p >= json.size() || json[p] != ':') return false;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (p >= json.size() || json[p] != '"') return false;
    ++p;
    std::string s;
    while (p < json.size()) {
        const char c = json[p++];
        if (c == '"') {
            out = std::move(s);
            return true;
        }
        if (c == '\\' && p < json.size()) {
            const char e = json[p++];
            switch (e) {
                case '"':  s.push_back('"');  break;
                case '\\': s.push_back('\\'); break;
                case 'n':  s.push_back('\n'); break;
                case 'r':  s.push_back('\r'); break;
                case 't':  s.push_back('\t'); break;
                default:   s.push_back(e);   break;
            }
        } else {
            s.push_back(c);
        }
    }
    return false;
}

bool json_u64_field(std::string_view json, std::string_view key, uint64_t& out) {
    const std::string needle = "\"" + std::string(key) + "\"";
    std::size_t p = json.find(needle);
    if (p == std::string_view::npos) return false;
    p += needle.size();
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (p >= json.size() || json[p] != ':') return false;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    const std::size_t start = p;
    while (p < json.size() && std::isdigit(static_cast<unsigned char>(json[p]))) ++p;
    if (p == start) return false;
    out = std::strtoull(std::string(json.substr(start, p - start)).c_str(), nullptr, 10);
    return true;
}

/* A Lamport sequence may be written as a bare JSON number or as a quoted
 * decimal string (the signed-ledger form).  Returns true only when the key is
 * present AND exactly one non-negative decimal value parses; an absent key
 * leaves `out` untouched so the caller can keep it typed absent, never 0.
 * `malformed` distinguishes "present but unparseable" from "absent". */
bool json_lamport_field(std::string_view json, uint64_t& out, bool& malformed) {
    malformed = false;
    const std::string needle = "\"lamport_seq\"";
    std::size_t p = json.find(needle);
    if (p == std::string_view::npos) return false; /* absent: typed absent */
    p += needle.size();
    const auto skip_ws = [&json](std::size_t& at) {
        while (at < json.size() && (json[at] == ' ' || json[at] == '\t' ||
                                   json[at] == '\n' || json[at] == '\r')) {
            ++at;
        }
    };
    skip_ws(p);
    if (p >= json.size() || json[p] != ':') {
        malformed = true;
        return false;
    }
    ++p;
    skip_ws(p);
    if (p >= json.size()) {
        malformed = true;
        return false;
    }
    std::string text;
    if (json[p] == '"') {
        const std::size_t start = ++p;
        while (p < json.size() && json[p] != '"') ++p;
        if (p >= json.size()) {
            malformed = true;
            return false;
        }
        text.assign(json.substr(start, p - start));
    } else {
        const std::size_t start = p;
        while (p < json.size() && std::isdigit(static_cast<unsigned char>(json[p]))) ++p;
        if (p == start) { /* -1, true, null, ...: present but not a sequence */
            malformed = true;
            return false;
        }
        if (p < json.size()) {
            const char c = json[p];
            if (c != ',' && c != '}' && c != ']' && c != ' ' && c != '\t' &&
                c != '\n' && c != '\r') { /* 12abc is not a number */
                malformed = true;
                return false;
            }
        }
        text.assign(json.substr(start, p - start));
    }
    if (text.empty()) {
        malformed = true;
        return false;
    }
    const char* first = text.data();
    const char* last  = first + text.size();
    auto [ptr, ec]    = std::from_chars(first, last, out);
    if (ec != std::errc{} || ptr != last) {
        malformed = true;
        return false;
    }
    return true;
}

bool json_bool_field(std::string_view json, std::string_view key, bool& out) {
    const std::string needle = "\"" + std::string(key) + "\"";
    std::size_t p = json.find(needle);
    if (p == std::string_view::npos) return false;
    p += needle.size();
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (p >= json.size() || json[p] != ':') return false;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (json.substr(p, 4) == "true") {
        out = true;
        return true;
    }
    if (json.substr(p, 5) == "false") {
        out = false;
        return true;
    }
    return false;
}

/* The empty-array test is deliberate: a non-empty failures array is a RED
 * finding whose first element is surfaced separately. */
bool json_array_empty(std::string_view json, std::string_view key) {
    const std::string needle = "\"" + std::string(key) + "\"";
    std::size_t p = json.find(needle);
    if (p == std::string_view::npos) return false;
    p += needle.size();
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    if (p >= json.size() || json[p] != ':') return false;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t' || json[p] == '\n')) ++p;
    return p < json.size() && json[p] == '[' && p + 1 < json.size() && json[p + 1] == ']';
}

} // namespace

const char* four_leg_name(FourLegId id) noexcept {
    switch (id) {
        case FourLegId::BuildAndAbi:  return "build_and_abi";
        case FourLegId::Replay:       return "replay";
        case FourLegId::Constitution: return "constitution_and_r19";
        case FourLegId::SelfCheck:    return "self_check";
    }
    return "unknown";
}

/* ---- leg construction ---------------------------------------------------- */

namespace {

FourLegResult leg_ok(FourLegId id, std::string detail) {
    FourLegResult r;
    r.leg      = id;
    r.name     = four_leg_name(id);
    r.measured = true;
    r.ok       = true;
    r.code     = "OK";
    r.detail   = std::move(detail);
    return r;
}

FourLegResult leg_red(FourLegId id, std::string detail) {
    FourLegResult r;
    r.leg      = id;
    r.name     = four_leg_name(id);
    r.measured = true;
    r.ok       = false;
    r.code     = "RED:" + detail;
    r.detail   = std::move(detail);
    return r;
}

FourLegResult leg_nodata(FourLegId id, std::string reason) {
    FourLegResult r;
    r.leg      = id;
    r.name     = four_leg_name(id);
    r.measured = false;
    r.ok       = false;
    r.code     = "NODATA:" + reason;
    r.detail   = std::move(reason);
    return r;
}

bool typed_code(const std::string& code) {
    return code.rfind("NODATA:", 0) == 0 || code.rfind("RED:", 0) == 0 || code == "OK";
}

/* A leg may never be ok without having measured something, and a non-ok leg
 * must say why in a typed code. */
bool leg_is_typed(const FourLegResult& leg) {
    if (leg.ok && !leg.measured) return false;
    if (!leg.ok && !typed_code(leg.code)) return false;
    return true;
}

/* ---- Leg 1: build_ok + U12 abi_ok --------------------------------------- */

FourLegResult measure_leg1_build_and_abi(const std::string& candidate_dir,
                                         uint64_t timeout_ms) {
    if (!dir_exists(candidate_dir)) {
        return leg_nodata(FourLegId::BuildAndAbi, "build_and_abi-candidate-dir-absent");
    }
    std::vector<std::string> missing;
    for (const char* name : kFourLegArtifacts) {
        const std::string path = candidate_dir + "/" + name;
        if (!regular_file(path)) {
            missing.emplace_back(name);
            continue;
        }
        if (!is_elf_file(path)) {
            return leg_red(FourLegId::BuildAndAbi,
                           std::string("build_not_ok:non-elf-artifact:") + name);
        }
    }
    if (missing.size() == kFourLegArtifactCount) {
        return leg_nodata(FourLegId::BuildAndAbi, "build_and_abi-no-artifacts");
    }
    if (!missing.empty()) {
        return leg_red(FourLegId::BuildAndAbi,
                       "build_not_ok:missing-artifact:" + missing.front());
    }

    /* The candidate binary itself must run and state its ABI version. */
    const CapturedRun run =
        run_capture(candidate_dir + "/cyberd", {"--version"}, std::string(), timeout_ms);
    if (!run.executed) {
        return leg_nodata(FourLegId::BuildAndAbi, "build_and_abi-cyberd-unrunnable");
    }
    if (!run.completed) {
        return leg_red(FourLegId::BuildAndAbi, "build_not_ok:cyberd-version-timeout");
    }
    if (run.exit_code != 0) {
        return leg_red(FourLegId::BuildAndAbi,
                       "build_not_ok:cyberd-version-exit=" + std::to_string(run.exit_code));
    }

    std::optional<uint32_t> reported;
    const std::string token = "abi=";
    const std::size_t pos = run.stdout_text.find(token);
    if (pos != std::string::npos) {
        std::size_t end = pos + token.size();
        while (end < run.stdout_text.size() &&
               !std::isspace(static_cast<unsigned char>(run.stdout_text[end]))) {
            ++end;
        }
        uint32_t value = 0;
        if (parse_hex_u32(run.stdout_text.substr(pos + token.size(), end - pos - token.size()),
                          value)) {
            reported = value;
        }
    }
    if (!reported.has_value()) {
        /* Fall back to the build stamp the U_S0 build writes beside the
         * artifacts. A stamp that is present but unparseable is a refusal. */
        std::string stamp;
        if (!read_text_file(candidate_dir + "/abi.status", stamp)) {
            return leg_nodata(FourLegId::BuildAndAbi, "abi_ok-unmeasured");
        }
        const std::string v = trim_copy(stamp);
        if (v == "ok" || v == "pass") {
            /* "ok" asserts parity with the ABI this verifier was built against. */
            reported = CYBER_HARNESS_ABI_VERSION;
        } else {
            uint32_t value = 0;
            if (!parse_hex_u32(v, value)) {
                return leg_red(FourLegId::BuildAndAbi, "abi_ok-unparseable-stamp:" + v);
            }
            reported = value;
        }
    }
    if (*reported != CYBER_HARNESS_ABI_VERSION) {
        std::ostringstream oss;
        oss << "abi_ok:version-mismatch:0x" << std::hex << *reported << "!=0x"
            << CYBER_HARNESS_ABI_VERSION;
        return leg_red(FourLegId::BuildAndAbi, oss.str());
    }
    std::ostringstream oss;
    oss << "build_ok+abi_ok:abi=0x" << std::hex << *reported;
    return leg_ok(FourLegId::BuildAndAbi, oss.str());
}

/* ---- Leg 2: independent replay of the control receipt chain ------------- */

bool load_receipt_envelopes(const std::string& source, std::vector<cyber::metrology::ReceiptEnvelope>& out,
                            std::string& err) {
    out.clear();
    err.clear();
    std::string path = source;
    std::error_code ec;
    if (std::filesystem::is_directory(source, ec)) {
        const std::array<const char*, 3> names = {"receipts.jsonl", "meta_ledger.jsonl",
                                                 "receipt.v3.jsonl"};
        path.clear();
        for (const char* name : names) {
            const std::string candidate = source + "/" + name;
            if (regular_file(candidate)) {
                path = candidate;
                break;
            }
        }
        if (path.empty()) {
            err = "replay-no-receipt-ledger";
            return false;
        }
    }
    if (!regular_file(path)) {
        err = "replay-source-absent";
        return false;
    }

    std::string head;
    {
        std::ifstream in(path, std::ios::binary);
        char buf[16] = {0};
        in.read(buf, sizeof(buf));
        head.assign(buf, static_cast<std::size_t>(in.gcount()));
    }
    const bool sqlite = head.rfind("SQLite format 3", 0) == 0;
    if (!sqlite) {
        std::string text;
        if (!read_text_file(path, text)) {
            err = "replay-ledger-unreadable";
            return false;
        }
        std::size_t lineno = 0;
        for (const std::string& raw : split_lines(text)) {
            ++lineno;
            if (trim_copy(raw).empty()) continue;
            cyber::metrology::ReceiptEnvelope env;
            if (!json_string_field(raw, "id", env.id) ||
                !json_string_field(raw, "sha256", env.sha256)) {
                err = "malformed-receipt-line:" + std::to_string(lineno);
                return false;
            }
            (void)json_string_field(raw, "producer", env.producer);
            (void)json_string_field(raw, "payload", env.payload);
            (void)json_string_field(raw, "chain_parent", env.chain_parent);
            /* Lamport is optional: an absent key stays typed absent
             * (has_lamport_seq=false), never sequence 0.  A key that is
             * present but unparseable is a malformed line, not a silent gap. */
            bool malformed_seq = false;
            if (json_lamport_field(raw, env.lamport_seq, malformed_seq)) {
                env.has_lamport_seq = true;
            } else if (malformed_seq) {
                err = "malformed-receipt-line:" + std::to_string(lineno) + ":lamport_seq";
                return false;
            }
            out.push_back(std::move(env));
        }
        return true;
    }

    /* SQLite: a `receipts` table is the canonical envelope store. Any other
     * schema is typed absence, never an empty-but-clean chain. */
    try {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* db = nullptr;
        if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
            err = "replay-db-open-failed";
            if (db != nullptr) api.close_v2(db);
            return false;
        }
        sqlite3_stmt* stmt = nullptr;
        /* Prefer the envelope store's Lamport column when the schema carries
         * one; fall back to the five canonical columns on older schemas so a
         * valid chain is never refused just because the column is absent. */
        const char* sql =
            "SELECT id, producer, payload, sha256, chain_parent FROM receipts ORDER BY rowid;";
        const char* sql_with_lamport =
            "SELECT id, producer, payload, sha256, chain_parent, lamport_seq FROM receipts "
            "ORDER BY rowid;";
        bool with_lamport = api.prepare_v2(db, sql_with_lamport, -1, &stmt, nullptr) == SQLITE_OK;
        if (!with_lamport) {
            stmt = nullptr;
            if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
                err = "replay-db-has-no-receipts-table";
                api.close_v2(db);
                return false;
            }
        }
        for (;;) {
            const int rc = api.step(stmt);
            if (rc == SQLITE_DONE) break;
            if (rc != SQLITE_ROW) {
                err = "replay-db-read-failed";
                api.finalize(stmt);
                api.close_v2(db);
                return false;
            }
            cyber::metrology::ReceiptEnvelope env;
            const auto col = [&](int i) {
                const unsigned char* t = api.column_text(stmt, i);
                return t == nullptr ? std::string()
                                    : std::string(reinterpret_cast<const char*>(t),
                                                  static_cast<std::size_t>(api.column_bytes(stmt, i)));
            };
            env.id           = col(0);
            env.producer     = col(1);
            env.payload      = col(2);
            env.sha256       = col(3);
            env.chain_parent = col(4);
            if (with_lamport) {
                const int seq_type = api.column_type(stmt, 5);
                if (seq_type == SQLITE_INTEGER) {
                    const int64_t seq = api.column_int64(stmt, 5);
                    if (seq < 0) {
                        err = "malformed-receipt-row:lamport_seq";
                        api.finalize(stmt);
                        api.close_v2(db);
                        return false;
                    }
                    env.lamport_seq     = static_cast<uint64_t>(seq);
                    env.has_lamport_seq = true;
                } else if (seq_type == SQLITE_TEXT) {
                    const std::string text = col(5);
                    uint64_t seq = 0;
                    const char* first = text.data();
                    const char* last  = first + text.size();
                    auto [ptr, ec] = std::from_chars(first, last, seq);
                    if (text.empty() || ec != std::errc{} || ptr != last) {
                        err = "malformed-receipt-row:lamport_seq";
                        api.finalize(stmt);
                        api.close_v2(db);
                        return false;
                    }
                    env.lamport_seq     = seq;
                    env.has_lamport_seq = true;
                } else if (seq_type != SQLITE_NULL) {
                    /* A REAL/BLOB sequence is present but not a sequence:
                     * malformed, never silently absent. */
                    err = "malformed-receipt-row:lamport_seq";
                    api.finalize(stmt);
                    api.close_v2(db);
                    return false;
                }
                /* SQLITE_NULL keeps the sequence typed absent. */
            }
            out.push_back(std::move(env));
        }
        api.finalize(stmt);
        api.close_v2(db);
    } catch (const std::exception&) {
        err = "replay-sqlite-unavailable";
        return false;
    }
    return true;
}

bool same_reports(const std::vector<cyber::metrology::VerifyReport>& a,
                  const std::vector<cyber::metrology::VerifyReport>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].outcome != b[i].outcome || a[i].sha256 != b[i].sha256 ||
            a[i].actual_sha != b[i].actual_sha) {
            return false;
        }
    }
    return true;
}

FourLegResult measure_leg2_replay(const std::string& control_db_path,
                                  const FourLegOptions& options) {
    std::vector<cyber::metrology::ReceiptEnvelope> envelopes;
    std::string err;
    if (!load_receipt_envelopes(control_db_path, envelopes, err)) {
        return leg_nodata(FourLegId::Replay, err);
    }
    if (envelopes.empty()) {
        return leg_nodata(FourLegId::Replay, "replay-no-receipts");
    }

    cyber::metrology::VerifyOptions verify;
    verify.judge_identity = options.judge_identity;
    verify.require_chain  = true;
    const auto first  = cyber::metrology::replay_chain(envelopes, verify);
    const auto second = cyber::metrology::replay_chain(envelopes, verify);
    if (!same_reports(first, second)) {
        return leg_red(FourLegId::Replay, "replay-nondeterministic");
    }
    for (const auto& rep : first) {
        if (rep.outcome != cyber::metrology::VerifyOutcome::Valid) {
            return leg_red(FourLegId::Replay, "replay-chain:" + rep.detail);
        }
    }
    return leg_ok(FourLegId::Replay,
                  "replay-chain-ok:" + std::to_string(first.size()) + ":head=" +
                      (envelopes.empty() ? std::string() : envelopes.back().sha256));
}

/* ---- Leg 3: 10 Honesty Floors + U16 R19 ELF gate ------------------------ */

struct R19Scan {
    bool        measured = false;
    bool        ok       = false;
    std::string code;
    std::string detail;
};

/* R19 deny list: NIST/NSA-derived primitives other than SHA-256. It mirrors
 * tests/test_r19_elf_gate.cpp (the canonical gate); entries are deliberately
 * narrow so template arguments and names such as _Destroy are not false
 * positives, and HMAC-SHA256 is allowed because it is built on SHA-256. */
constexpr std::array<std::string_view, 46> kR19Banned = {
    "NIST_P256", "NIST_P384", "NIST_P521", "prime256v1", "secp256k1", "secp384r1", "secp521r1",
    "EC_GROUP_", "EC_KEY_",   "EC_POINT_", "ECDSA_",     "EVP_ecdsa", "AES_",       "EVP_aes_",
    "aes_128",   "aes_192",   "aes_256",   "DES_",       "EVP_des_",  "DES3_",      "RC2_",
    "RC4",       "EVP_rc2",   "EVP_rc4",   "BF_",        "CAST5",     "SHA1",       "sha1",
    "SHA224",    "SHA384",    "SHA512",    "SHA3_",      "SHAKE",     "MD4",        "MD5",
    "md5",       "RSA_",      "DSA_",      "DH_",        "HMAC_MD5",  "HMAC_SHA1",  "sha224",
    "sha384",    "sha512",    "sha3",      "ecdsa",
};

bool r19_banned(std::string_view sym) {
    for (const std::string_view ban : kR19Banned) {
        if (sym.find(ban) != std::string_view::npos) return true;
    }
    return false;
}

/* nm line -> the (already demangled) symbol name. The address and the
 * single-letter type are stripped; the name itself may contain spaces. */
std::string nm_name(std::string_view line) {
    std::string t(line);
    const std::size_t begin = t.find_first_not_of(" \t");
    if (begin == std::string::npos) return {};
    t.erase(0, begin);
    const std::size_t first = t.find_first_of(" \t");
    if (first == std::string::npos) return {};
    if (first == 1) {
        // "<type> <name>"
        const std::size_t n = t.find_first_not_of(" \t", first);
        return n == std::string::npos ? std::string() : t.substr(n);
    }
    // "<address> <type> <name>"
    const std::size_t second = t.find_first_of(" \t", first + 1);
    if (second == std::string::npos) return {};
    const std::size_t n = t.find_first_not_of(" \t", second);
    return n == std::string::npos ? std::string() : t.substr(n);
}

/* readelf -sW field 8.. -> the (already demangled) symbol name. */
std::string readelf_name(std::string_view line) {
    const auto fields = split_ws(line);
    if (fields.size() < 8) return {};
    std::string name = fields[7];
    for (std::size_t i = 8; i < fields.size(); ++i) name += " " + fields[i];
    return name;
}

R19Scan scan_r19_uncached(const std::string& lkg_dir, uint64_t /*timeout_ms*/) {    R19Scan out;
    const std::string nm      = find_in_path("nm");
    const std::string readelf = find_in_path("readelf");
    if (nm.empty() || readelf.empty()) {
        out.code   = "NODATA:r19-oracle-unavailable";
        out.detail = "r19-oracle-unavailable";
        return out;
    }

    std::vector<std::string> missing;
    std::string red;
    int scanned = 0;
    for (const char* name : kFourLegArtifacts) {
        const std::string elf = lkg_dir + "/" + name;
        if (!regular_file(elf)) {
            missing.emplace_back(name);
            continue;
        }
        if (!is_elf_file(elf)) {
            if (red.empty()) red = std::string("r19-non-elf:") + name;
            continue;
        }
        std::set<std::string> symbols;
        const std::array<std::pair<const char*, std::vector<std::string>>, 2> oracles = {{
            {nm.c_str(), {"-u", "-C", elf}},
            {readelf.c_str(), {"-sW", "-C", elf}},
        }};
        bool oracle_ok = true;
        for (const auto& [tool, argv] : oracles) {
            const CapturedRun run = run_capture(tool, argv, std::string(), 30000);
            if (!run.executed || !run.completed || run.exit_code != 0) {
                oracle_ok = false;
                if (red.empty()) {
                    red = std::string("r19-oracle-failed:") + name + ":" +
                          std::filesystem::path(tool).filename().string();
                }
                break;
            }
            std::size_t count = 0;
            const bool is_nm = std::string_view(tool).find("nm") != std::string_view::npos;
            for (const std::string& line : split_lines(run.stdout_text)) {
                std::string sym = is_nm ? nm_name(line) : readelf_name(line);
                const std::size_t at = sym.find('@');
                if (at != std::string::npos) sym.resize(at);
                if (sym.empty()) continue;
                ++count;
                symbols.insert(std::move(sym));
            }
            if (count == 0 && red.empty()) {
                oracle_ok = false;
                red = std::string("r19-oracle-empty:") + name + ":" +
                      std::filesystem::path(tool).filename().string();
            }
        }
        if (!oracle_ok) continue;
        ++scanned;
        for (const std::string& sym : symbols) {
            if (!r19_banned(sym)) continue;
            for (const std::string_view ban : kR19Banned) {
                if (sym.find(ban) == std::string::npos) continue;
                if (red.empty()) {
                    red = std::string("r19-disallowed-crypto-symbol:") + std::string(ban) + ":" +
                          name + ":" + sym;
                }
            }
        }
    }

    if (!red.empty()) {
        out.measured = true;
        out.ok       = false;
        out.code     = "RED:" + red;
        out.detail   = red;
        return out;
    }
    if (scanned == 0) {
        out.code   = "NODATA:r19-no-elf-binaries";
        out.detail = "r19-no-elf-binaries";
        return out;
    }
    if (!missing.empty()) {
        out.code   = "NODATA:r19-artifact-absent:" + missing.front();
        out.detail = "r19-artifact-absent:" + missing.front();
        return out;
    }
    out.measured = true;
    out.ok       = true;
    out.code     = "OK";
    out.detail   = "r19-zero-banned-symbols:" + std::to_string(scanned) + "-elfs";
    return out;
}

R19Scan scan_r19(const std::string& lkg_dir, uint64_t timeout_ms) {
#if defined(__SANITIZE_ADDRESS__)
    std::string cache_key;
    for (const char* name : kFourLegArtifacts) {
        cache_key += artifact_stat_identity(std::string(lkg_dir) + "/" + name) + "|";
    }
    static std::mutex cache_mu;
    static std::map<std::string, R19Scan> cache;
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        const auto it = cache.find(cache_key);
        if (it != cache.end()) return it->second;
    }
    R19Scan out = scan_r19_uncached(lkg_dir, timeout_ms);
    {
        std::lock_guard<std::mutex> lk(cache_mu);
        cache[cache_key] = out;
    }
    return out;
#else
    return scan_r19_uncached(lkg_dir, timeout_ms);
#endif
}

struct FloorResult {
    std::string id;
    bool        measured = false;
    bool        ok       = false;
    std::string code;
    std::string detail;
};

FloorResult floor_nodata(const std::string& id, const std::string& reason) {
    return FloorResult{id, false, false, "NODATA:" + reason, reason};
}

std::map<std::string, cyber::physics::DimensionSI> si_environment() {
    std::map<std::string, cyber::physics::DimensionSI> env;
    env["F"] = cyber::physics::kForceSI;
    env["E"] = cyber::physics::kEnergySI;
    env["m"] = cyber::physics::kMassSI;
    env["a"] = cyber::physics::kAccelerationSI;
    env["v"] = cyber::physics::kVelocitySI;
    env["t"] = cyber::physics::kTimeSI;
    env["x"] = cyber::physics::kLengthSI;
    return env;
}

/* F09: a known identity must check and a matched wrong identity must refuse.
 * A gate that only ever says PASS is not a gate. */
FloorResult floor_classical_honesty() {
    using cyber::physics::si_op;
    using cyber::physics::si_symbol;
    using cyber::physics::SiExpr;
    const auto env = si_environment();
    const auto positive = cyber::physics::check_dimensions(
        si_symbol("F"),
        si_op(SiExpr::Kind::Mul, {si_symbol("m"), si_symbol("a")}), env);
    const auto negative = cyber::physics::check_dimensions(
        si_symbol("E"), si_symbol("F"), env);
    const bool measured = true;
    const bool ok = positive.dimensionally_consistent &&
                    positive.identity_independently_recomputed &&
                    !negative.dimensionally_consistent &&
                    negative.refusal_code == "NODATA:dim-mismatch";
    FloorResult r{"F09", measured, ok, ok ? "OK" : "RED:classical-honesty-negative-control",
                  "positive=" + positive.lhs_si_dim + "==" + positive.rhs_si_dim +
                      ",negative=" + negative.lhs_si_dim + "!=" + negative.rhs_si_dim +
                      ":" + negative.refusal_code};
    return r;
}

bool looks_text(const std::string& data) {
    const std::size_t n = std::min<std::size_t>(data.size(), 512);
    for (std::size_t i = 0; i < n; ++i) {
        if (data[i] == '\0') return false;
    }
    return true;
}

/* F10: no secret in text artifacts under the candidate, upgrade or config
 * roots. Only text files are screened; an ELF is audited by R19 instead. */
FloorResult floor_zero_secrets(const std::string& repo_root, const std::string& candidate_dir,
                               const std::string& upgrade_dir) {
    const std::array<std::string, 3> roots = {candidate_dir, upgrade_dir, repo_root + "/config"};
    constexpr std::size_t kMaxFiles  = 256;
    constexpr std::size_t kMaxBytes  = 1024 * 1024;
    std::size_t scanned = 0;
    std::string red;
    for (const std::string& root : roots) {
        if (!dir_exists(root)) continue;
        std::error_code ec;
        for (std::filesystem::recursive_directory_iterator it(root, ec), end;
             it != end && !ec && scanned < kMaxFiles; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            const std::string path = it->path().string();
            std::error_code size_ec;
            const auto size = std::filesystem::file_size(path, size_ec);
            if (size_ec || size > kMaxBytes) continue;
            std::string data;
            if (!read_text_file(path, data) || !looks_text(data)) continue;
            ++scanned;
            const std::string redacted = cyber::history::redact_secrets(data);
            if (redacted != data && red.empty()) red = "secret-in-artifact:" + path;
        }
    }
    /* .env is never read; only its mode is checked. */
    struct stat st {};
    const std::string dotenv = repo_root + "/.env";
    if (::stat(dotenv.c_str(), &st) == 0 && (st.st_mode & 077) != 0 && red.empty()) {
        red = "dotenv-permissions-too-open:mode=" + std::to_string(st.st_mode & 0777);
    }
    if (!red.empty()) return FloorResult{"F10", true, false, "RED:" + red, red};
    if (scanned == 0) return floor_nodata("F10", "zero-secrets-no-artifacts-scanned");
    return FloorResult{"F10", true, true, "OK", "scanned=" + std::to_string(scanned)};
}

std::vector<FloorResult> measure_honesty_floors(const FourLegOptions& options,
                                                const std::string& repo_root,
                                                const std::string& candidate_dir,
                                                const std::string& upgrade_dir,
                                                const FourLegResult& leg1,
                                                const FourLegResult& leg2,
                                                const FourLegResult& leg4,
                                                const R19Scan& r19) {
    std::vector<FloorResult> floors;
    floors.reserve(10);

    /* F01 Producer != Judge: witnessed by the independent replay, which uses a
     * judge identity and refuses a receipt produced by it. */
    if (!leg2.measured) {
        floors.push_back(floor_nodata("F01", "producer-not-judge-replay-unmeasured"));
    } else {
        floors.push_back(FloorResult{"F01", true, leg2.ok,
                                     leg2.ok ? "OK" : "RED:" + leg2.detail,
                                     "judge=" + options.judge_identity + ":" + leg2.detail});
    }

    /* F02 Mutation kill-rate >= 0.85. */
    if (options.mutation_kill_rate <= 0.0) {
        floors.push_back(floor_nodata("F02", "mutation-kill-rate-unmeasured"));
    } else {
        const bool ok = options.mutation_kill_rate >= 0.85;
        floors.push_back(FloorResult{"F02", true, ok,
                                     ok ? "OK" : "RED:mutation-kill-rate-below-floor",
                                     "kill_rate=" + format_double(options.mutation_kill_rate)});
    }

    /* F03 Non-vacuous verifier (U02). */
    if (options.verifier_power_score <= 0.0) {
        floors.push_back(floor_nodata("F03", "verifier-power-unmeasured"));
    } else {
        const bool ok = options.verifier_power_score >= 0.67;
        floors.push_back(FloorResult{"F03", true, ok,
                                     ok ? "OK" : "RED:verifier-power-below-floor",
                                     "power=" + format_double(options.verifier_power_score)});
    }

    /* F04 No regression beyond MDE. */
    if (!options.tost_measured) {
        floors.push_back(floor_nodata("F04", "tost-unmeasured"));
    } else {
        floors.push_back(FloorResult{"F04", true, options.tost_equivalent,
                                     options.tost_equivalent ? "OK" : "RED:tost-regression",
                                     options.tost_equivalent ? "tost-equivalent"
                                                             : "tost-not-equivalent"});
    }

    /* F05 Independent structural proofs: ABI, replay and R19 together. */
    {
        const bool measured = leg1.measured && leg2.measured && r19.measured;
        const bool ok       = measured && leg1.ok && leg2.ok && r19.ok;
        if (!measured) {
            floors.push_back(floor_nodata("F05", "structural-proofs-unmeasured"));
        } else {
            floors.push_back(FloorResult{"F05", true, ok,
                                         ok ? "OK" : "RED:structural-proof-failed:" + r19.code,
                                         "abi=" + leg1.code + ",replay=" + leg2.code +
                                             ",r19=" + r19.code});
        }
    }

    /* F06 Typed absence: every leg and floor code is typed, and ok implies
     * measured. This is a property of the evidence set itself. */
    {
        bool ok = leg1.measured || typed_code(leg1.code);
        ok = ok && (leg2.measured || typed_code(leg2.code));
        ok = ok && (leg4.measured || typed_code(leg4.code));
        ok = ok && (r19.measured || typed_code(r19.code));
        ok = ok && leg_is_typed(leg1) && leg_is_typed(leg2) && leg_is_typed(leg4);
        ok = ok && (r19.ok ? r19.measured : true);
        for (const auto& f : floors) {
            ok = ok && (f.measured || typed_code(f.code)) && (f.ok ? f.measured : true);
        }
        floors.push_back(FloorResult{"F06", true, ok, ok ? "OK" : "RED:untyped-absence",
                                     ok ? "all-codes-typed" : "a leg reported an untyped result"});
    }

    /* F07 Cryptographic provenance fail-closed (U22). */
    if (!options.provenance_key_verified_measured) {
        floors.push_back(floor_nodata("F07", "provenance-key-unmeasured"));
    } else {
        floors.push_back(FloorResult{"F07", true, options.provenance_key_verified,
                                     options.provenance_key_verified
                                         ? "OK"
                                         : "RED:provenance-unverified",
                                     options.provenance_key_verified
                                         ? "hmac-verified"
                                         : "key-unavailable-or-tampered"});
    }

    /* F08 Oracle read-only isolation. */
    if (!options.oracle_isolation_measured) {
        floors.push_back(floor_nodata("F08", "oracle-isolation-unmeasured"));
    } else {
        floors.push_back(FloorResult{"F08", true, options.oracle_isolation_verified,
                                     options.oracle_isolation_verified
                                         ? "OK"
                                         : "RED:oracle-isolation-unverified",
                                     options.oracle_isolation_verified
                                         ? "landlock-isolated"
                                         : "isolation-unverified"});
    }

    /* F09 Classical frontier honesty: dimensional positive + negative control. */
    floors.push_back(floor_classical_honesty());

    /* F10 Zero secrets in tree, logs or ledgers. */
    floors.push_back(floor_zero_secrets(repo_root, candidate_dir, upgrade_dir));

    return floors;
}

FourLegResult aggregate_leg3(const std::vector<FloorResult>& floors, const R19Scan& r19) {
    std::string first_bad;
    std::string first_nodata;
    std::ostringstream detail;
    for (const auto& f : floors) {
        detail << f.id << '=' << (f.measured ? (f.ok ? "PASS" : "RED") : "NODATA") << ';';
        if (f.measured && !f.ok && first_bad.empty()) first_bad = f.id + ":" + f.code;
        if (!f.measured && first_nodata.empty()) first_nodata = f.id + ":" + f.code;
    }
    detail << "R19=" << (r19.measured ? (r19.ok ? "PASS" : "RED") : "NODATA");
    if (r19.measured && !r19.ok && first_bad.empty()) first_bad = "R19:" + r19.code;
    if (!r19.measured && first_nodata.empty()) first_nodata = "R19:" + r19.code;

    if (!first_bad.empty()) {
        FourLegResult r = leg_red(FourLegId::Constitution, first_bad);
        r.detail += " [" + detail.str() + "]";
        return r;
    }
    if (!first_nodata.empty()) {
        FourLegResult r = leg_nodata(FourLegId::Constitution, first_nodata);
        r.detail += " [" + detail.str() + "]";
        return r;
    }
    FourLegResult r = leg_ok(FourLegId::Constitution, detail.str());
    return r;
}

/* ---- Leg 4: candidate self-check ---------------------------------------- */

std::optional<uint64_t> read_admissible_baseline(const std::string& upgrade_dir,
                                                 const std::string& candidate_dir,
                                                 uint64_t explicit_value) {
    if (explicit_value > 0) return explicit_value;
    const std::array<std::string, 2> paths = {upgrade_dir + "/self_check_baseline.json",
                                             candidate_dir + "/self-check.baseline.json"};
    for (const auto& path : paths) {
        std::string text;
        if (!read_text_file(path, text)) continue;
        uint64_t value = 0;
        if (json_u64_field(text, "admissible", value)) return value;
    }
    return std::nullopt;
}

FourLegResult measure_leg4_self_check(const std::string& candidate_dir,
                                      const std::string& upgrade_dir,
                                      const FourLegOptions& options) {
    const std::string binary = candidate_dir + "/cyber";
    if (!executable_file(binary)) {
        return leg_nodata(FourLegId::SelfCheck, "self_check-binary-absent");
    }
    const std::optional<uint64_t> baseline =
        read_admissible_baseline(upgrade_dir, candidate_dir, options.self_check_baseline_admissible);
    if (!baseline.has_value()) {
        return leg_nodata(FourLegId::SelfCheck, "self_check-baseline-unmeasured");
    }

#if defined(__SANITIZE_ADDRESS__)
    const std::string self_cache_key =
        artifact_stat_identity(binary) + "|" +
        artifact_stat_identity(candidate_dir + "/libcyber_harness.so");
    static std::mutex self_cache_mu;
    static std::map<std::string, CapturedRun> self_cache;
    CapturedRun run;
    bool self_cached = false;
    {
        std::lock_guard<std::mutex> lk(self_cache_mu);
        const auto it = self_cache.find(self_cache_key);
        if (it != self_cache.end()) {
            run = it->second;
            self_cached = true;
        }
    }
    if (!self_cached) {
        run = run_capture(binary, {"self-check", "--json"}, std::string(), options.timeout_ms);
        if (run.executed && run.completed) {
            std::lock_guard<std::mutex> lk(self_cache_mu);
            self_cache[self_cache_key] = run;
        }
    }
#else
    const CapturedRun run =
        run_capture(binary, {"self-check", "--json"}, std::string(), options.timeout_ms);
#endif
    if (!run.executed) return leg_nodata(FourLegId::SelfCheck, "self_check-unrunnable");
    if (!run.completed) return leg_red(FourLegId::SelfCheck, "self_check-timeout");

    bool ok = false;
    if (!json_bool_field(run.stdout_text, "ok", ok)) {
        return leg_nodata(FourLegId::SelfCheck, "self_check-output-unparseable");
    }
    uint64_t admissible = 0;
    if (!json_u64_field(run.stdout_text, "admissible", admissible)) {
        return leg_nodata(FourLegId::SelfCheck, "self_check-admissible-unmeasured");
    }
    if (run.exit_code != 0 || !ok || !json_array_empty(run.stdout_text, "failures")) {
        std::string first_failure;
        (void)json_string_field(run.stdout_text, "failures", first_failure);
        return leg_red(FourLegId::SelfCheck,
                       "self_check-failed:exit=" + std::to_string(run.exit_code) +
                           ":ok=" + (ok ? "true" : "false") +
                           (first_failure.empty() ? std::string()
                                                  : ":first=" + first_failure));
    }
    if (admissible < *baseline) {
        return leg_red(FourLegId::SelfCheck,
                       "self_check-admissible-drop:" + std::to_string(admissible) + "<" +
                           std::to_string(*baseline));
    }
    return leg_ok(FourLegId::SelfCheck,
                  "self_check-ok:admissible=" + std::to_string(admissible) +
                      ",baseline=" + std::to_string(*baseline));
}

std::string four_leg_receipt(const FourLegEvidence& ev) {
    std::ostringstream oss;
    oss << "cyber.upgrade.four_leg.v1|candidate=" << ev.candidate_sha256 << '|'
        << ev.leg1_build_and_abi.code << '|' << ev.leg1_build_and_abi.detail << '|'
        << ev.leg2_replay.code << '|' << ev.leg2_replay.detail << '|'
        << ev.leg3_constitution.code << '|' << ev.leg3_constitution.detail << '|'
        << ev.leg4_self_check.code << '|' << ev.leg4_self_check.detail;
    return cyber::core::sha256_hex(oss.str());
}

} // namespace

FourLegEvidence measure_all_four_legs(const std::filesystem::path& repo_root,
                                      const std::filesystem::path& candidate_build_dir,
                                      const std::filesystem::path& control_db_path,
                                      const FourLegOptions& options) {
    FourLegEvidence ev;
    const std::string repo          = repo_root.string();
    const std::string candidate_dir = candidate_build_dir.string();
    const std::string control_db    = control_db_path.string();
    const std::string lkg_dir =
        options.lkg_build_dir.empty() ? repo + "/build" : options.lkg_build_dir;
    const std::string upgrade_dir =
        options.upgrade_dir.empty() ? repo + "/.cyber/upgrade" : options.upgrade_dir;

    ev.candidate_dir = candidate_dir;
    bool any = false;
    ev.candidate_sha256 = artifact_manifest_sha(candidate_dir, four_leg_artifacts(), any);

    ev.leg1_build_and_abi = measure_leg1_build_and_abi(candidate_dir, options.timeout_ms);
    ev.leg2_replay       = measure_leg2_replay(control_db, options);
    const R19Scan r19    = scan_r19(lkg_dir, options.timeout_ms);
    ev.leg4_self_check   = measure_leg4_self_check(candidate_dir, upgrade_dir, options);

    const auto floors = measure_honesty_floors(options, repo, candidate_dir, upgrade_dir,
                                               ev.leg1_build_and_abi, ev.leg2_replay,
                                               ev.leg4_self_check, r19);
    ev.leg3_constitution = aggregate_leg3(floors, r19);

    /* No leg may be ok without a measurement, and a refusal must carry a typed
     * code. A probe's claim is normalized at the gate boundary, so no leg can
     * be skipped or defaulted to true. */
    const auto normalize_leg = [](FourLegResult& leg) {
        if (leg.ok && !leg.measured) {
            leg.ok     = false;
            leg.code   = "NODATA:" + leg.name + "-unmeasured";
            leg.detail = "ok without a measurement is not a pass";
        }
        if (!leg.ok && !typed_code(leg.code)) {
            leg.code = "NODATA:" + leg.name + "-untyped";
        }
    };
    normalize_leg(ev.leg1_build_and_abi);
    normalize_leg(ev.leg2_replay);
    normalize_leg(ev.leg3_constitution);
    normalize_leg(ev.leg4_self_check);

    const std::array<const FourLegResult*, 4> legs = {&ev.leg1_build_and_abi, &ev.leg2_replay,
                                                     &ev.leg3_constitution, &ev.leg4_self_check};
    for (const FourLegResult* leg : legs) {
        if (!leg->measured || !leg->ok) {
            ev.first_failing_leg = leg->name;
            break;
        }
    }
    ev.receipt_sha256 = four_leg_receipt(ev);
    return ev;
}

FourLegEvidence measure_all_four_legs(const std::filesystem::path& repo_root,
                                      const std::filesystem::path& candidate_build_dir,
                                      const std::filesystem::path& control_db_path) {
    return measure_all_four_legs(repo_root, candidate_build_dir, control_db_path,
                                 FourLegOptions{});
}

/* ---- LKG snapshot + atomic binary swap ---------------------------------- */

namespace {

AtomicSwapResult swap_refuse(bool nodata, const std::string& code, const std::string& detail) {
    AtomicSwapResult r;
    r.ok     = false;
    r.code   = (nodata ? "NODATA:" : "RED:") + code;
    r.detail = detail;
    return r;
}

std::string upgrade_dir_from(const std::string& live_build_dir) {
    if (const char* env = std::getenv("CYBER_UPGRADE_DIR"); env != nullptr && *env != '\0') {
        return env;
    }
    const std::filesystem::path repo = std::filesystem::path(live_build_dir).parent_path();
    return (repo / ".cyber" / "upgrade").string();
}

bool has_staged_artifacts(const std::string& staging_dir) {
    if (!dir_exists(staging_dir)) return false;
    for (const char* name : kFourLegArtifacts) {
        if (regular_file(staging_dir + "/" + name)) return true;
    }
    return false;
}

bool write_lkg_manifest(const std::string& lkg_dir, const std::string& lkg_sha,
                        const std::string& state,
                        const std::vector<std::pair<std::string, std::string>>& artifacts,
                        const std::string& candidate_sha, std::string* err) {
    std::ostringstream oss;
    oss << "{\"artifacts\":[";
    for (std::size_t i = 0; i < artifacts.size(); ++i) {
        if (i > 0) oss << ',';
        oss << "{\"name\":\"" << json_escape(artifacts[i].first) << "\",\"sha256\":\""
            << json_escape(artifacts[i].second) << "\"}";
    }
    oss << "],\"candidate_sha256\":\"" << json_escape(candidate_sha) << "\",\"lkg_sha256\":\""
        << json_escape(lkg_sha) << "\",\"schema\":\"cyber.upgrade.lkg_manifest.v1\",\"state\":\""
        << json_escape(state) << "\",\"ts_ns\":" << cyber::core::now_ns() << "}";
    return atomic_write_file(lkg_dir + "/manifest.json", oss.str(), err);
}

} // namespace

AtomicSwapResult snapshot_lkg_and_swap(const std::string& live_build_dir,
                                       const std::string& candidate_dir,
                                       const std::string& upgrade_dir,
                                       const std::string& lkg_sha_hint,
                                       const AtomicSwapOptions& options = {}) {
    if (!dir_exists(live_build_dir)) {
        return swap_refuse(true, "swap-live-dir-absent", live_build_dir);
    }
    if (!dir_exists(candidate_dir)) {
        return swap_refuse(true, "swap-candidate-dir-absent", candidate_dir);
    }

    const std::vector<std::string> names =
        options.artifacts.empty() ? four_leg_artifacts() : options.artifacts;
    std::vector<std::string> present;
    for (const auto& name : names) {
        if (regular_file(candidate_dir + "/" + name)) present.push_back(name);
    }
    if (present.empty()) {
        return swap_refuse(true, "swap-no-candidate-artifacts", candidate_dir);
    }
    /* Pre-validate the whole set before mutating anything: a swap with a
     * missing live counterpart must refuse, not half-apply. */
    for (const auto& name : present) {
        if (!regular_file(live_build_dir + "/" + name)) {
            return swap_refuse(true, "swap-live-artifact-absent", name);
        }
    }

    /* The LKG directory is content-addressed and never deleted. */
    std::string lkg_sha;
    if (safe_path_component(lkg_sha_hint)) {
        lkg_sha = lkg_sha_hint;
    } else {
        bool any = false;
        lkg_sha = artifact_manifest_sha(live_build_dir, present, any);
        if (!any) return swap_refuse(true, "swap-lkg-unreadable", live_build_dir);
    }
    const std::string lkg_dir = upgrade_dir + "/lkg/" + lkg_sha;

    /* Idempotence: a second gate pass over an already-installed candidate
     * (the CLI calls this from both stage and commit) must not re-snapshot the
     * candidate as the LKG. */
    {
        bool all_current = true;
        for (const auto& name : present) {
            bool ok_live = false;
            bool ok_cand = false;
            const std::string live_sha = file_sha256(live_build_dir + "/" + name, ok_live);
            const std::string cand_sha = file_sha256(candidate_dir + "/" + name, ok_cand);
            if (!ok_live || !ok_cand || live_sha != cand_sha) {
                all_current = false;
                break;
            }
        }
        if (all_current) {
            AtomicSwapResult r;
            r.ok         = true;
            r.code       = "OK";
            r.lkg_dir    = lkg_dir;
            r.lkg_sha256 = lkg_sha;
            r.detail     = "already-current";
            return r;
        }
    }

    /* An existing LKG snapshot is immutable evidence: never overwrite it with
     * different bytes (that would destroy the only rollback point). */
    for (const auto& name : present) {
        const std::string snapshot = lkg_dir + "/" + name;
        if (!regular_file(snapshot)) continue;
        bool ok_live = false;
        bool ok_snap = false;
        const std::string live_sha = file_sha256(live_build_dir + "/" + name, ok_live);
        const std::string snap_sha = file_sha256(snapshot, ok_snap);
        if (ok_live && ok_snap && live_sha != snap_sha) {
            return swap_refuse(false, "swap-lkg-snapshot-mismatch", name);
        }
    }

    std::error_code ec;
    std::filesystem::create_directories(lkg_dir, ec);
    if (ec) return swap_refuse(false, "swap-lkg-dir-unwritable", lkg_dir);

    bool any = false;
    const std::string candidate_sha = artifact_manifest_sha(candidate_dir, present, any);

    std::vector<std::unique_ptr<UpgradeTransaction>> txns;
    std::vector<std::pair<std::string, std::string>> snapshots;
    txns.reserve(present.size());
    for (const auto& name : present) {
        if (options.fault && options.fault(name, "stage")) {
            return swap_refuse(false, "swap-stage-fault-injected", name);
        }
        /* The transaction's private snapshot dir keeps rollback working; the
         * canonical LKG binary is hard-linked beside it as lkg/<sha>/<name>. */
        auto tx = std::make_unique<UpgradeTransaction>(live_build_dir + "/" + name,
                                                      lkg_dir + "/.txn/" + name);
        std::string err;
        if (!tx->stage(candidate_dir + "/" + name, &err)) {
            return swap_refuse(err.rfind("NODATA:", 0) == 0, "swap-stage-failed:" + name,
                               err.empty() ? std::string("stage-failed") : err);
        }
        const std::string snapshot_path = lkg_dir + "/" + name;
        if (!regular_file(snapshot_path)) {
            const std::string source = lkg_dir + "/.txn/" + name + "/last-known-good";
            if (::link(source.c_str(), snapshot_path.c_str()) != 0) {
                std::string bytes;
                if (!read_text_file(source, bytes) ||
                    !atomic_write_file(snapshot_path, bytes, &err)) {
                    return swap_refuse(false, "swap-lkg-link-failed", name + ":" + err);
                }
            }
        }
        snapshots.emplace_back(name, tx->snapshot_sha256());
        txns.push_back(std::move(tx));
    }

    std::string err;
    if (!write_lkg_manifest(lkg_dir, lkg_sha, "staged", snapshots, candidate_sha, &err)) {
        return swap_refuse(false, "swap-manifest-write-failed", err);
    }

    for (std::size_t i = 0; i < txns.size(); ++i) {
        const std::string& name = present[i];
        if (options.fault && options.fault(name, "commit")) {
            std::string rollback_err;
            bool rolled_back = true;
            for (std::size_t j = i; j > 0; --j) {
                std::string rb;
                if (!txns[j - 1]->rollback(&rb)) {
                    rolled_back = false;
                    rollback_err += present[j - 1] + ":" + rb + ";";
                }
            }
            AtomicSwapResult r = swap_refuse(
                false, "swap-commit-fault-injected:" + name,
                rolled_back ? "rolled-back" : "ROLLBACK_FAILED:" + rollback_err);
            r.lkg_dir    = lkg_dir;
            r.lkg_sha256 = lkg_sha;
            return r;
        }
        if (!txns[i]->commit(&err)) {
            std::string rollback_err;
            bool rolled_back = true;
            for (std::size_t j = i; j > 0; --j) {
                std::string rb;
                if (!txns[j - 1]->rollback(&rb)) {
                    rolled_back = false;
                    rollback_err += present[j - 1] + ":" + rb + ";";
                }
            }
            AtomicSwapResult r =
                swap_refuse(false, "swap-commit-failed:" + name,
                            (rolled_back ? std::string("rolled-back")
                                         : "ROLLBACK_FAILED:" + rollback_err) +
                                ":" + err);
            r.lkg_dir    = lkg_dir;
            r.lkg_sha256 = lkg_sha;
            return r;
        }
    }

    std::vector<std::pair<std::string, std::string>> committed;
    for (const auto& [name, sha] : snapshots) committed.emplace_back(name, sha);
    if (!write_lkg_manifest(lkg_dir, lkg_sha, "committed", committed, candidate_sha, &err)) {
        return swap_refuse(false, "swap-manifest-finalize-failed", err);
    }

    AtomicSwapResult res;
    res.ok          = true;
    res.code        = "OK";
    res.lkg_dir     = lkg_dir;
    res.lkg_sha256  = lkg_sha;
    res.detail      = "swapped=" + std::to_string(present.size());
    for (std::size_t i = 0; i < present.size(); ++i) {
        if (i > 0) res.swapped.push_back(',');
        res.swapped += present[i];
    }
    return res;
}

namespace {

bool maybe_swap_staged_binaries(const StagedCandidate& cand, const LkgSnapshot& lkg,
                                const std::string& active_sha256, UpgradeGateReport& rep) {
    /* A gate-only evaluation (no staged binaries) approves the swap without
     * performing one; it never claims a swap happened. */
    if (!has_staged_artifacts(cand.staging_dir)) return true;
    const std::string live_dir = std::filesystem::path(lkg.binary_path).parent_path().string();
    const AtomicSwapResult sw = snapshot_lkg_and_swap(live_dir, cand.staging_dir,
                                                      upgrade_dir_from(live_dir), active_sha256);
    if (sw.ok) return true;
    rep.swap_approved     = false;
    rep.exit_code         = 0;
    rep.refusal_code      = sw.code;
    rep.first_missing_leg = "atomic_swap";
    return false;
}

} // namespace

} // namespace cyber::upgrade
