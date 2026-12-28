#include "cyber/capability.hpp"
#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include "harness_bin.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <poll.h>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace cyber::capability {
/* Defined in src/core/capability.cpp next to the canonical tool table. */
const char* mcp_tool_description(std::string_view name);
} // namespace cyber::capability

using namespace cyber::capability;

namespace {

int g_passed = 0;
int g_failed = 0;

/* Mirrors the canonical MCP tool table in src/core/capability.cpp - the single
 * source of truth. 60 advertised = 57 implemented + 3 typed NoData. The totals
 * are pinned on purpose: a silently dropped or reclassified tool must fail. */
constexpr size_t kMcpAdvertisedTools  = 60;
constexpr size_t kMcpImplementedTools = 57;
constexpr size_t kMcpNoDataTools      = 3;
static_assert(kMcpImplementedTools + kMcpNoDataTools == kMcpAdvertisedTools,
              "implemented + NoData must account for every advertised MCP tool");

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg) \
                      << "\n";                                                     \
            ++g_failed;                                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

Capability make_cap(std::string id, std::string entry, CapState state,
                    ProbeKind probe = ProbeKind::Symbol, std::string reason = {}) {
    Capability cap;
    cap.id                = std::move(id);
    cap.entry_point       = std::move(entry);
    cap.production_binary = cap.entry_point;
    cap.telemetry         = "NODATA:no-telemetry";
    cap.test_ids          = {"test_capability"};
    cap.state             = state;
    cap.probe             = probe;
    cap.nodata_reason     = std::move(reason);
    return cap;
}

/* A deterministic 64-hex stand-in for a probe receipt, bound to a tag. */
std::string test_receipt(std::string_view tag) {
    return cyber::core::sha256_hex(std::string(tag));
}

/* Sets an environment variable for one scope and always restores it, even when
 * a CHECK returns early. Used to drive the probes' cut-wires. */
struct EnvGuard {
    explicit EnvGuard(const char* name, const std::string& value) : name_(name) {
        (void)::setenv(name, value.c_str(), 1);
    }
    ~EnvGuard() { (void)::unsetenv(name_); }
    EnvGuard(const EnvGuard&) = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;

    const char* name_;
};

SelfCheckProbes all_pass_probes() {
    SelfCheckProbes probes;
    probes.entry_point_live         = [](const std::string&) { return true; };
    probes.mcp_tool_executes        = [](const std::string&) { return true; };
    probes.mcp_tool_evidence        = [](const std::string& tool) {
        return test_receipt("mcp-exchange:" + tool);
    };
    probes.pipeline_wired_in_daemon  = [] { return true; };
    return probes;
}

SelfCheckProbes all_fail_probes() {
    SelfCheckProbes probes;
    probes.entry_point_live         = [](const std::string&) { return false; };
    probes.mcp_tool_executes        = [](const std::string&) { return false; };
    probes.pipeline_wired_in_daemon  = [] { return false; };
    return probes;
}

const Capability* find_cap(const CapabilityRegistry& registry, const std::string& id) {
    for (const auto& cap : registry.all()) {
        if (cap.id == id) return &cap;
    }
    return nullptr;
}

/* The per-capability object in the report JSON, from its id to the closing
 * brace. Used to assert probe kind and effective state together. */
std::string cap_json_segment(const std::string& json, const std::string& id) {
    const std::string key = "\"id\":\"" + id + "\"";
    const size_t pos = json.find(key);
    if (pos == std::string::npos) return {};
    const size_t close = json.find('}', pos);
    return json.substr(pos, close == std::string::npos ? std::string::npos : close - pos);
}

const ProbeKindSummary* find_summary(const SelfCheckReport& report, ProbeKind kind) {
    for (const auto& s : report.by_probe_kind) {
        if (s.kind == kind) return &s;
    }
    return nullptr;
}

/* ------------------------------------------------------------ registry --- */

bool test_registry_json_sha_determinism() {
    CapabilityRegistry a;
    a.add(make_cap("z.last", "cyber", CapState::Reachable, ProbeKind::EntryPoint));
    a.add(make_cap("a.first", "cyberd", CapState::NoData, ProbeKind::Symbol, "unwired"));
    a.add(make_cap("m.middle", "cyber", CapState::Exercised, ProbeKind::CallPath));

    CapabilityRegistry b;
    b.add(make_cap("m.middle", "cyber", CapState::Exercised, ProbeKind::CallPath));
    b.add(make_cap("z.last", "cyber", CapState::Reachable, ProbeKind::EntryPoint));
    b.add(make_cap("a.first", "cyberd", CapState::NoData, ProbeKind::Symbol, "unwired"));

    const std::string ja = a.to_canonical_json();
    const std::string jb = b.to_canonical_json();
    CHECK(ja == jb, "canonical JSON is insertion-order independent");
    CHECK(a.sha256_hex() == b.sha256_hex(), "registry SHA is insertion-order independent");
    CHECK(a.sha256_hex() == cyber::core::sha256_hex(ja), "registry SHA is over canonical JSON");

    CHECK(ja.find(' ') == std::string::npos, "canonical JSON has no whitespace");
    /* Object keys are sorted: entry_point precedes id precedes nodata_reason
     * precedes probe_kind. */
    const size_t ep = ja.find("\"entry_point\"");
    const size_t id = ja.find("\"id\"");
    const size_t nr = ja.find("\"nodata_reason\"");
    const size_t pk = ja.find("\"probe_kind\"");
    CHECK(ep != std::string::npos && id != std::string::npos && nr != std::string::npos &&
              pk != std::string::npos,
          "expected keys present");
    CHECK(ep < id && id < nr && nr < pk, "object keys are sorted");

    CapabilityRegistry same = a;
    CHECK(same.sha256_hex() == a.sha256_hex(), "identical registry has identical SHA");
    return true;
}

/* ----------------------------------------------------------- self-check --- */

/* A planted capability that claims Exercised while only holding a Symbol
 * probe must fail: a symbol table is never a call path. */
bool test_symbol_only_probe_never_promotes_an_exercised_claim() {
    CapabilityRegistry reg;
    reg.add(make_cap("planted.symbol", "cyber", CapState::Exercised, ProbeKind::Symbol));

    const SelfCheckReport report = run_self_check(reg, all_pass_probes());
    CHECK(!report.ok, "a Symbol-only claim of Exercised is a failure");
    CHECK(report.failures.size() == 1, "exactly one failure recorded");
    CHECK(report.admissible == 0, "a Symbol probe never makes a claim admissible");
    CHECK(report.exit_code == 2, "a failed claim exits 2");
    CHECK(report.json.find("\"probe_kind\":\"Symbol\"") != std::string::npos,
          "the report names the probe kind");
    return true;
}

bool test_call_path_probe_promotes_only_after_path_runs() {
    bool ran = false;
    SelfCheckProbes probes;
    probes.call_path_evidence = [&ran](const std::string& id) {
        return ran ? test_receipt("call-path:" + id) : std::string{};
    };

    CapabilityRegistry reg;
    reg.add(make_cap("planted.callpath", "cyber", CapState::NoData,
                     ProbeKind::CallPath, "path-not-run"));

    const SelfCheckReport before = run_self_check(reg, probes);
    CHECK(before.ok, "an unproven NoData is not a failure");
    CHECK(before.nodata == 1, "NoData stays NoData before the path runs");
    CHECK(before.admissible == 0, "nothing is admissible before the path runs");

    ran = true;
    const SelfCheckReport after = run_self_check(reg, probes);
    CHECK(after.ok, "a proven path introduces no failure");
    CHECK(after.nodata == 0, "the promoted capability leaves the NODATA count");
    CHECK(after.admissible == 1, "CallPath evidence promotes NoData to Exercised");
    const ProbeKindSummary* s = find_summary(after, ProbeKind::CallPath);
    CHECK(s != nullptr && s->proved == 1 && s->admissible == 1,
          "the CallPath summary counts the proven path");
    return true;
}

bool test_nodata_is_not_pass_and_not_failure() {
    CapabilityRegistry reg;
    reg.add(make_cap("planted.nodata", "cyber", CapState::NoData, ProbeKind::Symbol,
                     "unwired"));

    const SelfCheckReport report = run_self_check(reg, all_pass_probes());
    CHECK(report.ok, "honest NODATA is not a failure");
    CHECK(report.exit_code == 0, "honest NODATA exits 0");
    CHECK(report.admissible == 0, "NoData is never admissible");
    CHECK(report.nodata == 1, "NoData is counted");
    CHECK(report.failures.empty(), "NoData is not a failure");
    return true;
}

bool test_reachable_with_failing_entry_point_is_failure() {
    CapabilityRegistry reg;
    reg.add(make_cap("storage.planted", "cyberd", CapState::Reachable,
                     ProbeKind::EntryPoint));

    const SelfCheckReport report = run_self_check(reg, all_fail_probes());
    CHECK(!report.ok, "Reachable claim with a failing probe is a failure");
    CHECK(report.failures.size() == 1, "one failure");
    return true;
}

/* The two R34 entries that claimed Reachable from a symbol must be NoData even
 * when the binary-liveness probe says the entry point exists. Both now carry a
 * real Behaviour probe (detect_hardware on this host; the RDF projection +
 * SPARQL fixture), so neither may ever report Reachable from a symbol. */
bool test_hardware_and_rdf_are_not_reachable_from_a_symbol() {
    const CapabilityRegistry registry = build_default_registry();
    const Capability* hw = find_cap(registry, "hardware.detect");
    const Capability* rdf = find_cap(registry, "kg.rdf_projection");

    CHECK(hw != nullptr, "hardware.detect is registered");
    CHECK(hw->state == CapState::NoData, "hardware.detect is NoData, not Reachable");
    CHECK(hw->probe == ProbeKind::Behaviour,
          "hardware.detect needs a real behaviour probe, never a symbol");
    CHECK(hw->nodata_reason == "behaviour-probe-not-run-in-this-process",
          "hardware.detect carries the measured reason");

    CHECK(rdf != nullptr, "kg.rdf_projection is registered");
    CHECK(rdf->state == CapState::NoData, "kg.rdf_projection is NoData, not Reachable");
    CHECK(rdf->probe == ProbeKind::Behaviour,
          "kg.rdf_projection needs a real behaviour probe, never a symbol");
    CHECK(rdf->nodata_reason == "behaviour-probe-not-run-in-this-process",
          "kg.rdf_projection carries the measured reason");

    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "unproven entries are not failures");

    /* hardware.detect may only be promoted by its real probe (Exercised), and
     * never to Reachable, which only binary liveness could claim. */
    const std::string hw_seg = cap_json_segment(report.json, "hardware.detect");
    CHECK(!hw_seg.empty(), "hardware.detect appears in the report JSON");
    CHECK(hw_seg.find("\"probe_kind\":\"Behaviour\"") != std::string::npos,
          "hardware.detect reports its Behaviour probe kind");
    CHECK(hw_seg.find("\"state\":\"Reachable\"") == std::string::npos,
          "hardware.detect is never Reachable from a symbol");
    CHECK(hw_seg.find("\"state\":\"Exercised\"") != std::string::npos ||
              hw_seg.find("\"state\":\"NoData\"") != std::string::npos,
          "hardware.detect is either proved by the probe or honestly NoData");

    /* Binary liveness alone must not promote the RDF projection: only the
     * in-process Behaviour probe can, and it reports Exercised (never
     * Reachable, which only binary liveness could claim). */
    const std::string rdf_seg = cap_json_segment(report.json, "kg.rdf_projection");
    CHECK(!rdf_seg.empty(), "kg.rdf_projection appears in the report JSON");
    CHECK(rdf_seg.find("\"probe_kind\":\"Behaviour\"") != std::string::npos,
          "kg.rdf_projection reports its Behaviour probe kind");
    CHECK(rdf_seg.find("\"state\":\"Exercised\"") != std::string::npos,
          "kg.rdf_projection is exercised by its real probe");
    CHECK(rdf_seg.find("\"state\":\"Reachable\"") == std::string::npos,
          "kg.rdf_projection is never Reachable from a symbol");
    return true;
}

bool test_probe_kind_summary_counts() {
    bool path_ran = true;
    SelfCheckProbes probes;
    probes.entry_point_live   = [](const std::string&) { return true; };
    probes.call_path_evidence = [&path_ran](const std::string& id) {
        return path_ran ? test_receipt("call-path:" + id) : std::string{};
    };
    probes.behaviour          = [](const std::string&) { return false; };
    probes.canary_evidence    = [](const std::string& id) {
        return test_receipt("canary:" + id);
    };

    CapabilityRegistry reg;
    reg.add(make_cap("k.entry", "cyber", CapState::Reachable, ProbeKind::EntryPoint));
    reg.add(make_cap("k.call", "cyber", CapState::NoData, ProbeKind::CallPath, "path"));
    reg.add(make_cap("k.canary", "cyber", CapState::NoData, ProbeKind::Canary, "canary"));
    reg.add(make_cap("k.behaviour", "cyber", CapState::NoData, ProbeKind::Behaviour, "beh"));
    reg.add(make_cap("k.symbol", "cyber", CapState::NoData, ProbeKind::Symbol, "sym"));

    const SelfCheckReport report = run_self_check(reg, probes);
    CHECK(report.ok, "no capability claims more than its probe proves");
    CHECK(report.by_probe_kind.size() == 5, "one summary row per probe kind");

    size_t total = 0;
    for (const auto& s : report.by_probe_kind) total += s.total;
    CHECK(total == 5, "the summary covers every capability");

    const ProbeKindSummary* entry = find_summary(report, ProbeKind::EntryPoint);
    const ProbeKindSummary* call  = find_summary(report, ProbeKind::CallPath);
    const ProbeKindSummary* canary = find_summary(report, ProbeKind::Canary);
    const ProbeKindSummary* beh   = find_summary(report, ProbeKind::Behaviour);
    const ProbeKindSummary* sym   = find_summary(report, ProbeKind::Symbol);

    CHECK(entry && entry->total == 1 && entry->proved == 1 && entry->admissible == 0,
          "EntryPoint proves Reachable but is not admissible");
    CHECK(call && call->total == 1 && call->proved == 1 && call->admissible == 1,
          "CallPath proves Exercised and is admissible");
    CHECK(canary && canary->total == 1 && canary->proved == 1 && canary->admissible == 1,
          "Canary proves Observed and is admissible");
    CHECK(beh && beh->total == 1 && beh->proved == 0 && beh->nodata == 1,
          "a failed Behaviour stays NoData");
    CHECK(sym && sym->total == 1 && sym->proved == 0 && sym->nodata == 1,
          "Symbol never proves anything");

    CHECK(report.json.find("\"probe_summary\"") != std::string::npos,
          "the JSON carries the probe-kind summary");
    CHECK(report.json.find("\"rule\":") != std::string::npos &&
              report.json.find("Symbol proves nothing") != std::string::npos,
          "the JSON states the failure rule");
    return true;
}

bool test_exit_code_policy() {
    {
        CapabilityRegistry reg;
        reg.add(make_cap("k.ok", "cyber", CapState::NoData, ProbeKind::Symbol, "x"));
        const SelfCheckReport report = run_self_check(reg, all_pass_probes());
        CHECK(report.ok && report.exit_code == 0, "honest NoData exits 0");
    }
    {
        CapabilityRegistry reg;
        reg.add(make_cap("k.bad", "cyber", CapState::Exercised, ProbeKind::Symbol));
        const SelfCheckReport report = run_self_check(reg, all_pass_probes());
        CHECK(!report.ok && report.exit_code == 2, "an unproven claim exits 2");
    }
    return true;
}

/* ------------------------------------------------------------------ MCP --- */

/* A real stdio child: the same shipped cyber-mcp binary the operator runs.
 * Nothing is mocked at the transport layer, so a tool that is merely listed
 * but cannot execute fails this probe. */
struct McpProc {
    pid_t       pid        = -1;
    int         to_child   = -1;
    int         from_child = -1;
    std::string pending;
};

/* TSan instruments the shipped cyber-mcp child too, so a fixed 20 s read
 * timeout and a fixed wall-clock reap can measure the instrumentation. The
 * native budgets stay byte-identical; only TSan scales them. Scratch roots are
 * per-pid so two concurrent runs (a rebuild beside a sweep) never share a
 * client state directory or a repo cache. */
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

int mcp_timeout_ms(int native_ms) { return kThreadSanitized ? native_ms * 8 : native_ms; }

std::string mcp_scratch(const char* leaf) {
    return std::string("/tmp/opencode/mcs/") + leaf + "/" + std::to_string(::getpid());
}

std::string g_mcp_nodata;

std::string resolve_mcp_binary() {
    /* tests/harness_bin.hpp: $CYBER_MCP_BIN -> $CYBER_BIN_DIR -> this
     * executable's directory -> typed NODATA. Never ./build. */
    const test_support::HarnessBin bin =
        test_support::find_harness_bin("cyber-mcp", "CYBER_MCP_BIN");
    g_mcp_nodata = bin.nodata;
    return bin.path;
}

bool spawn_mcp(const std::string& bin, McpProc& proc) {
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    /* O_CLOEXEC: a second child spawned while this one lives (or any grandchild)
     * must not inherit the write end of this child's stdin and keep it alive
     * past EOF. The child gets its ends by dup2, which clears CLOEXEC. */
    if (::pipe2(in_pipe, O_CLOEXEC) != 0) return false;
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        return false;
    }
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        return false;
    }
    if (pid == 0) {
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        /* Scratch-only state: never touch the operator's real client root or
         * attach to a live daemon ring from a unit test. The root carries this
         * process's pid so a concurrent run cannot share it. */
        const std::string client_root = mcp_scratch("clients");
        const std::string repo_root   = mcp_scratch("repo");
        ::setenv("CYBER_MCP_CLIENT_ROOT", client_root.c_str(), 1);
        ::setenv("CYBER_MCP_RING_PATH", "/tmp/opencode/mcs/absent.shm", 1);
        ::setenv("CYBER_MCP_DAEMON_DB", "/tmp/opencode/mcs/absent.db", 1);
        ::execl(bin.c_str(), bin.c_str(), "--repo", repo_root.c_str(),
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    proc.pid        = pid;
    proc.to_child   = in_pipe[1];
    proc.from_child = out_pipe[0];
    return true;
}

void finish_mcp(McpProc& proc) {
    if (proc.to_child >= 0) {
        ::close(proc.to_child);
        proc.to_child = -1;
    }
    std::string line;
    for (;;) {
        const size_t nl = proc.pending.find('\n');
        if (nl != std::string::npos) {
            proc.pending.erase(0, nl + 1);
            continue;
        }
        struct pollfd pfd {};
        pfd.fd     = proc.from_child;
        pfd.events = POLLIN;
        if (proc.from_child < 0 || ::poll(&pfd, 1, 200) <= 0) break;
        char buf[8192];
        const ssize_t n = ::read(proc.from_child, buf, sizeof(buf));
        if (n <= 0) break;
        proc.pending.append(buf, static_cast<size_t>(n));
    }
    if (proc.from_child >= 0) {
        ::close(proc.from_child);
        proc.from_child = -1;
    }
    if (proc.pid > 0) {
        /* Bounded reap: a child that ignores EOF must not hang the suite (the
         * sweep's per-binary timeout used to be the only backstop). A kill is
         * a typed failure, never a silent pass. */
        int status = 0;
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(mcp_timeout_ms(5000));
        bool reaped = false;
        while (std::chrono::steady_clock::now() < deadline) {
            if (::waitpid(proc.pid, &status, WNOHANG) == proc.pid) {
                reaped = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (!reaped) {
            ::kill(proc.pid, SIGKILL);
            ::waitpid(proc.pid, &status, 0);
            std::fprintf(stderr,
                         "[FAIL] cyber-mcp child ignored EOF; killed after the bounded reap\n");
            ++g_failed;
        }
        proc.pid = -1;
    }
}

/* RAII so a failed CHECK still reaps the child instead of leaking it. */
struct ProcGuard {
    McpProc proc;
    ~ProcGuard() { finish_mcp(proc); }
};

bool send_line(McpProc& proc, const std::string& line) {
    const std::string data = line + "\n";
    size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(proc.to_child, data.data() + off, data.size() - off);
        if (n <= 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool read_line(McpProc& proc, std::string& line, int timeout_ms) {
    for (;;) {
        const size_t nl = proc.pending.find('\n');
        if (nl != std::string::npos) {
            line = proc.pending.substr(0, nl);
            proc.pending.erase(0, nl + 1);
            return true;
        }
        struct pollfd pfd {};
        pfd.fd     = proc.from_child;
        pfd.events = POLLIN;
        const int rc = ::poll(&pfd, 1, timeout_ms);
        if (rc <= 0) return false;
        char buf[8192];
        const ssize_t n = ::read(proc.from_child, buf, sizeof(buf));
        if (n <= 0) return false;
        proc.pending.append(buf, static_cast<size_t>(n));
    }
}

bool round_trip(McpProc& proc, const std::string& request, std::string_view expect_id,
                cyber::json::Value& response) {
    if (!send_line(proc, request)) return false;
    std::string line;
    if (!read_line(proc, line, mcp_timeout_ms(20000))) {
        std::fprintf(stderr, "[probe] no response to %s\n", request.c_str());
        return false;
    }
    const auto parsed = cyber::json::parse(line, 64);
    if (!parsed.ok) {
        std::fprintf(stderr, "[probe] invalid JSON (%s): %s\n",
                     cyber::json::parse_error_name(parsed.error), line.c_str());
        return false;
    }
    response = parsed.value;
    std::string jsonrpc, id;
    return cyber::json::read_string(response, "jsonrpc", &jsonrpc) && jsonrpc == "2.0" &&
           cyber::json::read_string(response, "id", &id) && id == std::string(expect_id) &&
           (response.find("result") != nullptr || response.find("error") != nullptr);
}

std::string mcp_string(const cyber::json::Value& object, std::string_view key) {
    std::string out;
    cyber::json::read_string(object, key, &out);
    return out;
}

bool test_mcp_tool_status() {
    const auto& tools = mcp_tool_status();
    CHECK(tools.size() == kMcpAdvertisedTools, "60 advertised MCP tools");

    std::set<std::string> names;
    size_t implemented = 0;
    size_t nodata = 0;
    for (const auto& tool : tools) {
        CHECK(names.insert(tool.name).second, "MCP tool names are unique");
        const char* desc = mcp_tool_description(tool.name);
        CHECK(desc != nullptr && desc[0] != '\0',
              "every advertised tool has a canonical description");
        if (tool.implemented) {
            ++implemented;
            CHECK(tool.nodata_reason.empty(), "implemented tool has no NODATA reason");
        } else {
            ++nodata;
            CHECK(!tool.nodata_reason.empty(), "unimplemented tool carries a NODATA reason");
            CHECK(tool.nodata_reason.rfind("tool-not-implemented", 0) != 0,
                  "every remaining NODATA tool names a specific missing backend");
        }
    }
    CHECK(names.size() == tools.size(), "60 distinct names");
    CHECK(implemented == kMcpImplementedTools, "57 dispatched tools are implemented");
    CHECK(nodata == kMcpNoDataTools, "3 tools remain explicit NODATA");
    CHECK(implemented + nodata == tools.size(), "every advertised tool is classified");
    CHECK(implemented < tools.size(), "advertised surface is not all executed");

    /* The federation introspection tool is dispatched in cyber_mcp.cpp; if it
     * is missing here it is dispatched-but-unadvertised, which must be RED. */
    size_t client_state = 0;
    for (const auto& tool : tools) {
        if (tool.name != "harness_client_state") continue;
        ++client_state;
        CHECK(tool.implemented, "harness_client_state is implemented");
        CHECK(tool.nodata_reason.empty(), "harness_client_state carries no NODATA reason");
        const std::string desc = mcp_tool_description(tool.name);
        CHECK(desc.rfind("Read-only per-client federation state", 0) == 0,
              "harness_client_state is documented as read-only per-client state");
    }
    CHECK(client_state == 1, "harness_client_state appears exactly once");
    return true;
}

/* Advertisement must equal the canonical table exactly, and the federation
 * tool must really execute over a stdio round trip with its documented shape.
 * A tool that is dispatched but unadvertised (or listed but broken) is RED. */
bool test_mcp_tools_list_and_client_state_probe() {
    const auto& tools = mcp_tool_status();
    std::set<std::string> canonical;
    for (const auto& tool : tools) canonical.insert(tool.name);

    std::error_code ec;
    std::filesystem::create_directories(mcp_scratch("repo"), ec);
    std::filesystem::create_directories(mcp_scratch("clients"), ec);

    const std::string bin = resolve_mcp_binary();
    CHECK(!bin.empty(), g_mcp_nodata.empty()
                            ? "cyber-mcp binary found next to the test or via CYBER_MCP_BIN"
                            : g_mcp_nodata);

    ProcGuard guard;
    CHECK(spawn_mcp(bin, guard.proc), "cyber-mcp starts over a stdio pipe pair");

    cyber::json::Value resp;
    CHECK(round_trip(guard.proc,
                     "{\"jsonrpc\":\"2.0\",\"id\":\"init\",\"method\":\"initialize\","
                     "\"params\":{\"protocolVersion\":\"2025-11-25\","
                     "\"clientInfo\":{\"name\":\"capability-probe\"}}}",
                     "init", resp), "initialize round-trips");

    CHECK(round_trip(guard.proc,
                     "{\"jsonrpc\":\"2.0\",\"id\":\"list\",\"method\":\"tools/list\","
                     "\"params\":{}}",
                     "list", resp), "tools/list round-trips");
    const cyber::json::Value* result = resp.find("result");
    CHECK(result != nullptr, "tools/list has a result");
    const cyber::json::Value* listed = result->find("tools");
    CHECK(listed != nullptr && listed->kind == cyber::json::Value::Kind::Array,
          "tools/list result.tools is an array");
    CHECK(listed->items.size() == tools.size(),
          "tools/list advertises the whole canonical table");
    std::set<std::string> advertised;
    for (const auto& item : listed->items) {
        const std::string name = mcp_string(item, "name");
        CHECK(!name.empty(), "advertised tool has a name");
        CHECK(advertised.insert(name).second, "tools/list advertises each tool exactly once");
        CHECK(!mcp_string(item, "description").empty(),
              "advertised tool has a description");
    }
    CHECK(advertised == canonical, "advertised set equals the canonical table");
    CHECK(advertised.count("harness_client_state") == 1,
          "harness_client_state is advertised exactly once");

    CHECK(round_trip(guard.proc,
                     "{\"jsonrpc\":\"2.0\",\"id\":\"state\",\"method\":\"tools/call\","
                     "\"params\":{\"name\":\"harness_client_state\",\"arguments\":{}}}",
                     "state", resp), "harness_client_state round-trips");
    const cyber::json::Value* state_result = resp.find("result");
    CHECK(state_result != nullptr, "harness_client_state returned a result, not an error");
    const cyber::json::Value* sc = state_result->find("structuredContent");
    CHECK(sc != nullptr, "harness_client_state has structuredContent");

    CHECK(mcp_string(*sc, "verdict") == "OK:client-state", "verdict is OK:client-state");
    CHECK(mcp_string(*sc, "client_id") == "capability-probe",
          "client_id is the initializing client's id");
    CHECK(!mcp_string(*sc, "session_id").empty(), "session_id is present");
    CHECK(mcp_string(*sc, "state_root").rfind("/tmp/opencode/mcs/clients/", 0) == 0,
          "state_root is the scratch client root");
    CHECK(!mcp_string(*sc, "conversation_db").empty(), "conversation_db is present");
    CHECK(!mcp_string(*sc, "chat_sessions_db").empty(), "chat_sessions_db is present");
    CHECK(!mcp_string(*sc, "memory_store").empty(), "memory_store is present");
    CHECK(mcp_string(*sc, "requested_protocol") == "2025-11-25",
          "requested_protocol echoes the client revision");
    CHECK(mcp_string(*sc, "negotiated_protocol") == "2025-11-25",
          "negotiated_protocol is the implemented revision");
    CHECK(mcp_string(*sc, "protocol_status") == "exact",
          "protocol_status is exact for the supported revision");
    size_t initialize_count = 0;
    size_t tool_calls = 0;
    CHECK(cyber::json::read_size(*sc, "initialize_count", &initialize_count) &&
          initialize_count >= 1, "initialize_count counts the initialize");
    CHECK(cyber::json::read_size(*sc, "tool_calls", &tool_calls) && tool_calls >= 1,
          "tool_calls counts this tools/call");
    return true;
}

/* ------------------------------------------------------------ pipeline --- */

/* surface.self_check is a CallPath proved by run_self_check executing. Its
 * receipt is the SHA-256 of the exact manifest it ran over: a real digest, not
 * a NODATA marker, and the manifest is promoted only when it is present. */
bool test_self_check_call_path_carries_manifest_receipt() {
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    const std::string seg = cap_json_segment(report.json, "surface.self_check");
    CHECK(!seg.empty(), "surface.self_check appears in the report");
    CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos,
          "the self-check call path is Exercised");
    CHECK(seg.find("\"receipt\":\"" + registry.sha256_hex() + "\"") !=
              std::string::npos,
          "the call-path receipt is the manifest digest");
    CHECK(seg.find("NODATA:runtime-evidence") == std::string::npos,
          "the call path is not reported as receipt-less");

    /* The manifest may now claim the state because the receipt exists. */
    const CapabilityRegistry promoted_reg = build_default_registry();
    const Capability* cap = find_cap(promoted_reg, "surface.self_check");
    CHECK(cap != nullptr && cap->state == CapState::Exercised,
          "the manifest reflects the receipted call path");
    return true;
}

bool test_pipeline_is_nodata_without_wiring_proof() {
    const auto registry = build_default_registry();
    const Capability* pipeline = find_cap(registry, "ctl.autonomous_pipeline.run_cycle");
    CHECK(pipeline != nullptr, "pipeline capability is registered");
    CHECK(pipeline->state == CapState::NoData, "pipeline is NoData by default");
    CHECK(pipeline->nodata_reason == "canary-not-run-in-this-process",
          "pipeline reason is explicit");
    CHECK(pipeline->probe == ProbeKind::Canary, "pipeline needs a Canary probe");

    SelfCheckProbes probes = all_pass_probes();
    probes.pipeline_wired_in_daemon = [] { return false; };
    const SelfCheckReport unwired = run_self_check(registry, probes);
    CHECK(unwired.ok, "an unproven pipeline is honest NODATA, not a failure");
    CHECK(unwired.nodata >= 1, "pipeline contributes to the NODATA count");
    CHECK(unwired.json.find("ctl.autonomous_pipeline.run_cycle") != std::string::npos,
          "pipeline appears in the report JSON");
    return true;
}

bool test_pipeline_promotes_only_when_runtime_canary_proves_it() {
    SelfCheckProbes probes = all_pass_probes();
    probes.pipeline_wired_in_daemon = [] { return true; };

    /* A symbol/call-path probe alone must NOT promote the pipeline: the
     * capability is admitted only on process-local canary evidence. */
    const SelfCheckReport symbol_only = run_self_check(build_default_registry(), probes);
    CHECK(symbol_only.ok, "a symbol probe alone introduces no failure");

    /* A canary that ran but persisted no receivable receipt is Exercised
     * evidence without a receipt: reported as NODATA:runtime-evidence, never
     * admissible and never a failure. */
    record_pipeline_canary(true, true);
    const SelfCheckReport receiptless = run_self_check(build_default_registry(), probes);
    CHECK(receiptless.ok, "receipt-less runtime evidence is not a failure");
    CHECK(receiptless.admissible == symbol_only.admissible,
          "receipt-less runtime evidence promotes nothing");
    const std::string receiptless_seg =
        cap_json_segment(receiptless.json, "ctl.autonomous_pipeline.run_cycle");
    CHECK(receiptless_seg.find("\"state\":\"NoData\"") != std::string::npos,
          "the manifest stays NoData without a receipt");
    CHECK(receiptless_seg.find("NODATA:runtime-evidence") != std::string::npos,
          "the absence is typed as runtime-evidence");
    const CapabilityRegistry receiptless_reg = build_default_registry();
    const Capability* receiptless_cap =
        find_cap(receiptless_reg, "ctl.autonomous_pipeline.run_cycle");
    CHECK(receiptless_cap != nullptr &&
              receiptless_cap->nodata_reason == "runtime-evidence-without-receipt",
          "the manifest names the missing receipt");

    /* Real canary evidence: a persisted receipt AND a pushed telemetry frame. */
    record_pipeline_canary(true, true, test_receipt("pipeline-canary"));
    const SelfCheckReport canary = run_self_check(build_default_registry(), probes);

    CHECK(canary.admissible == symbol_only.admissible + 1,
          "a receipted+observed canary promotes exactly the pipeline");
    CHECK(canary.nodata == symbol_only.nodata - 1,
          "a receipted+observed canary leaves the NODATA count");
    CHECK(canary.ok, "canary evidence introduces no failure");
    CHECK(cap_json_segment(canary.json, "ctl.autonomous_pipeline.run_cycle")
              .find("\"receipt\":\"" + test_receipt("pipeline-canary")) !=
              std::string::npos,
          "the report carries the persisted receipt, not a NODATA marker");
    return true;
}

bool test_default_registry_is_honest() {
    const auto registry = build_default_registry();
    CHECK(!registry.all().empty(), "registry is non-empty");

    /* Every NoData entry must carry a machine reason; no duplicate ids; no
     * claimed state may rest on a Symbol probe. */
    std::set<std::string> ids;
    size_t nodata = 0;
    const Capability* mcp_surface = nullptr;
    for (const auto& cap : registry.all()) {
        CHECK(ids.insert(cap.id).second, "capability ids are unique");
        if (cap.id == "surface.mcp_server") mcp_surface = &cap;
        if (cap.state == CapState::NoData) {
            ++nodata;
            CHECK(!cap.nodata_reason.empty(), "NoData entries carry a reason");
        } else {
            CHECK(cap.probe != ProbeKind::Symbol,
                  "no claimed state rests on a Symbol probe");
        }
    }
    CHECK(nodata >= 2, "the unwired surfaces are NODATA");
    CHECK(mcp_surface != nullptr, "surface.mcp_server is registered");
    CHECK(mcp_surface->state == CapState::NoData,
          "surface.mcp_server is not admitted without a driven session");
    CHECK(mcp_surface->probe == ProbeKind::Behaviour,
          "surface.mcp_server needs a Behaviour probe");
    CHECK(registry.sha256_hex().size() == 64, "registry SHA is a 64-hex digest");
    return true;
}

bool test_substrate_and_transfer_ledger_entries() {
    const auto registry = build_default_registry();
    const Capability* substrate = find_cap(registry, "cognitive.substrate12d");
    const Capability* ledger = find_cap(registry, "kg.transfer_ledger");

    CHECK(substrate != nullptr, "cognitive.substrate12d is registered");
    CHECK(substrate->entry_point == "cyber",
          "substrate12d names the shipped cyber entry point");
    CHECK(substrate->state == CapState::NoData,
          "substrate12d is NoData until its kernel dispatches in this process");
    CHECK(substrate->probe == ProbeKind::Behaviour,
          "substrate12d needs a real behaviour probe");

    CHECK(ledger != nullptr, "kg.transfer_ledger is registered");
    CHECK(ledger->state == CapState::NoData,
          "transfer ledger stays NoData while no check ran");
    CHECK(ledger->nodata_reason == "canary-not-run-in-this-process",
          "transfer ledger carries an explicit reason");

    /* Neither is promoted by a generic entry-point probe. */
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "all-pass probes introduce no failure for the new entries");
    CHECK(report.nodata >= 2, "the unwired entries remain counted as NODATA");
    return true;
}

/* Runtime-flag promotion: mirror the pipeline canary pattern. The registry may
 * only move off NoData after the production path recorded a run. */

bool test_transfer_ledger_promotes_only_after_shipped_check() {
    CHECK(transfer_runtime_state() == TransferRuntimeState::Absent,
          "transfer ledger starts with no runtime evidence");

    record_transfer_check_canary(false);
    CHECK(transfer_runtime_state() == TransferRuntimeState::Exercised,
          "a shipped check without a receipt is Exercised");
    {
        const auto registry = build_default_registry();
        const Capability* ledger = find_cap(registry, "kg.transfer_ledger");
        CHECK(ledger != nullptr, "kg.transfer_ledger is registered");
        CHECK(ledger->state == CapState::NoData,
              "a receipt-less check never promotes the manifest");
        CHECK(ledger->nodata_reason == "runtime-evidence-without-receipt",
              "the manifest names the missing receipt");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(report.ok, "receipt-less runtime evidence introduces no failure");
        const std::string seg = cap_json_segment(report.json, "kg.transfer_ledger");
        CHECK(seg.find("\"receipt\":\"NODATA:runtime-evidence") != std::string::npos,
              "the report types the receipt-less runtime evidence");
    }

    record_transfer_check_canary(true, test_receipt("transfer-ledger"));
    CHECK(transfer_runtime_state() == TransferRuntimeState::Observed,
          "a transfer receipt promotes to Observed");
    {
        const auto registry = build_default_registry();
        const Capability* ledger = find_cap(registry, "kg.transfer_ledger");
        CHECK(ledger != nullptr && ledger->state == CapState::Observed,
              "kg.transfer_ledger is Observed once a receipt is emitted");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(report.ok, "receipted runtime evidence introduces no failure");
        CHECK(cap_json_segment(report.json, "kg.transfer_ledger")
                  .find("\"receipt\":\"" + test_receipt("transfer-ledger")) !=
                  std::string::npos,
              "the report carries the ledger receipt");
    }
    return true;
}

bool test_substrate12d_promotes_only_after_dispatch() {
    CHECK(substrate12d_dispatch_count() == 0, "no substrate dispatch before the kernel runs");
    CHECK(substrate_runtime_state() == SubstrateRuntimeState::Absent,
          "substrate12d starts with no runtime evidence");

    record_substrate12d_dispatch(66);
    CHECK(substrate12d_dispatch_count() == 66, "dispatch count accumulates 12-D planes");
    CHECK(substrate_runtime_state() == SubstrateRuntimeState::Exercised,
          "a real dispatch is Exercised");

    const auto registry = build_default_registry();
    const Capability* substrate = find_cap(registry, "cognitive.substrate12d");
    CHECK(substrate != nullptr, "cognitive.substrate12d is registered");
    CHECK(substrate->probe == ProbeKind::Behaviour,
          "substrate12d is proved by a real behaviour probe");
    /* A production dispatch is runtime evidence (asserted above), but the
     * manifest never promotes itself from a counter or a symbol: the
     * in-process behaviour probe is what proves the capability. */
    CHECK(substrate->state == CapState::NoData,
          "the manifest stays NoData until the probe runs");
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "substrate runtime evidence introduces no failure");
    const std::string seg = cap_json_segment(report.json, "cognitive.substrate12d");
    CHECK(!seg.empty(), "substrate12d appears in the report JSON");
    CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos,
          "the real behaviour probe proves substrate12d Exercised");
    CHECK(seg.find("\"state\":\"Reachable\"") == std::string::npos,
          "substrate12d is never Reachable from a symbol");
    return true;
}

bool test_upgrade_promotes_only_after_receipt() {
    CHECK(upgrade_runtime_state() == UpgradeRuntimeState::Absent,
          "self-upgrade starts with no runtime evidence");

    record_upgrade_canary(false);
    CHECK(upgrade_runtime_state() == UpgradeRuntimeState::Exercised,
          "an upgrade leg without a persisted receipt is Exercised");
    {
        const auto registry = build_default_registry();
        const Capability* upgrade = find_cap(registry, "upgrade.self");
        CHECK(upgrade != nullptr, "upgrade.self is registered");
        CHECK(upgrade->state == CapState::NoData,
              "a receipt-less leg never promotes the manifest");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(report.ok, "receipt-less runtime evidence introduces no failure");
        CHECK(cap_json_segment(report.json, "upgrade.self")
                  .find("NODATA:runtime-evidence") != std::string::npos,
              "the report types the receipt-less upgrade evidence");
    }

    /* A malformed receipt is refused exactly like a missing one. */
    record_upgrade_canary(true, std::string(63, 'a'));
    {
        const auto registry = build_default_registry();
        const Capability* upgrade = find_cap(registry, "upgrade.self");
        CHECK(upgrade != nullptr && upgrade->state == CapState::NoData,
              "a 63-hex receipt never promotes");
    }

    record_upgrade_canary(true, test_receipt("upgrade-canary"));
    CHECK(upgrade_runtime_state() == UpgradeRuntimeState::Observed,
          "a persisted upgrade receipt promotes to Observed");
    {
        const auto registry = build_default_registry();
        const Capability* upgrade = find_cap(registry, "upgrade.self");
        CHECK(upgrade != nullptr && upgrade->state == CapState::Observed,
              "upgrade.self is Observed once a receipt is persisted");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(cap_json_segment(report.json, "upgrade.self")
                  .find("\"receipt\":\"" + test_receipt("upgrade-canary")) !=
                  std::string::npos,
              "the report carries the persisted upgrade receipt");
    }
    return true;
}

bool test_generative_discovery_promotes_only_after_loop() {
    CHECK(generative_discovery_runtime_state() == GenerativeRuntimeState::Absent,
          "generative discovery starts with no runtime evidence");
    {
        const auto registry = build_default_registry();
        const Capability* gen = find_cap(registry, "cognitive.generative_discovery");
        CHECK(gen != nullptr, "cognitive.generative_discovery is registered");
        CHECK(gen->state == CapState::NoData, "generative discovery is NODATA fresh");
        CHECK(gen->nodata_reason == "canary-not-run-in-this-process",
              "generative discovery carries an explicit reason");
    }

    /* A planted claim with no canary behind it is still a hard failure. */
    {
        CapabilityRegistry reg;
        reg.add(make_cap("cognitive.generative_discovery", "cyber",
                         CapState::Exercised, ProbeKind::Canary));
        const SelfCheckReport report = run_self_check(reg, all_fail_probes());
        CHECK(!report.ok, "a generative claim without a canary is a failure");
        CHECK(report.failures.size() == 1, "one failure recorded");
    }

    record_generative_discovery_canary(false, false);
    CHECK(generative_discovery_runtime_state() == GenerativeRuntimeState::Exercised,
          "a loop without a receipt is Exercised");
    {
        const auto registry = build_default_registry();
        const Capability* gen = find_cap(registry, "cognitive.generative_discovery");
        CHECK(gen != nullptr && gen->state == CapState::NoData,
              "a receipt-less loop never promotes the manifest");
    }

    record_generative_discovery_canary(false, false, test_receipt("gen-exercised"));
    {
        const auto registry = build_default_registry();
        const Capability* gen = find_cap(registry, "cognitive.generative_discovery");
        CHECK(gen != nullptr && gen->state == CapState::Exercised,
              "generative discovery is Exercised after a real receipted loop");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(report.ok, "generative runtime evidence introduces no failure");
        CHECK(cap_json_segment(report.json, "cognitive.generative_discovery")
                  .find("\"receipt\":\"" + test_receipt("gen-exercised")) !=
                  std::string::npos,
              "the Exercised loop carries its receipt");
    }

    record_generative_discovery_canary(true, true, test_receipt("gen-observed"));
    CHECK(generative_discovery_runtime_state() == GenerativeRuntimeState::Observed,
          "a persisted receipt with telemetry promotes to Observed");
    record_generative_discovery_canary(false, false);
    CHECK(generative_discovery_runtime_state() == GenerativeRuntimeState::Observed,
          "Observed is never downgraded within a process");
    return true;
}

bool test_subq_provider_entry() {
    const auto registry = build_default_registry();
    const Capability* subq = find_cap(registry, "fleet.subq_provider");
    CHECK(subq != nullptr, "fleet.subq_provider is registered");
    CHECK(subq->entry_point == "cyber", "subq provider names the shipped cyber surface");
    CHECK(subq->state == CapState::NoData,
          "subq provider is never admitted without a live proof");
    CHECK(subq->nodata_reason == "provider-retired:subq",
          "subq provider fails closed as retired per ADR-0025");

    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "subq NODATA introduces no failure");
    CHECK(report.json.find("fleet.subq_provider") != std::string::npos,
          "subq provider appears in the report JSON");
    return true;
}

/* ------------------------------------------- new subsystem capabilities --- */

const char* const kNewSubsystemIds[] = {
    "memory.context_epoch",
    "cognitive.hnsw_index",
    "metrology.bottleneck_diagnosis",
    "control.hypothesis_tournament",
    "control.taste_profile",
    "kg.patch_engine",
    "kg.agent_history_ingest",
    "workspace.secret_scan",
    "workspace.index_dispatch",
    "cognitive.sdm_equal_byte_control",
    "cognitive.hopfield_equal_kv_control",
};

bool test_new_subsystem_entries_are_wired() {
    const CapabilityRegistry registry = build_default_registry();
    for (const char* id : kNewSubsystemIds) {
        const Capability* cap = find_cap(registry, id);
        CHECK(cap != nullptr, std::string("entry is registered: ") + id);
        CHECK(!cap->id.empty() && !cap->entry_point.empty() &&
                  !cap->production_binary.empty(),
              std::string("entry has a name and a plane: ") + id);
        CHECK(cap->probe != ProbeKind::Symbol,
              std::string("entry declares a real probe: ") + id);
        CHECK(cap->probe == ProbeKind::Behaviour,
              std::string("entry uses a behaviour probe: ") + id);
        CHECK(cap->state == CapState::NoData && !cap->nodata_reason.empty(),
              std::string("entry is honest NoData before its probe runs: ") + id);
    }

    /* The manifest is a pure function of the tree: same ids, same digest. */
    CHECK(build_default_registry().sha256_hex() == registry.sha256_hex(),
          "the capability manifest is deterministic");
    return true;
}

bool test_new_subsystem_probes_are_exercised() {
    const CapabilityRegistry registry = build_default_registry();
    /* No behaviour callback: run_self_check falls back to the built-in probe,
     * which constructs and exercises each real subsystem. */
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "real built-in probes introduce no failure");
    for (const char* id : kNewSubsystemIds) {
        const std::string segment = cap_json_segment(report.json, id);
        CHECK(!segment.empty(), std::string("entry appears in the report: ") + id);
        /* The effective state is Exercised only when the real probe proved it;
         * a NoData entry is never promoted without evidence. */
        CHECK(segment.find("\"state\":\"Exercised\"") != std::string::npos,
              std::string("entry is exercised by its real probe: ") + id);
    }
    return true;
}

/* -------------------------------------------------- probe non-vacuity --- */

/* The complete shipped census. Pinned on purpose: a silently dropped or
 * renamed capability must fail here, and the count matches `cyber self-check`. */
const char* const kExpectedCapabilityIds[] = {
    "storage.wal", "storage.pcsr", "control.fsm", "control.governor",
    "control.leases", "metrology.tost", "hardware.detect", "resources.governor",
    "statistics.primitives", "control.conversation", "self.model",
    "kg.rdf_projection", "sandbox.landlock", "fortress.engines", "cognitive.gnn",
    "cognitive.substrate12d", "memory.context_epoch", "cognitive.hnsw_index",
    "metrology.bottleneck_diagnosis", "control.hypothesis_tournament",
    "control.taste_profile", "kg.patch_engine", "kg.agent_history_ingest",
    "workspace.secret_scan", "workspace.index_dispatch",
    "cognitive.sdm_equal_byte_control", "cognitive.hopfield_equal_kv_control",
    "surface.self_check", "surface.mcp_server", "upgrade.self",
    "cognitive.generative_discovery", "kg.transfer_ledger",
    "fleet.subq_provider",
    "belief.state", "repair.clause_mask", "verify.energy_vector",
    "control.bridge_elicitation", "experiment.receipt_validator",
    "control.homeostatic_governor", "kg.workspace_sheaf",
    "cognitive.sheaf_efe_forager", "frontier.planner_nb_tropical",
    "frontier.tempering_sampler",
    "bridge.procrustes_avx2", "bridge.gw_ot_align",
    "bridge.writeback_firewall", "bridge.tier_a_libllama",
    "bridge.metrology_judge", "cognitive.knowledge_mobilizer",
    "cognitive.dual_mode_chat", "frontier.dm_vne",
    "frontier.sb_qubo", "frontier.lorentz_index",
    "reason.causal_engine", "physics.syntergic_ghrr",
    "control.recursive_engine",
    "frontier.superposition", "frontier.mi_coupling",
    "control.adaptive_intelligence_tuner", "control.quiet_hours_dev_mode",
    "frontier.tensor_train_mps", "frontier.mps_kv_seam",
    "geometry.dimensionality",
    "ctl.autonomous_pipeline.run_cycle",
};

bool test_default_registry_census() {
    const CapabilityRegistry registry = build_default_registry();
    constexpr size_t expected = sizeof(kExpectedCapabilityIds) /
                                sizeof(kExpectedCapabilityIds[0]);
    CHECK(registry.all().size() == expected,
          "the shipped registry has exactly the pinned capability count");
    std::set<std::string> got;
    for (const auto& cap : registry.all()) got.insert(cap.id);
    for (const char* id : kExpectedCapabilityIds) {
        CHECK(got.count(id) == 1, std::string("expected capability present: ") + id);
    }
    return true;
}

/* Every in-process Behaviour probe must actually prove its subsystem. This is
 * the non-vacuity sweep: a probe that returned true unconditionally would still
 * pass here, which is exactly why the hostile control exists (see the lane
 * report); what this pins is that no probe is silently skipped or dead. */
bool test_every_builtin_behaviour_probe_proves_its_subsystem() {
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "the built-in probes introduce no failure");
    size_t in_process = 0;
    for (const auto& cap : registry.all()) {
        if (cap.probe != ProbeKind::Behaviour) continue;
        if (cap.id == "surface.mcp_server") continue; /* needs the shipped stdio server */
        ++in_process;
        const std::string segment = cap_json_segment(report.json, cap.id);
        CHECK(!segment.empty(), std::string("behaviour entry appears: ") + cap.id);
        CHECK(segment.find("\"state\":\"Exercised\"") != std::string::npos,
              std::string("behaviour probe proved the subsystem: ") + cap.id);
        CHECK(segment.find("\"probe_kind\":\"Behaviour\"") != std::string::npos,
              std::string("behaviour entry reports its probe kind: ") + cap.id);
    }
    CHECK(in_process == 27, "27 in-process Behaviour probes are exercised");
    return true;
}

/* A manifest entry alone never promotes: with a failing behaviour callback no
 * Behaviour capability may be admissible. */
bool test_behaviour_manifest_never_promotes_without_probe() {
    /* Isolate the manifest rule from the in-library MCP session probe. */
    const EnvGuard mcp_cut_wire("CYBER_PROBE_MCP_MODE", "no-server");
    SelfCheckProbes probes;
    probes.entry_point_live = [](const std::string&) { return true; };
    probes.behaviour        = [](const std::string&) { return false; };
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport report = run_self_check(registry, probes);
    CHECK(report.ok, "an unproven behaviour entry is not a failure");
    for (const auto& cap : registry.all()) {
        if (cap.probe != ProbeKind::Behaviour) continue;
        const std::string segment = cap_json_segment(report.json, cap.id);
        CHECK(segment.find("\"state\":\"Exercised\"") == std::string::npos,
              std::string("no manifest promotion without a probe: ") + cap.id);
    }
    return true;
}

/* The report fields and the report JSON are the same answer: counts derived
 * from the JSON must equal the struct fields (no drift between views). */
bool test_report_counts_match_json() {
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok && report.exit_code == 0, "a clean run is ok and exits 0");

    auto count = [&report](const std::string& needle) {
        size_t n = 0;
        for (size_t pos = report.json.find(needle); pos != std::string::npos;
             pos = report.json.find(needle, pos + needle.size())) {
            ++n;
        }
        return n;
    };
    CHECK(count("\"id\":\"") == report.total, "JSON carries one object per capability");
    CHECK(count("\"state\":\"NoData\"") == report.nodata,
          "JSON NoData states equal the NODATA count");
    CHECK(count("\"state\":\"Exercised\"") + count("\"state\":\"Observed\"") ==
              report.admissible,
          "JSON admissible states equal the admissible count");
    CHECK(report.json.find("\"admissible\":" + std::to_string(report.admissible)) !=
              std::string::npos,
          "JSON admissible field matches");
    CHECK(report.json.find("\"nodata\":" + std::to_string(report.nodata)) !=
              std::string::npos,
          "JSON nodata field matches");
    CHECK(report.json.find("\"total\":" + std::to_string(report.total)) !=
              std::string::npos,
          "JSON total field matches");
    CHECK(report.json.find("\"exit_code\":0") != std::string::npos,
          "JSON exit_code matches the ok run");
    return true;
}

/* Honest NoData: the unwired provider and a missing MCP server stay NoData
 * (never a fake Exercised), a CallPath receipt cannot promote the Behaviour
 * RDF probe, and the provider entry is environment-sensitive rather than
 * hardcoded. */
bool test_unwired_entries_are_honest_nodata() {
    const char* prior = std::getenv("SUBQ_API_KEY");
    const bool  had   = prior != nullptr;
    const std::string saved = had ? prior : "";
    (void)::unsetenv("SUBQ_API_KEY");

    bool ok = true;
    {
        /* The MCP surface is held at its cut-wire so this test isolates the
         * callback/manifest semantics it is about. */
        const EnvGuard mcp_cut_wire("CYBER_PROBE_MCP_MODE", "no-server");
        const CapabilityRegistry registry = build_default_registry();
        const Capability* subq = find_cap(registry, "fleet.subq_provider");
        const Capability* rdf  = find_cap(registry, "kg.rdf_projection");
        ok = ok && subq != nullptr && subq->state == CapState::NoData &&
             subq->nodata_reason == "provider-retired:subq";
        ok = ok && rdf != nullptr && rdf->state == CapState::NoData &&
             rdf->probe == ProbeKind::Behaviour;

        SelfCheckProbes probes;
        probes.entry_point_live = [](const std::string&) { return true; };
        /* A CallPath receipt must not promote a Behaviour capability. */
        probes.call_path_evidence = [](const std::string& id) {
            return id == "kg.rdf_projection" ? test_receipt("rdf-call-path")
                                             : std::string{};
        };
        probes.behaviour = [](const std::string&) { return false; };
        const SelfCheckReport report = run_self_check(registry, probes);
        ok = ok && report.ok;
        const std::string subq_seg = cap_json_segment(report.json, "fleet.subq_provider");
        const std::string rdf_seg  = cap_json_segment(report.json, "kg.rdf_projection");
        const std::string mcp_seg  = cap_json_segment(report.json, "surface.mcp_server");
        ok = ok && subq_seg.find("\"state\":\"NoData\"") != std::string::npos;
        ok = ok && rdf_seg.find("\"state\":\"NoData\"") != std::string::npos;
        ok = ok && mcp_seg.find("\"state\":\"NoData\"") != std::string::npos;
        CHECK(ok, "unwired entries are NoData with typed reasons, not failures");
    }

    /* A present key must NEVER resurrect the retired SubQ provider. */
    (void)::setenv("SUBQ_API_KEY", "probe-key-never-used", 1);
    {
        const CapabilityRegistry with_key = build_default_registry();
        const Capability* subq = find_cap(with_key, "fleet.subq_provider");
        CHECK(subq != nullptr, "subq provider is registered with a key present");
        CHECK(subq->state == CapState::NoData,
              "a key alone never admits the retired provider");
        CHECK(subq->nodata_reason == "provider-retired:subq",
              "retired SubQ stays fail-closed even when SUBQ_API_KEY is set");
    }
    if (had) {
        (void)::setenv("SUBQ_API_KEY", saved.c_str(), 1);
    } else {
        (void)::unsetenv("SUBQ_API_KEY");
    }
    return true;
}

/* surface.mcp_server is Behaviour over the shipped stdio server: absent or
 * non-executing evidence keeps it NoData; only a probe that really executed
 * the tool may promote it. */
bool test_mcp_surface_requires_driven_session() {
    const CapabilityRegistry registry = build_default_registry();
    const Capability* mcp = find_cap(registry, "surface.mcp_server");
    CHECK(mcp != nullptr, "surface.mcp_server is registered");
    CHECK(mcp->state == CapState::NoData, "the manifest never pre-admits the MCP surface");
    CHECK(mcp->probe == ProbeKind::Behaviour, "the MCP surface needs a Behaviour probe");

    {
        const EnvGuard live("CYBER_PROBE_MCP_MODE", "real");
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        const std::string segment = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(segment.find("\"state\":\"Exercised\"") != std::string::npos,
              "a probe that executed the tool promotes the surface");
    }
    {
        const EnvGuard mcp_cut_wire("CYBER_PROBE_MCP_MODE", "no-server");
        SelfCheckProbes probes;
        probes.mcp_tool_executes = [](const std::string&) { return false; };
        const SelfCheckReport report = run_self_check(registry, probes);
        CHECK(report.ok, "an undriven MCP session is not a failure");
        const std::string segment = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(segment.find("\"state\":\"NoData\"") != std::string::npos,
              "a missing/non-executing server is NoData, never a fake Exercised");
    }
    return true;
}

bool test_self_model_entry_is_honest() {
    const CapabilityRegistry registry = build_default_registry();
    const Capability* self = find_cap(registry, "self.model");
    CHECK(self != nullptr, "self.model is registered");
    CHECK(self->entry_point == "cyber",
          "self.model names the shipped cyber entry point");
    CHECK(self->state == CapState::NoData,
          "self.model starts NoData until its probe is proved in-process");
    CHECK(self->probe == ProbeKind::Behaviour,
          "self.model declares a real behaviour probe, never a symbol");
    CHECK(self->nodata_reason == "behaviour-probe-not-run-in-this-process",
          "self.model carries the typed probe reason");

    /* A live entry point is not evidence: the manifest stays NoData and the
     * real in-process probe is what proves the entry, never a failure. */
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    CHECK(report.ok, "self.model evidence introduces no failure");
    const std::string segment = cap_json_segment(report.json, "self.model");
    CHECK(!segment.empty(), "self.model appears in the report JSON");
    CHECK(segment.find("\"probe_kind\":\"Behaviour\"") != std::string::npos,
          "self.model reports its Behaviour probe kind");
    CHECK(segment.find("\"state\":\"Exercised\"") != std::string::npos,
          "self.model is Exercised once its real probe runs");
    CHECK(segment.find("\"state\":\"Reachable\"") == std::string::npos,
          "self.model is never Reachable from a symbol");
    return true;
}

bool test_broken_probe_stays_nodata() {
    CapabilityRegistry registry;
    const std::string reason = "NODATA:probe:no-observable-result";
    registry.add(make_cap("probe.broken", "cyber", CapState::NoData,
                          ProbeKind::Behaviour, reason));

    SelfCheckProbes probes;
    probes.behaviour = [](const std::string&) { return false; };

    const SelfCheckReport report = run_self_check(registry, probes);
    CHECK(report.ok, "a broken probe is not a crash and not a failure");
    CHECK(report.nodata == 1, "a broken probe stays NoData");
    CHECK(report.admissible == 0, "a broken probe proves nothing");

    const std::string segment = cap_json_segment(report.json, "probe.broken");
    CHECK(segment.find("\"state\":\"NoData\"") != std::string::npos,
          "the report keeps the typed NoData state");
    const Capability* cap = find_cap(registry, "probe.broken");
    CHECK(cap != nullptr && cap->nodata_reason == reason,
          "the typed NoData reason is preserved");
    return true;
}

bool test_throwing_probe_is_caught() {
    SelfCheckProbes probes;
    probes.behaviour = [](const std::string&) -> bool {
        throw std::runtime_error("probe exploded");
    };

    CapabilityRegistry honest;
    honest.add(make_cap("probe.throws", "cyber", CapState::NoData,
                        ProbeKind::Behaviour, "NODATA:probe:threw"));
    const SelfCheckReport report = run_self_check(honest, probes);
    CHECK(report.ok, "a throwing probe is caught, not a crash");
    CHECK(report.nodata == 1, "a throwing probe is reported as NoData");
    CHECK(report.admissible == 0, "a throwing probe proves nothing");

    /* The exception must not be mistaken for evidence of a claim. */
    CapabilityRegistry claiming;
    claiming.add(make_cap("probe.claim", "cyber", CapState::Exercised,
                          ProbeKind::Behaviour));
    const SelfCheckReport claimed = run_self_check(claiming, probes);
    CHECK(!claimed.ok, "a throwing probe cannot satisfy an Exercised claim");
    CHECK(claimed.failures.size() == 1, "the unproven claim is a failure");
    return true;
}

/* ----------------------------------------------------- receipt cut-wires --- */

/* A bool is not evidence: Behaviour/CallPath/Canary passes without a receipt
 * are downgraded to NoData:no-evidence-receipt; only a well-formed 64-hex
 * receipt over the observed post-state promotes. */
bool test_probe_pass_without_receipt_is_nodata() {
    CapabilityRegistry reg;
    reg.add(make_cap("probe.receipt", "cyber", CapState::NoData, ProbeKind::Behaviour,
                     "NODATA:probe:no-observable-result"));

    SelfCheckProbes vacuous;
    vacuous.behaviour = [](const std::string&) { return true; };
    const SelfCheckReport no_receipt = run_self_check(reg, vacuous);
    CHECK(no_receipt.ok, "a receipt-less pass is not a failure");
    CHECK(no_receipt.nodata == 1, "a receipt-less pass stays NoData");
    CHECK(no_receipt.admissible == 0, "a bool is not evidence");
    const std::string vacuous_seg = cap_json_segment(no_receipt.json, "probe.receipt");
    CHECK(vacuous_seg.find("\"state\":\"NoData\"") != std::string::npos,
          "the vacuous probe is downgraded to NoData");
    CHECK(vacuous_seg.find("NODATA:no-evidence-receipt") != std::string::npos,
          "the downgrade is typed as no-evidence-receipt");

    SelfCheckProbes receipted;
    receipted.behaviour_evidence = [](const std::string& id) { return test_receipt(id); };
    const SelfCheckReport proved = run_self_check(reg, receipted);
    CHECK(proved.admissible == 1, "a receipted behaviour probe is admissible");
    CHECK(cap_json_segment(proved.json, "probe.receipt")
              .find("\"receipt\":\"" + test_receipt("probe.receipt")) != std::string::npos,
          "the observed receipt is reported");

    const std::string malformed[] = {std::string{}, std::string(63, 'a'),
                                     std::string(65, 'a'), "g" + std::string(63, 'a')};
    for (const std::string& bad : malformed) {
        SelfCheckProbes broken;
        broken.behaviour_evidence = [bad](const std::string&) { return bad; };
        const SelfCheckReport report = run_self_check(reg, broken);
        CHECK(report.admissible == 0 && report.nodata == 1,
              "a malformed receipt never promotes");
    }
    return true;
}

/* The MCP surface is Behaviour over a driven stdio session: a bool pass with
 * no exchange receipt must not promote it, a receipt over the exchange must. */
bool test_mcp_surface_requires_exchange_receipt() {
    /* A synthetic MCP surface id with no built-in session probe isolates the
     * receipt rule: the callback is the only evidence source, so neither a
     * real server nor a cut-wire can mask what is being tested. */
    CapabilityRegistry registry;
    registry.add(make_cap("mcp.exchange_probe", "cyber-mcp", CapState::NoData,
                          ProbeKind::Behaviour,
                          "mcp-session-not-driven-in-this-process"));

    SelfCheckProbes bool_only;
    bool_only.mcp_tool_executes = [](const std::string&) { return true; };
    const SelfCheckReport vacuous = run_self_check(registry, bool_only);
    CHECK(vacuous.ok, "a bool MCP pass introduces no failure");
    const std::string vacuous_seg = cap_json_segment(vacuous.json, "mcp.exchange_probe");
    CHECK(vacuous_seg.find("\"state\":\"NoData\"") != std::string::npos,
          "an MCP bool pass without an exchange receipt is NoData");
    CHECK(vacuous_seg.find("NODATA:no-evidence-receipt") != std::string::npos,
          "the missing exchange receipt is typed");

    SelfCheckProbes receipted;
    receipted.mcp_tool_evidence = [](const std::string& tool) {
        return test_receipt("exchange:" + tool);
    };
    const SelfCheckReport proved = run_self_check(registry, receipted);
    CHECK(cap_json_segment(proved.json, "mcp.exchange_probe")
              .find("\"state\":\"Exercised\"") != std::string::npos,
          "a receipt over the captured exchange promotes the MCP surface");
    return true;
}

/* surface.mcp_server is proved by a real stdio exchange (initialize +
 * tools/list + tools/call) and its receipt is exactly the SHA-256 of the
 * captured responses. A missing or broken invocation is typed NoData, and a
 * surface callback cannot re-add evidence a cut-wire removed. */
bool test_mcp_server_probe_is_honest() {
    const CapabilityRegistry registry = build_default_registry();
    const std::string server = resolve_mcp_binary();

    /* (1) Healthy: drive the shipped server, keep the exchange, and re-hash it
     * independently. The receipt must equal the digest of those bytes. */
    const std::string scratch =
        std::string("/tmp/opencode/cap_mcp_receipt_") + std::to_string(::getpid());
    {
        std::error_code ec;
        std::filesystem::remove_all(scratch, ec);
    }
    {
        const EnvGuard live("CYBER_PROBE_MCP_MODE", "real");
        const EnvGuard keep("CYBER_PROBE_MCP_SCRATCH", scratch);
        const SelfCheckReport report = run_self_check(registry, SelfCheckProbes{});
        CHECK(report.ok, "the MCP session probe introduces no failure");
        const std::string seg = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(seg.find("\"probe_kind\":\"Behaviour\"") != std::string::npos,
              "the MCP surface reports its Behaviour probe kind");
        if (server.empty()) {
            CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
                  "without the shipped server the surface is NoData");
            CHECK(seg.find("NODATA:mcp:server-missing") != std::string::npos,
                  "the absence names the missing server");
        } else {
            CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos,
                  "the driven stdio session proves the surface Exercised");
            const size_t key = seg.find("\"receipt\":\"");
            CHECK(key != std::string::npos, "the exchange reports a receipt");
            const size_t start = key + 11;
            const size_t end   = seg.find('"', start);
            const std::string receipt = seg.substr(start, end - start);
            CHECK(receipt.size() == 64, "the exchange receipt is 64-hex");

            std::ifstream in(scratch + "/responses.jsonl", std::ios::binary);
            CHECK(in.good(), "the captured exchange is kept for inspection");
            const std::string captured{std::istreambuf_iterator<char>(in),
                                       std::istreambuf_iterator<char>()};
            CHECK(!captured.empty(), "the captured exchange is non-empty");
            CHECK(captured.find("\"protocolVersion\"") != std::string::npos,
                  "the exchange carries the initialize response");
            CHECK(captured.find("\"harness_status\"") != std::string::npos,
                  "the exchange carries the tools/list advertisement");
            CHECK(cyber::core::sha256_hex(captured) == receipt,
                  "the receipt is the digest of the observed responses, not a constant");
        }
    }

    /* (2) A deliberately broken invocation is typed NoData. */
    {
        const EnvGuard mode("CYBER_PROBE_MCP_MODE", "no-server");
        const SelfCheckProbes probes = all_pass_probes();
        const SelfCheckReport report = run_self_check(registry, probes);
        CHECK(report.ok, "an absent server is not a failure");
        const std::string seg = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
              "the cut-wire keeps the MCP surface NoData");
        CHECK(seg.find("NODATA:mcp:server-missing") != std::string::npos,
              "the typed reason names the missing server");
        CHECK(seg.find("NODATA:no-evidence-receipt") == std::string::npos,
              "a generic reason never masks the precise one");
    }
    {
        const EnvGuard mode("CYBER_PROBE_MCP_MODE", "broken-server");
        const SelfCheckReport report = run_self_check(registry, SelfCheckProbes{});
        const std::string seg = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
              "a non-runnable invocation never promotes");
        CHECK(seg.find("NODATA:mcp:exit-") != std::string::npos,
              "the failed invocation reports its exit status");
    }
    {
        const EnvGuard mode("CYBER_PROBE_MCP_MODE", "garbage-server");
        const SelfCheckReport report = run_self_check(registry, SelfCheckProbes{});
        const std::string seg = cap_json_segment(report.json, "surface.mcp_server");
        CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
              "unparseable responses never promote");
        CHECK(seg.find("NODATA:mcp:malformed-response") != std::string::npos,
              "the malformed exchange is typed");
    }
    return true;
}

/* kg.rdf_projection is Behaviour over the real projection + SPARQL engine: the
 * KG fixture proves Exercised with a 64-hex receipt, while each cut-wire
 * (projection disabled, empty graph, mutated expected row) stays NoData. */
bool test_rdf_projection_probe_is_honest() {
    const CapabilityRegistry registry = build_default_registry();
    const Capability* rdf = find_cap(registry, "kg.rdf_projection");
    CHECK(rdf != nullptr, "kg.rdf_projection is registered");
    CHECK(rdf->probe == ProbeKind::Behaviour,
          "kg.rdf_projection declares a Behaviour probe");
    CHECK(rdf->state == CapState::NoData, "the manifest stays NoData until the probe runs");

    const SelfCheckReport exercised = run_self_check(registry, all_pass_probes());
    CHECK(exercised.ok, "the RDF probe introduces no failure");
    const std::string seg = cap_json_segment(exercised.json, "kg.rdf_projection");
    CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos,
          "the RDF fixture is Exercised");
    const size_t key = seg.find("\"receipt\":\"");
    CHECK(key != std::string::npos, "the RDF probe reports a receipt");
    const size_t start = key + 11;
    const size_t end = seg.find('"', start);
    const std::string receipt = seg.substr(start, end - start);
    CHECK(receipt.size() == 64, "the RDF receipt is 64 characters");
    for (const char c : receipt) {
        CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'),
              "the RDF receipt is lowercase hex");
    }

    for (const char* mode : {"disabled", "empty", "wrong-observable"}) {
        const EnvGuard guard("CYBER_PROBE_RDF_MODE", mode);
        const SelfCheckReport report = run_self_check(registry, all_pass_probes());
        CHECK(report.ok, std::string("a cut-wire is not a failure: ") + mode);
        const std::string cut = cap_json_segment(report.json, "kg.rdf_projection");
        CHECK(cut.find("\"state\":\"NoData\"") != std::string::npos,
              std::string("the cut-wire never promotes: ") + mode);
        CHECK(cut.find("\"receipt\":\"NODATA:") != std::string::npos,
              std::string("the cut-wire reports no hex receipt: ") + mode);
    }
    return true;
}

/* Agent-history ingest: the probe runs the shipped pipeline over a synthetic
 * agent DB and observes the ledger row; with the source fixture absent it must
 * stay NoData with a typed reason, never Observed. */
bool test_agent_history_probe_is_honest() {
    const CapabilityRegistry registry = build_default_registry();
    const Capability* cap = find_cap(registry, "kg.agent_history_ingest");
    CHECK(cap != nullptr, "kg.agent_history_ingest is registered");
    CHECK(cap->probe == ProbeKind::Behaviour,
          "agent history declares a Behaviour probe");
    CHECK(cap->state == CapState::NoData && !cap->nodata_reason.empty(),
          "the manifest stays NoData until the probe runs");

    const SelfCheckReport exercised = run_self_check(registry, all_pass_probes());
    CHECK(exercised.ok, "the agent-history probe introduces no failure");
    const std::string seg = cap_json_segment(exercised.json, "kg.agent_history_ingest");
    CHECK(seg.find("\"state\":\"Exercised\"") != std::string::npos,
          "a synthetic agent DB is ingested and the ledger row observed");
    const size_t key = seg.find("\"receipt\":\"");
    CHECK(key != std::string::npos, "the agent-history probe reports a receipt");
    const size_t start = key + 11;
    const size_t end   = seg.find('"', start);
    const std::string receipt = seg.substr(start, end - start);
    CHECK(receipt.size() == 64, "the agent-history receipt is 64 characters");
    for (const char c : receipt) {
        CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'),
              "the agent-history receipt is lowercase hex");
    }

    {
        const EnvGuard guard("CYBER_PROBE_AGENT_HISTORY_MODE", "no-fixture");
        const SelfCheckReport absent = run_self_check(registry, all_pass_probes());
        CHECK(absent.ok, "a missing fixture is typed absence, not a failure");
        const std::string cut = cap_json_segment(absent.json, "kg.agent_history_ingest");
        CHECK(cut.find("\"state\":\"NoData\"") != std::string::npos,
              "without a source DB the entry never promotes");
        CHECK(cut.find("\"receipt\":\"NODATA:agent-history:no-opencode-db\"") !=
                  std::string::npos,
              "the absence names the missing source, not a generic reason");
    }
    return true;
}

/* CI forced-pass mutant: CYBER_PROBE_FORCE_PASS=<id> makes one probe pass with
 * no receipt. The self-check must report that capability NoData, for at least
 * three distinct probes (and for the MCP surface as well). */
bool test_forced_pass_mutant_reports_nodata() {
    const char* const mutants[] = {"storage.wal", "cognitive.hnsw_index", "self.model",
                                   "surface.mcp_server", "kg.rdf_projection"};
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport baseline = run_self_check(registry, all_pass_probes());
    for (const char* id : mutants) {
        CHECK(cap_json_segment(baseline.json, id).find("\"state\":\"Exercised\"") !=
                  std::string::npos,
              std::string("baseline proves the probe: ") + id);
        const EnvGuard guard("CYBER_PROBE_FORCE_PASS", id);
        const SelfCheckReport forced = run_self_check(registry, all_pass_probes());
        CHECK(forced.ok, std::string("a forced pass is not a failure: ") + id);
        CHECK(forced.nodata == baseline.nodata + 1,
              std::string("the forced probe leaves the admissible set: ") + id);
        const std::string seg = cap_json_segment(forced.json, id);
        CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
              std::string("the forced pass is reported NoData: ") + id);
        CHECK(seg.find("NODATA:no-evidence-receipt") != std::string::npos,
              std::string("the forced pass is typed no-evidence-receipt: ") + id);
    }
    return true;
}

/* Every in-process Behaviour probe hands back its own 64-hex receipt over the
 * post-state it observed; no two probes share one. */
bool test_builtin_probe_receipts_are_distinct() {
    const CapabilityRegistry registry = build_default_registry();
    const SelfCheckReport report = run_self_check(registry, all_pass_probes());
    std::set<std::string> receipts;
    size_t counted = 0;
    for (const auto& cap : registry.all()) {
        if (cap.probe != ProbeKind::Behaviour || cap.id == "surface.mcp_server") continue;
        const std::string seg = cap_json_segment(report.json, cap.id);
        const size_t key = seg.find("\"receipt\":\"");
        CHECK(key != std::string::npos, std::string("receipt present: ") + cap.id);
        const size_t start = key + 11;
        const size_t end = seg.find('"', start);
        const std::string receipt = seg.substr(start, end - start);
        CHECK(receipt.size() == 64, std::string("receipt is 64-hex: ") + cap.id);
        CHECK(receipts.insert(receipt).second,
              std::string("receipt is probe-distinct: ") + cap.id);
        ++counted;
    }
    CHECK(counted == 27, "every in-process Behaviour probe carries a receipt");
    return true;
}

/* ------------------------------------------- state-machine fixtures --- */

/* Counts occurrences of an exact JSON fragment. */
size_t json_count(const std::string& json, const std::string& needle) {
    size_t n = 0;
    for (size_t pos = json.find(needle); pos != std::string::npos;
         pos = json.find(needle, pos + needle.size())) {
        ++n;
    }
    return n;
}

/* The integer value of the FIRST "\"key\":N" in the report JSON (top-level
 * fields are emitted before the nested probe_summary), or -1 when absent. */
long long json_int(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return -1;
    const size_t start = pos + needle.size();
    size_t end = start;
    while (end < json.size() && json[end] >= '0' && json[end] <= '9') ++end;
    if (end == start) return -1;
    return std::stoll(json.substr(start, end - start));
}

/* (a) The state machine. NoData requires a typed reason; Observed requires a
 * canary with persisted (receipted) evidence; Exercised requires a 64-hex
 * post-state receipt (63-hex / non-hex refused with a typed error); Failed is
 * distinct from NoData and never admissible. */
bool test_state_machine_typed_reasons_and_receipts() {
    {
        CapabilityRegistry reg;
        reg.add(make_cap("sm.exercised", "cyber", CapState::Exercised,
                         ProbeKind::CallPath));
        reg.add(make_cap("sm.observed", "cyber", CapState::Observed,
                         ProbeKind::Canary));
        reg.add(make_cap("sm.nodata", "cyber", CapState::NoData, ProbeKind::Symbol,
                         "unwired"));
        reg.add(make_cap("sm.untyped", "cyber", CapState::NoData, ProbeKind::Symbol, ""));
        reg.add(make_cap("sm.failed", "cyber", CapState::Failed, ProbeKind::Symbol));

        SelfCheckProbes probes;
        probes.call_path_evidence = [](const std::string& id) {
            return test_receipt("cp:" + id);
        };
        probes.canary_evidence = [](const std::string& id) {
            return test_receipt("can:" + id);
        };

        const SelfCheckReport report = run_self_check(reg, probes);
        CHECK(!report.ok, "an untyped NoData and a Failed entry are failures");
        CHECK(report.failures.size() == 2,
              "exactly the untyped NoData and the Failed entry fail");
        CHECK(report.admissible == 2, "only Exercised and Observed are admissible");
        CHECK(report.nodata == 2,
              "typed NoData is counted; the untyped one is still absence");
        CHECK(report.exit_code == 2, "a failure exits 2");

        CHECK(cap_json_segment(report.json, "sm.exercised")
                  .find("\"state\":\"Exercised\"") != std::string::npos,
              "a 64-hex receipt proves Exercised");
        CHECK(cap_json_segment(report.json, "sm.observed")
                  .find("\"state\":\"Observed\"") != std::string::npos,
              "a canary receipt proves Observed");
        CHECK(cap_json_segment(report.json, "sm.nodata")
                  .find("\"state\":\"NoData\"") != std::string::npos,
              "typed NoData stays NoData");
        CHECK(cap_json_segment(report.json, "sm.untyped")
                  .find("NODATA:untyped-absence") != std::string::npos,
              "a reasonless NoData is typed as untyped-absence");
        const std::string failed = cap_json_segment(report.json, "sm.failed");
        CHECK(failed.find("\"state\":\"Failed\"") != std::string::npos,
              "Failed is its own reported state");
        CHECK(failed.find("RED:failed") != std::string::npos,
              "Failed carries a RED marker, not a NODATA one");
        CHECK(cap_state_name(CapState::Failed) == std::string("Failed"),
              "Failed names itself");
        CHECK(cap_state_name(CapState::Failed) != cap_state_name(CapState::NoData),
              "Failed is distinct from NoData");
    }

    /* Exercised requires a real 64-hex receipt; malformed receipts are typed. */
    {
        CapabilityRegistry reg;
        reg.add(make_cap("sm.good", "cyber", CapState::NoData, ProbeKind::Behaviour,
                         "probe"));
        reg.add(make_cap("sm.hex63", "cyber", CapState::NoData, ProbeKind::Behaviour,
                         "probe"));
        reg.add(make_cap("sm.nonhex", "cyber", CapState::NoData, ProbeKind::Behaviour,
                         "probe"));

        SelfCheckProbes probes;
        probes.behaviour_evidence = [](const std::string& id) {
            if (id == "sm.good") return test_receipt("good");
            if (id == "sm.hex63") return std::string(63, 'a');
            return "g" + std::string(63, 'a');
        };
        const SelfCheckReport report = run_self_check(reg, probes);
        CHECK(report.ok, "a refused receipt is absence, not a failure, for a NoData claim");
        CHECK(report.admissible == 1, "only the valid 64-hex receipt promotes");
        CHECK(report.nodata == 2, "the 63-hex and non-hex receipts never promote");
        const std::string hex63 = cap_json_segment(report.json, "sm.hex63");
        CHECK(hex63.find("NODATA:malformed-receipt:length-63") != std::string::npos,
              "a 63-hex receipt is refused by length");
        CHECK(hex63.find("\"state\":\"NoData\"") != std::string::npos,
              "a 63-hex receipt leaves the capability NoData");
        CHECK(cap_json_segment(report.json, "sm.nonhex")
                  .find("NODATA:malformed-receipt:non-hex") != std::string::npos,
              "a non-hex receipt is refused as non-hex");
    }

    /* Exercised / Observed from a bare bool (no receipt) are hard failures. */
    {
        CapabilityRegistry reg;
        reg.add(make_cap("sm.exercised-no-receipt", "cyber", CapState::Exercised,
                         ProbeKind::CallPath));
        SelfCheckProbes probes;
        probes.call_path = [](const std::string&) { return true; };
        const SelfCheckReport report = run_self_check(reg, probes);
        CHECK(!report.ok, "a bool call path cannot satisfy an Exercised claim");
        CHECK(report.admissible == 0, "a bool is not evidence");
    }
    {
        CapabilityRegistry reg;
        reg.add(make_cap("sm.observed-no-receipt", "cyber", CapState::Observed,
                         ProbeKind::Canary));
        SelfCheckProbes probes;
        probes.canary = [](const std::string&) { return true; };
        const SelfCheckReport report = run_self_check(reg, probes);
        CHECK(!report.ok, "Observed without persisted evidence is a failure");
        CHECK(report.admissible == 0, "a bool canary is not Observed");
        CHECK(cap_json_segment(report.json, "sm.observed-no-receipt")
                  .find("NODATA:no-evidence-receipt") != std::string::npos,
              "the missing canary receipt is typed");
    }
    return true;
}

/* (b) Admissible is exactly Exercised + Observed. */
bool test_admissible_is_exactly_exercised_plus_observed() {
    CapabilityRegistry reg;
    for (int i = 0; i < 26; ++i) {
        reg.add(make_cap("count.exercised." + std::to_string(i), "cyber",
                         CapState::Exercised, ProbeKind::CallPath));
    }
    for (int i = 0; i < 3; ++i) {
        reg.add(make_cap("count.observed." + std::to_string(i), "cyber",
                         CapState::Observed, ProbeKind::Canary));
    }
    reg.add(make_cap("count.nodata", "cyber", CapState::NoData, ProbeKind::Symbol,
                     "unwired"));

    SelfCheckProbes probes;
    probes.call_path_evidence = [](const std::string& id) {
        return test_receipt("cp:" + id);
    };
    probes.canary_evidence = [](const std::string& id) {
        return test_receipt("can:" + id);
    };

    const SelfCheckReport report = run_self_check(reg, probes);
    CHECK(report.ok, "26 Exercised + 3 Observed + 1 NoData has no failure");
    CHECK(report.total == 30, "30 capabilities in the fixture");
    CHECK(report.admissible == 29, "admissible = Exercised + Observed = 29");
    CHECK(report.nodata == 1, "NoData is excluded from admissible");
    CHECK(report.failures.empty(), "zero failures");
    CHECK(report.exit_code == 0, "a clean report exits 0");

    /* A Failed entry never increases admissible and is never counted as NoData. */
    reg.add(make_cap("count.failed", "cyber", CapState::Failed, ProbeKind::Symbol));
    const SelfCheckReport with_failed = run_self_check(reg, probes);
    CHECK(!with_failed.ok, "a Failed entry is a failure");
    CHECK(with_failed.admissible == 29, "Failed is never admissible");
    CHECK(with_failed.nodata == 1, "Failed is distinct from NoData");
    CHECK(with_failed.failures.size() == 1, "Failed is counted exactly once as a failure");
    return true;
}

/* (c) A probe that returns a constant without any state change is vacuous. */
bool test_vacuous_probe_is_detected() {
    int state = 0;
    const MutationProbeResult vacuous = run_mutation_probe(
        [] { return test_receipt("constant"); }, [&state] { ++state; });
    CHECK(!vacuous.proved, "a constant probe proves nothing");
    CHECK(vacuous.verdict == "RED:vacuous-probe", "it is RED:vacuous-probe");
    CHECK(vacuous.pre_digest == vacuous.post_digest, "pre/post digests are identical");
    CHECK(vacuous.receipt.empty(), "a vacuous probe emits no receipt");

    state = 0;
    const MutationProbeResult mutating = run_mutation_probe(
        [&state] { return test_receipt("state:" + std::to_string(state)); },
        [&state] { ++state; });
    CHECK(mutating.proved, "a real mutating probe passes");
    CHECK(mutating.verdict == "OK:mutated", "it reports OK:mutated");
    CHECK(mutating.pre_digest != mutating.post_digest, "pre/post digests differ");
    CHECK(mutating.receipt.size() == 64, "a mutating probe emits a 64-hex receipt");

    const MutationProbeResult null_state = run_mutation_probe({}, [&state] { ++state; });
    CHECK(!null_state.proved && null_state.verdict == "NODATA:no-probe-evidence",
          "a null state digest is typed absence");
    const MutationProbeResult null_mutation = run_mutation_probe(
        [&state] { return test_receipt(std::to_string(state)); }, {});
    CHECK(!null_mutation.proved && null_mutation.verdict == "NODATA:no-probe-evidence",
          "a null mutation is typed absence");
    const MutationProbeResult short_digest =
        run_mutation_probe([] { return std::string(63, 'a'); }, [] {});
    CHECK(!short_digest.proved &&
              short_digest.verdict.rfind("NODATA:malformed-receipt:length-63", 0) == 0,
          "a 63-hex state digest is refused with a typed error");
    return true;
}

/* (d) --json vs text parity: the SAME fixture yields identical counts. The
 * text rendering (src/surfaces/cyber_cli.cpp:2098-2108) prints report.ok,
 * report.total, report.admissible, report.nodata and derives the NoData ids
 * from report.json; --json prints report.json verbatim (:2095-2096). This test
 * proves the two views cannot disagree at the capability.cpp data level. */
bool test_json_text_parity_on_fixture() {
    CapabilityRegistry reg;
    for (int i = 0; i < 26; ++i) {
        reg.add(make_cap("parity.exercised." + std::to_string(i), "cyber",
                         CapState::Exercised, ProbeKind::CallPath));
    }
    for (int i = 0; i < 3; ++i) {
        reg.add(make_cap("parity.observed." + std::to_string(i), "cyber",
                         CapState::Observed, ProbeKind::Canary));
    }
    reg.add(make_cap("parity.nodata", "cyber", CapState::NoData, ProbeKind::Symbol,
                     "unwired"));

    SelfCheckProbes probes;
    probes.call_path_evidence = [](const std::string& id) {
        return test_receipt("cp:" + id);
    };
    probes.canary_evidence = [](const std::string& id) {
        return test_receipt("can:" + id);
    };
    const SelfCheckReport report = run_self_check(reg, probes);

    CHECK(json_int(report.json, "admissible") ==
              static_cast<long long>(report.admissible),
          "the text admissible field equals the --json field");
    CHECK(json_int(report.json, "nodata") == static_cast<long long>(report.nodata),
          "the text nodata field equals the --json field");
    CHECK(json_int(report.json, "exit_code") == report.exit_code,
          "the text exit code equals the --json field");
    CHECK(json_count(report.json, "\"id\":\"") == report.total,
          "the --json capability count equals the text total");
    CHECK(json_count(report.json, "\"state\":\"Exercised\"") == 26,
          "the --json Exercised count is 26");
    CHECK(json_count(report.json, "\"state\":\"Observed\"") == 3,
          "the --json Observed count is 3");
    CHECK(json_count(report.json, "\"state\":\"NoData\"") == 1,
          "the --json NoData count is 1");
    CHECK(report.json.find("\"failures\":[]") != std::string::npos,
          "the --json failures list is empty, matching the text view");
    /* The one NoData id the text view would print, resolved from the JSON. */
    CHECK(cap_json_segment(report.json, "parity.nodata")
              .find("\"state\":\"NoData\"") != std::string::npos,
          "the text view's NODATA line resolves to parity.nodata");
    return true;
}

/* (e) No hardcoded false: the MCP probe is a real callback or typed absence. */
bool test_null_probe_is_typed_nodata() {
    /* Cut the in-library session probe so "null callback" really is the only
     * evidence source this test reasons about. */
    const EnvGuard mcp_cut_wire("CYBER_PROBE_MCP_MODE", "no-server");
    static_assert(
        std::is_same_v<std::decay_t<decltype(SelfCheckProbes{}.mcp_tool_executes)>,
                       std::function<bool(const std::string&)>>,
        "mcp_tool_executes is a real callback, not a bool constant");

    SelfCheckProbes none;
    CHECK(!none.mcp_tool_executes,
          "mcp_tool_executes defaults to null, not a constant true/false");
    CHECK(!none.mcp_tool_evidence, "mcp_tool_evidence defaults to null");
    CHECK(!none.entry_point_live, "entry_point_live defaults to null");

    CapabilityRegistry reg;
    reg.add(make_cap("surface.mcp_server", "cyber-mcp", CapState::NoData,
                     ProbeKind::Behaviour, "mcp-session-not-driven-in-this-process"));
    reg.add(make_cap("probe.null", "cyber", CapState::NoData, ProbeKind::Behaviour,
                     "probe"));
    reg.add(make_cap("probe.entry-null", "cyber", CapState::NoData,
                     ProbeKind::EntryPoint, "entry"));

    const SelfCheckReport report = run_self_check(reg, none);
    CHECK(report.ok, "a null probe is honest NoData, not a failure");
    CHECK(report.admissible == 0, "a null probe never proves anything");
    CHECK(report.nodata == 3, "every null-probe entry stays NoData");
    for (const char* id : {"surface.mcp_server", "probe.null", "probe.entry-null"}) {
        const std::string seg = cap_json_segment(report.json, id);
        CHECK(seg.find("\"state\":\"NoData\"") != std::string::npos,
              std::string("a null probe stays NoData: ") + id);
        CHECK(seg.find("\"receipt\":\"NODATA:") != std::string::npos,
              std::string("the absence is typed: ") + id);
        CHECK(seg.find("\"state\":\"Exercised\"") == std::string::npos,
              std::string("a null probe never invents Exercised: ") + id);
    }
    /* A capability with no built-in probe names that exact absence instead of
     * collapsing it to a generic no-probe-evidence. */
    CHECK(cap_json_segment(report.json, "probe.null")
              .find("NODATA:no-builtin-probe") != std::string::npos,
          "the built-in probe absence is typed");

    /* A callback that returns false is also NoData, never a silent true. */
    SelfCheckProbes denies;
    denies.mcp_tool_executes = [](const std::string&) { return false; };
    const SelfCheckReport denied = run_self_check(reg, denies);
    CHECK(cap_json_segment(denied.json, "surface.mcp_server")
              .find("\"state\":\"NoData\"") != std::string::npos,
          "a false MCP probe stays NoData");

    /* Only a receipted exchange promotes the surface. The cut-wire is lifted
     * for this block (it may only remove evidence) and a synthetic MCP id with
     * no built-in probe keeps the promotion attributable to the callback
     * receipt rather than to the shipped server. */
    const EnvGuard real_mode("CYBER_PROBE_MCP_MODE", "real");
    SelfCheckProbes proves;
    proves.mcp_tool_evidence = [](const std::string& tool) {
        return test_receipt("exchange:" + tool);
    };
    CapabilityRegistry exchange_reg;
    exchange_reg.add(make_cap("mcp.exchange_probe", "cyber-mcp", CapState::NoData,
                              ProbeKind::Behaviour,
                              "mcp-session-not-driven-in-this-process"));
    const SelfCheckReport proved = run_self_check(exchange_reg, proves);
    CHECK(cap_json_segment(proved.json, "mcp.exchange_probe")
              .find("\"state\":\"Exercised\"") != std::string::npos,
          "a receipted exchange is the only promotion");
    return true;
}

/* (f) Plan 32-39 / Wave 4 canaries stay honest NoData in a fresh process and
 * promote only after run_frontier_canaries() executes real checks. */
bool test_frontier_canaries_promote_only_after_run() {
    static constexpr const char* kCpuCanaryIds[] = {
        "belief.state", "repair.clause_mask", "verify.energy_vector",
        "control.bridge_elicitation", "experiment.receipt_validator",
        "control.homeostatic_governor", "kg.workspace_sheaf",
        "cognitive.sheaf_efe_forager", "frontier.planner_nb_tropical",
        "frontier.tempering_sampler", "bridge.procrustes_avx2",
        "bridge.gw_ot_align", "bridge.writeback_firewall",
        "bridge.metrology_judge", "cognitive.knowledge_mobilizer",
        "cognitive.dual_mode_chat", "frontier.dm_vne",
        "frontier.sb_qubo", "frontier.lorentz_index",
        "reason.causal_engine", "physics.syntergic_ghrr",
        "control.recursive_engine",
        "frontier.superposition", "frontier.mi_coupling",
        "control.adaptive_intelligence_tuner", "control.quiet_hours_dev_mode",
        "frontier.tensor_train_mps",
        "geometry.dimensionality",
    };
    constexpr const char* kTierAId = "bridge.tier_a_libllama";

    /* Unknown ID must be refused cleanly. */
    CHECK(!record_frontier_canary("nonexistent.frontier.cap", true, true),
          "unknown frontier canary id is refused");
    CHECK(!frontier_canary_promoted("nonexistent.frontier.cap"),
          "unknown frontier canary id is never promoted");

    const CapabilityRegistry before_reg = build_default_registry();
    for (const char* id : kCpuCanaryIds) {
        CHECK(!frontier_canary_promoted(id),
              std::string("canary starts unpromoted: ") + id);
        const Capability* cap = find_cap(before_reg, id);
        CHECK(cap != nullptr && cap->state == CapState::NoData &&
                  cap->probe == ProbeKind::Canary &&
                  cap->nodata_reason == "canary-not-run-in-this-process",
              std::string("canary starts honest NoData: ") + id);
    }
    CHECK(!frontier_canary_promoted(kTierAId),
          "bridge.tier_a_libllama starts unpromoted");
    const Capability* tier_a_before = find_cap(before_reg, kTierAId);
    CHECK(tier_a_before != nullptr && tier_a_before->state == CapState::NoData &&
              tier_a_before->probe == ProbeKind::Canary &&
              tier_a_before->nodata_reason == "NODATA:tier-a-probe-not-requested",
          "bridge.tier_a_libllama starts honest NoData with typed reason");

    const SelfCheckReport before = run_self_check(before_reg, all_pass_probes());
    CHECK(before.ok, "fresh frontier canaries introduce no failure");
    for (const char* id : kCpuCanaryIds) {
        CHECK(cap_json_segment(before.json, id).find("\"state\":\"NoData\"") !=
                  std::string::npos,
              std::string("fresh canary stays NoData in report: ") + id);
    }
    CHECK(cap_json_segment(before.json, kTierAId).find("\"state\":\"NoData\"") !=
              std::string::npos,
          "bridge.tier_a_libllama stays NoData in fresh report");

    const int promoted = run_frontier_canaries(false);
    CHECK(promoted == 28, "run_frontier_canaries(false) promotes exactly 28 CPU canaries");

    const CapabilityRegistry after_reg = build_default_registry();
    const SelfCheckReport after = run_self_check(after_reg, all_pass_probes());
    CHECK(after.ok, "promoted frontier canaries introduce no failure");
    CHECK(after.admissible == before.admissible + 28,
          "exactly 28 frontier canaries become admissible");
    CHECK(after.nodata == before.nodata - 28,
          "exactly 28 frontier canaries leave the NoData count");

    for (const char* id : kCpuCanaryIds) {
        CHECK(frontier_canary_promoted(id),
              std::string("canary promoted after run: ") + id);
        const Capability* cap = find_cap(after_reg, id);
        CHECK(cap != nullptr && cap->state == CapState::Observed,
              std::string("canary manifest reflects Observed: ") + id);
        const std::string seg = cap_json_segment(after.json, id);
        CHECK(seg.find("\"state\":\"Observed\"") != std::string::npos &&
                  seg.find("\"probe_kind\":\"Canary\"") != std::string::npos,
              std::string("canary report shows Observed Canary: ") + id);
        const size_t key = seg.find("\"receipt\":\"");
        CHECK(key != std::string::npos, std::string("canary has receipt: ") + id);
        const size_t start = key + 11;
        const size_t end   = seg.find('"', start);
        const std::string receipt = seg.substr(start, end - start);
        CHECK(receipt.size() == 64 && receipt.find("NODATA:") == std::string::npos,
              std::string("canary carries 64-hex SHA-256 receipt: ") + id);
    }

    /* bridge.tier_a_libllama must remain honest NoData without a real load+round-trip. */
    CHECK(!frontier_canary_promoted(kTierAId),
          "bridge.tier_a_libllama stays unpromoted when include_tier_a_libllama=false");
    const Capability* tier_a_after = find_cap(after_reg, kTierAId);
    CHECK(tier_a_after != nullptr && tier_a_after->state == CapState::NoData &&
              tier_a_after->nodata_reason == "NODATA:tier-a-probe-not-requested",
          "bridge.tier_a_libllama stays honest NoData");
    CHECK(cap_json_segment(after.json, kTierAId).find("\"state\":\"NoData\"") !=
              std::string::npos,
          "bridge.tier_a_libllama remains NoData in report JSON");

    /* A promoted canary slot without a stored receipt is still typed absence:
     * the state alone never makes the tier-A bridge admissible. */
    CHECK(record_frontier_canary(kTierAId, true, true),
          "the tier-A id is a known canary slot");
    {
        const CapabilityRegistry receiptless_reg = build_default_registry();
        const Capability* cap = find_cap(receiptless_reg, kTierAId);
        CHECK(cap != nullptr && cap->state == CapState::NoData,
              "a canary state without a receipt never promotes the manifest");
        CHECK(cap != nullptr && cap->nodata_reason == "runtime-evidence-without-receipt",
              "the manifest names the missing receipt");
        const SelfCheckReport report = run_self_check(receiptless_reg, all_pass_probes());
        CHECK(report.ok, "receipt-less tier-A evidence is not a failure");
        CHECK(cap_json_segment(report.json, kTierAId).find("NODATA:runtime-evidence") !=
                  std::string::npos,
              "the tier-A absence is typed as runtime-evidence");
    }
    return true;
}

/* --------------------------------------------------------------- driver --- */

struct Case {
    const char* name;
    bool (*fn)();
};

} // namespace

int main() {
    /* Each live MCP session is a TSan-instrumented cyber-mcp child (~60 s CPU
     * on this host) and most tests here are not about MCP: they only run the
     * full default registry. Under TSan the cut-wire is authoritative for
     * them; the MCP-specific tests below lift it to "real" and still drive the
     * shipped server, so no MCP assertion is removed. Native mode is
     * unchanged (the cut-wire is not set). */
    if (kThreadSanitized) (void)::setenv("CYBER_PROBE_MCP_MODE", "no-server", 1);
    const Case cases[] = {
        {"registry_json_sha_determinism", test_registry_json_sha_determinism},
        {"symbol_only_probe_never_promotes_an_exercised_claim",
         test_symbol_only_probe_never_promotes_an_exercised_claim},
        {"call_path_probe_promotes_only_after_path_runs",
         test_call_path_probe_promotes_only_after_path_runs},
        {"nodata_is_not_pass_and_not_failure", test_nodata_is_not_pass_and_not_failure},
        {"reachable_with_failing_entry_point_is_failure",
         test_reachable_with_failing_entry_point_is_failure},
        {"mcp_tool_status", test_mcp_tool_status},
        {"mcp_tools_list_and_client_state_probe",
         test_mcp_tools_list_and_client_state_probe},
        {"hardware_and_rdf_are_not_reachable_from_a_symbol",
         test_hardware_and_rdf_are_not_reachable_from_a_symbol},
        {"probe_kind_summary_counts", test_probe_kind_summary_counts},
        {"exit_code_policy", test_exit_code_policy},
        {"self_check_call_path_carries_manifest_receipt",
         test_self_check_call_path_carries_manifest_receipt},
        {"pipeline_is_nodata_without_wiring_proof",
         test_pipeline_is_nodata_without_wiring_proof},
        {"pipeline_promotes_only_when_runtime_canary_proves_it",
         test_pipeline_promotes_only_when_runtime_canary_proves_it},
        {"default_registry_is_honest", test_default_registry_is_honest},
        {"substrate_and_transfer_ledger_entries", test_substrate_and_transfer_ledger_entries},
        {"transfer_ledger_promotes_only_after_shipped_check",
         test_transfer_ledger_promotes_only_after_shipped_check},
        {"substrate12d_promotes_only_after_dispatch",
         test_substrate12d_promotes_only_after_dispatch},
        {"subq_provider_entry", test_subq_provider_entry},
        {"upgrade_promotes_only_after_receipt",
         test_upgrade_promotes_only_after_receipt},
        {"generative_discovery_promotes_only_after_loop",
         test_generative_discovery_promotes_only_after_loop},
        {"new_subsystem_entries_are_wired", test_new_subsystem_entries_are_wired},
        {"new_subsystem_probes_are_exercised", test_new_subsystem_probes_are_exercised},
        {"default_registry_census", test_default_registry_census},
        {"every_builtin_behaviour_probe_proves_its_subsystem",
         test_every_builtin_behaviour_probe_proves_its_subsystem},
        {"behaviour_manifest_never_promotes_without_probe",
         test_behaviour_manifest_never_promotes_without_probe},
        {"report_counts_match_json", test_report_counts_match_json},
        {"unwired_entries_are_honest_nodata", test_unwired_entries_are_honest_nodata},
        {"mcp_surface_requires_driven_session", test_mcp_surface_requires_driven_session},
        {"self_model_entry_is_honest", test_self_model_entry_is_honest},
        {"broken_probe_stays_nodata", test_broken_probe_stays_nodata},
        {"throwing_probe_is_caught", test_throwing_probe_is_caught},
        {"probe_pass_without_receipt_is_nodata",
         test_probe_pass_without_receipt_is_nodata},
        {"mcp_surface_requires_exchange_receipt",
         test_mcp_surface_requires_exchange_receipt},
        {"mcp_server_probe_is_honest", test_mcp_server_probe_is_honest},
        {"rdf_projection_probe_is_honest", test_rdf_projection_probe_is_honest},
        {"agent_history_probe_is_honest", test_agent_history_probe_is_honest},
        {"forced_pass_mutant_reports_nodata", test_forced_pass_mutant_reports_nodata},
        {"builtin_probe_receipts_are_distinct",
         test_builtin_probe_receipts_are_distinct},
        {"state_machine_typed_reasons_and_receipts",
         test_state_machine_typed_reasons_and_receipts},
        {"admissible_is_exactly_exercised_plus_observed",
         test_admissible_is_exactly_exercised_plus_observed},
        {"vacuous_probe_is_detected", test_vacuous_probe_is_detected},
        {"json_text_parity_on_fixture", test_json_text_parity_on_fixture},
        {"null_probe_is_typed_nodata", test_null_probe_is_typed_nodata},
        {"frontier_canaries_promote_only_after_run",
         test_frontier_canaries_promote_only_after_run},
    };

    for (const auto& c : cases) {
        const bool ok = c.fn();
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << c.name << "\n";
        if (ok) ++g_passed;
    }
    std::cout << "test_capability: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
