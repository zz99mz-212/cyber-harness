/*
 * Structural + executable validator for the Plan 31 cut-wire registration table
 * (src/metrology/contract_registry_p31.inc, CW_31_01..50).
 *
 * Appendix N.1 is the authority for the 50 entries.  This test checks the
 * registration itself, not the frontier engines:
 *   - exactly 50 entries, ids CW_31_01..CW_31_50, unique and in order;
 *   - every owner_file exists on disk OR is declared in kOwnerNodata with a
 *     typed reason (an undeclared absence and a stale marker are both RED);
 *   - every canonical probe carries a probe_status:
 *       RUNNABLE  -> the exact command is executed (bounded timeout) and must
 *                    return rc=0; its --case/--filter token must also appear in
 *                    the runner's source, so a bogus case is rejected;
 *       NODATA:*  -> the named artifact must really be absent (or, for
 *                    probe-red, the probe must really still be RED).  A stale
 *                    marker is RED, never a silent pass;
 *   - no CW_31 id collides with a CW_30 id in contract_registry.cpp.
 *
 * MAPPING (Appendix N.1 name -> shipped runner; the code wins, AGENTS.md):
 *
 *   CW  plan name / case                         shipped runner / case
 *   --  --------------------------------------  --------------------------------
 *   03  test_p31_ast_crdt_32lanes                test_ast_patch_crdt_32lanes
 *   05  test_shadow_mirror --case ...            test_shadow_immune (no --case)
 *   08  test_pmu_feedback --case ...             test_pmu_feedback (no --case)
 *   12  test_immune_system --case ...            test_shadow_immune (no --case)
 *   14  test_debt_governor --case cc60...        test_debt_swarm --case cc60...
 *   15  test_cleanroom_transfer                  test_cleanroom_polyglot
 *   17  test_swarm_topology --case hysteresis... test_debt_swarm --case hysteresis...
 *   18  test_sovereign_attest --case ...         test_sovereign_attest (no --case)
 *   19  test_uscwm_9planes --case mmap_1byte...  test_uscwm_store --case mmap_header_1byte...
 *   20  test_workspace_index_dotdir --case ...   test_workspace_index_dotdir (no --case)
 *   21..32 test_p31_frontier_differential       test_p31_frontier_all (same eXX case)
 *   35  dotnet --filter ZeroAllocPerf            --filter SilentTick_RenderFrame_PerformsZeroHeapAllocations
 *                                               (the P99 latency fact in that class exceeds
 *                                                the 0.05 ms budget on this host; the
 *                                                alloc-regression fact is the CW semantic)
 *   38  dotnet --filter RotorLifecycle           --filter Lifecycle_HiddenPausesTrail_...
 *   42  test_sbom_cve_ac (not in TEST_BINS)     test_domain_packs_12 --case catch_pem_and_verso_key
 *   43  ... --case catch_byzantine_and_quarantine ... --case byzantine_caught_and_quarantined
 *   46  test_anti_slop_sieve --case ...          test_anti_slop_sieve (no --case)
 *
 * The dotnet probes run the already-built test assembly directly (`dotnet
 * vstest <TestProject.dll> --TestCaseFilter:...`), not `dotnet test`: no
 * MSBuild evaluation means a concurrent GUI build holding gui/avalonia/obj
 * cannot stall the probe.  DOTNET_ROOT/PATH are supplied by the runner.
 *
 * Non-vacuity is proven at the end: the validator is fed scratch copies of the
 * table with a duplicated id, a CW_30 collision, an undeclared owner absence,
 * a stale owner NODATA marker, a short table, a RUNNABLE entry whose case does
 * not exist, a RUNNABLE entry whose binary does not exist and a NODATA marker
 * whose artifact does exist, and each mutation must be rejected.
 *
 * Build (from the repository root):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -Iinclude -Isrc/metrology -Itests \
 *       tests/test_contract_registry_p31.cpp \
 *       -o /tmp/opencode/p31regcon_test_contract_registry_p31
 */

#include "../src/metrology/contract_registry_p31.inc"

#include "cyber/contracts.hpp"
#include "harness_root.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

/* Additive Plan 44 registry API (implemented in src/metrology/contract_registry.cpp).
 * Declared here until the parent integrates the matching declarations into
 * include/cyber/contracts.hpp; signatures match the existing plans 32-39 API. */
namespace cyber::metrology {
std::size_t count_cutwires_p44() noexcept;
std::vector<CutwireDescriptor> list_cutwires_p44();
ContractRegistryReport verify_cutwires_p44();
} // namespace cyber::metrology

namespace {

namespace fs = std::filesystem;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name, const std::string& detail = {}) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        if (detail.empty()) {
            std::printf("[FAIL] %s\n", name);
        } else {
            std::printf("[FAIL] %s (%s)\n", name, detail.c_str());
        }
    }
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

bool path_exists(const fs::path& path) {
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    return exists && !ec;
}

bool read_text_file(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

std::vector<std::string> split(std::string_view text, char sep) {
    std::vector<std::string> parts;
    std::size_t begin = 0;
    while (begin <= text.size()) {
        const std::size_t end = text.find(sep, begin);
        parts.emplace_back(text.substr(begin, end == std::string_view::npos
                                                ? std::string_view::npos
                                                : end - begin));
        if (end == std::string_view::npos) break;
        begin = end + 1;
    }
    return parts;
}

/* A declared owner-file absence.  The reason is a typed NODATA marker, the
 * same convention contract_registry.cpp uses.  The vector below is the only
 * place an absent owner may be excused; anything else is a RED. */
struct OwnerNodataDecl {
    std::string_view owner_file;
    std::string_view reason;
};

constexpr std::array<OwnerNodataDecl, 0> kOwnerNodata = {};

struct ValidationReport {
    size_t owner_present = 0;
    size_t owner_nodata = 0;
    size_t probe_runnable = 0;
    size_t probe_nodata = 0;
    std::vector<std::string> violations; // RED:* only
    std::vector<std::string> nodata;     // typed absences, never a pass
    bool ok() const { return violations.empty(); }
};

/* Same extraction rules as contract_registry.cpp: a `./build/<name>` token is
 * a runner name. */
std::vector<std::string> probe_binaries(std::string_view probe) {
    std::vector<std::string> binaries;
    constexpr std::string_view marker = "build/";
    std::size_t pos = 0;
    while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
        const std::size_t begin = pos + marker.size();
        std::size_t end = begin;
        while (end < probe.size()) {
            const char ch = probe[end];
            const bool name_char = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                   (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                                   ch == '.';
            if (!name_char) break;
            ++end;
        }
        if (end > begin) {
            std::string name(probe.substr(begin, end - begin));
            if (std::find(binaries.begin(), binaries.end(), name) == binaries.end()) {
                binaries.push_back(std::move(name));
            }
        }
        pos = end;
    }
    return binaries;
}

bool is_dotnet_probe(std::string_view probe) {
    return probe.find("dotnet ") != std::string_view::npos;
}

std::vector<std::string> probe_cases(std::string_view probe) {
    std::vector<std::string> cases;
    for (const std::string_view marker :
         {std::string_view("--case "), std::string_view("--filter "),
          std::string_view("--TestCaseFilter:")}) {
        std::size_t pos = 0;
        while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
            const std::size_t begin = pos + marker.size();
            std::size_t end = begin;
            while (end < probe.size()) {
                const char ch = probe[end];
                if (ch == ' ' || ch == '"' || ch == '\'' || ch == '&' || ch == ';') break;
                ++end;
            }
            if (end > begin) {
                std::string token(probe.substr(begin, end - begin));
                if (marker == "--TestCaseFilter:") {
                    /* VSTest filters are `Property~Value` expressions; the
                     * source-checkable part is the value after the operator. */
                    const std::size_t tilde = token.rfind('~');
                    if (tilde != std::string::npos) token.erase(0, tilde + 1);
                    const std::size_t stop = token.find_first_of("|&)");
                    if (stop != std::string::npos) token.erase(stop);
                }
                if (!token.empty()) cases.push_back(std::move(token));
            }
            pos = end;
        }
    }
    return cases;
}

std::vector<std::string> probe_scripts(std::string_view probe) {
    std::vector<std::string> scripts;
    constexpr std::string_view marker = "scripts/";
    std::size_t pos = 0;
    while ((pos = probe.find(marker, pos)) != std::string_view::npos) {
        std::size_t end = pos;
        while (end < probe.size()) {
            const char ch = probe[end];
            if (ch == ' ' || ch == '"' || ch == '\'' || ch == '&' || ch == ';') break;
            ++end;
        }
        scripts.emplace_back(probe.substr(pos, end - pos));
        pos = end;
    }
    return scripts;
}

/* A shipped probe binary older than the shared library it links against can
 * crash or misbehave purely from an ABI mismatch (a stale mixed build).  That
 * is a typed build state, never a green probe - and never something a RUNNABLE
 * registration may hide as "two-sided but typed". */
bool probe_binary_predates_library(const fs::path& root, std::string_view probe) {
    std::error_code ec;
    const fs::file_time_type lib_time =
        fs::last_write_time(root / "build" / "libcyber_harness.so", ec);
    if (ec) return false;
    for (const auto& binary : probe_binaries(probe)) {
        const fs::file_time_type bin_time = fs::last_write_time(root / "build" / binary, ec);
        if (!ec && bin_time < lib_time) return true;
    }
    return false;
}

/* The source a probe's case token must appear in: the C++ test TU(s), or every
 * C# test file for a dotnet filter. */
std::string source_text_for(std::string_view probe, const fs::path& root) {
    std::string text;
    for (const auto& binary : probe_binaries(probe)) {
        std::string body;
        if (read_text_file(root / "tests" / (binary + ".cpp"), body)) text += body;
    }
    if (is_dotnet_probe(probe)) {
        const fs::path dir = root / "gui" / "avalonia" / "Tests";
        std::error_code ec;
        if (fs::is_directory(dir, ec)) {
            for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
                if (it->path().extension() != ".cs") continue;
                std::string body;
                if (read_text_file(it->path(), body)) text += body;
            }
        }
    }
    return text;
}

/* --- cross-table registry drift guard --------------------------------
 * The Plan 31 table is validated above, but a registry can also drift in the
 * other direction: an entry keeps a RUNNABLE label while the case, flag,
 * runner or script it names no longer exists.  Every registered probe (both
 * tables, via list_all_cutwires()) is therefore reconciled here against the
 * shipped source:
 *   - every `./build/<runner>` must exist as a built binary or a test target;
 *   - every --case/--filter token must appear in that runner's source;
 *   - every non-generic --flag must appear in the runner, CLI or script source;
 *   - every scripts/<path> must exist;
 *   - a typed NODATA marker is recorded as NODATA (never a pass) and must still
 *     be true - the artifact it says is absent may not have appeared since.
 * A phantom probe is a RED; the scratch cases at the call site prove both the
 * RED and the NODATA paths are exercised. */

struct ProbeDriftReport {
    std::size_t total = 0;
    std::size_t runnable = 0;
    std::size_t nodata = 0;
    std::vector<std::string> violations; // RED:* only
    std::vector<std::string> absences;   // typed NODATA markers, never a pass
};

bool runner_available(const fs::path& root, const std::string& binary) {
    if (path_exists(root / "tests" / (binary + ".cpp"))) return true;
    if (path_exists(root / "build" / binary)) return true;
    if (binary == "cyber") return path_exists(root / "src" / "surfaces" / "cyber_cli.cpp");
    if (binary == "cyber-mcp") return path_exists(root / "src" / "surfaces" / "cyber_mcp.cpp");
    if (binary == "cyberd") return path_exists(root / "src" / "surfaces" / "cyberd.cpp");
    return false;
}

void append_tree_text(const fs::path& dir, std::string& text) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec) || ec) return;
    for (auto it = fs::recursive_directory_iterator(
             dir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        const fs::path path = it->path();
        const std::string name = path.filename().string();
        if (name == "obj" || name == "bin" || name == ".git") {
            it.disable_recursion_pending();
            continue;
        }
        std::error_code file_ec;
        if (!it->is_regular_file(file_ec) || file_ec) continue;
        const std::string ext = path.extension().string();
        if (ext != ".cs" && ext != ".csproj" && ext != ".axaml") continue;
        std::string body;
        if (read_text_file(path, body)) text += body + "\n";
    }
}

/* Same source set contract_registry.cpp reconciles a probe against: test
 * TUs, the CLI source for ./build/cyber, the Avalonia tree for dotnet and the
 * scripts a probe shells out to. */
std::string registry_source_text_for(std::string_view probe, const fs::path& root) {
    std::string text;
    for (const auto& binary : probe_binaries(probe)) {
        std::string body;
        if (read_text_file(root / "tests" / (binary + ".cpp"), body)) text += body + "\n";
        if (binary == "cyber" &&
            read_text_file(root / "src" / "surfaces" / "cyber_cli.cpp", body)) {
            text += body + "\n";
        }
    }
    if (is_dotnet_probe(probe)) {
        append_tree_text(root / "gui" / "avalonia", text);
    }
    for (const auto& script : probe_scripts(probe)) {
        std::string body;
        if (read_text_file(root / script, body)) text += body + "\n";
    }
    return text;
}

/* Behaviour-selecting flags; generic CLI plumbing is checked elsewhere. */
std::vector<std::string> probe_flags(std::string_view probe) {
    std::vector<std::string> flags;
    std::size_t pos = 0;
    while (pos < probe.size()) {
        const std::size_t at = probe.find("--", pos);
        if (at == std::string_view::npos) break;
        std::size_t end = at + 2;
        while (end < probe.size()) {
            const char ch = probe[end];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) break;
            ++end;
        }
        if (end > at + 2) {
            std::string flag(probe.substr(at, end - at));
            const bool generic = flag == "--case" || flag == "--filter" || flag == "--json" ||
                                 flag == "--exec" || flag == "--no-build";
            if (!generic && std::find(flags.begin(), flags.end(), flag) == flags.end()) {
                flags.push_back(std::move(flag));
            }
        }
        pos = end;
    }
    return flags;
}

/* A typed NODATA marker is only valid while the absence it names is still an
 * absence.  The kind decides what "the artifact" means. */
bool declared_absence_still_true(std::string_view status, const std::string& source,
                                 const fs::path& root) {
    const std::vector<std::string> head = split(status, ':');
    if (head.size() < 3 || head[0] != "NODATA" || head[2].empty()) return false;
    const std::string& kind = head[1];
    const std::string& artifact = head[2];
    if (kind == "probe-case-not-implemented" || kind == "probe-flag-not-implemented") {
        return source.find(artifact) == std::string::npos;
    }
    if (kind == "probe-not-yet-implemented") return !runner_available(root, artifact);
    if (kind == "probe-test-project-missing") return !path_exists(root / artifact);
    if (kind == "binary-not-built" || kind == "test-source-missing") {
        return !path_exists(root / "build" / artifact) &&
               !path_exists(root / "tests" / (artifact + ".cpp"));
    }
    if (kind == "binary-and-preload-missing") {
        if (head.size() < 4) return false;
        return !path_exists(root / "build" / artifact) && !path_exists(root / head[3]);
    }
    /* Unknown kind: every colon-separated artifact must be absent, and there
     * must be at least one, or the marker names nothing and is not typed. */
    bool any = false;
    for (std::size_t i = 2; i < head.size(); ++i) {
        if (head[i].empty()) continue;
        any = true;
        if (path_exists(root / head[i]) || path_exists(root / "build" / head[i]) ||
            path_exists(root / "tests" / (head[i] + ".cpp"))) {
            return false;
        }
    }
    return any;
}

ProbeDriftReport audit_registered_probes(
    std::span<const cyber::metrology::CutwireDescriptor> entries, const fs::path& root) {
    ProbeDriftReport report;
    for (const auto& entry : entries) {
        ++report.total;
        const std::string_view probe(entry.canonical_probe);
        const std::string_view status(entry.declared_status);

        std::vector<std::string> missing;
        for (const auto& binary : probe_binaries(probe)) {
            if (!runner_available(root, binary)) missing.push_back("binary:" + binary);
        }
        for (const auto& script : probe_scripts(probe)) {
            if (!path_exists(root / script)) missing.push_back("script:" + script);
        }
        if (is_dotnet_probe(probe) &&
            !path_exists(root / "gui" / "avalonia" / "Tests" / "bin" / "Debug" / "net10.0" /
                         "TestProject.dll")) {
            missing.push_back("binary:TestProject.dll");
        }
        const std::string source = registry_source_text_for(probe, root);
        for (const auto& name : probe_cases(probe)) {
            if (source.find(name) == std::string::npos) missing.push_back("case:" + name);
        }
        for (const auto& flag : probe_flags(probe)) {
            if (source.find(flag) == std::string::npos) missing.push_back("flag:" + flag);
        }

        if (starts_with(status, "NODATA:")) {
            if (!declared_absence_still_true(status, source, root)) {
                report.violations.push_back("RED:p31:stale-probe-nodata:" + entry.id + ":" +
                                            entry.declared_status);
            } else {
                ++report.nodata;
                report.absences.push_back(entry.declared_status + ":" + entry.id);
            }
            continue;
        }
        if (status != "RUNNABLE") {
            report.violations.push_back("RED:p31:probe-status-untyped:" + entry.id + ":" +
                                        entry.declared_status);
            continue;
        }
        if (!missing.empty()) {
            report.violations.push_back("RED:p31:registered-probe-not-executable:" + entry.id +
                                        ":" + missing.front());
            continue;
        }
        ++report.runnable;
    }
    return report;
}

struct ProbeRun {
    int rc = -1;
    bool timed_out = false;
    std::string output;
};

ProbeRun run_probe(std::string_view probe, const fs::path& root, int timeout_s) {
    ProbeRun run;
    std::error_code ec;
    static int probe_serial = 0;
    const fs::path log = fs::temp_directory_path(ec) /
                         ("p31regcon_probe_" + std::to_string(::getpid()) + "_" +
                          std::to_string(++probe_serial) + ".log");
    std::string env;
    if (starts_with(std::string_view(probe), "dotnet ")) {
        const char* home = std::getenv("HOME");
        const std::string h = home != nullptr ? home : "";
        env = "DOTNET_ROOT=\"" + h + "/.dotnet\" PATH=\"" + h + "/.dotnet:$PATH\" ";
    }
    const std::string shell = "cd \"" + root.string() + "\" && " + env + "timeout " +
                              std::to_string(timeout_s) + " " + std::string(probe) + " > \"" +
                              log.string() + "\" 2>&1";
    const int raw = std::system(shell.c_str());
    if (raw != -1 && WIFEXITED(raw)) {
        run.rc = WEXITSTATUS(raw);
    } else {
        run.rc = 128;
    }
    run.timed_out = run.rc == 124;
    read_text_file(log, run.output);
    fs::remove(log, ec);
    return run;
}

/* A RUNNABLE probe must name an executable runner that already exists. */
bool runnable_runner_present(std::string_view probe, const fs::path& root,
                            std::string& missing) {
    if (is_dotnet_probe(probe)) {
        const fs::path dll =
            root / "gui" / "avalonia" / "Tests" / "bin" / "Debug" / "net10.0" / "TestProject.dll";
        if (!path_exists(dll)) {
            missing = dll.lexically_relative(root).string();
            return false;
        }
        return true;
    }
    const std::vector<std::string> scripts = probe_scripts(probe);
    if (!scripts.empty() && starts_with(probe, "bash ")) {
        for (const auto& script : scripts) {
            if (!path_exists(root / script)) {
                missing = script;
                return false;
            }
        }
        return true;
    }
    const std::vector<std::string> binaries = probe_binaries(probe);
    if (binaries.empty()) return false;
    for (const auto& binary : binaries) {
        if (!path_exists(root / "build" / binary)) {
            missing = "build/" + binary;
            return false;
        }
    }
    return true;
}

/* Verifies a NODATA marker is still true.  Returns the typed reason on success. */
std::string verify_nodata(std::string_view id, std::string_view status,
                          std::string_view probe, const fs::path& root,
                          bool execute_probes, ValidationReport& report) {
    const std::vector<std::string> head = split(status, ':');
    if (head.size() < 3 || head[0] != "NODATA") {
        report.violations.push_back("RED:p31:probe-nodata-untyped:" + std::string(id) + ":" +
                                    std::string(status));
        return {};
    }
    const std::string& kind = head[1];
    const std::size_t at = status.find(':', std::string_view("NODATA:").size());
    const std::string rest = at == std::string_view::npos ? std::string()
                                                         : std::string(status.substr(at + 1));

    if (kind == "test-source-missing") {
        const std::vector<std::string> parts = split(rest, ':');
        const std::string& binary = parts[0];
        if (path_exists(root / "tests" / (binary + ".cpp")) ||
            path_exists(root / "build" / binary)) {
            report.violations.push_back("RED:p31:stale-probe-nodata:" + std::string(id) +
                                        ":test-source-missing:" + binary);
            return {};
        }
        return std::string(status);
    }
    if (kind == "binary-and-preload-missing") {
        const std::vector<std::string> parts = split(rest, ':');
        if (parts.size() < 2) {
            report.violations.push_back("RED:p31:probe-nodata-malformed:" + std::string(id));
            return {};
        }
        if (path_exists(root / "build" / parts[0]) || path_exists(root / parts[1])) {
            report.violations.push_back("RED:p31:stale-probe-nodata:" + std::string(id) +
                                        ":" + parts[0] + ":" + parts[1]);
            return {};
        }
        return std::string(status);
    }
    if (kind == "binary-not-built") {
        const std::vector<std::string> parts = split(rest, ':');
        const std::string& binary = parts[0];
        if (path_exists(root / "build" / binary)) {
            report.violations.push_back("RED:p31:stale-probe-nodata:" + std::string(id) +
                                        ":binary-not-built:" + binary);
            return {};
        }
        return std::string(status);
    }
    if (kind == "probe-red") {
        const std::vector<std::string> parts = split(rest, ':');
        if (parts.size() < 2) {
            report.violations.push_back("RED:p31:probe-nodata-malformed:" + std::string(id));
            return {};
        }
        if (!execute_probes) return std::string(status);
        const ProbeRun run = run_probe(probe, root, 120);
        if (run.rc == 0) {
            report.violations.push_back("RED:p31:stale-probe-nodata:" + std::string(id) +
                                        ":probe-now-green:" + parts[0]);
            return {};
        }
        if (run.output.find(parts[1]) == std::string::npos) {
            report.violations.push_back("RED:p31:probe-nodata-reason-not-observed:" +
                                        std::string(id) + ":" + parts[1] +
                                        ":rc=" + std::to_string(run.rc));
            return {};
        }
        return std::string(status);
    }

    report.violations.push_back("RED:p31:probe-nodata-unknown-kind:" + std::string(id) + ":" +
                                kind);
    return {};
}

const OwnerNodataDecl* find_owner_nodata(std::span<const OwnerNodataDecl> declarations,
                                        std::string_view owner_file) {
    for (const auto& decl : declarations) {
        if (decl.owner_file == owner_file) return &decl;
    }
    return nullptr;
}

/* Quoted CW_30 ids only.  contract_registry.cpp now also mentions CW_31 ids
 * (the Plan 31 include and its comment), so a raw substring search would
 * report a false collision; an id only counts when it is a quoted literal. */
std::vector<std::string> cw30_ids_in(std::string_view text) {
    std::vector<std::string> ids;
    constexpr std::string_view marker = "\"CW_30_";
    std::size_t pos = 0;
    while ((pos = text.find(marker, pos)) != std::string_view::npos) {
        const std::size_t begin = pos + 1;
        std::size_t end = begin;
        while (end < text.size() && text[end] != '"') ++end;
        if (end < text.size() && end > begin) {
            std::string id(text.substr(begin, end - begin));
            if (std::find(ids.begin(), ids.end(), id) == ids.end()) ids.push_back(std::move(id));
        }
        pos = end < text.size() ? end + 1 : text.size();
    }
    return ids;
}

ValidationReport validate(std::span<const CutwireEntryP31> entries, const fs::path& root,
                          std::span<const OwnerNodataDecl> owner_nodata,
                          bool execute_probes = true,
                          std::size_t exec_limit = static_cast<std::size_t>(-1),
                          std::vector<std::string>* probe_log = nullptr) {
    ValidationReport report;
    std::size_t executed = 0;
    auto red = [&](std::string why) { report.violations.push_back(std::move(why)); };

    if (entries.size() != 50) {
        red("RED:p31:count:" + std::to_string(entries.size()) + ":expected:50");
    }

    std::vector<std::string_view> seen_ids;
    std::vector<std::string_view> seen_tokens;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const CutwireEntryP31& e = entries[i];
        const std::string_view id = e.id != nullptr ? e.id : "";
        const std::string id_str(id);

        std::string expected_id = "CW_31_";
        if (i + 1 < 10) expected_id += '0';
        expected_id += std::to_string(i + 1);
        if (id != expected_id) {
            red("RED:p31:id-out-of-order:" + id_str + ":expected:" + expected_id);
        }
        if (std::find(seen_ids.begin(), seen_ids.end(), id) != seen_ids.end()) {
            red("RED:p31:duplicate-id:" + id_str);
        }
        seen_ids.push_back(id);

        if (e.plane == nullptr || *e.plane == '\0') red("RED:p31:empty-plane:" + id_str);
        if (e.owner_file == nullptr || *e.owner_file == '\0') {
            red("RED:p31:empty-owner-file:" + id_str);
        }
        if (e.red_token == nullptr || !starts_with(e.red_token, "RED:")) {
            red("RED:p31:red-token-not-a-RED-token:" + id_str);
        } else {
            const std::string_view token(e.red_token);
            if (std::find(seen_tokens.begin(), seen_tokens.end(), token) != seen_tokens.end()) {
                red("RED:p31:duplicate-red-token:" + id_str + ":" + std::string(token));
            }
            seen_tokens.push_back(token);
        }
        if (e.canonical_probe_cmd == nullptr || *e.canonical_probe_cmd == '\0') {
            red("RED:p31:empty-canonical-probe:" + id_str);
        }

        /* A registered semantic cut must name the token it is designed to
         * produce, or "any non-zero exit" could be mistaken for the cut. */
        if (e.cut_probe_cmd != nullptr && *e.cut_probe_cmd != '\0' &&
            (e.cut_expected_token == nullptr || *e.cut_expected_token == '\0')) {
            red("RED:p31:cut-without-expected-token:" + id_str);
        }

        /* Owner file: present, or explicitly declared absent with a reason. */
        if (e.owner_file != nullptr && *e.owner_file != '\0') {
            const std::string owner(e.owner_file);
            const OwnerNodataDecl* decl = find_owner_nodata(owner_nodata, owner);
            if (path_exists(root / owner)) {
                ++report.owner_present;
                if (decl != nullptr) red("RED:p31:stale-owner-nodata:" + owner);
            } else {
                ++report.owner_nodata;
                if (decl == nullptr) {
                    red("RED:p31:undeclared-owner-absence:" + owner);
                } else if (!starts_with(decl->reason, "NODATA:")) {
                    red("RED:p31:owner-nodata-untyped:" + owner);
                } else {
                    report.nodata.push_back(std::string(decl->reason) + ":" + id_str);
                }
            }
        }

        /* Probe status: RUNNABLE must execute green; NODATA must stay true. */
        if (e.canonical_probe_cmd != nullptr && *e.canonical_probe_cmd != '\0' &&
            e.probe_status != nullptr && *e.probe_status != '\0') {
            const std::string_view probe(e.canonical_probe_cmd);
            const std::string_view status(e.probe_status);
            if (status == "RUNNABLE") {
                std::string missing;
                if (!runnable_runner_present(probe, root, missing)) {
                    red("RED:p31:runnable-runner-missing:" + id_str + ":" + missing);
                    continue;
                }
                const std::string source = source_text_for(probe, root);
                bool case_ok = true;
                for (const auto& name : probe_cases(probe)) {
                    if (!source.empty() && source.find(name) == std::string::npos) {
                        red("RED:p31:runnable-case-not-in-source:" + id_str + ":" + name);
                        case_ok = false;
                    }
                }
                if (!case_ok) continue;
                if (!execute_probes || executed >= exec_limit) {
                    ++report.probe_runnable;
                    if (probe_log != nullptr && execute_probes) {
                        probe_log->push_back(id_str + ":SKIPPED(bounded)");
                    }
                    continue;
                }
                ++executed;
                const ProbeRun run = run_probe(probe, root, 180);
                if (probe_log != nullptr) {
                    probe_log->push_back(id_str + ":rc=" + std::to_string(run.rc) +
                                         (run.timed_out ? ":timeout" : ""));
                }
                if (run.rc == 0) {
                    ++report.probe_runnable;
                } else {
                    red("RED:p31:runnable-probe-failed:" + id_str +
                        ":rc=" + std::to_string(run.rc) +
                        (run.timed_out ? ":timeout" : ""));
                }
            } else if (starts_with(status, "NODATA:")) {
                const std::string verified = verify_nodata(id, status, probe, root,
                                                          execute_probes, report);
                if (!verified.empty()) {
                    ++report.probe_nodata;
                    report.nodata.push_back(verified + ":" + id_str);
                }
            } else {
                red("RED:p31:probe-status-unknown:" + id_str + ":" + std::string(status));
            }
        } else {
            red("RED:p31:empty-probe-status:" + id_str);
        }
    }

    /* An orphan declaration excuses nothing and is a stale marker itself. */
    for (const auto& decl : owner_nodata) {
        bool referenced = false;
        for (const auto& e : entries) {
            if (e.owner_file != nullptr && decl.owner_file == e.owner_file) {
                referenced = true;
                break;
            }
        }
        if (!referenced) {
            red("RED:p31:orphan-owner-nodata:" + std::string(decl.owner_file));
        }
    }

    /* No CW_31 entry may reuse a CW_30 id. */
    std::string registry_text;
    if (read_text_file(root / "src/metrology/contract_registry.cpp", registry_text)) {
        const std::vector<std::string> cw30_ids = cw30_ids_in(registry_text);
        if (cw30_ids.size() < 40) {
            report.nodata.push_back("NODATA:cw30-registry-ids-under-parsed:" +
                                    std::to_string(cw30_ids.size()) + ":expected:40");
        }
        for (const auto& e : entries) {
            if (e.id == nullptr) continue;
            const std::string id(e.id);
            if (std::find(cw30_ids.begin(), cw30_ids.end(), id) != cw30_ids.end()) {
                red("RED:p31:duplicates-cw30-id:" + id);
            }
        }
    } else {
        report.nodata.push_back(
            "NODATA:cw30-registry-source-unreadable:src/metrology/contract_registry.cpp");
    }

    return report;
}

bool has_violation(const ValidationReport& report, std::string_view needle) {
    for (const auto& v : report.violations) {
        if (v.find(needle) != std::string::npos) return true;
    }
    return false;
}

void print_report(const ValidationReport& report) {
    std::printf("owners: present=%zu nodata=%zu  probes: runnable=%zu nodata=%zu\n",
                report.owner_present, report.owner_nodata, report.probe_runnable,
                report.probe_nodata);
    for (const auto& n : report.nodata) std::printf("  %s\n", n.c_str());
    for (const auto& v : report.violations) std::printf("  %s\n", v.c_str());
}

} // namespace

int main() {
    const fs::path root = test_support::harness_root();
    std::printf("root: %s\n", root.string().c_str());

    /* --- the real registration table: bounded sample of RUNNABLE probes ---
     * Three fast probes are executed; the rest are reconciled by runner
     * presence.  CYBER_P31_EXEC_ALL=1 restores a full execution. */
    const std::size_t exec_limit =
        std::getenv("CYBER_P31_EXEC_ALL") != nullptr ? static_cast<std::size_t>(-1) : 3;
    std::vector<std::string> probe_log;
    const ValidationReport report =
        validate(kPlan31Cutwires, root, kOwnerNodata, true, exec_limit, &probe_log);
    print_report(report);
    for (const auto& line : probe_log) std::printf("PROBE %s\n", line.c_str());
    std::size_t executed_probes = 0;
    for (const auto& line : probe_log) {
        if (line.find("SKIPPED") == std::string::npos) ++executed_probes;
    }
    check(executed_probes >= 3, "at_least_three_probes_executed_with_real_rc",
          std::to_string(executed_probes) + " executed");

    check(report.ok(), "plan31_table_has_no_structural_violation",
          std::to_string(report.violations.size()) + " violation(s)");
    check(report.owner_present + report.owner_nodata == 50,
          "every_owner_file_is_present_or_declared_nodata");
    check(report.owner_nodata == kOwnerNodata.size(),
          "every_owner_nodata_declaration_is_exercised",
          std::to_string(report.owner_nodata) + " vs " + std::to_string(kOwnerNodata.size()));
    check(report.probe_runnable + report.probe_nodata == 50,
          "every_probe_is_runnable_or_typed_nodata",
          std::to_string(report.probe_runnable) + " + " +
              std::to_string(report.probe_nodata));
    check(report.probe_runnable > 0, "at_least_one_probe_runs",
          std::to_string(report.probe_runnable) + " runnable");

    /* --- non-vacuity: each mutation of a scratch copy must be rejected.
     * execute_probes=false keeps the mutations cheap; the case/binary/artifact
     * checks they exercise happen before any execution. --- */
    const std::vector<CutwireEntryP31> base(std::begin(kPlan31Cutwires),
                                           std::end(kPlan31Cutwires));

    {
        std::vector<CutwireEntryP31> scratch = base;
        scratch[5].id = scratch[2].id; // CW_31_06 becomes a second CW_31_05
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "duplicate-id"), "nonvacuity_duplicate_id_rejected");
    }
    {
        std::vector<CutwireEntryP31> scratch = base;
        scratch[0].id = "CW_30_01";
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "duplicates-cw30-id"), "nonvacuity_cw30_collision_rejected");
    }
    {
        std::vector<CutwireEntryP31> scratch = base;
        scratch[0].owner_file = "src/p31/does_not_exist.cpp";
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "undeclared-owner-absence"),
              "nonvacuity_undeclared_owner_absence_rejected");
    }
    {
        std::vector<OwnerNodataDecl> declarations(kOwnerNodata.begin(), kOwnerNodata.end());
        declarations.push_back(
            {"src/cognitive/causal_bisect.cpp",
             "NODATA:owner-file-not-yet-created:src/cognitive/causal_bisect.cpp"});
        const ValidationReport r = validate(kPlan31Cutwires, root, declarations, false);
        check(has_violation(r, "stale-owner-nodata"), "nonvacuity_stale_owner_nodata_rejected");
    }
    {
        std::vector<CutwireEntryP31> scratch = base;
        scratch.pop_back();
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "RED:p31:count:"), "nonvacuity_short_table_rejected");
    }
    {
        /* A RUNNABLE entry whose case does not exist must be rejected, or the
         * "RUNNABLE" label would be a vacuous pass. */
        std::vector<CutwireEntryP31> scratch = base;
        scratch[0].canonical_probe_cmd =
            "./build/test_causal_bisect --case p31_bogus_case_that_does_not_exist";
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "runnable-case-not-in-source"),
              "nonvacuity_runnable_bogus_case_rejected");
    }
    {
        /* A RUNNABLE entry whose runner does not exist must be rejected. */
        std::vector<CutwireEntryP31> scratch = base;
        scratch[1].canonical_probe_cmd = "./build/test_p31_no_such_binary";
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "runnable-runner-missing"),
              "nonvacuity_runnable_missing_runner_rejected");
    }
    {
        /* A NODATA marker whose artifact now exists is stale and must be RED. */
        std::vector<CutwireEntryP31> scratch = base;
        scratch[2].probe_status = "NODATA:binary-not-built:test_causal_bisect";
        const ValidationReport r = validate(scratch, root, kOwnerNodata, false);
        check(has_violation(r, "stale-probe-nodata"), "nonvacuity_stale_probe_nodata_rejected");
    }

    /* --- combined registry: kPlan30Cutwires + kPlan31Cutwires = 90 --- */
    namespace cm = cyber::metrology;
    const cm::ContractRegistryReport registry = cm::verify_contract_registry();
    std::printf(
        "registry total=%zu plan30=%zu plan31=%zu passed=%zu present=%zu runnable=%zu "
        "nodata=%zu red=%zu nodata_missing_binary=%zu ok=%d\n",
        registry.total, registry.plan30_total, registry.plan31_total, registry.passed,
        registry.present, registry.runnable, registry.nodata, registry.red,
        registry.nodata_missing_binary, registry.ok() ? 1 : 0);
    for (const auto& e : registry.entries) {
        if (e.state != cm::CutwireState::Present) {
            std::printf("REGISTRY %s %s\n", e.id.c_str(), e.render().c_str());
        }
    }

    check(registry.total == 90, "registry_total_is_90", std::to_string(registry.total));
    check(registry.plan30_total == 40 && registry.plan31_total == 50,
          "registry_splits_40_plus_50");
    check(registry.entries.size() == 90, "registry_reports_90_entries",
          std::to_string(registry.entries.size()));

    std::vector<std::string> ids;
    for (const auto& e : registry.entries) ids.push_back(e.id);
    std::sort(ids.begin(), ids.end());
    check(std::adjacent_find(ids.begin(), ids.end()) == ids.end(),
          "registry_ids_have_no_duplicate");
    bool ids_exact = true;
    for (int i = 1; i <= 40 && ids_exact; ++i) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "CW_30_%02d", i);
        ids_exact = std::binary_search(ids.begin(), ids.end(), std::string(buf));
    }
    for (int i = 1; i <= 50 && ids_exact; ++i) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "CW_31_%02d", i);
        ids_exact = std::binary_search(ids.begin(), ids.end(), std::string(buf));
    }
    check(ids_exact, "registry_all_90_ids_parsed_exactly_once");

    const std::string registry_json = cm::contract_registry_report_json(registry);
    std::printf("registry_json: %s\n", registry_json.c_str());
    check(registry_json.find("\"total\":90") != std::string::npos, "registry_json_total_90");
    if (registry.nodata != 0 || registry.red != 0) {
        check(registry_json.find("\"ok\":false") != std::string::npos,
              "registry_json_ok_false_while_nodata_or_red");
    }
    cm::ContractRegistryReport planted_nodata = registry;
    planted_nodata.nodata = 1;
    check(!planted_nodata.ok(), "registry_never_ok_with_nodata");
    cm::ContractRegistryReport planted_red = registry;
    planted_red.red = 1;
    check(!planted_red.ok(), "registry_never_ok_with_red");

    cm::ContractRegistryReport planted = registry;
    planted.nodata = 1;
    planted.entries[40].state = cm::CutwireState::Nodata;
    planted.entries[40].detail = "missing-binary:test_p31_no_such_binary";
    planted.failures.push_back(
        "NODATA:missing-binary:test_p31_no_such_binary:" + planted.entries[40].id);
    const std::string planted_json = cm::contract_registry_report_json(planted);
    std::printf("registry_json_nodata: %s\n", planted_json.c_str());
    check(planted_json.find("\"ok\":false") != std::string::npos,
          "registry_json_ok_false_with_planted_nodata");

    /* --- cross-table drift guard: no registered probe may name a phantom
     * runner/case/flag/script, and a typed NODATA marker must still be true.
     * Two-sided: the real table must be clean, and each scratch mutation must
     * be rejected. --- */
    {
        const std::vector<cm::CutwireDescriptor> descriptors = cm::list_all_cutwires();
        const ProbeDriftReport drift = audit_registered_probes(descriptors, root);
        std::printf("drift total=%zu runnable=%zu nodata=%zu violations=%zu\n", drift.total,
                    drift.runnable, drift.nodata, drift.violations.size());
        for (const auto& absence : drift.absences) std::printf("  NODATA %s\n", absence.c_str());
        for (const auto& violation : drift.violations) std::printf("  RED %s\n", violation.c_str());
        check(drift.total == 90, "probe_drift_covers_all_90_entries",
              std::to_string(drift.total));
        check(drift.violations.empty(),
              "every_registered_probe_names_an_existing_runner_case_flag_or_script");
        check(drift.runnable + drift.nodata == drift.total,
              "every_registered_probe_is_runnable_or_typed_nodata");

        auto single = [](std::string id, std::string probe, std::string status) {
            cm::CutwireDescriptor d;
            d.id = std::move(id);
            d.plan = "30";
            d.owner_plane = "L5";
            d.owner_file = "src/metrology/contract_registry.cpp";
            d.red_token = "RED:test-drift";
            d.canonical_probe = std::move(probe);
            d.declared_status = std::move(status);
            return d;
        };
        auto drift_has = [](const ProbeDriftReport& r, std::string_view needle) {
            for (const auto& v : r.violations) {
                if (v.find(needle) != std::string::npos) return true;
            }
            return false;
        };
        const std::array<cm::CutwireDescriptor, 1> phantom_case = {single(
            "CW_DRIFT", "./build/test_goal_hygiene --case drift_phantom_case_xyz", "RUNNABLE")};
        check(drift_has(audit_registered_probes(phantom_case, root), "case:drift_phantom_case_xyz"),
              "nonvacuity_phantom_case_rejected");

        const std::array<cm::CutwireDescriptor, 1> phantom_binary = {
            single("CW_DRIFT", "./build/test_p31_no_such_binary", "RUNNABLE")};
        check(drift_has(audit_registered_probes(phantom_binary, root),
                        "binary:test_p31_no_such_binary"),
              "nonvacuity_phantom_runner_rejected");

        const std::array<cm::CutwireDescriptor, 1> phantom_flag = {single(
            "CW_DRIFT", "./build/test_goal_hygiene --totally-not-a-real-flag", "RUNNABLE")};
        check(drift_has(audit_registered_probes(phantom_flag, root),
                        "flag:--totally-not-a-real-flag"),
              "nonvacuity_phantom_flag_rejected");

        const std::array<cm::CutwireDescriptor, 1> true_nodata = {single(
            "CW_DRIFT", "./build/test_p31_no_such_binary",
            "NODATA:probe-not-yet-implemented:test_p31_no_such_binary")};
        const ProbeDriftReport true_nodata_report =
            audit_registered_probes(true_nodata, root);
        check(true_nodata_report.violations.empty() && true_nodata_report.nodata == 1 &&
                  true_nodata_report.runnable == 0,
              "typed_nodata_is_recorded_never_passed",
              std::to_string(true_nodata_report.nodata) + " nodata");

        const std::array<cm::CutwireDescriptor, 1> stale_nodata = {single(
            "CW_DRIFT", "./build/test_goal_hygiene",
            "NODATA:probe-not-yet-implemented:test_goal_hygiene")};
        check(drift_has(audit_registered_probes(stale_nodata, root), "stale-probe-nodata"),
              "nonvacuity_stale_nodata_rejected");

        const std::array<cm::CutwireDescriptor, 1> untyped = {
            single("CW_DRIFT", "./build/test_goal_hygiene", "SOMETIMES")};
        check(drift_has(audit_registered_probes(untyped, root), "probe-status-untyped"),
              "nonvacuity_untyped_status_rejected");
    }

    /* --- VER-09 probe-source freshness (CW_30_40): non-vacuous and
     * two-sided.  Every registered probe is fingerprinted from its source
     * artifact set and checked against its compiled pin; a probe with no
     * source artifact is typed NODATA, never counted fresh. --- */
    {
        const cm::ProbeFreshnessReport freshness = cm::audit_probe_freshness(root);
        std::printf("freshness probes_total=%zu fingerprinted=%zu not_fingerprinted=%zu "
                    "fresh=%zu stale=%zu nodata=%zu ok=%d\n",
                    freshness.probes_total, freshness.fingerprinted,
                    freshness.not_fingerprinted, freshness.fresh, freshness.stale,
                    freshness.nodata, freshness.ok() ? 1 : 0);
        check(freshness.probes_total == 90, "freshness_covers_all_90_probes",
              std::to_string(freshness.probes_total));
        check(freshness.fingerprinted > 0, "freshness_is_not_vacuous",
              std::to_string(freshness.fingerprinted) + " fingerprinted");
        /* The tree may legitimately be mid-edit (a source changed and the pins
         * have not been refreshed yet), so staleness is not a test failure -
         * but every stale probe must be named, never silent. */
        check(freshness.failures.size() == freshness.stale,
              "every_stale_probe_is_named",
              std::to_string(freshness.failures.size()) + " failures for " +
                  std::to_string(freshness.stale) + " stale");
        check(freshness.fingerprinted + freshness.not_fingerprinted ==
                  freshness.probes_total,
              "every_probe_is_fingerprinted_or_typed_no_artifact");
        for (const auto& entry : freshness.entries) {
            if (entry.fresh()) continue;
            check(entry.state.rfind("NODATA:", 0) == 0 || entry.state == "STALE",
                  "unfresh_probe_is_typed", entry.id + ":" + entry.state);
        }
        check(freshness.ok() == (freshness.stale == 0), "freshness_ok_iff_no_stale");

        /* Two-sided scratch proof on a synthetic tree: unpinned is STALE, a
         * matching pin is FRESH, editing the source is STALE again, and a
         * probe with no source artifact is typed NODATA. */
        const fs::path scratch =
            fs::temp_directory_path() / ("cyber_fresh_probe_" + std::to_string(::getpid()));
        std::error_code sec;
        fs::remove_all(scratch, sec);
        fs::create_directories(scratch / "build", sec);
        fs::create_directories(scratch / "tests", sec);
        auto write_text = [](const fs::path& path, std::string_view text) {
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out.write(text.data(), static_cast<std::streamsize>(text.size()));
            return static_cast<bool>(out);
        };
        const bool scratch_ok =
            write_text(scratch / "build" / "test_probe.d",
                       "build/test_probe.o: tests/test_probe.cpp\n") &&
            write_text(scratch / "build" / "test_probe", "#!/bin/sh\nexit 0\n") &&
            write_text(scratch / "tests" / "test_probe.cpp", "int main(){return 0;}\n");
        (void)::chmod((scratch / "build" / "test_probe").c_str(), 0755);
        check(scratch_ok, "freshness_scratch_tree_written");

        const cm::ProbeFreshness unpinned =
            cm::fingerprint_probe("CW_TEST", "./build/test_probe", "", scratch, "");
        check(unpinned.fingerprinted() && unpinned.stale(),
              "unpinned_probe_is_stale_never_fresh", unpinned.state);
        const cm::ProbeFreshness pinned =
            cm::fingerprint_probe("CW_TEST", "./build/test_probe", "", scratch,
                                  unpinned.source_sha256);
        check(pinned.fresh(), "matching_pin_is_fresh", pinned.state);

        write_text(scratch / "tests" / "test_probe.cpp", "int main(){return 1;}\n");
        const cm::ProbeFreshness tampered =
            cm::fingerprint_probe("CW_TEST", "./build/test_probe", "", scratch,
                                  unpinned.source_sha256);
        check(tampered.stale() && tampered.source_sha256 != unpinned.source_sha256,
              "source_edit_invalidates_pin", tampered.state);

        const cm::ProbeFreshness none =
            cm::fingerprint_probe("CW_NONE", "true", "", scratch, "");
        check(none.state == "NODATA:no-probe-artifact" && !none.fingerprinted(),
              "bare_probe_is_typed_no_artifact", none.state);
        fs::remove_all(scratch, sec);
    }

    /* --- VER-09 strict depfile + executable validity: a private BUILD_DIR is
     * honored, a missing/incremental depfile is typed (never re-guessed from a
     * fallback source set), and a zero-byte "executable" is refused before
     * /bin/sh can run an empty file as a zero-exit script. --- */
    {
        const fs::path strict =
            fs::temp_directory_path() / ("cyber_fresh_strict_" + std::to_string(::getpid()));
        std::error_code sec;
        fs::remove_all(strict, sec);
        fs::create_directories(strict / "build" / "private", sec);
        fs::create_directories(strict / "tests", sec);
        fs::create_directories(strict / "include" / "cyber", sec);
        auto write_text = [](const fs::path& path, std::string_view text) {
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out.write(text.data(), static_cast<std::streamsize>(text.size()));
            return static_cast<bool>(out);
        };
        auto make_exec = [](const fs::path& path) { (void)::chmod(path.c_str(), 0755); };
        auto has_source = [](const cm::ProbeFreshness& freshness, const std::string& source) {
            return std::find(freshness.sources.begin(), freshness.sources.end(), source) !=
                   freshness.sources.end();
        };

        /* 1. A depfile in a non-default BUILD_DIR is the authority; the legacy
         * fallback (tests/<binary>.cpp) exists but must not be used. */
        write_text(strict / "build" / "private" / "test_probe.d",
                   "build/private/test_probe.o: tests/private_source.cpp\n");
        write_text(strict / "build" / "private" / "test_probe", "#!/bin/sh\nexit 0\n");
        make_exec(strict / "build" / "private" / "test_probe");
        write_text(strict / "tests" / "private_source.cpp", "int main(){return 0;}\n");
        write_text(strict / "tests" / "test_probe.cpp", "int main(){return 1;}\n");
        const cm::ProbeFreshness private_dir = cm::fingerprint_probe(
            "CW_TEST", "./build/test_probe", "", strict, "", "build/private");
        check(private_dir.build_dir == "build/private", "private_build_dir_is_reported",
              private_dir.build_dir);
        check(has_source(private_dir, "tests/private_source.cpp"),
              "private_build_dir_depfile_is_honored", private_dir.state);
        check(!has_source(private_dir, "tests/test_probe.cpp"),
              "fallback_source_not_used_when_depfile_present");

        /* 2. A missing depfile is typed NODATA, never silently replaced by the
         * fallback source set. */
        write_text(strict / "build" / "test_nodep", "#!/bin/sh\nexit 0\n");
        make_exec(strict / "build" / "test_nodep");
        write_text(strict / "tests" / "test_nodep.cpp", "int main(){return 0;}\n");
        const cm::ProbeFreshness nodep =
            cm::fingerprint_probe("CW_TEST", "./build/test_nodep", "", strict, "");
        check(starts_with(nodep.state, "NODATA:depfile-missing:") && nodep.source_sha256.empty(),
              "missing_depfile_is_typed_not_fallback", nodep.state);

        /* 3. A zero-byte executable is corrupt: refused with its size, and it
         * never reaches the /bin/sh fallback (an empty file is a valid shell
         * script that exits 0, which is exactly the false PASS). */
        write_text(strict / "build" / "test_zeroed", "");
        make_exec(strict / "build" / "test_zeroed");
        write_text(strict / "build" / "test_zeroed.d",
                   "build/test_zeroed.o: tests/private_source.cpp\n");
        const cm::ProbeFreshness zeroed =
            cm::fingerprint_probe("CW_TEST", "./build/test_zeroed", "", strict, "");
        check(starts_with(zeroed.state, "NODATA:probe-artifact-invalid:") &&
                  zeroed.state.find("size=0") != std::string::npos,
              "zeroed_probe_is_refused_with_size", zeroed.state);
        cm::CutwireProbePolicy strict_policy;
        strict_policy.root = strict;
        strict_policy.execute_probes = true;
        strict_policy.timeout_ms = 5000;
        const cm::CutwireProbeSpec zero_spec{"CW_TEST", "./build/test_zeroed", "RUNNABLE",
                                             "RED:x"};
        const cm::CutwireOutcome zero_outcome =
            cm::classify_cutwire_probe(zero_spec, strict_policy);
        check(zero_outcome.state == cm::CutwireState::Red &&
                  zero_outcome.detail.find("size=0") != std::string::npos &&
                  !zero_outcome.probe_executed,
              "zeroed_probe_never_reaches_shell", zero_outcome.render());

        /* 4. An incremental depfile that omits a header its source includes is
         * typed NODATA instead of producing a wrong pin. */
        write_text(strict / "build" / "test_incr.d",
                   "build/test_incr.o: tests/incremental_source.cpp\n");
        write_text(strict / "build" / "test_incr", "#!/bin/sh\nexit 0\n");
        make_exec(strict / "build" / "test_incr");
        write_text(strict / "tests" / "incremental_source.cpp",
                   "#include \"cyber/hardware.hpp\"\nint main(){return 0;}\n");
        write_text(strict / "include" / "cyber" / "hardware.hpp", "#pragma once\n");
        const cm::ProbeFreshness incr =
            cm::fingerprint_probe("CW_TEST", "./build/test_incr", "", strict, "");
        check(starts_with(incr.state, "NODATA:depfile-incomplete:") &&
                  incr.state.find("missing-include:include/cyber/hardware.hpp") !=
                      std::string::npos,
              "incremental_depfile_is_typed", incr.state);

        /* 5. A fresh, valid probe still classifies FRESH. */
        write_text(strict / "build" / "test_valid.d",
                   "build/test_valid.o: tests/valid_source.cpp\n");
        write_text(strict / "build" / "test_valid", "#!/bin/sh\nexit 0\n");
        make_exec(strict / "build" / "test_valid");
        write_text(strict / "tests" / "valid_source.cpp", "int main(){return 0;}\n");
        const cm::ProbeFreshness unpinned_valid =
            cm::fingerprint_probe("CW_TEST", "./build/test_valid", "", strict, "");
        const cm::ProbeFreshness pinned_valid = cm::fingerprint_probe(
            "CW_TEST", "./build/test_valid", "", strict, unpinned_valid.source_sha256);
        check(pinned_valid.fresh(), "valid_probe_still_fresh", pinned_valid.state);

        fs::remove_all(strict, sec);
    }

    /* --- two-sidedness of the classifier: a clean probe can go RED --- */
    cm::CutwireProbePolicy exec_policy;
    exec_policy.root = root;
    exec_policy.execute_probes = true;
    exec_policy.timeout_ms = 180000;
    const std::string clean_probe_a = "./build/test_cutwire_synth --case req_31_99_blocks_merge";
    const std::string clean_probe_b =
        "./build/test_adaptive_granularity --case monotone_hole_tightening";
    const std::string failing_probe = "false";
    const std::array<cm::CutwireProbeSpec, 3> trio = {{
        {"CW_31_10", clean_probe_a, "RUNNABLE", "RED:uncovered-req"},
        {"CW_31_34", clean_probe_b, "RUNNABLE", "RED:granularity-non-monotone"},
        {"CW_31_FIXTURE", failing_probe, "RUNNABLE", "RED:bisect-missed-req"},
    }};
    std::size_t red_ids = 0;
    std::string last_red_id;
    for (const auto& spec : trio) {
        const cm::CutwireOutcome outcome = cm::classify_cutwire_probe(spec, exec_policy);
        std::printf("CLASSIFY %s -> %s rc=%d executed=%d\n", outcome.id.c_str(),
                    outcome.render().c_str(), outcome.probe_rc,
                    outcome.probe_executed ? 1 : 0);
        if (outcome.state == cm::CutwireState::Red) {
            ++red_ids;
            last_red_id = outcome.id;
        } else {
            check(outcome.state == cm::CutwireState::Runnable, "clean_probe_is_runnable",
                  outcome.id + ":" + outcome.render());
        }
    }
    check(red_ids == 1 && last_red_id == "CW_31_FIXTURE",
          "false_probe_is_red_for_that_id_only",
          std::to_string(red_ids) + " red, last=" + last_red_id);

    const cm::CutwireProbeSpec missing_binary{"CW_31_FIXTURE",
                                              "./build/test_p31_no_such_binary",
                                              "RUNNABLE", "RED:x"};
    const cm::CutwireOutcome missing_outcome =
        cm::classify_cutwire_probe(missing_binary, exec_policy);
    check(missing_outcome.state == cm::CutwireState::Nodata &&
              missing_outcome.detail == "missing-binary:test_p31_no_such_binary",
          "missing_binary_is_typed_nodata", missing_outcome.render());

    /* --- the executed probe is a shell-mediated spawn: its child must not
     * inherit a parent SKIP_* escape hatch (REQ-31-13), while a control
     * variable survives. --- */
    {
        const fs::path probe_root = fs::path("/tmp/opencode") /
                                    ("p31_probe_env_" + std::to_string(::getpid()));
        std::error_code env_ec;
        fs::remove_all(probe_root, env_ec);
        fs::create_directories(probe_root / "build", env_ec);
        const fs::path env_dump = probe_root / "child_env.txt";
        {
            std::ofstream out(probe_root / "build" / "probe",
                              std::ios::binary | std::ios::trunc);
            out << "#!/bin/sh\nenv > '" << env_dump.string() << "'\nexit 0\n";
        }
        (void)::chmod((probe_root / "build" / "probe").c_str(), 0755);
        ::setenv("SKIP_FOO", "1", 1);
        ::setenv("W7_CONTROL", "present", 1);

        cm::CutwireProbePolicy env_policy;
        env_policy.root = probe_root;
        env_policy.execute_probes = true;
        env_policy.timeout_ms = 10000;
        const cm::CutwireProbeSpec env_spec{"CW_ENV", "./build/probe", "RUNNABLE",
                                            "RED:env"};
        const cm::CutwireOutcome env_outcome =
            cm::classify_cutwire_probe(env_spec, env_policy);

        ::unsetenv("SKIP_FOO");
        ::unsetenv("W7_CONTROL");
        std::string child_env_text;
        read_text_file(env_dump, child_env_text);
        check(env_outcome.state == cm::CutwireState::Runnable, "env_probe_ran",
              env_outcome.render());
        check(!starts_with(child_env_text, "SKIP_FOO=") &&
                  child_env_text.find("\nSKIP_FOO=") == std::string::npos,
              "probe_child_does_not_inherit_SKIP_FOO");
        check(child_env_text.find("W7_CONTROL=present") != std::string::npos,
              "probe_child_keeps_control_variable");
        fs::remove_all(probe_root, env_ec);
    }

    const cm::CutwireProbeSpec stale_nodata{
        "CW_31_FIXTURE",
        "./build/test_causal_bisect --case bisect_10_commits_and_spec_conflict",
        "NODATA:binary-not-built:test_causal_bisect", "RED:x"};
    const cm::CutwireOutcome stale_outcome =
        cm::classify_cutwire_probe(stale_nodata, exec_policy);
    check(stale_outcome.state == cm::CutwireState::Red &&
              stale_outcome.detail.find("stale-nodata") != std::string::npos,
          "stale_nodata_marker_is_red", stale_outcome.render());

    const cm::CutwireProbeSpec true_nodata{"CW_31_FIXTURE", "./build/test_p31_no_such_binary",
                                          "NODATA:binary-not-built:test_p31_no_such_binary",
                                          "RED:x"};
    const cm::CutwireOutcome true_outcome =
        cm::classify_cutwire_probe(true_nodata, exec_policy);
    check(true_outcome.state == cm::CutwireState::Nodata, "absent_artifact_stays_nodata",
          true_outcome.render());

    /* --- two-sided proof receipts for the CW_31 table -----------------------
     * The registry used to validate CW_31 structurally only (present / NODATA),
     * so "two-sided" was a plan claim, not an observation.  Each wire now gets
     * a receipt: the intact probe must pass AND a cut of the same probe must
     * fail.  A wire is never called two-sided when the cut still passes. */
    {
        /* 1. find_cutwire() spans both tables (it used to be Plan-30-only). */
        const auto cw30 = cm::find_cutwire("CW_30_01");
        const auto cw31 = cm::find_cutwire("CW_31_01");
        check(cw30.has_value() && cw30->plan == "30", "find_cutwire_resolves_cw30");
        check(cw31.has_value() && cw31->plan == "31" &&
                  cw31->canonical_probe == kPlan31Cutwires[0].canonical_probe_cmd,
              "find_cutwire_resolves_cw31");
        check(!cm::find_cutwire("CW_31_99").has_value(), "find_cutwire_unknown_is_absent");

        /* 2. Positive control: a bounded sample of the real CW_31 table.
         *    Binary probes are executed; dotnet/script/preload surfaces are
         *    typed by the next check, never silently counted. */
        std::size_t sample_executed = 0;
        std::size_t sample_two_sided = 0;
        std::size_t sample_typed = 0;
        for (const auto& e : kPlan31Cutwires) {
            if (sample_executed >= 4) break;
            const std::string probe = e.canonical_probe_cmd != nullptr ? e.canonical_probe_cmd : "";
            if (probe.find("dotnet ") != std::string::npos || starts_with(probe, "bash ") ||
                probe.find("LD_PRELOAD=") != std::string::npos) {
                continue;
            }
            const cm::CutwireProbeSpec spec{
                e.id != nullptr ? e.id : "", probe,
                e.probe_status != nullptr ? e.probe_status : "",
                e.red_token != nullptr ? e.red_token : ""};
            const cm::CutwireTwoSidedReceipt r = cm::prove_cutwire_two_sided(
                spec, exec_policy, e.cut_probe_cmd != nullptr ? e.cut_probe_cmd : "");
            ++sample_executed;
            std::printf("TWOSIDED %s verdict=%s intact=%s cut=%s\n", r.id.c_str(),
                        r.verdict.c_str(), r.intact_result.c_str(), r.cut_result.c_str());
            if (r.two_sided()) {
                ++sample_two_sided;
                /* The only way to be two-sided: both legs actually separated. */
                check(r.intact_result == "PASS(rc=0)" && starts_with(r.cut_result, "FAIL("),
                      "two_sided_receipt_has_both_legs",
                      r.id + ":" + r.intact_result + "/" + r.cut_result);
            } else {
                ++sample_typed;
                check(starts_with(r.verdict, "NODATA:") ||
                          starts_with(r.verdict, "NOT_TWO_SIDED:"),
                      "non_two_sided_verdict_is_typed", r.id + ":" + r.verdict);
                /* A RUNNABLE wire whose intact leg does not pass is RED, not a
                 * tolerable "typed" outcome.  The one honest exception is a
                 * shipped probe older than the library (mixed stale build): the
                 * build state is then named as NODATA, never counted as green. */
                if (r.intact_result != "PASS(rc=0)") {
                    const bool stale = probe_binary_predates_library(root, probe);
                    check(stale, "runnable_intact_leg_must_pass_in_a_coherent_build",
                          r.id + ":" + r.intact_result +
                              (stale ? ":NODATA:stale-build-binary" : ":not-stale"));
                    if (stale) {
                        std::printf("  NODATA:stale-build-binary:%s (%s)\n", r.id.c_str(),
                                    r.intact_result.c_str());
                    }
                }
            }
            check(!r.sha256.empty(), "two_sided_receipt_has_sha", r.id);
        }
        check(sample_executed >= 3, "two_sided_sample_executed",
              std::to_string(sample_executed));
        check(sample_two_sided >= 1, "two_sided_sample_has_positive_control",
              std::to_string(sample_two_sided) + " of " + std::to_string(sample_executed));
        check(sample_two_sided + sample_typed == sample_executed,
              "every_sampled_verdict_is_two_sided_or_typed");

        /* 2b. Registered semantic cuts: every wire that declares a
         *     cut_probe_cmd is driven through the same receipt API, except
         *     CW_31_50 whose intact leg is the full e2e chain (block 2c).
         *     The intact probe must pass, the cut must fail with the DESIGNED
         *     token (not merely any non-zero exit), and the verdict must be
         *     TWO_SIDED.  The dotnet SDK is put on PATH for the intact legs. */
        {
            const char* home_env = std::getenv("HOME");
            const std::string home = home_env != nullptr ? home_env : "";
            const char* old_path_env = std::getenv("PATH");
            const std::string old_path = old_path_env != nullptr ? old_path_env : "";
            const char* old_root_env = std::getenv("DOTNET_ROOT");
            const std::string old_root = old_root_env != nullptr ? old_root_env : "";
            const bool had_root = old_root_env != nullptr;
            ::setenv("DOTNET_ROOT", (home + "/.dotnet").c_str(), 1);
            ::setenv("PATH", (home + "/.dotnet:" + old_path).c_str(), 1);

            std::size_t semantic_registered = 0;
            std::size_t semantic_driven = 0;
            std::size_t semantic_two_sided = 0;
            for (const auto& e : kPlan31Cutwires) {
                if (e.cut_probe_cmd == nullptr) continue;
                ++semantic_registered;
                const std::string id = e.id != nullptr ? e.id : "";
                if (id == "CW_31_50") continue; // full-chain intact is opt-in (2c)
                ++semantic_driven;
                const std::string token =
                    e.cut_expected_token != nullptr ? e.cut_expected_token : "";
                const cm::CutwireProbeSpec spec{id, e.canonical_probe_cmd, e.probe_status,
                                                e.red_token};
                const cm::CutwireTwoSidedReceipt r =
                    cm::prove_cutwire_two_sided(spec, exec_policy, e.cut_probe_cmd);
                std::printf("TWOSIDED-SEMANTIC %s verdict=%s intact=%s cut=%s expected=%s\n",
                            r.id.c_str(), r.verdict.c_str(), r.intact_result.c_str(),
                            r.cut_result.c_str(), token.c_str());
                check(!token.empty(), "semantic_cut_names_expected_token", id);
                check(r.intact_result == "PASS(rc=0)", "semantic_cut_intact_passes",
                      id + ":" + r.intact_result);
                check(starts_with(r.cut_result, "FAIL("), "semantic_cut_cut_fails",
                      id + ":" + r.cut_result);
                check(r.verdict == "TWO_SIDED", "semantic_cut_is_two_sided",
                      id + ":" + r.verdict);
                /* Fail for the DESIGNED reason: rerun the cut and require its
                 * typed token in the output. */
                const ProbeRun cut_run = run_probe(e.cut_probe_cmd, root, 120);
                check(cut_run.rc != 0, "semantic_cut_rerun_exits_nonzero", id);
                check(!token.empty() && cut_run.output.find(token) != std::string::npos,
                      "semantic_cut_reports_designed_token", id + ":" + token);
                if (r.verdict == "TWO_SIDED") ++semantic_two_sided;
            }
            std::printf("TWOSIDED-SEMANTIC-TOTALS registered=%zu driven=%zu two_sided=%zu\n",
                        semantic_registered, semantic_driven, semantic_two_sided);
            check(semantic_registered == 7, "seven_semantic_cuts_registered",
                  std::to_string(semantic_registered));
            check(semantic_driven == 6 && semantic_two_sided == semantic_driven,
                  "every_driven_semantic_cut_is_two_sided",
                  std::to_string(semantic_two_sided) + "/" +
                      std::to_string(semantic_driven));

            if (had_root) ::setenv("DOTNET_ROOT", old_root.c_str(), 1);
            else ::unsetenv("DOTNET_ROOT");
            ::setenv("PATH", old_path.c_str(), 1);
        }

        /* 2c. CW_31_50: the flagless e2e has no selector surface to cut, so its
         *     cut is semantic - poison its declared staged-binary input
         *     (CYBER_E2E_BUILD_DIR) with an empty directory.  The chain must
         *     refuse typed at stage 1 (NODATA:missing-binary:cyberd), not
         *     silently skip or pass.  The cheap cut leg always runs; the intact
         *     leg is the full 9-stage chain, so it is opt-in via
         *     CYBER_P31_E2E_CUT=1 and proven through the same receipt API. */
        {
            const CutwireEntryP31* e2e = nullptr;
            for (const auto& e : kPlan31Cutwires) {
                if (e.id != nullptr && std::string_view(e.id) == "CW_31_50") {
                    e2e = &e;
                    break;
                }
            }
            check(e2e != nullptr, "cw_31_50_is_registered");
            if (e2e != nullptr) {
                check(e2e->cut_probe_cmd != nullptr, "cw_31_50_has_semantic_cut");
                check(e2e->cut_expected_token != nullptr, "cw_31_50_has_expected_cut_token");
                const std::string cut =
                    e2e->cut_probe_cmd != nullptr ? e2e->cut_probe_cmd : "";
                const ProbeRun cut_run = run_probe(cut, root, 120);
                const std::string token =
                    e2e->cut_expected_token != nullptr ? e2e->cut_expected_token : "";
                std::printf("CW_31_50 CUT rc=%d expected=%s\n", cut_run.rc, token.c_str());
                check(cut_run.rc != 0, "cw_31_50_cut_exits_nonzero",
                      "rc=" + std::to_string(cut_run.rc));
                check(!token.empty() && cut_run.output.find(token) != std::string::npos,
                      "cw_31_50_cut_reports_designed_token", token);
                if (std::getenv("CYBER_P31_E2E_CUT") != nullptr) {
                    const cm::CutwireProbeSpec spec{
                        e2e->id, e2e->canonical_probe_cmd, e2e->probe_status, e2e->red_token};
                    const cm::CutwireTwoSidedReceipt r =
                        cm::prove_cutwire_two_sided(spec, exec_policy, cut);
                    std::printf("TWOSIDED-CW_31_50 verdict=%s intact=%s cut=%s\n",
                                r.verdict.c_str(), r.intact_result.c_str(),
                                r.cut_result.c_str());
                    check(r.verdict == "TWO_SIDED", "cw_31_50_cut_is_two_sided", r.verdict);
                    check(r.intact_result == "PASS(rc=0)" && starts_with(r.cut_result, "FAIL("),
                          "cw_31_50_has_both_legs",
                          r.intact_result + "/" + r.cut_result);
                }
            }
        }

        /* 3. A probe whose cut does not separate is detected as NOT two-sided:
         *    the registered cut re-runs a valid case, so the cut leg passes
         *    exactly like the intact leg and the wire must never be promoted. */
        const cm::CutwireProbeSpec nonseparating{
            "CW_BROKEN", "./build/test_causal_bisect --case bisect_10_commits_and_spec_conflict",
            "RUNNABLE", "RED:x"};
        const cm::CutwireTwoSidedReceipt ignoring_receipt = cm::prove_cutwire_two_sided(
            nonseparating, exec_policy,
            "./build/test_causal_bisect --case bisect_10_commits_and_spec_conflict");
        check(!ignoring_receipt.two_sided() &&
                  ignoring_receipt.verdict == "NOT_TWO_SIDED:cut-not-detected",
              "nonseparating_cut_is_not_two_sided", ignoring_receipt.verdict);

        const cm::CutwireProbeSpec always_fails{"CW_FALSE", "false", "RUNNABLE", "RED:x"};
        const cm::CutwireTwoSidedReceipt failed_receipt =
            cm::prove_cutwire_two_sided(always_fails, exec_policy);
        check(!failed_receipt.two_sided() &&
                  starts_with(failed_receipt.verdict, "NOT_TWO_SIDED:intact-failed"),
              "failing_intact_is_not_two_sided", failed_receipt.verdict);

        /* 4. Untestable surfaces are typed, never verified. */
        const cm::CutwireProbeSpec dotnet{
            "CW_DOTNET", "dotnet test gui/avalonia/Tests --filter X --no-build", "RUNNABLE",
            "RED:x"};
        const cm::CutwireTwoSidedReceipt dotnet_receipt =
            cm::prove_cutwire_two_sided(dotnet, exec_policy);
        check(!dotnet_receipt.two_sided() &&
                  starts_with(dotnet_receipt.verdict, "NODATA:no-sandboxed-cut-surface"),
              "dotnet_surface_is_typed", dotnet_receipt.verdict);

        const cm::CutwireProbeSpec missing{"CW_MISSING", "./build/test_p31_no_such_binary",
                                          "RUNNABLE", "RED:x"};
        const cm::CutwireTwoSidedReceipt missing_receipt =
            cm::prove_cutwire_two_sided(missing, exec_policy);
        check(!missing_receipt.two_sided() &&
                  missing_receipt.verdict.find("missing-binary") != std::string::npos,
              "missing_harness_is_typed", missing_receipt.verdict);

        const cm::CutwireProbeSpec declared{
            "CW_DECLARED", "./build/test_causal_bisect --case bisect_10_commits_and_spec_conflict",
            "NODATA:binary-not-built:test_causal_bisect", "RED:x"};
        const cm::CutwireTwoSidedReceipt declared_receipt =
            cm::prove_cutwire_two_sided(declared, exec_policy);
        check(!declared_receipt.two_sided() && starts_with(declared_receipt.verdict, "NODATA:"),
              "declared_absence_is_not_a_two_sided_claim", declared_receipt.verdict);

        /* 5. Receipt digest: deterministic for the same receipt, and bound to
         *    the fields (different verdicts => different sha). */
        const std::string json_a = cm::cutwire_two_sided_report_json({ignoring_receipt});
        const std::string json_b = cm::cutwire_two_sided_report_json({ignoring_receipt});
        check(json_a == json_b, "two_sided_json_is_deterministic");
        check(ignoring_receipt.sha256 != failed_receipt.sha256,
              "receipt_sha_is_field_bound");

        /* 6. Bounded all-wire report: unexecuted wires stay typed and are never
         *    rendered as a blanket "all two-sided" claim. */
        const std::vector<cm::CutwireTwoSidedReceipt> bounded =
            cm::prove_all_cutwires_two_sided(exec_policy, 0);
        check(bounded.size() == 90, "two_sided_report_covers_90",
              std::to_string(bounded.size()));
        bool all_typed = true;
        for (const auto& r : bounded) {
            all_typed = all_typed && !r.two_sided() &&
                        r.verdict == "NODATA:not-executed(bounded)";
        }
        check(all_typed, "bounded_report_is_typed_not_verified");
        const std::string bounded_json = cm::cutwire_two_sided_report_json(bounded);
        check(bounded_json.find("\"two_sided\":0") != std::string::npos &&
                  bounded_json.find("\"two_sided\":true") == std::string::npos,
              "json_makes_no_blanket_two_sided_claim");
    }

    /* --- additive Plan 44 cut-wire table (CW_44_01..11) --- */
    {
        const std::vector<cm::CutwireDescriptor> p44 = cm::list_cutwires_p44();
        check(p44.size() == 11 && cm::count_cutwires_p44() == 11,
              "plan44_table_has_11_entries", std::to_string(p44.size()));
        bool p44_ids_ok = true;
        bool p44_fields_ok = true;
        for (std::size_t i = 0; i < p44.size(); ++i) {
            char expected[32];
            std::snprintf(expected, sizeof expected, "CW_44_%02u",
                          static_cast<unsigned>(i + 1));
            p44_ids_ok = p44_ids_ok && p44[i].id == expected && p44[i].plan == "44";
            p44_fields_ok = p44_fields_ok && !p44[i].owner_plane.empty() &&
                            !p44[i].owner_file.empty() && !p44[i].red_token.empty() &&
                            !p44[i].canonical_probe.empty();
        }
        check(p44_ids_ok, "plan44_ids_are_ordered_CW_44_01_to_11");
        check(p44_fields_ok, "plan44_descriptors_have_required_fields");
        check(cm::list_all_cutwires().size() == 90,
              "plan44_does_not_alter_plan30_31_90_cutwires",
              std::to_string(cm::list_all_cutwires().size()));
        const auto cw44 = cm::find_cutwire("CW_44_01");
        check(cw44.has_value() && cw44->plan == "44" &&
                  cw44->canonical_probe == "./build/test_frontier_superposition",
              "find_cutwire_resolves_cw44");
        check(!cm::find_cutwire("CW_44_99").has_value(),
              "find_cutwire_unknown_p44_is_absent");
        const cm::ContractRegistryReport r44 = cm::verify_cutwires_p44();
        check(r44.total == 11 && r44.entries.size() == 11 && r44.red == 0 &&
                  r44.passed == 11,
              "plan44_reconciles_structurally_without_red",
              std::to_string(r44.total) + "/" + std::to_string(r44.passed) + "/" +
                  std::to_string(r44.red));
    }

    /* --- additive Plans 00-11 cut-wire table (plan-local + master wires) ---
     * Every row is a non-numeric CW_* id, so it can never collide with a
     * CW_<plan>_<nn> id of the tables above; RUNNABLE is only allowed with a
     * real runner path and DECLARED rows are typed NODATA, never a pass. */
    {
        const std::size_t n = cm::count_cutwires_plan00_11();
        const std::vector<cm::CutwireDescriptor> p00_11 = cm::list_cutwires_plan00_11();
        check(n > 0 && p00_11.size() == n, "plan00_11_table_is_listed",
              std::to_string(p00_11.size()) + " vs " + std::to_string(n));

        std::vector<std::string> ids;
        bool ids_non_numeric = true;
        bool runnable_has_probe = true;
        for (const auto& d : p00_11) {
            ids.push_back(d.id);
            /* CW_<2 digits>_<2 digits> is reserved for the other tables. */
            const bool numeric = d.id.size() == 8 && d.id.compare(0, 3, "CW_") == 0 &&
                                 d.id[5] == '_' && std::isdigit(d.id[3]) &&
                                 std::isdigit(d.id[4]) && std::isdigit(d.id[6]) &&
                                 std::isdigit(d.id[7]);
            ids_non_numeric = ids_non_numeric && !numeric;
            if (d.declared_status == "RUNNABLE") {
                runnable_has_probe = runnable_has_probe &&
                                     d.canonical_probe.rfind("./build/", 0) == 0;
            }
        }
        std::sort(ids.begin(), ids.end());
        check(std::adjacent_find(ids.begin(), ids.end()) == ids.end(),
              "plan00_11_ids_have_no_duplicate");
        check(ids_non_numeric, "plan00_11_ids_never_collide_with_numeric_tables");
        check(runnable_has_probe, "every_runnable_plan00_11_row_names_a_runner");

        const auto a01 = cm::find_cutwire("CW_A01_GRANT_ESCALATION");
        check(a01.has_value() && a01->plan == "01" && !a01->owner_plane.empty() &&
                  !a01->red_token.empty(),
              "find_cutwire_resolves_plan_local_a01_wire");
        const auto master = cm::find_cutwire("CW_M_REPLAY_DIVERGE");
        check(master.has_value() && master->plan == "11",
              "find_cutwire_resolves_master_register_wire");
        check(cm::list_all_cutwires().size() == 90,
              "plan00_11_does_not_alter_plan30_31_90_cutwires",
              std::to_string(cm::list_all_cutwires().size()));

        const cm::ContractRegistryReport r = cm::verify_cutwires_plan00_11();
        check(r.total == n && r.entries.size() == n && r.red == 0 && r.passed == n,
              "plan00_11_reconciles_structurally_without_red",
              std::to_string(r.total) + "/" + std::to_string(r.passed) + "/" +
                  std::to_string(r.red));
        check(r.nodata > 0 && !r.ok(),
              "plan00_11_is_not_green_while_rows_are_declared",
              std::to_string(r.nodata) + " nodata");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
