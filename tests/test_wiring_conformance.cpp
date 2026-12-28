#include "cyber/wiring_conformance.hpp"

#include "cyber/core.hpp"
#include "harness_bin.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;
using namespace cyber::wiring;

int g_passed = 0;
int g_failed = 0;

bool check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
        return true;
    }
    ++g_failed;
    std::cerr << "[FAIL] " << message << "\n";
    return false;
}

bool read_text(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool write_text(const fs::path& path, std::string_view text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return out.good();
}

bool looks_like_root(const fs::path& dir) {
    std::error_code ec;
    return fs::is_regular_file(dir / "src/core/capability.cpp", ec) &&
           fs::is_regular_file(dir / "capabilities/registry.toml", ec);
}

fs::path find_repo_root() {
    if (const char* env = std::getenv("CYBER_REPO_ROOT");
        env != nullptr && env[0] != '\0') {
        const fs::path candidate(env);
        if (looks_like_root(candidate)) return candidate;
    }
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    while (!ec && !dir.empty()) {
        if (looks_like_root(dir)) return dir;
        const fs::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        dir = exe.parent_path();
        while (!dir.empty()) {
            if (looks_like_root(dir)) return dir;
            const fs::path parent = dir.parent_path();
            if (parent == dir) break;
            dir = parent;
        }
    }
    return {};
}

fs::path scratch_root(const std::string& tag) {
    const fs::path root = fs::path("/tmp/opencode") /
                          ("wiring_test_" + std::to_string(::getpid()) + "_" + tag);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    return root;
}

std::string replace_all(std::string text, std::string_view from, std::string_view to) {
    size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
    return text;
}

bool copy_relative(const fs::path& from_root, const fs::path& to_root,
                   const std::string& rel) {
    std::error_code ec;
    const fs::path dst = to_root / rel;
    fs::create_directories(dst.parent_path(), ec);
    fs::copy_file(from_root / rel, dst, fs::copy_options::overwrite_existing, ec);
    return !ec;
}

bool make_scratch_tree(const fs::path& repo, const fs::path& scratch) {
    static const char* kFiles[] = {
        "src/core/capability.cpp",
        "src/core/hardware.cpp",
        "src/core/resources.cpp",
        "src/surfaces/cyber_cli.cpp",
        "src/surfaces/cyberd.cpp",
        "src/surfaces/cyber_mcp.cpp",
        "src/storage/wal_engine.cpp",
        "src/control/governor.cpp",
        "src/control/autonomous_pipeline.cpp",
        "src/metrology/tost_pmu.cpp",
        "src/kg/rdf_projection.cpp",
        /* Production anchors bound by the extended call-path table. */
        "src/control/context_epoch.cpp",
        "src/cognitive/hnsw.cpp",
        "src/control/bottleneck.cpp",
        "src/control/tournament.cpp",
        "src/control/taste.cpp",
        "src/control/patch_engine.cpp",
        "src/adapter/agent_history.cpp",
        "src/storage/pcsr_graph.cpp",
        "src/control/cpn_fsm.cpp",
        "src/control/leases_commit.cpp",
        "include/cyber/statistics.hpp",
        "src/control/conversation.cpp",
        "src/control/self_model.cpp",
        "src/sandbox/landlock_sandbox.cpp",
        "src/fortress/fortress_engines.cpp",
        "src/cognitive/gnn_avx2.cpp",
        "src/adapter/workspace_index.cpp",
        "capabilities/registry.toml",
    };
    for (const char* rel : kFiles) {
        if (!copy_relative(repo, scratch, rel)) return false;
    }
    return true;
}

bool has_finding_prefix(const RegistryReport& report, std::string_view prefix) {
    for (const auto& finding : report.findings) {
        if (finding.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool has_verdict_prefix(const RegistryReport& report, std::string_view prefix) {
    return report.verdict.rfind(prefix, 0) == 0;
}

/* --------------------------------------------------------------- tests --- */

bool test_registry_parses_and_verifies() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root with capability.cpp + registry.toml not found"))
        return false;
    OracleOptions options;
    options.repo_root = repo.string();
    const RegistryReport report = verify_registry(options);
    const std::string detail = " verdict=" + report.verdict +
                               " findings=" + std::to_string(report.findings.size());
    if (!check(report.ok, "registry oracle passes" + detail)) return false;
    if (!check(report.verdict == "OK", "verdict is OK" + detail)) return false;
    if (!check(report.registry_sha256.size() == 64, "registry_sha256 is 64 hex")) return false;
    for (const char c : report.registry_sha256) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return check(false, "registry_sha256 is lowercase hex");
        }
    }
    if (!check(report.entries >= 60, "registry enumerates all capability ids")) return false;
    if (!check(report.entries == report.inventory_capabilities.size(),
               "registry count equals discovered inventory")) return false;
    if (!check(report.verified_call_paths >= 10,
               "meaningful call-path hash subset is verified")) return false;
    if (!check(report.unbound_call_paths > 0,
               "unbound entries are reported honestly as NODATA")) return false;
    if (!check(report.findings.empty(), "registry oracle has zero findings")) return false;
    if (!check(report.capabilities.size() == report.entries,
               "every registry entry has a verdict")) return false;
    for (const auto& ep : shipped_entry_points()) {
        bool covered = false;
        for (const auto& entry : report.shipped_entry_points) {
            if (entry == ep) covered = true;
        }
        if (!check(covered, "shipped entry point listed: " + ep)) return false;
    }
    return true;
}

bool test_canonical_sha_is_order_independent() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    std::string text;
    if (!check(read_text(repo / "capabilities/registry.toml", text),
               "read registry.toml")) {
        return false;
    }
    std::vector<std::string> errors;
    const auto entries = parse_registry_toml(text, &errors);
    if (!check(errors.empty(), "registry TOML parses")) return false;
    auto reversed = entries;
    std::reverse(reversed.begin(), reversed.end());
    if (!check(registry_sha256(entries) == registry_sha256(reversed),
               "canonical registry sha is independent of entry order")) {
        return false;
    }
    const std::string canonical = canonical_registry_json(entries);
    if (!check(cyber::core::sha256_hex(canonical) == registry_sha256(entries),
               "registry_sha256 is sha256(canonical_registry_json)")) {
        return false;
    }
    return true;
}

bool test_hash_mismatch_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    std::string text;
    if (!check(read_text(repo / "capabilities/registry.toml", text),
               "read registry.toml")) {
        return false;
    }
    const std::string needle = "call_path_hash = \"sha256:";
    const size_t pos = text.find(needle);
    if (!check(pos != std::string::npos, "registry has a sha256 call_path_hash")) {
        return false;
    }
    const size_t hex_pos = pos + needle.size();
    text[hex_pos] = text[hex_pos] == '0' ? '1' : '0';
    const fs::path scratch = scratch_root("hash_mismatch");
    const fs::path bad_registry = scratch / "registry_bad.toml";
    if (!check(write_text(bad_registry, text), "write tampered registry")) return false;

    OracleOptions options;
    options.repo_root = repo.string();
    options.registry_path = bad_registry.string();
    const RegistryReport report = verify_registry(options);
    if (!check(!report.ok, "tampered call_path_hash is rejected")) return false;
    if (!check(has_verdict_prefix(report, "RED:call-path-hash-mismatch"),
               "tampered hash yields RED:call-path-hash-mismatch, got " + report.verdict)) {
        return false;
    }
    return true;
}

bool test_missing_or_unknown_capability_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    options.inventory = discover_capability_inventory(repo.string());
    if (!check(!options.inventory.empty(), "inventory discovery non-empty")) return false;

    OracleOptions missing = options;
    missing.inventory.push_back("no.such.capability");
    const RegistryReport missing_report = verify_registry(missing);
    if (!check(!missing_report.ok, "missing registry entry rejected")) return false;
    if (!check(has_finding_prefix(missing_report, "RED:registry-incomplete:no.such.capability"),
               "missing capability yields RED:registry-incomplete")) {
        return false;
    }

    OracleOptions extra = options;
    extra.inventory.erase(extra.inventory.begin());
    const RegistryReport extra_report = verify_registry(extra);
    if (!check(!extra_report.ok, "unknown registry entry rejected")) return false;
    if (!check(has_finding_prefix(extra_report, "RED:registry-unknown:"),
               "unknown capability yields RED:registry-unknown")) {
        return false;
    }
    return true;
}

bool test_missing_registry_is_nodata() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path missing = scratch_root("missing_registry") / "absent.toml";
    OracleOptions options;
    options.repo_root = repo.string();
    options.registry_path = missing.string();
    const RegistryReport report = verify_registry(options);
    if (!check(!report.ok, "missing registry is not ok")) return false;
    if (!check(has_verdict_prefix(report, "NODATA:registry-missing"),
               "missing registry yields NODATA:registry-missing, got " + report.verdict)) {
        return false;
    }
    return true;
}

bool test_malformed_registry_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path scratch = scratch_root("malformed");
    const fs::path bad = scratch / "malformed.toml";
    if (!check(write_text(bad, "not a toml table\n"), "write malformed registry")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    options.registry_path = bad.string();
    const RegistryReport report = verify_registry(options);
    if (!check(!report.ok, "malformed registry is not ok")) return false;
    if (!check(has_verdict_prefix(report, "RED:registry-malformed"),
               "malformed registry yields RED:registry-malformed, got " + report.verdict)) {
        return false;
    }
    return true;
}

bool test_unwired_source_mutation_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path scratch = scratch_root("source_mutation");
    if (!check(make_scratch_tree(repo, scratch), "copy scratch source tree")) return false;

    OracleOptions options;
    options.repo_root = scratch.string();
    const RegistryReport baseline = verify_registry(options);
    if (!check(baseline.ok, "scratch baseline registry passes: " + baseline.verdict)) {
        return false;
    }

    const fs::path surface = scratch / "src/surfaces/cyberd.cpp";
    std::string text;
    if (!check(read_text(surface, text), "read scratch cyberd.cpp")) return false;
    text = replace_all(text, "record_pipeline_canary", "record_pipeline_removed");
    if (!check(write_text(surface, text), "write mutated cyberd.cpp")) return false;

    const RegistryReport mutated = verify_registry(options);
    if (!check(!mutated.ok, "mutation removing pipeline canary is RED")) return false;
    if (!check(has_finding_prefix(mutated, "RED:call-path-hash-mismatch") ||
                   has_finding_prefix(mutated, "RED:call-path-unwired"),
               "removed call path yields RED hash/unwired finding, got " + mutated.verdict)) {
        return false;
    }
    return true;
}

bool test_binary_evidence_binds_shipped_binaries() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path bin_dir = test_support::self_exe_dir();
    std::error_code ec;
    if (!fs::is_regular_file(bin_dir / "cyber", ec) ||
        !fs::is_regular_file(bin_dir / "cyberd", ec) ||
        !fs::is_regular_file(bin_dir / "cyber-mcp", ec)) {
        std::cout << "[NODATA] binary evidence not checked: shipped binaries absent from "
                  << bin_dir.string() << "\n";
        return true;
    }
    OracleOptions options;
    options.repo_root = repo.string();
    options.binary_dir = bin_dir.string();
    const RegistryReport report = verify_registry(options);
    if (!check(report.ok, "binary evidence oracle passes: " + report.verdict)) return false;
    return true;
}

/* Every declared sha256 must equal the oracle's recomputation; every NODATA
 * entry must stay unverified (no entry is proven by declaration alone). */
bool test_every_declared_hash_is_machine_verified() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    const RegistryReport report = verify_registry(options);
    if (!check(report.ok, "registry oracle passes: " + report.verdict)) return false;

    size_t declared_sha = 0;
    size_t declared_nodata = 0;
    for (const auto& cap : report.capabilities) {
        if (cap.declared_hash.rfind("sha256:", 0) == 0) {
            ++declared_sha;
            if (!check(cap.hash_verified, "declared hash machine-verified: " +
                                              cap.capability_id)) {
                return false;
            }
            if (!check(cap.computed_hash == cap.declared_hash,
                       "computed hash equals declared hash: " + cap.capability_id)) {
                return false;
            }
        } else {
            ++declared_nodata;
            if (!check(!cap.hash_verified,
                       "unbound entry is not silently verified: " + cap.capability_id)) {
                return false;
            }
        }
    }
    if (!check(declared_sha >= 25,
               "at least 25 production call paths are bound, got " +
                   std::to_string(declared_sha))) {
        return false;
    }
    if (!check(report.verified_call_paths == declared_sha,
               "verified_call_paths equals declared sha count")) {
        return false;
    }
    if (!check(report.unbound_call_paths == declared_nodata,
               "unbound_call_paths equals declared NODATA count")) {
        return false;
    }
    if (!check(declared_nodata > 0, "remaining unbound capabilities stay NODATA")) {
        return false;
    }
    return true;
}

/* A stale hash (anchor source changed after the hash was computed) is RED. */
bool test_stale_call_path_hash_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path scratch = scratch_root("stale_anchor");
    if (!check(make_scratch_tree(repo, scratch), "copy scratch source tree")) return false;

    OracleOptions options;
    options.repo_root = scratch.string();
    if (!check(verify_registry(options).ok, "scratch baseline registry passes")) return false;

    const fs::path impl = scratch / "src/control/context_epoch.cpp";
    std::string text;
    if (!check(read_text(impl, text), "read scratch context_epoch.cpp")) return false;
    text = replace_all(text, "ContextEpochStore", "ContextEpochStoreStale");
    if (!check(write_text(impl, text), "write mutated context_epoch.cpp")) return false;

    const RegistryReport mutated = verify_registry(options);
    if (!check(!mutated.ok, "stale anchor hash is RED")) return false;
    if (!check(has_finding_prefix(mutated, "RED:call-path-hash-mismatch"),
               "stale anchor yields RED:call-path-hash-mismatch, got " + mutated.verdict)) {
        return false;
    }
    return true;
}

/* Locate one capability entry and replace a field value inside it only. */
std::string mutate_entry_field(std::string text, std::string_view capability_id,
                               std::string_view from, std::string_view to) {
    const std::string id_line = "capability_id = \"" + std::string(capability_id) + "\"";
    const size_t start = text.find(id_line);
    if (start == std::string::npos) return {};
    const size_t next = text.find("[[capability]]", start + id_line.size());
    const size_t pos = text.find(from, start);
    if (pos == std::string::npos || (next != std::string::npos && pos > next)) return {};
    text.replace(pos, from.size(), to);
    return text;
}

/* REQ-A24-02: test-only/unbound capabilities can never be admissible (S2+S3). */
bool test_test_only_capability_cannot_claim_proven() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    std::string text;
    if (!check(read_text(repo / "capabilities/registry.toml", text),
               "read registry.toml")) {
        return false;
    }
    /* fleet.subq_provider is retired and has no production call path binding. */
    const std::string sha =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    std::string forged = mutate_entry_field(text, "fleet.subq_provider",
                                            "call_path_hash = \"NODATA:not-bound\"",
                                            "call_path_hash = \"" + sha + "\"");
    forged = mutate_entry_field(forged, "fleet.subq_provider",
                                "status = \"NOD\"", "status = \"S2+S3\"");
    forged = mutate_entry_field(forged, "fleet.subq_provider",
                                "nodata_reason = \"external-not-verified\"",
                                "nodata_reason = \"\"");
    if (!check(!forged.empty() && forged != text, "forge test-only entry")) return false;

    const fs::path scratch = scratch_root("test_only_proven");
    const fs::path bad_registry = scratch / "registry_bad.toml";
    if (!check(write_text(bad_registry, forged), "write forged registry")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    options.registry_path = bad_registry.string();
    const RegistryReport forged_report = verify_registry(options);
    if (!check(!forged_report.ok, "test-only S2+S3 claim is rejected")) return false;
    if (!check(has_finding_prefix(forged_report, "RED:call-path-anchor-unknown") ||
                   has_finding_prefix(forged_report, "RED:req-a24-02"),
               "test-only claim yields RED, got " + forged_report.verdict)) {
        return false;
    }

    /* Even keeping the honest NODATA hash, claiming S2+S3 is RED. */
    std::string status_only = mutate_entry_field(text, "fleet.subq_provider",
                                                "status = \"NOD\"",
                                                "status = \"S2+S3\"");
    status_only = mutate_entry_field(status_only, "fleet.subq_provider",
                                     "nodata_reason = \"external-not-verified\"",
                                     "nodata_reason = \"\"");
    if (!check(!status_only.empty() && status_only != text, "forge status-only entry")) {
        return false;
    }
    const fs::path status_registry = scratch / "registry_status.toml";
    if (!check(write_text(status_registry, status_only), "write status-only registry")) {
        return false;
    }
    options.registry_path = status_registry.string();
    const RegistryReport status_report = verify_registry(options);
    if (!check(!status_report.ok, "unbound S2+S3 claim is rejected")) return false;
    if (!check(has_finding_prefix(status_report,
                                  "RED:non-nod-status-without-call-path-hash") ||
                   has_finding_prefix(status_report, "RED:req-a24-02"),
               "unbound S2+S3 yields RED, got " + status_report.verdict)) {
        return false;
    }
    return true;
}

/* registry_sha256 is fully determined by the canonical registry content. */
bool test_registry_sha256_determinism() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    std::string text;
    if (!check(read_text(repo / "capabilities/registry.toml", text),
               "read registry.toml")) {
        return false;
    }
    std::vector<std::string> errors;
    const auto first = parse_registry_toml(text, &errors);
    if (!check(errors.empty(), "registry parses")) return false;
    const auto second = parse_registry_toml(text, &errors);
    if (!check(errors.empty(), "registry parses twice")) return false;
    if (!check(registry_sha256(first) == registry_sha256(second),
               "registry_sha256 is deterministic across parses")) {
        return false;
    }
    if (!check(canonical_registry_json(first) == canonical_registry_json(second),
               "canonical registry JSON is deterministic")) {
        return false;
    }
    auto changed = first;
    if (!check(!changed.empty(), "registry has entries")) return false;
    changed.front().status = changed.front().status == "NOD" ? "S1" : "NOD";
    if (!check(registry_sha256(changed) != registry_sha256(first),
               "registry_sha256 changes when content changes")) {
        return false;
    }
    return true;
}

/* ------------------------------------------- language boundary (Plan 24) --- */

fs::path make_language_scratch(const std::string& tag) {
    const fs::path root = scratch_root("lang_" + tag);
    write_text(root / "src/core/demo.cpp", "int demo() { return 0; }\n");
    write_text(root / "include/cyber/demo.hpp", "#pragma once\n");
    write_text(root / "gui/avalonia/Program.cs", "class Program {}\n");
    write_text(root / "scripts/verify/verify_p6_ledger.py",
               "#!/usr/bin/env python3\nprint('external verification tool')\n");
    write_text(root / "scripts/verify/helper.sh",
               "#!/usr/bin/env bash\necho external\n");
    write_text(root / "gui/cyberui/tests/check_abi_exports.sh",
               "#!/usr/bin/env bash\necho test helper\n");
    return root;
}

/* The shipped-allowlist check is about the modules a product binary links.
 * A sanitizer-instrumented test executable additionally links the sanitizer
 * runtime (libasan/libubsan), which is never part of a shipped binary and is
 * not on the production allowlist. Under ASan/TSan use a plain allowed ELF
 * (/bin/true: libc only) as the fixture so the test still checks the real
 * rule instead of sanitizer instrumentation noise. */
fs::path allowed_binary_source() {
    std::error_code ec;
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    const fs::path plain = "/bin/true";
    if (fs::is_regular_file(plain, ec)) return plain;
#endif
    return fs::read_symlink("/proc/self/exe", ec);
}

/* A scratch binary dir containing allowed ELF binaries under the shipped
 * names: copies of an allowed C/C++ executable. */
fs::path make_allowed_binary_dir(const std::string& tag, bool with_fake_shipped) {
    const fs::path dir = scratch_root("lang_bins_" + tag);
    std::error_code ec;
    const fs::path self = allowed_binary_source();
    if (self.empty() || !fs::is_regular_file(self, ec)) return {};
    fs::create_directories(dir, ec);
    for (const char* name : {"cyber", "cyberd", "cyber-mcp"}) {
        if (!with_fake_shipped && std::string(name) == "cyber") {
            /* deliberately omit one shipped binary when requested */
            continue;
        }
        fs::copy_file(self, dir / name, fs::copy_options::overwrite_existing, ec);
        if (ec) return {};
    }
    return dir;
}

bool lb_has_finding(const LanguageBoundaryReport& report, std::string_view prefix) {
    for (const auto& finding : report.findings) {
        if (finding.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

bool lb_contains(const std::vector<std::string>& values, std::string_view needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

bool test_language_boundary_allowed_and_nodata() {
    const fs::path repo = make_language_scratch("allowed");
    const fs::path bin_dir = make_allowed_binary_dir("allowed", true);
    if (!check(!bin_dir.empty(), "allowed scratch binary dir created")) return false;

    LanguageBoundaryOptions options;
    options.repo_root = repo.string();
    options.binary_dir = bin_dir.string();
    const LanguageBoundaryReport ok_report = check_language_boundary(options);
    if (!check(ok_report.ok, "allowed C++/C# tree + allowed binaries passes: " +
                                 ok_report.verdict)) {
        return false;
    }
    if (!check(ok_report.verdict == "OK", "allowed verdict is OK")) return false;
    if (!check(ok_report.control_plane_files >= 3, "control-plane files counted")) {
        return false;
    }
    if (!check(ok_report.scanned_binaries >= 3, "three shipped binaries scanned")) {
        return false;
    }
    if (!check(ok_report.external_tool_files >= 3,
               "scripts/ and gui tests classified external")) {
        return false;
    }
    if (!check(lb_contains(ok_report.external_tools,
                           "scripts/verify/verify_p6_ledger.py"),
               "python script classified external verification tool")) {
        return false;
    }
    if (!check(lb_contains(ok_report.external_tools,
                           "scripts/verify/helper.sh"),
               "shell script classified external verification tool")) {
        return false;
    }
    if (!check(lb_contains(ok_report.external_tools,
                           "gui/cyberui/tests/check_abi_exports.sh"),
               "test helper shell script classified external")) {
        return false;
    }
    if (!check(ok_report.disallowed_sources.empty() && ok_report.disallowed_modules.empty(),
               "allowed tree has no disallowed source/module")) {
        return false;
    }
    if (!check(ok_report.content_sha256.size() == 64 &&
                   ok_report.allowlist_sha256.size() == 64,
               "language-boundary content/allowlist SHAs are present")) {
        return false;
    }
    if (!check(ok_report.json.find("\"schema\":\"cyber.language_boundary.v1\"") !=
                   std::string::npos,
               "language-boundary JSON schema tag present")) {
        return false;
    }

    /* No binaries: fail closed with typed NODATA, never a pass. */
    LanguageBoundaryOptions static_options;
    static_options.repo_root = repo.string();
    const LanguageBoundaryReport nodata_report =
        check_language_boundary(static_options);
    if (!check(!nodata_report.ok, "absent binaries report is not ok")) return false;
    if (!check(nodata_report.verdict.rfind("NODATA:binaries-absent", 0) == 0,
               "absent binaries yields NODATA:binaries-absent, got " +
                   nodata_report.verdict)) {
        return false;
    }
    if (!check(nodata_report.disallowed_sources.empty() &&
                   nodata_report.disallowed_modules.empty(),
               "absent binaries does not invent disallowed modules")) {
        return false;
    }
    if (!check(lb_contains(nodata_report.external_tools,
                           "scripts/verify/verify_p6_ledger.py"),
               "static scan still classifies scripts external")) {
        return false;
    }

    /* Partially absent shipped binaries: still typed NODATA. */
    const fs::path partial_bin = make_allowed_binary_dir("partial", false);
    if (!check(!partial_bin.empty(), "partial scratch binary dir created")) {
        return false;
    }
    LanguageBoundaryOptions partial_options;
    partial_options.repo_root = repo.string();
    partial_options.binary_dir = partial_bin.string();
    const LanguageBoundaryReport partial_report =
        check_language_boundary(partial_options);
    if (!check(!partial_report.ok, "missing shipped binary is not ok")) return false;
    if (!check(partial_report.verdict.rfind("NODATA:binary-absent:cyber", 0) == 0,
               "missing cyber yields NODATA:binary-absent:cyber, got " +
                   partial_report.verdict)) {
        return false;
    }
    if (!check(lb_contains(partial_report.binaries_absent, "cyber"),
               "partial report lists absent binary")) {
        return false;
    }
    return true;
}

bool test_language_boundary_injected_module_is_red() {
    const fs::path repo = make_language_scratch("inject");
    const fs::path bin_dir = make_allowed_binary_dir("inject", true);
    if (!check(!bin_dir.empty(), "inject scratch binary dir created")) return false;

    LanguageBoundaryOptions baseline;
    baseline.repo_root = repo.string();
    baseline.binary_dir = bin_dir.string();
    if (!check(check_language_boundary(baseline).ok,
               "baseline before injection passes")) {
        return false;
    }

    static const char* kInjected[] = {
        "/usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0",
        "libnode.so.108",
        "/opt/java/lib/libjvm.so",
        "/usr/lib/libruby.so.3.2",
    };
    for (const char* module : kInjected) {
        LanguageBoundaryOptions injected = baseline;
        injected.injected_modules = {module};
        const LanguageBoundaryReport report = check_language_boundary(injected);
        if (!check(!report.ok, std::string("injected module rejected: ") + module)) {
            return false;
        }
        if (!check(report.verdict.rfind(
                       "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:disallowed-linked-runtime:",
                       0) == 0,
                   std::string("injected disallowed module yields typed RED for ") +
                       module + ", got " + report.verdict)) {
            return false;
        }
        if (!check(!report.disallowed_modules.empty(),
                   "disallowed module recorded for " + std::string(module))) {
            return false;
        }
        bool origin_injected = false;
        for (const auto& rec : report.modules) {
            if (rec.origin == "injected" && rec.verdict.rfind("RED:", 0) == 0) {
                origin_injected = true;
            }
        }
        if (!check(origin_injected, "injected module has RED module record")) {
            return false;
        }
    }

    /* Unlisted (drift) module is also fail-closed RED. */
    LanguageBoundaryOptions unknown = baseline;
    unknown.injected_modules = {"libmystery_runtime.so.9"};
    const LanguageBoundaryReport unknown_report = check_language_boundary(unknown);
    if (!check(!unknown_report.ok, "unlisted module rejected")) return false;
    if (!check(lb_has_finding(unknown_report,
                              "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:module-not-allowlisted:"),
               "unlisted module yields RED:module-not-allowlisted, got " +
                   unknown_report.verdict)) {
        return false;
    }

    /* Injected disallowed module is RED even when binaries are absent. */
    LanguageBoundaryOptions absent_injected;
    absent_injected.repo_root = repo.string();
    absent_injected.injected_modules = {"/usr/lib/libpython3.12.so.1.0"};
    const LanguageBoundaryReport absent_report =
        check_language_boundary(absent_injected);
    if (!check(!absent_report.ok, "injected module without binaries is not ok")) {
        return false;
    }
    if (!check(absent_report.verdict.rfind(
                   "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:disallowed-linked-runtime:",
                   0) == 0,
               "RED takes precedence over absent-binary NODATA, got " +
                   absent_report.verdict)) {
        return false;
    }

    /* Explicit allowlisting a foreign runtime never overrides the boundary. */
    LanguageBoundaryOptions allowed_override = baseline;
    allowed_override.allowlist = builtin_library_allowlist();
    allowed_override.allowlist.push_back("libpython3.12.so.1.0");
    allowed_override.injected_modules = {"libpython3.12.so.1.0"};
    const LanguageBoundaryReport override_report =
        check_language_boundary(allowed_override);
    if (!check(!override_report.ok,
               "allowlisting libpython cannot bypass foreign-runtime RED")) {
        return false;
    }
    if (!check(override_report.verdict.rfind(
                   "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:disallowed-linked-runtime:",
                   0) == 0,
               "foreign runtime checked before allowlist")) {
        return false;
    }
    return true;
}

bool test_language_boundary_sources_red_scripts_external() {
    const fs::path repo = make_language_scratch("sources");
    const fs::path bin_dir = make_allowed_binary_dir("sources", true);
    if (!check(!bin_dir.empty(), "sources scratch binary dir created")) return false;

    LanguageBoundaryOptions options;
    options.repo_root = repo.string();
    options.binary_dir = bin_dir.string();
    if (!check(check_language_boundary(options).ok,
               "scripts-only external tree passes before source injection")) {
        return false;
    }

    write_text(repo / "src/tools/bad.py", "print('foreign control-plane source')\n");
    write_text(repo / "src/tools/runner", "#!/usr/bin/env node\nconsole.log('x');\n");
    const LanguageBoundaryReport report = check_language_boundary(options);
    if (!check(!report.ok, "foreign control-plane source is RED")) return false;
    if (!check(lb_contains(report.disallowed_sources, "src/tools/bad.py"),
               "python source under src classified disallowed")) {
        return false;
    }
    if (!check(lb_contains(report.disallowed_sources, "src/tools/runner"),
               "extensionless node shebang source under src classified disallowed")) {
        return false;
    }
    if (!check(lb_has_finding(
                   report,
                   "RED:CW_A24_NON_CPP_CS_CONTROL_PLANE:control-plane-source:src/tools/bad.py:python"),
               "python source yields typed RED finding, got " + report.verdict)) {
        return false;
    }
    if (!check(lb_contains(report.external_tools,
                           "scripts/verify/verify_p6_ledger.py"),
               "scripts python stays external even when src python is RED")) {
        return false;
    }
    return true;
}

bool test_language_boundary_allowlist_no_secrets() {
    const fs::path repo = make_language_scratch("secrets");
    const fs::path bin_dir = make_allowed_binary_dir("secrets", true);
    if (!check(!bin_dir.empty(), "secrets scratch binary dir created")) return false;

    LanguageBoundaryOptions options;
    options.repo_root = repo.string();
    options.binary_dir = bin_dir.string();
    const LanguageBoundaryReport base = check_language_boundary(options);
    if (!check(base.ok, "baseline allowlist passes: " + base.verdict)) return false;
    if (!check(!base.allowlist.empty(), "builtin allowlist is non-empty")) return false;
    for (const std::string& entry : base.allowlist) {
        if (!check(entry.find('/') == std::string::npos &&
                       entry.find('\\') == std::string::npos &&
                       entry.find('=') == std::string::npos,
                   "allowlist entry has no path/credential separator: " + entry)) {
            return false;
        }
    }

    static const char* kPlanted = "ghp_R74SUPERSECRETTOKENVALUE";
    write_text(repo / "scripts/verify/secret_note.sh",
               std::string("#!/usr/bin/env bash\n# ") + kPlanted + "\n");

    LanguageBoundaryOptions bad = options;
    bad.allowlist = {"libc.so.6", "token=" + std::string(kPlanted),
                     "sk-r74secret", "/usr/lib/libpython3.12.so.1.0"};
    const LanguageBoundaryReport report = check_language_boundary(bad);
    if (!check(!report.ok, "secret/path allowlist entries are rejected")) return false;
    if (!check(lb_has_finding(report, "RED:allowlist-invalid:index=1:reason=secret-like") ||
                   lb_has_finding(report,
                                  "RED:allowlist-invalid:index=1:reason=credential-separator"),
               "token allowlist entry yields RED:allowlist-invalid")) {
        return false;
    }
    if (!check(report.allowlist.size() == 1 && report.allowlist.front() == "libc.so.6",
               "only valid allowlist entry is reported")) {
        return false;
    }
    if (!check(report.json.find(kPlanted) == std::string::npos &&
                   report.json.find("sk-r74secret") == std::string::npos &&
                   report.json.find("/usr/lib/libpython") == std::string::npos,
               "invalid allowlist values are never echoed in JSON")) {
        return false;
    }

    /* Script contents are never read into the report. */
    const LanguageBoundaryReport clean = check_language_boundary(options);
    if (!check(clean.json.find(kPlanted) == std::string::npos,
               "report JSON never echoes script file contents")) {
        return false;
    }
    if (!check(lb_contains(clean.external_tools, "scripts/verify/secret_note.sh"),
               "planted script is still classified external")) {
        return false;
    }
    return true;
}

bool test_language_boundary_determinism_and_repo() {
    const fs::path repo = make_language_scratch("determinism");
    const fs::path bin_dir = make_allowed_binary_dir("determinism", true);
    if (!check(!bin_dir.empty(), "determinism scratch binary dir created")) return false;
    LanguageBoundaryOptions options;
    options.repo_root = repo.string();
    options.binary_dir = bin_dir.string();
    const LanguageBoundaryReport first = check_language_boundary(options);
    const LanguageBoundaryReport second = check_language_boundary(options);
    if (!check(first.ok && second.ok, "determinism baseline passes")) return false;
    if (!check(first.content_sha256 == second.content_sha256,
               "content_sha256 deterministic across runs")) {
        return false;
    }
    if (!check(first.allowlist_sha256 == second.allowlist_sha256,
               "allowlist_sha256 deterministic across runs")) {
        return false;
    }
    if (!check(first.json == second.json, "result JSON deterministic across runs")) {
        return false;
    }
    /* Injected module order does not change the canonical digest. */
    LanguageBoundaryOptions inj_a = options;
    inj_a.injected_modules = {"libnode.so.108", "libpython3.12.so.1.0"};
    LanguageBoundaryOptions inj_b = options;
    inj_b.injected_modules = {"libpython3.12.so.1.0", "libnode.so.108"};
    const LanguageBoundaryReport a = check_language_boundary(inj_a);
    const LanguageBoundaryReport b = check_language_boundary(inj_b);
    if (!check(a.content_sha256 == b.content_sha256,
               "content_sha256 independent of injected module order")) {
        return false;
    }
    /* Adding an external script changes the digest but never fails the check. */
    write_text(repo / "scripts/verify/extra_tool.py", "print('external')\n");
    const LanguageBoundaryReport third = check_language_boundary(options);
    if (!check(third.ok, "adding external script keeps boundary OK")) return false;
    if (!check(third.content_sha256 != first.content_sha256,
               "content_sha256 changes when external tool set changes")) {
        return false;
    }

    /* Real repository scan: no control-plane foreign source; scripts external. */
    const fs::path real_repo = find_repo_root();
    if (!check(!real_repo.empty(), "real repo root found for boundary scan")) {
        return false;
    }
    LanguageBoundaryOptions real;
    real.repo_root = real_repo.string();
    real.binary_dir = test_support::self_exe_dir().string();
    const LanguageBoundaryReport real_report = check_language_boundary(real);
    if (!check(real_report.disallowed_sources.empty(),
               "real repo has zero disallowed control-plane sources: " +
                   (real_report.disallowed_sources.empty()
                        ? std::string("none")
                        : real_report.disallowed_sources.front()))) {
        return false;
    }
    if (!check(lb_contains(real_report.external_tools,
                           "scripts/verify/verify_p6_ledger.py") &&
                   lb_contains(real_report.external_tools,
                               "scripts/cyber_llama_dev_mode.sh"),
               "real repo scripts/** classified external verification tools")) {
        return false;
    }
    if (!check(real_report.verdict == "OK" ||
                   real_report.verdict.rfind("NODATA:", 0) == 0,
               "real repo boundary is OK or typed NODATA, got " +
                   real_report.verdict)) {
        return false;
    }
    return true;
}

/* Plan 24 PH-C closure: every frontier canary capability is bound to the
 * shipped self-check call path and the closure state is pinned. */
bool test_frontier_canary_call_paths_are_bound() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    const RegistryReport report = verify_registry(options);
    if (!check(report.ok, "registry oracle passes: " + report.verdict)) return false;

    static const char* kFrontierIds[] = {
        "belief.state", "repair.clause_mask", "verify.energy_vector",
        "control.bridge_elicitation", "experiment.receipt_validator",
        "control.homeostatic_governor", "kg.workspace_sheaf",
        "cognitive.sheaf_efe_forager", "frontier.planner_nb_tropical",
        "frontier.tempering_sampler", "bridge.procrustes_avx2",
        "bridge.gw_ot_align", "bridge.writeback_firewall",
        "bridge.tier_a_libllama", "bridge.metrology_judge",
        "cognitive.knowledge_mobilizer", "cognitive.dual_mode_chat",
        "frontier.dm_vne", "frontier.sb_qubo", "frontier.lorentz_index",
        "reason.causal_engine", "physics.syntergic_ghrr",
        "control.recursive_engine", "frontier.superposition",
        "frontier.mi_coupling", "control.adaptive_intelligence_tuner",
        "control.quiet_hours_dev_mode", "frontier.tensor_train_mps",
        "geometry.dimensionality",
    };
    size_t frontier = 0;
    for (const char* id : kFrontierIds) {
        bool found = false;
        bool verified = false;
        for (const auto& cap : report.capabilities) {
            if (cap.capability_id != id) continue;
            found = true;
            verified = cap.hash_verified;
        }
        if (!check(found, std::string("frontier capability registered: ") + id)) return false;
        if (!check(verified, std::string("frontier capability bound and verified: ") + id)) {
            return false;
        }
        ++frontier;
    }
    if (!check(frontier == 29, "29 frontier canary capabilities listed")) return false;
    if (!check(report.verified_call_paths == 60,
               "60 production call paths verified, got " +
                   std::to_string(report.verified_call_paths))) {
        return false;
    }
    if (!check(report.unbound_call_paths == 4,
               "4 capabilities remain honestly unbound, got " +
                   std::to_string(report.unbound_call_paths))) {
        return false;
    }

    /* Anchor shape (sampled): shipped entry point + real canary, never a test. */
    std::string text;
    if (!check(read_text(repo / "capabilities/registry.toml", text),
               "read registry.toml")) {
        return false;
    }
    std::vector<std::string> errors;
    const auto entries = parse_registry_toml(text, &errors);
    if (!check(errors.empty(), "registry parses")) return false;
    size_t sampled = 0;
    for (const auto& entry : entries) {
        if (entry.capability_id != "belief.state" &&
            entry.capability_id != "frontier.tensor_train_mps" &&
            entry.capability_id != "geometry.dimensionality") {
            continue;
        }
        const CallPathEvidence evidence = compute_call_path(entry, options);
        if (!check(evidence.verdict == "OK",
                   "sampled frontier call path resolves: " + entry.capability_id +
                       " " + evidence.verdict)) {
            return false;
        }
        bool has_entry_point = false;
        bool has_canary = false;
        for (const auto& anchor : evidence.anchors) {
            if (!check(anchor.rfind("tests/", 0) != 0 && anchor.find("/tests/") == std::string::npos,
                       "frontier anchor is production source: " + anchor)) {
                return false;
            }
            if (anchor == "src/surfaces/cyber_cli.cpp:run_frontier_canaries") {
                has_entry_point = true;
            }
            if (anchor.rfind("src/core/capability.cpp:canary_", 0) == 0) {
                has_canary = true;
            }
        }
        if (!check(has_entry_point, "frontier anchors include the shipped entry point: " +
                                        entry.capability_id)) {
            return false;
        }
        if (!check(has_canary, "frontier anchors include the real canary: " +
                                   entry.capability_id)) {
            return false;
        }
        ++sampled;
    }
    if (!check(sampled == 3, "3 frontier bindings sampled")) return false;
    return true;
}

/* Cutting the shipped self-check call, or gutting one canary's subsystem call,
 * must turn the oracle RED; restoring the source must return it green. */
bool test_frontier_canary_wiring_mutation_is_red() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    const fs::path scratch = scratch_root("frontier_mutation");
    if (!check(make_scratch_tree(repo, scratch), "copy scratch source tree")) return false;
    OracleOptions options;
    options.repo_root = scratch.string();
    if (!check(verify_registry(options).ok, "scratch baseline registry passes")) return false;

    const fs::path cli = scratch / "src/surfaces/cyber_cli.cpp";
    std::string text;
    if (!check(read_text(cli, text), "read scratch cyber_cli.cpp")) return false;
    text = replace_all(text, "run_frontier_canaries", "run_frontier_canaries_removed");
    if (!check(write_text(cli, text), "write mutated cyber_cli.cpp")) return false;

    const RegistryReport cut = verify_registry(options);
    if (!check(!cut.ok, "removing the self-check canary call is RED")) return false;
    if (!check(has_finding_prefix(cut,
                                  "RED:call-path-unwired:belief.state:run_frontier_canaries") ||
                   has_finding_prefix(cut, "RED:call-path-hash-mismatch:belief.state"),
               "removed frontier call yields RED unwired/hash finding, got " + cut.verdict)) {
        return false;
    }
    if (!check(copy_relative(repo, scratch, "src/surfaces/cyber_cli.cpp"),
               "restore scratch cyber_cli.cpp")) {
        return false;
    }
    if (!check(verify_registry(options).ok, "restored tree is green again")) return false;

    const fs::path cap = scratch / "src/core/capability.cpp";
    if (!check(read_text(cap, text), "read scratch capability.cpp")) return false;
    text = replace_all(text, "cyber::frontier::temper_run",
                       "cyber::frontier::disabled_sampler");
    if (!check(write_text(cap, text), "write mutated capability.cpp")) return false;

    const RegistryReport gutted = verify_registry(options);
    if (!check(!gutted.ok, "gutting a canary subsystem call is RED")) return false;
    if (!check(has_finding_prefix(gutted,
                                  "RED:call-path-unwired:frontier.tempering_sampler:"
                                  "cyber::frontier::temper_run") ||
                   has_finding_prefix(gutted,
                                      "RED:call-path-hash-mismatch:frontier.tempering_sampler"),
               "gutted canary yields RED unwired/hash finding, got " + gutted.verdict)) {
        return false;
    }
    if (!check(copy_relative(repo, scratch, "src/core/capability.cpp"),
               "restore scratch capability.cpp")) {
        return false;
    }
    return check(verify_registry(options).ok, "restored canary is green again");
}

/* The remaining unbound entries are typed NODATA, never silently verified,
 * never admissible, and their set is exactly the documented four. */
bool test_unbound_capabilities_fail_closed() {
    const fs::path repo = find_repo_root();
    if (!check(!repo.empty(), "repo root not found")) return false;
    OracleOptions options;
    options.repo_root = repo.string();
    const RegistryReport report = verify_registry(options);
    if (!check(report.ok, "registry oracle passes: " + report.verdict)) return false;

    static const char* kUnbound[] = {
        "cognitive.hopfield_equal_kv_control",
        "cognitive.sdm_equal_byte_control",
        "fleet.subq_provider",
        "frontier.mps_kv_seam",
    };
    size_t expected = 0;
    for (const char* id : kUnbound) {
        const CapabilityVerdict* found = nullptr;
        for (const auto& cap : report.capabilities) {
            if (cap.capability_id == id) found = &cap;
        }
        if (!check(found != nullptr, std::string("unbound capability registered: ") + id)) {
            return false;
        }
        if (!check(found->declared_hash.rfind("NODATA:", 0) == 0,
                   std::string("unbound capability declares typed NODATA: ") + id)) {
            return false;
        }
        if (!check(!found->hash_verified,
                   std::string("unbound capability is never silently verified: ") + id)) {
            return false;
        }
        if (!check(found->verdict == "NODATA:not-bound",
                   std::string("unbound capability verdict is NODATA:not-bound: ") + id +
                       " got " + found->verdict)) {
            return false;
        }
        if (!check(found->declared_status == "NOD",
                   std::string("unbound capability is not admissible: ") + id)) {
            return false;
        }
        if (!check(!found->declared_nodata_reason.empty(),
                   std::string("unbound capability carries a typed reason: ") + id)) {
            return false;
        }
        ++expected;
    }
    if (!check(expected == 4, "4 documented unbound capabilities checked")) return false;

    size_t unbound = 0;
    for (const auto& cap : report.capabilities) {
        if (cap.declared_hash.rfind("NODATA:", 0) == 0) ++unbound;
    }
    return check(unbound == 4, "unbound set is exactly the documented four, got " +
                                   std::to_string(unbound));
}

} // namespace

int main(int argc, char** argv) {
    /* Oracle CLI mode (used by scripts/verify/wiring_mutation.sh) and
     * language-boundary CLI mode (used by scripts/verify/check_language_boundary.sh):
     *   test_wiring_conformance [--repo-root DIR] [--registry FILE]
     *                           [--binary-dir DIR] [--json]
     *   test_wiring_conformance --language-boundary [--repo-root DIR]
     *                           [--binary-dir DIR] [--inject-module NAME]...
     *                           [--json]
     * Exit 0 iff the oracle/boundary is OK, 1 on RED, 2 on NODATA/usage. */
    if (argc > 1) {
        OracleOptions options;
        LanguageBoundaryOptions boundary;
        bool json = false;
        bool language_mode = false;
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--repo-root" && i + 1 < argc) {
                options.repo_root = argv[++i];
                boundary.repo_root = options.repo_root;
            } else if (arg == "--registry" && i + 1 < argc) {
                options.registry_path = argv[++i];
            } else if (arg == "--binary-dir" && i + 1 < argc) {
                options.binary_dir = argv[++i];
                boundary.binary_dir = options.binary_dir;
            } else if (arg == "--json") {
                json = true;
            } else if (arg == "--language-boundary") {
                language_mode = true;
            } else if (arg == "--inject-module" && i + 1 < argc) {
                boundary.injected_modules.push_back(argv[++i]);
            } else if (arg == "--help" || arg == "-h") {
                std::cout << "usage: test_wiring_conformance [--repo-root DIR] "
                             "[--registry FILE] [--binary-dir DIR] [--json]\n"
                             "       test_wiring_conformance --language-boundary "
                             "[--repo-root DIR] [--binary-dir DIR] "
                             "[--inject-module NAME]... [--json]\n";
                return 0;
            } else {
                std::cerr << "NODATA:unknown-argument:" << arg << "\n";
                return 2;
            }
        }
        if (language_mode) {
            const LanguageBoundaryReport report = check_language_boundary(boundary);
            if (json) std::cout << report.json << "\n";
            else std::cout << render_language_boundary_text(report);
            if (report.ok) return 0;
            return report.verdict.rfind("RED:", 0) == 0 ? 1 : 2;
        }
        const RegistryReport report = verify_registry(options);
        if (json) std::cout << report.json << "\n";
        else std::cout << render_registry_report_text(report);
        if (report.ok) return 0;
        return has_verdict_prefix(report, "RED:") ? 1 : 2;
    }

    const bool ok = test_registry_parses_and_verifies() &&
                    test_canonical_sha_is_order_independent() &&
                    test_hash_mismatch_is_red() &&
                    test_missing_or_unknown_capability_is_red() &&
                    test_missing_registry_is_nodata() &&
                    test_malformed_registry_is_red() &&
                    test_unwired_source_mutation_is_red() &&
                    test_binary_evidence_binds_shipped_binaries() &&
                    test_every_declared_hash_is_machine_verified() &&
                    test_stale_call_path_hash_is_red() &&
                    test_test_only_capability_cannot_claim_proven() &&
                    test_frontier_canary_call_paths_are_bound() &&
                    test_frontier_canary_wiring_mutation_is_red() &&
                    test_unbound_capabilities_fail_closed() &&
                    test_registry_sha256_determinism() &&
                    test_language_boundary_allowed_and_nodata() &&
                    test_language_boundary_injected_module_is_red() &&
                    test_language_boundary_sources_red_scripts_external() &&
                    test_language_boundary_allowlist_no_secrets() &&
                    test_language_boundary_determinism_and_repo();
    std::cout << "test_wiring_conformance: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return ok && g_failed == 0 ? 0 : 1;
}
