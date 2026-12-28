/*
 * Tests for cyber/kill_gates.hpp (Plan 15/16 executable kill-gate registry).
 *
 * Verifies:
 *   - TSV parsing + scope enumeration (Plan 29-35 families and EXP groups);
 *   - the shipped verification/KILL-GATE-EXEC.json matches a fresh
 *     deterministic build and contains no bare PASS row;
 *   - every row is PASS only with a verified executable probe and receipt
 *     SHA, otherwise a typed NODATA:<reason>;
 *   - tamper of the JSON manifest / summary / status is rejected;
 *   - a synthetic executable probe + receipt fixture passes, and each
 *     missing/bad binding degrades to a typed NODATA reason.
 *
 * Uses no GPU / live model; structural bindings only.
 */

#include "cyber/core.hpp"
#include "cyber/kill_gates.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

int g_failed = 0;
int g_checks = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        ++g_checks;                                                            \
        if (!(cond)) {                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "     \
                      << (msg) << "\n";                                        \
            ++g_failed;                                                        \
        }                                                                      \
    } while (0)

fs::path find_root() {
    std::error_code ec;
    fs::path p = fs::current_path(ec);
    for (int i = 0; i < 6 && !p.empty(); ++i) {
        if (fs::exists(p / "verification" / "KILL-GATES.tsv", ec))
            return p;
        const fs::path parent = p.parent_path();
        if (parent == p) break;
        p = parent;
    }
    return {};
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void write_file(const fs::path& p, std::string_view bytes) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

bool contains_id(const std::vector<cyber::metrology::KillGateExecRow>& rows,
                 std::string_view id) {
    for (const auto& r : rows) {
        if (r.id == id) return true;
    }
    return false;
}

void test_tsv_parse_and_scope(const fs::path& root) {
    using namespace cyber::metrology;
    std::vector<KillGateRow> rows;
    std::string err;
    CHECK(load_kill_gate_tsv((root / "verification" / "KILL-GATES.tsv").string(),
                             &rows, &err),
          "KILL-GATES.tsv parses: " + err);
    CHECK(rows.size() == 346, "register has 346 rows (R59)");
    CHECK(rows.size() == 346 && rows.front().id == "EXP-01",
          "first row is EXP-01");

    const auto scoped = select_kill_gate_scope(
        rows, KillGateScope::Plan29To35AndExp);
    CHECK(!scoped.empty(), "scoped selection non-empty");
    bool has_bad = false;
    for (const auto& r : scoped) {
        if (!kill_gate_id_in_scope(r.id, KillGateScope::Plan29To35AndExp))
            has_bad = true;
    }
    CHECK(!has_bad, "scope filter excludes out-of-scope ids");

    std::set<std::string> ids;
    for (const auto& r : scoped) ids.insert(r.id);
    const std::vector<std::string> required = {
        "KG-A29-1", "KG-A29-5", "KG-31-1", "KG-31-8",
        "KG-32-1", "KG-32-4", "KG-33-1", "KG-33-4",
        "KG-34-1", "KG-34-4", "KG-35-1", "KG-35-4",
        "EXP-01", "EXP-16", "EXP-25-01", "EXP-39", "EXP-44-A", "EXP-44-H"};
    for (const auto& id : required) {
        CHECK(ids.count(id) == 1, "scope contains " + id);
    }
    CHECK(ids.count("KG-01") == 0, "scope excludes global KG-01");
    CHECK(ids.count("KG-A15-A") == 0, "scope excludes Plan 15 local gate");
}

void test_registry_honesty(const fs::path& root) {
    using namespace cyber::metrology;
    std::vector<KillGateRow> rows;
    std::string err;
    CHECK(load_kill_gate_tsv((root / "verification" / "KILL-GATES.tsv").string(),
                             &rows, &err),
          "load inventory");
    const auto bindings = default_kill_gate_bindings(root.string());
    const auto manifest = build_kill_gate_exec_manifest(
        rows, bindings, root.string(), KillGateScope::Plan29To35AndExp);
    CHECK(manifest.total == manifest.rows.size(),
          "summary total matches rows");
    CHECK(manifest.total == 81, "Plan 29-35/EXP scope has 81 rows");
    CHECK(manifest.pass == 0,
          "no evidence mapping is claimed PASS without a sealed receipt");
    CHECK(manifest.nodata == manifest.total,
          "every mapped-but-unreceipted row is typed NODATA");
    CHECK(manifest.pass + manifest.nodata == manifest.total,
          "summary keeps pass + nodata == total");
    CHECK(is_lower_hex64(manifest.content_sha256),
          "manifest has a SHA-256");

    for (const auto& row : manifest.rows) {
        if (row.status == "PASS") {
            CHECK(is_lower_hex64(row.probe_sha256),
                  "PASS row has probe SHA: " + row.id);
            CHECK(is_lower_hex64(row.receipt_sha256),
                  "PASS row has receipt SHA: " + row.id);
        } else {
            CHECK(row.status.rfind("NODATA:", 0) == 0 &&
                      row.status.size() > 7,
                  "non-PASS row has typed NODATA reason: " + row.id);
        }
    }

    const std::string json1 = serialize_kill_gate_exec_json(manifest);
    const auto manifest2 = build_kill_gate_exec_manifest(
        rows, default_kill_gate_bindings(root.string()), root.string(),
        KillGateScope::Plan29To35AndExp);
    const std::string json2 = serialize_kill_gate_exec_json(manifest2);
    CHECK(json1 == json2, "manifest JSON is deterministic");
    CHECK(manifest.content_sha256 == manifest2.content_sha256,
          "manifest SHA is deterministic");

    KillGateExecManifest parsed;
    CHECK(verify_kill_gate_exec_json(json1, &parsed, &err),
          "fresh manifest verifies: " + err);
    CHECK(parsed.rows.size() == manifest.rows.size(),
          "parsed row count matches");
    CHECK(parsed.content_sha256 == manifest.content_sha256,
          "parsed SHA matches");

    /* Tamper: change the scope without updating content_sha256. */
    std::string tampered = json1;
    const std::string from = "\"scope\":\"plan29-35-exp\"";
    const std::string to = "\"scope\":\"all\"";
    const auto pos = tampered.find(from);
    CHECK(pos != std::string::npos, "scope field found for tamper test");
    if (pos != std::string::npos) {
        tampered.replace(pos, from.size(), to);
        std::string tamper_err;
        CHECK(!verify_kill_gate_exec_json(tampered, nullptr, &tamper_err),
              "tampered manifest rejected");
        CHECK(tamper_err == "RED:kill-gate-manifest-tamper",
              "tamper reason is RED:kill-gate-manifest-tamper: " + tamper_err);
    }

    /* Tamper: flip a NODATA row to bare PASS without SHAs. */
    std::string bare = json1;
    const std::string needle = "\"status\":\"NODATA:no-executable-probe\"";
    if (bare.find(needle) != std::string::npos) {
        bare.replace(bare.find(needle), needle.size(),
                     "\"status\":\"PASS\"");
        std::string bare_err;
        CHECK(!verify_kill_gate_exec_json(bare, nullptr, &bare_err),
              "bare PASS row rejected");
        CHECK(bare_err.rfind("RED:kill-gate-bare-pass", 0) == 0,
              "bare PASS reason typed: " + bare_err);
    } else {
        CHECK(false, "needle for bare PASS tamper test present");
    }

    /* Tamper: corrupt content_sha256 directly in the serialized bytes. */
    std::string bad_err;
    std::string corrupted = json1;
    const auto sha_pos = corrupted.rfind("\"content_sha256\":\"");
    CHECK(sha_pos != std::string::npos, "content_sha256 offset found");
    if (sha_pos != std::string::npos) {
        const std::size_t hex_at = sha_pos + 18;
        corrupted[hex_at] = corrupted[hex_at] == '0' ? '1' : '0';
        CHECK(!verify_kill_gate_exec_json(corrupted, nullptr, &bad_err),
              "corrupted content_sha256 rejected");
        CHECK(bad_err == "RED:kill-gate-manifest-tamper" ||
                  bad_err == "RED:kill-gate-summary-mismatch",
              "corrupted sha reason typed: " + bad_err);
    }
}

void test_shipped_artifact(const fs::path& root) {
    using namespace cyber::metrology;
    const fs::path artifact = root / "verification" / "KILL-GATE-EXEC.json";
    const std::string bytes = read_file(artifact);
    CHECK(!bytes.empty(), "verification/KILL-GATE-EXEC.json exists");
    if (bytes.empty()) return;

    KillGateExecManifest manifest;
    std::string err;
    CHECK(verify_kill_gate_exec_json(bytes, &manifest, &err),
          "shipped artifact verifies: " + err);
    CHECK(manifest.schema == kKillGateExecSchema,
          "shipped artifact schema matches");
    CHECK(manifest.scope == "plan29-35-exp",
          "shipped artifact scope is plan29-35-exp");
    CHECK(manifest.pass == 0,
          "shipped artifact claims no PASS without bound probe+receipt");
    CHECK(manifest.nodata == manifest.rows.size(),
          "shipped artifact rows are typed NODATA");
    CHECK(manifest.pass + manifest.nodata == manifest.total,
          "shipped artifact keeps pass + nodata == total");
    CHECK(contains_id(manifest.rows, "KG-A29-1"),
          "shipped artifact includes KG-A29-1");
    CHECK(contains_id(manifest.rows, "KG-31-1"),
          "shipped artifact includes KG-31-1");
    CHECK(contains_id(manifest.rows, "KG-35-4"),
          "shipped artifact includes KG-35-4");
    CHECK(contains_id(manifest.rows, "EXP-01"),
          "shipped artifact includes EXP-01");
    CHECK(contains_id(manifest.rows, "EXP-39"),
          "shipped artifact includes EXP-39");

    bool saw_exec_bound = false;
    for (const auto& row : manifest.rows) {
        if (row.status != "PASS") {
            CHECK(row.status.rfind("NODATA:", 0) == 0,
                  "artifact row typed NODATA: " + row.id);
        } else {
            CHECK(is_lower_hex64(row.probe_sha256) &&
                      is_lower_hex64(row.receipt_sha256),
                  "artifact PASS row carries both SHAs: " + row.id);
        }
        if (!row.probe_path.empty()) {
            saw_exec_bound = true;
            CHECK(row.status == "NODATA:no-receipt",
                  "executable probe without a receipt is NODATA:no-receipt: " +
                      row.id);
            CHECK(is_lower_hex64(row.probe_sha256),
                  "executable probe row carries a probe SHA: " + row.id);
            CHECK(row.receipt_sha256.empty(),
                  "NODATA row does not claim a receipt SHA: " + row.id);
        }
    }
    CHECK(saw_exec_bound,
          "shipped artifact binds at least one shipped executable probe");

    /* The shipped artifact must be reproducible byte-identically from the
     * current register and the default binding overlay. */
    std::vector<KillGateRow> rows;
    CHECK(load_kill_gate_tsv((root / "verification" / "KILL-GATES.tsv").string(),
                             &rows, &err),
          "load inventory for artifact parity");
    const auto fresh = build_kill_gate_exec_manifest(
        rows, default_kill_gate_bindings(root.string()), root.string(),
        KillGateScope::Plan29To35AndExp);
    CHECK(serialize_kill_gate_exec_json(fresh) == bytes,
          "shipped artifact is byte-identical to fresh deterministic build");
}

void test_default_bindings(const fs::path& root) {
    using namespace cyber::metrology;
    const auto bindings = default_kill_gate_bindings(root.string());
    CHECK(!bindings.empty(), "default evidence map is non-empty");

    std::vector<KillGateRow> register_rows;
    std::string load_err;
    CHECK(load_kill_gate_tsv((root / "verification" / "KILL-GATES.tsv").string(),
                             &register_rows, &load_err),
          "load register for binding coverage: " + load_err);
    std::set<std::string> register_ids;
    for (const auto& r : register_rows) register_ids.insert(r.id);

    std::set<std::string> ids;
    std::size_t executable_probes = 0;
    std::size_t mapped = 0;
    for (const auto& b : bindings) {
        CHECK(ids.insert(b.id).second, "binding id is unique: " + b.id);
        CHECK(register_ids.count(b.id) == 1,
              "binding id exists in KILL-GATES.tsv: " + b.id);
        if (!b.probe_command.empty() || !b.expected_pass_evidence.empty())
            ++mapped;
        CHECK(!b.expected_pass_evidence.empty(),
              "binding states expected pass evidence: " + b.id);
        CHECK(b.evidence_class != KillGateEvidenceClass::None,
              "binding records an evidence class: " + b.id);
        CHECK(std::string(kill_gate_evidence_class_name(b.evidence_class)) !=
                  "none",
              "evidence class has a name: " + b.id);

        /* A `build/test_x` command must name a real on-disk test source. */
        const std::string prefix = "build/";
        if (b.probe_command.rfind(prefix, 0) == 0 &&
            b.probe_command.find(' ') == std::string::npos &&
            b.probe_command.rfind("build/test_", 0) == 0) {
            const std::string name = b.probe_command.substr(prefix.size());
            const fs::path source = root / "tests" / (name + ".cpp");
            CHECK(fs::exists(source),
                  "probe command names an on-disk test: " + b.id + " -> " +
                      source.string());
        }
        if (!b.probe_path.empty()) {
            ++executable_probes;
            const fs::path probe = fs::path(b.probe_path).is_absolute()
                                       ? fs::path(b.probe_path)
                                       : root / b.probe_path;
            CHECK(fs::is_regular_file(probe),
                  "bound probe exists: " + b.probe_path);
            CHECK(::access(probe.c_str(), X_OK) == 0,
                  "bound probe is executable: " + b.probe_path);
            CHECK(b.probe_sha256 ==
                      cyber::core::sha256_hex(read_file(probe)),
                  "bound probe SHA matches the file bytes: " + b.id);
        }
        /* No binding may claim a receipt it does not have. */
        if (b.receipt_path.empty()) {
            CHECK(b.receipt_sha256.empty(),
                  "no receipt SHA without a receipt path: " + b.id);
        }
    }
    CHECK(mapped == bindings.size(),
          "every binding carries a probe command or evidence criterion");
    CHECK(executable_probes > 0,
          "at least one gate is bound to a shipped executable probe");
    CHECK(executable_probes < bindings.size(),
          "evidence-map-only bindings are not counted as executable probes");

    const auto again = default_kill_gate_bindings(root.string());
    CHECK(again.size() == bindings.size(), "default bindings are deterministic");
    bool same = again.size() == bindings.size();
    for (std::size_t i = 0; same && i < bindings.size(); ++i) {
        same = again[i].id == bindings[i].id &&
               again[i].probe_path == bindings[i].probe_path &&
               again[i].probe_sha256 == bindings[i].probe_sha256 &&
               again[i].probe_command == bindings[i].probe_command;
    }
    CHECK(same, "default binding fields are deterministic");
}

std::string strip_cpp_comments_and_literals(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    bool block = false;
    bool str = false;
    bool chr = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (block) {
            if (c == '*' && n == '/') { block = false; ++i; }
            continue;
        }
        if (str) {
            if (c == '\\') { ++i; continue; }
            if (c == '"') str = false;
            continue;
        }
        if (chr) {
            if (c == '\\') { ++i; continue; }
            if (c == '\'') chr = false;
            continue;
        }
        if (c == '/' && n == '/') {
            while (i < src.size() && src[i] != '\n') ++i;
            out.push_back('\n');
            continue;
        }
        if (c == '/' && n == '*') { block = true; ++i; continue; }
        if (c == '"') { str = true; continue; }
        /* A digit separator (300'000) is not a char literal. */
        if (c == '\'' && i > 0 && i + 1 < src.size() &&
            src[i - 1] >= '0' && src[i - 1] <= '9' &&
            src[i + 1] >= '0' && src[i + 1] <= '9') {
            out.push_back(c);
            continue;
        }
        if (c == '\'') { chr = true; continue; }
        out.push_back(c);
    }
    return out;
}

/* Cut-wire for RT-V2-2 / certify-v2 G24 in the metrology registry: probe
 * execution must go through the bounded posix_spawn helper, never a raw
 * fork(). A regression here is RED even if a full hostile red-team run is not
 * available in this build. */
void test_metrology_registry_has_no_raw_fork(const fs::path& root) {
    const std::string text =
        read_file(root / "src" / "metrology" / "kill_gate_registry.cpp");
    CHECK(!text.empty(), "metrology kill-gate registry source readable");
    const std::string code = strip_cpp_comments_and_literals(text);
    bool raw_fork = false;
    for (std::size_t pos = code.find("fork");
         pos != std::string::npos;
         pos = code.find("fork", pos + 4)) {
        std::size_t p = pos + 4;
        while (p < code.size() && (code[p] == ' ' || code[p] == '\t')) ++p;
        if (p < code.size() && code[p] == '(') { raw_fork = true; break; }
    }
    CHECK(!raw_fork,
          "metrology kill-gate registry has no raw fork() call "
          "(use cyber::env::detail::run_bounded / posix_spawn)");
    CHECK(code.find("run_bounded") != std::string::npos,
          "metrology kill-gate registry runs probes through run_bounded");
}

void test_synthetic_probe_binding() {
    using namespace cyber::metrology;
    const fs::path root =
        fs::path("/tmp/opencode") / ("r30_kill_gate_fixture_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    CHECK(!ec, "fixture root created");

    const fs::path probe = root / "probe.sh";
    const fs::path receipt = root / "receipt.json";
    write_file(probe, "#!/bin/sh\necho probe-ok\n");
    write_file(receipt, "{\"receipt\":\"ok\"}\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "probe chmod +x");

    const std::string probe_sha =
        cyber::core::sha256_hex(read_file(probe));
    const std::string receipt_sha =
        cyber::core::sha256_hex(read_file(receipt));

    std::vector<KillGateRow> rows;
    KillGateRow row;
    row.id = "KG-31-1";
    row.source_plan = "31";
    row.owner = "P31";
    row.probe_binary_or_script = "-";
    row.receipt_path = "-";
    row.declared_status = "DECLARED";
    rows.push_back(row);

    KillGateProbeBinding binding;
    binding.id = "KG-31-1";
    binding.probe_path = "probe.sh";
    binding.probe_sha256 = probe_sha;
    binding.receipt_path = "receipt.json";
    binding.receipt_sha256 = receipt_sha;

    const auto ok = build_kill_gate_exec_manifest(
        rows, {binding}, root.string(), KillGateScope::All);
    CHECK(ok.rows.size() == 1 && ok.rows[0].status == "PASS",
          "executable probe + valid receipt SHA yields PASS");
    CHECK(ok.pass == 1, "summary counts PASS");
    if (!ok.rows.empty()) {
        CHECK(ok.rows[0].probe_sha256 == probe_sha,
              "PASS row records probe SHA");
        CHECK(ok.rows[0].receipt_sha256 == receipt_sha,
              "PASS row records receipt SHA");
    }
    const std::string ok_json = serialize_kill_gate_exec_json(ok);
    KillGateExecManifest parsed;
    std::string err;
    CHECK(verify_kill_gate_exec_json(ok_json, &parsed, &err),
          "PASS manifest verifies: " + err);

    /* A probe that exits non-zero must NOT count as PASS even when the probe
     * and receipt SHAs are both correct. */
    KillGateProbeBinding running = binding;
    running.execute_probe = true;
    write_file(probe, "#!/bin/sh\nexit 1\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "failing probe chmod +x");
    running.probe_sha256 = cyber::core::sha256_hex(read_file(probe));
    const auto failed_probe = build_kill_gate_exec_manifest(
        rows, {running}, root.string(), KillGateScope::All);
    CHECK(failed_probe.rows.size() == 1 &&
              failed_probe.rows[0].status == "NODATA:probe-exit-1",
          "failing probe is typed NODATA, never PASS");
    CHECK(failed_probe.pass == 0, "failing probe does not increment pass");
    CHECK(failed_probe.nodata == 1, "failing probe counts as NODATA");

    /* A probe that outlives its ceiling is killed and typed NODATA:timeout,
     * never PASS and never an unbounded hang. */
    write_file(probe, "#!/bin/sh\nsleep 5\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "hanging probe chmod +x");
    running.probe_sha256 = cyber::core::sha256_hex(read_file(probe));
    running.probe_timeout_ms = 100;
    const auto timed_out = build_kill_gate_exec_manifest(
        rows, {running}, root.string(), KillGateScope::All);
    CHECK(timed_out.rows.size() == 1 &&
              timed_out.rows[0].status == "NODATA:probe-timeout",
          "probe past its timeout is typed NODATA:probe-timeout");
    CHECK(timed_out.pass == 0, "timed-out probe does not increment pass");

    /* A probe the kernel cannot exec (bad interpreter) is spawn-failed, not a
     * silent pass and not a fake exit code. */
    running.probe_timeout_ms = 0;
    write_file(probe, "#!/nonexistent/interpreter\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "unspawnable probe chmod +x");
    running.probe_sha256 = cyber::core::sha256_hex(read_file(probe));
    const auto spawn_failed = build_kill_gate_exec_manifest(
        rows, {running}, root.string(), KillGateScope::All);
    CHECK(spawn_failed.rows.size() == 1 &&
              spawn_failed.rows[0].status == "NODATA:probe-spawn-failed",
          "unspawnable probe is typed NODATA:probe-spawn-failed");

    /* A signalled probe keeps the 128+signal convention (SIGTERM -> 143). */
    write_file(probe, "#!/bin/sh\nkill -TERM $$\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "signalled probe chmod +x");
    running.probe_sha256 = cyber::core::sha256_hex(read_file(probe));
    const auto signalled = build_kill_gate_exec_manifest(
        rows, {running}, root.string(), KillGateScope::All);
    CHECK(signalled.rows.size() == 1 &&
              signalled.rows[0].status == "NODATA:probe-exit-143",
          "signalled probe reports 128+signal as typed NODATA");

    /* Same binding with a zero-exit probe does PASS. */
    write_file(probe, "#!/bin/sh\nexit 0\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "passing probe chmod +x");
    running.probe_sha256 = cyber::core::sha256_hex(read_file(probe));
    const auto passed_probe = build_kill_gate_exec_manifest(
        rows, {running}, root.string(), KillGateScope::All);
    CHECK(passed_probe.rows.size() == 1 &&
              passed_probe.rows[0].status == "PASS",
          "zero-exit probe with valid receipt yields PASS");
    CHECK(passed_probe.pass == 1, "zero-exit probe increments pass");

    /* Non-executable probe -> NODATA:probe-not-executable. */
    CHECK(::chmod(probe.c_str(), 0644) == 0, "probe chmod -x");
    const auto nonexec = build_kill_gate_exec_manifest(
        rows, {binding}, root.string(), KillGateScope::All);
    CHECK(nonexec.rows.size() == 1 &&
              nonexec.rows[0].status == "NODATA:probe-not-executable",
          "non-executable probe is typed NODATA");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "probe chmod +x restored");

    /* Changed probe bytes -> SHA mismatch. */
    write_file(probe, "#!/bin/sh\necho changed\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "changed probe chmod +x");
    const auto mismatch = build_kill_gate_exec_manifest(
        rows, {binding}, root.string(), KillGateScope::All);
    CHECK(mismatch.rows.size() == 1 &&
              mismatch.rows[0].status == "NODATA:probe-sha-mismatch",
          "probe SHA mismatch is typed NODATA");

    /* Restore probe, drop receipt -> NODATA:receipt-missing. */
    write_file(probe, "#!/bin/sh\necho probe-ok\n");
    CHECK(::chmod(probe.c_str(), 0755) == 0, "restored probe chmod +x");
    KillGateProbeBinding no_receipt = binding;
    no_receipt.receipt_path = "absent.json";
    const auto missing_receipt = build_kill_gate_exec_manifest(
        rows, {no_receipt}, root.string(), KillGateScope::All);
    CHECK(missing_receipt.rows.size() == 1 &&
              missing_receipt.rows[0].status == "NODATA:receipt-missing",
          "missing receipt is typed NODATA");

    /* Receipt SHA mismatch -> NODATA:receipt-sha-mismatch. */
    KillGateProbeBinding bad_receipt = binding;
    bad_receipt.receipt_sha256 = std::string(64, '0');
    const auto receipt_bad = build_kill_gate_exec_manifest(
        rows, {bad_receipt}, root.string(), KillGateScope::All);
    CHECK(receipt_bad.rows.size() == 1 &&
              receipt_bad.rows[0].status == "NODATA:receipt-sha-mismatch",
          "receipt SHA mismatch is typed NODATA");

    /* No binding -> NODATA:no-executable-probe. */
    const auto unbound = build_kill_gate_exec_manifest(
        rows, {}, root.string(), KillGateScope::All);
    CHECK(unbound.rows.size() == 1 &&
              unbound.rows[0].status == "NODATA:no-executable-probe",
          "unbound row is NODATA:no-executable-probe");

    fs::remove_all(root, ec);
}

}  // namespace

int main() {
    const fs::path root = find_root();
    if (root.empty()) {
        std::cerr << "[FAIL] repository root not found (need "
                     "verification/KILL-GATES.tsv)\n";
        return 1;
    }
    test_tsv_parse_and_scope(root);
    test_registry_honesty(root);
    test_shipped_artifact(root);
    test_default_bindings(root);
    test_metrology_registry_has_no_raw_fork(root);
    test_synthetic_probe_binding();

    if (g_failed != 0) {
        std::cerr << "[FAIL] kill_gate_exec checks=" << g_checks
                  << " failed=" << g_failed << "\n";
        return 1;
    }
    std::cout << "[PASS] kill_gate_exec checks=" << g_checks << "\n";
    return 0;
}
