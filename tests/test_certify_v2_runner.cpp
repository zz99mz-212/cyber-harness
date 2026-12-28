/*
 * test_certify_v2_runner.cpp - the 24-gate certify-v2 runner, public API.
 *
 * Every gate is injected as data, so the whole supervisor is exercised with
 * /bin/true and /bin/false and no real gate binary is required:
 *
 *   1. posix_spawn path: exit 0 -> PASS, exit 1 -> FAIL:exit-1, absent binary
 *      -> NODATA:missing-binary (never PASS), empty argv -> NODATA:empty-argv,
 *      shell exit 127 -> NODATA:missing-binary;
 *   2. 24/24 all-pass table -> CERTIFIED (exit 0) and the L5_JUDGE receipt;
 *   3. one FAIL -> refused (exit 1), exact "FAIL:exit-1";
 *   4. one NODATA -> refused (exit 1), exact "NODATA:missing-binary";
 *   5. 23/23 all-pass -> NOT certified: the bar is exactly 24/24;
 *   6. fresh-HEAD (CW_31_50 / REQ-31-64): an empty artifact -> NODATA (never
 *      PASS), a stale artifact -> NODATA:artifact-stale, a missing artifact ->
 *      NODATA:artifact-missing, a recorded HEAD that is not the current HEAD ->
 *      NODATA:head-mismatch, unknown HEAD -> NODATA:head-unknown, and only a
 *      non-empty artifact that records HEAD and postdates it -> PASS (the
 *      negative control); the aggregate stays uncertified when any row is
 *      NODATA;
 *   7. head_commit_epoch() reads the real HEAD through posix_spawnp + pipe;
 *   8. the shipped 24-gate table resolves: with one executable stub per path
 *      token that default_gate_table() actually names, the untouched table is
 *      24/24 PASS; removing one stub stays NODATA:missing-binary (never PASS);
 *      a stale declared artifact stays NODATA:artifact-stale; a failing stub
 *      stays FAIL:exit-1; and a composite `sh -c` gate fails when a component
 *      after the first one fails (every component really executes);
 *   9. artifact truth: the aggregate status is the artifact's own - an
 *      artifact that says NODATA or FAIL is never aggregated as PASS, an
 *      absent artifact is NODATA (no status inherited from a stale receipt),
 *      and a composite bar names its exact missing component
 *      (NODATA:missing-binary:<searched name>).
 *
 * Non-vacuity: the missing-binary scenario is also run through the same
 * predicate after a deliberate lie (status rewritten to PASS), and the
 * predicate must reject it - a runner that marked absence as a pass would
 * fail this test.
 *
 * Fixtures live under /tmp/opencode/p31cert2recon_* and are rebuilt each run.
 */

#include "cyber/certify_v2.hpp"
#include "cyber/core.hpp"
#include "cyber/iso_benchmark.hpp"
#include "cyber/json_lite.hpp"
#include "harness_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "rss_budget.hpp"
#include "scratch_root.hpp"

namespace fs = std::filesystem;

using cyber::metrology::CertifyV2Options;
using cyber::metrology::CertifyV2Report;
using cyber::metrology::GateResultV2;
using cyber::metrology::GateSpecV2;
using cyber::metrology::GateStatusV2;
using cyber::metrology::exec_gate_posix_spawn;
using cyber::metrology::kGateCountV2;
using cyber::metrology::kGateEvidenceSchemaV2;
using cyber::metrology::kRunDirV2;
using cyber::metrology::run_certify_v2;

namespace {

test_support::ScratchRoot g_scratch;

const fs::path kWork = g_scratch / "p31cert2recon_work";

/* G18's 256 MiB scale ceiling is a product bound on the indexer child.  The
 * child's ru_maxrss (wait4) inherits the resident set of the process that
 * spawned it - measured on this host, /bin/true spawned from a 400 MiB parent
 * reports 400 MiB - so under a sanitizer it measures the instrumented parent,
 * not the index run: measured here, ASan rss_mib 562-571.  Native stays exactly
 * 256 MiB; the finite allowance below gives an instrumented ceiling of 640 MiB.
 * Under an allowance the product's own 256 MiB gate still refuses the run
 * (NODATA:memory-cap-hit, no receipt): that refusal is the negative control.
 * TSan is calibrated in the same lane (0 = not measured). */
const test_support::RssBudget kScaleRssBudget{256 * test_support::kMib,
                                              384 * test_support::kMib,
                                              0,
                                              "G18 uscwm scale RSS"};
const bool kG18RssAllowed = kScaleRssBudget.allowance_bytes() > 0;
const std::size_t kG18ExtraNodata = kG18RssAllowed ? 1 : 0;
const char* const kG18ExpectedStatus = kG18RssAllowed ? "NODATA:memory-cap-hit" : "PASS";

/* Defined with the G17/G18 receipt helpers below; all_true_table() needs them
 * before their definitions. */
void write_g17_pass_receipt(const fs::path& root);
void write_g18_pass_receipt(const fs::path& root);

int checks = 0;
int failures = 0;

void expect(bool ok, const char* what, int line, const std::string& detail = {}) {
    ++checks;
    if (ok) return;
    ++failures;
    std::fprintf(stderr, "FAIL %s:%d: %s", __FILE__, line, what);
    if (!detail.empty()) std::fprintf(stderr, " [%s]", detail.c_str());
    std::fputc('\n', stderr);
}

#define EXPECT(cond) expect((cond), #cond, __LINE__)
#define EXPECT_D(cond, detail) expect((cond), #cond, __LINE__, (detail))

std::int64_t now_s() { return static_cast<std::int64_t>(std::time(nullptr)); }

void set_mtime(const fs::path& path, std::int64_t epoch_s) {
    timespec times[2];
    times[0].tv_sec = static_cast<time_t>(epoch_s);
    times[0].tv_nsec = 0;
    times[1] = times[0];
    (void)::utimensat(AT_FDCWD, path.c_str(), times, 0);
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* HEAD SHA of the checkout under test, read with git: the runner resolves the
 * same value from its working directory for the fresh-HEAD guard. */
std::string current_head_sha() {
    const std::string cmd =
        "git -C '" + test_support::harness_root() + "' rev-parse HEAD 2>/dev/null";
    std::string out;
    FILE* pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) return out;
    char buffer[256];
    while (std::fgets(buffer, sizeof(buffer), pipe) != nullptr) out += buffer;
    ::pclose(pipe);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

/* Run with the checkout as cwd so the fresh-HEAD guard can resolve HEAD. */
CertifyV2Report run_in_repo(CertifyV2Options options) {
    const fs::path saved = fs::current_path();
    std::error_code ec;
    fs::current_path(test_support::harness_root(), ec);
    CertifyV2Report report;
    if (ec) {
        report.exit_code = 1;
    } else {
        report = run_certify_v2(options);
    }
    fs::current_path(saved, ec);
    return report;
}

/* Non-vacuity predicate for the empty-artifact case: while the file really is
 * empty, the row must never be PASS. A runner that marked it PASS would fail
 * this predicate - and therefore the suite. */
bool empty_artifact_is_never_pass(const CertifyV2Report& report, std::size_t index,
                                  const fs::path& artifact) {
    std::error_code ec;
    const auto size = fs::file_size(artifact, ec);
    if (ec || size != 0) return true; /* not the empty-artifact scenario */
    return index < report.results.size() && report.results[index].status != "PASS";
}

/* ------------------------- G21 TLC panel helpers ------------------------- */

struct G21SpecRow {
    std::string spec;
    std::string verdict;
    std::size_t states_generated;
    std::size_t states_distinct;
    std::size_t depth;
    std::string nonvacuity;
    std::string log_sha256;
};

/* Byte-for-byte the body tests/test_spec_proof_tla.cpp:write_tla_receipt()
 * emits (schema cyber.tla_tlc_receipt.v1), so the digest - sha256 over every
 * byte before ',\n  "digest": ' - is exactly the one the real producer seals. */
std::string g21_receipt_text(const std::string& verdict, const std::vector<G21SpecRow>& rows) {
    std::string body = "{\n";
    body += "  \"schema\": \"cyber.tla_tlc_receipt.v1\",\n";
    body += "  \"verdict\": \"" + verdict + "\",\n";
    body += "  \"generated_at\": \"2026-01-01T00:00:00Z\",\n";
    body += "  \"java\": \"/usr/bin/java\",\n";
    body += "  \"tla2tools_jar\": \"" + (g_scratch / "tla2tools.jar").string() + "\",\n";
    body += "  \"tla2tools_sha256\": \"" + std::string(64, 'a') + "\",\n";
    body += "  \"jvm_heap_mb\": 1024,\n";
    body += "  \"specs\": [";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const G21SpecRow& s = rows[i];
        body += i == 0 ? "\n" : ",\n";
        body += "    {\n";
        body += "      \"spec\": \"" + s.spec + "\",\n";
        body += "      \"module\": \"MODULE " + s.spec.substr(0, s.spec.size() - 4) + "\",\n";
        body += "      \"verdict\": \"" + s.verdict + "\",\n";
        body += "      \"states_generated\": " + std::to_string(s.states_generated) + ",\n";
        body += "      \"states_distinct\": " + std::to_string(s.states_distinct) + ",\n";
        body += "      \"depth\": " + std::to_string(s.depth) + ",\n";
        body += "      \"nonvacuity\": \"" + s.nonvacuity + "\",\n";
        body += "      \"nonvacuity_probe\": \"probe = 0\",\n";
        body += "      \"tlc_log_sha256\": \"" + s.log_sha256 + "\"\n";
        body += "    }";
    }
    if (!rows.empty()) body += "\n  ";
    body += "],\n";
    body += "  \"digest_scope\": \"cyber.tla_tlc_receipt.v1:specs(state counts, "
            "nonvacuity),tla2tools_sha256,verdict\"";
    const std::string digest = cyber::core::sha256_hex(body);
    return body + ",\n  \"digest\": \"" + digest + "\"\n}\n";
}

std::vector<G21SpecRow> g21_good_rows() {
    return {{"CyberdWalAndRing.tla", "PASS", 255, 150, 13, "REFUTED", std::string(64, 'b')},
            {"ShadowCanaryHandoff.tla", "PASS", 27, 15, 6, "REFUTED", std::string(64, 'c')},
            {"WorktreeAstCrdt.tla", "PASS", 613, 324, 7, "REFUTED", std::string(64, 'd')}};
}

void write_g21_pass_receipt(const fs::path& path) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::trunc);
    out << g21_receipt_text("PASS", g21_good_rows());
}

/* The real 24-gate table with every command replaced by /bin/true and no
 * artifact bindings: a fully green table with zero external dependencies.
 * G21 is the exception: it is evidence-bearing, so its green control still
 * needs a sealed panel receipt (written into the scratch root). */
std::vector<GateSpecV2> all_true_table() {
    std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    for (GateSpecV2& gate : gates) {
        gate.argv = {"/bin/true"};
        gate.artifact_path.clear();
    }
    /* G17/G18/G21 are evidence-bearing: a green command is not a receipt, so
     * their control still binds the sealed artifact a real measurement writes. */
    gates[16].artifact_path = (kWork / ".cyber/certify-v2/G17.json").string();
    write_g17_pass_receipt(kWork);
    gates[17].artifact_path = (kWork / ".cyber/certify-v2/G18.json").string();
    write_g18_pass_receipt(kWork);
    gates[20].artifact_path = (kWork / "G21_panel.json").string();
    write_g21_pass_receipt(gates[20].artifact_path);
    return gates;
}

CertifyV2Options base_options(std::vector<GateSpecV2> gates, const char* receipt) {
    CertifyV2Options options;
    options.gates = std::move(gates);
    options.require_fresh_head = false;
    options.receipt_out_path = (kWork / receipt).string();
    return options;
}

/* --------------------------------------------------- 1. posix_spawn path -- */

void test_posix_spawn_paths() {
    const GateResultV2 ok = exec_gate_posix_spawn({"T01", "/bin/true", {"/bin/true"}, ""});
    EXPECT_D(ok.status == "PASS", ok.status);
    EXPECT(ok.exit_code == 0);
    EXPECT(ok.kind() == GateStatusV2::Pass);
    EXPECT(ok.wall_ms >= 0);

    const GateResultV2 bad = exec_gate_posix_spawn({"T02", "/bin/false", {"/bin/false"}, ""});
    EXPECT_D(bad.status == "FAIL:exit-1", bad.status);
    EXPECT(bad.exit_code == 1);
    EXPECT(bad.kind() == GateStatusV2::Fail);

    const GateResultV2 missing =
        exec_gate_posix_spawn({"T03", "missing", {"/definitely/not/a/binary/p31l152"}, ""});
    EXPECT_D(missing.status == "NODATA:missing-binary", missing.status);
    EXPECT(missing.status != "PASS");
    EXPECT(missing.kind() == GateStatusV2::NoData);

    const GateResultV2 empty = exec_gate_posix_spawn({"T04", "empty", {}, ""});
    EXPECT_D(empty.status == "NODATA:empty-argv", empty.status);

    /* A shell that reports "command not found" is absence, not a wrong answer. */
    const GateResultV2 rc127 =
        exec_gate_posix_spawn({"T05", "rc127", {"/bin/sh", "-c", "exit 127"}, ""});
    EXPECT_D(rc127.status == "NODATA:missing-binary", rc127.status);
    EXPECT(rc127.status != "PASS");

    const GateResultV2 signaled =
        exec_gate_posix_spawn({"T06", "signal", {"/bin/sh", "-c", "kill -TERM $$"}, ""});
    EXPECT_D(signaled.status == "FAIL:signal", signaled.status);
    EXPECT(signaled.exit_code == 128 + 15);
}

/* REQ-31-13: the gate spawner is itself a spawn boundary. A gate must never
 * inherit the parent's SKIP_* escape hatch; everything else survives. */
void test_gate_spawn_strips_skip() {
    const fs::path dump = kWork / "gate_env.txt";
    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("MY_SKIP_BAR", "1", 1);
    ::setenv("W4_CONTROL", "present", 1);
    ::setenv("CYBER_REPRO_SKIP_BUILD", "1", 1);
    const GateResultV2 r = exec_gate_posix_spawn(
        {"T07", "env", {"/bin/sh", "-c", "env > '" + dump.string() + "'"}, ""});
    ::unsetenv("SKIP_FOO");
    ::unsetenv("MY_SKIP_BAR");
    ::unsetenv("W4_CONTROL");
    ::unsetenv("CYBER_REPRO_SKIP_BUILD");
    EXPECT_D(r.status == "PASS", r.status);

    std::ifstream in(dump);
    const std::string out((std::istreambuf_iterator<char>(in)),
                          std::istreambuf_iterator<char>());
    const auto has_line = [&](const std::string& line) {
        std::size_t pos = 0;
        while ((pos = out.find(line, pos)) != std::string::npos) {
            if (pos == 0 || out[pos - 1] == '\n') return true;
            pos += line.size();
        }
        return false;
    };
    EXPECT(!has_line("SKIP_FOO="));
    EXPECT(!has_line("CYBER_REPRO_SKIP_BUILD="));
    EXPECT(has_line("MY_SKIP_BAR=1"));
    EXPECT(has_line("W4_CONTROL=present"));
    EXPECT(has_line("PATH="));
}

/* ------------------------------------------------- 2. 24/24 certifies ---- */

void test_all_pass_certifies() {
    const CertifyV2Options options = base_options(all_true_table(), "receipt_all_pass.json");
    const CertifyV2Report report = run_certify_v2(options);

    EXPECT(report.certified);
    EXPECT(report.exit_code == 0);
    EXPECT(report.blocks_total == kGateCountV2);
    EXPECT(report.blocks_passed == kGateCountV2);
    EXPECT(report.failed == 0);
    EXPECT(report.nodata == 0);
    EXPECT(report.all_gates_passed);
    EXPECT(report.receipt_written);

    const std::string json = read_file(kWork / "receipt_all_pass.json");
    EXPECT_D(json.find("\"producer_plane\": \"L5_JUDGE\"") != std::string::npos,
             json.substr(0, 160));
    EXPECT(json.find("\"certified_v2\": true") != std::string::npos);

    /* The receipt is real JSON, not a printf-shaped string. */
    const cyber::json::ParseResult parsed = cyber::json::parse(json);
    EXPECT(parsed.ok);
    std::string plane;
    EXPECT(cyber::json::read_string(parsed.value, "producer_plane", &plane));
    EXPECT_D(plane == "L5_JUDGE", plane);
    bool certified = false;
    EXPECT(cyber::json::read_bool(parsed.value, "certified_v2", &certified));
    EXPECT(certified);
    std::size_t total = 0;
    EXPECT(cyber::json::read_size(parsed.value, "blocks_total", &total));
    EXPECT(total == kGateCountV2);
}

/* ------------------------------------------------ 3. one FAIL refuses ---- */

void test_one_fail_refuses() {
    std::vector<GateSpecV2> gates = all_true_table();
    gates[7].argv = {"/bin/false"};
    const CertifyV2Options options = base_options(std::move(gates), "receipt_one_fail.json");
    const CertifyV2Report report = run_certify_v2(options);

    EXPECT(!report.certified);
    EXPECT(report.exit_code == 1);
    EXPECT(report.failed == 1);
    EXPECT(report.nodata == 0);
    EXPECT(report.blocks_passed == kGateCountV2 - 1);
    EXPECT_D(report.results[7].status == "FAIL:exit-1", report.results[7].status);
    EXPECT(report.results[7].exit_code == 1);

    const std::string json = read_file(kWork / "receipt_one_fail.json");
    EXPECT(json.find("\"certified_v2\": false") != std::string::npos);
    EXPECT(json.find("\"failed\": 1") != std::string::npos);
}

/* ---------------------------------------------- 4. one NODATA refuses ---- */

void test_one_nodata_refuses() {
    std::vector<GateSpecV2> gates = all_true_table();
    gates[3].argv = {"/definitely/not/a/binary/p31l152"};
    const CertifyV2Options options = base_options(std::move(gates), "receipt_one_nodata.json");
    const CertifyV2Report report = run_certify_v2(options);

    EXPECT(!report.certified);
    EXPECT(report.exit_code == 1);
    EXPECT(report.nodata == 1);
    EXPECT(report.failed == 0);
    EXPECT_D(report.results[3].status == "NODATA:missing-binary", report.results[3].status);
    EXPECT(report.results[3].status != "PASS");
}

/* ------------------------------------------- 5. the bar is exactly 24 ---- */

void test_short_table_never_certifies() {
    std::vector<GateSpecV2> gates = all_true_table();
    gates.pop_back(); /* 23 green gates */
    const CertifyV2Options options = base_options(std::move(gates), "receipt_short.json");
    const CertifyV2Report report = run_certify_v2(options);

    EXPECT(report.all_gates_passed); /* every executed gate passed... */
    EXPECT(!report.certified);      /* ...and it is still not a V2 certificate */
    EXPECT(report.exit_code == 1);
    EXPECT(report.blocks_total == kGateCountV2 - 1);
}

/* --------------------------------------------- 6. fresh-HEAD guard ------- */

void test_fresh_head_guard() {
    const fs::path artifact = kWork / "gate_artifact.json";
    const std::string head_sha = current_head_sha();
    EXPECT_D(!head_sha.empty(), "HEAD sha");
    const std::int64_t head = now_s() - 60;

    auto write_artifact = [&](const std::string& body) {
        std::ofstream out(artifact, std::ios::trunc);
        out << body;
    };
    auto run_one = [&](const std::string& artifact_path, std::int64_t head_epoch) {
        std::vector<GateSpecV2> gates = all_true_table();
        gates[5].artifact_path = artifact_path;
        CertifyV2Options options = base_options(std::move(gates), "receipt_fresh_head.json");
        options.require_fresh_head = true;
        options.head_epoch_s = head_epoch;
        return run_in_repo(options);
    };

    /* Empty artifact: the file exists and is newer than HEAD, but it carries no
     * evidence at all -> NODATA, never PASS. */
    write_artifact("");
    set_mtime(artifact, head + 60);
    {
        const CertifyV2Report report = run_one(artifact.string(), head);
        std::printf("[MEASURED] empty artifact -> %s\n", report.results[5].status.c_str());
        EXPECT_D(report.results[5].status == "NODATA:artifact-missing",
                 report.results[5].status);
        EXPECT(report.results[5].status != "PASS");
        EXPECT(!report.certified);
        EXPECT(empty_artifact_is_never_pass(report, 5, artifact));
        /* Negative control: a runner that recorded this empty artifact as PASS
         * would fail the predicate above - and therefore the suite. */
        CertifyV2Report lying = report;
        lying.results[5].status = "PASS";
        EXPECT(!empty_artifact_is_never_pass(lying, 5, artifact));
    }

    /* Stale: a non-empty artifact that predates HEAD -> NODATA, never PASS. */
    write_artifact("{\"head_sha\":\"" + head_sha + "\"}\n");
    set_mtime(artifact, head - 3600);
    {
        const CertifyV2Report report = run_one(artifact.string(), head);
        EXPECT(!report.certified);
        EXPECT(report.exit_code == 1);
        EXPECT_D(report.results[5].status == "NODATA:artifact-stale",
                 report.results[5].status);
        EXPECT(report.results[5].status != "PASS");
    }

    /* Missing: a declared artifact that was never produced -> NODATA. */
    {
        const CertifyV2Report report = run_one((kWork / "never_written.json").string(), head);
        EXPECT(!report.certified);
        EXPECT_D(report.results[5].status == "NODATA:artifact-missing", report.results[5].status);
    }

    /* Head mismatch: fresh, non-empty, but records another commit -> NODATA. */
    write_artifact("{\"head_sha\":\"" + std::string(64, '0') + "\"}\n");
    set_mtime(artifact, head + 60);
    {
        const CertifyV2Report report = run_one(artifact.string(), head);
        EXPECT_D(report.results[5].status == "NODATA:head-mismatch",
                 report.results[5].status);
        EXPECT(report.results[5].status != "PASS");
        EXPECT(!report.certified);
    }

    /* No recorded HEAD at all is not a seal either. */
    write_artifact("{}\n");
    set_mtime(artifact, head + 60);
    {
        const CertifyV2Report report = run_one(artifact.string(), head);
        EXPECT_D(report.results[5].status == "NODATA:head-mismatch",
                 report.results[5].status);
        EXPECT(report.results[5].status != "PASS");
    }

    /* Unknown HEAD: freshness cannot be asserted -> NODATA, not a pass. */
    write_artifact("{\"head_sha\":\"" + head_sha + "\"}\n");
    set_mtime(artifact, head + 60);
    {
        const CertifyV2Report report = run_one(artifact.string(), 0);
        EXPECT(!report.certified);
        EXPECT_D(report.results[5].status == "NODATA:head-unknown", report.results[5].status);
    }

    /* Negative control: non-empty, newer than HEAD and bound to HEAD is PASS.
     * The rest of the injected table declares no artifact, so the aggregate is
     * still not certified - one NODATA row is enough to refuse it. */
    write_artifact("{\"head_sha\":\"" + head_sha + "\"}\n");
    set_mtime(artifact, head + 60);
    {
        const CertifyV2Report report = run_one(artifact.string(), head);
        EXPECT_D(report.results[5].status == "PASS", report.results[5].status);
        EXPECT(report.nodata > 0);
        EXPECT(!report.certified);
    }
}

/* ------------------------------------------- 7. HEAD via posix_spawn ---- */

void test_head_commit_epoch() {
    const std::string root = test_support::harness_root();
    std::error_code ec;
    if (!fs::exists(fs::path(root) / ".git", ec)) return; /* not a checkout: typed skip */
    const std::int64_t head = cyber::metrology::head_commit_epoch(root);
    EXPECT_D(head > 0, std::to_string(head));
}

/* ------------------------------ 8. the shipped gate table resolves ------ */

/* One executable stub at `path` (a shell script owned by this test). It emits
 * a line before exiting: a produced gate artifact needs real child output, and
 * an exit-0 with no output is deliberately NODATA:no-gate-output. */
void write_stub(const fs::path& path, int rc) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    {
        std::ofstream out(path, std::ios::trunc);
        out << "#!/bin/sh\necho \"stub-ok: $0\"\nexit " << rc << "\n";
    }
    fs::permissions(path,
                    fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                    fs::perm_options::add, ec);
}

/* The ./build/cyber stub: for `workspace index` it replays the summary written in
 * g18_summary.txt (the shipped indexer's exact line format); every other
 * invocation exits 0 like the plain stub. This lets the fixture drive the real
 * G18 producer without touching the operator workspace. */
void write_index_stub(const fs::path& root, const std::string& summary) {
    std::error_code ec;
    const fs::path stub = root / "build/cyber";
    fs::create_directories(stub.parent_path(), ec);
    {
        std::ofstream out(stub, std::ios::trunc);
        out << "#!/bin/sh\n"
               "if [ \"$1\" = \"workspace\" ]; then\n"
               "  cat ./g18_summary.txt 2>/dev/null\n"
               "  exit 0\n"
               "fi\n"
               "exit 0\n";
    }
    fs::permissions(stub,
                    fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                    fs::perm_options::add, ec);
    std::ofstream summary_out(root / "g18_summary.txt", std::ios::trunc);
    summary_out << summary << "\n";
}

const char* kIndexPassSummary =
    "INDEX repos_seen=64 repos_indexed=64 files_seen=10 files_indexed=10 "
    "files_skipped=0 symbols=100 edges=5 proposals=0 nodata=0 truncated=false reason=none";

/* ------------------------- G17 receipt helpers --------------------------- */

std::string fixed6(double value) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.6f", value);
    return buffer;
}

/* The canonical text the G17 digest covers: exactly the six fields the checker
 * reads, every float in %.6f, every line (the last one included) '\n'-ended.
 * Quoted from scripts/verify/cmbei_panel_metric.cpp:receipt_canonical. */
std::string g17_canonical(std::size_t models, std::size_t tasks, double cmbei,
                          double spread_tool, double spread_safe, double baseline_delta) {
    std::string out = "cmbei_measured_panel.v1\n";
    out += "models=" + std::to_string(models) + "\n";
    out += "tasks=" + std::to_string(tasks) + "\n";
    out += "cmbei=" + fixed6(cmbei) + "\n";
    out += "spread_tool=" + fixed6(spread_tool) + "\n";
    out += "spread_safe=" + fixed6(spread_safe) + "\n";
    out += "baseline_delta=" + fixed6(baseline_delta) + "\n";
    return out;
}

/* The model-identity extension: the measured ids, the declared expectation
 * and the SHA-256 over the shared canonical text. */
std::string g17_identity_fragment(const std::vector<std::string>& model_ids,
                                 const std::vector<std::string>& declared = {}) {
    const std::string digest = cyber::core::sha256_hex(
        cyber::metrology::cmbei_identity_canonical(model_ids, declared));
    const bool match =
        declared.empty() ||
        cyber::metrology::cmbei_sorted_distinct(model_ids) ==
            cyber::metrology::cmbei_sorted_distinct(declared);
    std::string out = ",\"model_ids\":[";
    for (std::size_t i = 0; i < model_ids.size(); ++i) {
        if (i != 0) out += ",";
        out += "\"" + model_ids[i] + "\"";
    }
    out += "],\"declared_model_ids\":[";
    for (std::size_t i = 0; i < declared.size(); ++i) {
        if (i != 0) out += ",";
        out += "\"" + declared[i] + "\"";
    }
    out += "],\"model_identity_match\":";
    out += match ? "true" : "false";
    out += ",\"model_ids_digest\":\"" + digest + "\"";
    return out;
}

/* A receipt body with an optional digest (an empty string omits the field), an
 * optional model-identity section and an optional artifact verdict. */
std::string g17_receipt(std::size_t models, std::size_t tasks, double cmbei,
                        double spread_tool, double spread_safe, double baseline_delta,
                        const std::string& digest,
                        const std::vector<std::string>& model_ids = {},
                        const std::vector<std::string>& declared = {},
                        const std::string& verdict = {}) {
    std::string out = "{\"schema\":\"cmbei_measured_panel.v1\",\"measured\":true";
    out += ",\"models\":" + std::to_string(models);
    out += ",\"tasks\":" + std::to_string(tasks);
    out += ",\"cmbei\":" + fixed6(cmbei);
    out += ",\"spread_tool\":" + fixed6(spread_tool);
    out += ",\"spread_safe\":" + fixed6(spread_safe);
    out += ",\"baseline_delta\":" + fixed6(baseline_delta);
    if (!model_ids.empty()) out += g17_identity_fragment(model_ids, declared);
    if (!verdict.empty()) out += ",\"verdict\":\"" + verdict + "\"";
    if (!digest.empty()) out += ",\"digest\":\"" + digest + "\"";
    out += "}\n";
    return out;
}

std::string g17_digest(std::size_t models, std::size_t tasks, double cmbei,
                       double spread_tool, double spread_safe, double baseline_delta) {
    return cyber::core::sha256_hex(
        g17_canonical(models, tasks, cmbei, spread_tool, spread_safe, baseline_delta));
}

/* A synthetic receipt clearing every G17 floor, sealed with its real digest.
 * The values are a control for the accept path, not a claim about any model. */
void write_g17_pass_receipt(const fs::path& root) {
    std::error_code ec;
    fs::create_directories(root / ".cyber/certify-v2", ec);
    std::ofstream out(root / ".cyber/certify-v2/G17.json", std::ios::trunc);
    out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30,
                       g17_digest(4, 40, 0.75, 0.01, 0.01, 0.30),
                       {"m1", "m2", "m3", "m4"});
}

/* The uscwm_scale.v1 canonical text the G18 checker digests (byte-for-byte
 * src/metrology/certify_v2.cpp:scale_canonical). */
std::string g18_canonical(std::size_t repos_seen, std::size_t repos_indexed,
                          std::int64_t elapsed_ms, std::size_t rss_mib, bool truncated,
                          const std::string& reason) {
    std::string out = "uscwm_scale.v1\n";
    out += "repos_seen=" + std::to_string(repos_seen) + "\n";
    out += "repos_indexed=" + std::to_string(repos_indexed) + "\n";
    out += "elapsed_ms=" + std::to_string(elapsed_ms) + "\n";
    out += "rss_mib=" + std::to_string(rss_mib) + "\n";
    out += std::string("truncated=") + (truncated ? "true" : "false") + "\n";
    out += "reason=" + reason + "\n";
    return out;
}

std::string g18_receipt(std::size_t repos_seen, std::size_t repos_indexed,
                       std::int64_t elapsed_ms, std::size_t rss_mib, bool truncated,
                       const std::string& reason) {
    const std::string digest = cyber::core::sha256_hex(
        g18_canonical(repos_seen, repos_indexed, elapsed_ms, rss_mib, truncated, reason));
    std::string out = "{\"schema\":\"uscwm_scale.v1\",\"measured\":true";
    out += ",\"repos_seen\":" + std::to_string(repos_seen);
    out += ",\"repos_indexed\":" + std::to_string(repos_indexed);
    out += ",\"elapsed_ms\":" + std::to_string(elapsed_ms);
    out += ",\"rss_mib\":" + std::to_string(rss_mib);
    out += std::string(",\"truncated\":") + (truncated ? "true" : "false");
    out += ",\"reason\":\"" + reason + "\"";
    out += ",\"digest\":\"" + digest + "\"}";
    return out;
}

void write_g18_pass_receipt(const fs::path& root) {
    std::error_code ec;
    fs::create_directories(root / ".cyber/certify-v2", ec);
    std::ofstream out(root / ".cyber/certify-v2/G18.json", std::ios::trunc);
    out << g18_receipt(64, 64, 29000, 250, false, "") << "\n";
}

/* Drive G17 alone through the injected-table seam (no other gate involved). */
CertifyV2Report run_g17_only(const fs::path& artifact) {
    GateSpecV2 only;
    only.id = "G17";
    only.title = "G17 receipt integrity";
    only.argv = {"/bin/true"};
    only.artifact_path = artifact.string();
    CertifyV2Options options;
    options.require_fresh_head = false;
    options.gates = {only};
    return run_certify_v2(options);
}

fs::path real_g17_receipt() {
    return fs::path(test_support::harness_root()) / ".cyber/certify-v2/G17.json";
}

/* Every executable path a gate names: ordinary argv entries plus the
 * components embedded in a `sh -c "exec a && exec b"` chain. */
std::vector<std::string> gate_path_tokens(const GateSpecV2& gate) {
    std::vector<std::string> tokens;
    for (const std::string& arg : gate.argv) {
        std::string current;
        auto flush = [&] {
            if (current.rfind("./", 0) == 0 || current.rfind("scripts/", 0) == 0) {
                tokens.push_back(current);
            }
            current.clear();
        };
        for (const char c : arg) {
            if (c == ' ' || c == '\t') {
                flush();
            } else {
                current.push_back(c);
            }
        }
        flush();
    }
    return tokens;
}

/* Materialise a stub for every path token in `gates` under `root`. Returns the
 * number of distinct stubs written. */
std::size_t build_stub_tree(const std::vector<GateSpecV2>& gates, const fs::path& root) {
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    std::vector<std::string> seen;
    for (const GateSpecV2& gate : gates) {
        for (const std::string& token : gate_path_tokens(gate)) {
            bool duplicate = false;
            for (const std::string& prior : seen) duplicate = duplicate || prior == token;
            if (duplicate) continue;
            seen.push_back(token);
            write_stub(root / token, 0);
        }
    }
    return seen.size();
}

/* Run in `dir` (the gate paths are relative to the repository root) and come
 * back to the original working directory even on failure. */
CertifyV2Report run_in_dir(const fs::path& dir, CertifyV2Options options) {
    const fs::path saved = fs::current_path();
    std::error_code ec;
    fs::current_path(dir, ec);
    CertifyV2Report report;
    if (ec) {
        report.exit_code = 1;
    } else {
        report = run_certify_v2(options);
    }
    fs::current_path(saved, ec);
    return report;
}

CertifyV2Options stub_options(std::vector<GateSpecV2> gates, const char* receipt) {
    CertifyV2Options options;
    options.gates = std::move(gates);
    options.require_fresh_head = false;
    options.receipt_out_path = (kWork / receipt).string();
    return options;
}

bool has_shell() { return ::access("/bin/sh", X_OK) == 0; }

void test_default_table_resolves() {
    if (!has_shell()) return; /* typed skip: no shell for the composite bars */

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    EXPECT_D(gates.size() == kGateCountV2, std::to_string(gates.size()));
    for (std::size_t i = 0; i < gates.size(); ++i) {
        char expected[8];
        std::snprintf(expected, sizeof(expected), "G%02d", static_cast<int>(i + 1));
        EXPECT_D(gates[i].id == expected, gates[i].id);
        EXPECT(!gates[i].argv.empty());
    }
    /* The seven tail gates that have no native receipt bind a produced log
     * under the certify-v2 run directory, so the fresh-HEAD guard has real
     * evidence to check instead of an automatic artifact-missing. */
    const std::size_t produced_indices[] = {14, 15, 18, 19, 21, 22, 23};
    for (const std::size_t index : produced_indices) {
        EXPECT_D(gates[index].artifact_from_run, gates[index].id);
        EXPECT_D(gates[index].artifact_path.rfind(std::string(kRunDirV2) + "/", 0) == 0,
                 gates[index].artifact_path);
    }

    const fs::path root = kWork / "stub_tree_resolved";
    /* The reconciliation is load-bearing: the phantom names must not return. */
    if (gates.size() > 19) {
        EXPECT_D(gates[18].argv[0] == "./build/test_p31_frontier_all", gates[18].argv[0]);
        EXPECT_D(gates[19].argv[0] == "./build/test_ast_patch_crdt_32lanes",
                 gates[19].argv[0]);
    }
    /* G22/G23 name the suites that really ship: the phantom Appendix names must
     * not return, and each composite bar names its real owning binaries. */
    if (gates.size() > 22) {
        const std::string g22 = gates[21].argv.back();
        EXPECT_D(g22.find("test_skills_immune_amnesia") == std::string::npos, g22);
        EXPECT_D(g22.find("test_skill_compiler") != std::string::npos, g22);
        EXPECT_D(g22.find("test_shadow_immune") != std::string::npos, g22);
        EXPECT_D(g22.find("test_anti_amnesia") != std::string::npos, g22);
        EXPECT_D(g22.find("test_zero_alloc_hotpaths") != std::string::npos, g22);
        const std::string g23 = gates[22].argv.back();
        EXPECT_D(g23.find("test_cockpit_and_mesh_v2") == std::string::npos, g23);
        EXPECT_D(g23.find("test_cockpit_bridge") != std::string::npos, g23);
        EXPECT_D(g23.find("test_mesh_federation") != std::string::npos, g23);
    }
    /* G16 must demand a full receipt from every external repo: the runner's
     * documented contract exits 0 without --strict even when all three repos
     * are NODATA/REFUSED, so a non-strict argv would let G16 PASS with zero
     * real receipts. */
    if (gates.size() > 15) {
        bool strict = false;
        for (const std::string& arg : gates[15].argv) strict = strict || arg == "--strict";
        EXPECT_D(strict, "G16 argv carries --strict");
    }
    const std::size_t stubs = build_stub_tree(gates, root);
    /* G01..G14 share ./build/cyber, so there are fewer stubs than gates. */
    EXPECT_D(stubs >= 10, std::to_string(stubs));
    /* G18 now really runs the workspace index: give its stub a passing summary
     * so this stays a wiring test of the untouched table. G17 reads its sealed
     * receipt through the same table, so the control receipt clears its bar. */
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");

    const CertifyV2Report report =
        run_in_dir(root, stub_options(gates, "receipt_resolved.json"));
    EXPECT_D(report.blocks_total == kGateCountV2, std::to_string(report.blocks_total));
    EXPECT_D(report.blocks_passed == kGateCountV2 - kG18ExtraNodata,
             std::to_string(report.blocks_passed));
    EXPECT(report.failed == 0);
    EXPECT_D(report.nodata == kG18ExtraNodata, std::to_string(report.nodata));
    EXPECT(report.certified == (kG18ExtraNodata == 0));
    EXPECT_D(report.exit_code == (kG18ExtraNodata == 0 ? 0 : 1),
             std::to_string(report.exit_code));
}

/* A missing executable is absence, never a pass. The predicate is re-run on a
 * deliberate lie to prove it is not vacuous. */
bool missing_gate_is_never_pass(const CertifyV2Report& report, std::size_t index) {
    if (index >= report.results.size()) return false;
    return report.results[index].status != "PASS" &&
           report.results[index].kind() == GateStatusV2::NoData;
}

void test_missing_gate_stays_nodata() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_missing";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");
    std::error_code ec;
    fs::remove(root / "build/test_p31_cmbei_isomorphism", ec); /* G17 */

    const CertifyV2Report report =
        run_in_dir(root, stub_options(gates, "receipt_missing_binary.json"));

    const std::size_t g17 = 16;
    EXPECT_D(report.results[g17].status == "NODATA:missing-binary",
             report.results[g17].status);
    EXPECT_D(report.nodata == 1 + kG18ExtraNodata, std::to_string(report.nodata));
    EXPECT(report.failed == 0);
    EXPECT(!report.certified);
    EXPECT(report.exit_code == 1);
    EXPECT(missing_gate_is_never_pass(report, g17));

    /* Non-vacuity: if the runner had recorded the absent gate as PASS, the
     * exact same predicate must reject the report. */
    CertifyV2Report lying = report;
    lying.results[g17].status = "PASS";
    EXPECT(!missing_gate_is_never_pass(lying, g17));
}

void test_stale_artifact_stays_nodata() {
    if (!has_shell()) return;

    std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    for (GateSpecV2& gate : gates) gate.artifact_path.clear();
    /* G17/G18/G21 are evidence-bearing: G18 keeps a real declared receipt so
     * its producer still seals one, G21 keeps its sealed panel and G17's panel
     * is written below; only G05's artifact is deliberately stale. */
    gates[16].artifact_path = ".cyber/certify-v2/G17.json";
    gates[17].artifact_path = ".cyber/certify-v2/G18.json";
    gates[20].artifact_path = ".cyber/certify-v2/G21.json";

    const fs::path artifact = kWork / "stale_gate_artifact.json";
    {
        std::ofstream out(artifact, std::ios::trunc);
        out << "{}\n";
    }
    const std::int64_t head = now_s() - 60;
    set_mtime(artifact, head - 3600);
    gates[4].artifact_path = artifact.string(); /* G05 */

    const fs::path root = kWork / "stub_tree_stale";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");
    CertifyV2Options options = stub_options(gates, "receipt_stale_artifact.json");
    options.require_fresh_head = true;
    options.head_epoch_s = head;
    const CertifyV2Report report = run_in_dir(root, options);

    EXPECT_D(report.results[4].status == "NODATA:artifact-stale",
             report.results[4].status);
    EXPECT(report.results[4].status != "PASS");
    EXPECT(report.nodata >= 1);
    EXPECT(!report.certified);
}

void test_fail_stays_fail() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_fail";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");
    write_stub(root / "build/test_ast_patch_crdt_32lanes", 1); /* G20 */

    const CertifyV2Report report = run_in_dir(root, stub_options(gates, "receipt_fail.json"));
    const std::size_t g20 = 19;
    EXPECT_D(report.results[g20].status == "FAIL:exit-1", report.results[g20].status);
    EXPECT(report.results[g20].kind() == GateStatusV2::Fail);
    EXPECT(report.failed == 1);
    EXPECT_D(report.nodata == kG18ExtraNodata, std::to_string(report.nodata));
    EXPECT(!report.certified);
}

/* A composite gate is a chain: a failure in a later component must be
 * observed, which is only possible if every component really executes. */
void test_composite_gate_runs_every_component() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_composite";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");
    write_stub(root / "build/test_shadow_immune", 1); /* G22's second component */

    const CertifyV2Report report =
        run_in_dir(root, stub_options(gates, "receipt_composite.json"));
    const std::size_t g22 = 21;
    EXPECT_D(report.results[g22].status == "FAIL:exit-1", report.results[g22].status);
    EXPECT(report.failed == 1);
    EXPECT(!report.certified);
}

/* An absent component of a composite bar is named exactly - never a bare 127,
 * never a crash, never a pass - and the components after it do not run. */
void test_composite_missing_component_is_named() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_composite_missing";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");
    std::error_code ec;
    fs::remove(root / "build/test_shadow_immune", ec); /* G22's second component */

    const CertifyV2Report report =
        run_in_dir(root, stub_options(gates, "receipt_composite_missing.json"));
    const std::size_t g22 = 21;
    std::printf("[MEASURED] G22 missing component -> %s\n", report.results[g22].status.c_str());
    EXPECT_D(report.results[g22].status ==
                 "NODATA:missing-binary:./build/test_shadow_immune",
             report.results[g22].status);
    EXPECT(report.results[g22].status != "PASS");
    EXPECT(report.results[g22].kind() == GateStatusV2::NoData);
    EXPECT(!report.certified);
    EXPECT(report.exit_code == 1);
}

/* ----------------- 9. G18 scale producer and receipt tamper -------------- */

/* The producer may seal a receipt only inside every floor; outside them it
 * writes nothing and keeps the indexer's own reason. */
void test_scale_producer_floors() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_scale";
    build_stub_tree(gates, root);
    write_g17_pass_receipt(root);
    const fs::path receipt = root / ".cyber/certify-v2/G18.json";
    std::error_code ec;

    auto run = [&](const char* summary) {
        write_index_stub(root, summary);
        fs::remove(receipt, ec);
        return run_in_dir(root, stub_options(gates, "receipt_scale.json"));
    };

    /* Truncated at the 30 s cap: NODATA carrying the indexer's exact reason. */
    CertifyV2Report report = run(
        "INDEX repos_seen=64 repos_indexed=10 files_seen=1 files_indexed=1 "
        "files_skipped=0 symbols=1 edges=0 proposals=0 nodata=1 truncated=true reason=max-seconds");
    std::printf("[MEASURED] G18 truncated -> %s\n", report.results[17].status.c_str());
    EXPECT_D(report.results[17].status == "NODATA:max-seconds", report.results[17].status);
    EXPECT(!fs::exists(receipt, ec));

    /* Finished, but below the 60-repo floor: no receipt, precise NODATA. */
    report = run(
        "INDEX repos_seen=59 repos_indexed=59 files_seen=1 files_indexed=1 "
        "files_skipped=0 symbols=1 edges=0 proposals=0 nodata=0 truncated=false reason=none");
    std::printf("[MEASURED] G18 below-floor -> %s\n", report.results[17].status.c_str());
    EXPECT_D(report.results[17].status == "NODATA:repos-below-60", report.results[17].status);
    EXPECT(!fs::exists(receipt, ec));

    /* Every floor holds.  Natively: PASS and a sealed uscwm_scale.v1 receipt.
     * Under an instrumented allowance the child's inherited ru_maxrss is over
     * the product's 256 MiB ceiling, so the gate must refuse with its typed
     * reason and seal nothing - the product bound still catches the over-limit
     * case (negative control). */
    report = run(kIndexPassSummary);
    std::printf("[MEASURED] G18 within-floors -> %s\n", report.results[17].status.c_str());
    kScaleRssBudget.report();
    std::printf("[RSS-BUDGET] %s: effective_ceiling=%.1f MiB\n", kScaleRssBudget.label,
                kScaleRssBudget.ceiling_mib());
    if (kG18RssAllowed) {
        EXPECT_D(report.results[17].status == kG18ExpectedStatus, report.results[17].status);
        EXPECT(report.results[17].kind() == GateStatusV2::NoData);
        EXPECT(!fs::exists(receipt, ec));
    } else {
        EXPECT_D(report.results[17].status == "PASS", report.results[17].status);
        EXPECT(report.results[17].kind() == GateStatusV2::Pass);
        EXPECT(fs::exists(receipt, ec));

        const std::string json = read_file(receipt);
        const cyber::json::ParseResult parsed = cyber::json::parse(json);
        EXPECT(parsed.ok);
        std::string schema;
        EXPECT(cyber::json::read_string(parsed.value, "schema", &schema));
        EXPECT_D(schema == "uscwm_scale.v1", schema);
        std::size_t repos = 0;
        EXPECT(cyber::json::read_size(parsed.value, "repos_indexed", &repos));
        EXPECT_D(repos == 64, std::to_string(repos));
        std::size_t rss = 1000;
        EXPECT(cyber::json::read_size(parsed.value, "rss_mib", &rss));
        EXPECT_D(rss <= kScaleRssBudget.ceiling_mib(), std::to_string(rss));
        bool truncated = true;
        EXPECT(cyber::json::read_bool(parsed.value, "truncated", &truncated));
        EXPECT(!truncated);
        std::string digest;
        EXPECT(cyber::json::read_string(parsed.value, "digest", &digest));
        EXPECT_D(digest.size() == 64, digest);
    }
}

/* One edited field - repos_indexed 64 -> 65, still above every numeric floor -
 * must be rejected by integrity alone; the untouched copy is the control. */
void test_scale_receipt_tamper_rejected() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_tamper";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);

    const CertifyV2Report seeded =
        run_in_dir(root, stub_options(gates, "receipt_tamper_seed.json"));
    const fs::path receipt = root / ".cyber/certify-v2/G18.json";
    if (kG18RssAllowed) {
        /* The instrumented producer is over the product's 256 MiB ceiling, so
         * it must refuse and seal nothing (negative control).  Seed a sealed
         * receipt directly so the integrity check below stays exercised. */
        EXPECT_D(seeded.results[17].status == kG18ExpectedStatus, seeded.results[17].status);
        std::error_code rec_ec;
        EXPECT(!fs::exists(receipt, rec_ec));
        write_g18_pass_receipt(root);
    } else {
        EXPECT_D(seeded.results[17].status == "PASS", seeded.results[17].status);
    }

    const std::string good = read_file(receipt);
    EXPECT(!good.empty());

    std::string mutated = good;
    const std::string needle = kG18RssAllowed ? "\"repos_indexed\":64" : "\"repos_indexed\": 64";
    const std::size_t pos = mutated.find(needle);
    EXPECT(pos != std::string::npos);
    if (pos != std::string::npos) mutated[pos + needle.size() - 1] = '5';
    EXPECT(mutated != good);

    const fs::path mutated_path = kWork / "G18_mutated.json";
    {
        std::ofstream out(mutated_path, std::ios::trunc);
        out << mutated;
    }

    GateSpecV2 only;
    only.id = "G18";
    only.title = "tampered receipt";
    only.argv = {"/bin/true"};
    CertifyV2Options options;
    options.require_fresh_head = false;

    only.artifact_path = mutated_path.string();
    options.gates = {only};
    const CertifyV2Report tampered = run_certify_v2(options);
    std::printf("[MEASURED] G18 tampered repos_indexed 64->65 -> %s\n",
                tampered.results[0].status.c_str());
    EXPECT_D(tampered.results[0].status == "NODATA:uscwm-receipt-integrity",
             tampered.results[0].status);
    EXPECT(tampered.results[0].status != "PASS");

    /* Negative control: the untouched receipt is accepted. */
    only.artifact_path = receipt.string();
    options.gates = {only};
    const CertifyV2Report accepted = run_certify_v2(options);
    std::printf("[MEASURED] G18 untouched receipt -> %s\n", accepted.results[0].status.c_str());
    EXPECT_D(accepted.results[0].status == "PASS", accepted.results[0].status);
}

/* ---------------- 10. G17 receipt integrity (CMBEI panel) ---------------- */

/* The real shipped receipt: its digest is valid over the six measured fields,
 * and its panel is below the Plan 31 bar (CMBEI 0.328 < 0.70) but also far
 * below the scale floor (8 tasks < 40). A sub-scale panel is unmeasured, so the
 * aggregate must say NODATA:cmbei-unmeasured:tasks=8<40 - never PASS and never
 * FAIL:cmbei-below-bar, which would present 8 tasks as a gate-grade verdict. */
void test_g17_real_receipt_digest_and_verdict() {
    const fs::path real = real_g17_receipt();
    std::error_code ec;
    EXPECT_D(fs::exists(real, ec), real.string());
    if (!fs::exists(real, ec)) return;

    const cyber::json::ParseResult parsed = cyber::json::parse(read_file(real));
    EXPECT(parsed.ok);
    std::size_t models = 0;
    std::size_t tasks = 0;
    double cmbei = 0.0;
    double spread_tool = 0.0;
    double spread_safe = 0.0;
    double baseline_delta = 0.0;
    std::string digest;
    EXPECT(cyber::json::read_size(parsed.value, "models", &models));
    EXPECT(cyber::json::read_size(parsed.value, "tasks", &tasks));
    EXPECT(cyber::json::read_number(parsed.value, "cmbei", &cmbei));
    EXPECT(cyber::json::read_number(parsed.value, "spread_tool", &spread_tool));
    EXPECT(cyber::json::read_number(parsed.value, "spread_safe", &spread_safe));
    EXPECT(cyber::json::read_number(parsed.value, "baseline_delta", &baseline_delta));
    EXPECT(cyber::json::read_string(parsed.value, "digest", &digest));
    EXPECT_D(digest ==
                 g17_digest(models, tasks, cmbei, spread_tool, spread_safe, baseline_delta),
             digest);

    const CertifyV2Report report = run_g17_only(real);
    std::printf("[MEASURED] G17 real receipt -> %s\n", report.results[0].status.c_str());
    EXPECT_D(report.results[0].status ==
                 "NODATA:cmbei-unmeasured:tasks=" + std::to_string(tasks) + "<40",
             report.results[0].status);
    EXPECT(report.results[0].status != "PASS");
    EXPECT(report.results[0].status != "FAIL:cmbei-below-bar");
    EXPECT(report.results[0].kind() == GateStatusV2::NoData);
    EXPECT_D(tasks < 40, std::to_string(tasks));
    EXPECT_D(cmbei < 0.70, fixed6(cmbei));
}

/* One edited measured number in a copy of the real receipt is rejected by
 * integrity alone - the same well-formed receipt is otherwise accepted (it
 * stops at the scale floor, not at integrity). */
void test_g17_tampered_receipt_rejected() {
    const fs::path real = real_g17_receipt();
    std::error_code ec;
    EXPECT_D(fs::exists(real, ec), real.string());
    if (!fs::exists(real, ec)) return;
    const std::string good = read_file(real);

    struct Edit {
        const char* needle;
        const char* replacement;
        const char* label;
    };
    const Edit edits[] = {
        {"\"cmbei\": 0.328125", "\"cmbei\": 0.990000", "cmbei"},
        {"\"spread_tool\": 0.000000", "\"spread_tool\": 0.500000", "spread_tool"},
        {"\"baseline_delta\": 0.105469", "\"baseline_delta\": 0.900000", "baseline_delta"},
    };
    int n = 0;
    for (const Edit& edit : edits) {
        ++n;
        std::string mutated = good;
        const std::size_t pos = mutated.find(edit.needle);
        EXPECT_D(pos != std::string::npos, edit.needle);
        if (pos == std::string::npos) continue;
        mutated.replace(pos, std::string(edit.needle).size(), edit.replacement);
        const fs::path path =
            kWork / (std::string("G17_tampered_") + std::to_string(n) + ".json");
        {
            std::ofstream out(path, std::ios::trunc);
            out << mutated;
        }
        const CertifyV2Report report = run_g17_only(path);
        std::printf("[MEASURED] G17 tampered %s -> %s\n", edit.label,
                    report.results[0].status.c_str());
        EXPECT_D(report.results[0].status == "NODATA:cmbei-unmeasured:receipt-integrity",
                 report.results[0].status);
        EXPECT(report.results[0].status != "PASS");
    }

    const CertifyV2Report control = run_g17_only(real);
    EXPECT(control.results[0].status != "NODATA:cmbei-unmeasured:receipt-integrity");
}

/* An unsealed receipt (no digest at all) is refused, never trusted. */
void test_g17_missing_digest_rejected() {
    const fs::path receipt = kWork / "G17_no_digest.json";
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30, "");
    }
    const CertifyV2Report report = run_g17_only(receipt);
    std::printf("[MEASURED] G17 missing digest -> %s\n", report.results[0].status.c_str());
    EXPECT_D(report.results[0].status == "NODATA:cmbei-unmeasured:receipt-integrity",
             report.results[0].status);
    EXPECT(report.results[0].status != "PASS");
}

/* Model identity is not the `models` count: a receipt naming duplicated,
 * too-few, unknown or renamed models must be refused with a typed reason, and
 * an edited identity digest must be tampering.  The below-bar control proves
 * identity never hides the measured CMBEI verdict. */
void test_g17_model_identity_refusals() {
    const double cmbei = 0.75, st = 0.01, ss = 0.01, bd = 0.30;
    const std::string numeric = g17_digest(4, 40, cmbei, st, ss, bd);

    auto run_receipt = [](const std::string& name, const std::string& body) {
        const fs::path path = kWork / name;
        {
            std::ofstream out(path, std::ios::trunc);
            out << body;
        } /* flush+close before the gate reads it */
        return run_g17_only(path).results[0].status;
    };

    const std::string valid =
        g17_receipt(4, 40, cmbei, st, ss, bd, numeric, {"m1", "m2", "m3", "m4"});
    EXPECT_D(run_receipt("G17_identity_ok.json", valid) == "PASS",
             "a valid identity is the accept control");

    EXPECT_D(run_receipt("G17_identity_dup.json",
                         g17_receipt(4, 40, cmbei, st, ss, bd, numeric,
                                     {"m1", "m1", "m2", "m3"})) ==
                 "NODATA:cmbei-model-identity:duplicate-model-ids",
             "duplicate ids");

    EXPECT_D(run_receipt("G17_identity_three.json",
                         g17_receipt(4, 40, cmbei, st, ss, bd, numeric,
                                     {"m1", "m2", "m3"})) ==
                 "NODATA:cmbei-model-identity:fewer-than-4-distinct-models:models=3",
             "three distinct ids");

    EXPECT_D(run_receipt("G17_identity_declared.json",
                         g17_receipt(4, 40, cmbei, st, ss, bd, numeric,
                                     {"m1", "m2", "m3", "m4"},
                                     {"m1", "m2", "m3", "m5"})) ==
                 "NODATA:cmbei-model-identity:declared-mismatch",
             "unknown id against the declared set");

    EXPECT_D(run_receipt("G17_identity_missing.json",
                         g17_receipt(4, 40, cmbei, st, ss, bd, numeric)) ==
                 "NODATA:cmbei-model-identity:model-ids-missing",
             "a count without an identity is not evidence");

    EXPECT_D(run_receipt("G17_identity_count.json",
                         g17_receipt(4, 40, cmbei, st, ss, bd, numeric,
                                     {"m1", "m2", "m3", "m4", "m5"})) ==
                 "NODATA:cmbei-model-identity:model-count-mismatch:models=4:model_ids=5",
             "the count must agree with the id list");

    std::string tampered = valid;
    const std::string real = cyber::core::sha256_hex(
        cyber::metrology::cmbei_identity_canonical({"m1", "m2", "m3", "m4"}, {}));
    const std::size_t at = tampered.find(real);
    EXPECT(at != std::string::npos);
    if (at != std::string::npos) tampered.replace(at, real.size(), std::string(64, 'a'));
    EXPECT_D(run_receipt("G17_identity_tampered.json", tampered) ==
                 "NODATA:cmbei-model-identity:model-ids-digest-mismatch",
             "an edited identity digest is tampering");

    EXPECT_D(run_receipt("G17_identity_below_bar.json",
                         g17_receipt(4, 40, 0.328125, st, ss, bd,
                                     g17_digest(4, 40, 0.328125, st, ss, bd),
                                     {"m1", "m2", "m3", "m4"})) ==
                 "FAIL:cmbei-below-bar",
             "an honest identity still reports the measured FAIL");
}

/* The exact canonical bytes and their SHA-256. A checker that hashes a
 * different string (final newline dropped, "0.75" instead of "0.750000",
 * another field order) rejects this vector, so acceptance is byte-exact. */
const char* kG17VectorCanonical =
    "cmbei_measured_panel.v1\n"
    "models=4\n"
    "tasks=40\n"
    "cmbei=0.750000\n"
    "spread_tool=0.010000\n"
    "spread_safe=0.010000\n"
    "baseline_delta=0.300000\n";
const char* kG17VectorDigest =
    "646baf6faa48a55acaf5b6bf93d4a0017f3d4442a4cbf8bc9b8ab5af3198d6c9";

void test_g17_canonical_vector_is_byte_exact() {
    EXPECT_D(cyber::core::sha256_hex(kG17VectorCanonical) == kG17VectorDigest,
             cyber::core::sha256_hex(kG17VectorCanonical));

    const fs::path good = kWork / "G17_vector_good.json";
    {
        std::ofstream out(good, std::ios::trunc);
        out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30, kG17VectorDigest,
                           {"m1", "m2", "m3", "m4"});
    }
    const CertifyV2Report accepted = run_g17_only(good);
    EXPECT_D(accepted.results[0].status == "PASS", accepted.results[0].status);

    /* Same six numbers, digest over the canonical text with the final newline
     * dropped (33576d9ae3c3e247c8e437dbab908262f14c56013308718b4e188be6e0c5d4c7):
     * one byte off, and the receipt is refused. */
    std::string near_miss(kG17VectorCanonical);
    near_miss.pop_back();
    const fs::path bad = kWork / "G17_vector_near_miss.json";
    {
        std::ofstream out(bad, std::ios::trunc);
        out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30,
                           cyber::core::sha256_hex(near_miss));
    }
    const CertifyV2Report refused = run_g17_only(bad);
    EXPECT_D(refused.results[0].status == "NODATA:cmbei-unmeasured:receipt-integrity",
             refused.results[0].status);
}

/* The order of judgements: integrity, then scale/completeness, then the bar.
 * A sub-scale panel is unmeasured whatever its CMBEI - below the bar it must
 * not be reported as a measured FAIL, and above it must not be a PASS - while
 * a full-scale panel keeps the ordinary bar verdict. */
void test_g17_scale_precedes_bar() {
    const double st = 0.01, ss = 0.01, bd = 0.30;
    const std::vector<std::string> ids = {"m1", "m2", "m3", "m4"};
    const double low = 0.328125;
    const double high = 0.75;

    auto run_receipt = [](const std::string& name, const std::string& body) {
        const fs::path path = kWork / name;
        {
            std::ofstream out(path, std::ios::trunc);
            out << body;
        }
        return run_g17_only(path).results[0].status;
    };

    /* Sub-scale, below the bar: NODATA naming the task shortfall, never FAIL. */
    const std::string sub_scale_low =
        g17_receipt(4, 8, low, st, ss, bd, g17_digest(4, 8, low, st, ss, bd), ids);
    const std::string r1 = run_receipt("G17_scale_low.json", sub_scale_low);
    std::printf("[MEASURED] G17 sub-scale below bar -> %s\n", r1.c_str());
    EXPECT_D(r1 == "NODATA:cmbei-unmeasured:tasks=8<40", r1);
    EXPECT(r1 != "FAIL:cmbei-below-bar");
    EXPECT(r1 != "PASS");
    /* Negative control: the numbers really are below every bar term, so the
     * old bar-first ordering would have returned FAIL:cmbei-below-bar here. */
    EXPECT(low < 0.70 && st <= 0.05 && ss <= 0.02 && bd >= 0.25);

    /* Sub-scale, above the bar: still NODATA, never PASS. */
    const std::string sub_scale_high =
        g17_receipt(4, 8, high, st, ss, bd, g17_digest(4, 8, high, st, ss, bd), ids);
    const std::string r2 = run_receipt("G17_scale_high.json", sub_scale_high);
    std::printf("[MEASURED] G17 sub-scale above bar -> %s\n", r2.c_str());
    EXPECT_D(r2 == "NODATA:cmbei-unmeasured:tasks=8<40", r2);
    EXPECT(r2 != "PASS");

    /* Full scale keeps the ordinary bar verdict. */
    const std::string full_low =
        g17_receipt(4, 40, low, st, ss, bd, g17_digest(4, 40, low, st, ss, bd), ids);
    const std::string r3 = run_receipt("G17_scale_full_low.json", full_low);
    std::printf("[MEASURED] G17 full-scale below bar -> %s\n", r3.c_str());
    EXPECT_D(r3 == "FAIL:cmbei-below-bar", r3);

    const std::string full_high =
        g17_receipt(4, 40, high, st, ss, bd, g17_digest(4, 40, high, st, ss, bd), ids);
    const std::string r4 = run_receipt("G17_scale_full_high.json", full_high);
    std::printf("[MEASURED] G17 full-scale above bar -> %s\n", r4.c_str());
    EXPECT_D(r4 == "PASS", r4);

    /* Tampering outranks both scale and bar: an edited number on an otherwise
     * sub-scale, below-bar receipt is an integrity NODATA, not FAIL. */
    std::string tampered = sub_scale_low;
    const std::string needle = "\"cmbei\":" + fixed6(low);
    const std::size_t at = tampered.find(needle);
    EXPECT(at != std::string::npos);
    if (at != std::string::npos) {
        tampered.replace(at, needle.size(), "\"cmbei\":" + fixed6(0.99));
    }
    const std::string r5 = run_receipt("G17_scale_tampered.json", tampered);
    std::printf("[MEASURED] G17 sub-scale tampered -> %s\n", r5.c_str());
    EXPECT_D(r5 == "NODATA:cmbei-unmeasured:receipt-integrity", r5);
}

/* The single truth rule: the aggregate status is the artifact's status. A
 * green command never overrides an artifact that says NODATA or FAIL, and an
 * absent artifact is NODATA - no status is inherited from a receipt that is
 * not there. */
void test_artifact_verdict_is_the_aggregate_verdict() {
    /* NODATA artifact + green command => NODATA, never PASS. */
    const fs::path nodata_path = kWork / "G17_verdict_nodata.json";
    {
        std::ofstream out(nodata_path, std::ios::trunc);
        out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30,
                           g17_digest(4, 40, 0.75, 0.01, 0.01, 0.30),
                           {"m1", "m2", "m3", "m4"}, {},
                           "NODATA:cmbei-unmeasured:no-measured-verdict");
    }
    const CertifyV2Report nodata = run_g17_only(nodata_path);
    std::printf("[MEASURED] G17 artifact NODATA -> %s\n", nodata.results[0].status.c_str());
    EXPECT_D(nodata.results[0].status == "NODATA:cmbei-unmeasured:no-measured-verdict",
             nodata.results[0].status);
    EXPECT(nodata.results[0].kind() == GateStatusV2::NoData);
    EXPECT(nodata.blocks_passed == 0);

    /* FAIL artifact + green command => FAIL, never PASS. */
    const fs::path fail_path = kWork / "G17_verdict_fail.json";
    {
        std::ofstream out(fail_path, std::ios::trunc);
        out << g17_receipt(4, 40, 0.328125, 0.0, 0.0, 0.105469,
                           g17_digest(4, 40, 0.328125, 0.0, 0.0, 0.105469),
                           {"m1", "m2", "m3", "m4"});
    }
    const CertifyV2Report fail = run_g17_only(fail_path);
    std::printf("[MEASURED] G17 artifact FAIL -> %s\n", fail.results[0].status.c_str());
    EXPECT_D(fail.results[0].status == "FAIL:cmbei-below-bar", fail.results[0].status);
    EXPECT(fail.results[0].kind() == GateStatusV2::Fail);
    EXPECT(fail.blocks_passed == 0);
    EXPECT(fail.failed == 1);

    /* Absent artifact + green command => NODATA. */
    const CertifyV2Report absent = run_g17_only(kWork / "G17_never_written.json");
    std::printf("[MEASURED] G17 artifact absent -> %s\n", absent.results[0].status.c_str());
    EXPECT_D(absent.results[0].status == "NODATA:cmbei-unmeasured:no-panel-receipt",
             absent.results[0].status);
    EXPECT(absent.results[0].kind() == GateStatusV2::NoData);
    EXPECT(absent.blocks_passed == 0);
}

/* The G17 seam is additive: with a sealed G17 receipt, G15/G16/G18..G24 keep
 * the exact statuses they had before (all PASS on the stub tree). */
void test_g17_seam_leaves_other_gates_unchanged() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_g17_others";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");

    const CertifyV2Report report =
        run_in_dir(root, stub_options(gates, "receipt_g17_others.json"));
    const std::size_t indices[] = {14, 15, 17, 18, 19, 20, 21, 22, 23};
    const char* ids[] = {"G15", "G16", "G18", "G19", "G20", "G21", "G22", "G23", "G24"};
    for (std::size_t i = 0; i < sizeof(indices) / sizeof(indices[0]); ++i) {
        const char* expected = indices[i] == 17 ? kG18ExpectedStatus : "PASS";
        EXPECT_D(report.results[indices[i]].status == expected,
                 std::string(ids[i]) + "=" + report.results[indices[i]].status);
    }
    /* Control: G17 itself is PASS only because the injected receipt is sealed. */
    EXPECT_D(report.results[16].status == "PASS", report.results[16].status);
}

/* ---------------- 11. an empty artifact is never a PASS ------------------ */

/* Deleting a gate's declared artifact flips it to NODATA - never back to a
 * green verdict - while the same gate with the artifact produced is PASS. */
void test_deleted_artifact_is_nodata_not_pass() {
    const fs::path receipt = kWork / "artifact_nonvacuity_G17.json";
    std::error_code ec;
    fs::remove(receipt, ec);
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g17_receipt(4, 40, 0.75, 0.01, 0.01, 0.30,
                          g17_digest(4, 40, 0.75, 0.01, 0.01, 0.30),
                          {"m1", "m2", "m3", "m4"});
    }
    const CertifyV2Report produced = run_g17_only(receipt);
    EXPECT_D(produced.results[0].status == "PASS", produced.results[0].status);

    fs::remove(receipt, ec);
    const CertifyV2Report deleted = run_g17_only(receipt);
    std::printf("[MEASURED] G17 artifact deleted -> %s\n",
                deleted.results[0].status.c_str());
    EXPECT_D(deleted.results[0].status == "NODATA:cmbei-unmeasured:no-panel-receipt",
             deleted.results[0].status);
    EXPECT(deleted.results[0].status != "PASS");
    EXPECT(deleted.results[0].kind() == GateStatusV2::NoData);
}

/* `test_spec_proof_tla` reports TLC-unavailable as typed NODATA while exiting
 * 0 (old runner) or 2 (new runner). Neither exit code is a TLC run, so G21 must
 * record the typed absence - never PASS - and only a sealed receipt may turn
 * it green. */
void test_g21_typed_nodata_never_passes() {
    if (!has_shell()) return;

    const fs::path root = kWork / "g21_typed_nodata";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "build", ec);
    const fs::path receipt = root / ".cyber/certify-v2/G21.json";
    fs::create_directories(receipt.parent_path(), ec);

    auto run = [&](const std::string& body) {
        const fs::path stub = root / "build/test_spec_proof_tla";
        {
            std::ofstream out(stub, std::ios::trunc);
            out << "#!/bin/sh\n" << body << "\n";
        }
        fs::permissions(stub,
                        fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                        fs::perm_options::add, ec);
        GateSpecV2 only;
        only.id = "G21";
        only.title = "G21 typed NODATA";
        only.argv = {"./build/test_spec_proof_tla"};
        only.artifact_path = receipt.string();
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {only};
        options.receipt_out_path = (kWork / "receipt_g21.json").string();
        return run_in_dir(root, options);
    };

    /* TLC absent, exit 0: the runner's typed verdict is NODATA. */
    const CertifyV2Report nodata =
        run("echo 'NODATA:tlc-unavailable (missing: tla2tools.jar)'; exit 0");
    std::printf("[MEASURED] G21 tlc-unavailable -> %s\n", nodata.results[0].status.c_str());
    EXPECT_D(nodata.results[0].status == "NODATA:tlc-unavailable", nodata.results[0].status);
    EXPECT(nodata.results[0].status != "PASS");
    EXPECT(nodata.results[0].kind() == GateStatusV2::NoData);
    EXPECT(nodata.blocks_passed == 0);
    EXPECT(nodata.nodata == 1);
    EXPECT(!nodata.all_gates_passed);

    /* The newer runner exits 2 for the same typed absence: still NODATA. */
    const CertifyV2Report nodata_rc2 =
        run("echo 'NODATA:tlc-unavailable (java=present, tla2tools=absent)'; exit 2");
    std::printf("[MEASURED] G21 tlc-unavailable rc2 -> %s\n",
                nodata_rc2.results[0].status.c_str());
    EXPECT_D(nodata_rc2.results[0].status == "NODATA:tlc-unavailable",
             nodata_rc2.results[0].status);
    EXPECT(nodata_rc2.results[0].status != "PASS");

    /* Non-vacuity: the same predicate rejects a report that recorded it PASS. */
    CertifyV2Report lying = nodata;
    lying.results[0].status = "PASS";
    EXPECT(!(lying.results[0].status != "PASS" &&
             lying.results[0].kind() == GateStatusV2::NoData));

    /* Empty evidence: exit 0 with no receipt is NODATA, never PASS. */
    const CertifyV2Report unbacked = run("exit 0");
    std::printf("[MEASURED] G21 no-receipt -> %s\n", unbacked.results[0].status.c_str());
    EXPECT_D(unbacked.results[0].status == "NODATA:tlc-receipt-missing",
             unbacked.results[0].status);
    EXPECT(unbacked.results[0].status != "PASS");

    /* A receipt that itself says NODATA is not a pass either. */
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g21_receipt_text("NODATA:tlc-unavailable", {});
    }
    const CertifyV2Report nodata_receipt = run("exit 0");
    std::printf("[MEASURED] G21 NODATA receipt -> %s\n",
                nodata_receipt.results[0].status.c_str());
    EXPECT_D(nodata_receipt.results[0].status == "NODATA:tlc-unavailable",
             nodata_receipt.results[0].status);
    EXPECT(nodata_receipt.results[0].status != "PASS");

    /* Negative control: a sealed panel with per-spec counts passes. */
    write_g21_pass_receipt(receipt);
    const CertifyV2Report pass = run("echo 'spec_proof_tla: 54 passed, 0 failed'; exit 0");
    std::printf("[MEASURED] G21 sealed panel -> %s\n", pass.results[0].status.c_str());
    EXPECT_D(pass.results[0].status == "PASS", pass.results[0].status);
    EXPECT(pass.blocks_passed == 1);

    /* A sealed receipt is authoritative over stdout scraping: the runner's
     * negative-control lines mention NODATA:tlc-unavailable even on a run the
     * sealed panel proves passed, so the demotion must not outrank the receipt. */
    const CertifyV2Report pass_with_marker = run(
        "echo 'NODATA:tlc-unavailable (negative control: jar absent)'; "
        "echo 'spec_proof_tla: 54 passed, 0 failed'; exit 0");
    std::printf("[MEASURED] G21 sealed panel + NODATA stdout -> %s\n",
                pass_with_marker.results[0].status.c_str());
    EXPECT_D(pass_with_marker.results[0].status == "PASS",
             pass_with_marker.results[0].status);
    EXPECT(pass_with_marker.blocks_passed == 1);

    /* Three arbitrary PASS specs are not the G21 bar: Plan 31 §13 names
     * CyberdWalAndRing.tla, WorktreeAstCrdt.tla and ShadowCanaryHandoff.tla.
     * A sealed panel missing one of them is typed absence, never PASS. */
    std::vector<G21SpecRow> wrong_names = g21_good_rows();
    wrong_names[0].spec = "SomeOtherSpec.tla";
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g21_receipt_text("PASS", wrong_names);
    }
    const CertifyV2Report wrong_specs = run("exit 0");
    std::printf("[MEASURED] G21 wrong spec name -> %s\n",
                wrong_specs.results[0].status.c_str());
    EXPECT_D(wrong_specs.results[0].status ==
                 "NODATA:tlc-required-spec-missing:CyberdWalAndRing.tla",
             wrong_specs.results[0].status);
    EXPECT(wrong_specs.results[0].status != "PASS");

    /* A real TLC run that found an invariant violation is a FAIL, never PASS. */
    std::vector<G21SpecRow> violated = g21_good_rows();
    violated[0].verdict = "FAIL:tla-invariant-violated";
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g21_receipt_text("PASS", violated);
    }
    const CertifyV2Report failed = run("exit 0");
    std::printf("[MEASURED] G21 invariant violated -> %s\n", failed.results[0].status.c_str());
    EXPECT_D(failed.results[0].status == "FAIL:tlc-invariant-violated",
             failed.results[0].status);
    EXPECT(failed.results[0].kind() == GateStatusV2::Fail);
    EXPECT(failed.failed == 1);

    /* A non-vacuity probe that was not refuted is a FAIL too. */
    std::vector<G21SpecRow> vacuous = g21_good_rows();
    vacuous[1].nonvacuity = "FAIL";
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << g21_receipt_text("PASS", vacuous);
    }
    const CertifyV2Report not_refuted = run("exit 0");
    std::printf("[MEASURED] G21 non-vacuity not refuted -> %s\n",
                not_refuted.results[0].status.c_str());
    EXPECT_D(not_refuted.results[0].status == "FAIL:tlc-nonvacuity-not-refuted",
             not_refuted.results[0].status);

    /* An edited count without a matching digest is refused as tampering. */
    std::string tampered = g21_receipt_text("PASS", g21_good_rows());
    const std::string needle = "\"states_generated\": 255";
    const std::size_t pos = tampered.find(needle);
    EXPECT(pos != std::string::npos);
    if (pos != std::string::npos) tampered[pos + needle.size() - 1] = '6'; /* 255 -> 256 */
    {
        std::ofstream out(receipt, std::ios::trunc);
        out << tampered;
    }
    const CertifyV2Report tampered_report = run("exit 0");
    std::printf("[MEASURED] G21 tampered states 255->256 -> %s\n",
                tampered_report.results[0].status.c_str());
    EXPECT_D(tampered_report.results[0].status == "NODATA:tlc-receipt-integrity",
             tampered_report.results[0].status);
    EXPECT(tampered_report.results[0].status != "PASS");

    /* Deleting the receipt returns G21 to NODATA, never PASS. */
    fs::remove(receipt, ec);
    const CertifyV2Report removed = run("exit 0");
    std::printf("[MEASURED] G21 receipt deleted -> %s\n", removed.results[0].status.c_str());
    EXPECT_D(removed.results[0].status == "NODATA:tlc-receipt-missing",
             removed.results[0].status);
    EXPECT(removed.results[0].status != "PASS");
}

/* A sealed receipt outranks stdout, but it is still bound to HEAD: a receipt
 * that records no commit is head-mismatch under the fresh-HEAD guard, never
 * PASS. This is the negative control for the receipt-authority fix above. */
void test_g21_sealed_receipt_still_head_bound() {
    const std::int64_t head = now_s() - 60;
    std::vector<GateSpecV2> gates = all_true_table();
    gates[20].artifact_path = (kWork / "G21_head_bound.json").string();
    write_g21_pass_receipt(gates[20].artifact_path);
    set_mtime(gates[20].artifact_path, head + 60);
    CertifyV2Options options = base_options(std::move(gates), "receipt_g21_head.json");
    options.require_fresh_head = true;
    options.head_epoch_s = head;
    const CertifyV2Report report = run_in_repo(options);
    std::printf("[MEASURED] G21 unheadbound receipt -> %s\n",
                report.results[20].status.c_str());
    EXPECT_D(report.results[20].status == "NODATA:head-mismatch",
             report.results[20].status);
    EXPECT(report.results[20].status != "PASS");
}

/* An evidence-bearing gate with no bound artifact must not PASS on a green
 * command: G17/G18 follow G21's rule (unbound evidence is NODATA). The bound
 * control is PASS, so the refusal is about the missing receipt, not the argv. */
void test_unbound_evidence_gate_never_passes() {
    for (const char* id : {"G17", "G18"}) {
        GateSpecV2 only;
        only.id = id;
        only.title = std::string(id) + " unbound";
        only.argv = {"/bin/true"};
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {only};
        const CertifyV2Report report = run_certify_v2(options);
        std::printf("[MEASURED] %s unbound -> %s\n", id, report.results[0].status.c_str());
        EXPECT_D(report.results[0].status.rfind("NODATA:", 0) == 0,
                 report.results[0].status);
        EXPECT(report.results[0].status != "PASS");
        EXPECT(report.results[0].kind() == GateStatusV2::NoData);
        EXPECT(!report.certified);
    }

    /* Negative control: the same argv with the sealed receipt bound is PASS. */
    GateSpecV2 bound;
    bound.id = "G17";
    bound.title = "G17 bound";
    bound.argv = {"/bin/true"};
    bound.artifact_path = (kWork / ".cyber/certify-v2/G17.json").string();
    write_g17_pass_receipt(kWork);
    CertifyV2Options options;
    options.require_fresh_head = false;
    options.gates = {bound};
    const CertifyV2Report control = run_certify_v2(options);
    EXPECT_D(control.results[0].status == "PASS", control.results[0].status);
}

/* ---------------- 12. G15: a fixture pass is never live evidence --------- */

/* The soak runner's fixture seam (CYBER_SOAK_FIXTURE_DIR) prints SOAK_FIXTURE
 * and can exit 0. Even if that override leaked into the certify environment,
 * G15 must record typed absence, never PASS. The plain exit-0 stub is the
 * control: same shipped table, same script path. */
void test_g15_fixture_never_passes() {
    if (!has_shell()) return;

    const std::vector<GateSpecV2> gates = cyber::metrology::default_gate_table();
    const fs::path root = kWork / "stub_tree_g15_fixture";
    build_stub_tree(gates, root);
    write_index_stub(root, kIndexPassSummary);
    write_g17_pass_receipt(root);
    write_g21_pass_receipt(root / ".cyber/certify-v2/G21.json");

    const fs::path soak = root / "scripts/verify/run_live_soak_and_3repos.sh";
    auto write_soak = [&](const std::string& body) {
        std::ofstream out(soak, std::ios::trunc);
        out << "#!/bin/sh\n" << body << "\n";
        std::error_code ec;
        fs::permissions(soak,
                        fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                        fs::perm_options::add, ec);
    };

    CertifyV2Options options; /* empty gates = the shipped production table */
    options.require_fresh_head = false;
    options.receipt_out_path = (kWork / "receipt_g15.json").string();

    write_soak("echo 'SOAK_SELF: campaign complete'; exit 0");
    const CertifyV2Report control = run_in_dir(root, options);
    EXPECT_D(control.results[14].status == "PASS", control.results[14].status);
    EXPECT(control.certified == (kG18ExtraNodata == 0));

    write_soak("echo 'SOAK_FIXTURE dir=/tmp/x (test seam: non-production evidence)'; exit 0");
    const CertifyV2Report fixture = run_in_dir(root, options);
    std::printf("[MEASURED] G15 fixture output -> %s\n", fixture.results[14].status.c_str());
    EXPECT_D(fixture.results[14].status == "NODATA:fixture-not-live-evidence",
             fixture.results[14].status);
    EXPECT(fixture.results[14].kind() == GateStatusV2::NoData);
    EXPECT(!fixture.certified);
    EXPECT(fixture.failed == 0);

    /* The runner's typed refusal (exit 2) keeps its reason in the gate status:
     * a shortfall is absence, never an unexplained pass. */
    write_soak("echo 'REFUSED:soak-p6-seals-below-5:got=0:need=5'; exit 2");
    const CertifyV2Report refused = run_in_dir(root, options);
    std::printf("[MEASURED] G15 typed refusal -> %s\n", refused.results[14].status.c_str());
    EXPECT_D(refused.results[14].status == "NODATA:soak-p6-seals-below-5:got=0:need=5",
             refused.results[14].status);
    EXPECT(refused.results[14].kind() == GateStatusV2::NoData);
    EXPECT(!refused.certified);
}

/* ---------------- 13. G01..G14 map to their own v1 records -------------- */

/* The aggregate `certify-v1` exit code is shared by fourteen rows, so each row
 * takes its own record: PASS is PASS, NODATA keeps its typed reason (and never
 * certifies), FAIL keeps its reason - never a blanket FAIL:exit-3. */
void test_v1_gate_statuses_map() {
    const fs::path script = kWork / "v1_aggregate_stub.sh";
    {
        std::ofstream out(script, std::ios::trunc);
        out << "#!/bin/sh\n"
               "cat <<'EOF'\n"
               "{\"gates\":[\n"
               "{\"id\":\"G03\",\"status\":\"PASS\",\"reason\":\"\"},\n"
               "{\"id\":\"G06\",\"status\":\"NODATA\",\"reason\":\"NODATA:producer-not-wired\"},\n"
               "{\"id\":\"G14\",\"status\":\"FAIL\",\"reason\":\"FAIL:flag-missing\"}]}\n"
               "EOF\n"
               "exit 3\n";
    }
    std::error_code ec;
    fs::permissions(script,
                    fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec,
                    fs::perm_options::add, ec);

    auto run = [&](const char* id) {
        GateSpecV2 only;
        only.id = id;
        only.title = id;
        only.argv = {script.string()};
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {only};
        return run_certify_v2(options);
    };

    const CertifyV2Report pass = run("G03");
    std::printf("[MEASURED] v1 G03 PASS record -> %s\n", pass.results[0].status.c_str());
    EXPECT_D(pass.results[0].status == "PASS", pass.results[0].status);
    EXPECT(pass.blocks_passed == 1);

    const CertifyV2Report nodata = run("G06");
    std::printf("[MEASURED] v1 G06 NODATA record -> %s\n", nodata.results[0].status.c_str());
    EXPECT_D(nodata.results[0].status == "NODATA:producer-not-wired",
             nodata.results[0].status);
    EXPECT(nodata.results[0].kind() == GateStatusV2::NoData);
    EXPECT(!nodata.certified);

    const CertifyV2Report fail = run("G14");
    std::printf("[MEASURED] v1 G14 FAIL record -> %s\n", fail.results[0].status.c_str());
    EXPECT_D(fail.results[0].status == "FAIL:flag-missing", fail.results[0].status);
    EXPECT(fail.results[0].kind() == GateStatusV2::Fail);
}

/* -------------------- 14. no synthetic substitution --------------------- */

/* A stub proposer or a prebuilt artifact is not a real run: typed absence
 * before anything is spawned. */
void test_synthetic_substitution_rejected() {
    auto run_argv = [](std::vector<std::string> argv) {
        GateSpecV2 only;
        only.id = "T09";
        only.title = "synthetic substitution";
        only.argv = std::move(argv);
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {only};
        return run_certify_v2(options);
    };

    const CertifyV2Report stub = run_argv({"/bin/true", "--proposer", "stub"});
    std::printf("[MEASURED] --proposer stub -> %s\n", stub.results[0].status.c_str());
    EXPECT_D(stub.results[0].status == "NODATA:synthetic-proposer-stub",
             stub.results[0].status);
    EXPECT(stub.results[0].status != "PASS");
    EXPECT(!stub.certified);

    const CertifyV2Report prebuilt = run_argv({"/bin/true", "--prebuilt"});
    std::printf("[MEASURED] --prebuilt -> %s\n", prebuilt.results[0].status.c_str());
    EXPECT_D(prebuilt.results[0].status == "NODATA:synthetic-prebuilt-artifact",
             prebuilt.results[0].status);
    EXPECT(prebuilt.results[0].status != "PASS");
}

/* ---------- 15. produced gate artifacts: real bytes, no stale reuse ------- */

/* The seven tail gates whose evidence this run must write itself. */
std::vector<std::string> produced_gate_ids() {
    return {"G15", "G16", "G19", "G20", "G22", "G23", "G24"};
}

std::int64_t file_mtime_s(const fs::path& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return 0;
    return static_cast<std::int64_t>(st.st_mtime);
}

/* A produced gate that really printed something is PASS-eligible, writes the
 * log inside the configured run directory, binds it to HEAD and records the
 * SHA-256 of exactly the bytes on disk. */
void test_produced_gate_artifacts_bind_real_output() {
    if (!has_shell()) return;
    const fs::path run_dir = kWork / "run";
    for (const std::string& id : produced_gate_ids()) {
        GateSpecV2 gate;
        gate.id = id;
        gate.title = id;
        gate.argv = {"/bin/sh", "-c", "echo real-output"};
        gate.artifact_path = std::string(kRunDirV2) + "/" + id + ".log";
        gate.artifact_from_run = true;
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.run_dir = run_dir.string();
        options.gates = {gate};

        const fs::path artifact = run_dir / (id + ".log");
        std::error_code ec;
        fs::remove(artifact, ec);
        const CertifyV2Report report = run_certify_v2(options);
        std::printf("[MEASURED] %s produced artifact -> %s\n", id.c_str(),
                    report.results[0].status.c_str());
        EXPECT_D(report.results[0].status == "PASS", id + "=" + report.results[0].status);
        EXPECT(fs::exists(artifact, ec));
        EXPECT_D(fs::file_size(artifact, ec) > 0, id);
        EXPECT_D(report.results[0].artifact_sha256.size() == 64,
                 report.results[0].artifact_sha256);
        const std::string log = read_file(artifact);
        EXPECT_D(log.rfind(std::string(kGateEvidenceSchemaV2), 0) == 0,
                 log.substr(0, 40));
        EXPECT_D(log.find("gate=" + id) != std::string::npos, id);
        EXPECT_D(log.find("head_sha=") != std::string::npos, id);
        EXPECT_D(log.find("real-output") != std::string::npos, id);
        EXPECT_D(cyber::core::sha256_hex(log) == report.results[0].artifact_sha256, id);
        EXPECT(file_mtime_s(artifact) >= now_s() - 2);
    }
}

/* A green exit with no output is not evidence: no artifact is invented. */
void test_produced_gate_without_output_is_nodata() {
    if (!has_shell()) return;
    for (const std::string& id : produced_gate_ids()) {
        GateSpecV2 gate;
        gate.id = id;
        gate.title = id;
        gate.argv = {"/bin/true"};
        gate.artifact_path = (kWork / "empty" / (id + ".log")).string();
        gate.artifact_from_run = true;
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {gate};
        std::error_code ec;
        fs::remove(gate.artifact_path, ec);
        const CertifyV2Report report = run_certify_v2(options);
        std::printf("[MEASURED] %s no output -> %s\n", id.c_str(),
                    report.results[0].status.c_str());
        EXPECT_D(report.results[0].status == "NODATA:no-gate-output",
                 report.results[0].status);
        EXPECT(report.results[0].status != "PASS");
        EXPECT(!fs::exists(gate.artifact_path, ec));
    }
}

/* A pre-existing artifact from an earlier run can never satisfy the freshness
 * check: it is deleted before the child runs. The negative control proves the
 * seeded file really would have passed as a declared receipt, so the refusal
 * is caused by the delete, not by the file's contents. */
void test_produced_artifact_is_deleted_not_reused() {
    const std::string head_sha = current_head_sha();
    EXPECT_D(!head_sha.empty(), "HEAD sha");
    if (head_sha.empty()) return;

    const fs::path artifact = kWork / "stale_reuse.log";
    const std::int64_t head = now_s() - 60;
    auto seed = [&] {
        std::ofstream out(artifact, std::ios::trunc);
        out << "certify-v2-evidence.v1\nhead_sha=" << head_sha << "\nstatus=PASS\n";
        out.close();
        set_mtime(artifact, now_s()); /* fresh: newer than HEAD */
    };
    GateSpecV2 gate;
    gate.id = "G19";
    gate.title = "stale reuse";
    gate.argv = {"/bin/true"};
    gate.artifact_path = artifact.string();

    /* Control: as a declared input receipt the seeded file does pass, so the
     * mtime/head checks are not what rejects the produced case below. */
    seed();
    gate.artifact_from_run = false;
    {
        CertifyV2Options options;
        options.require_fresh_head = true;
        options.head_epoch_s = head;
        options.gates = {gate};
        const CertifyV2Report report = run_in_repo(options);
        EXPECT_D(report.results[0].status == "PASS", report.results[0].status);
    }

    /* Same fresh, HEAD-matching file, but now it is a produced artifact and the
     * child writes nothing: it must be deleted, never reused. */
    seed();
    gate.artifact_from_run = true;
    {
        CertifyV2Options options;
        options.require_fresh_head = true;
        options.head_epoch_s = head;
        options.gates = {gate};
        const CertifyV2Report report = run_in_repo(options);
        std::printf("[MEASURED] stale produced artifact -> %s\n",
                    report.results[0].status.c_str());
        EXPECT_D(report.results[0].status == "NODATA:no-gate-output",
                 report.results[0].status);
        EXPECT(report.results[0].status != "PASS");
        std::error_code ec;
        EXPECT_D(!fs::exists(artifact, ec), "the stale file was not deleted");
    }

    /* A real run rewrites it: fresh mtime and the child's own bytes. */
    gate.argv = {"/bin/sh", "-c", "echo fresh-output"};
    const std::int64_t start = now_s();
    CertifyV2Options options;
    options.require_fresh_head = true;
    options.head_epoch_s = head;
    options.gates = {gate};
    const CertifyV2Report report = run_in_repo(options);
    EXPECT_D(report.results[0].status == "PASS", report.results[0].status);
    EXPECT(fs::exists(artifact));
    EXPECT(file_mtime_s(artifact) >= start);
    EXPECT(read_file(artifact).find("fresh-output") != std::string::npos);
}

/* A phantom binary is absence, never a crash code inherited from a stale
 * receipt: no FAIL:exit-139, and a composite bar names the exact component. */
void test_produced_gate_phantom_binary_is_nodata() {
    if (!has_shell()) return;

    GateSpecV2 direct;
    direct.id = "G19";
    direct.title = "phantom";
    direct.argv = {"/definitely/not/a/binary/pB49"};
    direct.artifact_path = (kWork / "phantom" / "G19.log").string();
    direct.artifact_from_run = true;
    {
        CertifyV2Options options;
        options.require_fresh_head = false;
        options.gates = {direct};
        const CertifyV2Report report = run_certify_v2(options);
        std::printf("[MEASURED] phantom binary -> %s\n", report.results[0].status.c_str());
        EXPECT_D(report.results[0].status == "NODATA:missing-binary",
                 report.results[0].status);
        EXPECT_D(report.results[0].status != "FAIL:exit-139", report.results[0].status);
        std::error_code ec;
        EXPECT(!fs::exists(direct.artifact_path, ec));
    }

    GateSpecV2 composite;
    composite.id = "G22";
    composite.title = "phantom component";
    composite.argv = {"/bin/sh", "-c",
                      "./build/pB49_no_such_a && ./build/pB49_no_such_b"};
    composite.artifact_path = (kWork / "phantom" / "G22.log").string();
    composite.artifact_from_run = true;
    CertifyV2Options options;
    options.require_fresh_head = false;
    options.gates = {composite};
    const CertifyV2Report report = run_certify_v2(options);
    std::printf("[MEASURED] phantom component -> %s\n", report.results[0].status.c_str());
    EXPECT_D(report.results[0].status == "NODATA:missing-binary:./build/pB49_no_such_a",
             report.results[0].status);
    EXPECT(report.results[0].kind() == GateStatusV2::NoData);
}

}  // namespace

int main() {
    std::error_code ec;
    fs::remove_all(kWork, ec);
    fs::create_directories(kWork, ec);
    if (ec) {
        std::fprintf(stderr, "cannot create %s: %s\n", kWork.string().c_str(),
                     ec.message().c_str());
        return 1;
    }

    test_posix_spawn_paths();
    test_gate_spawn_strips_skip();
    test_all_pass_certifies();
    test_one_fail_refuses();
    test_one_nodata_refuses();
    test_short_table_never_certifies();
    test_fresh_head_guard();
    test_head_commit_epoch();
    test_default_table_resolves();
    test_missing_gate_stays_nodata();
    test_stale_artifact_stays_nodata();
    test_fail_stays_fail();
    test_composite_gate_runs_every_component();
    test_composite_missing_component_is_named();
    test_scale_producer_floors();
    test_scale_receipt_tamper_rejected();
    test_g17_real_receipt_digest_and_verdict();
    test_g17_tampered_receipt_rejected();
    test_g17_missing_digest_rejected();
    test_g17_model_identity_refusals();
    test_g17_canonical_vector_is_byte_exact();
    test_g17_scale_precedes_bar();
    test_artifact_verdict_is_the_aggregate_verdict();
    test_g17_seam_leaves_other_gates_unchanged();
    test_deleted_artifact_is_nodata_not_pass();
    test_unbound_evidence_gate_never_passes();
    test_g21_typed_nodata_never_passes();
    test_g21_sealed_receipt_still_head_bound();
    test_g15_fixture_never_passes();
    test_v1_gate_statuses_map();
    test_synthetic_substitution_rejected();
    test_produced_gate_artifacts_bind_real_output();
    test_produced_gate_without_output_is_nodata();
    test_produced_artifact_is_deleted_not_reused();
    test_produced_gate_phantom_binary_is_nodata();

    std::printf("TEST_CERTIFY_V2 checks=%d failures=%d\n", checks, failures);
    if (failures != 0) return 1;
    fs::remove_all(kWork, ec);
    return 0;
}
